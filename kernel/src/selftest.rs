//! The boot self-tests and scripted scenarios, run by kmain in a kernel built with the `selftest`
//! feature (scripts/ktest.sh asserts what they print). None of this is in a product image.
use crate::{cpu, deskd_selftest, desktop, ipc, irq, mm, negtest, netdev, pipe, println, proc};
use crate::{sched, semihosting, sys, syscall, virtio_blk};

/// Waits for the next clock tick with the CPU left to the programs a test waits for. In `wfi` this System
/// thread would stay runnable: on one CPU every hand-over between two programs could cost a whole tick.
pub fn next_tick() {
    sched::sleep_tick_uninterruptible();
}

/// How long a check waits for something that has to happen. Only a failing test waits this long: what a
/// loaded machine needs is seconds, and a limit close to that fails by chance.
pub const PATIENCE_MS: u64 = 60_000;

/// Checks that need only the memory manager: before interrupts and the scheduler.
pub fn memory() {
    selftest();
    mm::mmu::selftest();
    ram_selftest();
    mm::uspace::selftest();
}

/// All the RAM the device tree reported is the kernel's: the allocator counts it, and the last frame
/// of it can be taken, written through the linear map, read back and given back.
fn ram_selftest() {
    let size = mm::ram_size();
    assert_eq!(
        mm::frame::total() * mm::PAGE,
        size,
        "the frame allocator does not cover all of RAM"
    );
    let top = mm::frame::highest_free().expect("no free frame at all");
    // the last frame of RAM, or with nothing past the boot RAM, the one below the stack arena that
    // ends it
    let last = if size > mm::BOOT_RAM_SIZE {
        mm::RAM_BASE + size - mm::PAGE
    } else {
        mm::kstack::ARENA_BASE - mm::PAGE
    };
    assert_eq!(top, last, "the last usable frame of RAM is not free");
    let free = mm::frame::free_count();
    assert!(
        mm::frame::take(top),
        "the highest free frame cannot be taken"
    );
    let page = mm::phys_to_virt(top) as *mut u64;
    for i in 0..mm::PAGE / 8 {
        // SAFETY: the frame was just taken, so it is ours; RAM is mapped read-write in the linear map.
        unsafe { page.add(i).write_volatile(0x5eed_0000_0000_0000 | i as u64) };
    }
    for i in 0..mm::PAGE / 8 {
        // SAFETY: as above.
        let v = unsafe { page.add(i).read_volatile() };
        assert_eq!(
            v,
            0x5eed_0000_0000_0000 | i as u64,
            "RAM at {top:#x} does not hold what was written"
        );
    }
    mm::frame::free(top);
    assert_eq!(mm::frame::free_count(), free);
    println!(
        "selftest: RAM OK ({} MiB from the device tree, all of it in the allocator, the last frame {top:#x} holds data)",
        size >> 20
    );
}

/// Checks of the timer, the scheduler and the CPUs, once all of them are running.
pub fn scheduling() {
    irq_selftest();
    sched_selftest();
    smp_selftest();
    mm::kstack::selftest();
    thread_limit_selftest();
}

static LIMIT_RAN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Set by the test when it has seen all the threads alive at once and ran its checks.
static LIMIT_RELEASE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

extern "C" fn limit_thread(_: usize) {
    use core::sync::atomic::Ordering::{Acquire, Relaxed};
    LIMIT_RAN.fetch_add(1, Relaxed);
    // stays alive until the test lets it go, however long that takes, so that all of them exist at
    // once (and a slow machine cannot make the test fail by being slow). It sleeps: 1000 threads that look
    // again every few ticks can keep a slow machine busy with nothing else
    while !LIMIT_RELEASE.load(Acquire) {
        sched::set_blocked(None);
        sched::block();
    }
}

/// The number of free kernel stacks when no finished thread still has one. [settle] is not enough for that: it
/// waits for the memory of processes, and the scheduler takes a thread's record and stack away later.
fn stacks_at_rest() -> usize {
    settle();
    let t0 = desktop::uptime_ms();
    while sched::snapshot().iter().any(|t| t.2 == sched::State::Dead) {
        assert!(
            desktop::uptime_ms() < t0 + PATIENCE_MS,
            "finished threads were not reaped"
        );
        sched::yield_now();
        irq::wait();
    }
    mm::kstack::free_slots()
}

/// The scheduler holds [sched::MAX_THREADS] threads at once, all of them run, and the next spawn is
/// refused (for a kernel thread and for a user program alike); finished threads give everything back.
fn thread_limit_selftest() {
    use core::sync::atomic::Ordering::Relaxed;
    let slots = stacks_at_rest();
    let base = sched::snapshot().len();
    let frames = mm::frame::free_count();
    LIMIT_RAN.store(0, Relaxed);
    LIMIT_RELEASE.store(false, Relaxed);
    let mut ids = alloc::vec::Vec::with_capacity(sched::MAX_THREADS);
    while let Some(id) = sched::spawn("limit", limit_thread, 0) {
        ids.push(id);
    }
    let spawned = ids.len();
    assert_eq!(
        base + spawned,
        sched::MAX_THREADS,
        "the scheduler stopped at {} threads, not {}",
        base + spawned,
        sched::MAX_THREADS
    );
    assert_eq!(sched::snapshot().len(), sched::MAX_THREADS);
    // the next spawn fails, however it is asked for
    assert!(sched::spawn("limit", limit_thread, 0).is_none());
    assert!(
        matches!(
            proc::spawn_program_args("hello", &[]),
            Err(proc::SpawnError::TooManyProcesses)
        ),
        "a user program started with {} threads alive",
        sched::MAX_THREADS
    );
    // every one of them gets to run while the others are alive (they wait for the release below)
    let t0 = desktop::uptime_ms();
    while LIMIT_RAN.load(Relaxed) < spawned && desktop::uptime_ms() < t0 + PATIENCE_MS {
        sched::yield_now();
        irq::wait();
    }
    assert_eq!(
        LIMIT_RAN.load(Relaxed),
        spawned,
        "not all of the threads ran"
    );
    assert_eq!(sched::snapshot().len(), sched::MAX_THREADS);
    LIMIT_RELEASE.store(true, core::sync::atomic::Ordering::Release);
    // they end by themselves and are reaped; stacks and frames come back
    let t1 = desktop::uptime_ms();
    while sched::snapshot().len() > base && desktop::uptime_ms() < t1 + PATIENCE_MS {
        // each time: one may just have looked and not be asleep yet
        ids.iter().for_each(|&id| sched::wake(id));
        sched::yield_now();
        irq::wait();
    }
    assert_eq!(sched::snapshot().len(), base, "threads were not reaped");
    assert_eq!(mm::kstack::free_slots(), slots, "kernel stack slots leaked");
    assert_eq!(mm::frame::free_count(), frames, "frames leaked");
    println!(
        "selftest: thread limit OK ({} threads ran at once, the next spawn was refused, everything came back)",
        base + spawned
    );
}

/// The disk's self-test, which is also what brings the disk up in this build.
pub fn disk() -> Option<virtio_blk::BlockDev> {
    virtio_blk::selftest(sys::blk_write_test())
}

/// The user-mode tests and scenarios, with the disk installed. The second boot of the persistence
/// test ends here.
pub fn user_mode() {
    if sys::persist_check() {
        // second boot of the persistence test: only the login scenario runs, on the files the
        // first boot left on the disk
        login_selftest();
        #[cfg(feature = "dev-accounts")]
        deskd_selftest::persistence(true);
        println!("selftest: persistence OK (the second boot found the first boot's files)");
        virtio_blk::shutdown_flush();
        semihosting::exit(0)
    }
    if sys::skip_selftests() {
        println!("selftest: SKIPPED: boot argument ferrite.skip-selftests=1");
        return;
    }
    user_selftest();
    negtest::run();
}

/// What needs the entropy source: the first-password test and the network's self-test (which is
/// also what brings the network up in this build), then the tests that end the boot on purpose.
pub fn network() {
    if sys::skip_selftests() {
        netdev::init("net: no virtio-net device attached");
        return;
    }
    #[cfg(not(feature = "dev-accounts"))]
    deskd_selftest::first_password();
    netdev::selftest();

    #[cfg(feature = "fault-test")]
    {
        println!("fault-test: writing to read-only kernel text...");
        // SAFETY: intentionally violates W^X to verify the MMU raises a permission fault.
        unsafe { (mm::mmu::rodata_start() as *mut u8).write_volatile(0) };
        println!("fault-test: NOT PROTECTED");
    }

    if let Some(what) = sys::power_test() {
        // the firmware ends the boot here: QEMU stops (off) or, with -no-reboot, stops on the reset;
        // scripts/power-tests.sh checks which one it saw. Coming back means PSCI did not work.
        println!("power-test: asking the firmware to {what:?}");
        let e = match what {
            fdt::PowerTest::Off => crate::power::power_off(),
            fdt::PowerTest::Reset => crate::power::restart(),
        };
        println!("power-test: FAILED, the call returned: {e}");
        semihosting::exit(1)
    }
}

fn irq_selftest() {
    let start = irq::ticks();
    let t0 = desktop::uptime_ms();
    while irq::ticks() < start + 10 {
        irq::wait();
        if desktop::uptime_ms() > t0 + PATIENCE_MS {
            panic!("timer interrupts are not firing");
        }
    }
    println!(
        "selftest: timer IRQ OK ({} ticks in {} ms)",
        irq::ticks() - start,
        desktop::uptime_ms() - t0
    );
}

static COUNTERS: [core::sync::atomic::AtomicU64; 3] = [
    core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0),
];

static STOP_SPINNERS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

extern "C" fn spinner(i: usize) {
    // never yields: only preemption can let the other threads run; ends when told to
    while !STOP_SPINNERS.load(core::sync::atomic::Ordering::Relaxed) {
        COUNTERS[i].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
}

extern "C" fn sleeper(i: usize) {
    for _ in 0..5 {
        COUNTERS[i].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        sched::sleep_ms(20);
    }
}

fn sched_selftest() {
    use core::sync::atomic::Ordering::Relaxed;
    let workers = [
        sched::spawn("spin-a", spinner, 0).expect("spawn"),
        sched::spawn("spin-b", spinner, 1).expect("spawn"),
        sched::spawn("sleeper", sleeper, 2).expect("spawn"),
    ];
    let t0 = desktop::uptime_ms();
    while desktop::uptime_ms() < t0 + PATIENCE_MS {
        irq::wait();
        if COUNTERS[0].load(Relaxed) > 0
            && COUNTERS[1].load(Relaxed) > 0
            && COUNTERS[2].load(Relaxed) >= 5
        {
            break;
        }
    }
    let c: alloc::vec::Vec<u64> = COUNTERS.iter().map(|x| x.load(Relaxed)).collect();
    assert!(
        c[0] > 0 && c[1] > 0 && c[2] >= 5,
        "scheduler did not run all threads: {c:?}"
    );
    STOP_SPINNERS.store(true, Relaxed);
    // Wait (bounded) until the workers are gone and reaped: with several CPUs a thread reaped in the
    // middle of a later self-test (kernel stack slots, frame counts) would change what it counts.
    for id in workers {
        wait_gone(id);
    }
    println!("selftest: scheduler OK (3 threads preempted; work counters {c:?})");
}

/// Worker of the SMP self-test: spins, recording which CPUs it has been scheduled on.
extern "C" fn cpu_spinner(_: usize) {
    use core::sync::atomic::Ordering::Relaxed;
    while !SMP_STOP.load(Relaxed) {
        SEEN_CPUS.fetch_or(1 << cpu::cpu_id(), Relaxed);
        core::hint::spin_loop();
    }
}

static SEEN_CPUS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static SMP_STOP: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Every online CPU must take timer interrupts and run real (non-idle) threads, and the threads must be
/// able to run on any of them. One spinner per CPU plus the boot thread keeps all CPUs busy; the test
/// waits (bounded) until every CPU has been seen running a spinner, and checks the per-CPU counters.
fn smp_selftest() {
    use core::sync::atomic::Ordering::Relaxed;
    let n = cpu::online_count();
    assert_eq!(n, cpu::configured(), "not every configured CPU is online");
    let all: u64 = (1u64 << n) - 1;
    let workers: alloc::vec::Vec<u32> = (0..n + 1)
        .map(|_| sched::spawn("cpu-spin", cpu_spinner, 0).expect("spawn cpu-spin"))
        .collect();
    let t0 = desktop::uptime_ms();
    while SEEN_CPUS.load(Relaxed) & all != all {
        irq::wait();
        assert!(
            desktop::uptime_ms() < t0 + PATIENCE_MS,
            "threads never ran on every CPU: seen mask {:#x}, wanted {all:#x}",
            SEEN_CPUS.load(Relaxed)
        );
    }
    SMP_STOP.store(true, Relaxed);
    // the spinners must be gone and reaped before the next self-test counts kernel stack slots
    for id in workers {
        wait_gone(id);
    }
    // the timer ticks on every CPU (a CPU whose timer is dead would never preempt)
    for c in 0..n {
        assert!(irq::cpu_ticks(c) > 0, "CPU {c} takes no timer interrupts");
    }
    let busy: alloc::vec::Vec<u64> = (0..n).map(sched::busy_ticks).collect();
    let ipis: alloc::vec::Vec<u64> = (0..n).map(irq::cpu_ipis).collect();
    println!(
        "selftest: smp OK ({n} CPU(s) online, threads ran on every CPU, timer ticks on every CPU, busy ticks per CPU {busy:?}, reschedule IPIs per CPU {ipis:?})"
    );
}

fn user_selftest() {
    use core::sync::atomic::Ordering::Relaxed;
    let frames = mm::frame::free_count();
    for p in ["asm-hello", "badread", "badwrite", "hello", "ptrcheck"] {
        proc::spawn_demo(p).unwrap_or_else(|e| panic!("spawn {p}: {e}"));
    }
    let t0 = desktop::uptime_ms();
    while desktop::uptime_ms() < t0 + PATIENCE_MS
        && (syscall::EXITS_OK.load(Relaxed) < 3 || syscall::USER_FAULTS.load(Relaxed) < 2)
    {
        irq::wait();
    }
    assert_eq!(
        syscall::EXITS_OK.load(Relaxed),
        3,
        "a user program did not exit cleanly"
    );
    assert_eq!(
        syscall::USER_FAULTS.load(Relaxed),
        2,
        "bad programs were not faulted"
    );
    // let the scheduler reap the finished processes, then check their frames were returned
    settle();
    // init -> echo-server + echo-client: capabilities, rendezvous IPC and shared memory
    proc::spawn_demo("ipc-demo").unwrap_or_else(|e| panic!("spawn ipc-demo: {e}"));
    let t1 = desktop::uptime_ms();
    while desktop::uptime_ms() < t1 + PATIENCE_MS && syscall::EXITS_OK.load(Relaxed) < 6 {
        irq::wait();
    }
    assert_eq!(
        syscall::EXITS_OK.load(Relaxed),
        6,
        "ipc-demo/echo-server/echo-client did not all succeed"
    );
    settle();
    ipc_selftest();
    kill_selftest();
    kill_race_selftest();
    sandbox_selftest();
    primitives_selftest();
    confinement_selftest();
    exec_selftest();
    settle();
    mm_selftest();
    settle();
    mm::heap::selftest();
    frames_back(frames, "address spaces");
    assert_eq!(
        ipc::live_objects(),
        (0, 0),
        "endpoints or shared memory leaked"
    );
    assert_eq!(pipe::live(), 0, "pipes leaked");
    proc::assert_utilities();
    assert_eq!(netdev::live_sockets(), 0, "socket capabilities leaked");
    println!(
        "selftest: user mode OK (EL0 syscalls, isolation, fault kill, IPC, capabilities, shared memory, no leaks)"
    );
}

/// Waits until every finished or killed process has been torn down and its memory returned. This is a
/// condition, not a delay: it returns the moment [sched::pending_teardown] is zero, on whatever CPU the
/// memory was given back, and panics if that does not happen within the bound.
fn settle() {
    let t0 = desktop::uptime_ms();
    while sched::pending_teardown() != 0 {
        assert!(
            desktop::uptime_ms() < t0 + PATIENCE_MS,
            "{} processes were not torn down",
            sched::pending_teardown()
        );
        sched::yield_now();
        irq::wait();
    }
}

/// Waits until as many frames are free as before a test that has ended: `frames`. A process that has said
/// what the test waited for (by a pipe, by its call to exit) is still there for a moment, and [settle] does
/// not wait for one that has not ended.
fn frames_back(frames: usize, what: &str) {
    settle();
    let t0 = desktop::uptime_ms();
    while mm::frame::free_count() != frames && desktop::uptime_ms() < t0 + PATIENCE_MS {
        sched::yield_now();
        next_tick();
    }
    assert_eq!(mm::frame::free_count(), frames, "{what} leaked frames");
}

/// A kill takes effect by the next timer tick, however many other processes are runnable: killed
/// processes are scheduled before all others and their memory is back by then.
fn kill_selftest() {
    const SPINNERS: usize = 30;
    const VICTIMS: usize = 2;
    settle();
    let frames = mm::frame::free_count();
    let ids: alloc::vec::Vec<u32> = (0..SPINNERS)
        .map(|_| proc::spawn_demo("spin").unwrap_or_else(|e| panic!("spawn spin: {e}")))
        .collect();
    // let them all run, so the kill finds them preempted at EL0 and not before their first instruction
    let t0 = irq::ticks();
    while irq::ticks() < t0 + SPINNERS as u64 + 2 {
        irq::wait();
    }
    let t1 = irq::ticks();
    for &id in &ids[SPINNERS - VICTIMS..] {
        assert!(sched::kill(id), "kill of spinner {id} refused");
    }
    // the first time this thread runs again after a timer tick, the victims must be gone: they are
    // scheduled before every other runnable process, so their number does not matter
    while irq::ticks() == t1 {
        irq::wait();
    }
    // every CPU takes its own tick: with more than one, another CPU's may still be due here, or that
    // CPU may be in the middle of tearing a victim down
    let slack = if cpu::configured() > 1 { 2 } else { 0 };
    while sched::pending_teardown() != 0 && irq::ticks() <= t1 + slack {
        irq::wait();
    }
    assert_eq!(
        sched::pending_teardown(),
        0,
        "killed processes still alive after the first tick with {SPINNERS} runnable processes"
    );
    let last = sched::LAST_EXIT_TICK.load(core::sync::atomic::Ordering::Relaxed);
    assert!(
        (t1..=t1 + 1 + slack).contains(&last),
        "the last victim exited at tick {last}, the kill was at tick {t1}"
    );
    for &id in &ids[SPINNERS - VICTIMS..] {
        assert!(
            sched::snapshot()
                .iter()
                .all(|t| t.0 != id || t.2 == sched::State::Dead),
            "killed process {id} is still alive"
        );
    }
    for &id in &ids[..SPINNERS - VICTIMS] {
        assert!(sched::kill(id), "kill of spinner {id} refused");
    }
    settle();
    assert_eq!(
        mm::frame::free_count(),
        frames,
        "killed processes leaked frames"
    );
    println!(
        "selftest: kill OK ({VICTIMS} of {SPINNERS} runnable processes gone by the next tick, frames returned)"
    );
}

/// A kill that lands after a process decided to wait and before it is marked as waiting still ends
/// it: once in a recv without a deadline, once in a sleep.
fn kill_race_selftest() {
    use core::sync::atomic::Ordering::Relaxed;
    settle();
    let frames = mm::frame::free_count();
    let cases: [(&str, &[&str]); 2] = [("blocker-recv", &[]), ("sandbox-probe", &["nap"])];
    for (program, args) in cases {
        let image = proc::find_program(program).expect("embedded test program");
        let mut blob = alloc::vec![0u8; spawnargs::MAX_BYTES]; // too large for a kernel stack
        let n = spawnargs::encode(args, &mut blob).expect("test arguments");
        sched::KILL_BEFORE_WAIT.store(true, Relaxed);
        let id = proc::spawn_elf(
            sched::KILL_RACE_NAME,
            image,
            alloc::vec::Vec::new(),
            &blob[..n],
            sched::Origin::Kernel,
            false,
        )
        .unwrap_or_else(|e| panic!("spawn {program}: {e}"));
        let t0 = desktop::uptime_ms();
        // well inside the one second the sleeper would sleep if the kill were lost
        while sched::snapshot()
            .iter()
            .any(|t| t.0 == id && t.2 != sched::State::Dead)
        {
            assert!(
                desktop::uptime_ms() < t0 + 700,
                "{program}: a kill that raced with the process going to wait was lost"
            );
            sched::yield_now();
            irq::wait();
        }
        sched::KILL_BEFORE_WAIT.store(false, Relaxed);
    }
    settle();
    assert_eq!(
        mm::frame::free_count(),
        frames,
        "the kill race test leaked frames"
    );
    println!("selftest: kill race OK (a kill just before recv and just before sleep takes effect)");
}

/// The first of the boots of `scripts/ktest.sh`. The checks that wait out timeouts run in this one
/// only: the later ones are there for what the disk keeps.
fn first_boot() -> bool {
    crate::sys::login_test() && !crate::sys::persist_check()
}

/// Process and IPC primitives, checked from EL0 by sandbox-probe in its `kernel` mode.
fn primitives_selftest() {
    use core::sync::atomic::Ordering::Relaxed;
    settle();
    let frames = mm::frame::free_count();
    syscall::WATCHED_OK.store(false, Relaxed);
    let args: &[&str] = if first_boot() {
        &["kernel", "slow"]
    } else {
        &["kernel"]
    };
    let id = proc::spawn_program_args("sandbox-probe", args)
        .unwrap_or_else(|e| panic!("spawn sandbox-probe: {e}"));
    syscall::WATCHED.store(id, Relaxed);
    let t0 = desktop::uptime_ms();
    while sched::snapshot()
        .iter()
        .any(|t| t.0 == id && t.2 != sched::State::Dead)
    {
        assert!(
            desktop::uptime_ms() < t0 + PATIENCE_MS,
            "the primitives probe did not finish"
        );
        sched::yield_now();
        next_tick();
    }
    settle();
    assert!(
        syscall::WATCHED_OK.load(Relaxed),
        "the primitives probe failed (see its output above)"
    );
    syscall::WATCHED.store(u32::MAX, Relaxed);
    frames_back(frames, "the primitives probe");
    println!(
        "selftest: kernel primitives OK (dead server detection, exact shared mapping, job kill, spawn with capabilities as a user, EL0 state, no leaks)"
    );
}

/// Runs the test program `program` in its mode `confined` to its end and returns the letter it answers with.
/// No utility starts programs, so it is started under a utility's name; it answers through a pipe.
fn confined_verdict(program: &str) -> u8 {
    let (read, write) = pipe::create(sched::charge_object().expect("a charge")).expect("pipe");
    let image = proc::find_program(program).expect("embedded test program");
    let mut blob = alloc::vec![0u8; spawnargs::MAX_BYTES]; // too large for a kernel stack
    let n = spawnargs::encode(&["confined"], &mut blob).expect("test arguments");
    let cap = ipc::Cap::new(ipc::Obj::Pipe(write), ipc::R_SEND);
    let id = proc::spawn_elf(
        "true",
        image,
        alloc::vec![cap],
        &blob[..n],
        sched::Origin::Kernel,
        false,
    )
    .unwrap_or_else(|e| panic!("spawn the confined {program}: {e}"));
    let t0 = desktop::uptime_ms();
    let mut verdict = [0u8; 1];
    loop {
        match pipe::try_read(&read, &mut verdict) {
            pipe::Poll::Data(_) => break,
            pipe::Poll::Eof => panic!("the confined {program} ended without a verdict"),
            pipe::Poll::Empty => {}
        }
        assert!(
            desktop::uptime_ms() < t0 + PATIENCE_MS,
            "the confined {program} gave no verdict"
        );
        sched::yield_now();
        next_tick();
    }
    // it is still there when its verdict is, and [settle] waits only for what has ended
    while sched::snapshot()
        .iter()
        .any(|t| t.0 == id && t.2 != sched::State::Dead)
    {
        assert!(
            desktop::uptime_ms() < t0 + PATIENCE_MS,
            "the confined {program} did not finish"
        );
        sched::yield_now();
        next_tick();
    }
    drop(read);
    settle();
    verdict[0]
}

/// What a confined process starts is confined too.
fn confinement_selftest() {
    settle();
    assert_eq!(
        confined_verdict("sandbox-probe"),
        b'y',
        "a program started by a confined process is not confined"
    );
    println!("selftest: confinement OK (a program started by a confined process is confined)");
}

/// Programs started from bytes in memory, checked from EL0 by exec-probe: once as a system process
/// (which starts its own unprivileged half) and once confined, under a utility's name.
/// Runs the test program `name` (a system process) to its end and checks that it and its helpers
/// left nothing behind: no frame, no shared hold on a frame.
fn run_probe(name: &str, exits_ok: u32, what: &str) {
    use core::sync::atomic::Ordering::Relaxed;
    settle();
    let frames = mm::frame::free_count();
    let ok0 = syscall::EXITS_OK.load(Relaxed);
    let id = proc::spawn_demo(name).unwrap_or_else(|e| panic!("spawn {name}: {e}"));
    let t0 = desktop::uptime_ms();
    while sched::snapshot()
        .iter()
        .any(|t| t.0 == id && t.2 != sched::State::Dead)
    {
        assert!(
            desktop::uptime_ms() < t0 + PATIENCE_MS,
            "{name} did not finish (see its output above)"
        );
        sched::yield_now();
        next_tick();
    }
    settle();
    assert_eq!(
        syscall::EXITS_OK.load(Relaxed),
        ok0 + exits_ok,
        "{name} failed (see its output above): {what}"
    );
    frames_back(frames, name);
    // a shared hold can take a moment longer: wait for it
    let t0 = desktop::uptime_ms();
    while mm::frame::shared_holds() != 0 && desktop::uptime_ms() < t0 + PATIENCE_MS {
        sched::yield_now();
        next_tick();
    }
    assert_eq!(mm::frame::shared_holds(), 0, "{name} leaked shared holds");
}

/// Memory management seen from user programs: mmap, demand paging, copy-on-write.
fn mm_selftest() {
    let slots = stacks_at_rest();
    run_probe("mmapcheck", 1, "mmap, munmap, mprotect, demand paging");
    run_probe(
        "forkcheck",
        15,
        "fork, copy-on-write, exec, the limits of a job, a user and the kernel",
    );
    run_probe(
        "threadcheck",
        4,
        "threads, futexes, mutexes, condition variables",
    );
    // the parent and the children that end by themselves: spin, sleep, futex, ignore, registers, forged-spsr, no-frame
    run_probe("sigcheck", 8, "signals");
    // the three together: a forked child with 4 threads that map memory and count under a mutex
    // while the parent signals it
    run_probe("mtcheck", 2, "threads, mmap, fork and signals");
    run_probe("proccheck", 1, "threads acting for their process, signals");
    if first_boot() {
        run_probe("jobcheck", 1, "process groups, sessions, stop and continue");
        run_probe("ttycheck", 1, "terminals");
        crate::tty::dead_session_selftest();
        assert_eq!(crate::tty::live(), 0, "terminals leaked");
    }
    let t0 = desktop::uptime_ms();
    while mm::kstack::free_slots() != slots && desktop::uptime_ms() < t0 + PATIENCE_MS {
        sched::yield_now();
        next_tick();
    }
    assert_eq!(mm::kstack::free_slots(), slots, "kernel stacks leaked");
    assert_eq!(crate::futex::waiting(), 0, "futex waiters leaked");
    println!(
        "selftest: mmap OK (lazy mapping above 1 GiB at low addresses, munmap, mprotect, private and shared views, faults end the process, quota, no leaks)"
    );
}

fn exec_selftest() {
    use core::sync::atomic::Ordering::Relaxed;
    settle();
    let frames = mm::frame::free_count();
    let ok0 = syscall::EXITS_OK.load(Relaxed);
    let id = proc::spawn_demo("exec-probe").unwrap_or_else(|e| panic!("spawn exec-probe: {e}"));
    let t0 = desktop::uptime_ms();
    while sched::snapshot()
        .iter()
        .any(|t| t.0 == id && t.2 != sched::State::Dead)
    {
        assert!(
            desktop::uptime_ms() < t0 + PATIENCE_MS,
            "the exec probe did not finish"
        );
        sched::yield_now();
        next_tick();
    }
    settle();
    // the probe and its unprivileged half; what they start from memory never exits with 0
    assert_eq!(
        syscall::EXITS_OK.load(Relaxed),
        ok0 + 2,
        "the exec probe failed (see its output above)"
    );
    assert_eq!(
        confined_verdict("exec-probe"),
        b'y',
        "a program a confined process starts from memory is not confined"
    );
    frames_back(frames, "the exec probe");
    println!(
        "selftest: programs from memory OK (hostile images refused, no system class or names, uid, network, confinement, job limits)"
    );
}

/// The spawn policy against an unprivileged attacker: the probe checks the exact errors itself; the
/// kernel's counters confirm what it refused and why, and that nothing is left over.
fn sandbox_selftest() {
    use core::sync::atomic::Ordering::Relaxed;
    settle();
    let frames = mm::frame::free_count();
    let denied = |i: usize| syscall::SPAWN_DENIALS[i].load(Relaxed);
    let before = [
        denied(0),
        denied(1),
        denied(2),
        denied(3),
        denied(4),
        denied(5),
    ];
    let quota0 = syscall::QUOTA_DENIALS.load(Relaxed);
    let ok0 = syscall::EXITS_OK.load(Relaxed);
    proc::spawn_demo("sandbox-probe").unwrap_or_else(|e| panic!("spawn sandbox-probe: {e}"));
    let t0 = desktop::uptime_ms();
    // sandbox-probe (system), its unprivileged copy, hello, the process started as a user and its
    // child, and the no-network probe and its child exit with status 0; the bomb's children are killed
    const FINISHERS: u32 = 7;
    while desktop::uptime_ms() < t0 + PATIENCE_MS
        && syscall::EXITS_OK.load(Relaxed) < ok0 + FINISHERS
    {
        next_tick();
    }
    assert_eq!(
        syscall::EXITS_OK.load(Relaxed),
        ok0 + FINISHERS,
        "the sandbox probe did not finish"
    );
    settle();
    let d = |i: usize| denied(i) - before[i];
    // 5 system programs, each twice (plain and with arguments), plus one asked for as a user; one
    // refusal ends the bomb and one meets the large image the probe tries in the full job; the dive
    // chain ends with one depth refusal
    assert_eq!(
        d(0),
        2 * sandbox::SYSTEM_PROGRAMS.len() as u32 + 1,
        "system program refusals"
    );
    assert_eq!(d(1), 1, "depth refusals");
    assert_eq!(d(2), 2, "job limit refusals");
    assert_eq!(d(3), 0, "reserve refusals");
    assert_eq!(
        d(4),
        4,
        "refusals of a uid change by an unprivileged process"
    );
    assert_eq!(d(5), 1, "refusals of a uid that is no account");
    assert_eq!(
        syscall::QUOTA_DENIALS.load(Relaxed) - quota0,
        1,
        "the user's memory bomb ends with exactly one quota refusal"
    );
    frames_back(frames, "the sandbox probe");
    println!(
        "selftest: sandbox OK (system programs refused, spawn bomb and spawn chain stopped, uid changes only by a system process, memory bomb stopped by the job quota, no leaks)"
    );
}

/// Waits (bounded) until a thread named name is in the given state.
fn wait_state(name: &str, state: sched::State) -> u32 {
    let t0 = desktop::uptime_ms();
    let mut last = None;
    while desktop::uptime_ms() < t0 + PATIENCE_MS {
        for (id, n, s, _) in sched::snapshot() {
            if n == name {
                if s == state {
                    return id;
                }
                last = Some(s);
            }
        }
        // No wfi here. A console reader sleeps one tick at a time, so it wakes on the same timer
        // interrupt a wfi returns on: sampling only then can see it awake every single time.
        sched::yield_now();
        for _ in 0..2000 {
            core::hint::spin_loop();
        }
    }
    panic!("{name} never reached {state:?} (last seen: {last:?})");
}

pub fn wait_gone(id: u32) {
    let t0 = desktop::uptime_ms();
    while desktop::uptime_ms() < t0 + PATIENCE_MS {
        if !sched::snapshot().iter().any(|t| t.0 == id) {
            return;
        }
        sched::yield_now();
        next_tick();
    }
    panic!("thread {id} was not torn down after kill");
}

/// The text login, driven through the console by whoever started QEMU (scripts/ktest.sh feeds the
/// serial input). It reads the console, so it only runs when asked to with `ferrite.login-test=1`.
fn login_selftest() {
    use core::sync::atomic::Ordering::Relaxed;
    if !sys::login_test() {
        println!("selftest: login SKIPPED: boot argument ferrite.login-test=1 not given");
        return;
    }
    let ok0 = syscall::EXITS_OK.load(Relaxed);
    proc::spawn_demo("login-demo").unwrap_or_else(|e| panic!("spawn login-demo: {e}"));
    let t0 = desktop::uptime_ms();
    // installer + login + sh + login-demo exit 0 (authd and vfsd are killed), and with the sandbox
    // escape test also the program that the sandboxed application starts, and init with two of its
    // services (the application itself ends with a status of its own). On the second boot of the
    // persistence test the escape test is skipped: an earlier boot of the disk ran it.
    let finishers: u32 = if sys::persist_check() { 4 } else { 8 };
    while desktop::uptime_ms() < t0 + 240_000 && syscall::EXITS_OK.load(Relaxed) < ok0 + finishers {
        next_tick();
    }
    assert_eq!(
        syscall::EXITS_OK.load(Relaxed),
        ok0 + finishers,
        "the login scenario did not finish"
    );
    // killed services are torn down by the scheduler shortly after: wait for that (a condition, not a
    // number of ticks) before the frame accounting at the end of the user-mode selftest
    settle();
    println!(
        "selftest: login OK (installer, authd, login, sh, console input, credentials at the file service)"
    );
}

/// Stress, capability-table limits, and kills of processes blocked inside IPC.
fn ipc_selftest() {
    use core::sync::atomic::Ordering::Relaxed;
    let ok0 = syscall::EXITS_OK.load(Relaxed);
    for p in [
        "capfill",
        "stress",
        "timeouts",
        "vfs-demo",
        "contest",
        "args-demo",
    ] {
        proc::spawn_demo(p).unwrap_or_else(|e| panic!("spawn {p}: {e}"));
    }
    let t0 = desktop::uptime_ms();
    // capfill (1) + timeouts (1) + stress parent (1) + 4 workers + vfs-demo (1) + 2 vfs clients
    // + contest (1) + args-demo (1) + its 8 argcheck children
    while desktop::uptime_ms() < t0 + PATIENCE_MS && syscall::EXITS_OK.load(Relaxed) < ok0 + 20 {
        next_tick();
    }
    assert_eq!(
        syscall::EXITS_OK.load(Relaxed),
        ok0 + 20,
        "capfill/stress did not all succeed"
    );
    // a process can only kill what it started: the parent, a stranger and a helper exit with 0
    // (the victim, the helper's child and nothing else is killed, and collected)
    let ok_kr = syscall::EXITS_OK.load(Relaxed);
    proc::spawn_demo("killrules").unwrap_or_else(|e| panic!("spawn killrules: {e}"));
    let t_kr = desktop::uptime_ms();
    while desktop::uptime_ms() < t_kr + PATIENCE_MS && syscall::EXITS_OK.load(Relaxed) < ok_kr + 3 {
        next_tick();
    }
    assert_eq!(
        syscall::EXITS_OK.load(Relaxed),
        ok_kr + 3,
        "the kill rules test did not finish (see its output above)"
    );
    // hardware floating point and SIMD in two programs at once, each with registers of its own: the
    // parent and its two workers exit with 0
    let ok_fp = syscall::EXITS_OK.load(Relaxed);
    proc::spawn_demo("fpcheck").unwrap_or_else(|e| panic!("spawn fpcheck: {e}"));
    let t_fp = desktop::uptime_ms();
    while desktop::uptime_ms() < t_fp + PATIENCE_MS && syscall::EXITS_OK.load(Relaxed) < ok_fp + 3 {
        next_tick();
    }
    assert_eq!(
        syscall::EXITS_OK.load(Relaxed),
        ok_fp + 3,
        "the floating-point test did not finish (see its output above)"
    );
    // the shell runs a script from the file service: sh-demo + sh + the `hello` program the script
    // runs exit with status 0 (vfsd is killed)
    let ok_sh = syscall::EXITS_OK.load(Relaxed);
    proc::spawn_demo("sh-demo").unwrap_or_else(|e| panic!("spawn sh-demo: {e}"));
    let t_sh = desktop::uptime_ms();
    while desktop::uptime_ms() < t_sh + PATIENCE_MS && syscall::EXITS_OK.load(Relaxed) < ok_sh + 3 {
        next_tick();
    }
    assert_eq!(
        syscall::EXITS_OK.load(Relaxed),
        ok_sh + 3,
        "the shell session did not finish"
    );
    // advisory file locks: lockcheck and the child that waits for a lock exit with status 0 (the
    // child that holds one is killed, and so is vfsd)
    let ok_lock = syscall::EXITS_OK.load(Relaxed);
    proc::spawn_demo("lockcheck").unwrap_or_else(|e| panic!("spawn lockcheck: {e}"));
    let t_lock = desktop::uptime_ms();
    while desktop::uptime_ms() < t_lock + PATIENCE_MS
        && syscall::EXITS_OK.load(Relaxed) < ok_lock + 2
    {
        next_tick();
    }
    assert_eq!(
        syscall::EXITS_OK.load(Relaxed),
        ok_lock + 2,
        "the file lock test did not finish"
    );
    settle();
    login_selftest();
    deskd_selftest::run();
    // only on the boot of the persistence test that may write to the disk
    #[cfg(feature = "dev-accounts")]
    if sys::login_test() && sys::blk_write_test() {
        deskd_selftest::persistence(false);
    }
    settle();
    // headless compositor: renders the wm demo scene into a heap framebuffer and checks its checksum
    let ok_wm = syscall::EXITS_OK.load(Relaxed);
    proc::spawn_demo("wmdemo").unwrap_or_else(|e| panic!("spawn wmdemo: {e}"));
    let t_wm = desktop::uptime_ms();
    while desktop::uptime_ms() < t_wm + PATIENCE_MS && syscall::EXITS_OK.load(Relaxed) < ok_wm + 1 {
        next_tick();
    }
    assert_eq!(
        syscall::EXITS_OK.load(Relaxed),
        ok_wm + 1,
        "wmdemo did not exit with status 0"
    );
    // kill a receiver and a sender (carrying a shared-memory capability) while they are blocked
    for (name, what) in [
        ("blocker-recv", "receiver"),
        ("blocker-send", "sender"),
        ("blocker-console", "console reader"),
    ] {
        let pid = proc::spawn_demo(name).unwrap_or_else(|e| panic!("spawn {name}: {e}"));
        let id = wait_state(name, sched::State::Blocked);
        assert_eq!(id, pid, "wrong thread for {what}");
        assert!(sched::kill(id), "kill refused for blocked {what}");
        wait_gone(id);
    }
    // init supervises crasher (restarted 3 times, then given up), capfill and hello
    // the count is read first: a service can have finished before this thread runs again
    let ok1 = syscall::EXITS_OK.load(Relaxed);
    proc::spawn_demo("init").unwrap_or_else(|e| panic!("spawn init: {e}"));
    let t1 = desktop::uptime_ms();
    // init + capfill + hello exit with status 0
    while desktop::uptime_ms() < t1 + PATIENCE_MS && syscall::EXITS_OK.load(Relaxed) < ok1 + 3 {
        next_tick();
    }
    assert_eq!(
        syscall::EXITS_OK.load(Relaxed),
        ok1 + 3,
        "init did not settle its services"
    );
    assert!(!sched::kill(0), "kmain must not be killable");
    println!("selftest: ipc OK (stress, cap table limits, kill while blocked in recv and send)");
}

fn selftest() {
    use mm::frame;
    let before = frame::free_count();
    let a = frame::alloc().expect("alloc");
    let b = frame::alloc_contig(4).expect("alloc4");
    assert!(a != b && a.is_multiple_of(4096));
    frame::free(a);
    for i in 0..4 {
        frame::free(b + i * 4096);
    }
    assert_eq!(before, frame::free_count());
    let v: alloc::vec::Vec<u64> = (0..1000).collect();
    assert_eq!(v.iter().sum::<u64>(), 499500);
    println!("selftest: frame allocator + heap OK");
}
