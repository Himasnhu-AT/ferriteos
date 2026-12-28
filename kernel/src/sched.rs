//! Kernel threads and the preemptive multi-CPU scheduler (one tick = one time slice).
//!
//! One locked run queue serves all CPUs: `SCHED` guards the thread table, and each CPU, from its
//! timer tick, an IPI or a blocking call, picks the next thread with the class policy of the `smp`
//! crate (killed first, then System > Interactive > Background, aging so nothing starves). Every
//! CPU has a pinned idle thread that runs when nothing else is ready.
//!
//! Context switch saves only callee-saved registers (x19-x30 + sp). Preemption happens inside the
//! timer IRQ handler after the interrupt is acknowledged, so a preempted thread simply resumes
//! inside its own handler and returns through the IRQ exit path (possibly on another CPU).
//!
//! The rules that make this safe on several CPUs (docs/SMP.md has the full audit):
//! - `SCHED` is only taken with IRQs masked, and every other lock is taken *before* it (object lock,
//!   then SCHED); nothing that can block or allocate a lot runs under it except the heap (a leaf lock).
//! - A thread is run by at most one CPU: `on_cpu` is set when a CPU picks it and cleared by
//!   `switch_to` only after the thread's stack pointer is saved. The picker and the reaper skip a
//!   thread with `on_cpu` set, so no CPU resumes a stale stack pointer or frees a stack still in use.
//! - A thread that blocked itself and is woken before it has switched away is still its CPU's
//!   current thread; that CPU's next `schedule()` sees it ready and keeps running it.
use crate::cpu::{self, MAX_CPUS};
use crate::ipc::{Cap, CapTable, Console, Loan, Obj, ObjectCharge};
use crate::mm::{kstack::KStack, mmu, uspace::AddrSpace};
use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use sandbox::quota::{Charge, Count, Meter, Refused};
use smp::policy::{self, Candidate, Class};
use spin::Mutex;

global_asm!(
    r#"
    .section .text
    .global switch_to
switch_to:
    sub     sp, sp, #96
    stp     x19, x20, [sp, #0]
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    stp     x29, x30, [sp, #80]
    mov     x9, sp
    str     x9, [x0]
    // the previous thread's context is saved: release it to the other CPUs (store-release orders the
    // saved sp before the flag); no stack access happens between here and the stack switch
    stlrb   wzr, [x2]
    mov     sp, x1
    ldp     x19, x20, [sp, #0]
    ldp     x21, x22, [sp, #16]
    ldp     x23, x24, [sp, #32]
    ldp     x25, x26, [sp, #48]
    ldp     x27, x28, [sp, #64]
    ldp     x29, x30, [sp, #80]
    add     sp, sp, #96
    ret

    .global thread_trampoline
thread_trampoline:
    msr     daifclr, #2
    mov     x0, x20
    blr     x19
    bl      thread_exit
1:  wfe
    b       1b
"#
);

// FP/SIMD state of a user thread: the 32 vector registers, FPCR and FPSR (528 bytes, see FpState).
// The kernel is soft-float and never uses these registers, so the hardware holds the state of
// the last user thread that ran on the CPU until [schedule] saves it.
global_asm!(
    r#"
    .arch_extension fp
    .arch_extension simd
    .section .text
    .global fp_save
fp_save:
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    stp     q4, q5, [x0, #64]
    stp     q6, q7, [x0, #96]
    stp     q8, q9, [x0, #128]
    stp     q10, q11, [x0, #160]
    stp     q12, q13, [x0, #192]
    stp     q14, q15, [x0, #224]
    stp     q16, q17, [x0, #256]
    stp     q18, q19, [x0, #288]
    stp     q20, q21, [x0, #320]
    stp     q22, q23, [x0, #352]
    stp     q24, q25, [x0, #384]
    stp     q26, q27, [x0, #416]
    stp     q28, q29, [x0, #448]
    stp     q30, q31, [x0, #480]
    mrs     x1, fpcr
    mrs     x2, fpsr
    add     x0, x0, #512
    stp     x1, x2, [x0]
    ret

    .global fp_restore
fp_restore:
    ldp     q0, q1, [x0, #0]
    ldp     q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]
    ldp     q6, q7, [x0, #96]
    ldp     q8, q9, [x0, #128]
    ldp     q10, q11, [x0, #160]
    ldp     q12, q13, [x0, #192]
    ldp     q14, q15, [x0, #224]
    ldp     q16, q17, [x0, #256]
    ldp     q18, q19, [x0, #288]
    ldp     q20, q21, [x0, #320]
    ldp     q22, q23, [x0, #352]
    ldp     q24, q25, [x0, #384]
    ldp     q26, q27, [x0, #416]
    ldp     q28, q29, [x0, #448]
    ldp     q30, q31, [x0, #480]
    add     x0, x0, #512
    ldp     x1, x2, [x0]
    msr     fpcr, x1
    msr     fpsr, x2
    ret
"#
);

/// The FP/SIMD registers of a user thread, saved when it is switched out and restored when it is
/// switched in. A new thread has all of them zero, so nothing of a previous program is visible.
#[repr(C, align(16))]
#[derive(Clone)]
pub struct FpState {
    v: [u128; 32],
    fpcr: u64,
    fpsr: u64,
}

impl FpState {
    pub const ZERO: FpState = FpState {
        v: [0; 32],
        fpcr: 0,
        fpsr: 0,
    };
}

const _: () = assert!(core::mem::size_of::<FpState>() == 528);

/// The whole user-mode state a thread starts with when it is the copy of another one (a forked
/// process): the registers as they were at the system call, with the result 0 in x0.
#[repr(C)]
pub struct UserCtx {
    pub x: [u64; 31],
    pub elr: u64,
    pub spsr: u64,
    pub sp_el0: u64,
    pub tpidr_el0: u64,
    pub fp: FpState,
}

/// Saves the live FP/SIMD registers of the calling user thread (the kernel never changes them, so
/// they are the ones the thread had at its last system call or interrupt).
pub fn fp_capture(into: &mut FpState) {
    // SAFETY: into is a valid, aligned FpState; FP is enabled at EL1.
    unsafe { fp_save(into) };
}

/// Loads FP/SIMD registers into the CPU for the calling user thread.
pub fn fp_load(from: &FpState) {
    // SAFETY: from is a valid, aligned FpState; FP is enabled at EL1.
    unsafe { fp_restore(from) };
}

unsafe extern "C" {
    fn switch_to(prev_sp_slot: *mut usize, next_sp: usize, prev_on_cpu: *const AtomicBool);
    fn thread_trampoline();
    fn fp_save(into: *mut FpState);
    fn fp_restore(from: *const FpState);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Ready,
    Running,
    Sleeping(u64),
    /// Waiting for an IPC partner; only wake()/deliver() make it runnable again.
    Blocked,
    Dead,
}

pub struct Thread {
    pub id: u32,
    pub name: String,
    pub state: State,
    pub ticks: u64,
    sp: usize,
    _stack: Option<KStack>,
    /// Address space of a user process (None for kernel threads). It has a lock of its own, taken
    /// only by the process itself, so copies to and from user memory do not hold `SCHED`.
    pub space: Option<Arc<Mutex<AddrSpace>>>,
    ttbr: usize,
    sp_el0: u64,
    /// The thread's TPIDR_EL0, which EL0 can read and write: it must not carry over to another process.
    tpidr_el0: u64,
    /// FP/SIMD registers while the thread is not running (user threads only).
    fp: FpState,
    /// The process this thread belongs to: its own id for a process, the first thread's id for the
    /// others (see [Origin::Thread]).
    pub tgid: u32,
    /// A thread that was started by another thread of the same process: it shares the address space,
    /// job and limits, ends alone (see [thread_exit]) and is not a process of its own to ps, kill or wait.
    pub is_thread: bool,
    /// Registers to start with instead of an entry point (a forked process).
    pub ctx: Option<Box<UserCtx>>,
    /// Address that gets a 0 (and a futex wake) when this thread ends, for the thread that joins it.
    pub clear_tid: u64,
    /// Signals this thread is to run and has not yet (bit n = signal n). One is given to a thread when
    /// it is sent; one that no thread could take stays with the first, for whoever unblocks it.
    pub sig_pending: u64,
    /// Signals sent to this very thread: unlike the ones above, no other thread runs them.
    sig_direct: u64,
    /// Those of both that had no handler when they were sent and end the process.
    sig_fatal: u64,
    /// A service owes this thread the answer to its request (see [owed_an_answer]).
    owed: bool,
    /// The signals this thread blocks.
    pub sig_blocked: u64,
    /// The alternate signal stack of this thread: (lowest address, size), (0, 0) = none.
    pub sig_stack: (u64, u64),
    /// The exit status the whole process ends with, set when one of its other threads ends it.
    group_code: Option<u64>,
    pub user_entry: usize,
    pub user_sp: usize,
    /// Address and length of the argument block passed in x0/x1 at entry (0, 0 = none).
    pub user_args: (usize, usize),
    pub kstack_top: usize,
    pub caps: CapTable,
    /// A confined process (the utilities, and everything they start) has no ambient authority over
    /// the console; it works only through the capabilities it was given.
    pub confined: bool,
    /// A utility started by an unconfined process (a shell) acts for that process: it may kill the
    /// shell's other children. Not inherited, unlike `confined`.
    acts_for_parent: bool,
    /// The system calls the process may make (see [sandbox::filter]), and the ones what it starts
    /// from now on may make, which are never more. Both only narrow.
    pub filter: u128,
    pub child_filter: u128,
    /// Set by kill(): a user thread exits at its next kernel exit boundary (syscall return or IRQ
    /// return), after its kernel stack has unwound so every Arc and lock it held was released.
    pub killed: bool,
    /// Tick at which a Blocked thread is woken even if nobody woke it (IPC and wait timeouts).
    pub deadline: Option<u64>,
    /// Process that spawned this one (it can collect the exit status with wait()).
    pub parent: Option<u32>,
    /// The process group and the session of the process, named by the ids of the processes that
    /// started them (see [jobctl]); like the next three, valid in the record of the first thread.
    group: u32,
    session: u32,
    /// Whether the process is stopped. Its threads then wait in [hold_while_stopped], each on its way
    /// back to user mode; a thread in a system call finishes that first.
    control: jobctl::Control,
    /// The process runs a program of its own (it was spawned, or called exec): its parent cannot
    /// change its group any more.
    execed: bool,
    /// The group of the children it spawns.
    child_group: jobctl::ChildGroup,
    pub exit_code: u64,
    pub mailbox: Option<crate::ipc::Msg>,
    /// A client that a send of this thread without a wait had missed has come to receive since.
    pub nudged: bool,
    /// Endpoints this thread has received on; they learn of its exit (see [crate::ipc]).
    pub serving: Vec<alloc::sync::Weak<crate::ipc::Ep>>,
    /// Class, uid and spawn depth, fixed when the process is created (see the sandbox crate).
    pub ident: sandbox::Identity,
    /// Id of the process that started this job (a system process starts one per unprivileged child);
    /// system processes and kernel threads are their own job.
    pub job: u32,
    /// The system process that started the job's first process; it may end the job ([kill_job]).
    job_owner: Option<u32>,
    /// May create sockets and use the resolver and the interface queries. Inherited by children
    /// (unless the spawner withholds it) and clearable, never regained: a ratchet.
    pub net_ok: bool,
    /// True from the moment a CPU picks this thread until that CPU has saved its context in
    /// `switch_to`; written without the lock by `switch_to`, hence atomic.
    on_cpu: AtomicBool,
    /// CPU the thread runs on while its state is Running.
    cpu: usize,
    /// Tick at which the thread last became ready (round-robin order and aging).
    ready_since: u64,
    /// Class from the process's privilege class; the class it runs in is `class()`.
    base_class: Class,
    /// Whole time slices used in a row without blocking (demotes CPU hogs, see smp::policy).
    full_slices: u32,
    /// The CPU this thread is the idle thread of (runs only there, only when nothing else is ready).
    idle_of: Option<usize>,
    /// The thread is inside [preempt_point]: interrupts may preempt it in the kernel.
    preemptible: bool,
    /// The job's page meter: shared by every process of an unprivileged job, one per system process, and
    /// one for all threads that belong to no process.
    pub meter: Arc<Meter>,
    /// This process's own share of the messages its job may send (see [may_send]).
    sends: sandbox::rate::Bucket,
    /// The endpoints, pipes and loans the process has made that still exist; its threads share the count.
    objects: Arc<Count>,
    /// The loans of the capabilities the thread's system call works with ([held]): when one is taken
    /// back, a wait with it ends. A call waits with three at most: both endpoints of a [SYS_CALL] and what
    /// it hands over.
    ///
    /// [SYS_CALL]: crate::syscall::SYS_CALL
    using: [Option<Arc<Loan>>; 3],
    /// This process's image and stack, charged to the meter until the thread is reaped.
    pub _image: Option<Charge<Arc<Meter>>>,
}

impl Thread {
    /// A thread record with every field at its neutral value; callers set what differs.
    fn new(
        id: u32,
        name: String,
        state: State,
        ident: sandbox::Identity,
        job: u32,
        meter: Arc<Meter>,
    ) -> Thread {
        Thread {
            id,
            name,
            state,
            ticks: 0,
            sp: 0,
            _stack: None,
            space: None,
            ttbr: mmu::empty_root(),
            sp_el0: 0,
            tpidr_el0: 0,
            fp: FpState::ZERO,
            tgid: id,
            is_thread: false,
            ctx: None,
            clear_tid: 0,
            sig_pending: 0,
            sig_direct: 0,
            sig_fatal: 0,
            owed: false,
            sig_blocked: 0,
            sig_stack: (0, 0),
            group_code: None,
            user_entry: 0,
            user_sp: 0,
            user_args: (0, 0),
            kstack_top: 0,
            caps: CapTable::default(),
            confined: false,
            acts_for_parent: false,
            filter: sandbox::filter::ALL,
            child_filter: sandbox::filter::ALL,
            killed: false,
            deadline: None,
            parent: None,
            group: id,
            session: id,
            control: jobctl::Control::default(),
            execed: true,
            child_group: jobctl::ChildGroup::Parents,
            exit_code: 0,
            mailbox: None,
            nudged: false,
            serving: Vec::new(),
            ident,
            job,
            job_owner: None,
            net_ok: false,
            meter,
            sends: sandbox::quota::process_sends(),
            objects: Arc::new(sandbox::quota::process_objects(ident.class)),
            using: [const { None }; 3],
            _image: None,
            on_cpu: AtomicBool::new(false),
            cpu: 0,
            ready_since: 0,
            base_class: Class::of_privilege(ident.class),
            full_slices: 0,
            idle_of: None,
            preemptible: false,
        }
    }

    /// The class the thread competes in now.
    fn class(&self) -> Class {
        self.base_class.effective(self.full_slices)
    }

    /// False for a user thread that has been killed: it must not go to sleep or block, because the
    /// kill that would have woken it has already happened. Call under `SCHED`, in the same hold that
    /// sets the waiting state.
    fn may_wait(&mut self) -> bool {
        #[cfg(feature = "selftest")]
        if KILL_BEFORE_WAIT.load(Ordering::Relaxed) && self.name == KILL_RACE_NAME {
            // boot self-test: a kill from another CPU that lands at the worst moment
            self.killed = true;
        }
        !(self.killed && self.space.is_some())
    }

    /// Makes a thread that waited (blocked, slept, or is new) ready; it starts a fresh slice count.
    fn wake_up(&mut self, now: u64) {
        self.state = State::Ready;
        self.ready_since = now;
        self.full_slices = 0;
    }
}

/// Armed by the boot self-test: a process named [KILL_RACE_NAME] is marked killed right before it
/// would start waiting.
#[cfg(feature = "selftest")]
pub static KILL_BEFORE_WAIT: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "selftest")]
pub const KILL_RACE_NAME: &str = "kill-race";

/// `Sched::cur` entry of a CPU that has not registered yet.
const NO_THREAD: usize = usize::MAX;

struct Sched {
    // boxed so each thread's saved-sp slot keeps a stable address across Vec growth
    #[allow(clippy::vec_box)]
    threads: Vec<Box<Thread>>,
    /// Index in `threads` of the thread each CPU is running (or NO_THREAD before the CPU registered).
    cur: [usize; MAX_CPUS],
    next_id: u32,
    ready: bool,
    /// Exit statuses of finished children that their parent has not collected yet.
    exits: Vec<ExitRec>,
}

struct ExitRec {
    parent: u32,
    child: u32,
    /// The group and the session it was in: the group is there until the parent has waited.
    group: u32,
    session: u32,
    code: u64,
}

/// Exit codes the kernel reports for processes it ended itself.
pub const EXIT_KILLED: u64 = 137;
pub const EXIT_FAULT: u64 = 139;

impl Sched {
    /// Index of the thread the calling CPU runs. IRQs must be masked (the thread cannot move).
    fn current(&self) -> usize {
        self.cur[cpu::cpu_id()]
    }

    /// The meter that all threads without a process share: that of the first one, which never ends. A
    /// meter each would be of no use, and the 1000 records that a schedule() can have to walk would lie on
    /// more pages for it.
    fn kernel_meter(&self) -> Arc<Meter> {
        self.threads[0].meter.clone()
    }
}

static SCHED: Mutex<Sched> = Mutex::new(Sched {
    threads: Vec::new(),
    cur: [NO_THREAD; MAX_CPUS],
    next_id: 1,
    ready: false,
    exits: Vec::new(),
});

/// CPU i is running its idle thread (nothing ready for it). Written under `SCHED`, read without: a
/// stale value only costs one needless or one missed IPI (the tick covers the latter).
static IDLE: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
/// Timer ticks CPU i spent running something other than its idle thread.
static BUSY_TICKS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

#[cfg(feature = "selftest")]
/// Timer ticks CPU `cpu` spent running real threads (not idle).
pub fn busy_ticks(cpu: usize) -> u64 {
    BUSY_TICKS[cpu].load(Ordering::Relaxed)
}

/// Upper bound on live threads so a spawn loop cannot exhaust kernel memory. Each one has a
/// kernel stack slot (see [crate::mm::kstack]), which is the real limit: 1024 slots of 68 KiB are
/// 68 MiB of the boot RAM.
pub const MAX_THREADS: usize = 1024;

extern "C" fn idle_main(_: usize) {
    loop {
        crate::irq::wait();
    }
}

/// Masks IRQs and returns the previous DAIF value.
pub fn irq_save() -> u64 {
    let d: u64;
    // SAFETY: reads DAIF and sets the IRQ mask bit; no memory is touched.
    unsafe { asm!("mrs {}, daif", "msr daifset, #2", out(reg) d, options(nomem, nostack)) };
    d
}

/// Restores a DAIF value saved by [irq_save].
pub fn irq_restore(d: u64) {
    // SAFETY: writes DAIF back to a value it previously held.
    unsafe { asm!("msr daif, {}", in(reg) d, options(nomem, nostack)) };
}

/// Runs f with IRQs masked (so it cannot be preempted while holding scheduler or heap locks).
pub fn without_irq<R>(f: impl FnOnce() -> R) -> R {
    let d = irq_save();
    let r = f();
    irq_restore(d);
    r
}

/// Turns the boot flow into thread 0 ("kmain") on CPU 0 and starts CPU 0's idle thread.
pub fn init() {
    without_irq(|| {
        let mut s = SCHED.lock();
        let mut t = Thread::new(
            0,
            "kmain".into(),
            State::Running,
            sandbox::Identity::KERNEL,
            0,
            Arc::new(Meter::of(sandbox::Class::System)),
        );
        t.on_cpu = AtomicBool::new(true);
        s.threads.push(Box::new(t));
        s.cur[0] = 0;
        s.ready = true;
    });
    let idle = spawn("idle", idle_main, 0).expect("spawn idle");
    without_irq(|| {
        let mut s = SCHED.lock();
        let t = s
            .threads
            .iter_mut()
            .find(|t| t.id == idle)
            .expect("the idle thread was just created");
        t.idle_of = Some(0);
    });
}

/// Turns the calling secondary CPU's boot context into its idle thread and makes it a scheduling
/// target. Called once per CPU, on that CPU, with IRQs masked, before the CPU takes interrupts.
pub fn register_cpu(cpu: usize) {
    assert_eq!(cpu, cpu::cpu_id(), "register_cpu for another CPU");
    without_irq(|| {
        let mut s = SCHED.lock();
        assert!(s.ready, "register_cpu before sched::init");
        assert_eq!(s.cur[cpu], NO_THREAD, "CPU {cpu} registered twice");
        assert!(
            s.threads.len() < MAX_THREADS,
            "no thread slot for the idle thread of CPU {cpu}"
        );
        let id = s.next_id;
        s.next_id += 1;
        let mut t = Thread::new(
            id,
            alloc::format!("idle{cpu}"),
            State::Running,
            sandbox::Identity::KERNEL,
            id,
            s.kernel_meter(),
        );
        t.on_cpu = AtomicBool::new(true);
        t.cpu = cpu;
        t.idle_of = Some(cpu);
        s.threads.push(Box::new(t));
        let i = s.threads.len() - 1;
        s.cur[cpu] = i;
        IDLE[cpu].store(true, Ordering::Relaxed);
    });
}

/// Who asks for a new process.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Origin {
    /// The kernel itself (boot code, self-tests): the child is a system process.
    Kernel,
    /// The calling process, through SYS_SPAWN: the sandbox policy decides class, uid and limits.
    Process,
    /// The calling process, through SYS_SPAWN_USER: like [Origin::Process], but the child runs as
    /// this uid. Only a system process is allowed to ask (the sandbox policy checks).
    ProcessAs(u32),
    /// The calling process, through SYS_THREAD: another thread of the same process. It shares the
    /// address space and has the identity, job, limits and filter of the process; nothing is checked
    /// by the spawn policy but the limits on threads and on the size of the job.
    Thread,
}

/// Why a process could not be created.
#[derive(Debug, PartialEq, Eq)]
pub enum SpawnFail {
    /// MAX_THREADS threads exist.
    Full,
    /// No frame for the kernel stack.
    NoMemory,
    /// The sandbox policy refused the spawn.
    Denied(sandbox::Deny),
    /// The job's page quota (or the free-frame reserve) refused the process image.
    Quota(Refused),
    /// The spawning process has been killed; it must not leave a child behind.
    Killed,
    /// It may not join its children to the group it chose any more ([set_child_group]).
    NoGroup,
}

/// Bytes of its name a process keeps.
const KEPT_NAME: usize = 128;

/// What the table keeps of the name a process is started under. Only the path of a program from a
/// file can be longer than this (names of embedded programs are short and have no `/`), and it is
/// kept for messages and process lists only.
fn kept_name(name: &str) -> String {
    let mut end = name.len().min(KEPT_NAME);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    name[..end].into()
}

/// Creates a kernel thread running entry(arg). Returns its id.
/// Fails when MAX_THREADS threads exist.
pub fn spawn(name: &str, entry: extern "C" fn(usize), arg: usize) -> Option<u32> {
    spawn_inner(
        name,
        entry,
        arg,
        None,
        UserInit::default(),
        Vec::new(),
        Origin::Kernel,
    )
    .ok()
}

/// Creates a user process: a kernel thread that switches to the address space and drops to EL0.
pub fn spawn_user(
    name: &str,
    space: Box<AddrSpace>,
    init: UserInit,
    caps: Vec<Cap>,
    origin: Origin,
) -> Result<u32, SpawnFail> {
    spawn_inner(
        name,
        crate::proc::user_main,
        0,
        Some(space),
        init,
        caps,
        origin,
    )
}

/// Creates another thread of the calling process, running in its address space (see [Origin::Thread]).
/// `init` names the entry point, the stack and the argument; `init.share` is the space.
pub fn spawn_thread(name: &str, init: UserInit) -> Result<u32, SpawnFail> {
    spawn_inner(
        name,
        crate::proc::user_main,
        0,
        None,
        init,
        Vec::new(),
        Origin::Thread,
    )
}

/// Where and how a user process starts.
#[derive(Default)]
pub struct UserInit {
    pub entry: usize,
    pub sp: usize,
    /// Address and length of the argument block (0, 0 = none).
    pub args: (usize, usize),
    /// Confined processes (the utilities) have no ambient console and, when a shell started them, act
    /// for that shell (see [kill_child]).
    pub confined: bool,
    /// May the process use the network (socket syscalls)? A deliberate decision at every spawn site:
    /// the default (false) is no network; see `proc::spawn_elf`.
    pub net_ok: bool,
    /// Pages of the image and stack, charged to the job's meter; 0 for kernel threads.
    pub image_pages: usize,
    /// Registers to start with instead of the entry point and stack (a forked process).
    pub ctx: Option<Box<UserCtx>>,
    /// An address space to run in that already exists ([Origin::Thread]).
    pub share: Option<Arc<Mutex<AddrSpace>>>,
    /// Address that is cleared when the thread ends.
    pub clear_tid: u64,
    /// The capability table to start with, handle for handle (a forked process); else `caps` are
    /// inserted in order.
    pub table: Option<CapTable>,
}

/// Most processes that are not system processes at once. The heap's reserve (see [crate::mm::heap])
/// is sized for this many: each has a capability table, and what that names lives in the heap. Their
/// threads are limited by the thread table and [sandbox::MAX_JOB_THREADS].
pub const MAX_UNPRIVILEGED: usize = 128;

/// Endpoints an unprivileged thread can be registered with as a receiver (it stays registered until it
/// ends or the endpoint is gone).
const MAX_SERVING: usize = 256;

/// How many live user processes are not system processes.
fn unprivileged_live(s: &Sched) -> usize {
    s.threads
        .iter()
        .filter(|t| {
            t.space.is_some()
                && !t.is_thread
                && t.ident.class != sandbox::Class::System
                && t.state != State::Dead
        })
        .count()
}

/// How many live unprivileged processes run as `uid`, or with `threads` how many threads and processes.
fn live_of_user(s: &Sched, uid: u32, threads: bool) -> usize {
    s.threads
        .iter()
        .filter(|t| {
            t.ident.uid == uid
                && t.ident.class != sandbox::Class::System
                && (threads || !t.is_thread)
                && t.state != State::Dead
        })
        .count()
}

/// Whether the calling process may have a child `name` as things are: the thread table has room,
/// the process has not been killed and the sandbox policy agrees. Returns the child's identity.
fn admit(s: &Sched, name: &str, origin: Origin) -> Result<sandbox::Identity, SpawnFail> {
    if s.threads.len() >= MAX_THREADS {
        return Err(SpawnFail::Full);
    }
    if s.threads[s.current()].killed {
        return Err(SpawnFail::Killed);
    }
    let p = &s.threads[leader_of(s, s.current())];
    if p.ident.class != sandbox::Class::System && unprivileged_live(s) >= MAX_UNPRIVILEGED {
        return Err(SpawnFail::Full);
    }
    let load = sandbox::Load {
        total: s.threads.len(),
        max_total: MAX_THREADS,
        // the job's limit is on processes; threads have one of their own
        job_live: s
            .threads
            .iter()
            .filter(|t| t.job == p.job && !t.is_thread && t.state != State::Dead)
            .count(),
        user_live: match origin {
            Origin::ProcessAs(uid) => live_of_user(s, uid, false),
            _ => live_of_user(s, p.ident.uid, false),
        },
    };
    match origin {
        Origin::ProcessAs(uid) => sandbox::spawn_check_as(&p.ident, name, &load, uid),
        _ => sandbox::spawn_check(&p.ident, name, &load),
    }
    .map_err(SpawnFail::Denied)
}

/// Refuses a spawn that the policy would refuse as things are now, for callers that have expensive
/// work to do before they can create the child. Nothing is reserved: [spawn_user] decides again,
/// under the lock the child is created under.
pub fn spawn_precheck(name: &str, origin: Origin) -> Result<(), SpawnFail> {
    if origin == Origin::Kernel {
        return Ok(());
    }
    without_irq(|| admit(&SCHED.lock(), name, origin).map(|_| ()))
}

/// Creates the thread record, and so is where everything a child gets from its parent is decided or
/// applied. The inheritance rules, all of them (kernel-started processes and threads have no parent:
/// they are system processes, in a job of their own and unfiltered):
///
/// - **uid**: the parent's. Only a system process can give a child another one
///   ([Origin::ProcessAs]), and never to a system program ([sandbox::spawn_check_as]).
/// - **class**: a system program started by a system process is `System`; nothing else starts one.
///   Any other child has the parent's class, capped at `Session` ([sandbox::spawn_check]).
/// - **confinement**: a child is confined if it is a utility ([UserInit::confined]) or its parent is
///   confined. Acting for the parent (`acts_for_parent`, see [kill_child]) is not inherited: only a
///   utility whose parent is unconfined does.
/// - **network access**: what the spawn site passes as [UserInit::net_ok]. For a process's child
///   that is decided by `syscall::child_net_ok`: only if the parent has it, is not confined, did not
///   withhold it, and the program is not a utility.
/// - **syscall filter**: the parent's `child_filter` (never more than the parent's own filter),
///   intersected with [sandbox::filter::for_utility] for a utility. It is both the child's filter and
///   what the child leaves to its own children.
/// - **job**: a system process's child heads a new job, which that system process owns and may end
///   ([kill_job]). Any other child is in its parent's job, with the same owner. The job's page meter
///   goes with it, except that a system program always gets a meter of its own.
/// - **group and session**: the parent's, or for a spawned child the group the parent chose
///   ([set_child_group]). The first process of a job starts a session: none spans two jobs, so what
///   job control allows inside a session never reaches another sign-in.
/// - **capabilities**: none implicitly but console output. The child's table holds exactly `caps`, in order: for a
///   process's child, the ones the parent named in the call, each of which needed the grant right
///   and was narrowed to the mask given.
/// - **console input**: not a property of a process but a capability, so the previous rule covers
///   it. The kernel creates it only for a few programs it starts itself (`proc::kernel_caps`).
/// - **console output**: a capability as well, which the kernel gives the programs it starts. A child
///   has it if the parent named it in the call, or else if the parent holds it with the grant right
///   and did not choose a uid for the child ([sandbox::inherits_console]). A confined process never
///   has it in this sense: it can only be given it as a stream.
///
/// A forked child is a copy, not something its parent hands anything to: it starts with the whole table
/// of its parent ([UserInit::table]), the capabilities without the grant right and console output
/// included. It runs the same program under the same uid, limits and filter for children. A thread uses
/// the table of its process, and exec keeps it ([replace_image]).
///
/// What a process may do with what it got is checked per system call: [sandbox::authority].
fn spawn_inner(
    name: &str,
    entry: extern "C" fn(usize),
    arg: usize,
    space: Option<Box<AddrSpace>>,
    user: UserInit,
    caps: Vec<Cap>,
    origin: Origin,
) -> Result<u32, SpawnFail> {
    let UserInit {
        entry: user_entry,
        sp: user_sp,
        args: user_args,
        confined,
        net_ok,
        image_pages,
        ctx,
        share,
        clear_tid,
        table,
    } = user;
    // read before the scheduler lock: a slightly stale count only makes the reserve check conservative
    // or lets one spawn past it; the job limit is exact
    let free_frames = crate::mm::frame::free_count();
    // guard-paged slot; released when the thread is reaped
    let Some(stack) = KStack::alloc() else {
        drop(caps);
        return Err(SpawnFail::NoMemory);
    };
    let top = stack.top();
    let fresh_space = space.is_some();
    let root = match (&space, &share) {
        (Some(s), _) => Some(s.root()),
        (None, Some(a)) => Some(a.lock().root()),
        _ => None,
    };
    let space = match (space, share) {
        (Some(s), _) => Some(Arc::new(Mutex::new(*s))),
        (None, shared) => shared,
    };
    let sp = top - 96;
    // SAFETY: sp..sp+96 lies inside the freshly allocated, 16-byte aligned stack; the frame layout
    // matches what switch_to pops (x19=entry, x20=arg, x29=0, x30=trampoline).
    unsafe {
        let f = sp as *mut usize;
        f.write(entry as usize);
        f.add(1).write(arg);
        f.add(10).write(0);
        f.add(11).write(thread_trampoline as *const () as usize);
    }
    without_irq(|| {
        let mut s = SCHED.lock();
        if s.threads.len() >= MAX_THREADS {
            // the stack and address space drop here; the capabilities go back to the caller, who drops
            // them outside the lock (see [crate::pipe])
            return Err((SpawnFail::Full, caps));
        }
        let id = s.next_id;
        let (ident, job, parent, meter, job_owner, parent_confined, filter) = match origin {
            Origin::Kernel => (
                sandbox::Identity::KERNEL,
                id,
                None,
                if space.is_some() {
                    Arc::new(Meter::of(sandbox::Class::System))
                } else {
                    s.kernel_meter()
                },
                None,
                false,
                sandbox::filter::ALL,
            ),
            Origin::Thread => {
                if s.threads[s.current()].killed {
                    return Err((SpawnFail::Killed, caps));
                }
                let p = &s.threads[leader_of(&s, s.current())];
                let system = p.ident.class == sandbox::Class::System;
                // the same limits as for a process: the table (less the system's reserve) and the job
                if s.threads.len() >= MAX_THREADS - if system { 0 } else { sandbox::SYSTEM_RESERVE }
                {
                    return Err((SpawnFail::Full, caps));
                }
                let job_live = s
                    .threads
                    .iter()
                    .filter(|t| t.job == p.job && t.state != State::Dead)
                    .count();
                if !system && job_live >= sandbox::MAX_JOB_THREADS {
                    return Err((SpawnFail::Denied(sandbox::Deny::JobFull), caps));
                }
                if !system
                    && p.ident.uid != 0
                    && live_of_user(&s, p.ident.uid, true) >= sandbox::MAX_USER_THREADS
                {
                    return Err((SpawnFail::Denied(sandbox::Deny::UserFull), caps));
                }
                (
                    p.ident,
                    p.job,
                    None,
                    p.meter.clone(),
                    p.job_owner,
                    p.confined,
                    p.filter,
                )
            }
            Origin::Process | Origin::ProcessAs(_) => {
                // checked under the lock kill() and kill_job() take: nothing is started behind them
                let ident = match admit(&s, name, origin) {
                    Ok(i) => i,
                    Err(why) => return Err((why, caps)),
                };
                let p = &s.threads[leader_of(&s, s.current())];
                // a system program has a meter of its own; a system process starts a fresh unprivileged
                // job (a new meter) for each unprivileged child; the rest of the job shares one meter
                let meter = if ident.class == sandbox::Class::System
                    || p.ident.class == sandbox::Class::System
                {
                    Arc::new(Meter::of(ident.class))
                } else {
                    p.meter.clone()
                };
                // a system process starts a fresh job for each unprivileged child; an unprivileged
                // process's children stay in its job
                let (job, job_owner) = if p.ident.class == sandbox::Class::System {
                    (id, Some(p.id))
                } else {
                    (p.job, p.job_owner)
                };
                // the child's system calls: what the parent leaves its children, less for a utility
                let filter = if utilspec::is_utility(name) {
                    p.child_filter & sandbox::filter::for_utility(name)
                } else {
                    p.child_filter
                };
                (ident, job, Some(p.id), meter, job_owner, p.confined, filter)
            }
        };
        // a forked process runs its parent's program until it calls exec
        let forked = ctx.is_some();
        let (group, session) = if job == id {
            (id, id)
        } else {
            let p = &s.threads[leader_of(&s, s.current())];
            let group = if forked || matches!(origin, Origin::Thread) {
                p.group
            } else {
                // looked at again: the group may be gone since it was chosen, and its first process may
                // have started a session under the same number
                if let jobctl::ChildGroup::Join(group) = p.child_group
                    && !may_start_in(&s, &place(p), group)
                {
                    return Err((SpawnFail::NoGroup, caps));
                }
                p.child_group.of(id, p.group)
            };
            (group, p.session)
        };
        let image = if image_pages == 0 {
            None
        } else {
            match Charge::new(
                meter.clone(),
                image_pages,
                free_frames,
                ident.class != sandbox::Class::System,
            ) {
                Ok(c) => Some(c),
                Err(r) => return Err((SpawnFail::Quota(r), caps)),
            }
        };
        s.next_id += 1;
        let mut t = Thread::new(id, kept_name(name), State::Ready, ident, job, meter.clone());
        t.ready_since = crate::irq::ticks();
        t.sp = sp;
        t._stack = Some(stack);
        t.ttbr = root.unwrap_or_else(mmu::empty_root);
        if let Some(sp) = space.as_ref().filter(|_| fresh_space) {
            // pages the process maps later are charged to its job like its image
            sp.lock()
                .set_meter(meter.clone(), t.ident.class != sandbox::Class::System);
        }
        t.space = space;
        t.user_entry = user_entry;
        t.user_sp = user_sp;
        t.user_args = user_args;
        t.ctx = ctx;
        t.clear_tid = clear_tid;
        t.kstack_top = top;
        // what is confined writes to the streams it was given and nowhere else
        let stdout = match origin {
            _ if confined || parent_confined => None,
            Origin::Kernel => Some(Cap::console_output()),
            // looked up in the table of the process, like every other capability
            Origin::Thread => None,
            Origin::Process | Origin::ProcessAs(_) => caps
                .iter()
                .find(|c| matches!(c.obj, Obj::Console(Console::Out)))
                .or_else(|| {
                    let parent = &s.threads[leader_of(&s, s.current())];
                    let held = parent
                        .caps
                        .console_output(crate::ipc::R_SEND | crate::ipc::R_GRANT);
                    let chosen_uid = matches!(origin, Origin::ProcessAs(_));
                    held.filter(|_| sandbox::inherits_console(chosen_uid))
                })
                .cloned(),
        };
        t.caps = table.unwrap_or_else(|| {
            let mut c = CapTable::default();
            c.set_console_output(stdout);
            for cap in caps {
                // the callers check that they fit (at most 8, the table holds 64)
                assert!(c.give(cap).is_ok(), "spawn: capability table too small");
            }
            c
        });
        // whatever was taken back on its way here: its handle is the child's, but dead
        let dead: Vec<Cap> = core::iter::from_fn(|| t.caps.take_dead()).collect();
        // confinement is inherited: what a confined process starts is confined too
        t.confined = confined || parent_confined;
        t.acts_for_parent = confined && !parent_confined && parent.is_some();
        t.filter = filter;
        t.child_filter = filter;
        t.job_owner = job_owner;
        t.parent = parent;
        t.group = group;
        t.session = session;
        t.execed = !forked;
        t.net_ok = net_ok;
        t._image = image;
        // a new thread or forked process starts with the signal mask of the thread that made it
        if origin == Origin::Thread || t.ctx.is_some() {
            t.sig_blocked = s.threads[s.current()].sig_blocked;
        }
        if origin == Origin::Thread {
            t.objects = s.threads[leader_of(&s, s.current())].objects.clone();
            t.tgid = s.threads[s.current()].tgid;
            t.is_thread = true;
        }
        s.threads.push(Box::new(t));
        Ok((id, dead))
    })
    // an Err holds the capabilities: dropped here, outside the scheduler lock
    .map_err(|(why, caps)| {
        drop(caps);
        why
    })
    .map(|(id, dead)| {
        drop(dead);
        kick_idle();
        id
    })
}

/// Asks one idle CPU to run the scheduler: something just became ready. A CPU that is not idle
/// notices on its next tick or reschedule, so this only cuts the latency for an idle one.
fn kick_idle() {
    let me = cpu::cpu_id();
    for (k, idle) in IDLE.iter().enumerate().take(cpu::configured()) {
        if k != me && cpu::is_online(k) && idle.load(Ordering::Relaxed) {
            crate::irq::send_ipi(k);
            return;
        }
    }
}

/// Picks the next runnable thread for this CPU and switches to it. Must be called with IRQs masked.
fn schedule() {
    let (prev_slot, next_sp, prev_flag) = {
        let mut s = SCHED.lock();
        assert!(s.ready, "scheduler invoked before sched::init");
        let cpu = cpu::cpu_id();
        let now = crate::irq::ticks();
        for t in s.threads.iter_mut() {
            match t.state {
                State::Sleeping(until) if until <= now => t.wake_up(now),
                State::Blocked if t.deadline.is_some_and(|d| d <= now) => t.wake_up(now),
                _ => {}
            }
        }
        // Reap finished threads. Never one that is still on a CPU (it may be running its exit path, or
        // its CPU has not finished saving its context): its stack is in use until `on_cpu` clears.
        let mut i = 0;
        while i < s.threads.len() {
            if s.threads[i].state == State::Dead
                && !s.threads[i].on_cpu.load(Ordering::Acquire)
                && !s.cur.contains(&i)
            {
                s.threads.remove(i);
                for c in s.cur.iter_mut() {
                    if *c != NO_THREAD && *c > i {
                        *c -= 1;
                    }
                }
            } else {
                i += 1;
            }
        }
        let cur = s.cur[cpu];
        // The class policy chooses among the ready threads that no other CPU holds, and this CPU's
        // own current thread (which competes as if it had just become ready, so threads that have
        // waited go first within a class). A killed thread goes first: it only has to unwind and
        // exit, which frees its memory, so a kill takes effect within a tick per victim however many
        // other threads are runnable. Idle threads never compete; this CPU's idle thread is the
        // last resort.
        let candidates = s.threads.iter().enumerate().filter_map(|(i, t)| {
            let runnable = match t.state {
                State::Ready => i == cur || !t.on_cpu.load(Ordering::Acquire),
                State::Running => i == cur,
                _ => false,
            };
            (runnable && t.idle_of.is_none()).then_some((
                i,
                Candidate {
                    killed: t.killed,
                    class: t.class(),
                    ready_since: if t.state == State::Running {
                        now
                    } else {
                        t.ready_since
                    },
                },
            ))
        });
        let next = policy::pick(candidates, now).or_else(|| {
            s.threads
                .iter()
                .position(|t| t.idle_of == Some(cpu))
                .filter(|&i| i == cur || s.threads[i].state == State::Ready)
        });
        // The idle thread of this CPU is always Ready or Running, so a target exists; if not, the
        // invariant is broken and continuing would run a blocked thread.
        let next = next.expect("scheduler: no runnable thread (idle thread missing)");
        IDLE[cpu].store(s.threads[next].idle_of.is_some(), Ordering::Relaxed);
        if next == cur {
            s.threads[cur].state = State::Running;
            return;
        }
        if s.threads[cur].state == State::Running {
            s.threads[cur].state = State::Ready;
            s.threads[cur].ready_since = now;
        }
        s.threads[next].state = State::Running;
        s.threads[next].cpu = cpu;
        s.threads[next].on_cpu.store(true, Ordering::Release);
        s.cur[cpu] = next;
        let (sp_el0, tpidr_el0): (u64, u64);
        // SAFETY: reads the EL0 stack pointer and thread-pointer registers of the thread being
        // switched out.
        unsafe {
            asm!("mrs {}, sp_el0", "mrs {}, tpidr_el0", out(reg) sp_el0, out(reg) tpidr_el0, options(nomem, nostack))
        };
        s.threads[cur].sp_el0 = sp_el0;
        s.threads[cur].tpidr_el0 = tpidr_el0;
        // The vector registers still hold what the outgoing user thread left in them (the kernel
        // never touches them): save them with it, and load the incoming user thread's. A kernel
        // thread has no FP state: it neither saves nor restores, and the registers keep the last
        // user thread's values only until the next user thread is switched in, who loads its own.
        if s.threads[cur].space.is_some() {
            // SAFETY: the pointer is the outgoing thread's own record, which lives in a Box and is
            // not touched by anyone else (the scheduler lock is held); FP is enabled at EL1.
            unsafe { fp_save(&raw mut s.threads[cur].fp) };
        }
        if s.threads[next].space.is_some() {
            // SAFETY: the incoming thread's record, same reasons; its registers were saved by
            // whichever CPU switched it out, before the on_cpu flag that let this CPU take it.
            unsafe { fp_restore(&raw const s.threads[next].fp) };
        }
        let (nt, ns, ntp) = (
            s.threads[next].ttbr,
            s.threads[next].sp_el0,
            s.threads[next].tpidr_el0,
        );
        if nt != s.threads[cur].ttbr {
            mmu::switch_root(nt);
        }
        // SAFETY: restores the incoming thread's EL0 stack pointer and thread pointer.
        unsafe {
            asm!("msr sp_el0, {}", "msr tpidr_el0, {}", in(reg) ns, in(reg) ntp, options(nomem, nostack))
        };
        let slot = &mut s.threads[cur].sp as *mut usize;
        let flag = &s.threads[cur].on_cpu as *const AtomicBool;
        (slot, s.threads[next].sp, flag)
    };
    // SAFETY: the saved-sp slot and the flag live in the outgoing thread's Box<Thread>, which stays
    // allocated (the reaper skips a thread with on_cpu set, and the flag is only cleared inside
    // switch_to after the sp is stored); the incoming thread's stack and saved sp are valid because
    // its on_cpu was clear when this CPU took it under the lock, so no other CPU runs it; IRQs are
    // masked, so nothing on this CPU intervenes.
    unsafe { switch_to(prev_slot, next_sp, prev_flag) };
}

/// Called from the timer IRQ after acknowledging it, on every CPU.
pub fn tick() {
    {
        let mut s = SCHED.lock();
        let c = s.current();
        let t = &mut s.threads[c];
        t.ticks += 1;
        if t.idle_of.is_none() {
            BUSY_TICKS[cpu::cpu_id()].fetch_add(1, Ordering::Relaxed);
            // a thread that is still running at the tick used its whole slice
            t.full_slices = t.full_slices.saturating_add(1);
        }
    }
    reschedule();
}

/// Called from the reschedule IPI after acknowledging it.
pub fn ipi() {
    reschedule();
}

fn reschedule() {
    schedule();
    // A killed user thread is only ever preempted at EL0 (syscalls run with IRQs masked) or in a
    // [preempt_point]. In the first case this IRQ frame holds no locks or Arcs and the thread can
    // be torn down here; in the second the syscall below it unwinds first.
    if killed_user() && !with_current(|t| t.preemptible) {
        exit_current(EXIT_KILLED);
    }
}

/// Lets pending interrupts in (the timer tick, and with it preemption) in the middle of a long
/// system call. The caller must hold no locks. A kill that arrives here does not end the thread on
/// the spot: the caller checks [killed_user] and unwinds.
pub fn preempt_point() {
    with_current(|t| t.preemptible = true);
    // SAFETY: opens a window in which pending IRQs are taken and masks them again; the vector table
    // is installed, the caller holds no locks, and the syscall's own ELR/SPSR are saved in its frame.
    unsafe {
        asm!(
            "msr daifclr, #2",
            "isb",
            "msr daifset, #2",
            options(nostack)
        )
    };
    with_current(|t| t.preemptible = false);
}

/// True if the current thread is a user process that has been killed.
pub fn killed_user() -> bool {
    without_irq(|| {
        let s = SCHED.lock();
        let t = &s.threads[s.current()];
        t.killed && t.space.is_some()
    })
}

#[cfg(feature = "selftest")]
/// Threads whose record says Dead while their CPU still gives back what they held: that happens after
/// the scheduler lock is released, so another CPU sees the record before it sees the memory.
static RELEASING: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[cfg(feature = "selftest")]
/// Number of user processes that were killed (or are dead) and still hold their address space, or are
/// giving it back on another CPU right now.
/// A process releases its memory and capabilities itself when it exits (see thread_exit), so zero
/// means every kill and exit so far has returned its frames, endpoints and shared memory; only the
/// bookkeeping record of a dead thread may remain until the scheduler reaps it.
pub fn pending_teardown() -> usize {
    without_irq(|| {
        let s = SCHED.lock();
        let holding = s
            .threads
            .iter()
            .filter(|t| t.space.is_some() && (t.killed || t.state == State::Dead))
            .count();
        // a thread is added to this under the lock, with its space taken out of its record: it is always
        // seen in one of the two. Acquire: who reads 0 also sees the frames that were given back
        holding + RELEASING.load(core::sync::atomic::Ordering::Acquire)
    })
}

/// Whether the process with this id has not ended yet.
fn is_live(pid: u32) -> bool {
    without_irq(|| {
        SCHED
            .lock()
            .threads
            .iter()
            .any(|t| t.id == pid && t.state != State::Dead)
    })
}

/// Gives up the rest of the time slice.
pub fn yield_now() {
    without_irq(schedule);
}

/// Sleeps for at least ms milliseconds (rounded up to ticks).
pub fn sleep_ms(ms: u64) {
    sleep_until(deadline_after_ms(ms));
}

/// Sleeps until the tick `until`; a signal ends the sleep early.
pub fn sleep_until(until: u64) {
    let d = irq_save();
    {
        let mut s = SCHED.lock();
        let c = s.current();
        // not when a signal is waiting: it cuts the sleep short, and must not arrive before it starts
        let signalled = signal_waiting(&s, c);
        let t = &mut s.threads[c];
        if t.may_wait() && !signalled {
            t.state = State::Sleeping(until);
        }
    }
    schedule();
    irq_restore(d);
}

/// Tick at which a thread last finished (exited or was torn down after a kill); lets the boot test
/// measure how long a kill takes without depending on when it gets the CPU back itself.
#[cfg(feature = "selftest")]
pub static LAST_EXIT_TICK: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

#[unsafe(no_mangle)]
extern "C" fn thread_exit() -> ! {
    irq_save();
    #[cfg(feature = "selftest")]
    LAST_EXIT_TICK.store(crate::irq::ticks(), core::sync::atomic::Ordering::Relaxed);
    // Capabilities and an undelivered message are released here, outside the scheduler lock: dropping
    // the last reference to a pipe end wakes its peer, which takes that lock.
    let (caps, mail, serving, me, pid) = with_current(|t| {
        (
            core::mem::take(&mut t.caps),
            t.mailbox.take(),
            core::mem::take(&mut t.serving),
            t.id,
            t.tgid,
        )
    });
    drop((caps, mail));
    if me == pid {
        crate::service::owner_gone(pid);
    }
    // a thread that is joined: its word is cleared and whoever waits on it is woken
    let (clear, space) = with_current(|t| (core::mem::take(&mut t.clear_tid), t.space.clone()));
    if let (true, Some(space)) = (clear != 0, space) {
        crate::futex::thread_ended(&space, clear as usize);
    }
    // senders waiting on an endpoint this thread was the last to serve get an error
    for ep in serving.iter().filter_map(|w| w.upgrade()) {
        crate::ipc::receiver_gone(&ep, me);
    }
    drop(serving);
    // The process's memory is released here, on its own exit, and not when the scheduler later
    // reaps the thread: a finished process holds no frames, endpoints or shared memory from the
    // moment it is Dead, whenever the next schedule() call happens.
    let mut group_cpus = 0u64;
    let mut ended_child = None;
    let mut orphans = Vec::new();
    let mut ended_session = None;
    let (space, caps, over) = {
        let mut s = SCHED.lock();
        let c = s.current();
        s.threads[c].state = State::Dead;
        s.threads[c].ttbr = mmu::empty_root();
        #[cfg(feature = "selftest")]
        RELEASING.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let released = (
            s.threads[c].space.take(),
            core::mem::take(&mut s.threads[c].caps),
            job_over(&s, c),
        );
        let t = &s.threads[c];
        let (me, parent) = (t.id, t.parent);
        let (group, session) = (t.group, t.session);
        let code = t.group_code.unwrap_or(t.exit_code);
        // the end of a process is the end of its threads: they are told to die like a killed process
        if !s.threads[c].is_thread {
            group_cpus = mark_group(&mut s, me);
            orphans = newly_orphaned(&s, c);
            ended_session = (session == me).then_some(me);
        } else {
            // a signal this thread was picked for and did not run goes to another one
            let l = leader_of(&s, c);
            let left = core::mem::take(&mut s.threads[c].sig_pending);
            if left != 0 && l != c {
                let fatal = s.threads[c].sig_fatal;
                group_cpus |= give_signals(&mut s, l, left, fatal);
            }
        }
        // children of a dead process can no longer be collected
        s.exits.retain(|e| e.parent != me);
        if let Some(p) = parent
            && s.threads
                .iter()
                .any(|t| t.id == p && t.state != State::Dead)
        {
            // whatever the parent's threads are blocked in is woken; waiters re-check their
            // condition, so this is safe
            for t in s.threads.iter_mut() {
                if t.tgid == p && t.state == State::Blocked {
                    t.wake_up(crate::irq::ticks());
                }
            }
            // a careless parent cannot grow kernel memory without bound, and loses only its own records
            if let Some(i) = sandbox::exits::evict_for(s.exits.iter().map(|e| e.parent), p) {
                s.exits.remove(i);
            }
            s.exits.push(ExitRec {
                parent: p,
                child: me,
                group,
                session,
                code,
            });
            ended_child = Some(p);
        }
        released
    };
    // leave the address space before its frames are freed
    mmu::switch_root(mmu::empty_root());
    drop(space);
    drop(caps);
    if let Some((meter, who)) = over {
        crate::audit::job_ended(&meter, who);
    }
    #[cfg(feature = "selftest")]
    RELEASING.fetch_sub(1, core::sync::atomic::Ordering::Release);
    // a thread of a process that is ending can have registered a service after the first one let go of
    // them above: whoever leaves when the process is over looks once more
    if me == pid || !is_live(pid) {
        crate::service::owner_gone(pid);
    }
    // after the memory is back: the parent's handler need not find it still held
    if let Some(p) = ended_child {
        crate::signal::raise(p, crate::signal::SIGCHLD);
    }
    // a session ends with its first process, and so does its hold on a terminal
    if let Some(session) = ended_session {
        crate::tty::session_ended(session);
    }
    // nobody is left who could continue these: they are told so, and run again
    for id in orphans {
        crate::signal::raise(id, crate::signal::SIGHUP);
        crate::signal::raise(id, jobctl::SIGCONT);
    }
    notify_cpus(group_cpus);
    schedule();
    loop {
        crate::irq::wait();
    }
}

/// For the audit log, if nobody is left who shares the meter of the thread in slot `c`, which is Dead: a job
/// is over, and only a member could have added one.
fn job_over(s: &Sched, c: usize) -> Option<(Arc<Meter>, audit::Event)> {
    let t = &s.threads[c];
    let left = s
        .threads
        .iter()
        .any(|o| o.state != State::Dead && Arc::ptr_eq(&o.meter, &t.meter));
    (!left).then(|| (t.meter.clone(), crate::audit::of(t)))
}

/// What job control looks at in the live processes.
fn processes(s: &Sched) -> impl Iterator<Item = jobctl::Process> + Clone + '_ {
    s.threads.iter().filter(|t| is_process(t)).map(|t| place(t))
}

/// Is this the record of a live user process?
fn is_process(t: &Thread) -> bool {
    !t.is_thread && t.space.is_some() && t.state != State::Dead
}

fn place(t: &Thread) -> jobctl::Process {
    jobctl::Process {
        id: t.id,
        parent: t.parent,
        group: t.group,
        session: t.session,
    }
}

/// The processes of the groups that the end of the process in slot `c` leaves orphaned while one of
/// their processes is stopped: its own group, and those of its children. The process is Dead already.
fn newly_orphaned(s: &Sched, c: usize) -> Vec<u32> {
    let ended = place(&s.threads[c]);
    let mut out = Vec::new();
    if !s
        .threads
        .iter()
        .any(|t| is_process(t) && t.control.stopped())
    {
        return out;
    }
    let mut seen = Vec::new();
    for p in processes(s) {
        let group = p.group;
        if group != ended.group && p.parent != Some(ended.id) || seen.contains(&group) {
            continue;
        }
        seen.push(group);
        let members = || {
            s.threads
                .iter()
                .filter(|t| is_process(t) && t.group == group)
        };
        if members().any(|t| t.control.stopped())
            && jobctl::orphaned(group, processes(s))
            && !jobctl::orphaned(group, processes(s).chain([ended]))
        {
            out.extend(members().map(|t| t.id));
        }
    }
    out
}

/// Index of the record of the first thread of the process that the thread in slot `i` belongs to.
fn leader_of(s: &Sched, i: usize) -> usize {
    let t = &s.threads[i];
    if !t.is_thread {
        return i;
    }
    // a first thread that is gone leaves threads that are about to die: their own empty record does
    s.threads.iter().position(|x| x.id == t.tgid).unwrap_or(i)
}

/// Runs f on the record that holds what the calling thread's process owns: capabilities, filters,
/// network right, confinement and pending signals. It is the record of the first thread.
pub fn with_process<R>(f: impl FnOnce(&mut Thread) -> R) -> R {
    without_irq(|| {
        let mut s = SCHED.lock();
        let l = leader_of(&s, s.current());
        f(&mut s.threads[l])
    })
}

/// Counts a message the calling process wants to send now: false if it and its job have sent too many
/// lately. Every call that sends for a process asks here.
pub fn may_send() -> bool {
    with_current(|t| t.ident.class == sandbox::Class::System)
        || with_process(|t| t.meter.may_send(&t.sends, crate::desktop::uptime_ms()))
}

/// The charge for an endpoint, pipe or loan the calling process is about to make.
pub fn charge_object() -> Result<ObjectCharge, Refused> {
    let (own, job) = with_process(|t| (t.objects.clone(), t.meter.clone()));
    ObjectCharge::new(own, job)
}

/// The capability that `find` picks from the calling process's table, for the system call the thread is
/// in. If it was lent, the call's waits end when it is taken back (see [interrupted]), and
/// [done_with_caps] says so afterwards.
pub fn held(find: impl FnOnce(&CapTable) -> Option<&Cap>) -> Option<Cap> {
    without_irq(|| {
        let mut s = SCHED.lock();
        let c = s.current();
        let l = leader_of(&s, c);
        let cap = find(&s.threads[l].caps)?.clone();
        if let Some(loan) = &cap.loan {
            let using = &mut s.threads[c].using;
            let known = using.iter().flatten().any(|u| Arc::ptr_eq(u, loan));
            // a call that looks at more than three (a spawn) does not wait with them
            if !known && let Some(free) = using.iter_mut().find(|u| u.is_none()) {
                *free = Some(loan.clone());
            }
        }
        Some(cap)
    })
}

/// The calling thread's system call is over. True if a capability it worked with was taken back
/// meanwhile.
pub fn done_with_caps() -> bool {
    let used = with_current(|t| {
        t.using
            .iter()
            .any(Option::is_some)
            .then(|| core::mem::take(&mut t.using))
    });
    used.is_some_and(|u| u.iter().flatten().any(|l| l.is_over()))
}

/// Capabilities taken out of the tables at a time in [end_loan].
const TAKEN_AT_ONCE: usize = 64;

/// Ends `loan`: nothing that is on it works from here on, what waits with it stops waiting, and every
/// copy is taken out of the table it is in and dropped, so that what it kept open is closed when this
/// returns. A copy that is under way (in a message, in a spawn) is not stored where it arrives.
pub fn end_loan(loan: &Arc<Loan>) {
    loan.end();
    // The caller's own table first, with a look at who else knows of the loan: a program that lends to
    // itself in a loop must not make everybody wait for the search below. Both under the lock, because a
    // table only changes under it.
    let mut taken = Vec::with_capacity(TAKEN_AT_ONCE);
    let alone = with_process(|t| {
        while taken.len() < TAKEN_AT_ONCE
            && let Some(c) = t.caps.take_lent(loan)
        {
            taken.push(c);
        }
        // the caller's reference, and those counted here
        !loan.has_others_under()
            && Arc::strong_count(loan) <= 1 + taken.len() + t.caps.handles_to_end(loan)
    });
    drop(taken);
    if alone {
        return;
    }
    loop {
        let mut taken = Vec::with_capacity(TAKEN_AT_ONCE);
        let woke = without_irq(|| {
            let mut s = SCHED.lock();
            let mut woke = false;
            for t in s.threads.iter_mut() {
                while taken.len() < TAKEN_AT_ONCE
                    && let Some(c) = t.caps.take_lent(loan)
                {
                    taken.push(c);
                }
                if t.state == State::Blocked && t.using.iter().flatten().any(|l| l.ends_with(loan))
                {
                    t.wake_up(crate::irq::ticks());
                    woke = true;
                }
            }
            woke
        });
        if woke {
            kick_idle();
        }
        // dropped outside the lock, see [crate::pipe]
        if taken.is_empty() {
            return;
        }
    }
}

/// The id of the calling thread's process.
pub fn current_pid() -> u32 {
    with_current(|t| t.tgid)
}

/// The signals the thread in slot `i` can run now: its own, and those the first thread of its process
/// holds but blocks.
fn ready_signals(s: &Sched, i: usize) -> u64 {
    let first = &s.threads[leader_of(s, i)];
    let t = &s.threads[i];
    (t.sig_pending | t.sig_direct | first.sig_pending & first.sig_blocked) & !t.sig_blocked
}

/// Is a signal waiting that the thread in slot `i` can run? Not while its process is stopped: signals
/// are for when it continues, and cut no wait short before (a service may be about to answer it). While
/// an answer is owed to the thread, only a signal that ends the process counts.
fn signal_waiting(s: &Sched, i: usize) -> bool {
    let (t, first) = (&s.threads[i], &s.threads[leader_of(s, i)]);
    let counts = if t.owed {
        t.sig_fatal | first.sig_fatal
    } else {
        !0
    };
    ready_signals(s, i) & counts != 0 && !first.control.stopped()
}

/// Between the request of a [crate::syscall::SYS_CALL] and its answer the thread runs no signal handler
/// and is not told of one: a handler that asked the same service something would ask while an answer is
/// owed, which services take for a client that has given up. The signal waits for the end of the call.
pub fn owed_an_answer(yes: bool) {
    with_current(|t| t.owed = yes);
}

/// Must the thread in slot `i` not start to wait: a signal is waiting for it, or a capability its system
/// call works with was taken back?
fn wait_is_over(s: &Sched, i: usize) -> bool {
    signal_waiting(s, i) || uses_what_is_over(&s.threads[i])
}

fn uses_what_is_over(t: &Thread) -> bool {
    t.using.iter().flatten().any(|l| l.is_over())
}

/// Was a capability that the calling thread's system call works with taken back? A call asks this under the
/// lock of the object, each time before it moves something: a thread that was woken because the loan ended,
/// or that has only just looked the capability up, may find something to do by then, and it is for others.
/// It gives up as if a signal had come; [done_with_caps] makes a closed handle of that.
pub fn taken_back() -> bool {
    with_current(|t| uses_what_is_over(t))
}

/// Should a wait of the calling thread end early: it was killed, a signal is waiting for it, or a
/// capability it waits with was taken back? (The last is not EINTR to the program: see
/// [done_with_caps].)
pub fn interrupted() -> bool {
    killed_user()
        || without_irq(|| {
            let s = SCHED.lock();
            wait_is_over(&s, s.current())
        })
}

/// Takes the lowest signal that is waiting for the calling thread, with its space.
pub fn take_signal() -> Option<(u64, Arc<Mutex<AddrSpace>>)> {
    without_irq(|| {
        let mut s = SCHED.lock();
        let c = s.current();
        let ready = ready_signals(&s, c);
        if ready == 0 {
            return None;
        }
        // what ends the process goes first: no handler runs on the way there
        let l = leader_of(&s, c);
        let fatal = ready & (s.threads[c].sig_fatal | s.threads[l].sig_fatal);
        let sig = u64::from(if fatal != 0 { fatal } else { ready }.trailing_zeros());
        let space = s.threads[c].space.clone()?;
        if s.threads[c].sig_direct >> sig & 1 != 0 {
            s.threads[c].sig_direct &= !(1 << sig);
        } else if s.threads[c].sig_pending >> sig & 1 != 0 {
            s.threads[c].sig_pending &= !(1 << sig);
        } else {
            s.threads[l].sig_pending &= !(1 << sig);
        }
        for i in [c, l] {
            let t = &mut s.threads[i];
            t.sig_fatal &= t.sig_pending | t.sig_direct;
        }
        Some((sig, space))
    })
}

/// Gives the signals `sigs` of the process in slot `l` each to a thread that does not block it, the first
/// thread if it can, and wakes that thread. `fatal`: those that end the process. Returns the CPUs to
/// interrupt.
fn give_signals(s: &mut Sched, l: usize, sigs: u64, fatal: u64) -> u64 {
    let tgid = s.threads[l].tgid;
    let stopped = s.threads[l].control.stopped();
    let now = crate::irq::ticks();
    let mut cpus = 0;
    for sig in (1..64).filter(|n| sigs >> n & 1 != 0) {
        take_back(s, tgid, jobctl::cancels(sig));
        let can = |t: &Thread| {
            t.tgid == tgid && t.state != State::Dead && !t.killed && t.sig_blocked >> sig & 1 == 0
        };
        let chosen = if can(&s.threads[l]) {
            Some(l)
        } else {
            s.threads.iter().position(|t| can(t))
        };
        let Some(i) = chosen else {
            s.threads[l].sig_pending |= 1 << sig;
            s.threads[l].sig_fatal |= fatal & 1 << sig;
            continue;
        };
        let t = &mut s.threads[i];
        t.sig_pending |= 1 << sig;
        t.sig_fatal |= fatal & 1 << sig;
        match t.state {
            _ if stopped => {} // [continue_process] wakes it
            State::Blocked | State::Sleeping(_) => t.wake_up(now),
            State::Running if t.cpu != cpu::cpu_id() => cpus |= 1 << t.cpu,
            _ => {}
        }
    }
    cpus
}

/// Drops the pending signals `sigs` of the process `tgid`, whichever of its threads holds them.
fn take_back(s: &mut Sched, tgid: u32, sigs: u64) {
    if sigs != 0 {
        for t in s.threads.iter_mut().filter(|t| t.tgid == tgid) {
            t.sig_pending &= !sigs;
            t.sig_direct &= !sigs;
            t.sig_fatal &= !sigs;
        }
    }
}

/// Wakes the threads of process `tgid` that wait for something. Every wait looks again at what it waits
/// for, so one that this does not concern goes on waiting.
fn wake_waiters(s: &mut Sched, tgid: u32) {
    let now = crate::irq::ticks();
    for t in s.threads.iter_mut() {
        if t.tgid == tgid && t.state == State::Blocked {
            t.wake_up(now);
        }
    }
}

/// The parent of the process in slot `l`, if it is alive; its wait is woken to look at the change.
fn tell_waiting_parent(s: &mut Sched, l: usize) -> Option<u32> {
    let parent = s.threads[l].parent?;
    if !s.threads.iter().any(|t| t.id == parent && is_process(t)) {
        return None;
    }
    wake_waiters(s, parent);
    Some(parent)
}

/// The default action of the stop signal `sig` on the process `pid`. Threads in user mode are
/// interrupted and stop on the way back; a thread in a system call is left alone, and stops when the
/// call is done (so nothing it holds is held longer, and no service waits for it). Returns the
/// parent to signal if the process was stopped by this.
///
/// Nothing stops while every thread blocks the signal (it stays pending), when the process has been
/// killed, or, but for SIGSTOP, in an orphaned group. A system process never stops: every program that
/// needs its service would wait with it.
pub fn stop_process(pid: u32, sig: u64) -> Option<u32> {
    let (cpus, parent) = without_irq(|| {
        let mut s = SCHED.lock();
        let l = s
            .threads
            .iter()
            .position(|t| t.id == pid && is_process(t) && !t.killed)?;
        if s.threads[l].ident.class == sandbox::Class::System {
            return None;
        }
        take_back(&mut s, pid, jobctl::cancels(sig));
        if sig != jobctl::SIGSTOP {
            if jobctl::orphaned(s.threads[l].group, processes(&s)) {
                return None;
            }
            let takes = |t: &Thread| {
                t.tgid == pid
                    && t.state != State::Dead
                    && !t.killed
                    && t.sig_blocked >> sig & 1 == 0
            };
            if !s.threads.iter().any(|t| takes(t)) {
                s.threads[l].sig_pending |= 1 << sig;
                return None;
            }
        }
        if !s.threads[l].control.stop(sig) {
            return None;
        }
        let me = cpu::cpu_id();
        let cpus = s
            .threads
            .iter()
            .filter(|t| t.tgid == pid && t.state == State::Running && t.cpu != me)
            .fold(0u64, |m, t| m | 1 << t.cpu);
        Some((cpus, tell_waiting_parent(&mut s, l)))
    })?;
    notify_cpus(cpus);
    kick_idle();
    parent
}

/// What SIGCONT does whatever the process does about the signal: stop signals that wait are dropped,
/// and a stopped process runs again. Returns the parent to signal if it was stopped.
pub fn continue_process(pid: u32) -> Option<u32> {
    let parent = without_irq(|| {
        let mut s = SCHED.lock();
        let l = s
            .threads
            .iter()
            .position(|t| t.id == pid && is_process(t))?;
        take_back(&mut s, pid, jobctl::cancels(jobctl::SIGCONT));
        if !s.threads[l].control.resume() {
            return None;
        }
        wake_waiters(&mut s, pid);
        // a sleep is only cut short by a signal, here one that came while the process was stopped
        for i in 0..s.threads.len() {
            let t = &s.threads[i];
            if t.tgid == pid && matches!(t.state, State::Sleeping(_)) && signal_waiting(&s, i) {
                s.threads[i].wake_up(crate::irq::ticks());
            }
        }
        Some(tell_waiting_parent(&mut s, l))
    })?;
    kick_idle();
    parent
}

/// Drops what a signal takes back that the process ignores, and so is not sent (see [jobctl::cancels]).
pub fn ignore_signal(pid: u32, sig: u64) {
    without_irq(|| take_back(&mut SCHED.lock(), pid, jobctl::cancels(sig)));
}

/// Keeps the calling thread here while its process is stopped. Called on the way back to user mode
/// and nowhere else: the thread holds no lock and has nothing left to do in the kernel. False: it has been
/// killed.
pub fn hold_while_stopped() -> bool {
    let d = irq_save();
    let lives = loop {
        let mut s = SCHED.lock();
        let c = s.current();
        if s.threads[c].killed && s.threads[c].space.is_some() {
            break false;
        }
        if !s.threads[leader_of(&s, c)].control.stopped() {
            break true;
        }
        // a wake-up that is for something else (a signal, a child that ended) comes back here
        s.threads[c].state = State::Blocked;
        s.threads[c].deadline = None;
        drop(s);
        schedule();
    };
    irq_restore(d);
    lives
}

/// The calling process, as job control sees it.
pub fn own_place() -> jobctl::Process {
    with_process(|t| place(t))
}

/// The live processes of `group`, if it is a group of `session`. For the kernel's own signals, which are
/// not a matter of who may signal whom.
pub fn members(session: u32, group: u32) -> Vec<u32> {
    without_irq(|| {
        let s = SCHED.lock();
        processes(&s)
            .filter(|p| p.group == group && p.session == session)
            .map(|p| p.id)
            .collect()
    })
}

/// Is `group` a group of the calling process's session ([group_exists])?
pub fn has_group(group: u32) -> bool {
    without_irq(|| {
        let s = SCHED.lock();
        let me = place(&s.threads[leader_of(&s, s.current())]);
        group_exists(&s, me.id, group, me.session)
    })
}

/// The id of the process or thread that was started last. Every later one has a higher id: they are counted
/// up, and the kernel stops (overflow-checks) rather than use one again.
pub fn newest_id() -> u32 {
    without_irq(|| SCHED.lock().next_id - 1)
}

/// Is there a process `id` that has not ended?
pub fn is_alive(id: u32) -> bool {
    without_irq(|| processes(&SCHED.lock()).any(|p| p.id == id))
}

/// Is `group` orphaned ([jobctl::orphaned])?
pub fn is_orphaned(group: u32) -> bool {
    without_irq(|| {
        let s = SCHED.lock();
        jobctl::orphaned(group, processes(&s))
    })
}

/// Is the calling process stopped? For a read that would take what the next reader is meant to get.
pub fn stopping() -> bool {
    with_process(|t| t.control.stopped())
}

/// The group and the session of the process `id`, if the caller may see it.
pub fn group_of(id: u32) -> Option<(u32, u32)> {
    without_irq(|| {
        let s = SCHED.lock();
        let viewer = s.threads[s.current()].ident;
        s.threads
            .iter()
            .find(|t| t.id == id && is_process(t) && sandbox::may_see(&viewer, &t.ident))
            .map(|t| (t.group, t.session))
    })
}

/// Is there a group `group` in `session`: a live process, or a child of `caller` that has ended and was
/// not waited for (the first process of a pipeline may be done before the last one starts)?
fn group_exists(s: &Sched, caller: u32, group: u32, session: u32) -> bool {
    processes(s).any(|p| p.group == group && p.session == session)
        || s.exits
            .iter()
            .any(|e| e.parent == caller && e.group == group && e.session == session)
}

/// What job control looks at in the processes that have ended and that their parents have not waited for.
fn unwaited(s: &Sched) -> impl Iterator<Item = jobctl::Process> + '_ {
    s.exits.iter().map(|e| jobctl::Process {
        id: e.child,
        parent: Some(e.parent),
        group: e.group,
        session: e.session,
    })
}

/// Puts the calling process or a child of it into `group` ([jobctl::set_group]). None: there is no
/// such process.
pub fn set_group(target: u32, group: u32) -> Option<Result<(), jobctl::Refused>> {
    let (r, founded) = without_irq(|| {
        let mut s = SCHED.lock();
        let caller = place(&s.threads[leader_of(&s, s.current())]);
        let i = s
            .threads
            .iter()
            .position(|t| t.id == target && is_process(t))?;
        let (to, running) = (place(&s.threads[i]), s.threads[i].execed);
        let r = jobctl::set_group(&caller, &to, running, group, processes(&s), unwaited(&s));
        if r.is_ok() {
            s.threads[i].group = group;
        }
        Some((r.map(|_| ()), (r == Ok(true)).then_some(to)))
    })?;
    if let Some(was) = founded {
        crate::tty::group_founded(was.session, was.group, group);
    }
    Some(r)
}

/// The calling process for a terminal: its place, and, while it is a forked copy that has not called exec,
/// the group of its parent, whose program it runs.
pub fn own_place_and_parents() -> (jobctl::Process, Option<u32>) {
    without_irq(|| {
        let s = SCHED.lock();
        let t = &s.threads[leader_of(&s, s.current())];
        let me = place(t);
        (me, jobctl::parents_group(&me, t.execed, processes(&s)))
    })
}

/// Makes the calling process the first one of a session and of its first group. Returns its id.
pub fn start_session() -> Result<u32, jobctl::Refused> {
    without_irq(|| {
        let mut s = SCHED.lock();
        let l = leader_of(&s, s.current());
        let id = s.threads[l].id;
        // a child that nobody has waited for holds the name of its group too (see [group_exists])
        let taken = processes(&s).any(|p| p.group == id) || s.exits.iter().any(|e| e.group == id);
        jobctl::may_start_session(taken)?;
        let t = &mut s.threads[l];
        (t.group, t.session) = (id, id);
        t.child_group = jobctl::ChildGroup::Parents;
        Ok(id)
    })
}

/// May the process `p` start its children in `group` ([jobctl::may_join])?
fn may_start_in(s: &Sched, p: &jobctl::Process, group: u32) -> bool {
    let kin = jobctl::is_kin(p.id, group, p.session, processes(s), unwaited(s));
    jobctl::may_join(p.group, p.session, group, kin)
}

/// Chooses the group of the children that the calling process spawns from now on. False: it may not
/// join them to that group.
pub fn set_child_group(choice: jobctl::ChildGroup) -> bool {
    without_irq(|| {
        let mut s = SCHED.lock();
        let l = leader_of(&s, s.current());
        let me = place(&s.threads[l]);
        if let jobctl::ChildGroup::Join(group) = choice
            && !may_start_in(&s, &me, group)
        {
            return false;
        }
        s.threads[l].child_group = choice;
        true
    })
}

/// The live processes of `group` that `caller` may send `sig` ([may_signal]), the caller itself last.
pub fn signal_targets(caller: u32, group: u32, sig: u64) -> Vec<u32> {
    without_irq(|| {
        let s = SCHED.lock();
        let Some(c) = s.threads.iter().find(|t| t.id == caller) else {
            return Vec::new();
        };
        let mut out: Vec<u32> = s
            .threads
            .iter()
            .filter(|t| t.group == group && t.id != caller && signal_allowed(c, t, sig))
            .map(|t| t.id)
            .collect();
        if c.group == group {
            out.push(caller);
        }
        out
    })
}

/// Makes `sig` pending for the process `pid` and wakes a thread that can run it. Whether the
/// signal does anything there, and whether that is the end of it (`fatal`), is the caller's business
/// (see [crate::signal::raise]).
pub fn post_signal(pid: u32, sig: u64, fatal: bool) {
    let cpus = without_irq(|| {
        let mut s = SCHED.lock();
        let l = s.threads.iter().position(|t| {
            t.id == pid && !t.is_thread && t.space.is_some() && t.state != State::Dead
        })?;
        Some(give_signals(&mut s, l, 1 << sig, u64::from(fatal) << sig))
    });
    if let Some(cpus) = cpus {
        notify_cpus(cpus);
        kick_idle();
    }
}

/// Makes `sig` (0 = nothing) pending for the thread `id` of the calling process and wakes it if it can
/// run it; `fatal` as in [post_signal]. False if there is no such live thread.
pub fn post_thread_signal(id: u32, sig: u64, fatal: bool) -> bool {
    let found = without_irq(|| {
        let mut s = SCHED.lock();
        let tgid = s.threads[s.current()].tgid;
        let i = s.threads.iter().position(|t| {
            t.id == id && t.tgid == tgid && t.space.is_some() && t.state != State::Dead
        })?;
        if sig == 0 {
            return Some(0);
        }
        take_back(&mut s, tgid, jobctl::cancels(sig));
        let t = &mut s.threads[i];
        t.sig_direct |= 1 << sig;
        t.sig_fatal |= u64::from(fatal) << sig;
        if t.sig_blocked >> sig & 1 != 0 {
            return Some(0);
        }
        match t.state {
            State::Blocked | State::Sleeping(_) => t.wake_up(crate::irq::ticks()),
            State::Running if t.cpu != cpu::cpu_id() => return Some(1 << t.cpu),
            _ => {}
        }
        Some(0)
    });
    let Some(cpus) = found else {
        return false;
    };
    notify_cpus(cpus);
    kick_idle();
    true
}

/// The address space of the live process `pid`.
pub fn space_of(pid: u32) -> Option<Arc<Mutex<AddrSpace>>> {
    without_irq(|| {
        SCHED
            .lock()
            .threads
            .iter()
            .find(|t| t.id == pid && !t.is_thread && t.state != State::Dead)
            .and_then(|t| t.space.clone())
    })
}

/// Ends the calling process with `code`, whichever of its threads asks.
pub fn exit_process(code: u64) -> ! {
    let cpus = without_irq(|| {
        let mut s = SCHED.lock();
        let c = s.current();
        let l = leader_of(&s, c);
        let mut cpus = 0;
        let now = crate::irq::ticks();
        let t = &mut s.threads[l];
        if l != c && t.state != State::Dead && !t.killed {
            t.group_code = Some(code);
            t.killed = true;
            match t.state {
                State::Blocked | State::Sleeping(_) => t.wake_up(now),
                State::Running if t.cpu != cpu::cpu_id() => cpus = 1 << t.cpu,
                _ => {}
            }
        }
        cpus
    });
    notify_cpus(cpus);
    exit_current(code)
}

/// Makes the calling thread the only thread of its process, for exec: it takes over the first
/// thread's place (the process keeps its id, parent, capabilities and children) and every other
/// thread is ended and waited for. False if the process is being killed.
pub fn become_only_thread() -> bool {
    let cpus = without_irq(|| {
        let mut s = SCHED.lock();
        let c = s.current();
        if s.threads[c].killed {
            return None;
        }
        if s.threads[c].is_thread {
            let l = leader_of(&s, c);
            if l == c || s.threads[l].killed || s.threads[l].state == State::Dead {
                return None;
            }
            take_over(&mut s, c, l);
        }
        let tgid = s.threads[c].tgid;
        Some(mark_group(&mut s, tgid))
    });
    let Some(cpus) = cpus else {
        return false;
    };
    notify_cpus(cpus);
    let tgid = current_pid();
    let others = || {
        without_irq(|| {
            SCHED
                .lock()
                .threads
                .iter()
                .any(|t| t.is_thread && t.tgid == tgid && t.state != State::Dead)
        })
    };
    while others() {
        sleep_tick_uninterruptible();
    }
    true
}

/// Swaps the roles of the threads in slots `c` (not the first) and `l` (the first) of a process:
/// ids, what the process owns, and the endpoints registered under each id.
fn take_over(s: &mut Sched, c: usize, l: usize) {
    let (mine, first) = (s.threads[c].id, s.threads[l].id);
    s.threads[c].id = first;
    s.threads[l].id = mine;
    s.threads[c].is_thread = false;
    s.threads[l].is_thread = true;
    let caps = core::mem::take(&mut s.threads[l].caps);
    let serving = core::mem::take(&mut s.threads[l].serving);
    let image = s.threads[l]._image.take();
    let parent = s.threads[l].parent.take();
    let old = &s.threads[l];
    let (filter, child_filter, net_ok, confined) =
        (old.filter, old.child_filter, old.net_ok, old.confined);
    let (acts, owner) = (old.acts_for_parent, old.job_owner);
    let (pending, fatal) = (old.sig_pending, old.sig_fatal);
    let (group, session, control) = (old.group, old.session, old.control);
    let (execed, child_group) = (old.execed, old.child_group);
    let mine_serving = core::mem::replace(&mut s.threads[c].serving, serving);
    s.threads[l].serving = mine_serving;
    let t = &mut s.threads[c];
    // a thread has no capabilities of its own: nothing is dropped here, under the lock
    let empty = core::mem::replace(&mut t.caps, caps);
    core::mem::forget(empty);
    t._image = image;
    t.parent = parent;
    t.filter = filter;
    t.child_filter = child_filter;
    t.net_ok = net_ok;
    t.confined = confined;
    t.acts_for_parent = acts;
    t.job_owner = owner;
    t.sig_pending |= pending;
    t.sig_fatal |= fatal;
    t.group = group;
    t.session = session;
    t.control = control;
    t.execed = execed;
    t.child_group = child_group;
    t.clear_tid = 0;
}

/// Puts a new program image in the place of the calling process's: the thread keeps its id, parent,
/// job, capabilities and limits, and gets the new space, the name and a charge for it. Everything of
/// the old image goes (the registers of the FP unit included). A utility (see [utilspec]) comes out
/// confined, without console output of its own and with the filter of its kind. Returns the old space, to be dropped outside the lock.
pub fn replace_image(
    space: Box<AddrSpace>,
    name: &str,
    image: Option<Charge<Arc<Meter>>>,
    utility_filter: Option<u128>,
) -> Option<Arc<Mutex<AddrSpace>>> {
    let root = space.root();
    let new = Arc::new(Mutex::new(*space));
    without_irq(|| {
        let mut s = SCHED.lock();
        let c = s.current();
        let t = &mut s.threads[c];
        new.lock()
            .set_meter(t.meter.clone(), t.ident.class != sandbox::Class::System);
        let old = t.space.replace(new);
        t.ttbr = root;
        t._image = image;
        t.name = kept_name(name);
        t.execed = true;
        t.child_group = jobctl::ChildGroup::Parents;
        t.tpidr_el0 = 0;
        t.fp = FpState::ZERO;
        t.sig_stack = (0, 0);
        if let Some(m) = utility_filter {
            t.confined = true;
            // as at a spawn: what is confined writes to the streams it was given and nowhere else.
            // (what is dropped here is console output, which takes no lock)
            t.caps.set_console_output(None);
            t.filter &= m;
            t.child_filter &= m;
        }
        // the old space is not the one in use after this: nothing of it is reachable from here on
        mmu::switch_root(root);
        // SAFETY: clears the user's thread pointer; the FP registers are loaded from a zero state.
        unsafe { asm!("msr tpidr_el0, xzr", options(nomem, nostack)) };
        fp_load(&FpState::ZERO);
        old
    })
}

/// Marks every other thread of process `tgid` as killed (they unwind and end by themselves), and
/// returns the CPUs that run one of them. The caller holds the scheduler lock.
fn mark_group(s: &mut Sched, tgid: u32) -> u64 {
    let (now, me) = (crate::irq::ticks(), cpu::cpu_id());
    let mut running = 0u64;
    for t in s.threads.iter_mut() {
        if !t.is_thread || t.tgid != tgid || t.state == State::Dead || t.killed {
            continue;
        }
        t.killed = true;
        match t.state {
            State::Blocked | State::Sleeping(_) => t.wake_up(now),
            State::Running if t.cpu != me => running |= 1 << t.cpu,
            _ => {}
        }
    }
    running
}

/// Tells the CPUs in the mask to look at their kill flags now.
fn notify_cpus(mask: u64) {
    for c in (0..MAX_CPUS).filter(|c| mask >> c & 1 == 1) {
        if cpu::is_online(c) {
            crate::irq::send_ipi(c);
        }
    }
    if mask != 0 {
        kick_idle();
    }
}

/// Snapshot for ps/top: (id, name, state, cpu ticks).
pub fn snapshot() -> Vec<(u32, String, State, u64)> {
    without_irq(|| {
        SCHED
            .lock()
            .threads
            .iter()
            .map(|t| (t.id, t.name.clone(), t.state, t.ticks))
            .collect()
    })
}

/// Snapshot of the user processes the calling process may see (no kernel threads, no dead ones;
/// see [sandbox::may_see]) for the ps system call.
/// The flag says that the process is stopped, whatever its first thread is doing.
pub fn user_snapshot() -> Vec<(u32, String, State, u64, bool)> {
    without_irq(|| {
        let s = SCHED.lock();
        let viewer = s.threads[s.current()].ident;
        s.threads
            .iter()
            .filter(|t| t.space.is_some() && t.state != State::Dead && !t.is_thread)
            .filter(|t| sandbox::may_see(&viewer, &t.ident))
            .map(|t| (t.id, t.name.clone(), t.state, t.ticks, t.control.stopped()))
            .collect()
    })
}

/// Is there a live user process with this id?
pub fn is_live_process(id: u32) -> bool {
    without_irq(|| {
        let s = SCHED.lock();
        s.threads
            .iter()
            .any(|t| t.id == id && t.space.is_some() && t.state != State::Dead && !t.is_thread)
    })
}

/// Is there a live user process in the group `group`?
pub fn is_live_group(group: u32) -> bool {
    without_irq(|| processes(&SCHED.lock()).any(|p| p.group == group))
}

/// Live user processes that run as `uid`.
pub fn live_with_uid(uid: u32) -> usize {
    without_irq(|| {
        SCHED
            .lock()
            .threads
            .iter()
            .filter(|t| t.space.is_some() && t.state != State::Dead && !t.is_thread)
            .filter(|t| t.ident.uid == uid)
            .count()
    })
}

#[cfg(all(feature = "selftest", feature = "dev-accounts"))]
/// The rights of the capability that process `id` holds as `handle`, for the boot self-tests.
pub fn rights_of(id: u32, handle: u64) -> Option<u8> {
    without_irq(|| {
        let s = SCHED.lock();
        let t = s.threads.iter().find(|t| t.id == id)?;
        t.caps.get(handle).map(|c| c.rights)
    })
}

#[cfg(all(feature = "selftest", feature = "dev-accounts"))]
/// (id, uid) of the live user processes named `name`, for the boot self-tests.
pub fn live_named(name: &str) -> Vec<(u32, u32)> {
    without_irq(|| {
        SCHED
            .lock()
            .threads
            .iter()
            .filter(|t| t.space.is_some() && t.state != State::Dead && t.name == name)
            .map(|t| (t.id, t.ident.uid))
            .collect()
    })
}

/// Asks a user process to die. It exits itself at its next kernel exit boundary, after unwinding,
/// so nothing it holds (endpoint locks, capability Arcs) is leaked. Kernel threads cannot be killed:
/// they may be preempted holding a non-IRQ lock, which would then never be released.
pub fn kill(id: u32) -> bool {
    let (ok, cpus) = without_irq(|| {
        let mut s = SCHED.lock();
        let cur = s.current();
        match s.threads.iter().position(|t| t.id == id) {
            Some(i) if i != cur && s.threads[i].space.is_some() && !s.threads[i].killed => {
                let t = &mut s.threads[i];
                t.killed = true;
                if matches!(t.state, State::Blocked | State::Sleeping(_)) {
                    t.wake_up(crate::irq::ticks());
                }
                // a victim running on another CPU is told to look at its kill flag now instead of at
                // its next tick, so a kill takes effect promptly whichever CPU the victim is on
                let target = (t.state == State::Running && t.cpu != cpu::cpu_id()).then_some(t.cpu);
                let others = mark_group(&mut s, id);
                (true, target.map_or(0, |c| 1u64 << c) | others)
            }
            _ => (false, 0),
        }
    });
    if ok {
        notify_cpus(cpus);
        kick_idle();
    }
    ok
}

/// Asks every live process of job `job` to die, as [kill] does for one, on behalf of `caller`, who
/// must be the process that started the job. All of them are marked under one hold of the scheduler
/// lock, and a killed process cannot spawn, so none is missed. Returns how many were newly marked,
/// or None if the job has no live process or is not the caller's.
pub fn kill_job(caller: u32, job: u32) -> Option<usize> {
    let (found, marked, running) = without_irq(|| {
        let mut s = SCHED.lock();
        let now = crate::irq::ticks();
        let me = cpu::cpu_id();
        let (mut found, mut marked, mut running) = (false, 0, 0u64);
        for t in s.threads.iter_mut() {
            if t.job != job
                || t.job_owner != Some(caller)
                || t.state == State::Dead
                || t.space.is_none()
            {
                continue;
            }
            found = true;
            if t.killed {
                continue;
            }
            t.killed = true;
            marked += 1;
            match t.state {
                State::Blocked | State::Sleeping(_) => t.wake_up(now),
                State::Running if t.cpu != me => running |= 1 << t.cpu,
                _ => {}
            }
        }
        (found, marked, running)
    });
    for c in (0..MAX_CPUS).filter(|c| running >> c & 1 == 1) {
        if cpu::is_online(c) {
            crate::irq::send_ipi(c);
        }
    }
    if marked > 0 {
        kick_idle();
    }
    found.then_some(marked)
}

/// Asks every process of the jobs that `owner` started to die, whether `owner` is still there or
/// not: what a supervisor does before it starts a replacement for `owner`. Returns how many of them,
/// and of `owner` itself, have not finished dying yet.
pub fn kill_owned_by(owner: u32) -> usize {
    let (left, victims) = without_irq(|| {
        let s = SCHED.lock();
        let (mut left, mut victims) = (0, Vec::new());
        for t in s.threads.iter() {
            if (t.id != owner && t.job_owner != Some(owner))
                || t.state == State::Dead
                || t.space.is_none()
            {
                continue;
            }
            left += 1;
            if !t.killed {
                victims.push(t.id);
            }
        }
        (left, victims)
    });
    for id in victims {
        kill(id);
    }
    left
}

/// Hands the running thread's id and name to f, for the fatal fault report. Never blocks and never
/// allocates (the fault may have hit inside the scheduler or the heap); false when the scheduler lock
/// is held and the thread cannot be named.
pub fn with_current_ident(f: impl FnOnce(u32, &str)) -> bool {
    let Some(s) = SCHED.try_lock() else {
        return false;
    };
    let Some(t) = s.threads.get(s.current()) else {
        return false;
    };
    f(t.id, &t.name);
    true
}

/// Runs f on the current thread's control block (IRQs masked while it runs).
pub fn with_current<R>(f: impl FnOnce(&mut Thread) -> R) -> R {
    without_irq(|| {
        let mut s = SCHED.lock();
        let c = s.current();
        f(&mut s.threads[c])
    })
}

/// Terminates the calling thread/process with an exit status the parent can collect.
pub fn exit_current(code: u64) -> ! {
    with_current(|t| t.exit_code = code);
    thread_exit()
}

/// Kills a process on behalf of `caller`: a process may kill the processes it spawned, except a
/// utility, which acts for the shell that started it: it may kill that shell's other children, but
/// never the shell and never itself, and only processes of its own user
/// ([sandbox::may_end_sibling]). A program that is confined only because what started it is confined
/// acts for nobody but itself.
pub fn kill_child(caller: u32, child: u32) -> bool {
    let allowed = without_irq(|| {
        let s = SCHED.lock();
        let find = |id: u32| s.threads.iter().find(|t| t.id == id);
        let (Some(c), Some(t)) = (find(caller), find(child)) else {
            return false;
        };
        child != caller
            && if c.acts_for_parent {
                c.parent.is_some()
                    && t.parent == c.parent
                    && sandbox::may_end_sibling(&c.ident, &t.ident)
            } else {
                t.parent == Some(caller)
            }
    });
    allowed && kill(child)
}

/// May `caller` send a signal to the process `target`: its own child, a sibling for a utility (as
/// for [kill_child]), or itself. SIGCONT also every process of its session in its job.
pub fn may_signal(caller: u32, target: u32, sig: u64) -> bool {
    without_irq(|| {
        let s = SCHED.lock();
        let find = |id: u32| s.threads.iter().find(|t| t.id == id);
        let (Some(c), Some(t)) = (find(caller), find(target)) else {
            return false;
        };
        signal_allowed(c, t, sig)
    })
}

fn signal_allowed(c: &Thread, t: &Thread, sig: u64) -> bool {
    let continues = sig == jobctl::SIGCONT
        && !c.confined
        && c.job == t.job
        && jobctl::may_continue(&place(c), &place(t));
    is_process(t)
        && (t.id == c.id
            || continues
            || if c.acts_for_parent {
                c.parent.is_some()
                    && t.parent == c.parent
                    && sandbox::may_end_sibling(&c.ident, &t.ident)
            } else {
                t.parent == Some(c.id)
            })
}

/// The syscall filter of the live process `child`, if `caller` started it.
pub fn filter_of_child(caller: u32, child: u32) -> Option<u128> {
    without_irq(|| {
        SCHED
            .lock()
            .threads
            .iter()
            .find(|t| t.id == child && t.parent == Some(caller) && t.state != State::Dead)
            .map(|t| t.filter)
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum WaitError {
    /// The caller has no children left (alive or uncollected).
    NoChild,
    Killed,
    Timeout,
}

/// What a wait found out about a child.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    /// It has ended, with this exit status.
    Ended(u64),
    Changed(jobctl::Change),
}

/// Blocks until a child of the calling process that `which` names has ended, or, as `flags` ask
/// ([jobctl::WUNTRACED], [jobctl::WCONTINUED]), was stopped or continued; returns its id and what
/// happened. Each event is returned once.
pub fn wait_child(
    deadline: Option<u64>,
    flags: u64,
    which: jobctl::Which,
) -> Result<(u32, Event), WaitError> {
    let d = irq_save();
    let r = loop {
        let mut s = SCHED.lock();
        let c = s.current();
        let me = s.threads[c].tgid;
        if let Some(i) = s
            .exits
            .iter()
            .position(|e| e.parent == me && which.includes(e.child, e.group))
        {
            let e = s.exits.remove(i);
            break Ok((e.child, Event::Ended(e.code)));
        }
        let (mut any, mut changed) = (false, None);
        for t in s.threads.iter_mut().filter(|t| {
            t.parent == Some(me) && t.state != State::Dead && which.includes(t.id, t.group)
        }) {
            any = true;
            // one that was killed is about to end: that is what the parent is told
            if !t.killed
                && let Some(change) = t.control.report(flags)
            {
                changed = Some((t.id, Event::Changed(change)));
                break;
            }
        }
        if let Some(found) = changed {
            break Ok(found);
        }
        if !any {
            break Err(WaitError::NoChild);
        }
        if s.threads[c].killed || signal_waiting(&s, c) {
            break Err(WaitError::Killed);
        }
        if deadline_passed(deadline) {
            break Err(WaitError::Timeout);
        }
        s.threads[c].state = State::Blocked;
        s.threads[c].deadline = deadline;
        drop(s);
        schedule();
        with_current(|t| t.deadline = None);
    };
    irq_restore(d);
    r
}

/// Marks the calling thread Blocked. Call while holding the lock of the object it waits on (lock
/// order is always object lock, then SCHED), so a wake cannot slip in before the state change.
///
/// A killed user thread is left running instead: [block] then returns at once and the caller's loop
/// sees the kill. The check is under the lock [kill] takes, so a kill cannot fall between them.
///
/// A thread with a signal waiting, or whose capability was taken back, is left running too, and false is
/// returned: a wait that either is to cut short must not start after it happened (it would wait through
/// it). Every caller's loop checks [interrupted].
pub fn set_blocked(deadline: Option<u64>) -> bool {
    without_irq(|| {
        let mut s = SCHED.lock();
        let c = s.current();
        if wait_is_over(&s, c) {
            return false;
        }
        let t = &mut s.threads[c];
        if t.may_wait() {
            t.state = State::Blocked;
            t.deadline = deadline;
        }
        true
    })
}

/// Sleeps until the next timer tick, also when the calling thread has been killed. For waits that
/// must run to completion before the thread may die, such as a disk request already handed to the
/// device: [set_blocked] leaves a killed thread running, which would turn such a wait into a spin
/// with interrupts masked. The caller bounds the wait itself.
pub fn sleep_tick_uninterruptible() {
    without_irq(|| {
        {
            let mut s = SCHED.lock();
            let c = s.current();
            s.threads[c].state = State::Sleeping(crate::irq::ticks() + 1);
        }
        schedule();
    })
}

/// Records that the calling thread receives on `ep`, so the endpoint is told when it exits. False if an
/// unprivileged thread is registered with [MAX_SERVING] others.
pub fn note_serving(ep: &Arc<crate::ipc::Ep>) -> bool {
    with_current(|t| {
        // once per endpoint, however often a receive times out and is tried again
        t.serving
            .retain(|w| w.strong_count() > 0 && !core::ptr::eq(w.as_ptr(), Arc::as_ptr(ep)));
        if t.serving.len() >= MAX_SERVING && t.ident.class != sandbox::Class::System {
            return false;
        }
        t.serving.push(Arc::downgrade(ep));
        true
    })
}

/// Undoes [note_serving].
pub fn forget_serving(ep: &Arc<crate::ipc::Ep>) {
    with_current(|t| {
        t.serving
            .retain(|w| !core::ptr::eq(w.as_ptr(), Arc::as_ptr(ep)))
    });
}

/// Gives up the CPU after set_blocked(). Returns when woken, killed, or spuriously: callers must
/// re-check their condition in a loop.
pub fn block() {
    let d = irq_save();
    schedule();
    irq_restore(d);
    with_current(|t| {
        debug_assert!(t.state == State::Running);
        t.deadline = None;
    });
}

/// Tick count at which a timeout of ms milliseconds expires (rounded up, plus one tick of slack).
pub fn deadline_after_ms(ms: u64) -> u64 {
    crate::irq::ticks() + ms.div_ceil(1000 / crate::irq::HZ) + 1
}

pub fn deadline_passed(deadline: Option<u64>) -> bool {
    deadline.is_some_and(|d| crate::irq::ticks() >= d)
}

/// Makes a blocked thread runnable (no effect if it is not blocked).
pub fn wake(id: u32) {
    let woke = without_irq(|| {
        let mut s = SCHED.lock();
        match s.threads.iter_mut().find(|t| t.id == id) {
            Some(t) if t.state == State::Blocked => {
                t.wake_up(crate::irq::ticks());
                true
            }
            _ => false,
        }
    });
    if woke {
        kick_idle();
    }
}

/// Hands a message to a blocked receiver; gives the message back if the receiver is gone.
pub fn deliver(id: u32, msg: crate::ipc::Msg) -> Result<(), crate::ipc::Msg> {
    let r = without_irq(|| {
        let mut s = SCHED.lock();
        match s.threads.iter_mut().find(|t| t.id == id) {
            Some(t) if t.state == State::Blocked => {
                t.mailbox = Some(msg);
                t.wake_up(crate::irq::ticks());
                Ok(())
            }
            _ => Err(msg),
        }
    });
    if r.is_ok() {
        kick_idle();
    }
    r
}

/// Tells a thread that somebody whom it could not send to is receiving now. It is remembered until its
/// next glance (see [crate::ipc::recv]).
pub fn nudge(id: u32) {
    without_irq(|| {
        if let Some(t) = SCHED.lock().threads.iter_mut().find(|t| t.id == id) {
            t.nudged = true;
        }
    });
    wake(id);
}

/// Was the current thread nudged since it last asked?
pub fn take_nudge() -> bool {
    with_current(|t| core::mem::take(&mut t.nudged))
}

/// Between [set_blocked] and [block]: a nudge that came before the thread counted as blocked did not wake
/// it, so it does not go to sleep now.
pub fn stay_awake_if_nudged() {
    if let Some(id) = with_current(|t| t.nudged.then_some(t.id)) {
        wake(id);
    }
}

/// Takes the message delivered to the current thread, if any.
pub fn take_mailbox() -> Option<crate::ipc::Msg> {
    with_current(|t| t.mailbox.take())
}
