#![no_std]
#![no_main]

use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering::*};
use userland::*;

/// Signals. Roles:
///
/// - no argument: the parent. Runs the checks that need only itself (a handler for a signal it
///   sends itself, blocking, ignoring, the numbers that are refused) and starts a child for each
///   check that needs two processes, killing or signalling it from outside.
/// - `child KIND`: one of the checks the parent makes from outside.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let Ok(a) = args(ptr, len) else { exit(100) };
    match (a.get(0), a.get(1)) {
        (Some("child"), Some(kind)) => child(kind),
        _ => parent(),
    }
}

fn check(ok: bool, code: u64, what: &str) {
    if !ok {
        print("sigcheck: ");
        print(what);
        print("\n");
        exit(code);
    }
}

/// The signal numbers the handler has seen, as a bit set, and how often it ran.
static SEEN: AtomicU64 = AtomicU64::new(0);
static RUNS: AtomicU64 = AtomicU64::new(0);
/// The stack pointer the handler ran with and the frame address it was given.
static HANDLER_SP: AtomicU64 = AtomicU64::new(0);
static HANDLER_FRAME: AtomicU64 = AtomicU64::new(0);

extern "C" fn on_signal(sig: u64, frame: u64) {
    SEEN.fetch_or(1 << sig, SeqCst);
    RUNS.fetch_add(1, SeqCst);
    let sp: u64;
    // SAFETY: reads the stack pointer.
    unsafe { asm!("mov {}, sp", out(reg) sp, options(nomem, nostack)) };
    HANDLER_SP.store(sp, SeqCst);
    HANDLER_FRAME.store(frame, SeqCst);
    // use the registers the interrupted code may be using: the kernel must put them back
    // SAFETY: only clobbers caller-saved registers (v16 is one, so the handler itself does not put it back).
    unsafe {
        asm!(
            ".arch_extension fp",
            ".arch_extension simd",
            "movi v16.16b, #0xff",
            "mov x9, #0x5555",
            "mov x10, #0x6666",
            out("x9") _,
            out("x10") _,
            out("v16") _,
            options(nostack)
        )
    };
}

extern "C" fn on_signal_slow(sig: u64, _frame: u64) {
    SEEN.fetch_or(1 << sig, SeqCst);
    RUNS.fetch_add(1, SeqCst);
}

fn parent() -> ! {
    own_signals();
    let me = getpid() as i64;
    let _ = me;
    // the children say through a word of shared memory that they are ready for the signal
    let shm = shm_create(1);
    check(shm >= 0, 18, "shm_create failed");
    let m = mmap(
        0,
        PAGE_SIZE,
        PROT_READ | PROT_WRITE | MAP_SHARED,
        shm as u64,
        0,
    );
    check(m > 0, 19, "mapping shared memory failed");
    // SAFETY: m is the start of a page just mapped for this process, valid for a byte.
    let ready = unsafe { core::sync::atomic::AtomicU8::from_ptr(m as *mut u8) };
    for kind in [
        "spin",
        "sleep",
        "futex",
        "default",
        "ignore",
        "registers",
        "forged-spsr",
        "no-frame",
        "no-room",
    ] {
        ready.store(0, SeqCst);
        let pid = spawn_args("sigcheck", &["child", kind], shm as u64, 8 | 16);
        check(pid > 0, 20, "cannot start a child");
        if !matches!(kind, "forged-spsr" | "no-frame" | "no-room") {
            let t0 = uptime_ms();
            while ready.load(SeqCst) == 0 {
                check(uptime_ms() < t0 + 20_000, 20, "a child never got ready");
                sleep_ms(5);
            }
            // a moment for it to reach the wait it is ready in (a signal that comes earlier is
            // not lost: it is delivered as the wait begins)
            sleep_ms(30);
        }
        match kind {
            "spin" | "sleep" | "futex" | "ignore" | "registers" => {
                let sig = if kind == "ignore" { SIGUSR1 } else { SIGUSR2 };
                check(
                    kill_signal(pid, sig) == 0,
                    21,
                    "cannot send a signal to a child",
                );
            }
            "default" => {
                check(kill_signal(pid, SIGTERM) == 0, 22, "cannot send SIGTERM");
            }
            _ => {}
        }
        let (got, code) = wait();
        check(got == pid, 23, "wrong child");
        match kind {
            "no-room" => check(
                code == 139,
                44,
                "a signal with no room for its frame did not end the process",
            ),
            "default" => check(
                code == 128 + SIGTERM as i64,
                24,
                "the default action of SIGTERM is not to end the process",
            ),
            "no-frame" => check(code == 0, 25, "sigreturn without a frame was not refused"),
            _ => {
                if code != 0 {
                    print("sigcheck: child ");
                    print(kind);
                    print(" ended with status ");
                    {
                        let mut buf = [b'0'; 4];
                        let c = (code as u64).min(9999);
                        buf[0] = b'0' + (c / 1000 % 10) as u8;
                        buf[1] = b'0' + (c / 100 % 10) as u8;
                        buf[2] = b'0' + (c / 10 % 10) as u8;
                        buf[3] = b'0' + (c % 10) as u8;
                        print(core::str::from_utf8(&buf).unwrap_or("?"));
                    }
                    print("\n");
                }
                check(code == 0, 26, "a child failed (see its line above)")
            }
        }
    }
    // a signal to a process that is not ours, or that is gone
    check(
        kill_signal(1, SIGUSR1) == -3,
        27,
        "signalled a process that is not a child",
    );
    check(
        kill_signal(getpid() as i64 + 500_000, SIGUSR1) == -3,
        28,
        "signalled a process that does not exist",
    );
    print("sigcheck: signals OK\n");
    exit(0)
}

/// What one process can do to itself.
fn own_signals() {
    let handler = on_signal as *const () as usize;
    check(
        sigaction(SIGKILL, handler, 0) == -22,
        1,
        "SIGKILL can be caught",
    );
    check(sigaction(19, handler, 0) == -22, 2, "SIGSTOP can be caught");
    check(sigaction(0, handler, 0) == -22, 3, "signal 0 can be caught");
    check(
        sigaction(32, handler, 0) == -22,
        4,
        "signal 32 can be caught",
    );
    check(
        sigaction(SIGUSR1, 0x1001, 0) == -22,
        5,
        "a handler in the null page was accepted",
    );
    check(sigaction(SIGUSR1, handler, 0) == 0, 6, "sigaction failed");
    let me = getpid() as i64;
    // a signal to itself runs the handler before the call returns
    let sp_before: u64;
    // SAFETY: reads the stack pointer.
    unsafe { asm!("mov {}, sp", out(reg) sp_before, options(nomem, nostack)) };
    check(kill_signal(me, SIGUSR1) == 0, 7, "kill of itself failed");
    check(
        SEEN.load(SeqCst) == 1 << SIGUSR1 && RUNS.load(SeqCst) == 1,
        8,
        "the handler did not run once",
    );
    // on its own stack frame, below what the interrupted code used, 16-byte aligned, frame at its top
    let (hsp, frame) = (HANDLER_SP.load(SeqCst), HANDLER_FRAME.load(SeqCst));
    check(
        hsp < sp_before && frame % 16 == 0 && hsp <= frame && frame - hsp < 4096,
        9,
        "the handler's stack is not below the interrupted code's",
    );
    // blocked: pending until unblocked, then runs at once
    let before = RUNS.load(SeqCst);
    check(sigprocmask(0, 1 << SIGUSR1) == 0, 10, "sigprocmask failed");
    check(kill_signal(me, SIGUSR1) == 0, 11, "kill of itself failed");
    yield_now();
    check(RUNS.load(SeqCst) == before, 12, "a blocked signal ran");
    check(
        sigprocmask(1, 1 << SIGUSR1) == 1 << SIGUSR1,
        13,
        "sigprocmask did not return the old set",
    );
    check(
        RUNS.load(SeqCst) == before + 1,
        14,
        "an unblocked signal did not run at once",
    );
    check(sigprocmask(2, 0) == 0, 15, "the mask was not empty");
    // SIGKILL can never be blocked
    check(sigprocmask(2, u64::MAX) == 0, 16, "sigprocmask failed");
    check(
        (sigprocmask(2, 0) as u64) == (u64::from(u32::MAX) & !(1 << SIGKILL) & !(1 << 19) & !1),
        17,
        "SIGKILL or SIGSTOP can be blocked",
    );
    // ignored: nothing runs
    check(sigaction(SIGUSR2, SIG_IGN, 0) == 0, 18, "sigaction failed");
    let before = RUNS.load(SeqCst);
    check(kill_signal(me, SIGUSR2) == 0, 19, "kill of itself failed");
    check(
        RUNS.load(SeqCst) == before,
        29,
        "an ignored signal ran a handler",
    );
    check(
        sigaction(SIGUSR2, SIG_DFL, 0) == SIG_IGN as i64,
        30,
        "the old handler was not reported",
    );
}

extern "C" fn quit(_: u64, _: u64) {
    exit(0)
}

/// Tells the parent that the signal handling of this child is in place.
fn ready() {
    let m = mmap(0, PAGE_SIZE, PROT_READ | PROT_WRITE | MAP_SHARED, 0, 0);
    check(m > 0, 43, "the child cannot map the ready word");
    // SAFETY: m is the start of a page just mapped for this process, valid for a byte.
    unsafe { core::sync::atomic::AtomicU8::from_ptr(m as *mut u8) }.store(1, SeqCst);
}

fn child(kind: &str) -> ! {
    match kind {
        // a program that makes no system calls: only the timer interrupt brings the signal in
        "spin" => {
            check(
                sigaction(SIGUSR2, on_signal_slow as *const () as usize, 0) == 0,
                30,
                "sigaction failed",
            );
            ready();
            let t0 = uptime_ms();
            while RUNS.load(SeqCst) == 0 {
                check(uptime_ms() < t0 + 20_000, 31, "the signal never arrived");
            }
            exit(0)
        }
        "sleep" => {
            check(
                sigaction(SIGUSR2, on_signal_slow as *const () as usize, 0) == 0,
                32,
                "sigaction failed",
            );
            ready();
            let t0 = uptime_ms();
            let r = syscall(SYS_SLEEP, 20_000, 0, 0);
            check(r == -4, 33, "the sleep was not interrupted");
            check(
                uptime_ms() < t0 + 5_000 && RUNS.load(SeqCst) == 1,
                34,
                "the sleep ran to its end or the handler did not run",
            );
            exit(0)
        }
        "futex" => {
            check(
                sigaction(SIGUSR2, on_signal_slow as *const () as usize, 0) == 0,
                35,
                "sigaction failed",
            );
            let word = core::sync::atomic::AtomicU32::new(0);
            ready();
            let t0 = uptime_ms();
            let r = futex_wait(&word, 0, 20_000);
            check(r == -4, 36, "the futex wait was not interrupted");
            check(
                uptime_ms() < t0 + 5_000 && RUNS.load(SeqCst) == 1,
                37,
                "the wait ran to its end or the handler did not run",
            );
            exit(0)
        }
        // no handler: the signal ends the process
        "default" => {
            ready();
            loop {
                sleep_ms(1000);
            }
        }
        "ignore" => {
            check(sigaction(SIGUSR1, SIG_IGN, 0) == 0, 38, "sigaction failed");
            ready();
            sleep_ms(700);
            exit(0)
        }
        // the interrupted code's registers, general and FP, come back exactly as they were
        "registers" => {
            check(
                sigaction(SIGUSR2, on_signal as *const () as usize, 0) == 0,
                39,
                "sigaction failed",
            );
            ready();
            let (a, b, v): (u64, u64, u64);
            // SAFETY: a loop of plain register arithmetic; x9 and x10 count the same, v16 holds a
            // pattern, until the handler has run. The handler overwrites x9, x10 and v16: if
            // the kernel does not put them back, they differ at the end.
            unsafe {
                asm!(
                    ".arch_extension fp",
                    ".arch_extension simd",
                    "mov x9, xzr",
                    "mov x10, xzr",
                    "movi v16.16b, #0x5a",
                    "1:",
                    "add x9, x9, #1",
                    "add x10, x10, #1",
                    "ldr {t}, [{runs}]",
                    "cbz {t}, 1b",
                    "mov {a}, x9",
                    "mov {b}, x10",
                    "mov {v}, v16.d[0]",
                    runs = in(reg) RUNS.as_ptr(),
                    t = out(reg) _,
                    a = out(reg) a,
                    b = out(reg) b,
                    v = out(reg) v,
                    out("x9") _,
                    out("x10") _,
                    out("v16") _,
                    options(nostack)
                )
            };
            check(
                a == b && a > 0,
                40,
                "general registers were not restored after the handler",
            );
            check(
                v == 0x5a5a_5a5a_5a5a_5a5a,
                41,
                "FP registers were not restored after the handler",
            );
            exit(0)
        }
        // a frame that was forged: valid in shape, but asks to return in kernel mode
        "forged-spsr" => {
            // the layout of the frame the kernel builds (see kernel/src/signal.rs)
            #[repr(C, align(16))]
            struct Forged {
                magic: u64,
                regs: [u64; 34],
                sp: u64,
                mask: u64,
                fp: [u8; 528],
            }
            const MAGIC: u64 = 0x5349_4746_5241_4d45;
            let mut frame = Forged {
                magic: MAGIC,
                regs: [0; 34],
                sp: 0,
                mask: 0,
                fp: [0; 528],
            };
            let sp: u64;
            // SAFETY: reads the stack pointer.
            unsafe { asm!("mov {}, sp", out(reg) sp, options(nomem, nostack)) };
            frame.sp = sp;
            frame.regs[32] = 0x5; // SPSR: EL1h with all the rest clear
            // Put the stack pointer on the frame and "return from a handler". The frame's return
            // address is the label below, set from inside this block (offset 8 + 31 * 8).
            // SAFETY: after the call, execution continues at the label, in user mode (the kernel
            // keeps only the condition codes of SPSR) with the stack pointer saved in the frame: the
            // original. Every other register is 0 then, which the code after the label does not mind
            // (it only ends the process).
            unsafe {
                asm!(
                    "adr x9, 2f",
                    "str x9, [{f}, #256]",
                    "mov sp, {f}",
                    "mov x8, #56",
                    "svc #0",
                    "2:",
                    f = in(reg) &mut frame as *mut Forged,
                    out("x8") _,
                    out("x9") _,
                    options(nostack)
                )
            };
            exit(0)
        }
        // sigreturn that was never asked for: no frame under the stack pointer
        "no-frame" => {
            let r: i64;
            // SAFETY: a system call the kernel must refuse: nothing under the stack pointer is a frame.
            unsafe {
                asm!("mov x8, #56", "svc #0", "mov {r}, x0", r = out(reg) r, out("x8") _, out("x0") _, options(nostack))
            };
            check(
                r == -22,
                42,
                "sigreturn without a frame did not fail with EINVAL",
            );
            exit(0)
        }
        // a signal sent while the stack pointer is in unmapped memory: no room for the frame, so
        // the process is ended (and nothing leaks)
        "no-room" => {
            check(
                sigaction(SIGUSR2, on_signal_slow as *const () as usize, 0) == 0,
                45,
                "sigaction failed",
            );
            let me = getpid();
            // SAFETY: the stack pointer points at unmapped memory from here on; the code after the
            // system call is never reached, because the kernel ends the process.
            unsafe {
                asm!(
                    "mov sp, {sp}",
                    "svc #0",
                    sp = in(reg) 0x30_0000u64,
                    in("x8") SYS_KILL,
                    in("x0") me,
                    in("x1") SIGUSR2,
                    options(noreturn)
                )
            }
        }
        _ => {
            let _ = quit;
            exit(101)
        }
    }
}
