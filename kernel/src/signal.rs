//! Signals: a process can ask to be told, with a function of its own, that another process (or it
//! itself) sent it signal n.
//!
//! `kill(pid, sig)` marks the signal pending on the target process, and one of its threads that does
//! not block it (the first, if it can) runs the handler the next time it returns to user mode: from a
//! system call, or, for a program that never makes one, from the timer interrupt (the vector for
//! interrupts from EL0 saves every register for this). A system call that waits (sleep, a futex wait,
//! receive and send, wait, a pipe, console or socket read) is woken and returns EINTR, or, for a
//! handler installed with [SA_RESTART], is made again once the handler is done (not sleep and futex
//! waits, which have a timeout of their own). A signal whose action is to be ignored is dropped when
//! it is sent. A parent that asked gets [SIGCHLD] when a child ends, and a memory access the kernel
//! refuses raises [SIGSEGV] if there is a handler for it.
//!
//! SIGSTOP stops the process, and so do SIGTSTP, SIGTTIN and SIGTTOU unless it handles, ignores or
//! blocks them. The stop is a state of the process, set when the signal is sent
//! ([sched::stop_process]), and its threads act on it in one place only: [leave_kernel], on the way
//! back to user mode. A thread in a system call is not woken for it. It finishes the call, takes the
//! answer it waits for, lets go of what it holds, and stops then. SIGCONT continues the process,
//! whatever it does about the signal; other signals wait until then and interrupt nothing. SIGKILL
//! and the end of the job do not wait. The parent gets SIGCHLD for a stop and a continue unless it set
//! [SA_NOCLDSTOP], and can wait for either. Which signals stop, what takes back what and who is told is
//! decided in [jobctl].
//!
//! A handler does not run between a request to a service and the answer ([sched::owed_an_answer]): it
//! runs when the call is done. A signal that ends the process does not wait for that.
//!
//! Delivery builds a [SigFrame] on the user stack: every register of the interrupted code, its stack
//! pointer, its signal mask and its FP/SIMD registers. The handler is entered with the signal number
//! in x0, the frame's address in x1 and the stack pointer on the frame (so it is 16-byte aligned and
//! below everything the interrupted code owned), and returns to the `restorer` the program gave,
//! which calls `SYS_SIGRETURN`. That reads the frame back from the user stack: nothing in it is
//! trusted. The flags are cut down to the condition codes, so a forged frame cannot return to a
//! mode with more rights, and the return address is only ever a user address (EL0 cannot run kernel
//! pages). The handler's own signal and the ones it names are blocked until it returns.
//!
//! The handlers are kept in the address space (so threads share them, a fork copies them and exec
//! starts with none). The pending set belongs to the process, the blocked set and the alternate
//! stack ([set_stack]) to the thread.
use crate::mm::uspace::{USER_HI, USER_LO};
use crate::sched;
use crate::syscall::Frame;

/// Signals are numbered 1 to 31, as on Linux.
pub const NSIG: usize = 32;
pub const SIGKILL: u64 = 9;
pub const SIGHUP: u64 = 1;
pub const SIGSTOP: u64 = jobctl::SIGSTOP;
pub const SIGSEGV: u64 = 11;
pub const SIGCHLD: u64 = 17;
/// Flags of an action, with the values they have on Linux. The first only means something for
/// [SIGCHLD]: not when a child stops or continues.
pub const SA_NOCLDSTOP: u64 = 1;
pub const SA_ONSTACK: u64 = 0x0800_0000;
pub const SA_RESTART: u64 = 0x1000_0000;
/// The smallest alternate stack: room for a frame and a little for the handler.
pub const MIN_SIG_STACK: u64 = 2048;
/// The default action of these is to do nothing; of [jobctl::STOPS], to stop the process; of every
/// other signal, to end it.
const IGNORED_BY_DEFAULT: u64 = 1 << 17 | 1 << 18 | 1 << 23 | 1 << 28; // CHLD, CONT, URG, WINCH

/// What a process asked to happen for one signal.
#[derive(Clone, Copy, Default, Debug)]
pub struct SigAction {
    /// 0 = the default action, 1 = ignore, else the address of the handler.
    pub handler: u64,
    /// Where the handler returns to: code that calls SYS_SIGRETURN.
    pub restorer: u64,
    /// Signals blocked while the handler runs, besides its own.
    pub mask: u64,
    /// [SA_ONSTACK], [SA_RESTART] and [SA_NOCLDSTOP].
    pub flags: u64,
}

const EINVAL: u64 = (-22i64) as u64;
pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;

/// What is on the user stack while a handler runs.
#[repr(C)]
struct SigFrame {
    magic: u64,
    /// x0..x30, the return address, the flags, a pad word: the layout of [Frame].
    regs: [u64; 34],
    sp: u64,
    mask: u64,
    fp: sched::FpState,
}

const MAGIC: u64 = 0x5349_4746_5241_4d45; // "SIGFRAME"
const FRAME_BYTES: usize = core::mem::size_of::<SigFrame>();

const _: () = assert!(core::mem::size_of::<Frame>() == 34 * 8);
const _: () = assert!(FRAME_BYTES.is_multiple_of(16));

fn user_address(a: u64) -> bool {
    (USER_LO as u64..USER_HI as u64).contains(&a) && a.is_multiple_of(4)
}

/// Why a signal call failed.
pub enum SigError {
    Invalid,
}

/// SYS_SIGACTION: sets what happens on `sig`. Returns the old handler.
pub fn set_action(
    sig: u64,
    handler: u64,
    restorer: u64,
    mask: u64,
    flags: u64,
) -> Result<u64, SigError> {
    if flags & !(SA_ONSTACK | SA_RESTART | SA_NOCLDSTOP) != 0 {
        return Err(SigError::Invalid);
    }
    if !(1..NSIG as u64).contains(&sig) || sig == SIGKILL || sig == SIGSTOP {
        return Err(SigError::Invalid);
    }
    if handler > SIG_IGN && !(user_address(handler) && user_address(restorer)) {
        return Err(SigError::Invalid);
    }
    let Some(space) = sched::with_current(|t| t.space.clone()) else {
        return Err(SigError::Invalid);
    };
    let mut s = space.lock();
    let old = s.sig[sig as usize].handler;
    s.sig[sig as usize] = SigAction {
        handler,
        restorer,
        mask: mask & !(1 << SIGKILL | 1 << SIGSTOP),
        flags,
    };
    Ok(old)
}

/// SYS_SIGPROCMASK: how = 0 adds `set` to the blocked signals, 1 removes it, 2 replaces them. Returns
/// the old set. SIGKILL and SIGSTOP are never blocked.
pub fn set_mask(how: u64, set: u64) -> Result<u64, SigError> {
    let set = set & !(1 << SIGKILL | 1 << SIGSTOP) & !1 & u64::from(u32::MAX);
    sched::with_current(|t| {
        let old = t.sig_blocked;
        t.sig_blocked = match how {
            0 => old | set,
            1 => old & !set,
            2 => set,
            _ => return Err(SigError::Invalid),
        };
        Ok(old)
    })
}

/// SYS_SIGALTSTACK: sets the calling thread's alternate signal stack to [base, base + size), or removes
/// it (size 0). Refused while a handler is running on the present one.
pub fn set_stack(base: u64, size: u64) -> Result<(), SigError> {
    if size != 0 {
        let end = base.checked_add(size).ok_or(SigError::Invalid)?;
        if size < MIN_SIG_STACK || base < USER_LO as u64 || end > USER_HI as u64 {
            return Err(SigError::Invalid);
        }
    }
    let sp = user_sp();
    sched::with_current(|t| {
        if on_stack(t.sig_stack, sp) {
            return Err(SigError::Invalid);
        }
        t.sig_stack = if size == 0 { (0, 0) } else { (base, size) };
        Ok(())
    })
}

fn on_stack((base, size): (u64, u64), sp: u64) -> bool {
    sp > base && sp - base <= size
}

fn user_sp() -> u64 {
    let sp: u64;
    // SAFETY: reads the user stack pointer of the calling thread.
    unsafe { core::arch::asm!("mrs {}, sp_el0", out(reg) sp, options(nomem, nostack)) };
    sp
}

/// Sends `sig` to the process `pid`, which the caller has checked it may. A signal the process
/// ignores is dropped here, so that it cuts no wait short. A stop that the process does nothing
/// about, and a continue, take effect here.
pub fn raise(pid: u32, sig: u64) {
    let Some(space) = sched::space_of(pid) else {
        return;
    };
    let default = space.lock().sig[sig as usize].handler == SIG_DFL;
    let drop_it = ignored(&space, sig);
    drop(space);
    if default && jobctl::stops(sig) {
        return tell_parent(sched::stop_process(pid, sig));
    }
    if drop_it {
        sched::ignore_signal(pid, sig);
    } else {
        sched::post_signal(pid, sig, default);
    }
    if sig == jobctl::SIGCONT {
        tell_parent(sched::continue_process(pid));
    }
}

/// SIGCHLD for a child that stopped or was continued.
fn tell_parent(parent: Option<u32>) {
    let Some(pid) = parent else {
        return;
    };
    let wanted = sched::space_of(pid)
        .is_some_and(|space| space.lock().sig[SIGCHLD as usize].flags & SA_NOCLDSTOP == 0);
    if wanted {
        raise(pid, SIGCHLD);
    }
}

/// Sends `sig` to one thread of the calling process: that thread runs the handler, or keeps the signal
/// pending while it blocks it. False if the process has no such live thread.
pub fn raise_thread(thread: u32, sig: u64) -> bool {
    let Some(space) = sched::with_current(|t| t.space.clone()) else {
        return false;
    };
    let default = space.lock().sig[sig as usize].handler == SIG_DFL;
    let drop_it = ignored(&space, sig);
    drop(space);
    let fatal = default && !jobctl::stops(sig);
    sched::post_thread_signal(thread, if drop_it { 0 } else { sig }, fatal)
}

/// Would `sig` do nothing now, because the calling thread blocks it or the process ignores it?
pub fn unheard(sig: u64) -> bool {
    let Some((space, blocked)) = sched::with_current(|t| Some((t.space.clone()?, t.sig_blocked)))
    else {
        return true;
    };
    blocked >> sig & 1 != 0 || space.lock().sig[sig as usize].handler == SIG_IGN
}

fn ignored(space: &alloc::sync::Arc<spin::Mutex<crate::mm::uspace::AddrSpace>>, sig: u64) -> bool {
    let handler = space.lock().sig[sig as usize].handler;
    handler == SIG_IGN || handler == SIG_DFL && IGNORED_BY_DEFAULT >> sig & 1 == 1
}

/// The last thing a thread does in the kernel, on every way back to user mode: it ends here if it was
/// killed, stays here while its process is stopped, and runs the handler of a signal that waits.
/// `restart` is the first argument of a system call that failed with EINTR and may be made again;
/// `always`: it is, unless a handler without [SA_RESTART] runs.
pub fn leave_kernel(f: &mut Frame, restart: Option<u64>, always: bool) {
    let mut held = always;
    loop {
        match sched::hold_while_stopped() {
            sched::Hold::Killed => sched::exit_current(sched::EXIT_KILLED),
            sched::Hold::Continued => held = true,
            sched::Hold::None => {}
        }
        match deliver(f, restart) {
            Delivered::Stop => {}
            Delivered::Handler => return,
            Delivered::Nothing => break,
        }
    }
    // a call that was cut short for the stop alone is made again: the program does not notice
    if let Some(a0) = restart.filter(|_| held) {
        make_again(f, a0);
    }
}

/// Returns to the svc instruction instead of behind it, with the first argument put back.
fn make_again(f: &mut Frame, a0: u64) {
    f.x[0] = a0;
    f.elr -= 4;
}

/// What [deliver] did.
enum Delivered {
    /// No signal waited, or one the process ignores.
    Nothing,
    /// The thread returns to user mode in a handler.
    Handler,
    /// The default action of a stop signal: there may be a stop to act on, and another signal.
    Stop,
}

/// Runs the handler of the lowest pending signal that the thread does not block, if there is one, by
/// changing the registers it returns to user mode with (see [leave_kernel]).
fn deliver(f: &mut Frame, restart: Option<u64>) -> Delivered {
    let Some((sig, space)) = sched::take_signal() else {
        return Delivered::Nothing;
    };
    let act = space.lock().sig[sig as usize];
    match act.handler {
        SIG_IGN => Delivered::Nothing,
        SIG_DFL if jobctl::stops(sig) => {
            drop(space);
            tell_parent(sched::stop_process(sched::current_pid(), sig));
            Delivered::Stop
        }
        SIG_DFL => {
            if IGNORED_BY_DEFAULT >> sig & 1 == 0 {
                // exit_process does not return, so nothing may be left to drop: the space would leak
                drop(space);
                sched::exit_process(128 + sig)
            }
            Delivered::Nothing
        }
        _ => {
            if let Some(a0) = restart.filter(|_| act.flags & SA_RESTART != 0) {
                // the handler returns to the svc instruction, with the registers it was given
                make_again(f, a0);
            }
            if !enter_handler(f, sig, act, &space) {
                drop(space);
                crate::syscall::report(format_args!(
                    "user fault in pid {}: no room on the stack for a signal frame - process killed",
                    500 + sched::current_pid()
                ));
                sched::exit_process(sched::EXIT_FAULT)
            }
            Delivered::Handler
        }
    }
}

/// A memory access of the calling thread at `addr` was refused: runs its SIGSEGV handler if it has one
/// and does not block the signal (as it does while the handler runs, so a fault there is final).
/// False: the fault is for the caller to report.
pub fn deliver_fault(f: &mut Frame, addr: u64) -> bool {
    let Some((space, blocked)) = sched::with_current(|t| Some((t.space.clone()?, t.sig_blocked)))
    else {
        return false;
    };
    let act = space.lock().sig[SIGSEGV as usize];
    if act.handler <= SIG_IGN || blocked >> SIGSEGV & 1 != 0 {
        return false;
    }
    let done = enter_handler(f, SIGSEGV, act, &space);
    if done {
        f.x[2] = addr;
    }
    done
}

/// Builds the frame for `sig` on the user stack and points `f` at the handler. False: the frame could
/// not be written.
fn enter_handler(
    f: &mut Frame,
    sig: u64,
    act: SigAction,
    space: &alloc::sync::Arc<spin::Mutex<crate::mm::uspace::AddrSpace>>,
) -> bool {
    let mut sf = SigFrame {
        magic: MAGIC,
        regs: [0; 34],
        sp: user_sp(),
        mask: 0,
        fp: sched::FpState::ZERO,
    };
    // SAFETY: Frame is 34 u64 (checked above); regs has room for them.
    unsafe {
        core::ptr::copy_nonoverlapping(
            core::ptr::from_ref(f).cast::<u64>(),
            sf.regs.as_mut_ptr(),
            34,
        )
    };
    let (mask, alt) = sched::with_current(|t| (t.sig_blocked, t.sig_stack));
    sf.mask = mask;
    sched::fp_capture(&mut sf.fp);
    // the alternate stack, unless the thread is already on it (a handler interrupting a handler)
    let top = if act.flags & SA_ONSTACK != 0 && alt.1 != 0 && !on_stack(alt, sf.sp) {
        alt.0 + alt.1
    } else {
        sf.sp
    };
    let at = (top as usize).wrapping_sub(FRAME_BYTES) & !15;
    // SAFETY: SigFrame is plain data with no padding that matters; viewed as bytes to copy out.
    let bytes =
        unsafe { core::slice::from_raw_parts(core::ptr::from_ref(&sf).cast::<u8>(), FRAME_BYTES) };
    if at < USER_LO || !space.lock().write(at, bytes) {
        return false;
    }
    sched::with_current(|t| {
        t.sig_blocked |= (act.mask | 1 << sig) & !(1 << SIGKILL | 1 << SIGSTOP)
    });
    f.x[0] = sig;
    f.x[1] = at as u64;
    f.x[30] = act.restorer;
    f.elr = act.handler;
    f.spsr = 0;
    // SAFETY: the handler runs on the stack below the frame, which is mapped (just written).
    unsafe { core::arch::asm!("msr sp_el0, {}", in(reg) at as u64, options(nomem, nostack)) };
    true
}

/// SYS_SIGRETURN: puts back what the frame under the stack pointer holds. A caller that has no such
/// frame there (it is not in a handler, or the stack pointer moved) gets EINVAL and nothing changes.
/// Returns the restored x0, which the system call hands back unchanged.
pub fn sigreturn(f: &mut Frame) -> u64 {
    let mut sp: u64;
    // SAFETY: reads the user stack pointer of the calling thread.
    unsafe { core::arch::asm!("mrs {}, sp_el0", out(reg) sp, options(nomem, nostack)) };
    let space = sched::with_current(|t| t.space.clone());
    let bytes = space.and_then(|s| s.lock().read(sp as usize, FRAME_BYTES));
    let sf = bytes.filter(|b| u64::from_ne_bytes(b[..8].try_into().unwrap_or([0; 8])) == MAGIC);
    let Some(bytes) = sf else {
        return EINVAL;
    };
    // SAFETY: bytes holds FRAME_BYTES bytes; SigFrame is plain data for which every bit pattern is
    // valid; read_unaligned copes with the Vec's alignment.
    let sf: SigFrame = unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast()) };
    // SAFETY: Frame is 34 u64 (checked above).
    unsafe {
        core::ptr::copy_nonoverlapping(sf.regs.as_ptr(), core::ptr::from_mut(f).cast::<u64>(), 34)
    };
    // only the condition codes come back: no other mode, no masked interrupts
    f.spsr = sf.regs[32] & 0xf000_0000;
    sp = sf.sp;
    // SAFETY: any value is allowed as a user stack pointer: a bad one faults in user mode.
    unsafe { core::arch::asm!("msr sp_el0, {}", in(reg) sp, options(nomem, nostack)) };
    sched::fp_load(&sf.fp);
    sched::with_current(|t| t.sig_blocked = sf.mask & !(1 << SIGKILL | 1 << SIGSTOP));
    f.x[0]
}
