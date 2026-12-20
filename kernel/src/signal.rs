//! Signals: a process can ask to be told, with a function of its own, that another process (or it
//! itself) sent it signal n.
//!
//! `kill(pid, sig)` marks the signal pending on the first thread of the target; the target runs its
//! handler the next time it returns to user mode: from a system call, or, for a program that never
//! makes one, from the timer interrupt (the vector for interrupts from EL0 saves every register for
//! this). A system call that waits (sleep, a futex wait) is woken and returns EINTR, so a handler
//! does not wait for the timeout.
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
//! starts with none). The pending and blocked sets belong to the thread.
use crate::mm::uspace::{USER_HI, USER_LO};
use crate::sched;
use crate::syscall::Frame;

/// Signals are numbered 1 to 31, as on Linux.
pub const NSIG: usize = 32;
pub const SIGKILL: u64 = 9;
pub const SIGSTOP: u64 = 19;
/// The default action of these is to do nothing; of every other signal, to end the process.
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
pub fn set_action(sig: u64, handler: u64, restorer: u64, mask: u64) -> Result<u64, SigError> {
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

/// Is a signal waiting that the calling thread does not block?
pub fn pending() -> bool {
    sched::with_current(|t| t.sig_pending & !t.sig_blocked != 0)
}

/// Runs the handler of the lowest pending signal that is not blocked, if there is one, by changing
/// the registers the thread returns to user mode with. Called on the way back to EL0.
pub fn deliver(f: &mut Frame) {
    let Some((sig, space)) = sched::with_current(|t| {
        let ready = t.sig_pending & !t.sig_blocked;
        if ready == 0 {
            return None;
        }
        let sig = u64::from(ready.trailing_zeros());
        t.sig_pending &= !(1 << sig);
        Some((sig, t.space.clone()?))
    }) else {
        return;
    };
    let act = space.lock().sig[sig as usize];
    match act.handler {
        SIG_IGN => {}
        SIG_DFL => {
            if IGNORED_BY_DEFAULT >> sig & 1 == 0 {
                // exit_current does not return, so nothing may be left to drop: the space would leak
                drop(space);
                sched::exit_current(128 + sig)
            }
        }
        handler => {
            let mut sf = SigFrame {
                magic: MAGIC,
                regs: [0; 34],
                sp: 0,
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
            // SAFETY: reads the user stack pointer of the calling thread.
            unsafe { core::arch::asm!("mrs {}, sp_el0", out(reg) sf.sp, options(nomem, nostack)) };
            sf.mask = sched::with_current(|t| t.sig_blocked);
            sched::fp_capture(&mut sf.fp);
            let at = (sf.sp as usize).wrapping_sub(FRAME_BYTES) & !15;
            // SAFETY: SigFrame is plain data with no padding that matters; viewed as bytes to copy out.
            let bytes = unsafe {
                core::slice::from_raw_parts(core::ptr::from_ref(&sf).cast::<u8>(), FRAME_BYTES)
            };
            let written = at >= USER_LO && space.lock().write(at, bytes);
            if !written {
                drop(space);
                crate::println!(
                    "user fault in pid {}: no room on the stack for a signal frame - process killed",
                    500 + sched::with_current(|t| t.tgid)
                );
                sched::exit_current(sched::EXIT_FAULT)
            }
            sched::with_current(|t| {
                t.sig_blocked |= (act.mask | 1 << sig) & !(1 << SIGKILL | 1 << SIGSTOP)
            });
            f.x[0] = sig;
            f.x[1] = at as u64;
            f.x[30] = act.restorer;
            f.elr = handler;
            f.spsr = 0;
            // SAFETY: the handler runs on the stack below the frame, which is mapped (just written).
            unsafe {
                core::arch::asm!("msr sp_el0, {}", in(reg) at as u64, options(nomem, nostack))
            };
        }
    }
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
