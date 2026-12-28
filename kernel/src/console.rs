//! PL011 UART console (QEMU virt: 0x0900_0000).
//!
//! Output from several CPUs is serialised by a lock taken per `print!` / `write_bytes` call (with IRQs
//! masked, so an interrupt handler that prints cannot deadlock against the thread it interrupted), so
//! one call's text is never interleaved with another's. The fatal paths (panic, exception) print
//! through [_print] too: if the CPU already owns the lock (a panic inside a print) it prints without
//! it instead of deadlocking on itself.
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicUsize, Ordering};

/// Serialises output. Leaf lock: nothing else is taken while it is held (formatting arguments must
/// not print or take other locks).
static OUT: spin::Mutex<()> = spin::Mutex::new(());
/// CPU index + 1 of the lock holder, 0 when free; lets the holder re-enter (panic inside a print).
static OUT_OWNER: AtomicUsize = AtomicUsize::new(0);

/// Runs f holding the output lock, with IRQs masked.
fn with_out(f: impl FnOnce()) {
    let d = crate::sched::irq_save();
    let me = crate::cpu::cpu_id() + 1;
    if OUT_OWNER.load(Ordering::Relaxed) == me {
        // this CPU already holds the lock further up the stack: a fatal error while printing
        f();
    } else {
        let _g = OUT.lock();
        OUT_OWNER.store(me, Ordering::Relaxed);
        f();
        OUT_OWNER.store(0, Ordering::Relaxed);
    }
    crate::sched::irq_restore(d);
}

const UART0: *mut u32 = crate::mm::mmio(0x0900_0000) as *mut u32;

pub struct Uart;

impl Write for Uart {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if b == b'\n' {
                put(b'\r');
            }
            put(b);
        }
        Ok(())
    }
}

fn put(b: u8) {
    // SAFETY: UART0 is a fixed device MMIO address on the QEMU virt machine, mapped in the device gigabyte.
    unsafe { UART0.write_volatile(b as u32) };
}

/// PL011 flag register and line control register offsets (in bytes from the base).
const UARTFR: usize = 0x18;
const UARTLCRH: usize = 0x2c;
const FR_RXFE: u32 = 1 << 4;
/// LCRH: 8 data bits (WLEN = 0b11) and the 16-byte FIFOs enabled, so input typed or pasted between
/// two timer ticks is not lost to the one-byte holding register.
const LCRH_8N1_FIFO: u32 = (0b11 << 5) | (1 << 4);

/// Receive side: bytes drained from the UART wait here for console_read.
static RX: spin::Mutex<conin::RxRing> = spin::Mutex::new(conin::RxRing::new());

fn uart_reg(off: usize) -> *mut u32 {
    (UART0 as usize + off) as *mut u32
}

/// Enables the receive FIFO. Call once at boot.
pub fn init_rx() {
    // SAFETY: LCRH is a PL011 register inside the UART's mapped device page.
    unsafe { uart_reg(UARTLCRH).write_volatile(LCRH_8N1_FIFO) };
}

/// Moves everything the UART has received into the ring. Called from the timer interrupt and by
/// readers; the caller must have interrupts masked (the ring lock is never held with them enabled).
pub fn poll_rx() {
    let mut ring = RX.lock();
    // bounded: a UART that never reports empty cannot hang the interrupt handler
    for _ in 0..4096 {
        // SAFETY: FR is a PL011 register inside the UART's mapped device page.
        if unsafe { uart_reg(UARTFR).read_volatile() } & FR_RXFE != 0 {
            return;
        }
        // SAFETY: reading DR pops one received word from the UART FIFO.
        ring.feed_dr(unsafe { UART0.read_volatile() });
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReadError {
    /// Input was lost since the last read (ring full or a damaged byte); nothing was consumed.
    Lost,
    Timeout,
    Killed,
}

/// Reads at least one and at most out.len() bytes of console input, waiting until one arrives, the
/// deadline passes (a tick count, see sched::deadline_after_ms) or the calling process is killed.
/// A deadline that has already passed still returns bytes that are waiting.
pub fn read(out: &mut [u8], deadline: Option<u64>) -> Result<usize, ReadError> {
    let d = crate::sched::irq_save();
    let r = read_masked(out, deadline);
    crate::sched::irq_restore(d);
    r
}

fn read_masked(out: &mut [u8], deadline: Option<u64>) -> Result<usize, ReadError> {
    loop {
        // before anything is taken: a reader that was killed (its session ended) must not swallow
        // input that is meant for the next one, such as a name typed at the login prompt
        // nor may one whose process is stopped: what is typed then is for whoever stopped it. The call
        // is made again when it continues (see [crate::signal::leave_kernel]).
        if crate::sched::interrupted() || crate::sched::stopping() {
            return Err(ReadError::Killed);
        }
        poll_rx();
        {
            let mut ring = RX.lock();
            if ring.take_lost() {
                return Err(ReadError::Lost);
            }
            if !ring.is_empty() {
                return Ok(ring.read(out));
            }
        }
        if crate::sched::deadline_passed(deadline) {
            return Err(ReadError::Timeout);
        }
        // Sleep until the next timer tick (which drains the UART) or the caller's deadline, then
        // look again: the tick may have woken us with nothing to read.
        let next_tick = crate::irq::ticks() + 1;
        crate::sched::set_blocked(Some(deadline.map_or(next_tick, |d| d.min(next_tick))));
        crate::sched::block();
    }
}

/// A long write is split after the last line end within this many bytes.
const WRITE_CHUNK: usize = 512;
/// Most bytes written to the UART in one hold of the output lock. A line up to this long is never
/// split, so output from other processes cannot land in the middle of it.
const MAX_LINE: usize = 2048;

/// Writes raw bytes (user program output) to the UART. A long write goes out in chunks of whole
/// lines, with the lock released and interrupts let in between them (only a line longer than
/// [MAX_LINE] is split); it stops early if the calling process is killed, or once `gone` says that the
/// caller may not write any more (asked under the output lock: it must take none). Returns how many bytes
/// went out.
pub fn write_bytes(data: &[u8], gone: impl Fn() -> bool) -> usize {
    let mut b = data;
    loop {
        let n = if b.len() <= WRITE_CHUNK {
            b.len()
        } else {
            let end = |i: usize| i + 1;
            match b[..WRITE_CHUNK].iter().rposition(|&c| c == b'\n') {
                Some(i) => end(i),
                None => {
                    let cap = b.len().min(MAX_LINE);
                    b[..cap].iter().position(|&c| c == b'\n').map_or(cap, end)
                }
            }
        };
        let (now, rest) = b.split_at(n);
        let mut stopped = false;
        with_out(|| {
            stopped = gone();
            if stopped {
                return;
            }
            for &c in now {
                if c == b'\n' {
                    put(b'\r');
                }
                put(c);
            }
        });
        if stopped {
            return data.len() - b.len();
        }
        b = rest;
        if rest.is_empty() {
            return data.len();
        }
        crate::sched::preempt_point();
        if crate::sched::killed_user() {
            return data.len() - b.len();
        }
    }
}

pub fn _print(args: fmt::Arguments) {
    with_out(|| {
        let _ = Uart.write_fmt(args);
    });
}

#[macro_export]
macro_rules! print { ($($a:tt)*) => { $crate::console::_print(format_args!($($a)*)) }; }
#[macro_export]
macro_rules! println {
    () => { $crate::print!("\n") };
    ($($a:tt)*) => { $crate::print!("{}\n", format_args!($($a)*)) };
}
