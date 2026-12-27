//! The devices behind `SYS_DEVICE` (the numbers and records are in `libs/devproto`): the screen, the
//! keyboards and pointers, and what there is to say about the machine as a whole. The kernel drives
//! them; the compositor, which has the only capabilities, asks.
//!
//! There is one caller at a time, so the locks here are only tried: a second thread of the
//! compositor is told that the device is busy. That is also why a holder may be interrupted.
use crate::{display::Display, input, mm, mm::uspace::Shm, sched};
use alloc::vec::Vec;
use devproto::{InputEvent, Mode, Stats};
use spin::Mutex;

static SCREEN: Mutex<Option<Display>> = Mutex::new(None);
static INPUT: Mutex<Vec<input::Dev>> = Mutex::new(Vec::new());
/// Events the boot test makes up.
#[cfg(all(feature = "selftest", feature = "dev-accounts"))]
static TYPED: Mutex<alloc::collections::VecDeque<InputEvent>> =
    Mutex::new(alloc::collections::VecDeque::new());

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// There is no screen.
    None,
    /// Another thread is using it.
    Busy,
    /// The picture was drawn for another mode than the screen has now.
    OtherMode,
    /// The rectangles, or the size of the picture, do not fit the mode.
    Areas,
    /// The device did not do it.
    Failed,
}

/// Looks for the screen and the input devices. False without a screen.
pub fn init() -> bool {
    let Some(display) = sched::without_irq(Display::init) else {
        return false;
    };
    *SCREEN.lock() = Some(display);
    *INPUT.lock() = input::init();
    true
}

fn with_screen<R>(f: impl FnOnce(&mut Display) -> R) -> Result<R, Error> {
    sched::without_irq(|| {
        let mut screen = SCREEN.try_lock().ok_or(Error::Busy)?;
        Ok(f(screen.as_mut().ok_or(Error::None)?))
    })
}

/// The mode of the screen, which follows the host's window.
pub fn mode() -> Result<Mode, Error> {
    with_screen(Display::poll_mode)
}

/// Shows rectangles (as bytes, not checked yet) of a picture that was drawn for `mode`.
pub fn present(picture: &Shm, areas: &[u8], mode: Mode) -> Result<(), Error> {
    with_screen(|d| {
        if d.mode() != mode {
            return Err(Error::OtherMode);
        }
        if picture.frames.len() != mode.pages() {
            return Err(Error::Areas);
        }
        let areas = devproto::areas(areas, mode).map_err(|_| Error::Areas)?;
        if d.present(picture, areas) {
            Ok(())
        } else {
            Err(Error::Failed)
        }
    })?
}

/// What was typed and pointed at, at most `max` events.
pub fn events(max: usize) -> Vec<InputEvent> {
    let mut out = Vec::new();
    sched::without_irq(|| {
        #[cfg(all(feature = "selftest", feature = "dev-accounts"))]
        while out.len() < max
            && let Some(e) = TYPED.lock().pop_front()
        {
            out.push(e);
        }
        let Some(mut devs) = INPUT.try_lock() else {
            return;
        };
        for d in devs.iter_mut() {
            d.poll(max - out.len(), |e| out.push(e));
        }
    });
    out
}

/// Throws away what was typed while nobody was there to read it: part of it may be a password, and
/// the next compositor must not take it for something meant for it.
pub fn drop_input() {
    while !events(devproto::MAX_EVENTS).is_empty() {}
}

pub fn stats() -> Stats {
    let total = mm::frame::total();
    Stats {
        frames_used: (total - mm::frame::free_count()) as u64,
        frames_total: total as u64,
        heap_used_kib: (crate::ALLOC.used() / 1024) as u64,
        heap_total_kib: (mm::HEAP_FRAMES * mm::PAGE / 1024) as u64,
        tasks: sched::snapshot().len() as u64 + 1,
    }
}

/// Makes the screen black, for when the compositor is gone.
pub fn clear() {
    if with_screen(Display::clear) != Ok(true) {
        crate::println!("display: the screen could not be cleared");
    }
}

/// Clears the screen and writes a line on it.
pub fn say(text: &str) {
    if with_screen(|d| d.say(text)) != Ok(true) {
        crate::println!("display: the screen shows no messages");
    }
}

#[cfg(all(feature = "selftest", feature = "dev-accounts"))]
pub mod test {
    use super::*;

    /// Puts a screen without a device in the place of the real one, which is looked for later.
    pub fn open(mode: Mode) {
        let screen = Display::in_memory(mode).expect("memory for the test's screen");
        assert!(SCREEN.lock().replace(screen).is_none());
    }

    pub fn close() {
        SCREEN.lock().take().expect("the test's screen").free();
    }

    pub fn typed(kind: u16, code: u16, value: u32) {
        sched::without_irq(|| TYPED.lock().push_back(InputEvent { kind, code, value }));
    }

    /// Events that have not been read.
    pub fn unread() -> usize {
        sched::without_irq(|| TYPED.lock().len())
    }

    /// Looks at the screen while nobody draws on it.
    pub fn look<R>(f: impl Fn(&Display) -> R) -> R {
        loop {
            match with_screen(|d| f(d)) {
                Ok(r) => return r,
                Err(Error::Busy) => crate::irq::wait(),
                Err(e) => panic!("the test's screen: {e:?}"),
            }
        }
    }
}
