//! Boot tests of the desktop as it runs in the product, without a display device: the real
//! compositor on a screen that is only memory, with a keyboard and a pointer that this test plays.
//! What the compositor does is followed by the lines it prints (as scripts/desktop_test.py does),
//! by the processes that run, and by the pixels of the screen.
//!
//! The compositor is killed while a user is signed in and while the screen is locked: nothing of the
//! session may be left, neither processes nor pixels nor what was typed meanwhile, and the next one
//! must ask for a password.
use crate::compositor::Guard;
use crate::ipc::{self, Cap, Obj};
use crate::pipe::{self, Poll};
use crate::{device, irq, sched, sys};
use alloc::{string::String, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};
use devproto::Mode;
use spin::Mutex;

/// What programs printed since the last look, while a test listens.
static HEARD: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static LISTENING: AtomicBool = AtomicBool::new(false);
/// More than anything prints between two looks; what comes after it is lost, and the test fails.
const MAX_HEARD: usize = 64 * 1024;

/// Called with everything that programs print on the console.
pub fn heard(data: &[u8]) {
    if LISTENING.load(Ordering::Acquire) {
        sched::without_irq(|| {
            let mut h = HEARD.lock();
            if h.len() + data.len() <= MAX_HEARD {
                h.extend_from_slice(data);
            }
        });
    }
}

const W: u32 = 1280;
const H: u32 = 800;
/// Places on a screen of that size (see scripts/desktop_test.py): the button of the user menu, its
/// first entry, and the last place in the dock.
const USER_BUTTON: (u32, u32) = (1248, 16);
const LOCK: (u32, u32) = (1224, 110);
const SKETCH: (u32, u32) = (892, 740);
/// The colour of the page of `sketch`, which nothing else on the screen has.
const PAPER: u32 = 0x00fa_f7ef;

/// Key codes.
const ENTER: u16 = 28;
const DOWN: u16 = 108;

struct Rig {
    guard: Guard,
    /// Everything the programs printed since [Rig::forget].
    lines: String,
}

impl Rig {
    fn turn(&mut self) {
        self.guard.poll();
        let new = sched::without_irq(|| core::mem::take(&mut *HEARD.lock()));
        self.lines.push_str(&String::from_utf8_lossy(&new));
        irq::wait();
    }

    fn until(&mut self, what: &str, secs: u64, mut done: impl FnMut(&Rig) -> bool) {
        let t0 = sys::uptime_ms();
        while !done(self) {
            assert!(
                sys::uptime_ms() < t0 + secs * 1000,
                "compositor: timed out waiting for {what}; it said {:?}",
                self.lines
            );
            self.turn();
        }
    }

    /// Waits until the desktop has said this.
    fn says(&mut self, what: &str) {
        self.until(what, 90, |r| r.lines.contains(what));
    }

    fn silent(&self, what: &str) {
        assert!(
            !self.lines.contains(what),
            "compositor: it said {what:?} in {:?}",
            self.lines
        );
    }

    /// Waits until everything typed was read, and was acted on.
    fn settle(&mut self) {
        self.until("the input to be read", 20, |_| device::test::unread() == 0);
        for _ in 0..10 {
            self.turn();
        }
    }

    fn press(&mut self, code: u16) {
        device::test::typed(1, code, 1);
        device::test::typed(1, code, 0);
    }

    /// Types alice's password.
    fn password(&mut self) {
        // the keys of "wonderland"
        for code in [17, 24, 49, 32, 18, 19, 38, 30, 49, 32] {
            self.press(code);
        }
        self.press(ENTER);
        self.settle();
    }

    fn click(&mut self, (x, y): (u32, u32)) {
        device::test::typed(3, 0, (x * 32768).div_ceil(W));
        device::test::typed(3, 1, (y * 32768).div_ceil(H));
        self.settle();
        device::test::typed(1, 0x110, 1);
        self.settle();
        device::test::typed(1, 0x110, 0);
        self.settle();
    }

    fn paper(&self) -> usize {
        count(|p| p == PAPER)
    }

    /// Signs alice in at the login screen and starts `sketch` from the dock.
    fn session(&mut self) {
        self.says("desktop: ready for sign-in");
        self.press(DOWN); // from root, the first account, to alice
        self.password();
        self.says("desktop: signed in (uid 1000)");
        self.says("desktop: session started");
        self.click(SKETCH);
        self.says("desktop: sketch opened a window");
        self.until("the page of sketch", 30, |r| r.paper() > 100_000);
        for name in ["sh", "sketch"] {
            let live = sched::live_named(name);
            assert!(
                live.len() == 1 && live[0].1 == 1000,
                "compositor: {name} runs once, as the user: {live:?}"
            );
        }
    }

    /// Kills the compositor, types while there is none, and waits for the next one.
    fn kill(&mut self) {
        let old = self.guard.pid().expect("it runs");
        assert_eq!(sched::live_named("compositor"), [(old, 0)]);
        assert!(sched::kill(old));
        self.until("the end of it to be noticed", 10, |r| {
            r.guard.pid().is_none()
        });
        assert_eq!(count(|p| p != 0), 0, "the screen is black at once");
        self.lines.clear();
        for _ in 0..3 {
            self.press(ENTER);
        }
        self.until("the next compositor", 20, |r| r.guard.pid().is_some());
        assert_eq!(device::test::unread(), 0, "what was typed is thrown away");
        assert_ne!(self.guard.pid(), Some(old));
        for name in ["sh", "sketch"] {
            let live = sched::live_named(name);
            assert!(live.is_empty(), "{name} outlived its session: {live:?}");
        }
        for name in ["deskd", "authd", "vfsd"] {
            let live = sched::live_named(name).len();
            assert!(live <= 1, "{live} times {name} after a restart");
        }
    }
}

/// How many pixels of the screen are like that.
fn count(like: impl Fn(u32) -> bool) -> usize {
    let mut n = 0;
    for y in 0..H {
        n += device::test::look(|d| {
            (0..W)
                .filter(|&x| like(d.pixel(x, y) & 0x00ff_ffff))
                .count()
        });
    }
    n
}

/// The desktop from the first boot of the compositor to the message that it is given up.
fn lifecycle() {
    let mode = Mode::fit(W, H);
    assert_eq!((mode.w, mode.h, mode.scale), (W, H, 1));
    device::test::open(mode);
    HEARD.lock().clear();
    LISTENING.store(true, Ordering::Release);
    let mut r = Rig {
        guard: Guard::start(false, false),
        lines: String::new(),
    };

    // killed while the user works
    r.session();
    r.kill();
    r.says("desktop: ready for sign-in");
    assert_eq!(r.paper(), 0, "nothing of the old session is on the screen");
    r.silent("signed in");
    crate::println!("selftest: compositor: killed in a session, the next one is at the sign-in");

    // killed while the screen is locked: the password that would unlock it does not
    r.session();
    r.click(USER_BUTTON);
    r.click(LOCK);
    r.says("desktop: locked");
    r.settle();
    assert_eq!(r.paper(), 0, "the lock screen hides the session");
    r.kill();
    r.says("desktop: ready for sign-in");
    r.password(); // for root, the account that is offered first
    r.says("desktop: sign-in refused");
    assert_eq!(r.paper(), 0, "nothing of the old session is on the screen");
    for never in ["unlocked", "signed in", "sketch"] {
        r.silent(never);
    }
    crate::println!("selftest: compositor: killed while locked, the next one is not unlocked");

    // one that ends again and again is not started for ever, and the user is told
    let mut started = 0;
    let mut last = None;
    let t0 = sys::uptime_ms();
    while !r.guard.given_up() {
        assert!(
            sys::uptime_ms() < t0 + 60_000,
            "compositor: started {started} times"
        );
        if let Some(pid) = r.guard.pid()
            && last != Some(pid)
        {
            last = Some(pid);
            started += 1;
            assert!(sched::kill(pid));
        }
        r.turn();
    }
    let lit = count(|p| p == 0x00ff_ffff);
    assert!(
        (100..W as usize * 8).contains(&lit),
        "a message is on the screen: {lit} pixels"
    );
    LISTENING.store(false, Ordering::Release);
    r.guard.stop();
    device::test::close();
    assert!(sched::live_named("compositor").is_empty());
    crate::println!("selftest: compositor OK (given up after {started} more, with a message)");
}

/// Runs `windowcheck` (userland/windowcheck), which does the testing, and does for it what only the
/// kernel can.
fn windows() {
    let (read, write) = pipe::create().expect("a pipe");
    let image = crate::proc::find_program("windowcheck").expect("embedded for the tests");
    let cap = Cap {
        obj: Obj::Pipe(write),
        rights: ipc::R_SEND,
        badge: 0,
    };
    let mut args = alloc::vec![0u8; spawnargs::MAX_BYTES];
    let n = spawnargs::encode(&["alice", "wonderland"], &mut args).expect("short arguments");
    let pid = crate::proc::spawn_elf(
        "windowcheck",
        image,
        alloc::vec![cap],
        &args[..n],
        sched::Origin::Kernel,
        true,
    )
    .unwrap_or_else(|e| panic!("windows: {e}"));
    let one = || {
        let live = sched::live_named("sketch");
        assert!(live.len() == 1, "windows: sketch runs once: {live:?}");
        live[0]
    };
    let t0 = sys::uptime_ms();
    loop {
        assert!(
            sys::uptime_ms() < t0 + 400_000,
            "windows: the test does not end"
        );
        let mut what = [0u8; 1];
        match pipe::try_read(&read, &mut what) {
            Poll::Data(_) => match what[0] {
                b'u' => assert_eq!(one().1, 1000, "windows: sketch must run as the user"),
                b'k' => assert!(sched::kill(one().0)),
                b'.' => break,
                other => panic!("windows: the test said {other}"),
            },
            Poll::Empty => irq::wait(),
            Poll::Eof => panic!("windows: FAILED (see what windowcheck printed)"),
        }
    }
    while sched::is_live(pid) {
        assert!(
            sys::uptime_ms() < t0 + 410_000,
            "windows: the test does not exit"
        );
        irq::wait();
    }
}

/// Runs sandbox-probe with the capabilities of the compositor on a screen in memory: it tries what
/// is wrong, and this looks at what is shown.
fn devices() {
    let mode = Mode::fit(W, H);
    device::test::open(mode);
    for _ in 0..3 {
        device::test::typed(1, ENTER, 1);
    }
    let (from, theirs) = pipe::create().expect("a pipe");
    let (their_answer, answer) = pipe::create().expect("a pipe");
    let mut caps: Vec<Cap> = [
        devproto::Device::Display,
        devproto::Device::Input,
        devproto::Device::Machine,
    ]
    .map(|d| Cap {
        obj: Obj::Device(d),
        rights: ipc::R_SEND,
        badge: 0,
    })
    .into();
    for (end, rights) in [(theirs, ipc::R_SEND), (their_answer, ipc::R_RECV)] {
        caps.push(Cap {
            obj: Obj::Pipe(end),
            rights,
            badge: 0,
        });
    }
    let image = crate::proc::find_program("sandbox-probe").expect("embedded for the tests");
    let mut args = alloc::vec![0u8; spawnargs::MAX_BYTES];
    let n = spawnargs::encode(&["devices"], &mut args).expect("a short argument");
    let origin = sched::Origin::Kernel;
    crate::proc::spawn_elf("sandbox-probe", image, caps, &args[..n], origin, true)
        .unwrap_or_else(|e| panic!("devices: {e}"));
    let says = |what: u8| {
        let t0 = sys::uptime_ms();
        loop {
            let mut b = [0u8; 1];
            match pipe::try_read(&from, &mut b) {
                Poll::Data(_) => return assert_eq!(b[0], what),
                Poll::Empty => irq::wait(),
                Poll::Eof => panic!("devices: FAILED (see what sandbox-probe printed)"),
            }
            assert!(sys::uptime_ms() < t0 + 30_000, "devices: no answer");
        }
    };
    says(b'?');
    assert_eq!(count(|p| p != 0), 0, "a wrong request showed something");
    assert_eq!(pipe::try_write(&answer, b"!"), Ok(1));
    says(b'.');
    let lit = |x: u32, y: u32| (100..108).contains(&x) && (50..54).contains(&y);
    for y in 0..H {
        device::test::look(|d| {
            for x in 0..W {
                let want = if lit(x, y) { 0x0011_2233 } else { 0 };
                assert_eq!(d.pixel(x, y), want, "at {x}, {y}");
            }
        });
    }
    device::test::close();
    crate::println!("selftest: devices OK (only what was asked for rightly is shown)");
}

pub fn run() {
    devices();
    windows();
    lifecycle();
}
