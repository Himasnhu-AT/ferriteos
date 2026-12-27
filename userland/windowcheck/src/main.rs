//! `windowcheck`: the boot test of windows drawn by programs, without a display. The compositor's own
//! window server and session daemon link run on a desktop that paints into memory; the daemon starts
//! the real `sketch` as the signed-in user. The user's side is played by moving the pointer and
//! pressing keys; the program's side is read off the painted pixels. Then `winhostile` misbehaves in
//! every way it knows, all at once, while `sketch` must go on answering.
//!
//! The kernel's test (kernel/src/compositor_selftest.rs) starts it and gives it a pipe, over which it
//! asks for the two things only the kernel can do: say whom a process runs as, and kill one that
//! another process started. It says there too that all went well.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use compositor::daemon::{Daemons, Pipes};
use compositor::windows::Windows;
use deskproto::link::{Link, Starter};
use deskproto::{AuthReply, FromDeskd, ToDeskd};
use deskui::host::Order;
use deskui::{Desk, Key, Kind, Mods, Win};
use gfx::Canvas;
use linked_list_allocator::LockedHeap;
use userland::*;
use wm::server::{ClientId, Gone};

/// The pipe to the kernel's test, and what is said there.
const KERNEL: u64 = 0;
const SKETCH_IS_THE_USERS: u8 = b'u';
const KILL_SKETCH: u8 = b'k';
const ALL_WELL: u8 = b'.';

const HEAP_SIZE: u64 = 32 * 1024 * 1024;

#[global_allocator]
static ALLOC: LockedHeap = LockedHeap::empty();

fn tell(what: u8) {
    assert_eq!(stream_write(KERNEL, &[what], 10_000), 1);
}

/// The process ids of the live processes named `name`.
fn live_named(name: &str) -> Vec<i64> {
    let mut buf = alloc::vec![0u8; 256 * psinfo::RECORD_SIZE];
    let n = usize::try_from(ps(&mut buf)).expect("the list of processes");
    buf.chunks_exact(psinfo::RECORD_SIZE)
        .take(n)
        .map(|r| psinfo::PsEntry::decode(r).expect("a record"))
        .filter(|p| p.name() == name)
        .map(|p| p.pid as i64)
        .collect()
}

const W: i32 = 1024;
const H: i32 = 700;
/// Colours of `sketch`.
const PAPER: u32 = 0x00fa_f7ef;
const INK: u32 = 0x0023_3a5e;
/// What the helper of `winhostile share` paints.
const SHARED: u32 = 0x0012_8a56;
/// How each way of misbehaving must end, by the argument that asks `winhostile` for it.
const HOSTILE: [(&str, &[Gone]); 8] = [
    ("garbage", &[Gone::Wire(wm::proto::WireError::BadOp)]),
    ("stray", &[Gone::Protocol]),
    // with one CPU a program gets one request into each round, which is no flood
    ("flood", &[Gone::Flood, Gone::NotReading]),
    ("deaf", &[Gone::NotReading]),
    ("hangup", &[Gone::PipeClosed]),
    ("stubborn", &[Gone::NotAnswering]),
    ("greedy", &[Gone::Ended]),
    ("vanish", &[Gone::Ended]),
];

struct Rig {
    desk: Desk,
    windows: Windows,
    canvas: Canvas<Vec<u32>>,
    link: Link<Pipes>,
    /// Everything the server ordered and the daemon said, for the checks to look through.
    orders: Vec<Order>,
    ended: Vec<(ClientId, i64)>,
    /// Processes of `winhostile` this test started itself.
    own: Vec<(ClientId, i64)>,
}

impl Rig {
    /// One turn of the desktop's loop.
    fn turn(&mut self) {
        let mut seen = Vec::new();
        self.link
            .poll(&mut seen)
            .unwrap_or_else(|e| panic!("windows: {e}"));
        for m in seen {
            if let FromDeskd::AppEnded { client, code } = m {
                self.windows.host.exited(client);
                self.ended.push((client, code));
            }
        }
        loop {
            let (pid, _) = wait_timeout(0);
            if pid < 0 {
                break;
            }
            if let Some(i) = self.own.iter().position(|o| o.1 == pid) {
                let (client, _) = self.own.remove(i);
                self.windows.host.exited(client);
            }
        }
        for o in self.windows.poll(&mut self.desk, uptime_ms()) {
            self.carry_out(o);
        }
        let since = uptime_ms();
        self.desk.tick(since, deskui::Stats::default);
        if !(self.desk)
            .render_with(&mut self.canvas, &self.windows.host)
            .is_empty()
        {
            let now = uptime_ms();
            self.windows.host.painted(now, now - since);
        }
        self.windows.wait();
    }

    fn carry_out(&mut self, o: Order) {
        match &o {
            Order::Start { client, app } => {
                let (client, app) = (*client, app.clone());
                send(&mut self.link, &ToDeskd::Open { client, app });
            }
            Order::Stop { client, .. } => {
                send(&mut self.link, &ToDeskd::EndApp { client: *client });
                if let Some(p) = self.own.iter().find(|p| p.0 == *client) {
                    kill(p.1);
                }
            }
            _ => {}
        }
        self.orders.push(o);
    }

    fn until(&mut self, ms: u64, what: &str, mut done: impl FnMut(&mut Rig) -> bool) {
        let t0 = uptime_ms();
        while !done(self) {
            assert!(
                uptime_ms() < t0 + ms,
                "windows: timed out waiting for {what}; orders {:?}, ended {:?}",
                self.orders,
                self.ended
            );
            self.turn();
        }
    }

    fn window(&self, app: &str) -> Option<&Win> {
        self.desk.windows().iter().find(|w| w.app == app)
    }

    /// The pixel at a place in the contents of `sketch`.
    fn pixel(&self, dx: i32, dy: i32) -> Option<u32> {
        self.pixel_of("sketch", dx, dy)
    }

    fn pixel_of(&self, app: &str, dx: i32, dy: i32) -> Option<u32> {
        let (x, y, ..) = self.window(app)?.content();
        self.canvas.get(x + dx, y + dy).map(|p| p & 0x00ff_ffff)
    }

    fn point(&mut self, dx: i32, dy: i32) {
        let (x, y, ..) = self
            .window("sketch")
            .expect("sketch has a window")
            .content();
        self.desk.pointer_to(x + dx, y + dy);
    }

    /// Starts `sketch` as the dock does and waits for its page. Returns its client number.
    fn sketch(&mut self) -> ClientId {
        self.windows.host.launch(&self.desk, "sketch", uptime_ms());
        self.until(30_000, "the window of sketch", |r| {
            r.pixel(5, 5) == Some(PAPER)
        });
        let started = self.orders.iter().rev().find_map(|o| match o {
            Order::Start { client, .. } => Some(*client),
            _ => None,
        });
        started.expect("it was started by an order")
    }

    /// Draws a line by dragging, sees it, clears the page with a key, and sees that.
    fn draw_and_clear(&mut self) {
        self.point(40, 50);
        self.desk.button(true);
        self.point(140, 50);
        self.desk.button(false);
        // the pointer is drawn over the contents, so it goes elsewhere first
        self.point(20, 120);
        self.until(20_000, "the line that was drawn", |r| {
            r.pixel(90, 50) == Some(INK)
        });
        assert_eq!(self.pixel(90, 70), Some(PAPER));
        self.desk.key(Key::Char('c'), Mods::default());
        self.desk.key_up(Key::Char('c'), Mods::default());
        self.until(20_000, "the page to be cleared", |r| {
            r.pixel(90, 50) == Some(PAPER)
        });
    }

    fn hostile(&mut self, mode: &str) -> ClientId {
        self.windows.host.launch(&self.desk, mode, uptime_ms());
        // the order is not for the daemon: this test starts the program itself, with an argument
        let orders = self.windows.poll(&mut self.desk, uptime_ms());
        let mut client = None;
        for o in orders {
            match o {
                Order::Start { client: c, app } if app == mode => client = Some(c),
                other => self.carry_out(other),
            }
        }
        let client = client.expect("an order to start it");
        let cap = cap_derive_badged(self.windows.endpoint(), R_SEND | R_GRANT, client);
        let handle = u64::try_from(cap).expect("a capability for it");
        let pid = spawn_caps("winhostile", &[mode], &[(handle, R_SEND)]);
        assert!(pid > 0, "windows: winhostile {mode}: error {pid}");
        cap_close(handle);
        self.own.push((client, pid));
        client
    }

    fn why(&self, client: ClientId) -> Option<Gone> {
        self.orders.iter().find_map(|o| match o {
            Order::Stop { client: c, why, .. } if *c == client => Some(*why),
            _ => None,
        })
    }
}

fn send(link: &mut Link<Pipes>, m: &ToDeskd) {
    link.send(m).unwrap_or_else(|e| panic!("windows: {e}"));
}

/// Reads the daemon's messages until `want` finds what it is after.
fn answer<R>(link: &mut Link<Pipes>, mut want: impl FnMut(&FromDeskd) -> Option<R>) -> R {
    let t0 = uptime_ms();
    loop {
        let mut seen = Vec::new();
        link.poll(&mut seen)
            .unwrap_or_else(|e| panic!("windows: {e}"));
        if let Some(r) = seen.iter().find_map(&mut want) {
            return r;
        }
        assert!(uptime_ms() < t0 + 90_000, "windows: no answer from deskd");
        sleep_ms(10);
    }
}

/// Signs the user in and starts the session.
fn sign_in(link: &mut Link<Pipes>, name: &str, password: &str) {
    answer(link, |m| {
        matches!(m, FromDeskd::Accounts { .. }).then_some(())
    });
    let auth = ToDeskd::Auth {
        id: 1,
        unlock: false,
        name: name.into(),
        password: password.into(),
    };
    send(link, &auth);
    let reply = answer(link, |m| match m {
        FromDeskd::Auth { id: 1, reply } => Some(reply.clone()),
        _ => None,
    });
    assert!(matches!(reply, AuthReply::Granted { uid: 1000, .. }));
    send(link, &ToDeskd::Start { session: 1 });
    answer(link, |m| {
        (*m == FromDeskd::Started { session: 1 }).then_some(())
    });
}

fn run(name: &str, password: &str) {
    let mut desk = Desk::new(W, H, 1, "test");
    let cred = perm::Cred::new(1000, 100, &[]).expect("a valid identity");
    desk.adopt_session_unchecked("alice", cred);
    let windows = Windows::new(&desk);
    let mut daemons = Daemons {
        disk: false,
        windows: windows.endpoint(),
    };
    let (daemon, pipes) = daemons.start().unwrap_or_else(|e| panic!("windows: {e}"));
    let mut link = Link::new(pipes);
    sign_in(&mut link, name, password);
    let mut r = Rig {
        desk,
        windows,
        canvas: Canvas::new(W, H, 0),
        link,
        orders: Vec::new(),
        ended: Vec::new(),
        own: Vec::new(),
    };

    // a program as the user, drawing what the user does
    let first = r.sketch();
    tell(SKETCH_IS_THE_USERS);
    assert!(r.desk.focused_client().is_some(), "it has the focus");
    r.draw_and_clear();
    uprintln!("selftest: windows: a program's window shows what the user draws in it");

    // the largest window, for which it needs other buffers, and back
    let small = r.window("sketch").expect("open").content();
    for size in ["larger", "smaller"] {
        let (x, y) = Desk::max_button(r.window("sketch").expect("open"));
        r.desk.pointer_to(x, y);
        r.desk.button(true);
        r.desk.button(false);
        let (_, _, w, h) = r.window("sketch").expect("open").content();
        assert_eq!(size == "larger", (w, h) > (small.2, small.3));
        r.until(20_000, size, |r| r.pixel(w - 30, h - 30) == Some(PAPER));
        r.draw_and_clear();
    }

    // the close button: the program ends by itself
    let (x, y) = Desk::close_button(r.window("sketch").expect("open"));
    r.desk.pointer_to(x, y);
    r.desk.button(true);
    r.desk.button(false);
    r.until(10_000, "sketch to end", |r| r.ended.contains(&(first, 0)));
    assert!(r.window("sketch").is_none());
    assert!(live_named("sketch").is_empty(), "it is still running");

    // killed: the window goes, the desktop stays
    let second = r.sketch();
    tell(KILL_SKETCH);
    r.until(10_000, "the end of a killed program", |r| {
        r.why(second) == Some(Gone::Ended)
    });
    assert!(r.window("sketch").is_none());

    // a program that does not exist
    r.windows
        .host
        .launch(&r.desk, "no-such-program", uptime_ms());
    r.until(10_000, "a refusal", |r| {
        r.ended.iter().any(|e| e.1 < 0) && r.windows.host.clients() == 0
    });
    uprintln!("selftest: windows: closed, killed and missing programs leave the desktop up");

    // a program gives its pipe and its memory to another process and is killed: that the other one
    // still holds both, and writes into the memory, keeps neither the client nor its window
    let shared = r.hostile("share");
    r.until(20_000, "a window painted by another process", |r| {
        // in the first page of the memory, which is all the helper paints
        r.pixel_of("share", 150, 2) == Some(SHARED)
    });
    let parent = r.own.iter().find(|o| o.0 == shared).expect("it runs").1;
    assert_eq!(kill(parent), 0);
    r.until(10_000, "the end of a program that shared", |r| {
        r.why(shared) == Some(Gone::Ended)
    });
    assert!(r.window("share").is_none() && r.windows.host.clients() == 0);
    let helpers = live_named("winhostile").len();
    assert_eq!(helpers, 1, "windows: one helper lives");
    assert!(kill_job(parent) >= 0, "the job of the program that shared");
    r.until(10_000, "the helper to die", |_| {
        live_named("winhostile").is_empty()
    });
    uprintln!("selftest: windows: a pipe and memory shared with another process hold nothing up");

    // every kind of misbehaviour at once, next to a program that does its work
    let good = r.sketch();
    let bad: Vec<(ClientId, usize)> = (0..HOSTILE.len())
        .map(|i| (r.hostile(HOSTILE[i].0), i))
        .collect();
    let mut closing = false;
    let mut drawn = 0;
    let t0 = uptime_ms();
    while !bad.iter().all(|&(c, _)| r.why(c).is_some()) {
        assert!(
            uptime_ms() < t0 + 120_000,
            "windows: not every hostile program was dealt with: {:?}",
            r.orders
        );
        if !closing && let Some(w) = r.window("stubborn") {
            let Kind::Client(id) = w.kind else {
                panic!("a program's window")
            };
            r.windows.host.ask_to_close(id);
            closing = true;
        }
        // programs that were started before the user's last action open below the others
        let top = r.window("sketch").map(|w| (w.kind, w.x + 200, w.y + 10));
        if let Some((kind, x, y)) = top
            && r.desk.top_kind() != Some(kind)
        {
            r.desk.pointer_to(x, y);
            r.desk.button(true);
            r.desk.button(false);
        }
        r.draw_and_clear();
        drawn += 1;
    }
    for &(client, i) in &bad {
        let (mode, want) = HOSTILE[i];
        let why = r.why(client).expect("checked above");
        assert!(
            want.contains(&why),
            "windows: winhostile {mode} ended with {why:?}"
        );
    }
    assert!(r.why(good).is_none(), "sketch suffered from the others");
    r.draw_and_clear();
    r.until(10_000, "the hostile programs to die", |r| r.own.is_empty());

    // signing out ends what is left, and nothing of a client stays behind
    send(&mut r.link, &ToDeskd::Stop);
    r.windows.host.end_all(&mut r.desk);
    r.windows.poll(&mut r.desk, uptime_ms());
    r.until(10_000, "sketch to end with its session", |_| {
        live_named("sketch").is_empty()
    });
    assert_eq!(r.windows.host.clients(), 0);
    drop(r.link);
    let t0 = uptime_ms();
    while live_named("deskd").len() + live_named("vfsd").len() + live_named("authd").len() > 0 {
        assert!(
            uptime_ms() < t0 + 10_000,
            "windows: deskd did not end when its link closed"
        );
        sleep_ms(10);
    }
    assert_eq!(daemons.end(daemon), 0, "nothing of it is left");
    uprintln!(
        "selftest: windows OK ({} hostile programs dealt with while another drew and cleared {drawn} times)",
        HOSTILE.len()
    );
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let heap = mmap_anon(HEAP_SIZE, PROT_READ | PROT_WRITE);
    if heap < 0 {
        exit(2);
    }
    // SAFETY: the mapping was just made, is as large as said, and is used for nothing else.
    unsafe { ALLOC.lock().init(heap as *mut u8, HEAP_SIZE as usize) };
    // the account is an argument: this program is also in images that must not contain a password
    let args = args(ptr, len).expect("arguments");
    let (Some(name), Some(password)) = (args.get(0), args.get(1)) else {
        panic!("usage: windowcheck NAME PASSWORD")
    };
    run(name, password);
    tell(ALL_WELL);
    exit(0)
}
