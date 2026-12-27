//! Boot test of windows drawn by programs, without a display: a desktop that paints into memory, the
//! real window server, and the session daemon starting the real `sketch` as the signed-in user.
//! The user's side is played by moving the pointer and pressing keys; the program's side is read off
//! the painted pixels. Then `winhostile` misbehaves in every way it knows, all at once, while
//! `sketch` must go on answering.
use crate::deskd_selftest::{arrives, close, open_link, send, sign_in, start};
use crate::windows::Windows;
use crate::{deskd, desktop, irq, sched};
use alloc::vec::Vec;
use deskproto::{AuthReply, FromDeskd, ToDeskd};
use deskui::host::Order;
use deskui::{Desk, Key, Kind, Mods, Win};
use gfx::Canvas;
use wm::server::{ClientId, Gone};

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
    link: deskd::Link,
    /// Everything the server ordered and the daemon said, for the checks to look through.
    orders: Vec<Order>,
    ended: Vec<(ClientId, i64)>,
    /// Processes of `winhostile` this test started itself.
    own: Vec<(ClientId, u32)>,
}

impl Rig {
    /// One turn of the desktop's loop (see kmain).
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
        let live = |pid: u32| sched::live_named("winhostile").iter().any(|p| p.0 == pid);
        self.own.retain(|&(client, pid)| {
            let up = live(pid);
            if !up {
                self.windows.host.exited(client);
            }
            up
        });
        for o in self.windows.poll(&mut self.desk, desktop::uptime_ms()) {
            match &o {
                Order::Start { client, app } => {
                    let (client, app) = (*client, app.clone());
                    send(&mut self.link, &ToDeskd::Open { client, app });
                }
                Order::Stop { client, .. } => {
                    send(&mut self.link, &ToDeskd::EndApp { client: *client });
                    if let Some(p) = self.own.iter().find(|p| p.0 == *client) {
                        sched::kill(p.1);
                    }
                }
                _ => {}
            }
            self.orders.push(o);
        }
        let since = desktop::uptime_ms();
        self.desk.tick(since, deskui::Stats::default);
        if !(self.desk)
            .render_with(&mut self.canvas, &self.windows.host)
            .is_empty()
        {
            let now = desktop::uptime_ms();
            self.windows.host.painted(now, now - since);
        }
        irq::wait();
    }

    fn until(&mut self, ms: u64, what: &str, mut done: impl FnMut(&mut Rig) -> bool) {
        let t0 = desktop::uptime_ms();
        while !done(self) {
            assert!(
                desktop::uptime_ms() < t0 + ms,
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
        self.windows
            .host
            .launch(&self.desk, "sketch", desktop::uptime_ms());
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
        let image = crate::proc::find_program("winhostile").expect("embedded for the tests");
        self.windows
            .host
            .launch(&self.desk, mode, desktop::uptime_ms());
        // the order is not for the daemon: this test starts the program itself, with an argument
        let orders = self.windows.poll(&mut self.desk, desktop::uptime_ms());
        let mut client = None;
        for o in orders {
            match o {
                Order::Start { client: c, app } if app == mode => client = Some(c),
                other => self.orders.push(other),
            }
        }
        let client = client.expect("an order to start it");
        let cap = (self.windows.sender())
            .derive(crate::ipc::R_SEND, Some(client))
            .unwrap_or_else(|e| panic!("windows: {e:?}"));
        let mut args = alloc::vec![0u8; spawnargs::MAX_BYTES];
        let n = spawnargs::encode(&[mode], &mut args).expect("a short argument");
        let pid = crate::proc::spawn_elf(
            "winhostile",
            image,
            alloc::vec![cap],
            &args[..n],
            sched::Origin::Kernel,
            false,
        )
        .unwrap_or_else(|e| panic!("windows: winhostile {mode}: {e}"));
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

fn alone(what: &str) {
    assert!(
        sched::live_named("sketch").is_empty(),
        "windows: sketch is still running {what}"
    );
}

pub fn run() {
    let mut desk = Desk::new(W, H, 1, "test");
    let cred = perm::Cred::new(1000, 100, &[]).expect("a valid identity");
    desk.adopt_session_unchecked("alice", cred);
    let windows = Windows::new(&desk);
    let (mut link, _) = open_link(false, &windows.sender());
    let signed_in = sign_in(&mut link, 1, false, "alice", "wonderland");
    assert!(matches!(signed_in, AuthReply::Granted { uid: 1000, .. }));
    start(&mut link, 1);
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
    let live = sched::live_named("sketch");
    assert!(
        live.len() == 1 && live[0].1 == 1000,
        "windows: sketch must run once, as the user: {live:?}"
    );
    assert!(r.desk.focused_client().is_some(), "it has the focus");
    r.draw_and_clear();
    crate::println!("selftest: windows: a program's window shows what the user draws in it");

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
    alone("after its window was closed");

    // killed: the window goes, the desktop stays
    let second = r.sketch();
    assert!(sched::kill(sched::live_named("sketch")[0].0));
    r.until(10_000, "the end of a killed program", |r| {
        r.why(second) == Some(Gone::Ended)
    });
    assert!(r.window("sketch").is_none());

    // a program that does not exist
    r.windows
        .host
        .launch(&r.desk, "no-such-program", desktop::uptime_ms());
    r.until(10_000, "a refusal", |r| {
        r.ended.iter().any(|e| e.1 < 0) && r.windows.host.clients() == 0
    });
    crate::println!("selftest: windows: closed, killed and missing programs leave the desktop up");

    // a program gives its pipe and its memory to another process and is killed: that the other one
    // still holds both, and writes into the memory, keeps neither the client nor its window
    let shared = r.hostile("share");
    r.until(20_000, "a window painted by another process", |r| {
        // in the first page of the memory, which is all the helper paints
        r.pixel_of("share", 150, 2) == Some(SHARED)
    });
    let parent = r.own.iter().find(|o| o.0 == shared).expect("it runs").1;
    assert!(sched::kill(parent));
    r.until(10_000, "the end of a program that shared", |r| {
        r.why(shared) == Some(Gone::Ended)
    });
    assert!(r.window("share").is_none() && r.windows.host.clients() == 0);
    let helper = sched::live_named("winhostile");
    assert!(helper.len() == 1, "windows: one helper lives: {helper:?}");
    assert!(sched::kill(helper[0].0));
    r.until(10_000, "the helper to die", |_| {
        sched::live_named("winhostile").is_empty()
    });
    crate::println!(
        "selftest: windows: a pipe and memory shared with another process hold nothing up"
    );

    // every kind of misbehaviour at once, next to a program that does its work
    let good = r.sketch();
    let bad: Vec<(ClientId, usize)> = (0..HOSTILE.len())
        .map(|i| (r.hostile(HOSTILE[i].0), i))
        .collect();
    let mut closing = false;
    let mut drawn = 0;
    let t0 = desktop::uptime_ms();
    while !bad.iter().all(|&(c, _)| r.why(c).is_some()) {
        assert!(
            desktop::uptime_ms() < t0 + 120_000,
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
    r.windows.poll(&mut r.desk, desktop::uptime_ms());
    let mut seen = Vec::new();
    let gone = arrives(&mut r.link, 10_000, "sign-out", &mut seen, |_| {
        sched::live_named("sketch").is_empty()
    });
    assert!(gone, "windows: sketch outlived its session");
    assert_eq!(r.windows.host.clients(), 0);
    close(r.link);
    crate::println!(
        "selftest: windows OK ({} hostile programs dealt with while another drew and cleared {drawn} times)",
        HOSTILE.len()
    );
}
