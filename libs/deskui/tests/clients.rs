//! Programs' windows on the desktop: [`Desk`] and the window server together, with programs played by
//! the tests. (The server alone is tested in `libs/wm`.)
use deskui::host::{Host, Order};
use deskui::scene::*;
use deskui::{Desk, Event, Key, Kind, Launcher, Mode, Mods, Stats, Win};
use gfx::Canvas;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use wm::proto::{self, KeyCode, PointerKind, Reply, Request, Role, ServerMsg};
use wm::server::{Attachment, Broken, ClientId, Gone, Sink, Surface, buffer_pages};
mod common;
use common::{png, write_out};

struct Mem {
    pages: usize,
    colour: Rc<Cell<u32>>,
}

impl Surface for Mem {
    fn pages(&self) -> usize {
        self.pages
    }
    fn read(&self, first: usize, out: &mut [u32]) -> bool {
        // every pixel is different, so that a shifted copy shows
        for (i, p) in out.iter_mut().enumerate() {
            *p = self.colour.get() ^ ((first + i) as u32 & 0xffff);
        }
        true
    }
}

#[derive(Clone, Default)]
struct Pipe(Rc<RefCell<VecDeque<u8>>>);

impl Sink for Pipe {
    fn write(&mut self, d: &[u8]) -> Result<usize, Broken> {
        self.0.borrow_mut().extend(d);
        Ok(d.len())
    }
    fn closed(&self) -> bool {
        false
    }
}

/// The desktop, its window server and a clock.
struct World {
    desk: Desk,
    host: Host<Mem, Pipe>,
    now: u64,
    orders: Vec<Order>,
}

struct Program {
    id: ClientId,
    pipe: Pipe,
    window: u32,
    size: (u32, u32),
    colour: Rc<Cell<u32>>,
    events: Vec<proto::Event>,
}

const PLAIN: Mods = Mods {
    shift: false,
    ctrl: false,
    alt: false,
};

impl World {
    fn new(scale: i32) -> World {
        let mut desk = Desk::new(1280, 800, scale, "0.1.0");
        let cred = perm::Cred::new(1000, 100, &[]).unwrap();
        desk.adopt_session_unchecked("alice", cred);
        desk.set_launchers(vec![Launcher {
            app: "sketch".into(),
            label: "Sketch".into(),
        }]);
        let host = Host::new(&desk);
        let mut w = World {
            desk,
            host,
            now: 1000,
            orders: Vec::new(),
        };
        w.turn();
        w
    }

    /// One turn of the desktop's loop, without the painting.
    fn turn(&mut self) {
        self.now += 10;
        self.desk.tick(self.now, Stats::default);
        self.orders.extend(self.host.pump(&mut self.desk, self.now));
    }

    fn launch(&mut self, app: &str) -> Program {
        self.host.launch(&self.desk, app, self.now);
        self.turn();
        let id = self.orders.iter().rev().find_map(|o| match o {
            Order::Start { client, app: a } if a == app => Some(*client),
            _ => None,
        });
        Program {
            id: id.expect("an order to start it"),
            pipe: Pipe::default(),
            window: 0,
            size: (0, 0),
            colour: Rc::new(Cell::new(0x0012_0000)),
            events: Vec::new(),
        }
    }

    /// Starts a program and lets it show a window.
    fn open(&mut self, app: &str) -> Program {
        let mut p = self.launch(app);
        p.show(self, 400, 300);
        p
    }

    fn win(&self, p: &Program) -> Option<&Win> {
        let kind = Kind::Client(p.window);
        self.desk.windows().iter().find(|w| w.kind == kind)
    }

    fn focused(&self, p: &Program) -> bool {
        self.desk.focused_client() == Some(p.window)
    }

    /// Moves the pointer to a place in the program's contents (logical pixels).
    fn point(&mut self, p: &Program, dx: i32, dy: i32) {
        let (x, y, ..) = self.win(p).expect("on the desktop").content();
        self.desk.pointer_to(x + dx, y + dy);
    }

    fn click(&mut self, (x, y): (i32, i32)) {
        self.desk.pointer_to(x, y);
        self.desk.button(true);
        self.desk.button(false);
        self.now += 1000; // the next one is no double click
        self.turn();
    }

    fn stopped(&self, p: &Program) -> Option<Gone> {
        self.orders.iter().find_map(|o| match o {
            Order::Stop { client, why, .. } if *client == p.id => Some(*why),
            _ => None,
        })
    }
}

impl Program {
    fn send(&mut self, w: &mut World, r: Request<'_>, with: Attachment<Mem, Pipe>) -> Reply {
        let mut b = [0u8; proto::MAX_MSG];
        let n = r.encode(7, &mut b).unwrap();
        w.host.message(self.id, &b[..n], with);
        w.turn();
        let mut answer = None;
        for m in self.read() {
            match m {
                ServerMsg::Reply { serial: 7, reply } => answer = Some(reply),
                ServerMsg::Reply { .. } => panic!("a reply nobody asked for"),
                ServerMsg::Event(e) => self.events.push(e),
            }
        }
        answer.expect("an answer")
    }

    fn read(&mut self) -> Vec<ServerMsg> {
        let mut q = self.pipe.0.borrow_mut();
        let mut all = Vec::new();
        while let Some(n) = q.pop_front() {
            let m: Vec<u8> = q.drain(..n as usize).collect();
            all.push(ServerMsg::decode(&m).unwrap());
        }
        all
    }

    /// What has happened since the last call.
    fn events(&mut self, w: &mut World) -> Vec<proto::Event> {
        w.turn();
        for m in self.read() {
            let ServerMsg::Event(e) = m else {
                panic!("a reply nobody asked for");
            };
            self.events.push(e);
        }
        std::mem::take(&mut self.events)
    }

    fn attach(&mut self, w: &mut World, slot: u8, (bw, bh): (u32, u32)) {
        let mem = Mem {
            pages: buffer_pages(bw, bh, bw).unwrap(),
            colour: self.colour.clone(),
        };
        let attach = Request::Attach {
            id: self.window,
            slot,
            w: bw,
            h: bh,
            stride: bw,
        };
        assert_eq!(self.send(w, attach, Attachment::Surface(mem)), Reply::Ok);
    }

    fn commit(&mut self, w: &mut World, slot: u8, (x, y, cw, ch): (u32, u32, u32, u32)) {
        let commit = Request::Commit {
            id: self.window,
            slot,
            x,
            y,
            w: cw,
            h: ch,
        };
        assert_eq!(self.send(w, commit, Attachment::None), Reply::Ok);
    }

    fn create(&mut self, w: &mut World, cw: u32, ch: u32) {
        let create = Request::Create {
            role: Role::Toplevel,
            parent: 0,
            x: 0,
            y: 0,
            w: cw,
            h: ch,
            title: "Title",
        };
        let Reply::Created { id, w, h, .. } = self.send(w, create, Attachment::None) else {
            panic!("no window")
        };
        (self.window, self.size) = (id, (w, h));
    }

    fn show(&mut self, w: &mut World, cw: u32, ch: u32) {
        let version = proto::VERSION;
        let pipe = Attachment::Sink(self.pipe.clone());
        let hello = self.send(w, Request::Hello { version }, pipe);
        assert!(matches!(hello, Reply::Welcome { .. }));
        self.create(w, cw, ch);
        self.attach(w, 0, self.size);
        self.commit(w, 0, (0, 0, self.size.0, self.size.1));
    }
}

#[test]
fn a_program_is_started_from_the_dock_and_gets_the_focus() {
    let mut w = World::new(1);
    let (x, y, iw, ih) = w.desk.dock_icon(w.desk.dock_len() - 1);
    w.click((x + iw / 2, y + ih / 2));
    let events = w.desk.take_events();
    let launch = |e: &Event| matches!(e, Event::Launch(app) if app == "sketch");
    assert!(events.iter().any(launch), "{events:?}");
    let mut p = w.open("sketch");
    assert!(w.focused(&p));
    let (_, _, cw, ch) = w.win(&p).unwrap().content();
    assert_eq!((cw, ch), (400, 300), "the size it asked for");
    assert_eq!(p.size, (400, 300));
    let gained = proto::Event::Focus {
        id: p.window,
        gained: true,
    };
    assert_eq!(p.events(&mut w), [gained], "and no Configure for that size");
    // with a window open, the dock brings it to the front instead of starting another
    w.desk.open(Kind::Files);
    assert!(!w.focused(&p));
    w.click((x + iw / 2, y + ih / 2));
    assert!(w.focused(&p));
    assert!(!w.desk.take_events().iter().any(launch));
}

#[test]
fn a_program_has_its_time_to_open_a_window_from_its_start_on() {
    let mut w = World::new(1);
    // a server that is asked for a program before it has ever run, late in the machine's life
    w.host = Host::new(&w.desk);
    w.now = 3_600_000;
    let mut p = w.launch("sketch");
    assert_eq!(w.stopped(&p), None);
    p.show(&mut w, 400, 300);
    assert!(w.win(&p).is_some());
}

#[test]
fn a_program_that_is_on_its_way_is_not_started_twice() {
    let mut w = World::new(1);
    let mut p = w.launch("sketch");
    let starts = |w: &World| {
        let start = |o: &&Order| matches!(o, Order::Start { .. });
        w.orders.iter().filter(start).count()
    };
    w.host.launch(&w.desk, "sketch", w.now);
    w.turn();
    assert_eq!(starts(&w), 1);
    w.launch("other");
    assert_eq!(starts(&w), 2);
    p.show(&mut w, 300, 200);
    w.host.launch(&w.desk, "sketch", w.now);
    w.turn();
    assert_eq!(
        starts(&w),
        3,
        "once it has a window it can be started again"
    );
}

#[test]
fn a_window_does_not_take_the_focus_from_what_the_user_does() {
    let mut w = World::new(1);
    w.desk.open(Kind::Terminal);
    // slow to start, and the user went on typing
    let mut slow = w.launch("slow");
    w.desk.key(Key::Char('l'), PLAIN);
    slow.show(&mut w, 300, 200);
    assert_eq!(w.desk.top_kind(), Some(Kind::Terminal));
    assert!(w.win(&slow).is_some());
    assert_eq!(slow.events(&mut w), []);
    // a second window of a program in the background stays behind too
    let first = slow.window;
    slow.create(&mut w, 300, 200);
    slow.attach(&mut w, 0, slow.size);
    slow.commit(&mut w, 0, (0, 0, 1, 1));
    assert_ne!(slow.window, first);
    assert_eq!(w.desk.top_kind(), Some(Kind::Terminal));
    // while the user works in the program, its next window comes to the front
    let title = w.win(&slow).map(|v| (v.x + v.w / 2, v.y + 8)).unwrap();
    w.desk.close_pid(w.desk.windows().last().unwrap().pid);
    w.click(title);
    assert!(w.focused(&slow));
    slow.create(&mut w, 300, 200);
    slow.attach(&mut w, 0, slow.size);
    slow.commit(&mut w, 0, (0, 0, 1, 1));
    assert!(w.focused(&slow), "the new one");
}

#[test]
fn keys_go_to_the_focused_program_and_their_releases_follow() {
    let mut w = World::new(1);
    let mut a = w.open("a");
    let mut b = w.open("b");
    a.events(&mut w);
    b.events(&mut w);
    let key = |p: &Program, key, mods, pressed| proto::Event::Key {
        id: p.window,
        key,
        mods,
        pressed,
    };
    let ctrl = Mods {
        ctrl: true,
        ..PLAIN
    };
    assert!(w.desk.key(Key::Char('s'), ctrl), "the desktop took it");
    w.desk.key_up(Key::Char('s'), PLAIN);
    w.desk.key(Key::PageDown, PLAIN);
    let s = KeyCode::Char('s');
    let got = b.events(&mut w);
    let want = [
        key(&b, s, proto::MOD_CTRL, true),
        key(&b, s, 0, false),
        key(&b, KeyCode::PageDown, 0, true),
    ];
    assert_eq!(got, want);
    assert_eq!(a.events(&mut w), []);
    // the focus moves while a key is down: a must not hear of a key it never saw go down
    let title = w.win(&a).map(|v| (v.x + 90, v.y + 8)).unwrap();
    w.click(title);
    assert!(w.focused(&a));
    w.desk.key_up(Key::PageDown, PLAIN);
    let lost = proto::Event::Focus {
        id: b.window,
        gained: false,
    };
    assert!(b.events(&mut w).contains(&lost));
    let keys = |e: &proto::Event| matches!(e, proto::Event::Key { .. });
    assert!(!a.events(&mut w).iter().any(keys));
}

#[test]
fn the_pointer_is_reported_in_buffer_pixels_and_captured_by_a_drag() {
    for scale in [1, 2] {
        let mut w = World::new(scale);
        let mut p = w.open("sketch");
        w.desk.pointer_to(2, 400);
        p.events(&mut w);
        let id = p.window;
        let at = |kind, x: i32, y: i32, buttons| proto::Event::Pointer {
            id,
            kind,
            x: x * scale,
            y: y * scale,
            buttons,
        };
        w.point(&p, 10, 20);
        w.desk.button(true);
        w.point(&p, 30, 20);
        // out of the window, over the desktop and its bars: still the program's
        w.point(&p, -40, -60);
        w.desk.button(false);
        let got = p.events(&mut w);
        let want = [
            at(PointerKind::Move, 10, 20, 0),
            at(PointerKind::Down, 10, 20, 1),
            at(PointerKind::Move, -40, -60, 1),
            at(PointerKind::Up, -40, -60, 0),
        ];
        assert_eq!(got.first(), want.first(), "scale {scale}");
        let pressed = got.iter().filter(|e| want.contains(e)).count();
        assert_eq!(pressed, 4, "scale {scale}: {got:?}");
        let leaves = |e: &&proto::Event| {
            let leave = PointerKind::Leave;
            matches!(e, proto::Event::Pointer { kind, .. } if *kind == leave)
        };
        assert_eq!(got.iter().filter(leaves).count(), 1, "{got:?}");
        assert!(leaves(&got.last().unwrap()), "after the button is up");
        // elsewhere on the desktop it hears nothing
        w.desk.pointer_to(3, 500);
        assert_eq!(p.events(&mut w), []);
    }
}

#[test]
fn a_new_size_is_told_once_and_the_old_picture_stays_until_it_is_replaced() {
    let mut w = World::new(1);
    let mut p = w.open("sketch");
    p.events(&mut w);
    w.click(Desk::max_button(w.win(&p).unwrap()));
    let (_, _, cw, ch) = w.win(&p).unwrap().content();
    assert!(cw > 400 && ch > 300);
    let sizes = |events: Vec<proto::Event>| -> Vec<(u32, u32)> {
        let size = |e: proto::Event| match e {
            proto::Event::Configure { w, h, .. } => Some((w, h)),
            _ => None,
        };
        events.into_iter().filter_map(size).collect()
    };
    assert_eq!(sizes(p.events(&mut w)), [(cw as u32, ch as u32)]);
    assert_eq!(sizes(p.events(&mut w)), []);
    // painting with a buffer that is too small
    let mut fb = Canvas::new(1280, 800, 0);
    w.desk.render_full_with(&mut fb, &w.host);
    let (x, y, ..) = w.win(&p).unwrap().content();
    let inside = fb.get(x + 399, y + 299).unwrap();
    assert_eq!(inside, 0x0012_0000 ^ ((299 * 400 + 399) & 0xffff));
    let margin = fb.get(x + 400, y + 299).unwrap();
    assert_eq!(fb.get(x + 600, y + 400), Some(margin), "one plain colour");
    p.attach(&mut w, 1, (cw as u32, ch as u32));
    p.commit(&mut w, 1, (0, 0, 1, 1));
    w.desk.render_with(&mut fb, &w.host);
    assert_ne!(fb.get(x + 600, y + 400), Some(margin), "all of it is new");
}

#[test]
fn closing_is_the_programs_decision_until_it_stops_answering() {
    let mut w = World::new(1);
    let mut p = w.open("sketch");
    p.events(&mut w);
    let close = Desk::close_button(w.win(&p).unwrap());
    w.click(close);
    let id = p.window;
    let asked = proto::Event::CloseRequested { id };
    assert!(p.events(&mut w).contains(&asked));
    assert!(w.win(&p).is_some(), "still there");
    p.send(&mut w, Request::KeepOpen { id }, Attachment::None);
    w.now += 60_000;
    w.turn();
    assert_eq!(w.stopped(&p), None, "it answered");
    w.click(close);
    p.events(&mut w);
    w.now += wm::server::CLOSE_MS;
    w.turn();
    assert_eq!(w.stopped(&p), Some(Gone::NotAnswering));
    assert!(w.win(&p).is_none());
    // one that does as it is asked goes without a word about it
    let mut q = w.open("sketch");
    w.click(Desk::close_button(w.win(&q).unwrap()));
    let id = q.window;
    q.send(&mut w, Request::Close { id }, Attachment::None);
    assert!(w.win(&q).is_none());
    assert_eq!(w.stopped(&q), None);
}

#[test]
fn a_locked_screen_keeps_everything_from_the_programs() {
    let mut w = World::new(1);
    let mut p = w.open("sketch");
    p.events(&mut w);
    w.desk.lock();
    assert_eq!(w.desk.mode(), Mode::Locked);
    let lost = proto::Event::Focus {
        id: p.window,
        gained: false,
    };
    assert_eq!(p.events(&mut w), [lost]);
    for c in "password".chars() {
        w.desk.key(Key::Char(c), PLAIN);
        w.desk.key_up(Key::Char(c), PLAIN);
    }
    let (x, y, ..) = w.win(&p).unwrap().content();
    w.desk.pointer_to(x + 5, y + 5);
    w.desk.button(true);
    w.desk.button(false);
    assert_eq!(p.events(&mut w), []);
    // what programs do meanwhile is not on the screen
    let mut fb = Canvas::new(1280, 800, 0);
    w.desk.render_full_with(&mut fb, &w.host);
    let before = fnv1a(&fb);
    p.colour.set(0x0055_0000);
    p.commit(&mut w, 0, (0, 0, 400, 300));
    let mut late = w.launch("late");
    late.show(&mut w, 300, 200);
    w.desk.render_full_with(&mut fb, &w.host);
    assert_eq!(fnv1a(&fb), before);
    assert_eq!(late.events(&mut w), [], "and gets no focus");
}

#[test]
fn the_end_of_the_session_ends_every_program() {
    let mut w = World::new(1);
    let p = w.open("a");
    let q = w.launch("b");
    w.desk.logout();
    w.host.end_all(&mut w.desk);
    w.turn();
    assert_eq!(w.host.clients(), 0);
    assert_eq!(w.stopped(&p), Some(Gone::Ended));
    assert_eq!(w.stopped(&q), Some(Gone::Ended));
    let client = |v: &&Win| matches!(v.kind, Kind::Client(_));
    assert_eq!(w.desk.windows().iter().filter(client).count(), 0);
}

#[test]
fn a_program_that_dies_in_the_middle_of_a_drag_leaves_nothing_behind() {
    let mut w = World::new(1);
    let p = w.open("a");
    let mut q = w.open("b");
    q.events(&mut w);
    let title = w.win(&p).map(|v| (v.x + 90, v.y + 8)).unwrap();
    w.click(title);
    w.point(&p, 10, 10);
    w.desk.button(true);
    w.desk.key(Key::Char('x'), PLAIN);
    w.host.exited(p.id);
    w.turn();
    assert!(w.win(&p).is_none());
    w.desk.pointer_by(5, 5);
    w.desk.button(false);
    w.desk.key_up(Key::Char('x'), PLAIN);
    w.turn();
    // the next window has the focus and works
    q.events(&mut w);
    w.point(&q, 50, 50);
    w.desk.button(true);
    w.desk.button(false);
    let down = |e: &proto::Event| {
        let down = PointerKind::Down;
        matches!(e, proto::Event::Pointer { kind, .. } if *kind == down)
    };
    assert!(q.events(&mut w).iter().any(down));
}

#[test]
fn repainting_what_changed_gives_the_same_picture_as_repainting_everything() {
    for scale in [1, 2] {
        let mut w = World::new(scale);
        let mut p = w.open("a");
        let mut q = w.open("b");
        let mut part = Canvas::new(1280 * scale, 800 * scale, 0);
        let mut full = Canvas::new(1280 * scale, 800 * scale, 0);
        w.desk.render_full_with(&mut part, &w.host);
        let mut check = |w: &mut World, what: &str| {
            w.desk.render_with(&mut part, &w.host);
            w.desk.render_full_with(&mut full, &w.host);
            assert_eq!(fnv1a(&part), fnv1a(&full), "scale {scale}: {what}");
        };
        // the window below changes, and only the part it said (its pixels are one colour cell)
        let all = (0, 0, p.size.0, p.size.1);
        p.colour.set(0x0000_ff00);
        p.commit(&mut w, 0, all);
        check(&mut w, "a covered window changed");
        w.point(&q, 120, 130);
        q.colour.set(0x00ff_0000);
        q.commit(&mut w, 0, (0, 0, q.size.0, q.size.1));
        check(&mut w, "the window under the pointer changed");
        w.click(Desk::min_button(w.win(&q).unwrap()));
        check(&mut w, "minimised");
        q.commit(&mut w, 0, all);
        check(&mut w, "a hidden window changed");
        w.click(Desk::max_button(w.win(&p).unwrap()));
        check(&mut w, "maximised with the old buffer");
        w.host.exited(p.id);
        w.turn();
        check(&mut w, "gone");
    }
}

#[test]
fn a_program_that_repaints_without_end_leaves_time_for_the_rest() {
    let mut w = World::new(1);
    let mut p = w.open("busy");
    let mut fb = Canvas::new(1280, 800, 0);
    w.desk.render_full_with(&mut fb, &w.host);
    // a repaint that took 50 ms: for as long again the program can cause no other
    w.host.painted(w.now, 50);
    let mut quiet = 0;
    for _ in 0..4 {
        p.commit(&mut w, 0, (0, 0, 400, 300));
        quiet += usize::from(!w.desk.has_damage());
    }
    assert_eq!(quiet, 4);
    w.turn();
    assert!(w.desk.has_damage(), "nothing is forgotten");
}

#[test]
fn the_pixels_are_pinned() {
    for scale in [1, 2] {
        let fb = render_windows_at(scale);
        write_out(&format!("desktop-windows-{scale}x.png"), &png(&fb));
        // the top byte of a program's pixels stays out of the framebuffer
        assert!(fb.px.iter().all(|p| p >> 24 == 0), "scale {scale}");
    }
    assert_eq!(
        windows_checksum(),
        WINDOWS_CHECKSUM,
        "render changed: if intended, update WINDOWS_CHECKSUM and scripts/ktest.sh"
    );
}
