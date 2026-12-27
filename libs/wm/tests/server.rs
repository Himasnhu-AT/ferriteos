use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use wm::Rect;
use wm::proto::*;
use wm::server::*;

const A: ClientId = 1;
const B: ClientId = 2;

/// Shared memory whose pages all hold `fill`; `Rc` counts who still holds it.
struct Mem {
    pages: usize,
    fill: u32,
    _held: Rc<()>,
}

impl Surface for Mem {
    fn pages(&self) -> usize {
        self.pages
    }
    fn read(&self, first: usize, out: &mut [u32]) -> bool {
        if first + out.len() > self.pages * 1024 {
            return false;
        }
        out.fill(self.fill);
        true
    }
}

#[derive(Default)]
struct PipeState {
    data: RefCell<VecDeque<u8>>,
    capacity: Cell<usize>,
    closed: Cell<bool>,
}

struct Pipe(Rc<PipeState>);

impl Sink for Pipe {
    fn write(&mut self, d: &[u8]) -> Result<usize, Broken> {
        if self.0.closed.get() {
            return Err(Broken);
        }
        let mut q = self.0.data.borrow_mut();
        let n = d.len().min(self.0.capacity.get() - q.len());
        q.extend(&d[..n]);
        Ok(n)
    }
    fn closed(&self) -> bool {
        self.0.closed.get()
    }
}

struct Peer {
    id: ClientId,
    pipe: Rc<PipeState>,
    frames: Frames,
    serial: u32,
    mem: Rc<()>,
}

type Srv = Server<Mem, Pipe>;

const SCREEN: Screen = Screen {
    w: 1280,
    h: 800,
    scale: 1,
    min: (278, 123),
    max: (1262, 700),
};

fn server() -> Srv {
    Server::new(SCREEN)
}

impl Peer {
    fn new(s: &mut Srv, id: ClientId) -> Peer {
        assert!(s.add_client(id, "app", 0));
        let pipe = Rc::new(PipeState::default());
        pipe.capacity.set(4096);
        Peer {
            id,
            pipe,
            frames: Frames::new(),
            serial: 0,
            mem: Rc::new(()),
        }
    }

    /// A client that has said hello and read the answer.
    fn connected(s: &mut Srv, id: ClientId) -> Peer {
        let mut p = Peer::new(s, id);
        let sink = Attachment::Sink(Pipe(p.pipe.clone()));
        assert!(matches!(
            p.ask(s, Request::Hello { version: VERSION }, sink),
            Reply::Welcome { version: 1, .. }
        ));
        p
    }

    fn send(&mut self, s: &mut Srv, r: Request<'_>, with: Attachment<Mem, Pipe>) {
        let mut b = [0u8; MAX_MSG];
        self.serial += 1;
        let n = r.encode(self.serial, &mut b).unwrap();
        s.message(self.id, &b[..n], with);
    }

    fn read(&mut self) -> Vec<ServerMsg> {
        let mut got = Vec::new();
        loop {
            while let Some(m) = self.frames.next_msg() {
                got.push(m.expect("the server sends valid messages"));
            }
            let mut q = self.pipe.data.borrow_mut();
            if q.is_empty() {
                return got;
            }
            let room = self.frames.room();
            let n = room.len().min(q.len());
            for (to, from) in room.iter_mut().zip(q.drain(..n)) {
                *to = from;
            }
            self.frames.filled(n);
        }
    }

    fn events(&mut self, s: &mut Srv) -> Vec<Event> {
        let now = clock(s);
        s.tick(now);
        self.read()
            .into_iter()
            .map(|m| match m {
                ServerMsg::Event(e) => e,
                r => panic!("unexpected reply {r:?}"),
            })
            .collect()
    }

    /// Sends a request and returns its reply; nothing else may be waiting.
    fn ask(&mut self, s: &mut Srv, r: Request<'_>, with: Attachment<Mem, Pipe>) -> Reply {
        self.send(s, r, with);
        let now = clock(s);
        s.tick(now);
        let serial = self.serial;
        self.read()
            .into_iter()
            .find_map(|m| match m {
                ServerMsg::Reply { serial: n, reply } if n == serial => Some(reply),
                _ => None,
            })
            .expect("every request is answered")
    }

    fn plain(&mut self, s: &mut Srv, r: Request<'_>) -> Reply {
        self.ask(s, r, Attachment::None)
    }

    fn mem(&self, pages: usize, fill: u32) -> Attachment<Mem, Pipe> {
        Attachment::Surface(Mem {
            pages,
            fill,
            _held: self.mem.clone(),
        })
    }

    fn create(&mut self, s: &mut Srv, w: u32, h: u32) -> Reply {
        self.plain(s, create(w, h, "t"))
    }

    fn attach(&mut self, s: &mut Srv, id: u32, slot: u8, w: u32, h: u32, fill: u32) -> Reply {
        let with = self.mem(buffer_pages(w, h, w).unwrap(), fill);
        let stride = w;
        self.ask(
            s,
            Request::Attach {
                id,
                slot,
                w,
                h,
                stride,
            },
            with,
        )
    }

    /// A window of 300 x 200 on the desktop.
    fn window(&mut self, s: &mut Srv) -> u32 {
        let Reply::Created { id, w, h, .. } = self.create(s, 300, 200) else {
            panic!("no window");
        };
        assert_eq!((w, h), (300, 200));
        assert_eq!(self.attach(s, id, 0, w, h, 0xaa), Reply::Ok);
        assert_eq!(self.plain(s, commit(id, 0, (0, 0, w, h))), Reply::Ok);
        id
    }
}

thread_local!(static NOW: Cell<u64> = const { Cell::new(0) });

/// The time the tests tick with; [`pass`] moves it.
fn clock(_: &Srv) -> u64 {
    NOW.get()
}

fn pass(s: &mut Srv, ms: u64) {
    NOW.set(NOW.get() + ms);
    s.tick(NOW.get());
}

fn create(w: u32, h: u32, title: &str) -> Request<'_> {
    Request::Create {
        role: Role::Toplevel,
        parent: 0,
        x: 0,
        y: 0,
        w,
        h,
        title,
    }
}

fn commit(id: u32, slot: u8, (x, y, w, h): (u32, u32, u32, u32)) -> Request<'static> {
    Request::Commit {
        id,
        slot,
        x,
        y,
        w,
        h,
    }
}

fn gone(s: &mut Srv) -> Vec<(ClientId, Gone)> {
    s.take_actions()
        .into_iter()
        .filter_map(|a| match a {
            Action::Gone { client, why, .. } => Some((client, why)),
            _ => None,
        })
        .collect()
}

#[test]
fn a_window_appears_with_its_first_commit() {
    let mut s = server();
    let mut a = Peer::connected(&mut s, A);
    let Reply::Created { id, w, h, scale } = a.plain(&mut s, create(300, 200, "Sketch")) else {
        panic!("not created");
    };
    assert_eq!((w, h, scale), (300, 200, 1));
    assert_eq!(a.attach(&mut s, id, 0, w, h, 7), Reply::Ok);
    assert_eq!(s.take_actions(), [], "nothing to show yet");
    assert!(s.shown(id).is_none());
    assert_eq!(a.plain(&mut s, commit(id, 0, (0, 0, w, h))), Reply::Ok);
    assert_eq!(
        s.take_actions(),
        [Action::Open {
            client: A,
            window: id,
            title: "Sketch".into(),
            w,
            h
        }]
    );
    let v = s.shown(id).unwrap();
    let mut row = [0; 300];
    assert!(v.row(0, 199, &mut row));
    assert!(row.iter().all(|p| *p == 7));
    assert!(!v.row(0, 200, &mut row), "below the last row");
    assert!(!v.row(1, 0, &mut row), "past the end of a row");
    assert!(!v.row(u32::MAX, 0, &mut row));
}

#[test]
fn the_server_decides_the_size() {
    let mut s = server();
    let mut a = Peer::connected(&mut s, A);
    for (ask, get) in [
        ((1, 1), SCREEN.min),
        ((MAX_DIM, MAX_DIM), SCREEN.max),
        ((400, 1), (400, SCREEN.min.1)),
    ] {
        let Reply::Created { w, h, .. } = a.create(&mut s, ask.0, ask.1) else {
            panic!("{ask:?}");
        };
        assert_eq!((w, h), get);
    }
    for (w, h) in [(0, 10), (10, 0), (MAX_DIM + 1, 1), (u32::MAX, u32::MAX)] {
        assert_eq!(a.create(&mut s, w, h), Reply::Err(WmError::BadSize));
    }
    // on a screen twice as dense a window has twice the pixels
    s.set_screen(Screen { scale: 2, ..SCREEN });
    let Reply::Created { w, h, scale, .. } = a.create(&mut s, 300, 200) else {
        panic!("not created");
    };
    assert_eq!((w, h, scale), (600, 400, 2));
}

#[test]
fn window_limits_and_numbers_never_used_twice() {
    let mut s = server();
    let mut a = Peer::connected(&mut s, A);
    let mut ids = Vec::new();
    for _ in 0..MAX_PER_CLIENT {
        let Reply::Created { id, .. } = a.create(&mut s, 8, 8) else {
            panic!("not created");
        };
        ids.push(id);
    }
    let full = Reply::Err(WmError::TooManyWindows);
    assert_eq!(a.create(&mut s, 8, 8), full);
    assert_eq!(a.plain(&mut s, Request::Close { id: ids[0] }), Reply::Ok);
    let Reply::Created { id, .. } = a.create(&mut s, 8, 8) else {
        panic!("closing one makes room");
    };
    assert!(!ids.contains(&id));
    // the limit for all clients together
    for client in 2..=(MAX_WINDOWS / MAX_PER_CLIENT) as u64 {
        let mut p = Peer::connected(&mut s, client);
        for _ in 0..MAX_PER_CLIENT {
            assert!(matches!(p.create(&mut s, 8, 8), Reply::Created { .. }));
        }
    }
    let mut late = Peer::connected(&mut s, 99);
    assert_eq!(late.create(&mut s, 8, 8), full);
}

#[test]
fn the_number_of_clients_is_limited() {
    let mut s = server();
    for id in 0..MAX_CLIENTS as u64 {
        assert!(s.add_client(id, "x", 0));
        assert!(!s.add_client(id, "x", 0), "taken");
    }
    assert!(!s.add_client(1000, "x", 0));
    s.end(0, Gone::Ended);
    assert!(s.add_client(1000, "x", 0));
}

#[test]
fn clients_cannot_touch_each_others_windows() {
    let mut s = server();
    let mut a = Peer::connected(&mut s, A);
    let mut b = Peer::connected(&mut s, B);
    let id = a.window(&mut s);
    s.take_actions();
    let none = Reply::Err(WmError::NoSuchWindow);
    for r in [
        commit(id, 0, (0, 0, 1, 1)),
        Request::SetTitle { id, title: "pwn" },
        Request::KeepOpen { id },
        Request::Close { id },
        // a window nobody has looks exactly the same
        Request::Close { id: 77 },
    ] {
        assert_eq!(b.plain(&mut s, r), none, "{r:?}");
    }
    assert_eq!(b.attach(&mut s, id, 1, 300, 200, 0), none);
    assert_eq!(s.take_actions(), []);
    assert!(s.shown(id).is_some());
}

#[test]
fn buffers_are_checked_before_they_are_kept() {
    let mut s = server();
    let mut a = Peer::connected(&mut s, A);
    let id = a.window(&mut s);
    let at = |slot, w, h, stride| Request::Attach {
        id,
        slot,
        w,
        h,
        stride,
    };
    // 300 x 200 x 4 bytes are 58.6 pages
    let bad = Reply::Err(WmError::BadBuffer);
    for pages in [0, 58, 60, 1024] {
        let with = a.mem(pages, 0);
        assert_eq!(a.ask(&mut s, at(1, 300, 200, 300), with), bad, "{pages}");
    }
    assert_eq!(a.plain(&mut s, at(1, 300, 200, 300)), bad, "no memory");
    for (w, h, stride) in [
        (0, 1, 1),
        (1, 0, 1),
        (10, 10, 9),
        (1, 1, 0),
        (MAX_DIM + 1, 1, MAX_DIM + 1),
        (1, MAX_DIM + 1, 1),
        (MAX_DIM, MAX_DIM, MAX_DIM),
        (u32::MAX, u32::MAX, u32::MAX),
        (1, u32::MAX, MAX_DIM),
    ] {
        let with = a.mem(1, 0);
        assert_eq!(
            a.ask(&mut s, at(1, w, h, stride), with),
            Reply::Err(WmError::BadSize),
            "{w}x{h}/{stride}"
        );
    }
    for slot in [2, 3, 255] {
        let with = a.mem(59, 0);
        assert_eq!(
            a.ask(&mut s, at(slot, 300, 200, 300), with),
            Reply::Err(WmError::BadSlot)
        );
        assert_eq!(
            a.plain(&mut s, commit(id, slot, (0, 0, 1, 1))),
            Reply::Err(WmError::BadSlot)
        );
    }
    assert_eq!(
        a.plain(&mut s, commit(id, 1, (0, 0, 1, 1))),
        Reply::Err(WmError::BadSlot),
        "nothing attached"
    );
    assert_eq!(
        a.attach(&mut s, id, 0, 300, 200, 0),
        Reply::Err(WmError::SlotBusy)
    );
    // nothing that was refused is still held: only the one buffer of the window
    assert_eq!(Rc::strong_count(&a.mem), 2);
}

#[test]
fn damage_must_lie_inside_the_buffer() {
    let mut s = server();
    let mut a = Peer::connected(&mut s, A);
    let id = a.window(&mut s);
    s.take_actions();
    for r in [
        (0, 0, 301, 1),
        (0, 0, 1, 201),
        (300, 0, 1, 1),
        (u32::MAX, 0, 1, 1),
        (1, 1, u32::MAX, 1),
        (u32::MAX, u32::MAX, u32::MAX, u32::MAX),
    ] {
        assert_eq!(
            a.plain(&mut s, commit(id, 0, r)),
            Reply::Err(WmError::BadRect),
            "{r:?}"
        );
    }
    assert_eq!(a.plain(&mut s, commit(id, 0, (300, 200, 0, 0))), Reply::Ok);
    assert_eq!(s.take_actions(), [], "an empty rectangle changes nothing");
    assert_eq!(a.plain(&mut s, commit(id, 0, (299, 199, 1, 1))), Reply::Ok);
    assert_eq!(
        s.take_actions(),
        [Action::Damage {
            window: id,
            rect: Rect::new(299, 199, 1, 1)
        }]
    );
}

#[test]
fn a_shown_slot_is_released_when_another_takes_its_place() {
    let mut s = server();
    let mut a = Peer::connected(&mut s, A);
    let id = a.window(&mut s);
    assert_eq!(a.attach(&mut s, id, 1, 300, 200, 0xbb), Reply::Ok);
    s.take_actions();
    a.send(&mut s, commit(id, 1, (5, 6, 7, 8)), Attachment::None);
    s.tick(clock(&s));
    assert_eq!(
        a.read(),
        [
            ServerMsg::Event(Event::Release { id, slot: 0 }),
            ServerMsg::Reply {
                serial: a.serial,
                reply: Reply::Ok
            },
        ]
    );
    let mut px = [0];
    assert!(s.shown(id).unwrap().row(0, 0, &mut px));
    assert_eq!(px, [0xbb]);
    // the released slot takes a buffer of another size; showing it repaints both sizes
    assert_eq!(a.attach(&mut s, id, 0, 400, 100, 0xcc), Reply::Ok);
    s.take_actions();
    assert_eq!(a.plain(&mut s, commit(id, 0, (0, 0, 1, 1))), Reply::Ok);
    assert_eq!(
        s.take_actions(),
        [Action::Damage {
            window: id,
            rect: Rect::new(0, 0, 400, 200)
        }]
    );
    // the window holds two buffers, whatever was attached before
    assert_eq!(Rc::strong_count(&a.mem), 3);
}

#[test]
fn a_buffer_that_is_not_shown_can_be_taken_back() {
    let mut s = server();
    let mut a = Peer::connected(&mut s, A);
    let id = a.window(&mut s);
    assert_eq!(a.attach(&mut s, id, 1, 300, 200, 0xbb), Reply::Ok);
    assert_eq!(Rc::strong_count(&a.mem), 3);
    let detach = |slot| Request::Detach { id, slot };
    assert_eq!(a.plain(&mut s, detach(1)), Reply::Ok);
    assert_eq!(Rc::strong_count(&a.mem), 2, "let go of before the answer");
    let empty = Reply::Err(WmError::BadSlot);
    assert_eq!(a.plain(&mut s, detach(1)), empty);
    assert_eq!(a.plain(&mut s, detach(9)), empty);
    assert_eq!(a.plain(&mut s, detach(0)), Reply::Err(WmError::SlotBusy));
    let other = Request::Detach {
        id: id + 1,
        slot: 1,
    };
    assert_eq!(a.plain(&mut s, other), Reply::Err(WmError::NoSuchWindow));
    assert!(s.shown(id).is_some());
}

#[test]
fn a_client_must_say_hello_first_and_bring_a_pipe() {
    let mut s = server();
    let hello = Request::Hello { version: VERSION };
    for (id, r, with) in [
        (1, create(1, 1, ""), Attachment::None),
        (2, hello, Attachment::None),
        (3, hello, Attachment::Other),
    ] {
        let mut p = Peer::new(&mut s, id);
        p.send(&mut s, r, with);
        assert_eq!(gone(&mut s), [(id, Gone::Protocol)], "{r:?}");
    }
    let mut p = Peer::new(&mut s, 4);
    let mem = p.mem(1, 0);
    p.send(&mut s, hello, mem);
    assert_eq!(gone(&mut s), [(4, Gone::Protocol)]);
    // twice is an error, and the first pipe stays
    let mut p = Peer::connected(&mut s, 5);
    let second = Attachment::Sink(Pipe(Rc::new(PipeState::default())));
    assert_eq!(p.ask(&mut s, hello, second), Reply::Err(WmError::BadState));
}

#[test]
fn an_unknown_version_is_refused_and_may_be_corrected() {
    let mut s = server();
    let mut p = Peer::new(&mut s, A);
    for version in [0, 2, u16::MAX] {
        let sink = Attachment::Sink(Pipe(p.pipe.clone()));
        let r = p.ask(&mut s, Request::Hello { version }, sink);
        assert_eq!(r, Reply::Err(WmError::BadVersion));
    }
    let sink = Attachment::Sink(Pipe(p.pipe.clone()));
    assert!(matches!(
        p.ask(&mut s, Request::Hello { version: VERSION }, sink),
        Reply::Welcome { .. }
    ));
}

#[test]
fn popups_and_placement_are_refused_not_ignored() {
    let mut s = server();
    let mut a = Peer::connected(&mut s, A);
    for (role, parent, x, y) in [
        (Role::Popup, 0, 0, 0),
        (Role::Toplevel, 1, 0, 0),
        (Role::Toplevel, 0, 1, 0),
        (Role::Toplevel, 0, 0, -1),
    ] {
        let r = Request::Create {
            role,
            parent,
            x,
            y,
            w: 300,
            h: 200,
            title: "",
        };
        assert_eq!(a.plain(&mut s, r), Reply::Err(WmError::Unsupported));
    }
}

#[test]
fn garbage_and_stray_objects_end_the_client_and_nobody_else() {
    let mut s = server();
    let mut b = Peer::connected(&mut s, B);
    let theirs = b.window(&mut s);
    for (n, msg) in [&[][..], &[0], &[2, 1], &[0xff; 200]].iter().enumerate() {
        let id = 10 + n as u64;
        let mut p = Peer::connected(&mut s, id);
        let mine = p.window(&mut s);
        s.take_actions();
        s.message(id, msg, Attachment::None);
        let acts = s.take_actions();
        assert_eq!(acts[0], Action::Close { window: mine });
        assert!(
            matches!(acts[1], Action::Gone { client, why: Gone::Wire(_), .. } if client == id),
            "{acts:?}"
        );
        assert_eq!(Rc::strong_count(&p.mem), 1, "its memory is given back");
        assert_eq!(Rc::strong_count(&p.pipe), 1, "and its pipe closed");
    }
    let mut p = Peer::connected(&mut s, 50);
    let mem = p.mem(1, 0);
    p.send(&mut s, Request::Close { id: 1 }, mem);
    assert_eq!(gone(&mut s), [(50, Gone::Protocol)]);
    // no longer (or never) known: ignored
    s.message(50, &[0], Attachment::None);
    s.message(12345, &[0], Attachment::None);
    assert_eq!(s.take_actions(), []);
    assert!(s.shown(theirs).is_some());
    assert_eq!(b.plain(&mut s, commit(theirs, 0, (0, 0, 1, 1))), Reply::Ok);
}

#[test]
fn a_flood_ends_the_client_but_a_steady_pace_does_not() {
    let mut s = server();
    let mut a = Peer::connected(&mut s, A);
    let id = a.window(&mut s);
    // as fast as the rate allows, for a long time
    for _ in 0..500 {
        for _ in 0..10 * RATE_PER_MS {
            a.send(&mut s, commit(id, 0, (0, 0, 1, 1)), Attachment::None);
            s.tick(clock(&s));
            a.read();
        }
        pass(&mut s, 10);
    }
    assert_eq!(gone(&mut s), []);
    for _ in 0..=BURST {
        a.send(&mut s, commit(id, 0, (0, 0, 1, 1)), Attachment::None);
        s.tick(clock(&s));
        a.read();
    }
    assert_eq!(gone(&mut s), [(A, Gone::Flood)]);
}

#[test]
fn a_client_that_never_reads_is_dropped_and_costs_little() {
    let mut s = server();
    let mut a = Peer::connected(&mut s, A);
    let id = a.window(&mut s);
    s.take_actions();
    a.pipe.capacity.set(0);
    let mut sent = 0;
    while gone(&mut s).is_empty() {
        a.send(&mut s, commit(id, 0, (0, 0, 1, 1)), Attachment::None);
        sent += 1;
        assert!(sent <= MAX_REPLIES + 2, "replies pile up without end");
    }
    // one that asks nothing is not dropped for input it does not read
    let mut b = Peer::connected(&mut s, B);
    let id = b.window(&mut s);
    b.pipe.capacity.set(0);
    for _ in 0..10_000 {
        s.key(id, KeyCode::Enter, 0, true);
        s.tick(clock(&s));
    }
    assert_eq!(gone(&mut s), []);
    // but what cannot be left out does add up
    for n in 0..=MAX_STATE + 1 {
        s.focus(id, n % 2 == 0);
    }
    s.tick(clock(&s));
    assert_eq!(gone(&mut s), [(B, Gone::NotReading)]);
}

#[test]
fn lost_input_is_counted_and_reported_in_its_place() {
    let mut s = server();
    let mut a = Peer::connected(&mut s, A);
    let id = a.window(&mut s);
    let key = |c| Event::Key {
        id,
        key: KeyCode::Char(c),
        mods: 0,
        pressed: true,
    };
    for _ in 0..MAX_INPUT {
        s.key(id, KeyCode::Char('a'), 0, true);
    }
    for _ in 0..5 {
        s.key(id, KeyCode::Char('b'), 0, true);
    }
    let first = a.events(&mut s);
    assert_eq!(first, [key('a'); MAX_INPUT]);
    s.key(id, KeyCode::Char('c'), 0, true);
    assert_eq!(a.events(&mut s), [Event::Dropped { count: 5 }, key('c')]);
}

#[test]
fn moves_and_sizes_are_merged_but_presses_are_not() {
    let mut s = server();
    let mut a = Peer::connected(&mut s, A);
    let id = a.window(&mut s);
    let at = |kind, x, buttons| Event::Pointer {
        id,
        kind,
        x,
        y: 1,
        buttons,
    };
    for x in 0..500 {
        s.pointer(id, PointerKind::Move, (x, 1), 0);
    }
    s.pointer(id, PointerKind::Down, (499, 1), BTN_LEFT);
    for x in 0..500 {
        s.pointer(id, PointerKind::Move, (x, 1), BTN_LEFT);
        s.configure(id, 300 + x as u32, 200, 1);
    }
    let mut got = a.events(&mut s);
    // only the last size and the last position are left
    let sizes: Vec<_> = (got.iter())
        .filter(|e| matches!(e, Event::Configure { .. }))
        .copied()
        .collect();
    assert_eq!(
        sizes,
        [Event::Configure {
            id,
            w: 799,
            h: 200,
            scale: 1
        }]
    );
    got.retain(|e| !matches!(e, Event::Configure { .. }));
    assert_eq!(
        got[..2],
        [
            at(PointerKind::Move, 499, 0),
            at(PointerKind::Down, 499, BTN_LEFT)
        ]
    );
    assert_eq!(got[2..], [at(PointerKind::Move, 499, BTN_LEFT)]);
    // the same size again is no news
    s.configure(id, 799, 200, 1);
    assert_eq!(a.events(&mut s), []);
}

#[test]
fn input_goes_to_the_windows_owner_only() {
    let mut s = server();
    let mut a = Peer::connected(&mut s, A);
    let mut b = Peer::connected(&mut s, B);
    let wa = a.window(&mut s);
    b.window(&mut s);
    s.focus(wa, true);
    s.key(wa, KeyCode::Char('q'), MOD_SHIFT, true);
    s.key(999, KeyCode::Char('q'), 0, true);
    s.pointer(999, PointerKind::Down, (0, 0), 1);
    s.request_close(999);
    s.configure(999, 1, 1, 1);
    assert_eq!(b.events(&mut s), []);
    assert_eq!(
        a.events(&mut s),
        [
            Event::Focus {
                id: wa,
                gained: true
            },
            Event::Key {
                id: wa,
                key: KeyCode::Char('q'),
                mods: MOD_SHIFT,
                pressed: true
            }
        ]
    );
}

#[test]
fn a_request_to_close_must_be_answered() {
    let mut s = server();
    let mut a = Peer::connected(&mut s, A);
    let id = a.window(&mut s);
    pass(&mut s, 1);
    s.request_close(id);
    s.request_close(id);
    assert_eq!(a.events(&mut s), [Event::CloseRequested { id }], "once");
    assert_eq!(a.plain(&mut s, Request::KeepOpen { id }), Reply::Ok);
    pass(&mut s, 10 * CLOSE_MS);
    assert_eq!(gone(&mut s), [], "it asked for time");
    s.request_close(id);
    pass(&mut s, CLOSE_MS - 1);
    assert_eq!(gone(&mut s), []);
    pass(&mut s, 1);
    assert_eq!(
        s.take_actions(),
        [
            Action::Close { window: id },
            Action::Gone {
                client: A,
                name: "app".into(),
                why: Gone::NotAnswering
            }
        ]
    );
}

#[test]
fn a_client_without_a_window_is_ended_after_a_while() {
    let mut s = server();
    NOW.set(1000);
    let start = |s: &mut Srv, id| assert!(s.add_client(id, "app", NOW.get()));
    start(&mut s, 7); // never says a word
    let mut a = Peer::connected(&mut s, A);
    s.end(A, Gone::Ended);
    a = {
        start(&mut s, A);
        Peer { ..a }
    };
    let sink = Attachment::Sink(Pipe(a.pipe.clone()));
    a.ask(&mut s, Request::Hello { version: VERSION }, sink);
    let id = a.window(&mut s);
    s.take_actions();
    pass(&mut s, IDLE_MS - 1);
    assert_eq!(gone(&mut s), []);
    pass(&mut s, 1);
    assert_eq!(gone(&mut s), [(7, Gone::NoWindow)]);
    // a window that is not shown does not count
    let Reply::Created { id: hidden, .. } = a.create(&mut s, 300, 200) else {
        panic!("not created");
    };
    assert_eq!(a.plain(&mut s, Request::Close { id }), Reply::Ok);
    pass(&mut s, IDLE_MS - 1);
    assert_eq!(gone(&mut s), []);
    pass(&mut s, 1);
    assert_eq!(gone(&mut s), [(A, Gone::NoWindow)]);
    assert!(s.shown(hidden).is_none());
}

#[test]
fn a_closed_pipe_ends_the_client() {
    let mut s = server();
    let mut a = Peer::connected(&mut s, A);
    let id = a.window(&mut s);
    s.take_actions();
    a.pipe.closed.set(true);
    s.focus(id, true); // there is something to write, which fails
    s.tick(clock(&s));
    pass(&mut s, HANGUP_MS - 1);
    assert_eq!(gone(&mut s), []);
    pass(&mut s, 1);
    assert_eq!(gone(&mut s), [(A, Gone::PipeClosed)]);
    assert_eq!(s.clients(), 0);
    s.focus(id, false);
    s.end(A, Gone::Ended);
    assert_eq!(s.take_actions(), []);
}

#[test]
fn a_closed_pipe_is_noticed_with_nothing_to_write() {
    // closed after the greeting, by a client that then says nothing
    let mut s = server();
    let a = Peer::connected(&mut s, A);
    a.pipe.closed.set(true);
    pass(&mut s, 0);
    pass(&mut s, HANGUP_MS);
    assert_eq!(gone(&mut s), [(A, Gone::PipeClosed)]);
    // closed before the greeting could be written
    let mut b = Peer::new(&mut s, B);
    b.pipe.closed.set(true);
    let sink = Attachment::Sink(Pipe(b.pipe.clone()));
    b.send(&mut s, Request::Hello { version: VERSION }, sink);
    pass(&mut s, 0);
    pass(&mut s, HANGUP_MS);
    assert_eq!(gone(&mut s), [(B, Gone::PipeClosed)]);
}

#[test]
fn a_program_that_ends_has_not_hung_up() {
    // its pipe closes a little before the server is told that the process is gone
    let mut s = server();
    let mut a = Peer::connected(&mut s, A);
    a.window(&mut s);
    s.take_actions();
    a.pipe.closed.set(true);
    pass(&mut s, 0);
    pass(&mut s, HANGUP_MS - 1);
    s.end(A, Gone::Ended);
    pass(&mut s, HANGUP_MS);
    assert_eq!(gone(&mut s), [(A, Gone::Ended)]);
}

#[test]
fn a_full_pipe_loses_nothing_it_has_begun() {
    let mut s = server();
    let mut a = Peer::connected(&mut s, A);
    let id = a.window(&mut s);
    a.pipe.capacity.set(5); // less than any message
    let want: Vec<Event> = ('a'..='z')
        .map(|c| Event::Key {
            id,
            key: KeyCode::Char(c),
            mods: 0,
            pressed: true,
        })
        .collect();
    for c in 'a'..='z' {
        s.key(id, KeyCode::Char(c), 0, true);
    }
    let mut got = Vec::new();
    for _ in 0..200 {
        got.extend(a.events(&mut s));
    }
    assert_eq!(got, want);
}

#[test]
fn titles_change_only_what_is_on_the_desktop() {
    let mut s = server();
    let mut a = Peer::connected(&mut s, A);
    let Reply::Created { id, w, h, .. } = a.plain(&mut s, create(300, 200, "one")) else {
        panic!("not created");
    };
    let title = |title| Request::SetTitle { id, title };
    assert_eq!(a.plain(&mut s, title("two")), Reply::Ok);
    assert_eq!(s.take_actions(), []);
    a.attach(&mut s, id, 0, w, h, 0);
    a.plain(&mut s, commit(id, 0, (0, 0, w, h)));
    assert!(matches!(&s.take_actions()[..], [Action::Open { title, .. }] if title == "two"));
    assert_eq!(a.plain(&mut s, title("three")), Reply::Ok);
    assert_eq!(
        s.take_actions(),
        [Action::Title {
            window: id,
            title: "three".into()
        }]
    );
}
