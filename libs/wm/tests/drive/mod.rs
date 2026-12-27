//! Plays a string of bytes as what clients, the desktop and time do to a [`Server`], and checks after
//! every step what must always hold. Shared by the fuzz target `wm` (fuzz/fuzz_targets/wm.rs) and the
//! replay of its corpus (tests/corpus.rs).
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;
use wm::proto::{Frames, KeyCode, PointerKind};
use wm::server::*;

struct Mem {
    pages: usize,
}

impl Surface for Mem {
    fn pages(&self) -> usize {
        self.pages
    }
    fn read(&self, first: usize, out: &mut [u32]) -> bool {
        assert!(first + out.len() <= self.pages * 1024, "read past the end");
        true
    }
}

struct Pipe {
    data: Rc<RefCell<VecDeque<u8>>>,
    closed: Rc<Cell<bool>>,
}

impl Sink for Pipe {
    fn write(&mut self, d: &[u8]) -> Result<usize, Broken> {
        if self.closed.get() {
            return Err(Broken);
        }
        let mut q = self.data.borrow_mut();
        let n = d.len().min(256usize.saturating_sub(q.len()));
        q.extend(&d[..n]);
        Ok(n)
    }
    fn closed(&self) -> bool {
        self.closed.get()
    }
}

/// A client as the kernel sees it: a number, and the reading end of a pipe.
struct Peer {
    id: ClientId,
    data: Rc<RefCell<VecDeque<u8>>>,
    closed: Rc<Cell<bool>>,
    frames: Frames,
}

impl Peer {
    fn new(id: ClientId) -> Peer {
        Peer {
            id,
            data: Rc::default(),
            closed: Rc::default(),
            frames: Frames::new(),
        }
    }

    fn read(&mut self) {
        loop {
            while let Some(m) = self.frames.next_msg() {
                m.expect("the server sends valid messages");
            }
            let mut q = self.data.borrow_mut();
            if q.is_empty() {
                return;
            }
            let room = self.frames.room();
            let n = room.len().min(q.len());
            for (to, from) in room.iter_mut().zip(q.drain(..n)) {
                *to = from;
            }
            self.frames.filled(n);
        }
    }
}

/// What the desktop believes, from the actions alone.
#[derive(Default)]
struct Model {
    open: HashMap<WindowId, ClientId>,
    ever: HashSet<WindowId>,
}

impl Model {
    fn follow(&mut self, s: &mut Server<Mem, Pipe>, live: &mut HashSet<ClientId>) {
        for a in s.take_actions() {
            match a {
                Action::Open {
                    client,
                    window,
                    w,
                    h,
                    ..
                } => {
                    assert!(live.contains(&client));
                    assert!(self.ever.insert(window), "a window number used twice");
                    assert!(w > 0 && h > 0);
                    self.open.insert(window, client);
                }
                Action::Title { window, title } => {
                    assert!(self.open.contains_key(&window));
                    assert!(!title.chars().any(char::is_control));
                }
                Action::Damage { window, rect } => {
                    assert!(self.open.contains_key(&window));
                    assert!(rect.x >= 0 && rect.y >= 0 && !rect.is_empty());
                    assert!(rect.right() <= MAX_DIM as i64 && rect.bottom() <= MAX_DIM as i64);
                }
                Action::Close { window } => {
                    assert!(self.open.remove(&window).is_some());
                }
                Action::Gone { client, .. } => {
                    assert!(live.remove(&client), "gone twice");
                    assert!(!self.open.values().any(|c| *c == client), "left a window");
                }
            }
        }
        assert_eq!(s.clients(), live.len());
        for &window in self.open.keys() {
            let b = s.shown(window).expect("an open window shows something");
            let mut row = vec![0; b.w as usize];
            assert!(b.row(0, 0, &mut row) && b.row(0, b.h - 1, &mut row));
            assert!(!b.row(1, 0, &mut row) && !b.row(0, b.h, &mut row));
        }
    }
}

/// Up to four clients at a time. A byte below 128 is a message of that length: a byte follows that says
/// who sends it (low 2 bits) and what is attached (next 2; for memory, two bytes with its pages), then
/// the message. Any other byte is something the desktop or time does.
pub fn drive(data: &[u8]) {
    let mut s: Server<Mem, Pipe> = Server::new(Screen {
        w: 1280,
        h: 800,
        scale: 1,
        min: (278, 123),
        max: (1262, 700),
    });
    let mut model = Model::default();
    let mut live = HashSet::new();
    let mut peers: Vec<Peer> = (1..=4).map(Peer::new).collect();
    for p in &peers {
        assert!(s.add_client(p.id, "app", 0));
        live.insert(p.id);
    }
    let (mut next, mut now) = (5, 0);
    let mut bytes = data.iter().copied();
    while let Some(op) = bytes.next() {
        let mut arg = || bytes.next().unwrap_or(0);
        if op < 0x80 {
            let who = arg();
            let p = &peers[usize::from(who & 3)];
            let with = match who >> 2 & 3 {
                0 => Attachment::None,
                1 => Attachment::Sink(Pipe {
                    data: p.data.clone(),
                    closed: p.closed.clone(),
                }),
                2 => {
                    let pages = usize::from(u16::from_le_bytes([arg(), arg()]));
                    Attachment::Surface(Mem { pages })
                }
                _ => Attachment::Other,
            };
            let id = p.id;
            let msg: Vec<u8> = bytes.by_ref().take(usize::from(op)).collect();
            s.message(id, &msg, with);
        } else {
            let (window, v) = (u32::from(arg()), arg());
            let i = usize::from(v & 3);
            match op & 7 {
                0 => {
                    now += u64::from(window) * u64::from(v);
                    s.tick(now);
                }
                1 => s.key(window, KeyCode::Char('a'), v & 7, v & 8 != 0),
                2 => {
                    let kind = [
                        PointerKind::Move,
                        PointerKind::Down,
                        PointerKind::Up,
                        PointerKind::Leave,
                    ][i];
                    s.pointer(window, kind, (v.into(), -5), v & 1);
                }
                3 => s.focus(window, v & 1 != 0),
                4 => s.configure(window, 300 + u32::from(v), 200, 1 + (v & 1)),
                5 => s.request_close(window),
                6 => {
                    peers[i].read();
                    if v & 0x80 != 0 {
                        peers[i].closed.set(true);
                    }
                }
                _ => {
                    // the process ends, and another one is started in its place
                    s.end(peers[i].id, Gone::Ended);
                    model.follow(&mut s, &mut live);
                    peers[i] = Peer::new(next);
                    assert!(s.add_client(next, "app", now));
                    live.insert(next);
                    next += 1;
                }
            }
        }
        model.follow(&mut s, &mut live);
    }
    for id in live.clone() {
        s.end(id, Gone::Ended);
    }
    model.follow(&mut s, &mut live);
    assert!(model.open.is_empty() && live.is_empty());
}
