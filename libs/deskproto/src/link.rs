//! The desktop's end of the link to the session daemon, and what keeps a daemon running.
//!
//! The desktop's loop must never wait for a process, so everything here only looks: frames that do
//! not fit into the pipe are queued (up to a limit) and sent on the next call. Pipes and processes
//! are behind [Wire] and [Starter], so host tests can run all of it.
use crate::supervise::Restarts;
use crate::{Framer, FromDeskd, Message, ToDeskd};
use alloc::{format, string::String, vec::Vec};

/// Most bytes waiting for the daemon before the link is declared stuck.
pub const MAX_OUTBOX: usize = 64 * 1024;
/// Most bytes taken from the pipe per call, so a chatty shell cannot starve the desktop's repaints.
pub const MAX_READ_PER_POLL: usize = 16 * 1024;

/// What a read that does not wait found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Read {
    Data(usize),
    Empty,
    /// The daemon's end is closed and everything it wrote has been read.
    End,
}

/// The daemon no longer reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Closed;

/// The two pipes to a daemon.
pub trait Wire {
    /// Writes what fits without waiting and returns how much that was.
    fn write(&mut self, data: &[u8]) -> Result<usize, Closed>;
    fn read(&mut self, out: &mut [u8]) -> Read;
}

pub struct Link<W> {
    wire: W,
    outbox: Vec<u8>,
    framer: Framer,
}

impl<W: Wire> Link<W> {
    pub fn new(wire: W) -> Self {
        Link {
            wire,
            outbox: Vec::new(),
            framer: Framer::new(),
        }
    }

    pub fn wire(&self) -> &W {
        &self.wire
    }

    /// Queues a message and sends what the pipe takes.
    pub fn send(&mut self, m: &ToDeskd) -> Result<(), String> {
        let bytes = m
            .encode()
            .map_err(|e| format!("cannot encode a message: {e:?}"))?;
        if self.outbox.len() + bytes.len() > MAX_OUTBOX {
            return Err(String::from(
                "the session daemon is not reading its commands",
            ));
        }
        self.outbox.extend_from_slice(&bytes);
        self.flush()
    }

    fn flush(&mut self) -> Result<(), String> {
        while !self.outbox.is_empty() {
            match self.wire.write(&self.outbox) {
                Ok(0) => break, // full: the rest goes next time
                Ok(n) => {
                    // a password may have been among them
                    self.outbox[..n].fill(0);
                    core::hint::black_box(&self.outbox);
                    self.outbox.drain(..n);
                }
                Err(Closed) => return Err(String::from("the session daemon is gone")),
            }
        }
        Ok(())
    }

    /// Sends queued bytes and collects the messages that arrived. An error means the daemon ended
    /// or sent something that is not a frame: the link cannot be used afterwards.
    pub fn poll(&mut self, out: &mut Vec<FromDeskd>) -> Result<(), String> {
        self.poll_at_most(MAX_READ_PER_POLL, out)
    }

    /// [Link::poll], taking at most `max` bytes from the daemon.
    pub fn poll_at_most(&mut self, max: usize, out: &mut Vec<FromDeskd>) -> Result<(), String> {
        self.flush()?;
        let mut buf = [0u8; 512];
        let mut taken = 0;
        while taken < max {
            let room = buf.len().min(max - taken);
            match self.wire.read(&mut buf[..room]) {
                Read::Data(n) => {
                    taken += n;
                    self.framer.push(&buf[..n]);
                    loop {
                        match self.framer.pop::<FromDeskd>() {
                            Ok(Some(m)) => out.push(m),
                            Ok(None) => break,
                            Err(e) => {
                                return Err(format!("the daemon sent a bad frame ({e:?})"));
                            }
                        }
                    }
                }
                Read::Empty => return Ok(()),
                Read::End => return Err(String::from("the session daemon exited")),
            }
        }
        Ok(())
    }
}

/// Starts and ends daemons for a [Supervisor].
pub trait Starter {
    type Wire: Wire;
    /// Starts a daemon; returns its process id and the pipes to it.
    fn start(&mut self) -> Result<(i64, Self::Wire), String>;
    /// Ends the daemon `pid` and everything it started, whether it is still there or not. Returns how
    /// many processes of these have not finished yet.
    fn end(&mut self, pid: i64) -> usize;
    /// A daemon could not be started; it is tried again.
    fn failed(&mut self, why: &str);
}

/// Keeps a session daemon running. When the daemon ends (it also does when one of its services
/// dies), what it started is killed, the file service with its claim on the disk included, and a
/// new daemon is started after a pause that grows with every failure in a row.
pub struct Supervisor<S: Starter> {
    starter: S,
    phase: Phase<S::Wire>,
    restarts: Restarts,
    /// The image has the development accounts, so a daemon without a disk can be replaced.
    dev_accounts: bool,
    /// False once a daemon said it has no disk, in an image without the development accounts: the
    /// accounts died with it, and its successor would offer the next person to set a password.
    restartable: bool,
    /// The last daemon that said anything about the disk said it cannot use it.
    no_disk: bool,
}

enum Phase<W> {
    Up(i64, Link<W>),
    /// The daemon (by process id) ended or is ending, and what it started with it.
    Ending(i64),
    /// The next daemon is started at this time in milliseconds.
    Waiting(u64),
    Off,
}

impl<S: Starter> Supervisor<S> {
    /// Starts the first daemon. That this fails is a bug or a lack of memory, not a daemon's fault.
    pub fn start(mut starter: S, dev_accounts: bool) -> Result<Self, String> {
        let (pid, wire) = starter.start()?;
        Ok(Supervisor {
            starter,
            phase: Phase::Up(pid, Link::new(wire)),
            restarts: Restarts::default(),
            dev_accounts,
            restartable: true,
            no_disk: false,
        })
    }

    /// Whether it was the disk that ended the last daemon, and no other one will be tried.
    pub fn disk_unusable(&self) -> bool {
        self.no_disk && !self.coming()
    }

    /// Whether a daemon is running or one will be.
    pub fn coming(&self) -> bool {
        match self.phase {
            Phase::Up(..) | Phase::Waiting(_) => true,
            Phase::Ending(_) => self.restartable,
            Phase::Off => false,
        }
    }

    pub fn up(&self) -> bool {
        matches!(self.phase, Phase::Up(..))
    }

    /// The process id of the running daemon.
    pub fn pid(&self) -> Option<i64> {
        match self.phase {
            Phase::Up(pid, _) => Some(pid),
            _ => None,
        }
    }

    /// The running daemon's link, for closing it.
    pub fn into_link(self) -> Option<Link<S::Wire>> {
        match self.phase {
            Phase::Up(_, link) => Some(link),
            _ => None,
        }
    }

    pub fn send(&mut self, m: &ToDeskd) -> Result<(), String> {
        match &mut self.phase {
            Phase::Up(_, link) => link.send(m),
            _ => Err(String::from("the session daemon is not running")),
        }
    }

    /// Ends a daemon that cannot be talked to any more; it is replaced like one that died.
    pub fn abandon(&mut self) {
        if let Phase::Up(pid, _) = self.phase {
            self.starter.end(pid);
            self.phase = Phase::Ending(pid);
        }
    }

    /// Call regularly: collects what the daemon sent and moves a restart along. Returns why the
    /// daemon was lost, once, from the call that noticed.
    pub fn poll(&mut self, now: u64, out: &mut Vec<FromDeskd>) -> Option<String> {
        match &mut self.phase {
            Phase::Up(_, link) => {
                let status = link.poll(out);
                let mut no_disk = false;
                for m in out.iter() {
                    match m {
                        FromDeskd::Ready { persistent } => {
                            self.restarts.ready(now);
                            self.no_disk = false;
                            if *persistent {
                                self.restarts.served_from_disk();
                            } else if !self.dev_accounts {
                                self.restartable = false;
                            }
                        }
                        FromDeskd::NoDisk => no_disk = true,
                        _ => {}
                    }
                }
                if no_disk {
                    // the daemon ends on purpose after this
                    self.no_disk = true;
                    if self.restarts.no_disk_is_final() {
                        self.phase = Phase::Off;
                        return None;
                    }
                    // the desktop is told that this daemon is lost, not that the disk is
                    out.retain(|m| !matches!(m, FromDeskd::NoDisk));
                    self.abandon();
                    return Some(String::from("the session daemon cannot use the disk"));
                }
                let why = status.err()?;
                self.abandon();
                Some(why)
            }
            Phase::Ending(pid) => {
                if self.starter.end(*pid) == 0 {
                    self.wait_or_give_up(now);
                }
                None
            }
            Phase::Waiting(at) => {
                if now >= *at {
                    match self.starter.start() {
                        Ok((pid, wire)) => self.phase = Phase::Up(pid, Link::new(wire)),
                        Err(e) => {
                            self.starter.failed(&e);
                            self.wait_or_give_up(now);
                        }
                    }
                }
                None
            }
            Phase::Off => None,
        }
    }

    fn wait_or_give_up(&mut self, now: u64) {
        self.phase = match self.restarts.failed(now) {
            Some(pause) if self.restartable => Phase::Waiting(now + pause),
            _ => Phase::Off,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervise::DELAYS_MS;
    use alloc::{collections::VecDeque, rc::Rc, vec};
    use core::cell::RefCell;

    /// The far end of a fake pipe pair.
    #[derive(Default)]
    struct Far {
        /// What the desktop wrote, and how much more fits.
        got: Vec<u8>,
        room: usize,
        /// What it will read.
        sends: VecDeque<u8>,
        ended: bool,
        deaf: bool,
    }

    #[derive(Clone, Default)]
    struct Fake(Rc<RefCell<Far>>);

    impl Fake {
        fn with_room(room: usize) -> Fake {
            let f = Fake::default();
            f.0.borrow_mut().room = room;
            f
        }

        fn says(&self, m: &FromDeskd) {
            self.0.borrow_mut().sends.extend(m.encode().unwrap());
        }
    }

    impl Wire for Fake {
        fn write(&mut self, data: &[u8]) -> Result<usize, Closed> {
            let mut far = self.0.borrow_mut();
            if far.deaf {
                return Err(Closed);
            }
            let n = data.len().min(far.room);
            far.room -= n;
            far.got.extend_from_slice(&data[..n]);
            Ok(n)
        }

        fn read(&mut self, out: &mut [u8]) -> Read {
            let mut far = self.0.borrow_mut();
            if far.sends.is_empty() {
                return if far.ended { Read::End } else { Read::Empty };
            }
            let n = out.len().min(far.sends.len());
            for (b, s) in out.iter_mut().zip(far.sends.drain(..n)) {
                *b = s;
            }
            Read::Data(n)
        }
    }

    fn typed(n: usize) -> ToDeskd {
        ToDeskd::Input(vec![b'x'; n])
    }

    #[test]
    fn what_does_not_fit_is_sent_later_and_in_order() {
        let far = Fake::with_room(3);
        let mut link = Link::new(far.clone());
        let (a, b) = (typed(10), typed(2));
        link.send(&a).unwrap();
        link.send(&b).unwrap();
        assert_eq!(far.0.borrow().got.len(), 3);
        far.0.borrow_mut().room = 1000;
        link.poll(&mut Vec::new()).unwrap();
        let want = [a.encode().unwrap(), b.encode().unwrap()].concat();
        assert_eq!(far.0.borrow().got, want);
    }

    #[test]
    fn a_daemon_that_reads_nothing_is_an_error_and_not_a_growing_queue() {
        let mut link = Link::new(Fake::with_room(0));
        let mut sent = 0;
        while link.send(&typed(1000)).is_ok() {
            sent += 1000;
            assert!(sent <= MAX_OUTBOX, "no limit");
        }
        assert!(link.outbox.len() <= MAX_OUTBOX);
        assert!(sent > MAX_OUTBOX / 2);
    }

    #[test]
    fn closed_pipes_and_bad_frames_end_the_link() {
        let far = Fake::with_room(0);
        let mut link = Link::new(far.clone());
        far.says(&FromDeskd::NoDisk);
        far.0.borrow_mut().ended = true;
        let mut seen = Vec::new();
        assert!(link.poll(&mut seen).is_err());
        assert_eq!(seen, [FromDeskd::NoDisk], "what it said before is kept");

        let far = Fake::with_room(0);
        let mut link = Link::new(far.clone());
        far.0.borrow_mut().sends.extend([0xff; 64]);
        assert!(link.poll(&mut Vec::new()).is_err());

        let far = Fake::with_room(0);
        far.0.borrow_mut().deaf = true;
        assert!(Link::new(far).send(&typed(1)).is_err());
    }

    #[test]
    fn one_poll_takes_only_so_much() {
        let far = Fake::with_room(0);
        let mut link = Link::new(far.clone());
        let m = FromDeskd::Output {
            session: 1,
            data: vec![b'y'; 1000],
        };
        for _ in 0..100 {
            far.says(&m);
        }
        let mut seen = Vec::new();
        link.poll(&mut seen).unwrap();
        assert!(seen.len() * 1000 <= MAX_READ_PER_POLL && !seen.is_empty());
        for _ in 0..10 {
            link.poll(&mut seen).unwrap();
        }
        assert_eq!(seen, vec![m; 100]);
    }

    /// What a fake starter was asked to do.
    #[derive(Default)]
    struct Log {
        started: Vec<Fake>,
        ended: Vec<i64>,
        /// Processes that are still dying, by the calls it takes.
        dying: usize,
        refuse: bool,
        failures: usize,
    }

    #[derive(Clone, Default)]
    struct Daemons(Rc<RefCell<Log>>);

    impl Starter for Daemons {
        type Wire = Fake;

        fn start(&mut self) -> Result<(i64, Fake), String> {
            let mut log = self.0.borrow_mut();
            if log.refuse {
                return Err(String::from("no"));
            }
            let far = Fake::with_room(1 << 20);
            log.started.push(far.clone());
            Ok((500 + log.started.len() as i64, far))
        }

        fn end(&mut self, pid: i64) -> usize {
            let mut log = self.0.borrow_mut();
            log.ended.push(pid);
            let left = log.dying;
            log.dying = left.saturating_sub(1);
            left
        }

        fn failed(&mut self, _: &str) {
            self.0.borrow_mut().failures += 1;
        }
    }

    impl Daemons {
        fn last(&self) -> Fake {
            self.0.borrow().started.last().unwrap().clone()
        }
        fn count(&self) -> usize {
            self.0.borrow().started.len()
        }
        fn dies(&self) {
            self.last().0.borrow_mut().ended = true;
        }
    }

    const ON_DISK: FromDeskd = FromDeskd::Ready { persistent: true };
    const IN_MEMORY: FromDeskd = FromDeskd::Ready { persistent: false };

    fn supervisor(dev_accounts: bool) -> (Daemons, Supervisor<Daemons>) {
        let d = Daemons::default();
        let s = Supervisor::start(d.clone(), dev_accounts).unwrap();
        (d, s)
    }

    #[test]
    fn the_next_daemon_waits_for_the_last_one_to_be_gone_and_for_the_pause() {
        let (d, mut s) = supervisor(true);
        let mut out = Vec::new();
        d.last().says(&ON_DISK);
        assert_eq!(s.poll(0, &mut out), None);
        assert_eq!(s.pid(), Some(501));
        d.0.borrow_mut().dying = 3;
        d.dies();
        assert!(s.poll(10, &mut out).is_some(), "the loss is reported");
        assert!(!s.up() && s.coming() && s.send(&ToDeskd::Stop).is_err());
        let mut now = 20;
        while d.0.borrow().dying > 0 {
            assert_eq!(s.poll(now, &mut out), None, "and only once");
            now += 10;
        }
        s.poll(now, &mut out); // nothing is left of it
        s.poll(now + DELAYS_MS[0] - 1, &mut out);
        assert_eq!(d.count(), 1);
        s.poll(now + DELAYS_MS[0], &mut out);
        assert_eq!((d.count(), s.pid()), (2, Some(502)));
        assert!(d.0.borrow().ended.iter().all(|&p| p == 501));
    }

    /// Lets every daemon die as soon as it runs; returns how many there were.
    fn die_always(d: &Daemons, s: &mut Supervisor<Daemons>) -> usize {
        let mut now = 0;
        while s.coming() || s.up() {
            if s.up() {
                d.dies();
            }
            s.poll(now, &mut Vec::new());
            now += 100;
            assert!(now < 1_000_000, "it never gives up");
        }
        d.count()
    }

    #[test]
    fn it_gives_up_after_too_many_in_a_row() {
        let (d, mut s) = supervisor(true);
        assert_eq!(die_always(&d, &mut s), 1 + DELAYS_MS.len());
        assert!(!s.disk_unusable(), "it was not the disk");
    }

    #[test]
    fn a_daemon_that_cannot_be_started_counts_as_a_failure() {
        let (d, mut s) = supervisor(true);
        d.0.borrow_mut().refuse = true;
        assert_eq!(die_always(&d, &mut s), 1);
        assert_eq!(d.0.borrow().failures, DELAYS_MS.len());
    }

    #[test]
    fn accounts_that_were_only_in_memory_are_not_offered_again() {
        for (dev_accounts, restarted) in [(false, false), (true, true)] {
            let (d, mut s) = supervisor(dev_accounts);
            d.last().says(&IN_MEMORY);
            s.poll(0, &mut Vec::new());
            d.dies();
            assert!(s.poll(1, &mut Vec::new()).is_some());
            assert_eq!(s.coming(), restarted);
            s.poll(2, &mut Vec::new());
            s.poll(100_000, &mut Vec::new());
            assert_eq!(d.count() == 2, restarted);
        }
    }

    #[test]
    fn a_disk_that_never_worked_is_final_and_one_that_did_is_tried_again() {
        let (d, mut s) = supervisor(true);
        d.last().says(&FromDeskd::NoDisk);
        let mut out = Vec::new();
        assert_eq!(s.poll(0, &mut out), None);
        assert_eq!(out, [FromDeskd::NoDisk]);
        assert!(s.disk_unusable() && !s.coming());

        let (d, mut s) = supervisor(true);
        d.last().says(&ON_DISK);
        d.last().says(&FromDeskd::NoDisk);
        let mut out = Vec::new();
        assert!(s.poll(0, &mut out).is_some());
        assert_eq!(
            out,
            [ON_DISK],
            "the desktop hears of a loss, not of the disk"
        );
        assert!(s.coming() && !s.disk_unusable());
    }
}
