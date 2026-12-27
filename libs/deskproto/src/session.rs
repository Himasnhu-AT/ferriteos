//! The session rules of both ends of the link, as pure logic so they can be tested on the host.
//!
//! Both pipes are first in, first out and the daemon handles one message at a time, but the two
//! ends do not wait for each other: the desktop can have signed one user out and the next one in
//! while the daemon is still reporting on the first. [Gate] is the desktop's side of that (which
//! reports still mean something), [drain] the daemon's (output must not keep it from reading
//! commands).
use crate::FromDeskd;

/// Where the desktop's session stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum State {
    #[default]
    None,
    /// `Start` was sent, its `Started` (or `Fail`) has not come back yet.
    Starting(u32),
    Open(u32),
}

/// Decides which of the daemon's messages the desktop may act on: only those about the session it
/// started last, and about that one only while it has neither ended nor been stopped.
#[derive(Debug, Default)]
pub struct Gate {
    last: u32,
    state: State,
}

impl Gate {
    pub fn new() -> Gate {
        Gate::default()
    }

    /// A new identity, for a sign-in request and then for the session it may be granted.
    pub fn next_id(&mut self) -> u32 {
        // 0 names no session; a link does not live for four billion sign-ins
        self.last = self.last.checked_add(1).expect("session identities");
        self.last
    }

    /// Notes that `Start { session }` is being sent: from now on only that session counts.
    pub fn begin(&mut self, session: u32) {
        self.state = State::Starting(session);
    }

    /// Ends the session on the desktop's own account (log out, a broken link). True if there was
    /// one, that is, if the daemon has to be told to stop it.
    pub fn end(&mut self) -> bool {
        core::mem::take(&mut self.state) != State::None
    }

    /// Whether keystrokes and file requests have a session to go to. A session that is still
    /// starting counts: they travel behind its `Start`.
    pub fn live(&self) -> bool {
        self.state != State::None
    }

    /// Whether the desktop acts on `m`. Takes note of a session that started or ended.
    pub fn admit(&mut self, m: &FromDeskd) -> bool {
        match *m {
            // not about a session (a sign-in answer is matched to its request by its identity, and a
            // program that ended to the client it was started as, a number that is used only once)
            FromDeskd::Ready { .. }
            | FromDeskd::AppEnded { .. }
            | FromDeskd::NoDisk
            | FromDeskd::Accounts { .. }
            | FromDeskd::Auth { .. }
            | FromDeskd::Setup { .. } => true,
            FromDeskd::Started { session } => {
                let ours = self.state == State::Starting(session);
                if ours {
                    self.state = State::Open(session);
                }
                ours
            }
            FromDeskd::Output { session, .. } => self.state == State::Open(session),
            FromDeskd::Exited { session, .. } => {
                let ours = self.state == State::Open(session);
                if ours {
                    self.state = State::None;
                }
                ours
            }
            FromDeskd::Fail { session, .. } => match self.state {
                State::Starting(s) if s == session => {
                    self.state = State::None;
                    true
                }
                State::Open(s) => s == session,
                _ => false,
            },
            // replies carry no identity and need none: what arrives before the current session's
            // `Started` answers a request of an earlier one
            FromDeskd::Fs { .. } => matches!(self.state, State::Open(_)),
        }
    }
}

/// Most shell output the daemon passes on before it looks at the desktop's commands again.
pub const PUMP_BUDGET: usize = 16 * 1024;

/// How a [drain] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drained {
    /// Nothing is waiting now.
    Empty,
    /// Every writer is gone and everything they wrote has been passed on.
    End,
    /// The budget is used up: there may be more.
    More,
}

/// Passes on what a stream has ready, at most `budget` bytes of it (rounded up to a whole read),
/// so a program that prints without end cannot keep the caller here. `read` follows the stream
/// system call: a byte count, 0 at end of file, a negative status when nothing is ready.
pub fn drain(
    budget: usize,
    buf: &mut [u8],
    mut read: impl FnMut(&mut [u8]) -> i64,
    mut emit: impl FnMut(&[u8]),
) -> Drained {
    let mut moved = 0;
    while moved < budget {
        match read(buf) {
            0 => return Drained::End,
            n if n < 0 => return Drained::Empty,
            n => {
                emit(&buf[..n as usize]);
                moved += n as usize;
            }
        }
    }
    Drained::More
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FsRep;
    use alloc::vec::Vec;

    fn begin(g: &mut Gate) -> u32 {
        let id = g.next_id();
        g.begin(id);
        id
    }
    fn started(session: u32) -> FromDeskd {
        FromDeskd::Started { session }
    }
    fn exited(session: u32) -> FromDeskd {
        FromDeskd::Exited { session, code: 0 }
    }
    fn output(session: u32) -> FromDeskd {
        FromDeskd::Output {
            session,
            data: b"x".to_vec(),
        }
    }
    fn fail(session: u32) -> FromDeskd {
        FromDeskd::Fail {
            session,
            why: "no".into(),
        }
    }

    #[test]
    fn a_late_exit_of_the_previous_session_does_not_touch_the_next() {
        let mut g = Gate::new();
        let bob = begin(&mut g);
        assert!(g.admit(&started(bob)));
        // bob logs out and root signs in before the daemon has read either command
        assert!(g.end());
        let root = begin(&mut g);
        assert_ne!(bob, root);
        // what the daemon still had to say about bob means nothing now
        assert!(!g.admit(&output(bob)));
        assert!(!g.admit(&exited(bob)));
        assert!(g.live(), "root's session must still be there");
        assert!(g.admit(&started(root)));
        assert!(!g.admit(&exited(bob)));
        assert!(!g.admit(&fail(bob)));
        assert!(g.live());
        // and root's log out still stops root's shell
        assert!(g.end(), "a Stop must be sent for root");
    }

    #[test]
    fn only_a_matching_started_opens_the_session() {
        let mut g = Gate::new();
        let a = begin(&mut g);
        assert!(!g.admit(&output(a)), "no output before Started");
        assert!(!g.admit(&started(a + 1)));
        assert!(!g.admit(&output(a + 1)));
        assert!(g.admit(&started(a)));
        assert!(!g.admit(&started(a)), "a session starts once");
        assert!(g.admit(&output(a)));
    }

    #[test]
    fn a_failed_start_leaves_no_session() {
        let mut g = Gate::new();
        let a = begin(&mut g);
        assert!(g.live());
        assert!(g.admit(&fail(a)));
        assert!(!g.live());
        assert!(!g.end(), "nothing to stop");
        // a failure inside a running session is shown and does not end it
        let b = begin(&mut g);
        assert!(g.admit(&started(b)));
        assert!(g.admit(&fail(b)));
        assert!(g.live());
    }

    #[test]
    fn the_shells_exit_ends_the_session_once() {
        let mut g = Gate::new();
        let a = begin(&mut g);
        assert!(g.admit(&started(a)));
        assert!(g.admit(&exited(a)));
        assert!(!g.live());
        assert!(!g.admit(&exited(a)));
        assert!(!g.admit(&output(a)));
    }

    #[test]
    fn file_replies_count_only_inside_the_open_session() {
        let reply = FromDeskd::Fs {
            id: 1,
            rep: FsRep::Done,
        };
        let mut g = Gate::new();
        assert!(!g.admit(&reply));
        let a = begin(&mut g);
        assert!(!g.admit(&reply), "answers a request of an earlier session");
        assert!(g.admit(&started(a)));
        assert!(g.admit(&reply));
        g.end();
        assert!(!g.admit(&reply));
        assert!(g.admit(&FromDeskd::Ready { persistent: true }));
    }

    #[test]
    fn endless_output_is_cut_at_the_budget() {
        let (mut reads, mut out) = (0usize, 0usize);
        let mut buf = [0u8; 512];
        let r = drain(
            PUMP_BUDGET,
            &mut buf,
            |b| {
                reads += 1;
                assert!(reads < 10_000, "the pump never came back");
                b.len() as i64
            },
            |d| out += d.len(),
        );
        assert_eq!(r, Drained::More);
        assert_eq!(out, PUMP_BUDGET);
    }

    #[test]
    fn a_short_stream_is_passed_on_whole() {
        let mut parts: Vec<i64> = alloc::vec![-110, 3, 5];
        let mut out = 0;
        let mut buf = [0u8; 8];
        let r = drain(
            PUMP_BUDGET,
            &mut buf,
            |_| parts.pop().unwrap(),
            |d| out += d.len(),
        );
        assert_eq!((r, out), (Drained::Empty, 8));
        let r = drain(PUMP_BUDGET, &mut buf, |_| 0, |_| panic!("nothing to emit"));
        assert_eq!(r, Drained::End);
    }
}
