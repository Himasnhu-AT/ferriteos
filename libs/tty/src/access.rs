//! Whose terminal it is: the session that has it as its controlling terminal, the group of that session
//! that is in the foreground, and what the others get when they use it.

use alloc::vec::Vec;

/// A process that uses the terminal.
#[derive(Debug, Clone, Copy)]
pub struct Caller {
    pub id: u32,
    pub group: u32,
    pub session: u32,
    /// A system process: a service, whatever else it is.
    pub system: bool,
    /// For a forked copy of a process that has not called exec, the group of that process.
    pub parents: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use {
    Read,
    /// With the setting TOSTOP or without it.
    Write {
        tostop: bool,
    },
    /// Changing settings or the foreground group, throwing input or output away. As on Linux, a process in
    /// the background that blocks or ignores SIGTTOU may do that too: that is how a shell takes the
    /// terminal back. Unlike there, it must be one that lent the terminal (see [Owner]).
    Change,
    /// Changing the size. As on Linux, any process of the session may.
    Resize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Go,
    /// Its group gets this signal, and the call is made again when it continues.
    Stop(u64),
    /// EIO: nobody could continue it, it does not want the signal, or the terminal is another session's.
    Refused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// ENOTTY: it is not the terminal of the caller's session.
    NotYours,
    /// EPERM
    NotPermitted,
}

/// Most groups that a terminal is lent through at a time: that many shells, each a job of the one before.
const LENDERS: usize = 16;

#[derive(Debug)]
struct Held {
    session: u32,
    /// The first group of the session, the one it put in the foreground, the one which that one put there
    /// and so on. The last one is in the foreground.
    lent: Vec<u32>,
    /// A program in the foreground group put itself in this group of its own.
    founded: Option<u32>,
}

impl Held {
    fn foreground(&self) -> u32 {
        self.lent[self.lent.len() - 1]
    }

    /// For which of the groups in `lent` the caller acts, if any. A forked process that has not called exec
    /// is a copy of its parent, and shells let it do part of their work. A group that was founded acts for the
    /// foreground: a shell that a program starts puts itself in a group of its own first.
    fn acts_for(&self, c: &Caller) -> Option<usize> {
        [Some(c.group), c.parents]
            .into_iter()
            .flatten()
            .find_map(|group| {
                let last = self.lent.len() - 1;
                let lent = self.lent.iter().position(|&g| g == group);
                lent.or((self.founded == Some(group)).then_some(last))
            })
    }
}

/// The session a terminal belongs to, if any, and the groups it was lent through.
///
/// Who lent the terminal can take it back, and nobody else can take it from the background: what an earlier
/// command left running could otherwise put itself in the foreground and read the next password, or switch
/// the echo on while it is typed. When a shell takes the terminal back, all who had it from there on have
/// lost their claim.
#[derive(Debug, Default)]
pub struct Owner(Option<Held>);

impl Owner {
    pub fn session(&self) -> Option<u32> {
        self.0.as_ref().map(|h| h.session)
    }

    /// Who gets the signals of the keys.
    pub fn foreground(&self) -> Option<u32> {
        self.0.as_ref().map(Held::foreground)
    }

    /// Makes this the terminal of the caller's session (TIOCSCTTY). Only the first process of a session
    /// can do that, only for a terminal that no other session has, and a session has one terminal:
    /// `has_one` says that it has another already. A system process never can: the keys would reach it.
    pub fn take(&mut self, c: &Caller, has_one: bool) -> Result<(), Refused> {
        if self.session() == Some(c.session) {
            return Ok(());
        }
        if c.system || c.id != c.session || has_one || self.0.is_some() {
            return Err(Refused::NotPermitted);
        }
        self.0 = Some(Held {
            session: c.session,
            lent: Vec::from([c.group]),
            founded: None,
        });
        Ok(())
    }

    /// The session is over, or gives the terminal up. Returns the group that was in the foreground.
    pub fn leave(&mut self, session: u32) -> Option<u32> {
        let held = self.0.take_if(|h| h.session == session)?;
        Some(held.foreground())
    }

    /// A program that was in `old` put itself in the group `new`, its own.
    pub fn founded(&mut self, old: u32, new: u32) {
        if let Some(held) = &mut self.0
            && held.foreground() == old
        {
            held.founded = Some(new);
        }
    }

    /// Puts `group` in the foreground; `in_session`: the caller's session has a group of that name.
    /// Whether the caller must be stopped first is a question for [Owner::access], before this.
    pub fn set_foreground(
        &mut self,
        c: &Caller,
        group: u32,
        in_session: bool,
    ) -> Result<(), Refused> {
        let held = self.0.as_mut().filter(|h| h.session == c.session);
        let held = held.ok_or(Refused::NotYours)?;
        let by = held.acts_for(c).filter(|_| in_session);
        let by = by.ok_or(Refused::NotPermitted)?;
        if group == held.foreground() {
            return Ok(());
        }
        // back to one that has lent it, or on to another one
        if let Some(i) = held.lent.iter().position(|&g| g == group) {
            held.lent.truncate(i + 1);
        } else if by + 1 < LENDERS {
            held.lent.truncate(by + 1);
            held.lent.push(group);
        } else {
            return Err(Refused::NotPermitted);
        }
        held.founded = None;
        Ok(())
    }

    /// May the caller do that now? `deaf` tells whether it blocks or ignores a signal, `orphaned` whether
    /// its group is orphaned.
    ///
    /// Stricter than Linux: while a session has the terminal, a process of another one cannot read or
    /// change it, whatever handle it was given. Otherwise a program in the background would only have to
    /// start a session of its own to read the next password. It can write, as any job can.
    pub fn access(
        &self,
        c: &Caller,
        what: Use,
        deaf: impl Fn(u64) -> bool,
        orphaned: impl Fn() -> bool,
    ) -> Access {
        let Some(held) = &self.0 else {
            return Access::Go;
        };
        if held.session != c.session {
            return match what {
                Use::Write { .. } => Access::Go,
                Use::Read | Use::Change | Use::Resize => Access::Refused,
            };
        }
        if held.foreground() == c.group {
            return Access::Go;
        }
        let sig = match what {
            Use::Read => jobctl::SIGTTIN,
            Use::Write { tostop: false } | Use::Resize => return Access::Go,
            Use::Write { tostop: true } | Use::Change => jobctl::SIGTTOU,
        };
        if deaf(sig) {
            match what {
                Use::Read => Access::Refused,
                Use::Change if held.acts_for(c).is_none() => Access::Refused,
                _ => Access::Go,
            }
        } else if orphaned() {
            Access::Refused
        } else {
            Access::Stop(sig)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jobctl::{SIGTTIN, SIGTTOU};

    const SHELL: Caller = Caller {
        id: 10,
        group: 10,
        session: 10,
        system: false,
        parents: None,
    };
    const JOB: Caller = Caller {
        id: 11,
        group: 11,
        session: 10,
        system: false,
        parents: None,
    };
    const OTHER: Caller = Caller {
        id: 20,
        group: 20,
        session: 20,
        system: false,
        parents: None,
    };

    fn owned() -> Owner {
        let mut o = Owner::default();
        assert_eq!(o.take(&SHELL, false), Ok(()));
        o
    }

    fn ask(o: &Owner, c: &Caller, what: Use) -> Access {
        o.access(c, what, |_| false, || false)
    }

    const USES: [Use; 5] = [
        Use::Read,
        Use::Write { tostop: false },
        Use::Write { tostop: true },
        Use::Change,
        Use::Resize,
    ];

    #[test]
    fn only_the_first_process_of_a_session_takes_a_free_terminal() {
        let mut o = Owner::default();
        assert_eq!(o.take(&JOB, false), Err(Refused::NotPermitted));
        assert_eq!(o.take(&SHELL, true), Err(Refused::NotPermitted));
        assert_eq!((o.session(), o.foreground()), (None, None));
        assert_eq!(o.take(&SHELL, false), Ok(()));
        assert_eq!((o.session(), o.foreground()), (Some(10), Some(10)));
        let service = Caller {
            system: true,
            ..OTHER
        };
        assert_eq!(
            Owner::default().take(&service, false),
            Err(Refused::NotPermitted)
        );
        // nobody takes it from the session that has it; asking for what one has changes nothing
        assert_eq!(o.take(&OTHER, false), Err(Refused::NotPermitted));
        assert_eq!(o.set_foreground(&SHELL, 11, true), Ok(()));
        assert_eq!(o.take(&SHELL, true), Ok(()));
        assert_eq!(o.foreground(), Some(11));
    }

    #[test]
    fn only_the_session_leaves_it() {
        let mut o = owned();
        assert_eq!(o.leave(20), None);
        assert_eq!(o.session(), Some(10));
        assert_eq!(o.leave(10), Some(10));
        assert_eq!(o.leave(10), None);
        assert_eq!(o.take(&OTHER, false), Ok(()));
    }

    #[test]
    fn the_foreground_is_a_group_of_the_session_and_set_from_within() {
        let mut o = owned();
        assert_eq!(o.set_foreground(&OTHER, 20, true), Err(Refused::NotYours));
        assert_eq!(
            o.set_foreground(&SHELL, 20, false),
            Err(Refused::NotPermitted)
        );
        assert_eq!(o.foreground(), Some(10));
        assert_eq!(o.set_foreground(&JOB, 11, true), Err(Refused::NotPermitted));
        assert_eq!(o.set_foreground(&SHELL, 11, true), Ok(()));
        assert_eq!(o.foreground(), Some(11));
        let mut free = Owner::default();
        assert_eq!(
            free.set_foreground(&SHELL, 10, true),
            Err(Refused::NotYours)
        );
    }

    #[test]
    fn the_foreground_does_what_it_likes() {
        let mut o = owned();
        assert_eq!(o.set_foreground(&SHELL, 11, true), Ok(()));
        for what in USES {
            assert_eq!(ask(&o, &JOB, what), Access::Go);
            assert_eq!(ask(&Owner::default(), &JOB, what), Access::Go);
        }
    }

    #[test]
    fn another_session_can_only_write() {
        let mut o = owned();
        let got = |o: &Owner, deaf: bool, orphaned: bool| {
            USES.map(|what| o.access(&OTHER, what, |_| deaf, || orphaned))
        };
        use Access::*;
        for foreground in [10, 11] {
            assert_eq!(o.set_foreground(&SHELL, foreground, true), Ok(()));
            for (deaf, orphaned) in [(false, false), (true, false), (false, true), (true, true)] {
                assert_eq!(got(&o, deaf, orphaned), [Refused, Go, Go, Refused, Refused]);
            }
        }
        // a group with the number of the one in the foreground is another one all the same
        let twin = Caller { group: 11, ..OTHER };
        assert_eq!(ask(&o, &twin, Use::Read), Refused);
        assert_eq!(o.leave(10), Some(11));
        assert_eq!(got(&o, false, false), [Go; 5]);
    }

    #[test]
    fn the_background_is_stopped_or_refused() {
        let o = owned();
        let got = |deaf: bool, orphaned: bool| {
            USES.map(|what| o.access(&JOB, what, |_| deaf, || orphaned))
        };
        use Access::*;
        assert_eq!(
            got(false, false),
            [Stop(SIGTTIN), Go, Stop(SIGTTOU), Stop(SIGTTOU), Go]
        );
        assert_eq!(got(true, false), [Refused, Go, Go, Refused, Go]);
        assert_eq!(got(false, true), [Refused, Go, Refused, Refused, Go]);
        assert_eq!(got(true, true), [Refused, Go, Go, Refused, Go]);
    }

    /// A program in `group`, the second process of it.
    fn program(group: u32) -> Caller {
        Caller {
            id: group + 5,
            group,
            ..JOB
        }
    }

    /// Changes something and puts `group` in the foreground, as a process that ignores SIGTTOU.
    fn puts(o: &mut Owner, c: &Caller, group: u32) -> bool {
        let may = o.access(c, Use::Change, |_| true, || false) == Access::Go;
        let r = o.set_foreground(c, group, true);
        assert_eq!(r.is_ok(), may, "{c:?}");
        may
    }

    #[test]
    fn who_lent_the_terminal_takes_it_back() {
        let mut o = owned();
        // the shell, a shell in its job, and a job of that one
        assert!(puts(&mut o, &SHELL, 20) && puts(&mut o, &program(20), 30));
        assert!(puts(&mut o, &program(20), 20) && o.foreground() == Some(20));
        assert!(!puts(&mut o, &program(30), 30), "it has had its time");
        // the next one starts while the last one still is in the foreground
        assert!(puts(&mut o, &program(20), 30) && puts(&mut o, &program(20), 31));
        assert!(!puts(&mut o, &program(30), 30));
        // the one in the foreground gives it back itself
        assert!(puts(&mut o, &program(31), 20) && !puts(&mut o, &program(31), 31));
        // the inner shell is killed, its job is not
        assert!(puts(&mut o, &program(20), 30) && puts(&mut o, &SHELL, 10));
        for left in [20, 30, 31] {
            assert!(!puts(&mut o, &program(left), left));
        }
        // it is stopped and brought back
        assert!(puts(&mut o, &SHELL, 20) && puts(&mut o, &program(20), 32));
        assert_eq!(o.foreground(), Some(32));
    }

    #[test]
    fn a_copy_of_a_shell_acts_for_it_until_it_calls_exec() {
        let mut o = owned();
        let copy = Caller {
            parents: Some(10),
            ..JOB
        };
        assert!(puts(&mut o, &copy, 11));
        assert!(puts(&mut o, &SHELL, 10) && !puts(&mut o, &JOB, 11));
        // a copy of what was left running is no better
        let copy = Caller {
            parents: Some(11),
            ..program(12)
        };
        assert!(!puts(&mut o, &copy, 12) && !puts(&mut o, &copy, 11));
    }

    #[test]
    fn a_shell_that_a_program_starts_founds_its_group() {
        let mut o = owned();
        assert!(puts(&mut o, &SHELL, 20));
        o.founded(20, 21);
        assert!(puts(&mut o, &program(21), 21) && puts(&mut o, &program(21), 30));
        assert!(puts(&mut o, &program(21), 21) && puts(&mut o, &program(21), 20));
        // only while the program is in the foreground
        assert!(!puts(&mut o, &program(21), 21));
        o.founded(20, 22);
        assert!(puts(&mut o, &SHELL, 10) && !puts(&mut o, &program(22), 22));
        o.founded(20, 23);
        assert!(!puts(&mut o, &program(23), 23));
    }

    #[test]
    fn the_shells_in_shells_are_counted() {
        let mut o = owned();
        let mut last = 10;
        for group in 20..34 {
            assert!(puts(&mut o, &program(last), group));
            last = group;
        }
        assert_eq!(o.set_foreground(&program(33), 34, true), Ok(()));
        assert_eq!(
            o.set_foreground(&program(34), 35, true),
            Err(Refused::NotPermitted)
        );
        assert_eq!(o.foreground(), Some(34));
        assert!(puts(&mut o, &SHELL, 10));
    }
}
