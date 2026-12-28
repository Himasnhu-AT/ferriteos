//! Whose terminal it is: the session that has it as its controlling terminal, the group of that session
//! that is in the foreground, and what the others get when they use it.

/// A process that uses the terminal.
#[derive(Debug, Clone, Copy)]
pub struct Caller {
    pub id: u32,
    pub group: u32,
    pub session: u32,
    /// A system process: a service, whatever else it is.
    pub system: bool,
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
    /// terminal back.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Held {
    session: u32,
    foreground: u32,
}

/// The session a terminal belongs to, if any.
#[derive(Debug, Default)]
pub struct Owner(Option<Held>);

impl Owner {
    pub fn session(&self) -> Option<u32> {
        self.0.map(|h| h.session)
    }

    /// Who gets the signals of the keys.
    pub fn foreground(&self) -> Option<u32> {
        self.0.map(|h| h.foreground)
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
            foreground: c.group,
        });
        Ok(())
    }

    /// The session is over, or gives the terminal up. Returns the group that was in the foreground.
    pub fn leave(&mut self, session: u32) -> Option<u32> {
        let held = self.0.take_if(|h| h.session == session)?;
        Some(held.foreground)
    }

    /// Puts `group` in the foreground; `in_session`: the caller's session has a group of that name.
    /// Whether the caller is in the background is a question for [Owner::access], before this.
    pub fn set_foreground(
        &mut self,
        c: &Caller,
        group: u32,
        in_session: bool,
    ) -> Result<(), Refused> {
        let held = self.0.as_mut().filter(|h| h.session == c.session);
        let held = held.ok_or(Refused::NotYours)?;
        if !in_session {
            return Err(Refused::NotPermitted);
        }
        held.foreground = group;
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
        let Some(held) = self.0 else {
            return Access::Go;
        };
        if held.session != c.session {
            return match what {
                Use::Write { .. } => Access::Go,
                Use::Read | Use::Change | Use::Resize => Access::Refused,
            };
        }
        if held.foreground == c.group {
            return Access::Go;
        }
        let sig = match what {
            Use::Read => jobctl::SIGTTIN,
            Use::Write { tostop: false } | Use::Resize => return Access::Go,
            Use::Write { tostop: true } | Use::Change => jobctl::SIGTTOU,
        };
        if deaf(sig) {
            if what == Use::Read {
                Access::Refused
            } else {
                Access::Go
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
    };
    const JOB: Caller = Caller {
        id: 11,
        group: 11,
        session: 10,
        system: false,
    };
    const OTHER: Caller = Caller {
        id: 20,
        group: 20,
        session: 20,
        system: false,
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
        assert_eq!(o.set_foreground(&JOB, 11, true), Ok(()));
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
        assert_eq!(got(true, false), [Refused, Go, Go, Go, Go]);
        assert_eq!(got(false, true), [Refused, Go, Refused, Refused, Go]);
        assert_eq!(got(true, true), [Refused, Go, Go, Go, Go]);
    }
}
