//! The rules of job control: process groups, sessions, and what stopping and continuing a process
//! does, as POSIX has them. The kernel owns the processes and the locks; this crate decides, and is
//! tested on the host.
//!
//! A *group* is the processes of one pipeline, a *session* the groups of one login. Both are named by
//! the id of the process that started them. Ids are never used again, so the name of a group whose
//! first process has ended still means that group.
#![no_std]
#![forbid(unsafe_code)]

/// Signal numbers, as on Linux.
pub const SIGCONT: u64 = 18;
pub const SIGSTOP: u64 = 19;
pub const SIGTSTP: u64 = 20;
pub const SIGTTIN: u64 = 21;
pub const SIGTTOU: u64 = 22;

/// The signals whose default action is to stop the process, as a bit set.
pub const STOPS: u64 = 1 << SIGSTOP | 1 << SIGTSTP | 1 << SIGTTIN | 1 << SIGTTOU;

/// Does `sig` stop a process that has no handler for it and does not ignore it?
pub const fn stops(sig: u64) -> bool {
    sig < 64 && STOPS >> sig & 1 == 1
}

/// The pending signals that sending `sig` takes back, whatever the process does about `sig` itself:
/// a stop and a continue never wait side by side, the later one counts.
pub const fn cancels(sig: u64) -> u64 {
    if sig == SIGCONT {
        STOPS
    } else if stops(sig) {
        1 << SIGCONT
    } else {
        0
    }
}

/// A live process, as far as job control looks at it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Process {
    pub id: u32,
    pub parent: Option<u32>,
    pub group: u32,
    pub session: u32,
}

/// Is `group` orphaned: nobody who could continue it is left? Somebody is as long as one of its
/// processes has a live parent in another group of the same session (the shell that started the
/// job). SIGTSTP, SIGTTIN and SIGTTOU do not stop an orphaned group, because it would stay stopped.
pub fn orphaned(group: u32, live: impl Iterator<Item = Process> + Clone) -> bool {
    !live.clone().filter(|p| p.group == group).any(|p| {
        live.clone()
            .any(|q| p.parent == Some(q.id) && q.group != p.group && q.session == p.session)
    })
}

/// Why a process may not change a group or a session.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// The target is neither the caller nor a child of it.
    NotYours,
    /// The child runs a program of its own already: it has seen its group.
    Running,
    /// The rules of sessions forbid it.
    NotPermitted,
}

/// May a process of `own` (its group) and `session` be put into another existing `group`, or start its
/// children there? `kin`: whoever decides it is in that group, or has a child there that is alive or that it
/// has not waited for.
///
/// Stricter than POSIX, where every group of the session will do. The groups decide who reads the keys: what
/// an earlier command left running could join the job in the foreground, or the shell, and read the next
/// password. For the same reason nobody comes to the first process of the session, which is the shell of
/// a terminal, not even a child of it that was elsewhere.
pub fn may_join(own: u32, session: u32, group: u32, kin: bool) -> bool {
    group == own || (kin && group != session)
}

/// May `caller` put `target` into `group`? `running`: the target has a program of its own (it was spawned, or
/// called exec); such a process can start a group, and join none. `kin`: `group`, in the caller's session, has
/// the one that arranges the job or a child of it, see [may_join]; that is the caller, or, for a forked
/// process that places itself before it calls exec, its parent.
pub fn may_set_group(
    caller: &Process,
    target: &Process,
    running: bool,
    group: u32,
    kin: bool,
) -> Result<(), Refused> {
    if target.id != caller.id {
        if target.parent != Some(caller.id) {
            return Err(Refused::NotYours);
        }
        if target.session != caller.session {
            return Err(Refused::NotPermitted);
        }
        if running {
            return Err(Refused::Running);
        }
    }
    let joins = may_join(target.group, target.session, group, kin && !running);
    // the first process of a session keeps the session's first group
    if target.session == target.id || !(group == target.id || joins) {
        return Err(Refused::NotPermitted);
    }
    Ok(())
}

/// Is the process `id` in `group` of `session`, or a child of it that is alive or, in `ended`, that it has
/// not waited for (the first process of a pipeline may be done before the last one starts)?
pub fn is_kin(
    id: u32,
    group: u32,
    session: u32,
    mut live: impl Iterator<Item = Process>,
    mut ended: impl Iterator<Item = Process>,
) -> bool {
    let there = |p: &Process| p.group == group && p.session == session;
    live.any(|p| there(&p) && (p.id == id || p.parent == Some(id)))
        || ended.any(|p| there(&p) && p.parent == Some(id))
}

/// While `p` is a forked copy that has not called exec (not `running`): the group of the process it is a
/// copy of, if that one is alive and in the same session.
pub fn parents_group(
    p: &Process,
    running: bool,
    mut live: impl Iterator<Item = Process>,
) -> Option<u32> {
    live.find(|q| !running && Some(q.id) == p.parent && q.session == p.session)
        .map(|q| q.group)
}

/// [may_set_group] among these processes. Ok(true): `target`, which runs a program of its own, starts a
/// group with that.
///
/// A forked process places itself once, from its parent's group: a copy of a shell that was left running
/// would otherwise get into the shell's next job.
pub fn set_group(
    caller: &Process,
    target: &Process,
    running: bool,
    group: u32,
    live: impl Iterator<Item = Process> + Clone,
    ended: impl Iterator<Item = Process>,
) -> Result<bool, Refused> {
    let arranges = if target.id == caller.id && !running {
        let copied = parents_group(target, running, live.clone());
        target.parent.filter(|_| copied == Some(target.group))
    } else {
        Some(caller.id)
    };
    let kin = arranges.is_some_and(|id| is_kin(id, group, caller.session, live, ended));
    may_set_group(caller, target, running, group, kin)?;
    Ok(running && group != target.group)
}

/// May a process start a session? Not while a group is named after it (`group_exists`): the new
/// session's first group would have the same name.
pub fn may_start_session(group_exists: bool) -> Result<(), Refused> {
    if group_exists {
        Err(Refused::NotPermitted)
    } else {
        Ok(())
    }
}

/// The group of the children a process spawns from now on. A spawned child starts with its program,
/// so nothing it runs could move it before it is seen.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ChildGroup {
    /// The group of the process that spawns it.
    #[default]
    Parents,
    /// Each child starts one.
    New,
    /// This one, which the process could join its children to when it was named ([may_join]).
    Join(u32),
}

impl ChildGroup {
    /// The group of the new process `child` of a process in `parents`.
    pub fn of(self, child: u32, parents: u32) -> u32 {
        match self {
            ChildGroup::Parents => parents,
            ChildGroup::New => child,
            ChildGroup::Join(group) => group,
        }
    }
}

/// May `caller` send SIGCONT to `target` though it is no child of it? Within a session, as POSIX has it:
/// a shell continues the whole job it stopped, what the job itself started included. It holds for
/// SIGCONT alone, which ends nothing and starts nothing that was not running before.
pub fn may_continue(caller: &Process, target: &Process) -> bool {
    caller.session == target.session
}

/// Something that happened to a child, for a parent that waits.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Change {
    /// Stopped, by this signal.
    Stopped(u64),
    Continued,
}

/// Flags of wait, with the values they have on Linux: report stopped, and continued, children too.
pub const WUNTRACED: u64 = 2;
pub const WCONTINUED: u64 = 8;

/// Whether a process is stopped, and what its parent has not been told about that.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Control {
    stopped: bool,
    unreported: Option<Change>,
}

impl Control {
    pub fn stopped(&self) -> bool {
        self.stopped
    }

    /// The process is stopped by `sig`. False: it was already, and nothing changes.
    pub fn stop(&mut self, sig: u64) -> bool {
        let news = !self.stopped;
        if news {
            *self = Control {
                stopped: true,
                unreported: Some(Change::Stopped(sig)),
            };
        }
        news
    }

    /// The process runs again. False: it was not stopped, and nothing changes.
    pub fn resume(&mut self) -> bool {
        let news = self.stopped;
        if news {
            *self = Control {
                stopped: false,
                unreported: Some(Change::Continued),
            };
        }
        news
    }

    /// What a wait with `flags` is told; each change is told once.
    pub fn report(&mut self, flags: u64) -> Option<Change> {
        let asked = match self.unreported? {
            Change::Stopped(_) => WUNTRACED,
            Change::Continued => WCONTINUED,
        };
        if flags & asked == 0 {
            return None;
        }
        self.unreported.take()
    }
}

/// The children a wait is for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Which {
    Any,
    Process(u32),
    Group(u32),
}

impl Which {
    pub fn includes(self, child: u32, group: u32) -> bool {
        match self {
            Which::Any => true,
            Which::Process(id) => id == child,
            Which::Group(id) => id == group,
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    const fn p(id: u32, parent: u32, group: u32, session: u32) -> Process {
        Process {
            id,
            parent: Some(parent),
            group,
            session,
        }
    }

    /// A login (2) that started a shell (10, a session of its own), and the shell's job: 11 and 12
    /// in group 11, and 13, which 12 started.
    const LOGIN: Process = p(2, 1, 2, 2);
    const SHELL: Process = p(10, 2, 10, 10);
    const JOB: [Process; 3] = [p(11, 10, 11, 10), p(12, 10, 11, 10), p(13, 12, 11, 10)];

    fn all() -> Vec<Process> {
        [&[LOGIN, SHELL], &JOB[..]].concat()
    }

    #[test]
    fn the_stop_signals() {
        let stop: Vec<u64> = (0..200).filter(|&s| stops(s)).collect();
        assert_eq!(stop, [SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU]);
    }

    #[test]
    fn a_stop_and_a_continue_take_each_other_back() {
        for sig in 0..64 {
            let want = match sig {
                18 => 1 << 19 | 1 << 20 | 1 << 21 | 1 << 22,
                19..=22 => 1 << 18,
                _ => 0,
            };
            assert_eq!(cancels(sig), want, "{sig}");
        }
    }

    #[test]
    fn a_job_is_orphaned_when_its_shell_is_gone() {
        assert!(!orphaned(11, all().into_iter()));
        // one member with the shell as its parent is enough
        assert!(!orphaned(11, all().into_iter().filter(|q| q.id != 11)));
        // 13 is left, whose parent is in its own group
        let left = all().into_iter().filter(|q| q.id != 10);
        assert!(orphaned(11, left));
        // the shell's own group: its parent is in another session
        assert!(orphaned(10, all().into_iter()));
        assert!(orphaned(99, all().into_iter()), "a group without processes");
    }

    #[test]
    fn a_parent_that_has_ended_connects_nothing() {
        let only = [p(13, 12, 11, 10), SHELL];
        assert!(orphaned(11, only.into_iter()));
    }

    #[test]
    fn whose_group_may_be_set() {
        let child = p(14, 10, 10, 10);
        let set = |c: &Process, t: &Process, running, g, kin| may_set_group(c, t, running, g, kin);
        const NO: Result<(), Refused> = Err(Refused::NotPermitted);
        // a forked child: into a group of its own, or the one of its brothers, by itself or by its parent
        for by in [&SHELL, &child] {
            assert_eq!(set(by, &child, false, 14, false), Ok(()));
            assert_eq!(set(by, &child, false, 11, true), Ok(()));
            assert_eq!(set(by, &child, false, 11, false), NO);
        }
        // once it runs its own program its parent cannot move it, and it can only start a group
        assert_eq!(set(&SHELL, &child, true, 14, false), Err(Refused::Running));
        assert_eq!(set(&child, &child, true, 14, false), Ok(()));
        assert_eq!(set(&child, &child, true, 10, false), Ok(()), "stays");
        for kin in [false, true] {
            assert_eq!(set(&child, &child, true, 11, kin), NO);
        }
        // a grandchild, a parent, a stranger
        assert_eq!(
            set(&SHELL, &JOB[2], false, 13, false),
            Err(Refused::NotYours)
        );
        assert_eq!(set(&child, &SHELL, false, 10, true), Err(Refused::NotYours));
        // a child in another session, and the first process of a session
        assert_eq!(set(&LOGIN, &SHELL, false, 10, true), NO);
        assert_eq!(set(&SHELL, &SHELL, true, 11, true), NO);
    }

    #[test]
    fn a_forked_process_places_itself_once() {
        // two copies of the shell, not placed yet, and the shell's job
        let (a, b) = (p(14, 10, 10, 10), p(15, 10, 10, 10));
        let live = [LOGIN, SHELL, JOB[0], a, b];
        let set = |t: &Process, running, group, live: &[Process], ended: &[Process]| {
            let (live, ended) = (live.iter().copied(), ended.iter().copied());
            set_group(t, t, running, group, live, ended)
        };
        const NO: Result<bool, Refused> = Err(Refused::NotPermitted);
        assert_eq!(set(&a, false, 14, &live, &[]), Ok(false));
        assert_eq!(set(&a, false, 11, &live, &[]), Ok(false));
        assert_eq!(set(&a, false, 15, &live, &[]), NO, "nobody is there");
        assert_eq!(set(&a, true, 14, &live, &[]), Ok(true), "a program");
        // the first one of the pipeline has ended, and the shell has not waited for it
        assert_eq!(
            set(&b, false, 14, &live[..3], &[p(14, 10, 14, 10)]),
            Ok(false)
        );
        // in a group of its own it stays there, whatever the shell starts later
        let placed = Process { group: 14, ..a };
        for (group, want) in [(14, Ok(false)), (11, NO), (15, NO), (10, NO)] {
            let live = [SHELL, JOB[0], placed, Process { group: 15, ..b }];
            assert_eq!(set(&placed, false, group, &live, &[]), want, "{group}");
        }
        // nobody arranges anything for a copy whose shell has ended
        assert_eq!(set(&a, false, 11, &live[2..], &[SHELL]), NO);
    }

    #[test]
    fn what_a_command_left_running_cannot_get_to_the_keys() {
        // a job that ended but for 13, whose parent is gone, or is another one that stayed
        for parent in [None, Some(12)] {
            let left = Process { parent, ..JOB[2] };
            for running in [false, true] {
                // the shell's group, and that of the next job
                for group in [10, 21] {
                    let r = may_set_group(&left, &left, running, group, false);
                    assert_eq!(r, Err(Refused::NotPermitted));
                }
            }
            for group in [10, 21] {
                assert!(!may_join(left.group, left.session, group, false));
            }
        }
        // the shell's group is closed to its own children too, once they have left it
        assert!(!may_join(11, 10, 10, true));
        assert!(may_join(10, 10, 10, false));
    }

    #[test]
    fn sigcont_stays_in_the_session() {
        for q in JOB {
            assert!(may_continue(&SHELL, &q) && may_continue(&q, &SHELL));
        }
        let other = p(14, 13, 14, 14); // called setsid
        assert!(!may_continue(&SHELL, &other) && !may_continue(&other, &SHELL));
        assert!(!may_continue(&LOGIN, &SHELL) && !may_continue(&SHELL, &LOGIN));
    }

    #[test]
    fn a_session_starts_only_under_an_unused_name() {
        assert_eq!(may_start_session(false), Ok(()));
        assert_eq!(may_start_session(true), Err(Refused::NotPermitted));
    }

    #[test]
    fn the_group_of_a_child() {
        assert_eq!(ChildGroup::default().of(20, 10), 10);
        assert_eq!(ChildGroup::New.of(20, 10), 20);
        assert_eq!(ChildGroup::Join(15).of(20, 10), 15);
    }

    #[test]
    fn a_change_is_told_once_to_a_wait_that_asked() {
        let mut c = Control::default();
        assert!(!c.stopped() && !c.resume());
        assert_eq!(c.report(WUNTRACED | WCONTINUED), None);
        assert!(c.stop(SIGTSTP) && c.stopped());
        assert!(!c.stop(SIGSTOP), "stopped already");
        assert_eq!(c.report(0), None);
        assert_eq!(c.report(WCONTINUED), None);
        assert_eq!(c.report(WUNTRACED), Some(Change::Stopped(SIGTSTP)));
        assert_eq!(c.report(WUNTRACED), None);
        assert!(c.stopped(), "telling does not continue it");
        assert!(c.resume() && !c.stopped());
        assert_eq!(c.report(WUNTRACED), None);
        assert_eq!(c.report(WCONTINUED), Some(Change::Continued));
    }

    #[test]
    fn only_the_latest_change_is_told() {
        let mut c = Control::default();
        c.stop(SIGSTOP);
        c.resume();
        assert_eq!(c.report(WUNTRACED), None);
        c.stop(SIGTTIN);
        assert_eq!(
            c.report(WUNTRACED | WCONTINUED),
            Some(Change::Stopped(SIGTTIN))
        );
        assert_eq!(c.report(WUNTRACED | WCONTINUED), None);
    }

    #[test]
    fn a_wait_names_its_children() {
        assert!(Which::Any.includes(5, 4));
        assert!(Which::Process(5).includes(5, 4) && !Which::Process(4).includes(5, 4));
        assert!(Which::Group(4).includes(5, 4) && !Which::Group(5).includes(5, 4));
    }
}
