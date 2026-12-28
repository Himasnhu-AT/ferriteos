//! Spawn policy of the kernel: process classes, the system-program list and the limits that keep an
//! unprivileged spawn bomb from using up the machine (SANDBOXING.md, M23.2 to M23.4, first steps).
//!
//! Pure logic: the kernel passes in what it counted, this crate decides. The rules:
//! - every process has a [Class]; kernel-started processes are `System`;
//! - the programs in [SYSTEM_PROGRAMS] can be started only by a `System` process and are then `System`
//!   themselves; any other program started by a `System` process becomes a `Session` process (the
//!   root of a new *job*); a process of a lower class can only start processes of its own class;
//! - the uid is inherited unchanged; only a system process can start a child as another uid
//!   ([spawn_check_as]);
//! - an unprivileged process may be at most [MAX_SPAWN_DEPTH] spawns below a system process, its job
//!   (the process it descends from that a system process started, with all its descendants) may hold
//!   at most [MAX_JOB_PROCS] live processes, and unprivileged spawns stop [SYSTEM_RESERVE] slots
//!   before the global process limit so system services can always still start;
//! - all jobs of one user together may hold at most [MAX_USER_PROCS] processes and [MAX_USER_THREADS]
//!   threads, so that nobody signed in several times can keep the others from starting anything. Root
//!   is not held to it: it can end whatever is in the way.
#![no_std]
#![forbid(unsafe_code)]
/// Privilege order: a class can only start processes of its own or a lower class.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Class {
    Helper = 0,
    App = 1,
    Session = 2,
    System = 3,
}

impl Class {
    /// The number the system call ABI uses for this class.
    pub fn as_u64(self) -> u64 {
        self as u64
    }

    /// Inverse of [Class::as_u64]; `None` for a number that is no class.
    pub fn from_u64(n: u64) -> Option<Class> {
        match n {
            0 => Some(Class::Helper),
            1 => Some(Class::App),
            2 => Some(Class::Session),
            3 => Some(Class::System),
            _ => None,
        }
    }
}

/// The "no id" value of the file service and the wire formats: never an account's uid.
pub const NO_UID: u32 = u32::MAX;

/// Programs only a system process may start (the trusted computing base of the login path).
pub const SYSTEM_PROGRAMS: &[&str] = &[
    "authd",
    "vfsd",
    "init",
    "installer",
    "login",
    "auditd",
    SERVICE_MANAGER,
];
/// The program that runs what the files of units describe. It is a system process, because only those may
/// choose the uid of a child, but it reads what others wrote, so this is all it may start (see
/// [manager_may_start]).
pub const SERVICE_MANAGER: &str = "svcd";
/// What the service manager starts units with.
pub const UNIT_LAUNCHER: &str = "unitrun";
/// The ids of people's accounts, which are the ones a unit can run as.
pub const PEOPLE: core::ops::RangeInclusive<u32> = 1000..=9999;
/// Live processes one job may hold, including its root.
pub const MAX_JOB_PROCS: usize = 32;
/// Live processes and threads together that one job may hold (the limit on new threads).
pub const MAX_JOB_THREADS: usize = 512;
/// Live unprivileged processes one user other than root may have in all jobs together: three full jobs, a
/// quarter less than the kernel has room for.
pub const MAX_USER_PROCS: usize = 96;
/// Live processes and threads together that one user other than root may have (the limit on new threads).
pub const MAX_USER_THREADS: usize = 640;
/// Terminals one unprivileged job may have, one user other than root in all jobs, and all of these jobs
/// together.
pub const MAX_JOB_TERMINALS: usize = 16;
pub const MAX_USER_TERMINALS: usize = 48;
pub const MAX_TERMINALS: usize = 64;
/// Spawns an unprivileged process may be below the system process that started its job.
pub const MAX_SPAWN_DEPTH: u8 = 4;
/// Process slots that unprivileged spawns can never take.
pub const SYSTEM_RESERVE: usize = 16;

/// Why there is no further terminal for a job.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NoTerminal {
    /// The job has [MAX_JOB_TERMINALS].
    JobFull,
    /// Its user has [MAX_USER_TERMINALS], or there are [MAX_TERMINALS].
    NoneLeft,
}

/// May the unprivileged job `job` of `uid` make a terminal? `held` has the (job, uid) of each that exists.
pub fn terminal_check(held: &[(u32, u32)], job: u32, uid: u32) -> Result<(), NoTerminal> {
    let count = |f: &dyn Fn(&(u32, u32)) -> bool| held.iter().filter(|h| f(h)).count();
    if count(&|h| h.0 == job) >= MAX_JOB_TERMINALS {
        return Err(NoTerminal::JobFull);
    }
    let user_full = uid != 0 && count(&|h| h.1 == uid) >= MAX_USER_TERMINALS;
    if user_full || held.len() >= MAX_TERMINALS {
        return Err(NoTerminal::NoneLeft);
    }
    Ok(())
}

/// True if only system processes may start `program` (exact name match, no normalisation).
pub fn is_system_program(program: &str) -> bool {
    SYSTEM_PROGRAMS.contains(&program)
}

/// What the kernel records per process.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Identity {
    pub class: Class,
    pub uid: u32,
    /// 0 for system processes, parent depth + 1 below.
    pub depth: u8,
}

impl Identity {
    /// The identity of every process the kernel itself starts.
    pub const KERNEL: Identity = Identity {
        class: Class::System,
        uid: 0,
        depth: 0,
    };
}

/// What the kernel counted at the moment of the spawn, under its scheduler lock.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Load {
    /// Live processes and threads in the whole system.
    pub total: usize,
    /// The global limit on them.
    pub max_total: usize,
    /// Live processes in the parent's job (ignored when the parent is a system process).
    pub job_live: usize,
    /// How many that job may have: [MAX_JOB_PROCS], or fewer if it has given some up.
    pub job_max: usize,
    /// Live unprivileged processes of the user the child will run as.
    pub user_live: usize,
}

/// Why a spawn is refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Deny {
    /// The program is a system program and the parent is not a system process.
    SystemProgram = 0,
    /// The child would be deeper than [MAX_SPAWN_DEPTH].
    Depth = 1,
    /// The parent's job already holds as many processes as it may ([Load::job_max]).
    JobFull = 2,
    /// Only the system reserve of process slots is left.
    Reserve = 3,
    /// A spawn that sets the uid of the child was asked for by a process that is not a system process.
    SetUid = 4,
    /// The uid asked for is not an account id ([NO_UID]).
    BadUid = 5,
    /// The user the child would run as already has [MAX_USER_PROCS] processes.
    UserFull = 6,
    /// The service manager asked for something else than a unit that runs as a person's account.
    Manager = 7,
}

impl Deny {
    /// They are numbered from 0 up.
    pub const COUNT: usize = 8;
}

impl core::fmt::Display for Deny {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Deny::SystemProgram => "system program",
            Deny::Depth => "spawn depth limit",
            Deny::JobFull => "job process limit",
            Deny::Reserve => "system reserve",
            Deny::SetUid => "only a system process may choose the uid of a child",
            Deny::BadUid => "not a valid uid",
            Deny::UserFull => "user process limit",
            Deny::Manager => "the service manager starts units only, as a person's account",
        })
    }
}

/// Decides whether `parent` may start `program` and with which identity. Checks run in the order of
/// [Deny]'s variants, so the reason reported is the most specific policy violation.
pub fn spawn_check(parent: &Identity, program: &str, load: &Load) -> Result<Identity, Deny> {
    spawn_check_inner(parent, program, load, None)
}

/// Like [spawn_check], but the child runs as `uid` instead of inheriting the parent's. This is the
/// only way a process gets a uid other than its parent's: the parent must be a system process (the
/// login path), the program must not be a system program (a system program is part of the trusted
/// base and keeps the system uid rules), and the uid must be a real account id. The child is an
/// unprivileged `Session` process in a new job; everything it starts inherits that uid, and nothing
/// it can do changes it again.
pub fn spawn_check_as(
    parent: &Identity,
    program: &str,
    load: &Load,
    uid: u32,
) -> Result<Identity, Deny> {
    if parent.class != Class::System {
        return Err(Deny::SetUid);
    }
    if uid == NO_UID {
        return Err(Deny::BadUid);
    }
    if is_system_program(program) {
        return Err(Deny::SystemProgram);
    }
    spawn_check_inner(parent, program, load, Some(uid))
}

/// May the service manager start `program`, as `uid` if it chooses one? Never a system program, never
/// root or a service's account, and no copy of itself, which would not be held to this.
pub fn manager_may_start(program: &str, uid: Option<u32>) -> Result<(), Deny> {
    match uid {
        Some(uid) if program == UNIT_LAUNCHER && PEOPLE.contains(&uid) => Ok(()),
        _ => Err(Deny::Manager),
    }
}

/// Does a child get the console output of its parent, who may pass it on, without being handed it? Not
/// when the parent chose a uid for it: that is where a user's session or an application starts, and
/// what these print would be indistinguishable from what the login prints. The login hands it to the
/// shell of a console session; an application is never given it.
pub fn inherits_console(chosen_uid: bool) -> bool {
    !chosen_uid
}

fn spawn_check_inner(
    parent: &Identity,
    program: &str,
    load: &Load,
    uid: Option<u32>,
) -> Result<Identity, Deny> {
    if is_system_program(program) {
        if parent.class != Class::System {
            return Err(Deny::SystemProgram);
        }
        return Ok(Identity {
            class: Class::System,
            uid: parent.uid,
            depth: 0,
        });
    }
    let class = parent.class.min(Class::Session);
    let depth = parent.depth.saturating_add(1);
    if depth > MAX_SPAWN_DEPTH {
        return Err(Deny::Depth);
    }
    if parent.class != Class::System && load.job_live >= load.job_max.min(MAX_JOB_PROCS) {
        return Err(Deny::JobFull);
    }
    let uid = uid.unwrap_or(parent.uid);
    if uid != 0 && load.user_live >= MAX_USER_PROCS {
        return Err(Deny::UserFull);
    }
    if load.total >= load.max_total.saturating_sub(SYSTEM_RESERVE) {
        return Err(Deny::Reserve);
    }
    Ok(Identity { class, uid, depth })
}

/// May `viewer` see `target` in the process list? A system process sees every process; any other
/// process sees only the processes that run as its own uid.
pub fn may_see(viewer: &Identity, target: &Identity) -> bool {
    viewer.class == Class::System || viewer.uid == target.uid
}

/// May a process running as `utility` end `target`, another child of the process that started it?
/// A utility acts for that process (the shell) only among its own user's processes. A system
/// process has children of other users and system services, and a utility it starts must not get
/// those into its reach.
pub fn may_end_sibling(utility: &Identity, target: &Identity) -> bool {
    target.class != Class::System && target.uid == utility.uid
}

pub mod authority;
pub mod exits;
pub mod filter;
pub mod quota;
pub mod rate;
pub mod report;
pub mod services;

#[cfg(test)]
mod visibility {
    use super::*;

    fn id(class: Class, uid: u32) -> Identity {
        Identity {
            class,
            uid,
            depth: 1,
        }
    }

    #[test]
    fn a_system_process_sees_every_process() {
        for target in [
            Identity::KERNEL,
            id(Class::Session, 1000),
            id(Class::App, 10000),
        ] {
            assert!(may_see(&Identity::KERNEL, &target));
        }
    }

    #[test]
    fn any_other_process_sees_only_its_own_uid() {
        for class in [Class::Session, Class::App, Class::Helper] {
            let me = id(class, 1000);
            assert!(may_see(&me, &id(Class::Session, 1000)));
            assert!(may_see(&me, &id(Class::App, 1000)));
            assert!(!may_see(&me, &id(Class::Session, 1001)));
            assert!(!may_see(&me, &Identity::KERNEL));
        }
        // uid 0 without the system class is a uid like any other
        assert!(!may_see(&id(Class::Session, 0), &id(Class::Session, 1000)));
    }
}
