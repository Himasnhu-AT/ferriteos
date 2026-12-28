//! What each system call requires of its caller, declared in one place.
//!
//! [TABLE] has one entry per call number the kernel dispatches. A number without an entry is refused
//! with ENOSYS before the dispatcher looks at it, so a new call cannot work until what it needs has
//! been written down here (`tests/dispatch.rs` also compares the table with the kernel's source).
//!
//! An entry has two parts. The [Gate] is enforced by the kernel before the dispatch arm runs, right
//! after the syscall filter: it depends on the caller alone, and a call gets one only if that is
//! also the first thing its arm would refuse it for, so the gate changes no error number. Everything
//! else is a [Check] the arm makes itself, because it needs the arguments or an object, or because
//! another error comes first. The arms of gated calls keep their own check as well.

/// What is required of the caller before the call is looked at. A refusal is EPERM.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Gate {
    /// Nothing: every process gets as far as the dispatch arm.
    Open,
    /// The caller must not be a confined process.
    Unconfined,
    /// The caller must have network access.
    Network,
    /// The caller must be the file service, [FILE_SERVICE].
    FileService,
    /// The caller must be the program that writes the audit log, [AUDIT_SERVICE].
    AuditService,
    /// The caller must be the service manager, [crate::SERVICE_MANAGER].
    ServiceManager,
}

/// What the dispatch arm of a call checks itself. Declared here, not enforced from here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Check {
    /// A capability in the caller's table: which object, with which rights.
    Held(&'static str),
    /// Every capability the caller hands on in the call must carry the grant right, and arrives
    /// with no more rights than it has.
    Grant,
    /// The process or job named must stand in this relation to the caller.
    Relation(&'static str),
    /// The answer covers only what the caller may see.
    Visible(&'static str),
    /// The caller must not be confined. Not a gate: bad arguments are reported first.
    Unconfined,
    /// The caller must have network access. Not a gate: a bad capability is reported first.
    Network,
    /// The caller must be a system process. Not a gate: bad arguments, an unknown program and a
    /// full process table are reported first, and the refusal is logged and counted.
    System,
    /// The spawn policy ([crate::spawn_check]): system programs, depth, job size, reserve.
    SpawnPolicy,
    /// The caller must be the process that has claimed the disk.
    DiskClaim,
}

/// One system call.
#[derive(Debug)]
pub struct Rule {
    pub call: u64,
    /// The name of the call's constant in the kernel's `syscall` module, without `SYS_`.
    pub name: &'static str,
    pub gate: Gate,
    pub checks: &'static [Check],
}

/// The program that may use the block device.
pub const FILE_SERVICE: &str = "vfsd";
/// The program that may take the records of what was refused.
pub const AUDIT_SERVICE: &str = "auditd";

const fn rule(call: u64, name: &'static str, gate: Gate, checks: &'static [Check]) -> Rule {
    Rule {
        call,
        name,
        gate,
        checks,
    }
}

use Check::*;
use Gate::{AuditService, FileService, Open, ServiceManager};

/// Every system call there is, by number. No checks and an open gate mean that the call grants no
/// authority over anything but the caller itself (or creates something only the caller holds).
pub const TABLE: &[Rule] = &[
    rule(1, "WRITE", Open, &[Held("console output, send")]),
    rule(2, "EXIT", Open, &[]),
    rule(3, "YIELD", Open, &[]),
    rule(4, "GETPID", Open, &[]),
    rule(5, "UPTIME", Open, &[]),
    rule(6, "EP_CREATE", Open, &[]),
    rule(7, "SEND", Open, &[Held("endpoint, send"), Grant]),
    rule(8, "RECV", Open, &[Held("endpoint, receive")]),
    rule(9, "SHM_CREATE", Open, &[]),
    rule(
        10,
        "SHM_MAP",
        Open,
        &[Held("shared memory, map; write for a writable mapping")],
    ),
    rule(11, "CAP_CLOSE", Open, &[Held("any")]),
    rule(
        12,
        "CAP_DERIVE",
        Open,
        &[Held("any; the copy has no more rights")],
    ),
    rule(13, "SPAWN", Open, &[SpawnPolicy, Grant]),
    rule(14, "WAIT", Open, &[Relation("children of the caller")]),
    rule(15, "SLEEP", Open, &[]),
    rule(
        16,
        "KILL",
        Open,
        &[Relation(
            "a child of the caller, or for a utility a sibling of its user",
        )],
    ),
    rule(
        17,
        "PS",
        Open,
        &[Visible(
            "processes of the caller's uid; all for a system process",
        )],
    ),
    rule(
        18,
        "CONSOLE_READ",
        Open,
        &[Check::Unconfined, Held("console input, receive")],
    ),
    rule(19, "NET_INFO", Gate::Network, &[]),
    rule(20, "NET_PING", Gate::Network, &[]),
    rule(
        21,
        "SANDBOX_INFO",
        Open,
        &[Relation(
            "a child of the caller, for the query about a filter; a system process, for the number of \
             processes of a uid and for the machine's counters (these in test kernels only)",
        )],
    ),
    rule(22, "PIPE", Open, &[]),
    rule(
        23,
        "STREAM_READ",
        Open,
        &[Held("pipe read end, terminal or console input, receive")],
    ),
    rule(
        24,
        "STREAM_WRITE",
        Open,
        &[Held("pipe write end, terminal or console output, send")],
    ),
    rule(
        25,
        "CONSOLE_CAP",
        Gate::Unconfined,
        &[Held(
            "console input or output, with every right, to copy it",
        )],
    ),
    rule(26, "SPAWN_CAPS", Open, &[SpawnPolicy, Grant]),
    rule(27, "SHM_UNMAP", Open, &[]),
    rule(28, "SPAWN_USER", Open, &[System, SpawnPolicy, Grant]),
    rule(
        29,
        "SHM_MAP_EXACT",
        Open,
        &[Held("shared memory, map; write for a writable mapping")],
    ),
    rule(
        30,
        "KILL_JOB",
        Open,
        &[Relation("a job the caller started")],
    ),
    rule(31, "SPAWN_CAPS_USER", Open, &[System, SpawnPolicy, Grant]),
    rule(32, "RECV_REPLY", Open, &[Held("endpoint, receive")]),
    rule(33, "FILTER", Open, &[]),
    rule(
        34,
        "MMAP",
        Open,
        &[Held(
            "shared memory, map; write for a writable shared mapping",
        )],
    ),
    rule(35, "SPAWN_IMAGE", Open, &[SpawnPolicy, Grant]),
    rule(36, "MUNMAP", Open, &[]),
    rule(37, "MPROTECT", Open, &[]),
    rule(
        38,
        "THREAD",
        Open,
        &[Relation("the caller's own address space")],
    ),
    rule(39, "FUTEX", Open, &[]),
    rule(40, "SOCKET", Gate::Network, &[]),
    rule(
        41,
        "CONNECT",
        Open,
        &[Held("socket, connect"), Check::Network],
    ),
    rule(42, "BIND", Open, &[Held("socket, connect"), Check::Network]),
    rule(
        43,
        "LISTEN",
        Open,
        &[Held("socket, connect"), Check::Network],
    ),
    // no network check: a listener is used by whoever holds it, also after NET_DROP
    rule(
        44,
        "ACCEPT",
        Open,
        &[Held(
            "listening socket, receive; the new socket has no more rights",
        )],
    ),
    // connect and network: only for a datagram with a destination of its own
    rule(
        45,
        "SOCK_SEND",
        Open,
        &[
            Held("socket, send; connect to name a destination"),
            Check::Network,
        ],
    ),
    rule(46, "SOCK_RECV", Open, &[Held("socket, receive")]),
    rule(47, "SHUTDOWN", Open, &[Held("socket, send")]),
    rule(48, "RESOLVE", Gate::Network, &[]),
    rule(49, "NET_DROP", Open, &[]),
    rule(50, "GETRANDOM", Open, &[]),
    rule(51, "CLOCK", Open, &[]),
    rule(52, "PEER_DEAD", Open, &[Held("endpoint, send")]),
    rule(53, "FORK", Open, &[SpawnPolicy]),
    rule(
        54,
        "EXEC",
        Open,
        &[SpawnPolicy, Relation("not the service manager")],
    ),
    rule(55, "SIGACTION", Open, &[]),
    rule(56, "SIGRETURN", Open, &[]),
    rule(57, "SIGPROCMASK", Open, &[]),
    rule(58, "SIGALTSTACK", Open, &[]),
    rule(60, "BLK_OPEN", FileService, &[]),
    rule(61, "BLK_READ", FileService, &[DiskClaim]),
    rule(62, "BLK_WRITE", FileService, &[DiskClaim]),
    rule(63, "BLK_FLUSH", FileService, &[DiskClaim]),
    rule(
        104,
        "SERVICE",
        Open,
        &[
            Held(
                "service registry, receive to register, send to connect and grant to narrow, for the name",
            ),
            Held("endpoint, send, receive and grant, to offer it"),
            Relation("a system process, to register a reserved name"),
        ],
    ),
    rule(105, "AUDIT", AuditService, &[]),
    rule(
        106,
        "LEND",
        Open,
        &[
            Held("any but shared memory; the copy has no more rights"),
            Held("loan, to take it back"),
        ],
    ),
    rule(
        107,
        "JOB_LOWER",
        Open,
        &[Relation("the process that heads the job")],
    ),
    rule(108, "UNIT_RECORD", ServiceManager, &[]),
    rule(
        120,
        "PROCESS_GROUP",
        Open,
        &[
            Visible("processes of the caller's uid, to look at a group"),
            Relation(
                "the caller or a child that has not called exec, in the caller's session, to set one",
            ),
        ],
    ),
    rule(
        121,
        "KILL_GROUP",
        Open,
        &[Relation("the processes of the group that KILL would reach")],
    ),
    rule(
        122,
        "CALL",
        Open,
        &[Held("endpoint, send; endpoint, receive"), Grant],
    ),
    rule(123, "TTY_OPEN", Gate::Unconfined, &[]),
    rule(
        124,
        "TTY_CONTROL",
        Open,
        &[
            Held("terminal; control to change it"),
            Relation("the caller's session, for its foreground group"),
        ],
    ),
];

/// Position in [TABLE] plus one for every number a syscall filter covers; 0 = no entry.
const INDEX: [u8; crate::filter::LIMIT as usize] = {
    let mut index = [0u8; crate::filter::LIMIT as usize];
    let mut i = 0;
    while i < TABLE.len() {
        let call = TABLE[i].call as usize;
        assert!(index[call] == 0, "two entries for one system call number");
        index[call] = i as u8 + 1;
        i += 1;
    }
    index
};

/// The entry for system call number `call`, if there is such a call.
pub const fn lookup(call: u64) -> Option<&'static Rule> {
    if call >= INDEX.len() as u64 {
        return None;
    }
    match INDEX[call as usize] {
        0 => None,
        i => Some(&TABLE[i as usize - 1]),
    }
}

/// True if `call` is declared under `constant` (`SYS_` and the entry's name). For the kernel to
/// assert about its constants at compile time.
pub const fn declares(call: u64, constant: &str) -> bool {
    let Some(rule) = lookup(call) else {
        return false;
    };
    let (prefix, name, given) = (b"SYS_", rule.name.as_bytes(), constant.as_bytes());
    if given.len() != prefix.len() + name.len() {
        return false;
    }
    let mut i = 0;
    while i < given.len() {
        let want = if i < prefix.len() {
            prefix[i]
        } else {
            name[i - prefix.len()]
        };
        if given[i] != want {
            return false;
        }
        i += 1;
    }
    true
}

/// What the gates look at.
#[derive(Clone, Copy, Debug)]
pub struct Caller<'a> {
    pub confined: bool,
    pub network: bool,
    /// The process's name.
    pub program: &'a str,
}

/// Why a call does not reach its dispatch arm.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// The number has no entry: ENOSYS.
    Undeclared,
    /// The caller does not pass the call's gate: EPERM.
    NotPermitted,
}

/// May `caller` go on to the dispatch arm of system call number `call`?
pub fn admit(call: u64, caller: &Caller<'_>) -> Result<(), Refusal> {
    let Some(rule) = lookup(call) else {
        return Err(Refusal::Undeclared);
    };
    let pass = match rule.gate {
        Gate::Open => true,
        Gate::Unconfined => !caller.confined,
        Gate::Network => caller.network,
        Gate::FileService => caller.program == FILE_SERVICE,
        Gate::AuditService => caller.program == AUDIT_SERVICE,
        Gate::ServiceManager => caller.program == crate::SERVICE_MANAGER,
    };
    if pass {
        Ok(())
    } else {
        Err(Refusal::NotPermitted)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn callers() -> Vec<Caller<'static>> {
        let mut all = Vec::new();
        for confined in [false, true] {
            for network in [false, true] {
                for program in [
                    FILE_SERVICE,
                    AUDIT_SERVICE,
                    crate::SERVICE_MANAGER,
                    "sh",
                    "vfsd2",
                    "/bin/vfsd",
                    "/bin/svcd",
                    "",
                ] {
                    all.push(Caller {
                        confined,
                        network,
                        program,
                    });
                }
            }
        }
        all
    }

    fn gated(gate: Gate) -> Vec<&'static str> {
        TABLE
            .iter()
            .filter(|r| r.gate == gate)
            .map(|r| r.name)
            .collect()
    }

    // A gate is enforced before the arm runs, so adding or removing one can change which error a
    // caller sees. These lists change only on purpose.
    #[test]
    fn the_gated_calls() {
        assert_eq!(gated(Gate::Unconfined), ["CONSOLE_CAP", "TTY_OPEN"]);
        assert_eq!(
            gated(Gate::Network),
            ["NET_INFO", "NET_PING", "SOCKET", "RESOLVE"]
        );
        assert_eq!(
            gated(Gate::FileService),
            ["BLK_OPEN", "BLK_READ", "BLK_WRITE", "BLK_FLUSH"]
        );
        assert_eq!(gated(Gate::AuditService), ["AUDIT"]);
        assert_eq!(gated(Gate::ServiceManager), ["UNIT_RECORD"]);
    }

    #[test]
    fn each_gate_looks_at_its_own_fact_and_nothing_else() {
        for rule in TABLE {
            for c in callers() {
                let pass = match rule.gate {
                    Gate::Open => true,
                    Gate::Unconfined => !c.confined,
                    Gate::Network => c.network,
                    Gate::FileService => c.program == "vfsd",
                    Gate::AuditService => c.program == "auditd",
                    Gate::ServiceManager => c.program == "svcd",
                };
                let want = if pass {
                    Ok(())
                } else {
                    Err(Refusal::NotPermitted)
                };
                assert_eq!(admit(rule.call, &c), want, "{} {c:?}", rule.name);
            }
        }
    }

    #[test]
    fn a_number_without_an_entry_is_undeclared_for_every_caller() {
        let numbers = (0..256).chain([9999, u64::from(u32::MAX) + 1, u64::MAX]);
        for n in numbers.filter(|n| !TABLE.iter().any(|r| r.call == *n)) {
            for c in callers() {
                assert_eq!(admit(n, &c), Err(Refusal::Undeclared), "{n}");
            }
        }
    }

    #[test]
    fn the_index_finds_every_entry() {
        for rule in TABLE {
            assert!(core::ptr::eq(lookup(rule.call).unwrap(), rule));
        }
        assert!(TABLE.is_sorted_by(|a, b| a.call < b.call));
    }

    #[test]
    fn a_declaration_is_by_number_and_name() {
        assert!(declares(1, "SYS_WRITE"));
        assert!(!declares(1, "SYS_EXIT"));
        assert!(!declares(1, "SYS_WRITE_"));
        assert!(!declares(1, "WRITE"));
        assert!(!declares(34, "SYS_WRITE"));
    }
}
