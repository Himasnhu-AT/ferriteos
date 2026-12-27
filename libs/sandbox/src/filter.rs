//! Syscall filters: which system calls a process may make.
//!
//! A filter is a 64-bit mask in which bit n allows call number n. Every process has one, checked in
//! one place before the call is dispatched. It only ever narrows: a process can intersect its own
//! filter (or the one of its future children) with a mask, a child starts with its parent's, and
//! the programs listed here are started with less. Exiting and narrowing stay allowed, whatever the
//! mask says.

/// The filter that allows everything: what a process starts with unless something narrowed it.
pub const ALL: u64 = u64::MAX;

/// System call numbers, as in the kernel's `syscall` module (which asserts that they agree).
pub const EXIT: u64 = 2;
pub const YIELD: u64 = 3;
pub const GETPID: u64 = 4;
pub const UPTIME: u64 = 5;
pub const EP_CREATE: u64 = 6;
pub const SEND: u64 = 7;
pub const RECV: u64 = 8;
pub const SHM_CREATE: u64 = 9;
pub const SHM_MAP: u64 = 10;
pub const CAP_CLOSE: u64 = 11;
pub const CAP_DERIVE: u64 = 12;
pub const SLEEP: u64 = 15;
pub const KILL: u64 = 16;
pub const PS: u64 = 17;
pub const SANDBOX_INFO: u64 = 21;
pub const STREAM_READ: u64 = 23;
pub const STREAM_WRITE: u64 = 24;
pub const SHM_UNMAP: u64 = 27;
pub const CLOCK: u64 = 51;
pub const RECV_REPLY: u64 = 32;
pub const FILTER: u64 = 33;
pub const SPAWN_IMAGE: u64 = 35;
pub const CONNECT: u64 = 41;

/// How many call numbers a filter covers. Numbers from here up name no system call.
pub const LIMIT: u64 = 64;

const fn mask(calls: &[u64]) -> u64 {
    let (mut m, mut i) = (0, 0);
    while i < calls.len() {
        m |= 1 << calls[i];
        i += 1;
    }
    m
}

/// Calls no filter takes away: a process must be able to end, and narrowing is always safe.
const ALWAYS: u64 = mask(&[EXIT, FILTER]);

/// May a process with `filter` make system call `n`? Numbers from [LIMIT] up are not filtered: they
/// name no call, and the dispatcher answers them with ENOSYS.
pub const fn allows(filter: u64, n: u64) -> bool {
    n >= LIMIT || (filter | ALWAYS) & (1 << n) != 0
}

/// What every utility needs: its streams and a file-service session (messages and the shared
/// transfer buffer), and the calls its runtime makes.
const UTILITY: u64 = ALWAYS
    | mask(&[
        YIELD,
        GETPID,
        UPTIME,
        EP_CREATE,
        SEND,
        RECV,
        RECV_REPLY,
        SHM_CREATE,
        SHM_MAP,
        SHM_UNMAP,
        CAP_CLOSE,
        CAP_DERIVE,
        SANDBOX_INFO,
        STREAM_READ,
        STREAM_WRITE,
    ]);

/// The filter the utility program `name` is started with.
pub const fn for_utility(name: &str) -> u64 {
    match name.as_bytes() {
        b"ps" => UTILITY | mask(&[PS]),
        b"kill" => UTILITY | mask(&[KILL]),
        b"sleep" => UTILITY | mask(&[SLEEP]),
        b"date" => UTILITY | mask(&[CLOCK]),
        _ => UTILITY,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exiting_and_narrowing_cannot_be_filtered_out() {
        assert!(allows(0, EXIT) && allows(0, FILTER));
        for n in (0..LIMIT).filter(|&n| n != EXIT && n != FILTER) {
            assert!(!allows(0, n));
            assert!(allows(ALL, n));
            assert!(allows(1 << n, n));
        }
    }

    #[test]
    fn numbers_that_name_no_call_reach_the_dispatcher() {
        assert!(allows(0, LIMIT));
        assert!(allows(0, 9999));
        assert!(allows(0, u64::MAX));
    }

    #[test]
    fn a_utility_gets_its_own_call_and_no_other() {
        for (name, own) in [
            ("ps", PS),
            ("kill", KILL),
            ("sleep", SLEEP),
            ("date", CLOCK),
        ] {
            for call in [PS, KILL, SLEEP, CLOCK] {
                assert_eq!(
                    allows(for_utility(name), call),
                    call == own,
                    "{name} {call}"
                );
            }
        }
        for call in [PS, KILL, SLEEP, CLOCK] {
            assert!(!allows(for_utility("cat"), call));
        }
    }

    #[test]
    fn no_utility_starts_programs_opens_sockets_or_touches_the_console() {
        // write, spawn, console read, net info and ping, pipe, console capability, spawn with
        // capabilities, spawn as a user, job kill, spawn from memory, sockets (also sending, which can
        // name a destination), name lookup, block device
        let denied = [
            1,
            13,
            18,
            19,
            20,
            22,
            25,
            26,
            28,
            30,
            31,
            SPAWN_IMAGE,
            40,
            CONNECT,
            42,
            43,
            45,
            48,
            60,
        ];
        for name in ["cat", "ps", "kill", "sleep", "date"] {
            for n in denied {
                assert!(!allows(for_utility(name), n), "{name} {n}");
            }
        }
    }
}
