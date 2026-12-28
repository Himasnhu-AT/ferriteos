//! Syscall filters: which system calls a process may make.
//!
//! A filter is a 128-bit mask in which bit n allows call number n. Every process has one, checked in
//! one place before the call is dispatched. In registers a filter is two halves ([halves],
//! [from_halves]); a caller that leaves the upper one zero has closed it. It only ever narrows: a process can intersect its own
//! filter (or the one of its future children) with a mask, a child starts with its parent's, and
//! the programs listed here are started with less. Exiting and narrowing stay allowed, whatever the
//! mask says.

/// The filter that allows everything: what a process starts with unless something narrowed it.
pub const ALL: u128 = u128::MAX;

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
pub const PROCESS_GROUP: u64 = 120;
pub const KILL_GROUP: u64 = 121;
pub const CALL: u64 = 122;
pub const TTY_CONTROL: u64 = 124;

/// How many call numbers a filter covers. Numbers from here up name no system call: the index of
/// [crate::authority::TABLE] has this many places, so an entry for a higher number does not compile.
pub const LIMIT: u64 = u128::BITS as u64;

/// The filter whose calls 0 to 63 are the bits of `low` and 64 to 127 those of `high`.
pub const fn from_halves(low: u64, high: u64) -> u128 {
    (high as u128) << 64 | low as u128
}

/// The two halves of a filter, as [from_halves] takes them: (calls 0 to 63, calls 64 to 127).
pub const fn halves(filter: u128) -> (u64, u64) {
    (filter as u64, (filter >> 64) as u64)
}

const fn mask(calls: &[u64]) -> u128 {
    let (mut m, mut i) = (0, 0);
    while i < calls.len() {
        m |= 1 << calls[i];
        i += 1;
    }
    m
}

/// Calls no filter takes away: a process must be able to end, and narrowing is always safe.
const ALWAYS: u128 = mask(&[EXIT, FILTER]);

/// May a process with `filter` make system call `n`? Numbers from [LIMIT] up name no call (see there).
/// They are refused like any other number the filter does not name; only a process with no filter at
/// all gets as far as the dispatcher, which answers them with ENOSYS.
///
/// [CALL] is [SEND] and then [RECV_REPLY] in one, so a filter that takes one of them away takes it
/// away too, besides its own bit. [KILL_GROUP] is [KILL] for several processes, and goes with it.
pub const fn allows(filter: u128, n: u64) -> bool {
    if n >= LIMIT {
        return filter == ALL;
    }
    if n == CALL && !(allows(filter, SEND) && allows(filter, RECV_REPLY)) {
        return false;
    }
    if n == KILL_GROUP && !allows(filter, KILL) {
        return false;
    }
    (filter | ALWAYS) & (1 << n) != 0
}

/// What every utility needs: its streams and a file-service session (messages and the shared
/// transfer buffer), and the calls its runtime makes.
const UTILITY: u128 = ALWAYS
    | mask(&[
        YIELD,
        GETPID,
        UPTIME,
        EP_CREATE,
        SEND,
        RECV,
        RECV_REPLY,
        CALL,
        SHM_CREATE,
        SHM_MAP,
        SHM_UNMAP,
        CAP_CLOSE,
        CAP_DERIVE,
        SANDBOX_INFO,
        STREAM_READ,
        STREAM_WRITE,
        TTY_CONTROL,
    ]);

/// What a sandboxed application may call: everything that acts on itself, on its children and on the
/// capabilities it holds. Not in it: process groups and sessions, which are for shells and what they
/// start, the console, the process list, the network interface, the disk, starting a process as a user
/// and ending a whole job.
pub const APP: u128 = UTILITY
    | mask(&[
        KILL,
        SLEEP,
        CLOCK,
        SPAWN_IMAGE,
        13,  // SPAWN
        14,  // WAIT
        22,  // PIPE
        26,  // SPAWN_CAPS
        29,  // SHM_MAP_EXACT
        34,  // MMAP
        36,  // MUNMAP
        37,  // MPROTECT
        38,  // THREAD
        39,  // FUTEX
        40,  // SOCKET, which also needs network access, and what is done with one
        41,  // CONNECT
        42,  // BIND
        43,  // LISTEN
        44,  // ACCEPT
        45,  // SOCK_SEND
        46,  // SOCK_RECV
        47,  // SHUTDOWN
        48,  // RESOLVE, which needs network access too
        50,  // GETRANDOM
        52,  // PEER_DEAD
        53,  // FORK
        54,  // EXEC
        55,  // SIGACTION
        56,  // SIGRETURN
        57,  // SIGPROCMASK
        58,  // SIGALTSTACK
        104, // SERVICE, which needs a capability for the registry
    ]);

/// The filter the utility program `name` is started with.
pub const fn for_utility(name: &str) -> u128 {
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
            // the calls that take more than their own bit
            assert_eq!(allows(1 << n, n), n != CALL && n != KILL_GROUP);
        }
    }

    #[test]
    fn the_upper_half_is_filtered_like_the_lower() {
        for n in 64..128 {
            assert!(!allows(0, n) && !allows(u64::MAX.into(), n), "{n}");
            assert!(allows(from_halves(u64::MAX, 1 << (n - 64)), n), "{n}");
            let alone = allows(from_halves(0, 1 << (n - 64)), n);
            assert_eq!(alone, n != CALL && n != KILL_GROUP, "{n}");
            assert!(!allows(!(1 << n), n), "{n}");
            assert!(!allows(from_halves(1 << (n - 64), 0), n), "{n}");
        }
    }

    #[test]
    fn a_request_and_its_answer_need_both_halves_of_the_exchange() {
        let all_three = 1 << SEND | 1 << RECV_REPLY | 1 << CALL;
        assert!(allows(all_three, CALL) && allows(ALL, CALL));
        for one in [SEND, RECV_REPLY, CALL] {
            assert!(!allows(all_three & !(1 << one), CALL), "{one}");
            assert!(!allows(ALL & !(1 << one), CALL), "{one}");
        }
    }

    #[test]
    fn who_may_not_signal_a_process_may_not_signal_a_group() {
        assert!(allows(1 << KILL | 1 << KILL_GROUP, KILL_GROUP));
        for one in [KILL, KILL_GROUP] {
            assert!(!allows(ALL & !(1 << one), KILL_GROUP), "{one}");
        }
    }

    #[test]
    fn an_application_has_no_process_groups() {
        assert!(!allows(APP, PROCESS_GROUP) && !allows(APP, KILL_GROUP));
    }

    #[test]
    fn a_filter_goes_through_its_halves_unchanged() {
        assert_eq!(halves(1 << 3 | 1 << 64), (8, 1));
        assert_eq!(from_halves(8, 1), 1 << 3 | 1 << 64);
        assert_eq!(halves(ALL), (u64::MAX, u64::MAX));
        for n in 0..LIMIT {
            for f in [1 << n, !(1 << n)] {
                let (low, high) = halves(f);
                assert_eq!(from_halves(low, high), f, "{n}");
            }
        }
    }

    #[test]
    fn the_calls_from_64_up_that_a_utility_makes() {
        let two = 1 << (CALL - 64) | 1 << (TTY_CONTROL - 64);
        for name in ["cat", "ps", "kill", "sleep", "date"] {
            assert_eq!(halves(for_utility(name)).1, two, "{name}");
            assert!(allows(for_utility(name), CALL), "{name}");
        }
    }

    #[test]
    fn a_number_that_names_no_call_passes_only_without_a_filter() {
        assert_eq!(LIMIT, 128);
        for n in [LIMIT, 9999, u64::MAX] {
            assert!(allows(ALL, n));
            for filter in [0, APP, UTILITY, ALL & !(1 << PS)] {
                assert!(!allows(filter, n), "{n}");
            }
        }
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
