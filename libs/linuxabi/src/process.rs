//! The arguments of clone and wait4, and how a process ended.
use crate::errno::*;

/// Which ids a fork writes where.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ForkIds {
    /// Into the parent's memory, at the third argument.
    pub set_parent: bool,
    /// Into the child's memory, at the fifth argument.
    pub set_child: bool,
    /// The word at the fifth argument is cleared when the child ends.
    pub clear_child: bool,
}

/// Reads the flags of a clone that is a fork: a copy of the process that goes on where it is, and
/// tells its parent by SIGCHLD when it ends. Threads, namespaces and children that borrow their
/// parent's memory are EINVAL.
pub fn fork_flags(flags: u64, stack: u64) -> Result<ForkIds, Errno> {
    const SIGCHLD: u64 = 17;
    const PARENT_SETTID: u64 = 0x10_0000;
    const CHILD_CLEARTID: u64 = 0x20_0000;
    const CHILD_SETTID: u64 = 0x100_0000;
    let ids = PARENT_SETTID | CHILD_CLEARTID | CHILD_SETTID;
    if flags & !ids != SIGCHLD || stack != 0 {
        return Err(EINVAL);
    }
    let has = |f| flags & f != 0;
    Ok(ForkIds {
        set_parent: has(PARENT_SETTID),
        set_child: has(CHILD_SETTID),
        clear_child: has(CHILD_CLEARTID),
    })
}

/// Which child a wait4 is for (None: any), and whether it only looks.
pub fn wait_for(pid: u64, options: u64) -> Result<(Option<u32>, bool), Errno> {
    const WNOHANG: u32 = 1;
    // children that stopped or went on, which none does, and what kind of child
    const KNOWN: u32 = WNOHANG | 2 | 8 | 0xe000_0000;
    let options = options as u32;
    if options & !KNOWN != 0 {
        return Err(EINVAL);
    }
    let child = match pid as i32 {
        // every process is a group of its own, with its children in it until they make their own
        -1 | 0 => None,
        pid if pid > 0 => Some(pid as u32),
        // the children in another group: there are none
        _ => return Err(ECHILD),
    };
    Ok((child, options & WNOHANG != 0))
}

/// The status word for a process that ended itself with this code.
pub fn exited(code: u64) -> u32 {
    (code as u32 & 0xff) << 8
}

/// The status word for a process that a signal ended.
pub fn ended_by(signal: u64) -> u32 {
    signal as u32 & 0x7f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fork_as_the_c_libraries_ask_for_it() {
        assert_eq!(fork_flags(17, 0), Ok(ForkIds::default()));
        let glibc = fork_flags(0x120_0011, 0).unwrap();
        assert!(glibc.set_child && glibc.clear_child && !glibc.set_parent);
        for (flags, stack) in [
            (0, 0),
            (17, 4096),
            (0x4111, 0),
            (0x100, 0),
            (9, 0),
            (1 << 40 | 17, 0),
        ] {
            assert_eq!(fork_flags(flags, stack), Err(EINVAL), "{flags:#x}");
        }
    }

    #[test]
    fn whom_a_wait_is_for() {
        assert_eq!(wait_for(u64::MAX, 0), Ok((None, false)));
        assert_eq!(wait_for(0xffff_ffff, 1), Ok((None, true)));
        assert_eq!(wait_for(0, 0), Ok((None, false)));
        assert_eq!(wait_for(512, 3), Ok((Some(512), true)));
        assert_eq!(wait_for(-7i64 as u64, 0), Err(ECHILD));
        assert_eq!(wait_for(512, 4), Err(EINVAL));
        assert_eq!(exited(42), 42 << 8);
        assert_eq!(exited(0x1ff), 0xff << 8);
        assert_eq!(ended_by(9), 9);
    }
}
