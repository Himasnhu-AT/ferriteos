//! Error numbers.

/// A Linux error number. A call that fails returns it negated.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Errno(u16);

impl Errno {
    /// What the call leaves in x0.
    pub const fn ret(self) -> u64 {
        (self.0 as u64).wrapping_neg()
    }

    /// The error in the return value of one of Ferrite's own calls, which uses the same numbers.
    /// None if the value is not an error.
    pub const fn of_ret(ret: u64) -> Option<Errno> {
        let n = ret.wrapping_neg();
        if n >= 1 && n <= 4095 {
            Some(Errno(n as u16))
        } else {
            None
        }
    }
}

pub const EPERM: Errno = Errno(1);
pub const ENOENT: Errno = Errno(2);
pub const ESRCH: Errno = Errno(3);
pub const EINTR: Errno = Errno(4);
pub const EIO: Errno = Errno(5);
pub const ENXIO: Errno = Errno(6);
pub const E2BIG: Errno = Errno(7);
pub const EBADF: Errno = Errno(9);
pub const ECHILD: Errno = Errno(10);
pub const EAGAIN: Errno = Errno(11);
pub const ENOMEM: Errno = Errno(12);
pub const EACCES: Errno = Errno(13);
pub const EFAULT: Errno = Errno(14);
pub const EEXIST: Errno = Errno(17);
pub const EXDEV: Errno = Errno(18);
pub const ENODEV: Errno = Errno(19);
pub const ENOTDIR: Errno = Errno(20);
pub const EISDIR: Errno = Errno(21);
pub const EINVAL: Errno = Errno(22);
pub const EMFILE: Errno = Errno(24);
pub const ENOTTY: Errno = Errno(25);
pub const ENOSPC: Errno = Errno(28);
pub const ESPIPE: Errno = Errno(29);
pub const EROFS: Errno = Errno(30);
pub const ERANGE: Errno = Errno(34);
pub const EDEADLK: Errno = Errno(35);
pub const ENAMETOOLONG: Errno = Errno(36);
pub const ENOSYS: Errno = Errno(38);
pub const ELOOP: Errno = Errno(40);
pub const EOVERFLOW: Errno = Errno(75);
/// A name that is not text.
pub const EILSEQ: Errno = Errno(84);
pub const EOPNOTSUPP: Errno = Errno(95);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_error_is_the_negated_number_and_back() {
        assert_eq!(EPERM.ret(), u64::MAX);
        assert_eq!(ENOSYS.ret() as i64, -38);
        assert_eq!(Errno::of_ret((-12i64) as u64), Some(ENOMEM));
        assert_eq!(Errno::of_ret(0), None);
        assert_eq!(Errno::of_ret(5), None);
        // the last page of addresses is where errors live, and nothing below it
        assert_eq!(Errno::of_ret((-4095i64) as u64), Some(Errno(4095)));
        assert_eq!(Errno::of_ret((-4096i64) as u64), None);
    }
}
