//! The file-service operations that code which maintains system files is written over (the
//! installer and the login service, see `authd::sysfs`), so that host tests can run that code
//! against the real request handler and cut the power between any two requests.

/// An error number of the file service.
pub type Errno = i32;

/// Every method that changes something makes one change, which a power cut leaves done or not done,
/// except [SystemFs::write_new].
pub trait SystemFs {
    /// The size of what `path` names, or None when there is nothing.
    fn size(&mut self, path: &str) -> Result<Option<u64>, Errno>;
    /// Reads the file `path` whole into `buf` and returns its length, or None when there is nothing.
    /// EINVAL if it does not fit.
    fn read_all(&mut self, path: &str, buf: &mut [u8]) -> Result<Option<usize>, Errno>;
    fn mkdir(&mut self, path: &str) -> Result<(), Errno>;
    fn chmod(&mut self, path: &str, mode: u16) -> Result<(), Errno>;
    fn chown(&mut self, path: &str, uid: u32, gid: u32) -> Result<(), Errno>;
    /// Creates `path`, which must not exist, readable by its owner only, and writes `data` to it.
    /// Several requests: after a cut the file may be there empty.
    fn write_new(&mut self, path: &str, data: &[u8]) -> Result<(), Errno>;
    fn rename(&mut self, from: &str, to: &str) -> Result<(), Errno>;
    fn unlink(&mut self, path: &str) -> Result<(), Errno>;
    /// Makes `data` the whole contents of the existing file `path`.
    fn replace(&mut self, path: &str, data: &[u8]) -> Result<(), Errno>;
    /// The size of the volume in bytes, or None for one that is kept in memory.
    fn volume(&mut self) -> Result<Option<u64>, Errno>;
}
