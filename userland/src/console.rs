//! The text console as the line editor sees it.
use crate::*;
use lineedit::{Console, IoError};

/// Console writes are cut into pieces of this size so one huge write cannot hold the console.
const CHUNK: usize = 1024;

/// A terminal as the line editor sees it: bytes arrive on one stream capability and everything
/// printed goes to another (the desktop Terminal's pipes).
pub struct PipeConsole {
    input: u64,
    output: u64,
}

impl PipeConsole {
    pub fn new(input: u64, output: u64) -> Self {
        PipeConsole { input, output }
    }
}

impl Console for PipeConsole {
    /// One byte at a time: what was typed behind the end of a line is for the program that the line starts.
    fn read(&mut self, buf: &mut [u8], timeout_ms: u64) -> Result<usize, IoError> {
        let one = buf.len().min(1);
        match stream_read(self.input, &mut buf[..one], timeout_ms) {
            n if n > 0 => Ok(n as usize),
            ETIMEDOUT => Err(IoError::Timeout),
            // a signal that the program handles: nothing was read, as if nothing had been typed yet
            errno::EINTR => self.read(buf, timeout_ms),
            // the other end closed: the caller decides what that means (the shell ends)
            0 => Err(IoError::Other(0)),
            n => Err(IoError::Other(n)),
        }
    }
    fn write(&mut self, bytes: &[u8]) {
        for c in bytes.chunks(CHUNK) {
            // the terminal may be gone; the next read reports it
            let _ = stream_write_all(self.output, c);
        }
    }
}

pub struct SysConsole;

impl Console for SysConsole {
    fn read(&mut self, buf: &mut [u8], timeout_ms: u64) -> Result<usize, IoError> {
        match console_read(buf, timeout_ms) {
            n if n > 0 => Ok(n as usize),
            ETIMEDOUT => Err(IoError::Timeout),
            EOVERFLOW => Err(IoError::Lost),
            // zero bytes is not something the kernel returns: refuse to treat it as input or as EOF
            n => Err(IoError::Other(n)),
        }
    }
    fn write(&mut self, bytes: &[u8]) {
        for c in bytes.chunks(CHUNK) {
            crate::write(1, c);
        }
    }
}
