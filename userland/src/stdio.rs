//! The standard streams of a program that a shell starts with `run`: its handles 0, 1 and 2, each a
//! terminal or a pipe. A program that is meant for people calls [attach] first.
use crate::{R_RECV, R_SEND, cap_close, pipe, set_error_stream, set_output, stream_write};

pub const STDIN: u64 = 0;
pub const STDOUT: u64 = 1;
pub const STDERR: u64 = 2;

/// Makes [crate::print] and what is built on it print to standard output, and a panic to standard
/// error. True if this program was given streams; else it was not started by a shell, and prints to
/// the console, if it holds that.
pub fn attach() -> bool {
    // a write of nothing is refused if the handle is no stream or may not be written to
    let given = [STDOUT, STDERR]
        .iter()
        .all(|&h| stream_write(h, b"", 0) == 0);
    if given {
        set_output(STDOUT);
        set_error_stream(STDERR);
    }
    given
}

/// The handles of a program that is started with these streams; `None` for the input: it is empty.
/// Calls `start` with what the program gets, as [crate::spawn_caps] takes it.
pub fn start_with(
    stdin: Option<u64>,
    stdout: u64,
    stderr: u64,
    start: impl FnOnce(&[(u64, u64)]) -> i64,
) -> i64 {
    // The program can pass its streams on. Who reads a terminal can change it, as an editor does; who
    // only prints on it cannot switch the echo on while another program reads a password.
    let out = R_SEND | crate::R_GRANT;
    let run = |input| {
        start(&[
            (input, R_RECV | crate::R_GRANT | crate::R_CONTROL),
            (stdout, out),
            (stderr, out),
        ])
    };
    if let Some(h) = stdin {
        return run(h);
    }
    // a pipe that nobody writes to
    match pipe() {
        Ok((r, w)) => {
            cap_close(w);
            let pid = run(r);
            cap_close(r);
            pid
        }
        Err(e) => e,
    }
}
