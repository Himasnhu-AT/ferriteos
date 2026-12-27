//! How the shell starts a utility program and what it passes: the list of utility programs, and the
//! stage header that travels in the first arguments of the spawn call.
//!
//! A utility is started as `NAME stage1 CWD FS IN OUT ERR ARG...`:
//! - `stage1` marks the header; `stage1:COMMAND` is an `echo` that prints the output of the shell's
//!   built-in COMMAND (lower-case letters), whose name its messages bear;
//! - CWD is the shell's working directory (absolute), the base for relative operands;
//! - FS is `fs` when the shell delegated a file-service session as capability 0, else `nofs`;
//! - IN is `in:cap` (a stream capability), `in:null` (empty input, end of file at once) or
//!   `in:file:PATH` (the utility opens the file itself through its session);
//! - OUT is `out:cap`, `out:file:PATH` (truncate) or `out:append:PATH`;
//! - ERR is `err:cap` (the standard-error capability), `err:file:PATH`, `err:append:PATH` or
//!   `err:out` (standard error follows wherever standard output went: `2>&1`).
//!
//! The capabilities that follow the file-service capability are, in order: standard input (if IN is
//! `in:cap`), standard output (if OUT is `out:cap`), standard error (always; it is the target of
//! `err:cap` and is unused for the other ERR values). A utility that finds
//! anything else than this exact layout refuses to run: nothing is guessed.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::{string::String, vec::Vec};

/// The utility programs, one EL0 binary each. The kernel confines them (no ambient console, they
/// act only through the capabilities they were given) and lets them act on the processes of the
/// shell that started them.
pub const UTILITIES: &[&str] = &[
    "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "touch", "echo", "wc", "head", "tail", "grep",
    "ps", "kill", "pwd", "stat", "sleep", "uptime", "true", "false", "ln", "readlink", "cksum",
    "df", "date",
];

pub fn is_utility(name: &str) -> bool {
    UTILITIES.contains(&name)
}

/// Marks the stage header.
pub const MARKER: &str = "stage1";
/// Arguments before the user's own: marker, cwd, fs, in, out, err.
pub const HEADER_ARGS: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum In {
    Cap,
    Null,
    File(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    Cap,
    File { path: String, append: bool },
}

/// Where a utility's standard error goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrOut {
    /// The standard-error capability (the console).
    Cap,
    /// A file the utility opens itself through its session.
    File { path: String, append: bool },
    /// Wherever standard output goes (`2>&1`).
    ToOut,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage {
    /// The command whose output the utility prints, if it is not its own: a built-in of the shell. Its
    /// messages bear that name.
    pub stands_for: Option<String>,
    pub cwd: String,
    pub fs: bool,
    pub stdin: In,
    pub stdout: Out,
    pub stderr: ErrOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    /// Fewer than [HEADER_ARGS] arguments or the marker is wrong: not started by a shell.
    NotAStage,
    BadCwd,
    BadFs,
    BadIn,
    BadOut,
    BadErr,
    /// A file redirect needs a file-service session.
    FileWithoutSession,
}

impl HeaderError {
    pub fn text(self) -> &'static str {
        match self {
            HeaderError::NotAStage => "not started by the shell (no stage header)",
            HeaderError::BadCwd => "bad working directory in the stage header",
            HeaderError::BadFs => "bad session field in the stage header",
            HeaderError::BadIn => "bad input field in the stage header",
            HeaderError::BadOut => "bad output field in the stage header",
            HeaderError::BadErr => "bad error-output field in the stage header",
            HeaderError::FileWithoutSession => "a file redirect without a file-service session",
        }
    }
}

impl Stage {
    /// The arguments to spawn with: header, then the utility's own arguments.
    pub fn encode(&self, user_args: &[String]) -> Vec<String> {
        let mut v = Vec::with_capacity(HEADER_ARGS + user_args.len());
        v.push(match &self.stands_for {
            None => String::from(MARKER),
            Some(name) => alloc::format!("{MARKER}:{name}"),
        });
        v.push(self.cwd.clone());
        v.push(String::from(if self.fs { "fs" } else { "nofs" }));
        v.push(match &self.stdin {
            In::Cap => String::from("in:cap"),
            In::Null => String::from("in:null"),
            In::File(p) => alloc::format!("in:file:{p}"),
        });
        v.push(match &self.stdout {
            Out::Cap => String::from("out:cap"),
            Out::File {
                path,
                append: false,
            } => alloc::format!("out:file:{path}"),
            Out::File { path, append: true } => alloc::format!("out:append:{path}"),
        });
        v.push(match &self.stderr {
            ErrOut::Cap => String::from("err:cap"),
            ErrOut::ToOut => String::from("err:out"),
            ErrOut::File {
                path,
                append: false,
            } => alloc::format!("err:file:{path}"),
            ErrOut::File { path, append: true } => alloc::format!("err:append:{path}"),
        });
        v.extend(user_args.iter().cloned());
        v
    }

    /// Strict inverse of [Stage::encode]: the header and the user's arguments.
    pub fn decode<'a>(args: &[&'a str]) -> Result<(Stage, Vec<&'a str>), HeaderError> {
        let marker = args.first().and_then(|a| a.strip_prefix(MARKER));
        let stands_for = match marker.map(|m| (m, m.strip_prefix(':'))) {
            _ if args.len() < HEADER_ARGS => return Err(HeaderError::NotAStage),
            Some(("", _)) => None,
            Some((_, Some(name)))
                if !name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase()) =>
            {
                Some(String::from(name))
            }
            _ => return Err(HeaderError::NotAStage),
        };
        if !args[1].starts_with('/') {
            return Err(HeaderError::BadCwd);
        }
        let fs = match args[2] {
            "fs" => true,
            "nofs" => false,
            _ => return Err(HeaderError::BadFs),
        };
        let abs = |p: &str| p.starts_with('/');
        let stdin = match args[3] {
            "in:cap" => In::Cap,
            "in:null" => In::Null,
            s => match s.strip_prefix("in:file:") {
                Some(p) if abs(p) => In::File(String::from(p)),
                _ => return Err(HeaderError::BadIn),
            },
        };
        let stdout = match args[4] {
            "out:cap" => Out::Cap,
            s => {
                if let Some(p) = s.strip_prefix("out:file:").filter(|p| abs(p)) {
                    Out::File {
                        path: String::from(p),
                        append: false,
                    }
                } else if let Some(p) = s.strip_prefix("out:append:").filter(|p| abs(p)) {
                    Out::File {
                        path: String::from(p),
                        append: true,
                    }
                } else {
                    return Err(HeaderError::BadOut);
                }
            }
        };
        let stderr = match args[5] {
            "err:cap" => ErrOut::Cap,
            "err:out" => ErrOut::ToOut,
            s => {
                if let Some(p) = s.strip_prefix("err:file:").filter(|p| abs(p)) {
                    ErrOut::File {
                        path: String::from(p),
                        append: false,
                    }
                } else if let Some(p) = s.strip_prefix("err:append:").filter(|p| abs(p)) {
                    ErrOut::File {
                        path: String::from(p),
                        append: true,
                    }
                } else {
                    return Err(HeaderError::BadErr);
                }
            }
        };
        if !fs
            && (matches!(stdin, In::File(_))
                || matches!(stdout, Out::File { .. })
                || matches!(stderr, ErrOut::File { .. }))
        {
            return Err(HeaderError::FileWithoutSession);
        }
        Ok((
            Stage {
                stands_for,
                cwd: String::from(args[1]),
                fs,
                stdin,
                stdout,
                stderr,
            },
            args[HEADER_ARGS..].to_vec(),
        ))
    }

    /// Number of stream capabilities that follow the (optional) session capability.
    pub fn cap_count(&self) -> usize {
        usize::from(self.fs)
            + usize::from(self.stdin == In::Cap)
            + usize::from(self.stdout == Out::Cap)
            + 1
    }
}

/// Whether the shell must delegate a file-service session to this utility: it names files, or it
/// is given operands that may. Utilities that only filter standard input or report on the system
/// do not get one (sessions are scarce). `grep` takes its pattern as the first operand; `head` and
/// `tail` take a number after `-n`; a spare session is harmless, a missing one is an error, so
/// these rules err on the side of delegating.
pub fn needs_fs(name: &str, args: &[String]) -> bool {
    let operands = args
        .iter()
        .filter(|a| !(a.starts_with('-') && a.len() > 1))
        .count();
    match name {
        "ls" | "cp" | "mv" | "rm" | "mkdir" | "rmdir" | "touch" | "stat" | "ln" | "readlink"
        | "df" => true,
        "cat" | "wc" | "head" | "tail" | "cksum" => operands > 0,
        "grep" => operands > 1,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| String::from(*x)).collect()
    }

    fn stage(fs: bool, stdin: In, stdout: Out) -> Stage {
        Stage {
            stands_for: None,
            cwd: "/home/user".into(),
            fs,
            stdin,
            stdout,
            stderr: ErrOut::Cap,
        }
    }

    fn roundtrip(st: &Stage, user: &[&str]) {
        let enc = st.encode(&s(user));
        let refs: Vec<&str> = enc.iter().map(String::as_str).collect();
        let (back, rest) = Stage::decode(&refs).unwrap();
        assert_eq!(&back, st);
        assert_eq!(rest, user);
    }

    #[test]
    fn header_roundtrips() {
        roundtrip(&stage(false, In::Cap, Out::Cap), &["a", "", "-n"]);
        roundtrip(&stage(true, In::Null, Out::Cap), &[]);
        roundtrip(
            &stage(
                true,
                In::File("/a b/c".into()),
                Out::File {
                    path: "/o".into(),
                    append: true,
                },
            ),
            &["x"],
        );
        roundtrip(
            &stage(
                true,
                In::Cap,
                Out::File {
                    path: "/o".into(),
                    append: false,
                },
            ),
            &[],
        );
        let mut st = stage(false, In::Cap, Out::Cap);
        st.stands_for = Some("help".into());
        roundtrip(&st, &["-n", "x"]);
        for err in [
            ErrOut::ToOut,
            ErrOut::File {
                path: "/e r".into(),
                append: false,
            },
            ErrOut::File {
                path: "/e".into(),
                append: true,
            },
        ] {
            let mut st = stage(true, In::Cap, Out::Cap);
            st.stderr = err;
            roundtrip(&st, &["x"]);
        }
    }

    #[test]
    fn hostile_error_fields_are_refused() {
        let bad = |e: &str, want: HeaderError| {
            assert_eq!(
                Stage::decode(&["stage1", "/", "fs", "in:cap", "out:cap", e]).unwrap_err(),
                want
            )
        };
        for e in [
            "",
            "err:",
            "err:file:",
            "err:file:rel",
            "err:append:rel",
            "err:cap ",
            "stderr",
            "err:out:x",
        ] {
            bad(e, HeaderError::BadErr);
        }
        assert_eq!(
            Stage::decode(&["stage1", "/", "nofs", "in:cap", "out:cap", "err:file:/x"])
                .unwrap_err(),
            HeaderError::FileWithoutSession
        );
    }

    #[test]
    fn hostile_headers_are_refused() {
        let bad = |v: &[&str], e: HeaderError| assert_eq!(Stage::decode(v).unwrap_err(), e);
        bad(&[], HeaderError::NotAStage);
        bad(&["-l"], HeaderError::NotAStage);
        bad(
            &["x", "/", "fs", "in:cap", "out:cap", "err:cap"],
            HeaderError::NotAStage,
        );
        for marker in [
            "",
            "stage",
            "stage12",
            "stage1:",
            "stage1:a b",
            "stage1:/x",
            "stage1:A",
        ] {
            bad(
                &[marker, "/", "fs", "in:cap", "out:cap", "err:cap"],
                HeaderError::NotAStage,
            );
        }
        bad(
            &["stage1", "rel", "fs", "in:cap", "out:cap", "err:cap"],
            HeaderError::BadCwd,
        );
        bad(
            &["stage1", "/", "yes", "in:cap", "out:cap", "err:cap"],
            HeaderError::BadFs,
        );
        bad(
            &["stage1", "/", "fs", "in:", "out:cap", "err:cap"],
            HeaderError::BadIn,
        );
        bad(
            &["stage1", "/", "fs", "in:file:rel", "out:cap", "err:cap"],
            HeaderError::BadIn,
        );
        bad(
            &["stage1", "/", "fs", "in:cap", "out:file:", "err:cap"],
            HeaderError::BadOut,
        );
        bad(
            &["stage1", "/", "fs", "in:cap", "out:append:x", "err:cap"],
            HeaderError::BadOut,
        );
        bad(
            &["stage1", "/", "fs", "in:cap", "stdout", "err:cap"],
            HeaderError::BadOut,
        );
        bad(
            &["stage1", "/", "nofs", "in:file:/x", "out:cap", "err:cap"],
            HeaderError::FileWithoutSession,
        );
        bad(
            &["stage1", "/", "nofs", "in:cap", "out:file:/x", "err:cap"],
            HeaderError::FileWithoutSession,
        );
    }

    #[test]
    fn capability_layout() {
        assert_eq!(stage(false, In::Cap, Out::Cap).cap_count(), 3);
        assert_eq!(stage(true, In::Cap, Out::Cap).cap_count(), 4);
        assert_eq!(stage(true, In::Null, Out::Cap).cap_count(), 3);
        let f = Out::File {
            path: "/o".into(),
            append: false,
        };
        assert_eq!(stage(true, In::Null, f).cap_count(), 2);
    }

    #[test]
    fn session_rules() {
        assert!(needs_fs("ls", &[]));
        assert!(needs_fs("mkdir", &s(&["-p", "x"])));
        assert!(!needs_fs("cat", &[]));
        // "-" counts as an operand: a spare session, not an error
        assert!(needs_fs("cat", &s(&["-"])));
        assert!(needs_fs("cat", &s(&["f"])));
        assert!(!needs_fs("wc", &s(&["-l"])));
        assert!(needs_fs("head", &s(&["-n", "3"])));
        assert!(!needs_fs("grep", &s(&["-v", "pat"])));
        assert!(needs_fs("grep", &s(&["pat", "file"])));
        assert!(!needs_fs("echo", &s(&["a", "b"])));
        assert!(!needs_fs("ps", &[]));
        assert!(!needs_fs("kill", &s(&["5"])));
        assert!(!needs_fs("sleep", &s(&["5"])));
    }

    #[test]
    fn every_utility_is_listed_once_and_named_plainly() {
        for (i, a) in UTILITIES.iter().enumerate() {
            assert!(a.bytes().all(|b| b.is_ascii_lowercase()), "{a}");
            assert!(!UTILITIES[i + 1..].contains(a), "{a} twice");
        }
        assert!(is_utility("ls") && !is_utility("sh") && !is_utility("lsx"));
    }
}
