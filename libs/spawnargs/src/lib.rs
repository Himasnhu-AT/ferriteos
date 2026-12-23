//! Program arguments as the spawn system call passes them: one blob of NUL-terminated strings.
//!
//! `"ls\0-l\0/etc\0"` is three arguments; an empty blob is no arguments; an empty argument is a lone
//! NUL. The blob is copied by the kernel to the top of the new process's stack and its address and
//! length arrive in the first two argument registers of the entry point. Everything is checked
//! strictly, by the encoder, by the kernel (which refuses a blob it would not produce itself) and
//! by the decoder in the new process: nothing is truncated or repaired.
//!
//! The environment travels in the same blob, after the arguments: a string that is exactly
//! [ENV_MARK] ends the arguments, and every string after it is a `NAME=value` entry.
//! `"ls\0-l\0\x01\0HOME=/home\0"` is two arguments and one variable. A blob without the mark has
//! no environment, so every blob that existed before is still valid and means the same.
#![no_std]
#![forbid(unsafe_code)]

/// Most arguments one process can be started with.
pub const MAX_ARGS: usize = 32;
/// Most bytes of the blob, counting every terminating NUL. Room for a utility's working directory,
/// two operands and a redirect, each a path of the longest kind the file service takes.
pub const MAX_BYTES: usize = 24 * 1024;

/// Most environment entries one process can be started with.
pub const MAX_ENV: usize = 64;
/// The string that separates the arguments from the environment in the blob (U+0001). It is not
/// allowed as an argument, so the arguments end at its first appearance without ambiguity.
pub const ENV_MARK: &str = "\u{1}";

/// Largest program file the kernel starts from a caller's memory (and so the largest the shell
/// `run`s from the filesystem). The image and its stack have to fit below the shared-memory window
/// (see `proc::STACK_TOP`); the kernel copies the image before it looks at it.
pub const MAX_IMAGE: usize = 32 * 1024 * 1024;
/// Longest path a program can be started under (the file service's limit).
pub const MAX_PATH: usize = 4096;

/// The name of a process started from a file: its first argument, which must be an absolute path.
///
/// The kernel gives some names a meaning (system programs, utilities, the file service's hold on
/// the disk). Those are names of embedded programs and never contain a `/`, so requiring the
/// leading `/` here is what keeps a program from a file from claiming any of them. Control
/// characters are refused because the name is printed in kernel messages.
pub fn image_name<'a>(args: &Args<'a>) -> Option<&'a str> {
    let name = args.get(0)?;
    let ok = name.starts_with('/') && name.len() <= MAX_PATH && !name.chars().any(char::is_control);
    ok.then_some(name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgsError {
    /// More than [MAX_ARGS] arguments.
    TooMany,
    /// The blob (including terminators) would exceed [MAX_BYTES].
    TooLong,
    /// An argument to encode contains a NUL or is [ENV_MARK], or a decoded argument is not valid
    /// UTF-8.
    BadString,
    /// More than [MAX_ENV] environment entries.
    TooManyEnv,
    /// An environment entry that is not `NAME=value` with a non-empty name, a name that appears
    /// twice, or an environment mark that is not followed by an entry (or comes twice).
    BadEnv,
    /// A non-empty blob that does not end in NUL (an argument cut short).
    Unterminated,
    /// The output buffer is too small.
    NoSpace,
}

/// Writes the arguments into out; returns the blob length.
pub fn encode(args: &[&str], out: &mut [u8]) -> Result<usize, ArgsError> {
    encode_env(args, &[], out)
}

/// Writes the arguments and then the environment (`NAME=value` entries) into out; returns the blob
/// length. Without entries the blob is the one [encode] makes.
pub fn encode_env(args: &[&str], env: &[&str], out: &mut [u8]) -> Result<usize, ArgsError> {
    if args.len() > MAX_ARGS {
        return Err(ArgsError::TooMany);
    }
    if env.len() > MAX_ENV {
        return Err(ArgsError::TooManyEnv);
    }
    let mut n = 0usize;
    let mut put = |s: &str, n: &mut usize| -> Result<(), ArgsError> {
        let end = n
            .checked_add(s.len())
            .and_then(|e| e.checked_add(1))
            .filter(|e| *e <= MAX_BYTES)
            .ok_or(ArgsError::TooLong)?;
        let dst = out.get_mut(*n..end).ok_or(ArgsError::NoSpace)?;
        dst[..s.len()].copy_from_slice(s.as_bytes());
        dst[s.len()] = 0;
        *n = end;
        Ok(())
    };
    for a in args {
        if a.as_bytes().contains(&0) || *a == ENV_MARK {
            return Err(ArgsError::BadString);
        }
        put(a, &mut n)?;
    }
    if !env.is_empty() {
        put(ENV_MARK, &mut n)?;
        for (i, e) in env.iter().enumerate() {
            if e.as_bytes().contains(&0) {
                return Err(ArgsError::BadString);
            }
            let Some(name) = entry_name(e) else {
                return Err(ArgsError::BadEnv);
            };
            if env[..i].iter().any(|p| entry_name(p) == Some(name)) {
                return Err(ArgsError::BadEnv);
            }
            put(e, &mut n)?;
        }
    }
    Ok(n)
}

/// The name of a `NAME=value` entry: not empty, ends at the first `=`.
fn entry_name(entry: &str) -> Option<&str> {
    let (name, _) = entry.split_once('=')?;
    (!name.is_empty()).then_some(name)
}

/// A validated blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Args<'a> {
    /// The argument strings.
    blob: &'a [u8],
    count: usize,
    /// The environment entries, after the mark.
    env: &'a [u8],
    env_count: usize,
}

/// Checks a blob completely (length, termination, count, UTF-8, environment) and returns a view of it.
pub fn parse(blob: &[u8]) -> Result<Args<'_>, ArgsError> {
    if blob.len() > MAX_BYTES {
        return Err(ArgsError::TooLong);
    }
    if blob.last().is_some_and(|b| *b != 0) {
        return Err(ArgsError::Unterminated);
    }
    let mut count = 0;
    let mut rest = blob;
    let mut args_len = None;
    while !rest.is_empty() {
        let end = rest
            .iter()
            .position(|b| *b == 0)
            .ok_or(ArgsError::Unterminated)?;
        let s = core::str::from_utf8(&rest[..end]).map_err(|_| ArgsError::BadString)?;
        if s == ENV_MARK {
            args_len = Some(blob.len() - rest.len());
            rest = &rest[end + 1..];
            break;
        }
        count += 1;
        if count > MAX_ARGS {
            return Err(ArgsError::TooMany);
        }
        rest = &rest[end + 1..];
    }
    let Some(args_len) = args_len else {
        return Ok(Args {
            blob,
            count,
            env: &[],
            env_count: 0,
        });
    };
    // the environment: at least one entry, each `NAME=value`, no name twice, no second mark
    let env = rest;
    let mut env_count = 0;
    while !rest.is_empty() {
        let end = rest
            .iter()
            .position(|b| *b == 0)
            .ok_or(ArgsError::Unterminated)?;
        let s = core::str::from_utf8(&rest[..end]).map_err(|_| ArgsError::BadString)?;
        let name = entry_name(s).ok_or(ArgsError::BadEnv)?;
        let seen = Args {
            blob: &[],
            count: 0,
            env: &env[..env.len() - rest.len()],
            env_count,
        };
        if seen.env_get(name).is_some() {
            return Err(ArgsError::BadEnv);
        }
        env_count += 1;
        if env_count > MAX_ENV {
            return Err(ArgsError::TooManyEnv);
        }
        rest = &rest[end + 1..];
    }
    if env_count == 0 {
        return Err(ArgsError::BadEnv);
    }
    Ok(Args {
        blob: &blob[..args_len],
        count,
        env,
        env_count,
    })
}

impl<'a> Args<'a> {
    /// How many arguments there are (the environment is not among them).
    pub fn len(&self) -> usize {
        self.count
    }
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
    /// The i-th argument.
    pub fn get(&self, i: usize) -> Option<&'a str> {
        self.iter().nth(i)
    }
    pub fn iter(&self) -> ArgsIter<'a> {
        ArgsIter { rest: self.blob }
    }
    /// How many environment entries there are.
    pub fn env_len(&self) -> usize {
        self.env_count
    }
    /// The environment as (name, value) pairs, in the order they were given.
    pub fn env(&self) -> EnvIter<'a> {
        EnvIter {
            inner: ArgsIter { rest: self.env },
        }
    }
    /// The value of the variable `name` (empty when it is set to nothing), None when it is not set.
    pub fn env_get(&self, name: &str) -> Option<&'a str> {
        self.env().find(|(n, _)| *n == name).map(|(_, v)| v)
    }
}

pub struct ArgsIter<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for ArgsIter<'a> {
    type Item = &'a str;
    fn next(&mut self) -> Option<&'a str> {
        if self.rest.is_empty() {
            return None;
        }
        // the blob was validated: every argument ends in NUL and is UTF-8
        let end = self.rest.iter().position(|b| *b == 0)?;
        let s = core::str::from_utf8(&self.rest[..end]).ok()?;
        self.rest = &self.rest[end + 1..];
        Some(s)
    }
}

/// The environment of a process, entry by entry.
pub struct EnvIter<'a> {
    inner: ArgsIter<'a>,
}

impl<'a> Iterator for EnvIter<'a> {
    type Item = (&'a str, &'a str);
    fn next(&mut self) -> Option<(&'a str, &'a str)> {
        // the entries were validated: each has a name and an '='
        self.inner.next()?.split_once('=')
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::{string::String, vec, vec::Vec};

    fn enc(a: &[&str]) -> Vec<u8> {
        let mut b = vec![0u8; MAX_BYTES];
        let n = encode(a, &mut b).unwrap();
        b.truncate(n);
        b
    }

    #[test]
    fn round_trip() {
        let b = enc(&["ls", "-l", "/etc"]);
        assert_eq!(b, b"ls\0-l\0/etc\0");
        let a = parse(&b).unwrap();
        assert_eq!(a.len(), 3);
        assert_eq!(a.iter().collect::<Vec<_>>(), ["ls", "-l", "/etc"]);
        assert_eq!(a.get(1), Some("-l"));
        assert_eq!(a.get(3), None);
    }

    #[test]
    fn no_arguments_is_an_empty_blob() {
        assert!(enc(&[]).is_empty());
        let a = parse(&[]).unwrap();
        assert!(a.is_empty());
        assert_eq!(a.iter().next(), None);
    }

    #[test]
    fn an_empty_argument_is_one_nul() {
        assert_eq!(enc(&[""]), [0]);
        assert_eq!(enc(&["", ""]), [0, 0]);
        let b = enc(&["a", "", "b"]);
        let a = parse(&b).unwrap();
        assert_eq!(a.iter().collect::<Vec<_>>(), ["a", "", "b"]);
    }

    #[test]
    fn limits_are_exact() {
        let sixteen = ["x"; MAX_ARGS];
        assert_eq!(parse(&enc(&sixteen)).unwrap().len(), MAX_ARGS);
        let mut b = vec![0u8; 2 * MAX_BYTES];
        assert_eq!(
            encode(&["x"; MAX_ARGS + 1], &mut b),
            Err(ArgsError::TooMany)
        );
        // MAX_BYTES - 1 characters + NUL fits, one more does not
        let fits: String = "a".repeat(MAX_BYTES - 1);
        assert_eq!(enc(&[fits.as_str()]).len(), MAX_BYTES);
        let over: String = "a".repeat(MAX_BYTES);
        assert_eq!(encode(&[over.as_str()], &mut b), Err(ArgsError::TooLong));
        // two arguments that together overflow by one byte
        let half: String = "a".repeat(MAX_BYTES / 2 - 1);
        assert_eq!(enc(&[half.as_str(), half.as_str()]).len(), MAX_BYTES);
        let big: String = "a".repeat(MAX_BYTES / 2);
        assert_eq!(
            encode(&[half.as_str(), big.as_str()], &mut b),
            Err(ArgsError::TooLong)
        );
    }

    #[test]
    fn encoder_rejects_nul_and_small_buffers() {
        let mut b = [0u8; 8];
        assert_eq!(encode(&["a\0b"], &mut b), Err(ArgsError::BadString));
        assert_eq!(encode(&["abcdefgh"], &mut b), Err(ArgsError::NoSpace));
        assert_eq!(encode(&["abcdefg"], &mut b), Ok(8));
        let mut empty = [0u8; 0];
        assert_eq!(encode(&[], &mut empty), Ok(0));
        assert_eq!(encode(&[""], &mut empty), Err(ArgsError::NoSpace));
    }

    #[test]
    fn decoder_is_strict() {
        assert_eq!(parse(b"abc"), Err(ArgsError::Unterminated));
        assert_eq!(parse(b"a\0b"), Err(ArgsError::Unterminated));
        assert_eq!(parse(&[0xff, 0]), Err(ArgsError::BadString));
        assert_eq!(parse(&[0xc3, 0]), Err(ArgsError::BadString)); // truncated two-byte sequence
        assert_eq!(parse(&[b'a'; MAX_BYTES + 1]), Err(ArgsError::TooLong));
        let mut many = Vec::new();
        for _ in 0..=MAX_ARGS {
            many.extend_from_slice(b"x\0");
        }
        assert_eq!(parse(&many), Err(ArgsError::TooMany));
        // sixteen empty arguments is fine, seventeen is not
        assert!(parse(&[0; MAX_ARGS]).is_ok());
        assert_eq!(parse(&[0; MAX_ARGS + 1]), Err(ArgsError::TooMany));
    }

    #[test]
    fn a_program_from_a_file_is_named_by_an_absolute_path() {
        let name = |a: &[&str]| {
            let b = enc(a);
            image_name(&parse(&b).unwrap()).map(String::from)
        };
        assert_eq!(name(&["/bin/x", "-v"]).as_deref(), Some("/bin/x"));
        // no name an embedded program could have
        for n in [
            "vfsd",
            "authd",
            "ls",
            "kill-race",
            "bin/x",
            "./vfsd",
            "",
            " /x",
        ] {
            assert_eq!(name(&[n]), None, "{n:?}");
        }
        assert_eq!(name(&[]), None);
        for n in [
            "/a\nselftest: OK",
            "/a\rb",
            "/a\x1b[2J",
            "/a\x7f",
            "/a\u{9b}",
        ] {
            assert_eq!(name(&[n]), None, "{n:?}");
        }
        let longest = std::format!("/{}", "a".repeat(MAX_PATH - 1));
        assert_eq!(name(&[longest.as_str()]).as_deref(), Some(longest.as_str()));
        let over = std::format!("/{}", "a".repeat(MAX_PATH));
        assert_eq!(name(&[over.as_str()]), None);
    }

    fn enc_env(a: &[&str], e: &[&str]) -> Vec<u8> {
        let mut b = vec![0u8; MAX_BYTES];
        let n = encode_env(a, e, &mut b).unwrap();
        b.truncate(n);
        b
    }

    #[test]
    fn the_environment_follows_the_arguments() {
        let b = enc_env(&["ls", "-l"], &["HOME=/home", "EMPTY=", "A=b=c"]);
        assert_eq!(b, b"ls\0-l\0\x01\0HOME=/home\0EMPTY=\0A=b=c\0");
        let a = parse(&b).unwrap();
        assert_eq!(a.iter().collect::<Vec<_>>(), ["ls", "-l"]);
        assert_eq!((a.len(), a.env_len()), (2, 3));
        assert_eq!(
            a.env().collect::<Vec<_>>(),
            [("HOME", "/home"), ("EMPTY", ""), ("A", "b=c")]
        );
        assert_eq!(a.env_get("HOME"), Some("/home"));
        assert_eq!(a.env_get("EMPTY"), Some(""));
        assert_eq!(a.env_get("A"), Some("b=c"));
        assert_eq!(a.env_get("NOPE"), None);
        assert_eq!(a.env_get("HOM"), None);
        // no environment: the blob is what it always was
        assert_eq!(enc_env(&["ls"], &[]), enc(&["ls"]));
        let plain_blob = enc(&["ls"]);
        let plain = parse(&plain_blob).unwrap();
        assert_eq!((plain.env_len(), plain.env().next()), (0, None));
        // an environment and no arguments
        let only = enc_env(&[], &["X=1"]);
        let a = parse(&only).unwrap();
        assert!(a.is_empty());
        assert_eq!(a.env_get("X"), Some("1"));
    }

    #[test]
    fn the_environment_is_checked_strictly() {
        let mut b = vec![0u8; 2 * MAX_BYTES];
        // the mark is not an argument
        assert_eq!(encode(&[ENV_MARK], &mut b), Err(ArgsError::BadString));
        assert_eq!(encode(&["a", ENV_MARK], &mut b), Err(ArgsError::BadString));
        // an argument may contain it
        assert!(encode(&["\u{1}x", "x\u{1}"], &mut b).is_ok());
        // entries are NAME=value with a name, once
        for bad in ["NOEQUALS", "=value", "", "A\0=b"] {
            assert!(encode_env(&[], &[bad], &mut b).is_err(), "{bad:?}");
        }
        assert_eq!(
            encode_env(&[], &["A=1", "A=2"], &mut b),
            Err(ArgsError::BadEnv)
        );
        let many: Vec<String> = (0..=MAX_ENV).map(|i| std::format!("V{i}=x")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(encode_env(&[], &many, &mut b), Err(ArgsError::TooManyEnv));
        assert!(encode_env(&[], &many[..MAX_ENV], &mut b).is_ok());
        // the decoder refuses what the encoder would not make
        assert_eq!(parse(b"a\0\x01\0"), Err(ArgsError::BadEnv), "mark alone");
        assert_eq!(parse(b"\x01\0"), Err(ArgsError::BadEnv), "mark alone");
        assert_eq!(parse(b"\x01\0X\0"), Err(ArgsError::BadEnv), "no '='");
        assert_eq!(parse(b"\x01\0=v\0"), Err(ArgsError::BadEnv), "no name");
        assert_eq!(parse(b"\x01\0A=1\0A=2\0"), Err(ArgsError::BadEnv), "twice");
        assert_eq!(
            parse(b"\x01\0A=1\0\x01\0"),
            Err(ArgsError::BadEnv),
            "second mark"
        );
        assert_eq!(parse(b"\x01\0A=1"), Err(ArgsError::Unterminated));
        assert_eq!(parse(b"\x01\0A=\xff\0"), Err(ArgsError::BadString));
        // the limits are shared: one blob, MAX_BYTES
        let big = "v".repeat(MAX_BYTES - 8);
        let entry = std::format!("A={big}");
        assert_eq!(
            encode_env(&["abc"], &[entry.as_str()], &mut b),
            Err(ArgsError::TooLong)
        );
    }

    #[test]
    fn utf8_arguments_survive() {
        let b = enc(&["héllo", "日本"]);
        let a = parse(&b).unwrap();
        assert_eq!(a.get(0), Some("héllo"));
        assert_eq!(a.get(1), Some("日本"));
    }

    #[test]
    fn exhaustive_short_blobs_never_panic_and_round_trip_when_valid() {
        // every blob of up to 3 bytes drawn from {0, 'a', 0xff}
        let alphabet = [0u8, b'a', 0xff];
        let mut blobs: Vec<Vec<u8>> = vec![vec![]];
        for _ in 0..3 {
            let prev = blobs.clone();
            for b in prev {
                for c in alphabet {
                    let mut n = b.clone();
                    n.push(c);
                    blobs.push(n);
                }
            }
        }
        for b in blobs {
            if let Ok(a) = parse(&b) {
                let v: Vec<&str> = a.iter().collect();
                assert_eq!(v.len(), a.len());
                assert_eq!(enc(&v), b);
            }
        }
    }
}
