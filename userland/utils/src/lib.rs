//! The runtime shared by the utility programs (`ls`, `cat`, `grep`, ...): each is a tiny `main`
//! that names itself, and everything else is here and in the host-tested `ush` crate.
//!
//! A utility is started by the shell with its capabilities in a fixed order (see [utilspec]): an
//! optional file-service session, then standard input, standard output (each only if it is a
//! stream), then standard error. It has no ambient console: the kernel refuses it the console write
//! call, so everything it prints goes through those capabilities, and a closed pipe is an error it
//! sees (EPIPE) and reports on standard error.
//!
//! A utility that is started without the header, or with a malformed one, exits with status 2 and
//! no message: it has no stream to report on.
#![no_std]

extern crate alloc;

use alloc::{string::String, vec::Vec};
use fsproto::wire::StatInfo;
use linked_list_allocator::LockedHeap;
use psinfo::{PsEntry, RECORD_SIZE};
use userland::fs::{File, Fs, FsError};
use userland::*;
pub use ush;
use ush::{E, ENOSESSION, Res, Streams, Sys};
use utilspec::{In, Out, Stage};

/// Heap of every utility (the biggest consumers are the 4 KiB read chunks and `tail`'s window).
const HEAP_SIZE: usize = 256 * 1024;
/// Most processes `ps` can show.
const PS_MAX: usize = 64;

#[global_allocator]
static ALLOC: LockedHeap = LockedHeap::empty();

#[unsafe(link_section = ".bss.heap")]
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

/// Defines the entry point of the utility program called `$name`.
#[macro_export]
macro_rules! util {
    ($name:literal) => {
        #[unsafe(no_mangle)]
        #[unsafe(link_section = ".text._start")]
        pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
            const ID: usize = match $crate::ush::id_of($name) {
                Some(id) => id,
                None => panic!("not a utility"),
            };
            $crate::main::<ID>($name, ptr, len)
        }
    };
}

fn code(e: FsError) -> E {
    e.0
}

fn status(r: i64) -> Res<u64> {
    if r < 0 { Err(r as E) } else { Ok(r as u64) }
}

struct UserSys<'a> {
    fs: Option<&'a Fs>,
}

impl<'a> UserSys<'a> {
    fn fs(&self) -> Res<&'a Fs> {
        self.fs.ok_or(ENOSESSION)
    }
}

impl<'a> Sys for UserSys<'a> {
    type File = File<'a>;
    fn open(&mut self, path: &str, flags: u32) -> Res<File<'a>> {
        self.fs()?.open(path, flags).map_err(code)
    }
    fn read(&mut self, f: &File<'a>, off: u64, buf: &mut [u8]) -> Res<usize> {
        f.read(off, buf).map_err(code)
    }
    fn write(&mut self, f: &File<'a>, off: u64, data: &[u8]) -> Res<usize> {
        f.write(off, data).map_err(code)
    }
    fn rewrite(&mut self, f: &File<'a>, data: &[u8]) -> Res<()> {
        f.replace(data).map_err(code)
    }
    fn close(&mut self, f: File<'a>) -> Res<()> {
        f.close().map_err(code)
    }
    fn stat(&mut self, path: &str) -> Res<StatInfo> {
        self.fs()?.stat(path).map_err(code)
    }
    fn touch(&mut self, path: &str) -> Res<()> {
        self.fs()?.touch(path).map_err(code)
    }
    fn lstat(&mut self, path: &str) -> Res<StatInfo> {
        self.fs()?.lstat(path).map_err(code)
    }
    fn symlink(&mut self, target: &str, path: &str) -> Res<()> {
        self.fs()?.symlink(target, path).map_err(code)
    }
    fn link(&mut self, from: &str, to: &str) -> Res<()> {
        self.fs()?.link(from, to).map_err(code)
    }
    fn readlink(&mut self, path: &str) -> Res<String> {
        let t = self.fs()?.readlink(path).map_err(code)?;
        Ok(String::from(t.as_str()))
    }
    fn read_dir(&mut self, path: &str, index: u32) -> Res<Option<String>> {
        Ok(self
            .fs()?
            .read_dir(path, index)
            .map_err(code)?
            .map(|n| String::from(n.as_str())))
    }
    fn mkdir(&mut self, path: &str) -> Res<()> {
        self.fs()?.mkdir(path).map_err(code)
    }
    fn unlink(&mut self, path: &str) -> Res<()> {
        self.fs()?.unlink(path).map_err(code)
    }
    fn rmdir(&mut self, path: &str) -> Res<()> {
        self.fs()?.rmdir(path).map_err(code)
    }
    fn rename(&mut self, from: &str, to: &str) -> Res<()> {
        self.fs()?.rename(from, to).map_err(code)
    }
    fn replace_from(&mut self, from: &str, to: &str) -> Res<()> {
        self.fs()?.replace_from(from, to).map_err(code)
    }
    fn chmod(&mut self, path: &str, mode: u16) -> Res<()> {
        self.fs()?.chmod(path, mode).map_err(code)
    }
    fn owner(&mut self, path: &str) -> Res<(u32, u32)> {
        self.fs()?.owner(path).map_err(code)
    }
    fn chown(&mut self, path: &str, uid: u32, gid: u32) -> Res<()> {
        self.fs()?.chown(path, Some(uid), Some(gid)).map_err(code)
    }
    fn statfs(&mut self) -> Res<Option<(fsproto::wire::FsStat, bool)>> {
        self.fs()?.statfs().map_err(code)
    }
    fn kill(&mut self, pid: u64) -> Res<()> {
        status(userland::kill(i64::try_from(pid).map_err(|_| ush::EFAULT)?)).map(|_| ())
    }
    fn ps(&mut self) -> Res<Vec<PsEntry>> {
        let mut buf = alloc::vec![0u8; PS_MAX * RECORD_SIZE];
        let n = status(userland::ps(&mut buf))? as usize;
        let mut out = Vec::new();
        for rec in buf.chunks_exact(RECORD_SIZE).take(n) {
            // a record the kernel should never produce is an error, not something to skip
            out.push(PsEntry::decode(rec).map_err(|_| fsproto::wire::EPROTO)?);
        }
        Ok(out)
    }
    fn uptime_ms(&mut self) -> u64 {
        uptime_ms()
    }
    fn unix_time(&mut self) -> u64 {
        clock_secs()
    }
    fn sleep_ms(&mut self, ms: u64) -> Res<()> {
        status(syscall(SYS_SLEEP, ms, 0, 0)).map(|_| ())
    }
}

/// Standard streams as capabilities.
struct CapStreams {
    stdin: Option<u64>,
    stdout: Option<u64>,
    stderr: u64,
}

impl Streams for CapStreams {
    fn read_in(&mut self, buf: &mut [u8]) -> Res<usize> {
        // Stdio only asks when the header said standard input is a stream
        let Some(h) = self.stdin else {
            return Err(fsproto::wire::EBADF);
        };
        let n = stream_read(h, buf, FOREVER);
        if n < 0 { Err(n as E) } else { Ok(n as usize) }
    }
    fn write_out(&mut self, data: &[u8]) -> Res<()> {
        let Some(h) = self.stdout else {
            return Err(fsproto::wire::EBADF);
        };
        stream_write_all(h, data).map_err(|e| e as E)
    }
    fn write_err(&mut self, data: &[u8]) {
        // nowhere else to report a failure of standard error
        let _ = stream_write_all(self.stderr, data);
    }
}

/// Runs the utility `name` with the arguments the kernel passed (pointer and length of the block).
pub fn main<const ID: usize>(name: &'static str, ptr: usize, len: usize) -> ! {
    // SAFETY: HEAP is a private static handed to the allocator exactly once, before any allocation.
    unsafe { ALLOC.lock().init((&raw mut HEAP).cast::<u8>(), HEAP_SIZE) };
    let Ok(args) = userland::args(ptr, len) else {
        exit(2)
    };
    let all: Vec<&str> = args.iter().collect();
    let Ok((stage, user)) = Stage::decode(&all) else {
        exit(2)
    };
    let user: Vec<String> = user.into_iter().map(String::from).collect();
    // capability layout: [session] [stdin] [stdout] stderr
    let mut next = 0u64;
    let mut take = |present: bool| {
        present.then(|| {
            next += 1;
            next - 1
        })
    };
    let fs_h = take(stage.fs);
    let stdin = take(stage.stdin == In::Cap);
    let stdout = take(stage.stdout == Out::Cap);
    let stderr = take(true).unwrap_or(0);
    set_error_stream(stderr);
    let mut streams = CapStreams {
        stdin,
        stdout,
        stderr,
    };
    let fs = match fs_h.map(Fs::connect).transpose() {
        Ok(f) => f,
        Err(e) => {
            let msg = alloc::format!(
                "{name}: cannot attach to the file service: {}\n",
                ush::errmsg(e.0)
            );
            streams.write_err(msg.as_bytes());
            exit(1)
        }
    };
    let mut sys = UserSys { fs: fs.as_ref() };
    let st = ush::run_util_id::<_, ID>(&mut sys, &mut streams, &stage, name, &user);
    exit(st as u64)
}
