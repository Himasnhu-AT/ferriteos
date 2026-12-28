//! Becomes the program of a unit. The service manager starts this as the unit's account, at the head of a
//! job of its own, and here everything is given up that the unit is not to have: the limits of the job are
//! lowered and most system calls closed, before the first byte of the unit's program is looked at. The
//! program is read with the account's own rights.
//!
//! Handle 0 is a file-service session of the account, handle 1 the way to tell the service manager that the
//! unit is ready; the program keeps both. Arguments: the pages and the processes the job may have, the path
//! of the program, and its arguments. If the program cannot be run, the reason goes to the service manager.
#![no_std]
#![no_main]

use fsproto::wire::{O_READ, status_msg};
use units::wire::{MAX_WHY, Told};
use userland::fs::{Fs, FsError};
use userland::*;

/// The library with the messages of the service manager can allocate, so there must be an allocator. What
/// is used of it here does not, and this one has no memory to give.
#[global_allocator]
static NO_HEAP: linked_list_allocator::LockedHeap = linked_list_allocator::LockedHeap::empty();

const FILES: u64 = 0;
const MANAGER: u64 = 1;

fn fail(why: &str) -> ! {
    let mut m = [0u8; units::wire::MAX_MSG];
    if let Ok(n) = (Told::NotRun { why }).encode(&mut m) {
        send_timeout(MANAGER, &m[..n], NO_CAP, 5000);
    }
    exit(127)
}

fn cannot(what: &str, e: i32) -> ! {
    let mut line = [0u8; MAX_WHY];
    let mut n = 0;
    for s in [what, ": ", status_msg(e)] {
        let k = s.len().min(MAX_WHY - n);
        line[n..n + k].copy_from_slice(&s.as_bytes()[..k]);
        n += k;
    }
    fail(core::str::from_utf8(&line[..n]).unwrap_or(what))
}

/// The program's bytes, in memory of their own.
fn read(path: &str) -> &'static [u8] {
    let fs = Fs::connect(FILES).unwrap_or_else(|FsError(e)| cannot("no file service", e));
    let file = fs
        .open(path, O_READ)
        .unwrap_or_else(|FsError(e)| cannot("cannot open the program", e));
    let st = file
        .stat()
        .unwrap_or_else(|FsError(e)| cannot("cannot look at the program", e));
    let (uid, gid) = fs
        .owner(path)
        .unwrap_or_else(|FsError(e)| cannot("cannot look at the program", e));
    let meta = perm::Meta {
        uid,
        gid,
        mode: st.mode,
        is_dir: false,
    };
    // as the shell decides it for whoever types the program's name
    let runs = fs.whoami().is_ok_and(|(me, group)| {
        perm::Cred::new(me, group, &[])
            .is_ok_and(|cred| perm::check(&cred, &meta, perm::Access::X).is_ok())
    });
    if st.kind != b'-' || !runs {
        fail("the program is not a file that the account may run");
    }
    if st.size == 0 || st.size > spawnargs::MAX_IMAGE as u64 {
        fail("the program is empty or too large");
    }
    let len = st.size as usize;
    let at = mmap_anon(
        (len as u64).next_multiple_of(PAGE_SIZE),
        PROT_READ | PROT_WRITE,
    );
    if at < 0 {
        fail("the program does not fit in the unit's memory");
    }
    // SAFETY: the kernel has just mapped at least `len` bytes there, readable and writable, for this
    // process alone, and they stay mapped until it becomes another program.
    let image = unsafe { core::slice::from_raw_parts_mut(at as *mut u8, len) };
    match file.read(0, image) {
        Ok(n) if n == len => {}
        Ok(_) => fail("the program changed while it was read"),
        Err(FsError(e)) => cannot("cannot read the program", e),
    }
    let _ = file.close();
    // the program opens the session anew
    fs.close();
    image
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(args_ptr: usize, args_len: usize) -> ! {
    let Ok(given) = args(args_ptr, args_len) else {
        fail("bad arguments")
    };
    let mut argv = [""; spawnargs::MAX_ARGS];
    let mut n = 0;
    for a in given.iter() {
        argv[n] = a;
        n += 1;
    }
    let number = |s: &str| s.parse::<u64>().ok().filter(|n| *n > 0);
    let [_, pages, processes, path, ..] = argv;
    let (Some(pages), Some(processes), true) = (number(pages), number(processes), n > 3) else {
        fail("bad arguments")
    };
    if job_lower(pages, processes) != 0 || filter(sandbox::filter::APP, 0).0 != 0 {
        fail("cannot give up rights");
    }
    let image = read(path);
    let e = exec_image(image, &argv[3..n]);
    cannot("cannot run the program", e as i32)
}
