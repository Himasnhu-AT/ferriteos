//! Uses up the kernel heap an unprivileged process is allowed, for the boot test. The kernel starts
//! it, as a system process, with little more than the heap reserve free (see kernel/src/mm/heap.rs);
//! it runs itself as an ordinary user (`user`), which holds pipes until the kernel says ENOMEM. Then
//! the kernel takes the free heap below the reserve and starts it once more (`below`).
#![no_std]
#![no_main]

use userland::*;

static DISKPROG: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/diskprog.elf"));

const ENOMEM: i64 = -12;
const UID: u32 = 1000;
/// Mappings one process can hold (the kernel's MAX_SHM_MAPPINGS).
const MAX_MAPPINGS: u64 = 1024;

fn check(ok: bool, what: &str) {
    if !ok {
        uprintln!("heap-probe: FAILED: {what}");
        exit(1)
    }
}

fn run_child(pid: i64, what: &str) {
    check(pid >= 0, what);
    check(wait().0 == pid, "wait returned another process");
}

fn as_system() -> ! {
    let pid = spawn_user_printing("heap-probe", &["user"], UID);
    check(pid >= 0, "cannot start the user half");
    let (p, code) = wait();
    check(p == pid && code == 0, "the user half failed");
    exit(0)
}

/// A system process with less than the reserve free.
fn below() -> ! {
    let shm = shm_create(1);
    check(
        shm >= 0 && shm_map(shm as u64, SHM_BASE) == 0,
        "a system process got no shared memory below the reserve",
    );
    check(
        ep_create() >= 0,
        "a system process got no endpoint below the reserve",
    );
    check(
        pipe().is_ok(),
        "a system process got no pipe below the reserve",
    );
    run_child(
        spawn_image(DISKPROG, &["/t/prog", "probe"], NO_CAP, 0),
        "a system process could not start a program below the reserve",
    );
    exit(0)
}

fn as_user() -> ! {
    // made while there is still room: mapping it is one of the calls that must fail later
    let shm = shm_create(1);
    check(shm >= 0, "cannot create shared memory with heap to spare");
    let shm = shm as u64;

    // hold the read ends of pipes (their buffers live in the kernel heap) until one is refused
    let mut held = [0u64; 60];
    let mut n = 0;
    let refused = loop {
        match pipe() {
            Ok((r, w)) => {
                cap_close(w);
                check(
                    n < held.len(),
                    "the capability table filled before the heap reserve was reached",
                );
                held[n] = r;
                n += 1;
            }
            Err(e) => break e,
        }
    };
    check(
        refused == ENOMEM,
        "a pipe was refused with something other than ENOMEM",
    );
    check(n > 0, "not one pipe could be made above the reserve");
    uprintln!("heap-probe: ENOMEM after {n} pipes");

    check(
        ep_create() == ENOMEM,
        "an endpoint was created below the reserve",
    );
    check(
        shm_create(1) == ENOMEM,
        "shared memory was created below the reserve",
    );
    check(
        shm_map(shm, SHM_BASE) == ENOMEM,
        "shared memory was mapped below the reserve",
    );
    check(
        shm_map_exact(shm, SHM_BASE, 1, true) == ENOMEM,
        "shared memory was mapped (exact) below the reserve",
    );
    check(
        net_socket() == ENOMEM,
        "a socket was created below the reserve",
    );
    check(
        spawn("hello", NO_CAP, 0) == ENOMEM,
        "a program was started below the reserve",
    );
    check(
        spawn_caps("hello", &[], &[]) == ENOMEM,
        "a program was started with capabilities below the reserve",
    );
    check(
        spawn_image(DISKPROG, &["/t/prog", "probe"], NO_CAP, 0) == ENOMEM,
        "a program was started from memory below the reserve",
    );

    // letting go never needs room, and gives it back
    for &h in &held[..n] {
        check(cap_close(h) == 0, "cannot close a pipe below the reserve");
    }
    let ep = ep_create();
    check(ep >= 0, "no endpoint after the pipes were closed");
    cap_close(ep as u64);
    run_child(
        spawn_image(DISKPROG, &["/t/prog", "probe"], NO_CAP, 0),
        "no program could be started after the pipes were closed",
    );

    // one object mapped over and over stops at the per-process limit
    let mut mapped = 0;
    let end = loop {
        let r = shm_map(shm, SHM_BASE + mapped * 4096);
        if r != 0 {
            break r;
        }
        mapped += 1;
        check(mapped <= MAX_MAPPINGS, "mappings are not limited");
    };
    check(
        end == ENOMEM && mapped == MAX_MAPPINGS,
        "mappings did not end at the limit",
    );
    check(shm_unmap(SHM_BASE) == 0, "cannot unmap at the limit");
    check(
        shm_map(shm, SHM_BASE) == 0,
        "cannot map again after an unmap",
    );
    exit(0)
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let Ok(a) = args(ptr, len) else { exit(2) };
    match a.get(0) {
        None => as_system(),
        Some("user") => as_user(),
        Some("below") => below(),
        Some(_) => exit(2),
    }
}
