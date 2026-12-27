#![no_std]
#![no_main]

use userland::*;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    // capability checks: handle 0 is send-only
    let mut buf = [0u8; 256];
    if recv(0, &mut buf).0 != -1 {
        exit(20); // no RECV right
    }
    if send(77, b"x", NO_CAP) != -9 {
        exit(21); // bad handle
    }
    if shm_map(0, SHM_BASE) != -9 {
        exit(22); // an endpoint is not shared memory
    }
    let same = cap_derive(0, R_SEND);
    if cap_derive(0, 0xff) != -1 || same < 0 || recv(same as u64, &mut buf).0 != -1 {
        exit(23); // deriving can never add rights
    }

    if recv(same as u64, &mut buf[..8]).0 != -1 {
        exit(29);
    }

    // request 1: hand the server a send-only reply endpoint
    let reply = ep_create();
    let reply_tx = cap_derive(reply as u64, R_SEND | R_GRANT);
    if send(0, b"hello", reply_tx as u64) != 0 {
        exit(24);
    }
    let (n, _) = recv(reply as u64, &mut buf);
    if n != 5 || &buf[..5] != b"world" {
        exit(25);
    }

    // request 2: share a memory page with the server (read-only for it)
    let shm = shm_create(1);
    if shm < 0 || shm_map(shm as u64, SHM_BASE) != 0 {
        exit(26);
    }
    // SAFETY: SHM_BASE was just mapped writable by shm_map.
    unsafe { core::slice::from_raw_parts_mut(SHM_BASE as *mut u8, 7).copy_from_slice(b"shared!") };
    let ro = cap_derive(shm as u64, R_MAP | R_GRANT);
    if send(0, b"shm", ro as u64) != 0 {
        exit(27);
    }
    let (n, _) = recv(reply as u64, &mut buf);
    if n != 6 || &buf[..6] != b"shm ok" {
        exit(28);
    }
    print("echo-client: capabilities, IPC and shared memory OK\n");
    exit(0)
}
