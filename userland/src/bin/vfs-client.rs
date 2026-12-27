#![no_std]
#![no_main]

use userland::*;

use fsproto::wire::*;
use userland::fs::*;

fn check(cond: bool, code: u64) {
    if !cond {
        print("vfs-client: check failed #");
        print(
            core::str::from_utf8(&[b'0' + (code / 10) as u8, b'0' + (code % 10) as u8])
                .unwrap_or("?"),
        );
        print("\n");
        exit(code);
    }
}

fn err<T>(r: Res<T>) -> i32 {
    match r {
        Ok(_) => 0,
        Err(FsError(e)) => e,
    }
}

/// One raw request on handle 0 with its answer from `reply`; the capability `xfer` goes with it.
fn raw(reply: u64, req: Request, xfer: u64, code: u64) -> i32 {
    let mut m = [0u8; MAX_MSG];
    let n = req.encode(&mut m).unwrap_or_else(|_| exit(code));
    check(send_timeout(0, &m[..n], xfer, 2000) == 0, code);
    answer(reply, code)
}

fn answer(reply: u64, code: u64) -> i32 {
    let mut b = [0u8; MAX_MSG];
    let (n, _) = recv_timeout(reply, &mut b, 2000);
    check(n >= 0, code);
    Reply::decode(&b[..n as usize])
        .unwrap_or_else(|_| exit(code))
        .status
}

/// What the file service is told about a transfer buffer is only a claim of the client's: an
/// object of another size, or a capability that does not allow writing, must be refused (mapped
/// as declared, either would fault the service and end it for every client).
fn hostile_attachments() {
    let reply = ep_create();
    check(reply >= 0, 50);
    let reply = reply as u64;
    let tx = cap_derive(reply, R_SEND | R_GRANT);
    check(tx >= 0, 51);
    check(raw(reply, Request::AttachReply, tx as u64, 52) == OK, 53);
    cap_close(tx as u64);
    let cases = [
        (1, R_MAP | R_WRITE | R_GRANT, 54),
        // one page short: BUF_PAGES is the largest object the kernel makes
        (BUF_PAGES as u64 - 1, R_MAP | R_WRITE | R_GRANT, 55),
        (BUF_PAGES as u64, R_MAP | R_GRANT, 56),
    ];
    for (pages, rights, code) in cases {
        let shm = shm_create(pages);
        check(shm >= 0, code);
        let tx = cap_derive(shm as u64, rights);
        check(tx >= 0, code);
        let claim = Request::AttachShm {
            pages: BUF_PAGES as u32,
        };
        check(raw(reply, claim, tx as u64, code) == EINVAL, code);
        cap_close(tx as u64);
        cap_close(shm as u64);
    }
    // a client that is alive but gets to its receive late (preempted, a loaded machine) still gets
    // its answer: it waits CALL_TIMEOUT_MS for one, so the service must not give up on it sooner
    let mut m = [0u8; MAX_MSG];
    let n = Request::Whoami.encode(&mut m).unwrap_or_else(|_| exit(57));
    check(send_timeout(0, &m[..n], NO_CAP, 2000) == 0, 57);
    sleep_ms(600);
    check(answer(reply, 58) == EPROTO, 59); // not attached to a buffer yet
    cap_close(reply);
}

/// A service that takes the reply endpoint and refuses the transfer buffer, as one does that has
/// no room for it.
fn refusing_service(ep: u64) -> ! {
    let mut reply = NO_CAP;
    loop {
        let mut m = [0u8; 256];
        let (n, cap, _) = recv_full(ep, &mut m, 10_000);
        if n < 0 {
            exit(1);
        }
        let status = match Request::decode(&m[..n as usize]) {
            Ok(Request::AttachReply) => {
                if reply != NO_CAP {
                    cap_close(reply);
                }
                reply = cap as u64;
                OK
            }
            _ => {
                if cap >= 0 {
                    cap_close(cap as u64);
                }
                ENOSPC
            }
        };
        if let Ok(n) = Reply::err(status).encode(&mut m) {
            send_timeout(reply, &m[..n], NO_CAP, 2000);
        }
    }
}

/// More attempts to connect fail than a process can have handles, each with a buffer mapped at the usual
/// address. Whoever connects after that needs the address, and handles.
fn failed_connections() {
    let ep = ep_create();
    check(ep >= 0, 60);
    let child = fork();
    if child == 0 {
        refusing_service(ep as u64);
    }
    check(child > 0, 61);
    for _ in 0..70 {
        check(err(Fs::connect(ep as u64)) == ENOSPC, 62);
    }
    check(kill(child) == 0 && wait().0 == child, 63);
    cap_close(ep as u64);
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    hostile_attachments();
    print("vfs-client: misdeclared transfer buffers refused\n");
    failed_connections();
    print("vfs-client: failed connections leave nothing behind\n");
    // the same session, attached properly, still works
    let fs = match Fs::connect(0) {
        Ok(f) => f,
        Err(_) => exit(10),
    };

    // directories and a small file
    check(fs.mkdir("/data").is_ok(), 11);
    check(err(fs.mkdir("/data")) == EEXIST, 12);
    let f = fs
        .open("/data/a.txt", O_READ | O_WRITE | O_CREATE)
        .unwrap_or_else(|_| exit(13));
    check(f.write(0, b"hello file service") == Ok(18), 14);
    let mut b = [0u8; 64];
    check(
        f.read(0, &mut b) == Ok(18) && &b[..18] == b"hello file service",
        15,
    );
    check(f.read(6, &mut b[..4]) == Ok(4) && &b[..4] == b"file", 16);
    check(f.read(100, &mut b) == Ok(0), 17);

    // a file bigger than the shared buffer: chunked transfers, read back at odd offsets
    let big = fs
        .open("/data/big.bin", O_READ | O_WRITE | O_CREATE)
        .unwrap_or_else(|_| exit(18));
    let mut chunk = [0u8; 1000];
    for i in 0..40u64 {
        for (j, c) in chunk.iter_mut().enumerate() {
            *c = ((i * 1000 + j as u64) % 251) as u8;
        }
        check(big.write(i * 1000, &chunk) == Ok(1000), 19);
    }
    check(big.stat().map(|s| s.size) == Ok(40_000), 20);
    // read back in 10 pieces (user stacks are only 32 KiB)
    let mut piece = [0u8; 4000];
    for k in 0..10usize {
        check(big.read((k * 4000) as u64, &mut piece) == Ok(4000), 21);
        check(
            piece
                .iter()
                .enumerate()
                .all(|(i, v)| *v == ((k * 4000 + i) % 251) as u8),
            22,
        );
    }
    let mut part = [0u8; 4000];
    check(big.read(17_333, &mut part) == Ok(4000), 23);
    check(
        part.iter()
            .enumerate()
            .all(|(i, v)| *v == ((17_333 + i) % 251) as u8),
        24,
    );
    check(big.read(39_990, &mut part) == Ok(10), 25); // short read at end of file
    check(
        big.truncate(100).is_ok() && big.stat().map(|s| s.size) == Ok(100),
        26,
    );

    // listing
    let mut seen = 0;
    let mut i = 0;
    while let Ok(Some(n)) = fs.read_dir("/data", i) {
        if n.as_str() == "a.txt" || n.as_str() == "big.bin" {
            seen += 1;
        }
        i += 1;
    }
    check(seen == 2 && i == 2, 27);

    // errors
    check(err(fs.open("/nope", O_READ)) == ENOENT, 28);
    check(err(fs.open("/data", O_READ)) == EISDIR, 29);
    check(err(fs.open("relative/path", O_READ)) == EINVAL, 30);
    check(err(fs.rmdir("/data")) == ENOTEMPTY, 31);
    check(err(fs.open("/bad\0name", O_READ)) == EINVAL, 32); // rejected before it is sent
    check(err(fs.stat("/missing")) == ENOENT, 33);

    // rename, and unlink while open
    check(fs.rename("/data/a.txt", "/data/b.txt").is_ok(), 34);
    check(err(fs.stat("/data/a.txt")) == ENOENT, 35);
    check(f.read(0, &mut b) == Ok(18), 36); // the open handle follows the file
    check(fs.unlink("/data/b.txt").is_ok(), 37);
    check(f.read(0, &mut b) == Ok(18) && &b[..5] == b"hello", 38);
    check(f.close().is_ok(), 39);

    // handle table limit
    let mut open = [
        None, None, None, None, None, None, None, None, None, None, None, None, None, None, None,
        None,
    ];
    for slot in open.iter_mut() {
        *slot = fs.open("/data/big.bin", O_READ).ok();
    }
    // two handles are already in use (big and the closed-and-freed one is gone): 15 of 16 fit
    check(open.iter().filter(|o| o.is_some()).count() == 15, 40);
    check(err(fs.open("/data/big.bin", O_READ)) == EMFILE, 41);
    drop(open);

    // leave a marker for the second client, which must not be able to use our handles
    let m = fs
        .open("/data/shared", O_WRITE | O_CREATE)
        .unwrap_or_else(|_| exit(42));
    check(m.write(0, b"from client 1") == Ok(13), 43);
    check(m.close().is_ok(), 44);
    print("vfs-client: file API OK\n");
    exit(0)
}
