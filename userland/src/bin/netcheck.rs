#![no_std]
#![no_main]

use userland::errno::*;
use userland::*;

/// netcheck: exercises the socket API from EL0 over loopback. Modes (first argument):
///   all           data transfer, errors, rights, resource limits, then the net_ok ratchet (spawns two children)
///   child-denied  every network entry point must refuse with EPERM (run by "all")
///   block-accept  listens and blocks in accept until it is killed (the kernel test checks cleanup)
///   disabled      TCP is off in the kernel (no entropy): socket() must fail with ENOTSUP
/// Exits 0 only if everything behaved as specified.
const LO: [u8; 4] = [127, 0, 0, 1];
const BAD_PTR: u64 = 0xFFFF_0000_0000_0000;
/// The kernel's answer to a call the socket's state does not allow.
const EBADFD: i64 = -77;

fn expect(what: &str, got: i64, want: i64) {
    if got != want {
        uprintln!("netcheck: FAILED: {what}: got {got}, want {want}");
        exit(1);
    }
}

fn check(ok: bool, what: &str) {
    if !ok {
        uprintln!("netcheck: FAILED: {what}");
        exit(1);
    }
}

fn pat(i: usize) -> u8 {
    (i * 7 + i / 251) as u8
}

fn pair(port: u16) -> (u64, u64, u64) {
    pair_accepting(port, u64::MAX)
}

/// Like pair, but the connection is accepted through a copy of the listener capability that has
/// only the rights in `mask`.
fn pair_accepting(port: u16, mask: u64) -> (u64, u64, u64) {
    let ln = net_socket();
    check(ln >= 0, "socket");
    expect("bind", sock_bind(ln as u64, [0; 4], port), 0);
    expect("listen", sock_listen(ln as u64, 2), 0);
    let c = net_socket();
    check(c >= 0, "socket");
    expect("connect", sock_connect(c as u64, LO, port, 5000), 0);
    let via = cap_derive(ln as u64, mask & (R_SEND | R_RECV | R_GRANT | R_CONNECT));
    check(via >= 0, "derive");
    let (s, ip, _) = sock_accept(via as u64, 2000);
    check(s >= 0, "accept");
    cap_close(via as u64);
    check(ip == LO, "peer address of an accepted connection");
    (ln as u64, c as u64, s as u64)
}

fn denied() -> ! {
    expect("socket without network access", net_socket(), EPERM);
    check(
        net_resolve("example.com", 100) == Err(EPERM),
        "resolve without network access",
    );
    let mut info = [0u8; NET_INFO_LEN];
    expect(
        "net_info without network access",
        net_info(&mut info),
        EPERM,
    );
    expect(
        "ping without network access",
        net_ping([10, 0, 2, 2], 100),
        EPERM,
    );
    exit(0)
}

fn transfer() {
    let (ln, c, s) = pair(7002);
    expect(
        "accept with nothing pending",
        sock_accept(ln, 50).0,
        ETIMEDOUT,
    );
    const N: usize = 40_000;
    let mut out = [0u8; 2048];
    let mut inb = [0u8; 2048];
    let (mut sent, mut got) = (0usize, 0usize);
    let mut rounds = 0;
    while got < N {
        rounds += 1;
        check(rounds < 100_000, "transfer made no progress");
        if sent < N {
            let n = (N - sent).min(out.len());
            for (k, b) in out[..n].iter_mut().enumerate() {
                *b = pat(sent + k);
            }
            let r = sock_send(c, &out[..n], 0);
            check(r > 0 || r == ETIMEDOUT, "send");
            if r > 0 {
                sent += r as usize;
            }
        }
        let r = sock_recv(s, &mut inb, 0);
        check(r > 0 || r == ETIMEDOUT, "recv");
        for (k, b) in inb[..r.max(0) as usize].iter().enumerate() {
            check(
                *b == pat(got + k),
                "received data differs from what was sent",
            );
        }
        if r > 0 {
            got += r as usize;
        }
    }
    expect("send after all data", sock_shutdown(c), 0);
    expect("end of stream", sock_recv(s, &mut inb, 2000), 0);
    expect("shutdown reverse", sock_shutdown(s), 0);
    expect("end of stream reverse", sock_recv(c, &mut inb, 2000), 0);
    // sockets are single use: the accepted one closed last, so it is fully closed by now, and it
    // still cannot be turned into an outbound connection or a listener
    sleep_ms(200);
    expect("listen on a used socket", sock_listen(s, 1), EBADFD);
    expect(
        "connect with a used socket",
        sock_connect(s, LO, 7002, 500),
        EBADFD,
    );
    for h in [c, s, ln] {
        expect("close", cap_close(h), 0);
    }
    expect("close twice", cap_close(c), EBADF);
}

/// A connection accepted through a listener that was lent goes back with it: its other end sees the end
/// of the stream, and the listener itself goes on.
fn lent_listener() {
    let ln = net_socket() as u64;
    expect("bind", sock_bind(ln, [0; 4], 7005), 0);
    expect("listen", sock_listen(ln, 2), 0);
    let Ok((lent, end)) = cap_lend(ln, R_SEND | R_RECV) else {
        check(false, "a listener cannot be lent");
        exit(1)
    };
    let c = net_socket() as u64;
    expect("connect", sock_connect(c, LO, 7005, 5000), 0);
    let s = sock_accept(lent, 2000).0 as u64;
    let mut b = [0u8; 16];
    expect(
        "send through a lent listener's connection",
        sock_send(s, b"x", 1000),
        1,
    );
    expect("receive", sock_recv(c, &mut b, 2000), 1);
    expect("take a listener back", loan_end(end), 0);
    expect("accept after that", sock_accept(lent, 10).0, EBADF);
    expect("send after that", sock_send(s, b"x", 10), EBADF);
    expect("the other end", sock_recv(c, &mut b, 2000), 0);
    expect("the listener itself", sock_accept(ln, 10).0, ETIMEDOUT);
    for h in [ln, end, c] {
        cap_close(h);
    }
}

fn errors() {
    let x = net_socket();
    check(x >= 0, "socket");
    expect(
        "refused",
        sock_connect(x as u64, LO, 7009, 2000),
        ECONNREFUSED,
    );
    cap_close(x as u64);
    let (ln, c, s) = pair_accepting(7004, R_RECV);
    let mut b = [0u8; 16];
    // an accepted socket gets no right the listener capability does not have
    expect(
        "send on a socket accepted through a receive-only listener",
        sock_send(s, b"x", 10),
        EPERM,
    );
    expect(
        "connect on a socket accepted through a receive-only listener",
        sock_connect(s, LO, 7004, 10),
        EPERM,
    );
    expect(
        "recv on a socket accepted through a receive-only listener",
        sock_recv(s, &mut b, 10),
        ETIMEDOUT,
    );
    expect("recv timeout", sock_recv(c, &mut b, 30), ETIMEDOUT);
    lent_listener();
    // not a socket, not a handle
    expect("send on an unknown handle", sock_send(60, b"x", 10), EBADF);
    let ep = ep_create();
    expect("send on an endpoint", sock_send(ep as u64, b"x", 10), EBADF);
    // rights: a derived capability without connect rights cannot connect or bind; one that can only
    // receive cannot send
    let d = cap_derive(c, R_SEND | R_RECV);
    check(d >= 0, "derive");
    expect(
        "connect without the right",
        sock_connect(d as u64, LO, 7004, 100),
        EPERM,
    );
    expect(
        "bind without the right",
        sock_bind(d as u64, LO, 7005),
        EPERM,
    );
    let d2 = cap_derive(c, R_RECV);
    check(d2 >= 0, "derive");
    expect(
        "send without the right",
        sock_send(d2 as u64, b"x", 10),
        EPERM,
    );
    expect(
        "shutdown without the right",
        sock_shutdown(d2 as u64),
        EPERM,
    );
    // hostile buffers
    expect(
        "send from an unmapped pointer",
        syscall5(SYS_SOCK_SEND, [c, BAD_PTR, 8, 10, 0]).0,
        EFAULT,
    );
    expect(
        "recv into an unmapped pointer",
        syscall5(SYS_SOCK_RECV, [c, BAD_PTR, 8, 10, 0]).0,
        EFAULT,
    );
    expect(
        "empty send",
        syscall5(SYS_SOCK_SEND, [c, b.as_ptr() as u64, 0, 10, 0]).0,
        EINVAL,
    );
    expect(
        "oversized recv",
        syscall5(SYS_SOCK_RECV, [c, b.as_ptr() as u64, 1 << 20, 10, 0]).0,
        EINVAL,
    );
    expect("port out of range", syscall(SYS_BIND, c, 0, 70_000), EINVAL);
    expect(
        "timeout out of range",
        sock_recv(c, &mut b, 1 << 40),
        EINVAL,
    );
    // the socket table is bounded: opening sockets must end in ENOBUFS, never in a crash
    let mut held = [0u64; 20];
    let mut n = 0;
    loop {
        let r = net_socket();
        if r < 0 {
            expect("table full", r, ENOBUFS);
            break;
        }
        check(n < held.len(), "socket table never filled up");
        held[n] = r as u64;
        n += 1;
    }
    for &h in &held[..n] {
        cap_close(h);
    }
    // closed sockets are free for the next caller at once, not after the next timer tick
    let r = net_socket();
    check(r >= 0, "no socket right after closing a full table of them");
    cap_close(r as u64);
    // and so are connections closed at both ends, however fast they come and go
    for _ in 0..12 {
        let c2 = net_socket();
        check(c2 >= 0, "no socket right after closing connections");
        expect("connect again", sock_connect(c2 as u64, LO, 7004, 5000), 0);
        let s2 = sock_accept(ln, 2000).0;
        check(s2 >= 0, "accept again");
        cap_close(c2 as u64);
        cap_close(s2 as u64);
    }
    // kept for the ratchet test below
    SAVED.set(c, s, ln);
}

struct Saved(core::cell::Cell<(u64, u64, u64)>);
// SAFETY: a user process here is single-threaded; the cell is only used from _start.
unsafe impl Sync for Saved {}
static SAVED: Saved = Saved(core::cell::Cell::new((0, 0, 0)));
impl Saved {
    fn set(&self, c: u64, s: u64, l: u64) {
        self.0.set((c, s, l));
    }
}

fn ratchet() {
    // a child spawned with the no-network flag cannot use the network
    let p = spawn_args("netcheck", &["child-denied"], NO_CAP, SPAWN_NO_NET);
    check(p >= 0, "spawn child");
    let (pid, code) = wait();
    check(pid == p, "wait returned another child");
    expect("child without network access", code, 0);
    let (c, s, ln) = SAVED.0.get();
    expect("drop", net_drop(), 0);
    expect("socket after drop", net_socket(), EPERM);
    // sockets made before the drop have lost the right to reach out
    expect("connect after drop", sock_connect(c, LO, 7004, 100), EPERM);
    expect("bind after drop", sock_bind(c, LO, 7006), EPERM);
    expect("listen after drop", sock_listen(ln, 1), EPERM);
    // sockets already held keep working: access is by capability
    expect("send after drop", sock_send(c, b"x", 1000), 1);
    let mut b = [0u8; 4];
    expect("recv after drop", sock_recv(s, &mut b, 1000), 1);
    // and a child spawned after the drop inherits the loss
    let p = spawn_args("netcheck", &["child-denied"], NO_CAP, 0);
    check(p >= 0, "spawn child");
    let (pid, code) = wait();
    check(pid == p, "wait returned another child");
    expect("child of a dropped process", code, 0);
}

/// SYS_GETRANDOM with a source: bounded lengths, bad pointers, distinct output.
fn entropy() {
    let mut a = [0u8; 256];
    let mut b = [0u8; 256];
    check(
        getrandom(&mut a).is_ok() && getrandom(&mut b).is_ok(),
        "getrandom 256 bytes",
    );
    check(
        a != b && a != [0; 256],
        "getrandom output repeats or is zero",
    );
    check(
        a.iter().any(|&x| x != a[0]),
        "getrandom output is one byte value",
    );
    expect(
        "getrandom length 0",
        syscall(SYS_GETRANDOM, a.as_mut_ptr() as u64, 0, 0),
        EINVAL,
    );
    expect(
        "getrandom length 257",
        syscall(SYS_GETRANDOM, a.as_mut_ptr() as u64, 257, 0),
        EINVAL,
    );
    expect(
        "getrandom bad pointer",
        syscall(SYS_GETRANDOM, BAD_PTR, 16, 0),
        EFAULT,
    );
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let Ok(a) = args(ptr, len) else {
        print("netcheck: undecodable arguments\n");
        exit(2)
    };
    match a.get(0).unwrap_or("all") {
        "disabled" => {
            expect("socket with TCP off", net_socket(), ENOTSUP);
            // no entropy source: SYS_GETRANDOM must say so, not fall back to anything
            let mut b = [0u8; 16];
            expect(
                "getrandom without entropy",
                getrandom(&mut b).err().unwrap_or(0),
                ENOTSUP,
            );
            check(
                b == [0; 16],
                "getrandom without entropy wrote into the buffer",
            );
            exit(0)
        }
        "child-denied" => denied(),
        "block-accept" => {
            let s = net_socket();
            check(s >= 0, "socket");
            expect("bind", sock_bind(s as u64, [0; 4], 7003), 0);
            expect("listen", sock_listen(s as u64, 1), 0);
            let r = sock_accept(s as u64, FOREVER).0;
            uprintln!("netcheck: block-accept returned {r}");
            exit(2)
        }
        "all" => {
            entropy();
            transfer();
            errors();
            ratchet();
            uprintln!("netcheck: all socket checks passed");
            exit(0)
        }
        _ => {
            print("netcheck: unknown mode\n");
            exit(2)
        }
    }
}
