#![no_std]
#![no_main]

use userland::errno::*;
use userland::*;

/// netcheck: exercises the socket API from EL0 over loopback. Modes (first argument):
///   all           data transfer, errors, rights, resource limits, then the net_ok ratchet (spawns four children)
///   child-denied  every network entry point must refuse with EPERM (run by "all")
///   child-peer    has a connected UDP socket with every right but may not choose a destination, as it has
///                 no network access (run by "all")
///   child-filter  the same with network access, but without SYS_CONNECT in its syscall filter (run by
///                 "all")
///   block-accept  listens and blocks in accept until it is killed (the kernel test checks cleanup)
///   crowd         256 sockets at once: programs that fill the socket table up to the system reserve
///   crowd-member PORT COUNT quota|table
///                 opens COUNT sockets, most of them connected pairs, and holds them (run by "crowd")
///   udp-echo PORT sends datagrams to a server on the host (the gateway address) that answers each with
///                 its bytes in reverse
///   lookups       more name lookups in one job than it may have at once, and one of another job, all of
///                 which must succeed (needs the DNS server of scripts/ktest.sh)
///   lookup-job    starts the processes that look the names up, all at the same time (run by "lookups")
///   lookup-member N
///                 looks up the name number N when it is told to (run by "lookup-job")
///   shares        runs the next two, each in a job of its own
///   crew          a program and its forks hold as many sockets as a job may, each far below its own
///                 quota (run by "shares")
///   heir          a fork accepts a connection on the listener it inherited, and it counts for the
///                 fork, not for the listener's owner (run by "shares")
///   idle          starts "idle-user" as a user
///   idle-user     three processes that wait for 4 seconds, one for a datagram, one for data and one for
///                 room to send, with buffers of 16 KiB (the kernel test checks that they hold no memory)
///   big WHEN      starts "big-user WHEN" as a user, with a socket that has a datagram of 60000 bytes
///   big-user none|late
///                 receives that and sends one back while the kernel has no memory for long datagrams:
///                 it never gets any, or it does after a while
///   exits CODE PROGRAM [ARG...]
///                 runs a program that must end with this exit status (for tools that must fail)
///   disabled      sockets are off in the kernel (no entropy): socket() must fail with ENOTSUP
/// Exits 0 only if everything behaved as specified.
const LO: [u8; 4] = [127, 0, 0, 1];
const BAD_PTR: u64 = 0xFFFF_0000_0000_0000;
/// The kernel's answer to a call the socket's state does not allow.
const EBADFD: i64 = -77;
const EADDRINUSE: i64 = -98;
const ENOTCONN: i64 = -107;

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
    let via = cap_derive(ln as u64, mask & 0xff);
    check(via >= 0, "derive");
    let (s, ip, _) = sock_accept(via as u64, 2000);
    check(s >= 0, "accept");
    cap_close(via as u64);
    check(ip == LO, "peer address of an accepted connection");
    (ln as u64, c as u64, s as u64)
}

fn denied() -> ! {
    expect("socket without network access", net_socket(), EPERM);
    expect("UDP socket without network access", net_udp(), EPERM);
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

/// Handle 0 is a UDP socket with a peer: datagrams go there, and to no other address, not even to the
/// peer's if it is named.
fn peer_only() -> ! {
    const S: u64 = 0;
    expect(
        "send elsewhere without network access",
        sock_send_to(S, LO, 7203, b"no", 1000),
        EPERM,
    );
    expect(
        "name the peer without network access",
        sock_send_to(S, LO, 7201, b"no", 1000),
        EPERM,
    );
    expect(
        "connect without network access",
        sock_connect(S, LO, 7203, 1000),
        EPERM,
    );
    expect("send to the peer", sock_send(S, b"child", 1000), 5);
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
    // a process has a quota: opening sockets must end in EMFILE while others can still open some
    let mut held = [0u64; PROCESS_SOCKETS];
    let mut n = 0;
    loop {
        let r = net_socket();
        if r < 0 {
            expect("quota reached", r, EMFILE);
            break;
        }
        check(n < held.len(), "the socket quota was never reached");
        held[n] = r as u64;
        n += 1;
    }
    // the listener and the connection's two sockets are the others
    check(n == PROCESS_SOCKETS - 3, "the quota counts something else");
    for &h in &held[..n] {
        cap_close(h);
    }
    // closed sockets are free for the next caller at once, not after the next timer tick
    let r = net_socket();
    check(
        r >= 0,
        "no socket right after closing as many as are allowed",
    );
    cap_close(r as u64);
    // and so are connections closed at both ends, however fast they come and go
    for _ in 0..PROCESS_SOCKETS {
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

/// Sockets a process may have, and what is there for programs that are not system processes: the
/// kernel's table of 288 less the reserve of 32 (sandbox::quota).
const PROCESS_SOCKETS: usize = 48;
const OPEN_TO_ALL: usize = 256;
/// Sockets the processes of a job may have together, and the processes "crew" shares them among.
const JOB_SOCKETS: usize = 128;
const CREW: usize = 4;

/// Programs take their full quota until the table has only the reserve left, and all of it is held
/// at the same time; this process, a system process, can still open a socket. Each program is its own
/// job, since a system process starts it.
fn crowd() {
    let ep = ep_create();
    check(ep >= 0, "endpoint");
    let ep = ep as u64;
    let mut buf = [0u8; 256];
    let mut go = [0u64; OPEN_TO_ALL.div_ceil(PROCESS_SOCKETS)];
    let (mut left, mut members) = (OPEN_TO_ALL, 0);
    while left > 0 {
        let count = left.min(PROCESS_SOCKETS);
        let (mut p, mut c) = (NumStr::new(), NumStr::new());
        let args = [
            "crowd-member",
            p.of(7100 + members),
            c.of(count),
            if count == PROCESS_SOCKETS {
                "quota"
            } else {
                "table"
            },
        ];
        check(
            spawn_args("netcheck", &args, ep, R_SEND) >= 0,
            "spawn a crowd member",
        );
        // it answers when it holds its sockets, with the capability to let it go on
        let (n, h) = recv_timeout(ep, &mut buf, 20_000);
        expect("a message from a crowd member", n, 1);
        check(h >= 0, "a crowd member sent no capability");
        go[members] = h as u64;
        left -= count;
        members += 1;
    }
    let s = net_socket();
    check(s >= 0, "no socket from the reserve for a system process");
    cap_close(s as u64);
    // everybody has what they asked for; now they use it and go
    for &h in &go[..members] {
        expect("let a member go on", send_timeout(h, b"g", NO_CAP, 5000), 0);
    }
    for _ in 0..members {
        let (pid, code) = wait();
        check(pid >= 0, "wait for a crowd member");
        expect("a crowd member's exit status", code, 0);
    }
    uprintln!("netcheck: {OPEN_TO_ALL} sockets at once in {members} programs");
}

fn crowd_member(port: u16, count: usize, refused: i64) -> ! {
    let ln = net_socket();
    check(ln >= 0, "socket");
    expect("bind", sock_bind(ln as u64, LO, port), 0);
    expect("listen", sock_listen(ln as u64, 1), 0);
    let mut pairs = [(0u64, 0u64); PROCESS_SOCKETS / 2];
    let pairs = &mut pairs[..(count - 1) / 2];
    for (c, s) in pairs.iter_mut() {
        let a = net_socket();
        check(a >= 0, "socket");
        expect("connect", sock_connect(a as u64, LO, port, 5000), 0);
        let (b, ..) = sock_accept(ln as u64, 5000);
        check(b >= 0, "accept");
        (*c, *s) = (a as u64, b as u64);
    }
    for _ in 1 + 2 * pairs.len()..count {
        check(net_socket() >= 0, "the last socket");
    }
    expect("one socket too many", net_socket(), refused);
    // until all the others hold theirs as well
    report_and_wait();
    let mut got = [0u8; 4];
    for (i, (c, s)) in pairs.iter().enumerate() {
        let (there, back) = (i as u8, !(i as u8));
        expect("send", sock_send(*c, &[there; 2], 5000), 2);
        expect("send back", sock_send(*s, &[back; 3], 5000), 3);
    }
    for (i, (c, s)) in pairs.iter().enumerate() {
        expect("recv", sock_recv(*s, &mut got, 5000), 2);
        check(got[..2] == [i as u8; 2], "data of another connection");
        expect("recv back", sock_recv(*c, &mut got, 5000), 3);
        check(got[..3] == [!(i as u8); 3], "data of another connection");
    }
    exit(0)
}

/// Runs "crew" and "heir" one after the other. This is a system process, so each gets a new job.
fn shares() {
    for who in ["crew", "heir"] {
        let p = spawn_args("netcheck", &[who], NO_CAP, 0);
        check(p >= 0, "spawn a program that shares its job's sockets");
        let (pid, code) = wait();
        check(pid == p, "wait returned another child");
        expect(who, code, 0);
    }
    uprintln!(
        "netcheck: {JOB_SOCKETS} TCP and {JOB_UDP_SOCKETS} UDP sockets per job, and an accepted one counts for who accepts"
    );
}

fn open_socket(what: &str) -> u64 {
    let s = net_socket();
    if s < 0 {
        expect(what, s, 0);
    }
    s as u64
}

fn endpoint() -> u64 {
    let ep = ep_create();
    check(ep >= 0, "endpoint");
    ep as u64
}

/// In a fork: tells the parent that everything is in place, and ends when the parent says so.
fn hold(ready: u64, go: u64) -> ! {
    expect("report", send_timeout(ready, b"r", NO_CAP, 20_000), 0);
    let mut msg = [0u8; 256];
    expect(
        "wait for the parent",
        recv_timeout(go, &mut msg, 60_000).0,
        1,
    );
    exit(0)
}

/// Waits until a fork is in [hold].
fn holding(ready: u64) {
    let mut msg = [0u8; 256];
    expect(
        "a fork's report",
        recv_timeout(ready, &mut msg, 20_000).0,
        1,
    );
}

/// Ends a fork that is in [hold].
fn release(go: u64) {
    expect("let a fork go", send_timeout(go, b"g", NO_CAP, 5000), 0);
    let (pid, code) = wait_timeout(20_000);
    check(pid >= 0, "wait for a fork");
    expect("a fork's exit status", code, 0);
}

fn crew() -> ! {
    const EACH: usize = JOB_SOCKETS / CREW;
    const { assert!(EACH < PROCESS_SOCKETS && EACH * CREW == JOB_SOCKETS) };
    const EACH_UDP: usize = JOB_UDP_SOCKETS / CREW;
    const { assert!(EACH_UDP < PROCESS_UDP_SOCKETS && EACH_UDP * CREW == JOB_UDP_SOCKETS) };
    let ready = endpoint();
    let mut go = [0u64; CREW - 1];
    // every process opens its sockets after the forks, so none has a capability for another's
    for g in &mut go {
        *g = endpoint();
        let pid = fork();
        check(pid >= 0, "fork");
        if pid == 0 {
            for _ in 0..EACH {
                open_socket("a fork's socket within the job's quota");
            }
            for _ in 0..EACH_UDP {
                udp_socket();
            }
            hold(ready, *g);
        }
        holding(ready);
    }
    for _ in 0..EACH {
        open_socket("a socket within the job's quota");
    }
    expect("a socket over the job's quota", net_socket(), EMFILE);
    for _ in 0..EACH_UDP {
        udp_socket();
    }
    expect("a UDP socket over the job's quota", net_udp(), EMFILE);
    for g in go {
        release(g);
    }
    exit(0)
}

fn heir() -> ! {
    const PORT: u16 = 7200;
    let ln = open_socket("listener");
    expect("bind", sock_bind(ln, LO, PORT), 0);
    expect("listen", sock_listen(ln, 1), 0);
    let c = open_socket("client");
    expect("connect", sock_connect(c, LO, PORT, 5000), 0);
    // the connection that waits to be accepted is the third
    let mut rest = [0u64; PROCESS_SOCKETS - 3];
    for s in &mut rest {
        *s = open_socket("a socket within the quota");
    }
    expect("quota with a waiting connection", net_socket(), EMFILE);
    let (ready, go) = (endpoint(), endpoint());
    let pid = fork();
    check(pid >= 0, "fork");
    if pid == 0 {
        // the parent keeps these sockets; here their capabilities would only fill the table
        for h in rest.into_iter().chain([c]) {
            expect("close an inherited capability", cap_close(h), 0);
        }
        check(
            sock_accept(ln, 5000).0 >= 0,
            "accept on an inherited listener",
        );
        for _ in 1..PROCESS_SOCKETS {
            open_socket("a fork's socket besides the accepted one");
        }
        expect("quota with an accepted connection", net_socket(), EMFILE);
        hold(ready, go);
    }
    holding(ready);
    // the connection does not count here any more: there is room for one, and only one
    open_socket("a socket in place of the connection a fork accepted");
    expect("quota without the connection", net_socket(), EMFILE);
    release(go);
    exit(0)
}

/// Name lookups that "lookup-job" makes at the same time. A job may have 16 (net::dns::JOB_QUERIES):
/// the others have to wait for a place.
const LOOKUPS: usize = 20;
/// Longer than all of them take: the DNS server answers the first ones half a second after it has them.
const LOOKUP_MS: u64 = 10_000;

fn resolves_to(name: &str, want: [u8; 4]) {
    match net_resolve(name, LOOKUP_MS) {
        Ok(ip) => check(ip == want, "a name has the address of another one"),
        Err(e) => {
            uprintln!("netcheck: FAILED: lookup of {name}: {e}");
            exit(1)
        }
    }
}

/// The DNS server answers only when it has as many questions of the job as that may have at once and
/// this process's: a lookup that is charged to anyone but the job of its process gets no answer.
fn lookups() {
    let ep = endpoint();
    check(
        spawn_args("netcheck", &["lookup-job"], ep, R_SEND) >= 0,
        "spawn the job",
    );
    let mut buf = [0u8; 256];
    let (n, _) = recv_timeout(ep, &mut buf, 20_000);
    expect("the job's message that it is asking", n, 1);
    resolves_to("other.ferrite.test", [10, 99, 2, 0]);
    let (pid, code) = wait();
    check(pid >= 0, "wait for the job");
    expect("the job's exit status", code, 0);
    uprintln!("netcheck: {LOOKUPS} lookups of one job and one of another at the same time");
}

fn lookup_job() -> ! {
    let ep = endpoint();
    let mut buf = [0u8; 256];
    let mut go = [0u64; LOOKUPS];
    for (i, h) in go.iter_mut().enumerate() {
        let mut n = NumStr::new();
        check(
            spawn_args("netcheck", &["lookup-member", n.of(i)], ep, R_SEND) >= 0,
            "spawn a process that looks a name up",
        );
        let (n, cap) = recv_timeout(ep, &mut buf, 20_000);
        expect("a message from it", n, 1);
        check(cap >= 0, "it sent no capability");
        *h = cap as u64;
    }
    for h in go {
        expect("let it go on", send_timeout(h, b"g", NO_CAP, 5000), 0);
    }
    expect("report", send(0, b"o", NO_CAP), 0);
    for _ in 0..LOOKUPS {
        let (pid, code) = wait();
        check(pid >= 0, "wait for a lookup");
        expect("exit status of a lookup", code, 0);
    }
    exit(0)
}

fn lookup_member(i: u8) -> ! {
    report_and_wait();
    let mut name = *b"q00.ferrite.test";
    name[1] += i / 10;
    name[2] += i % 10;
    resolves_to(core::str::from_utf8(&name).unwrap_or(""), [10, 99, 1, i]);
    exit(0)
}

/// Tells the parent (the capability 0) that this process is ready, with a capability through which it
/// says when all the others are too, and waits for that.
fn report_and_wait() {
    let go = endpoint();
    let tell = cap_derive(go, R_SEND | R_GRANT);
    check(tell >= 0, "derive");
    expect("report", send(0, b"o", tell as u64), 0);
    let mut msg = [0u8; 256];
    expect("wait for the others", recv(go, &mut msg).0, 1);
}

/// A small number as text.
struct NumStr([u8; 5]);

impl NumStr {
    fn new() -> NumStr {
        NumStr([b'0'; 5])
    }

    fn of(&mut self, mut n: usize) -> &str {
        let mut at = self.0.len();
        loop {
            at -= 1;
            self.0[at] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 || at == 0 {
                break;
            }
        }
        core::str::from_utf8(&self.0[at..]).unwrap_or("")
    }
}

fn udp_socket() -> u64 {
    let s = net_udp();
    check(s >= 0, "UDP socket");
    s as u64
}

/// Receives a datagram that must be `want`; returns who sent it.
fn expect_datagram(what: &str, s: u64, want: &[u8]) -> ([u8; 4], u16) {
    let mut b = [0u8; 2048];
    match sock_recv_from(s, &mut b, 5000) {
        Ok(d) if d.len == want.len() && b[..d.copied] == *want => (d.ip, d.port),
        Ok(d) => {
            uprintln!(
                "netcheck: FAILED: {what}: another datagram, of {} bytes",
                d.len
            );
            exit(1)
        }
        Err(e) => {
            uprintln!("netcheck: FAILED: {what}: error {e}");
            exit(1)
        }
    }
}

/// UDP sockets over loopback: datagrams, their errors, rights and the quota.
fn udp() {
    const PORT: u16 = 7200;
    let (a, b) = (udp_socket(), udp_socket());
    let mut buf = [0u8; 16];
    expect("recv before bind", sock_recv(a, &mut buf, 0), EBADFD);
    expect("bind", sock_bind(a, [0; 4], PORT), 0);
    let c = udp_socket();
    expect("bind to a port in use", sock_bind(c, LO, PORT), EADDRINUSE);
    cap_close(c);
    expect(
        "recv with nothing there",
        sock_recv(a, &mut buf, 0),
        ETIMEDOUT,
    );
    expect("recv with a timeout", sock_recv(a, &mut buf, 30), ETIMEDOUT);

    // a question, an empty datagram and a long one, in that order, and an answer to the first
    let long = [0x5a; 1472];
    expect("send to", sock_send_to(b, LO, PORT, b"ask", 1000), 3);
    expect("send nothing", sock_send_to(b, LO, PORT, b"", 1000), 0);
    expect("send much", sock_send_to(b, LO, PORT, &long, 1000), 1472);
    let (ip, port) = expect_datagram("the question", a, b"ask");
    check(ip == LO && port >= 49152, "address of the sender");
    check(
        expect_datagram("the empty datagram", a, b"") == (ip, port),
        "address of the sender of an empty datagram",
    );
    // a buffer that is too small gets the start, and learns how much there was
    match sock_recv_from(a, &mut buf, 1000) {
        Ok(d) => check(
            (d.copied, d.len) == (16, 1472) && buf == [0x5a; 16],
            "a cut datagram",
        ),
        Err(e) => expect("recv of a long datagram", e, 0),
    }
    expect("answer", sock_send_to(a, ip, port, b"tell", 1000), 4);
    check(
        expect_datagram("the answer", b, b"tell") == (LO, PORT),
        "address of the answer",
    );

    // errors
    let p = long.as_ptr() as u64;
    for much in [65_508, 1 << 20] {
        expect(
            "send too much",
            syscall5(SYS_SOCK_SEND, [b, p, much, 1000, 0]).0,
            EMSGSIZE,
        );
    }
    expect("send without a peer", sock_send(b, b"x", 1000), ENOTCONN);
    expect("port 0", sock_send_to(b, LO, 0, b"x", 1000), EINVAL);
    expect(
        "broadcast",
        sock_send_to(b, [255; 4], PORT, b"x", 1000),
        EINVAL,
    );
    expect("listen on UDP", sock_listen(a, 1), ENOTSUP);
    expect("accept on UDP", sock_accept(a, 0).0, ENOTSUP);
    expect("shutdown on UDP", sock_shutdown(a), ENOTSUP);
    expect(
        "a third kind of socket",
        syscall(SYS_SOCKET, 2, 0, 0),
        EINVAL,
    );
    // a bad place for the sender's address costs no datagram
    expect("send to", sock_send_to(b, LO, PORT, b"kept", 1000), 4);
    let p = buf.as_mut_ptr() as u64;
    expect(
        "recv with a bad pointer for the sender",
        syscall5(SYS_SOCK_RECV, [a, p, 16, 1000, BAD_PTR]).0,
        EFAULT,
    );
    expect_datagram("the datagram a failed call left", a, b"kept");

    // a connected socket hears only its peer
    expect("connect", sock_connect(b, LO, PORT, 1000), 0);
    let other = udp_socket();
    expect("stranger", sock_send_to(other, LO, port, b"spam", 1000), 4);
    expect("the peer", sock_send_to(a, LO, port, b"mail", 1000), 4);
    expect_datagram("a stranger's datagram got through", b, b"mail");
    // without the connect right a capability can send to the peer, and to nobody else
    let d = cap_derive(b, R_SEND | R_RECV);
    check(d >= 0, "derive");
    expect("send to the peer", sock_send(d as u64, b"ok", 1000), 2);
    expect_datagram("a datagram to the peer", a, b"ok");
    expect(
        "send elsewhere without the right",
        sock_send_to(d as u64, LO, PORT, b"no", 1000),
        EPERM,
    );
    for h in [a, d as u64, b, other] {
        expect("close", cap_close(h), 0);
    }

    let mut held = [0u64; PROCESS_UDP_SOCKETS];
    for h in &mut held {
        *h = udp_socket();
    }
    expect("one UDP socket too many", net_udp(), EMFILE);
    for h in held {
        cap_close(h);
    }
    // the port is free again
    let a = udp_socket();
    expect("bind again", sock_bind(a, LO, PORT), 0);
    cap_close(a);
}

/// The kernel's limit of UDP sockets for a process (sandbox::quota).
const PROCESS_UDP_SOCKETS: usize = 16;
/// And for the processes of a job together.
const JOB_UDP_SOCKETS: usize = 32;

/// A server on the other side of the network card answers each datagram with its bytes reversed. The
/// long ones cannot cross the network but in fragments, there and back.
fn udp_echo(port: u16) {
    const MOST: usize = 8000;
    let mut info = [0u8; NET_INFO_LEN];
    expect("net_info", net_info(&mut info), 0);
    let host = [info[8], info[9], info[10], info[11]];
    let s = udp_socket();
    for len in [1usize, 700, 1472, 1473, MOST] {
        let mut data = [0u8; MOST];
        for (i, b) in data.iter_mut().enumerate() {
            *b = pat(i + len);
        }
        let data = &mut data[..len];
        // the network may lose a datagram: ask again, and take only the answer to this one
        let mut tries = 0;
        let mut back = [0u8; MOST + 1];
        let sent = sock_send_to(s, host, port, data, 5000);
        expect("send to the host", sent, len as i64);
        data.reverse();
        loop {
            match sock_recv_from(s, &mut back, 1000) {
                Ok(d) if (d.ip, d.port) == (host, port) && back[..d.len] == *data => break,
                Ok(_) => {}
                Err(ETIMEDOUT) if tries < 5 => {
                    tries += 1;
                    data.reverse();
                    sock_send_to(s, host, port, data, 5000);
                    data.reverse();
                }
                Err(e) => expect("an answer from the host", e, 0),
            }
        }
    }
    uprintln!("netcheck: datagrams of up to {MOST} bytes went to the host and came back");
}

/// The user that programs run as whose memory in the kernel is limited.
const UID: u32 = 1000;

fn idle_user() -> ! {
    const WAIT: u64 = 4000;
    let mut buf = [0u8; 16 * 1024];
    let u = udp_socket();
    expect("bind", sock_bind(u, LO, 7301), 0);
    let (_, c, _) = pair(7302);
    let receiver = fork();
    if receiver == 0 {
        expect("no datagram", sock_recv(u, &mut buf, WAIT), ETIMEDOUT);
        exit(0)
    }
    let sender = fork();
    if sender == 0 {
        // nobody reads what is sent
        let mut sent = 0;
        let r = loop {
            match sock_send(c, &buf, WAIT) {
                n if n > 0 => sent += n,
                e => break e,
            }
        };
        expect("no room to send", r, ETIMEDOUT);
        check(sent >= buf.len() as i64, "the buffers took too little");
        exit(0)
    }
    check(receiver > 0 && sender > 0, "fork");
    expect("no data", sock_recv(c, &mut buf, WAIT), ETIMEDOUT);
    for _ in 0..2 {
        expect("a process that waited", wait().1, 0);
    }
    exit(0)
}

const BIG: usize = 60_000;
const BIG_PORT: u16 = 7303;

fn big_user(late: bool) -> ! {
    const S: u64 = 0;
    let mut buf = [0u8; BIG];
    let wait = if late { 20_000 } else { 100 };
    let r = sock_recv(S, &mut buf, wait);
    if late {
        expect("receive a long datagram", r, BIG as i64);
        check(
            buf.iter().enumerate().all(|(i, b)| *b == pat(i)),
            "the long datagram has other bytes",
        );
    } else {
        expect("receive a long datagram without memory", r, ENOBUFS);
    }
    expect(
        "send a long datagram",
        sock_send_to(S, LO, BIG_PORT, &buf, wait),
        if late { BIG as i64 } else { ENOBUFS },
    );
    // short ones do not need any
    expect(
        "send a short datagram",
        sock_send_to(S, LO, BIG_PORT, b"short", wait),
        5,
    );
    exit(0)
}

fn big(when: &str) {
    let s = udp_socket();
    expect("bind", sock_bind(s, LO, BIG_PORT), 0);
    let mut buf = [0u8; BIG];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = pat(i);
    }
    // a system process is not limited
    expect(
        "send a long datagram as a system process",
        sock_send_to(s, LO, BIG_PORT, &buf, 1000),
        BIG as i64,
    );
    let caps = [(s, R_SEND | R_RECV | R_CONNECT)];
    let p = spawn_caps_user("netcheck", &["big-user", when], &caps, UID);
    check(p >= 0, "spawn a user's program");
    let (pid, code) = wait();
    check(pid == p, "wait returned another child");
    expect("a user's program with a long datagram", code, 0);
    // the one the program could not receive is still there, or the one it sent
    buf.fill(0);
    expect(
        "the long datagram",
        sock_recv(s, &mut buf, 1000),
        BIG as i64,
    );
    check(
        buf.iter().enumerate().all(|(i, b)| *b == pat(i)),
        "the long datagram has other bytes",
    );
    expect_datagram("the short datagram", s, b"short");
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
    let (u, peer) = (udp_socket(), udp_socket());
    expect("bind", sock_bind(peer, LO, 7201), 0);
    expect("connect", sock_connect(u, LO, 7201, 1000), 0);
    // a child that may not reach out, by access or by filter, sends to the peer and nowhere else
    for (mode, flags) in [("child-peer", SPAWN_NO_NET), ("child-filter", 0)] {
        let p = spawn_args("netcheck", &[mode], u, R_SEND | R_RECV | R_CONNECT | flags);
        check(p >= 0, "spawn child");
        let (pid, code) = wait();
        check(pid == p, "wait returned another child");
        expect(mode, code, 0);
        expect_datagram("the child's datagram", peer, b"child");
        expect(
            "a datagram that was refused arrived",
            sock_recv(peer, &mut [0; 8], 0),
            ETIMEDOUT,
        );
    }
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
    // a UDP socket keeps its peer, and can turn to nobody else
    expect("UDP socket after drop", net_udp(), EPERM);
    expect(
        "send to the peer after drop",
        sock_send(u, b"kept", 1000),
        4,
    );
    expect_datagram("the peer after the drop", peer, b"kept");
    expect(
        "send elsewhere after drop",
        sock_send_to(u, LO, 7202, b"x", 1000),
        EPERM,
    );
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

fn exits(a: &spawnargs::Args) -> ! {
    let mut all = [""; spawnargs::MAX_ARGS];
    let mut n = 0;
    for (to, s) in all.iter_mut().zip(a.iter().skip(1)) {
        *to = s;
        n += 1;
    }
    let [code, program, args @ ..] = &all[..n] else {
        exit(2)
    };
    let Ok(code) = code.parse() else { exit(2) };
    let p = spawn_args(program, args, NO_CAP, 0);
    check(p >= 0, "spawn a program that must fail");
    let (pid, got) = wait();
    check(pid == p, "wait returned another child");
    expect("exit status of a program that must fail", got, code);
    exit(0)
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
            expect("UDP socket without entropy", net_udp(), ENOTSUP);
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
        "idle" => {
            let p = spawn_user("netcheck", &["idle-user"], NO_CAP, 0, UID);
            check(p >= 0, "spawn a user's program");
            let (pid, code) = wait();
            check(pid == p, "wait returned another child");
            expect("a user's program that waits", code, 0);
            exit(0)
        }
        "idle-user" => idle_user(),
        "big" => {
            big(a.get(1).unwrap_or("late"));
            exit(0)
        }
        "big-user" => big_user(a.get(1) == Some("late")),
        "exits" => exits(&a),
        "child-denied" => denied(),
        "child-peer" => peer_only(),
        "child-filter" => {
            expect(
                "narrow the filter",
                filter(!(1 << SYS_CONNECT), FILTER_SELF).0,
                0,
            );
            // sockets can be made, so what is refused is refused by the filter
            cap_close(udp_socket());
            peer_only()
        }
        "udp-echo" => {
            match a.get(1).and_then(parse_port) {
                Some(p) => udp_echo(p),
                None => exit(2),
            }
            exit(0)
        }
        "crowd" => {
            crowd();
            exit(0)
        }
        "shares" => {
            shares();
            exit(0)
        }
        "crew" => crew(),
        "heir" => heir(),
        "crowd-member" => {
            let port = a.get(1).and_then(parse_port);
            let count = a.get(2).and_then(parse_port).map(usize::from);
            let refused = match a.get(3) {
                Some("quota") => EMFILE,
                _ => ENOBUFS,
            };
            match (port, count) {
                (Some(p), Some(n @ 1..=PROCESS_SOCKETS)) => crowd_member(p, n, refused),
                _ => exit(2),
            }
        }
        "lookups" => {
            lookups();
            exit(0)
        }
        "lookup-job" => lookup_job(),
        "lookup-member" => match a.get(1).and_then(|n| n.parse::<u8>().ok()) {
            Some(i) if usize::from(i) < LOOKUPS => lookup_member(i),
            _ => exit(2),
        },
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
            udp();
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
