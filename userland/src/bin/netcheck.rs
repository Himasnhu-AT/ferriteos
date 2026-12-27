#![no_std]
#![no_main]

use userland::errno::*;
use userland::*;

/// netcheck: exercises the socket API from EL0 over loopback. Modes (first argument):
///   all           data transfer, errors, rights, resource limits, then the net_ok ratchet (spawns two children)
///   child-denied  every network entry point must refuse with EPERM (run by "all")
///   block-accept  listens and blocks in accept until it is killed (the kernel test checks cleanup)
///   crowd         256 sockets at once: programs that fill the socket table up to the system reserve
///   crowd-member PORT COUNT quota|table
///                 opens COUNT sockets, most of them connected pairs, and holds them (run by "crowd")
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
        "netcheck: {JOB_SOCKETS} sockets per job, and an accepted one counts for who accepts"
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
            hold(ready, *g);
        }
        holding(ready);
    }
    for _ in 0..EACH {
        open_socket("a socket within the job's quota");
    }
    expect("a socket over the job's quota", net_socket(), EMFILE);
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
