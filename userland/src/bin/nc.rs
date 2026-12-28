#![no_std]
#![no_main]

use userland::errno::*;
use userland::*;

/// nc: a minimal netcat for TCP. Arguments only (it does not read the console).
///   nc -l PORT               accept one connection and print what arrives until it closes
///   nc HOST PORT [WORD...]   connect, send the words joined by spaces, print the reply until it closes
/// HOST is a dotted IPv4 address or a name. A refused connection is retried for 2 s (the peer may
/// still be starting). Exit 0 on success, 1 on a network error, 2 on bad usage.
const TIMEOUT_MS: u64 = 10_000;

fn usage() -> ! {
    print("usage: nc -l PORT | nc HOST PORT [WORD...]\n");
    exit(2)
}

fn fail(what: &str, code: i64) -> ! {
    uprintln!("nc: {what} failed (error {code})");
    exit(1)
}

fn dump(h: u64) -> u64 {
    let mut buf = [0u8; 1024];
    let mut total = 0u64;
    loop {
        let n = sock_recv(h, &mut buf, TIMEOUT_MS);
        if n < 0 {
            fail("receive", n);
        }
        if n == 0 {
            return total;
        }
        print_bytes(&buf[..n as usize]);
        total += n as u64;
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    stdio::attach();
    let Ok(a) = args(ptr, len) else { usage() };
    if a.get(0) == Some("-l") {
        let (Some(port), 2) = (a.get(1).and_then(parse_port), a.len()) else {
            usage()
        };
        let s = net_socket();
        if s < 0 {
            fail("socket", s);
        }
        let r = sock_bind(s as u64, [0; 4], port);
        if r < 0 {
            fail("bind", r);
        }
        let r = sock_listen(s as u64, 1);
        if r < 0 {
            fail("listen", r);
        }
        let (c, ip, p) = sock_accept(s as u64, TIMEOUT_MS);
        if c < 0 {
            fail("accept", c);
        }
        uprintln!(
            "nc: connection from {}.{}.{}.{}:{}",
            ip[0],
            ip[1],
            ip[2],
            ip[3],
            p
        );
        let total = dump(c as u64);
        uprintln!("\nnc: received {total} bytes");
        exit(0)
    }
    let (Some(host), Some(port)) = (a.get(0), a.get(1).and_then(parse_port)) else {
        usage()
    };
    let ip = match parse_ipv4(host) {
        Some(ip) => ip,
        None => match net_resolve(host, TIMEOUT_MS) {
            Ok(ip) => ip,
            Err(e) => fail("name lookup", e),
        },
    };
    let mut msg = [0u8; 256];
    let mut n = 0;
    for i in 2..a.len() {
        let w = a.get(i).unwrap_or("").as_bytes();
        if n + w.len() + 1 > msg.len() {
            usage();
        }
        if i > 2 {
            msg[n] = b' ';
            n += 1;
        }
        msg[n..n + w.len()].copy_from_slice(w);
        n += w.len();
    }
    let start = uptime_ms();
    let h = loop {
        let s = net_socket();
        if s < 0 {
            fail("socket", s);
        }
        let r = sock_connect(s as u64, ip, port, TIMEOUT_MS);
        if r == 0 {
            break s as u64;
        }
        cap_close(s as u64);
        if r != ECONNREFUSED || uptime_ms() > start + 2000 {
            fail("connect", r);
        }
        sleep_ms(100);
    };
    if n > 0 {
        let r = sock_send_all(h, &msg[..n], TIMEOUT_MS);
        if r < 0 {
            fail("send", r);
        }
    }
    let r = sock_shutdown(h);
    if r < 0 {
        fail("shutdown", r);
    }
    dump(h);
    exit(0)
}
