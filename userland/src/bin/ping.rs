#![no_std]
#![no_main]

use userland::*;

/// ping: sends ICMP echo requests to the default gateway (taken from the interface configuration)
/// and reports each round trip. Exits 0 only if
/// every request was answered.
const COUNT: u32 = 3;
const TIMEOUT_MS: u64 = 2000;

fn put_u64(mut v: u64) {
    let mut b = [0u8; 20];
    let mut i = b.len();
    loop {
        i -= 1;
        b[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    print_bytes(&b[i..]);
}

fn put_ip(ip: [u8; 4]) {
    for (i, o) in ip.iter().enumerate() {
        if i > 0 {
            print(".");
        }
        put_u64(u64::from(*o));
    }
}

fn put_i64(v: i64) {
    if v < 0 {
        print("-");
    }
    put_u64(v.unsigned_abs());
}

fn fail(msg: &str, code: i64) -> ! {
    print("ping: ");
    print(msg);
    print(" (error ");
    put_i64(code);
    print(")\n");
    exit(1)
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    stdio::attach();
    let mut info = [0u8; NET_INFO_LEN];
    match net_info(&mut info) {
        0 => {}
        ENODEV => fail("no network device", ENODEV),
        ENETDOWN => fail("network is down: no DHCP lease", ENETDOWN),
        e => fail("cannot read the interface configuration", e),
    }
    let gw = [info[8], info[9], info[10], info[11]];
    if gw == [0; 4] {
        fail("the lease names no gateway", 0);
    }
    print("ping: PING ");
    put_ip(gw);
    print(" (default gateway)\n");
    let mut replies = 0;
    for seq in 1..=COUNT {
        let r = net_ping(gw, TIMEOUT_MS);
        print("ping: ");
        if r >= 0 {
            replies += 1;
            print("reply from ");
            put_ip(gw);
            print(": seq=");
            put_u64(u64::from(seq));
            print(" time=");
            put_u64(r as u64);
            print(" ms\n");
        } else {
            print("no reply from ");
            put_ip(gw);
            print(": seq=");
            put_u64(u64::from(seq));
            print(" error ");
            put_i64(r);
            print("\n");
        }
        sleep_ms(100);
    }
    print("ping: ");
    put_u64(replies);
    print("/");
    put_u64(u64::from(COUNT));
    print(" replies from ");
    put_ip(gw);
    print("\n");
    exit(if replies == u64::from(COUNT) { 0 } else { 1 })
}
