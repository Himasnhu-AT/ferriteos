#![no_std]
#![no_main]

use userland::errno::*;
use userland::*;

/// host: looks a name up through the DNS server the DHCP lease named and prints the IPv4 address.
///   host NAME
/// Exit 0 on success, 1 when the lookup failed, 2 on bad usage.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    stdio::attach();
    let name = match args(ptr, len) {
        Ok(a) if a.len() == 1 => a.get(0).unwrap_or(""),
        _ => {
            print("usage: host NAME\n");
            exit(2)
        }
    };
    match net_resolve(name, 5000) {
        Ok(ip) => {
            uprintln!("{name} has address {}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
            exit(0)
        }
        Err(e) => {
            let why = match e {
                ENOENT => "no such host",
                ETIMEDOUT => "timed out",
                EPERM => "network access denied",
                ENODEV => "no network device",
                ENETDOWN => "network is down: no DHCP lease",
                ENOTSUP => "name lookups are disabled: no entropy source",
                _ => "lookup failed",
            };
            uprintln!("host: {name}: {why} (error {e})");
            exit(1)
        }
    }
}
