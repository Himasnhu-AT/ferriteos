#![no_std]
#![no_main]

use net::http::{Body, BodyError, MAX_HEAD};
use net::wget_opts::{self, OptError};
use userland::fetch::Tool;
use userland::*;

/// wget: fetches one http:// or https:// URL (no redirects followed) and reports what arrived.
///   wget [-p] [--sni NAME] [--insecure | --pin SHA256HEX | --ca-ed25519 CERTHEX] URL
///   -p                 also prints the body, with a ? for each control character except newline and tab
///   --pin HEX          https: the server's leaf certificate must have this SHA-256 (DER) and be Ed25519
///   --ca-ed25519 HEX   https: trust anchor, a DER certificate in hex; the chain must be Ed25519 only
///   --insecure         https: no authentication at all (prints a warning)
///   --sni NAME         https: the DNS name for SNI and certificate matching (required for an IP URL)
/// https needs exactly one of the three trust options: there is no default and no silent fallback.
/// ECDSA and RSA certificates cannot be verified (no such verifier exists), so most public sites
/// work only with --insecure. The kernel has no trusted wall clock, so with --ca-ed25519 the validity
/// period of the certificates is NOT checked (said on every run).
/// Prints "wget: HTTP <status>, <n> bytes, crc32 <hex>". Exit 0 for a complete 2xx response, 1 for
/// anything else (a redirect shows its Location), 2 for bad usage.
const WGET: Tool = Tool("wget");

fn usage() -> ! {
    print(
        "usage: wget [-p] [--sni NAME] [--insecure | --pin SHA256HEX | --ca-ed25519 CERTHEX] URL\n\
         \x20 -p prints the body, with a ? for each control character\n",
    );
    exit(2)
}

fn crc32(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let Ok(a) = args(ptr, len) else { usage() };
    let opts = match wget_opts::parse(a.iter()) {
        Ok(o) => o,
        Err(OptError::NoUrl) => usage(),
        Err(e) => WGET.bad_option(e),
    };
    let show = opts.show_body;
    let url = WGET.url(opts.url);
    let mut conn = WGET.connect(&url, &opts.tls());
    let mut req = [0u8; 1400];
    let Some(n) = url.request("ferrite-wget", &mut req) else {
        print("wget: request too long\n");
        exit(2)
    };
    if let Err(e) = conn.send_all(&req[..n]) {
        WGET.fail_conn("send failed", e);
    }
    let mut head = [0u8; MAX_HEAD];
    let (hd, filled) = WGET.read_head(&mut conn, &mut head);
    if let Some((a, b)) = hd.location {
        let mut out = WGET.output(false);
        print("wget: Location: ");
        out.print(&head[a..b]);
        out.end();
        print("\n");
    }
    let mut out = WGET.output(false);
    let mut body = Body::new(&hd);
    let mut crc = !0u32;
    let mut account = |chunk: &[u8], body: &mut Body, crc: &mut u32| -> bool {
        if show {
            out.print(chunk);
        }
        *crc = crc32(*crc, chunk);
        match body.feed(chunk.len()) {
            Ok(d) => d,
            Err(BodyError::TooMuch) => {
                print("wget: the server sent more than its Content-Length\n");
                exit(1)
            }
            Err(BodyError::Truncated) => exit(1),
        }
    };
    let mut done = account(&head[hd.len..filled], &mut body, &mut crc);
    let mut buf = [0u8; 4096];
    while !done {
        let n = match conn.recv(&mut buf) {
            Ok(n) => n,
            Err(e) => WGET.fail_conn("receive failed", e),
        };
        if n == 0 {
            break;
        }
        done = account(&buf[..n], &mut body, &mut crc);
    }
    out.end();
    conn.close();
    if body.finish().is_err() {
        uprintln!(
            "wget: connection closed after {} bytes: the body is incomplete",
            body.received
        );
        exit(1)
    }
    uprintln!(
        "wget: HTTP {}, {} bytes, crc32 {:08x}",
        hd.status,
        body.received,
        !crc
    );
    exit(if (200..300).contains(&hd.status) {
        0
    } else {
        1
    })
}
