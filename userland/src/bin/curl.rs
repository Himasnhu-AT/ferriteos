#![no_std]
#![no_main]

use net::curl_opts;
use net::http::{Body, MAX_HEAD, Request};
use net::wget_opts::OptError;
use userland::fetch::Tool;
use userland::*;

/// curl: sends one request to an http:// or https:// URL and prints the body of the response.
///   curl [-i | -I] [-f] [--raw] [-X METHOD] [-H 'NAME: VALUE']... [-d DATA]...
///        [--sni NAME] [--insecure | --pin SHA256HEX | --ca-ed25519 CERTHEX] URL
///   -X METHOD         the method; without it GET, or POST with -d, or HEAD with -I
///   -H 'NAME: VALUE'  a header. It replaces the one curl sends by itself; 'NAME:' only removes that
///   -d DATA           data to send, as a form unless a Content-Type is given; several are joined with &
///   --data-raw DATA   the same for data that begins with @ (curl opens no files and refuses -d @FILE)
///   -i                prints the head of the response too
///   -I                sends HEAD and prints the head of the response
///   -f                a status of 400 or more is a failure (exit 22, no body)
///   --raw             prints what comes as it is. Without it a ? stands for each control character
///                     except newline and tab, so that a server cannot send commands to the terminal
/// The TLS options are those of wget. Redirects are not followed: -i shows the Location.
/// Exit 0 for a complete response, whatever its status, 1 for anything else, 2 for bad usage.
const CURL: Tool = Tool("curl");

fn usage() -> ! {
    print(
        "usage: curl [-i | -I] [-f] [--raw] [-X METHOD] [-H 'NAME: VALUE']... [-d DATA]...\n\
         \x20           [--sni NAME] [--insecure | --pin SHA256HEX | --ca-ed25519 CERTHEX] URL\n\
         \x20 control characters in the response are printed as ?, except with --raw\n",
    );
    exit(2)
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let Ok(a) = args(ptr, len) else { usage() };
    let opts = match curl_opts::parse(a.iter()) {
        Ok(o) => o,
        Err(OptError::NoUrl) => usage(),
        Err(OptError::DataFromFile) => {
            print("curl: -d @FILE is not supported (use --data-raw for data that begins with @)\n");
            exit(2)
        }
        Err(e) => CURL.bad_option(e),
    };
    let url = CURL.url(opts.url);
    let mut req = [0u8; 8192];
    let head = Request {
        method: opts.method,
        url: &url,
        agent: "ferrite-curl",
        headers: opts.headers.get(),
        body: opts.body(),
    };
    let Some(n) = head.write(&mut req) else {
        print("curl: the request line and headers are longer than 8192 bytes\n");
        exit(2)
    };
    let mut conn = CURL.connect(&url, &opts.tls);
    let parts = opts.body_parts().map(str::as_bytes);
    for part in core::iter::once(&req[..n]).chain(parts) {
        if let Err(e) = conn.send_all(part) {
            CURL.fail_conn("send failed", e);
        }
    }
    let mut head = [0u8; MAX_HEAD];
    let (hd, filled) = CURL.read_head(&mut conn, &mut head);
    if hd.status < 200 {
        uprintln!("curl: unexpected interim response {}", hd.status);
        exit(1)
    }
    let mut out = CURL.output(opts.raw);
    if opts.show_head {
        out.print(&head[..hd.len]);
    }
    if opts.fail && hd.status >= 400 {
        out.end();
        uprintln!("curl: the server answered {}", hd.status);
        exit(22)
    }
    let mut body = Body::answering(opts.method, &hd);
    let mut buf = [0u8; 4096];
    let mut chunk = &head[hd.len..filled];
    loop {
        out.print(chunk);
        match body.feed(chunk.len()) {
            Ok(true) => break,
            Ok(false) => {}
            Err(_) => {
                print("curl: the server sent more than it announced\n");
                exit(1)
            }
        }
        let n = match conn.recv(&mut buf) {
            Ok(n) => n,
            Err(e) => CURL.fail_conn("receive failed", e),
        };
        if n == 0 {
            break;
        }
        chunk = &buf[..n];
    }
    out.end();
    conn.close();
    if body.finish().is_err() {
        uprintln!(
            "curl: connection closed after {} bytes: the body is incomplete",
            body.received
        );
        exit(1)
    }
    exit(0)
}
