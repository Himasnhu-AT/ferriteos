#![no_std]
#![no_main]

use userland::*;

/// Started by args-demo with arguments; the first argument names the case and fixes what the whole
/// list must be. Exits 0 only if the arguments arrive exactly as sent. Prints each argument in
/// brackets so the boot test can compare the console output too.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    stdio::attach();
    let Ok(a) = args(ptr, len) else {
        print("argcheck: undecodable arguments\n");
        exit(2)
    };
    // One write per line: concurrent programs share the console, and several small writes would
    // interleave with their output. 32 arguments of at most MAX_BYTES in total plus 3 bytes of
    // framing each fit well inside the buffer.
    let mut line = [0u8; spawnargs::MAX_BYTES + 512];
    let mut n = 0;
    let mut put = |b: &[u8]| {
        line[n..n + b.len()].copy_from_slice(b);
        n += b.len();
    };
    put(b"argcheck:");
    for s in a.iter() {
        put(b" [");
        put(s.as_bytes());
        put(b"]");
    }
    put(b"\n");
    // the environment, in a line of its own (the boot test compares it)
    if a.env_len() > 0 {
        put(b"argcheck: env");
        for (name, value) in a.env() {
            put(b" [");
            put(name.as_bytes());
            put(b"=");
            put(value.as_bytes());
            put(b"]");
        }
        put(b"\n");
    }
    print_bytes(&line[..n]);
    // the environment case: the parent set these variables, nothing else may be there
    if a.get(0) == Some("env") {
        let ok = a.len() == 2
            && a.get(1) == Some("x")
            && a.env_len() == 3
            && a.env_get("GREETING") == Some("hello")
            && a.env_get("EMPTY") == Some("")
            && a.env_get("A") == Some("b=c")
            && a.env_get("MISSING").is_none();
        exit(if ok { 0 } else { 1 })
    }
    let sixteen = [
        "sixteen", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15",
    ];
    let want: &[&str] = match a.get(0) {
        None => &[],
        Some("one") => &["one"],
        Some("empty-arg") => &["empty-arg", "", "x", ""],
        Some("sixteen") => &sixteen,
        Some("utf8") => &["utf8", "h\u{e9}llo", "\u{65e5}\u{672c}"],
        // the longest argument that fits: MAX_BYTES - 1 bytes plus its terminator
        Some(s) if s.len() == spawnargs::MAX_BYTES - 1 && s.bytes().all(|b| b == b'm') => {
            exit(if a.len() == 1 { 0 } else { 1 })
        }
        Some(_) => {
            print("argcheck: unknown case\n");
            exit(3)
        }
    };
    let same = a.len() == want.len() && want.iter().enumerate().all(|(i, w)| a.get(i) == Some(*w));
    exit(if same { 0 } else { 1 })
}
