#![no_std]
#![no_main]

use userland::*;

const EINVAL: i64 = -22;
const E2BIG: i64 = -7;
const EFAULT: i64 = -14;
const ENOENT: i64 = -2;

/// Starts argcheck with arguments at and past every limit. Good ones must arrive intact (argcheck
/// compares them and exits 0); malformed ones must be refused by the kernel with the right error and
/// must not start anything.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    let mut bad = 0;
    let mut children = 0;
    let max = [b'm'; spawnargs::MAX_BYTES - 1];
    let max = core::str::from_utf8(&max).unwrap();
    let good: [&[&str]; 6] = [
        &[],
        &["one"],
        &["empty-arg", "", "x", ""],
        &[
            "sixteen", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14",
            "15",
        ],
        &["utf8", "h\u{e9}llo", "\u{65e5}\u{672c}"],
        &[max],
    ];
    for a in good {
        if spawn_args("argcheck", a, NO_CAP, 0) < 0 {
            print("args-demo: a valid argument list was refused\n");
            bad += 1;
        } else {
            children += 1;
        }
    }
    // the child reads the variables its parent set (argcheck exits 1 if any differs or is missing)
    if spawn_args_env(
        "argcheck",
        &["env", "x"],
        &["GREETING=hello", "EMPTY=", "A=b=c"],
        NO_CAP,
        0,
    ) < 0
    {
        print("args-demo: a valid environment was refused\n");
        bad += 1;
    } else {
        children += 1;
    }
    // the pointer of an empty block is never looked at
    if spawn_raw("argcheck", NO_CAP, 0, 0xFFFF_FF80_4008_0000, 0) < 0 {
        bad += 1;
    } else {
        children += 1;
    }
    let mut expect = |what: &str, got: i64, want: i64| {
        if got != want {
            print("args-demo: wrong status for ");
            print(what);
            print("\n");
            bad += 1;
        }
    };
    // a hostile environment: refused by the encoder, and by the kernel when it is sent anyway
    expect(
        "an entry without a name",
        spawn_args_env("argcheck", &["env"], &["=x"], NO_CAP, 0),
        EINVAL,
    );
    expect(
        "an entry without =",
        spawn_args_env("argcheck", &["env"], &["NOEQUALS"], NO_CAP, 0),
        EINVAL,
    );
    expect(
        "a name twice",
        spawn_args_env("argcheck", &["env"], &["A=1", "A=2"], NO_CAP, 0),
        EINVAL,
    );
    expect(
        "an environment mark with no entry",
        spawn_blob("argcheck", NO_CAP, 0, b"env\0\x01\0"),
        EINVAL,
    );
    expect(
        "an environment entry without =",
        spawn_blob("argcheck", NO_CAP, 0, b"\x01\0X\0"),
        EINVAL,
    );
    expect(
        "a second environment mark",
        spawn_blob("argcheck", NO_CAP, 0, b"\x01\0A=1\0\x01\0B=2\0"),
        EINVAL,
    );
    // refused by the encoder before the kernel is involved
    expect(
        "33 arguments",
        spawn_args("argcheck", &["x"; 33], NO_CAP, 0),
        EINVAL,
    );
    // refused by the kernel
    expect(
        "unterminated",
        spawn_blob("argcheck", NO_CAP, 0, b"abc"),
        EINVAL,
    );
    expect(
        "cut in the middle",
        spawn_blob("argcheck", NO_CAP, 0, b"a\0b"),
        EINVAL,
    );
    expect(
        "invalid UTF-8",
        spawn_blob("argcheck", NO_CAP, 0, &[0xff, 0]),
        EINVAL,
    );
    expect(
        "33 empty arguments",
        spawn_blob("argcheck", NO_CAP, 0, &[0u8; 33]),
        EINVAL,
    );
    expect(
        "one byte over the limit",
        spawn_blob("argcheck", NO_CAP, 0, &[0u8; spawnargs::MAX_BYTES + 1]),
        E2BIG,
    );
    expect(
        "a huge length",
        spawn_raw("argcheck", NO_CAP, 0, 0x1_0000_0000, 1 << 40),
        E2BIG,
    );
    expect(
        "kernel pointer",
        spawn_raw("argcheck", NO_CAP, 0, 0xFFFF_FF80_4008_0000, 8),
        EFAULT,
    );
    expect(
        "unmapped pointer",
        spawn_raw("argcheck", NO_CAP, 0, 0x1_3000_0000, 8),
        EFAULT,
    );
    expect(
        "wrapping pointer",
        spawn_raw("argcheck", NO_CAP, 0, u64::MAX - 3, 8),
        EFAULT,
    );
    expect(
        "unknown program",
        spawn_args("nosuchprog", &["a"], NO_CAP, 0),
        ENOENT,
    );
    // every started child must exit 0; the refused spawns above must not have started anything
    let mut seen = 0;
    while seen < children {
        let (pid, code) = wait();
        if pid < 0 {
            print("args-demo: wait failed\n");
            exit(3);
        }
        if code != 0 {
            print("args-demo: a child saw different arguments than were sent\n");
            bad += 1;
        }
        seen += 1;
    }
    if wait().0 != ECHILD {
        print("args-demo: a refused spawn started a process\n");
        bad += 1;
    }
    if bad == 0 {
        print("args-demo: spawn arguments OK\n");
    }
    exit(bad)
}
