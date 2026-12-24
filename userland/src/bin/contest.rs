#![no_std]
#![no_main]

use userland::*;

const EFAULT: i64 = -14;
const EINVAL: i64 = -22;

/// Console read edge cases that need no input: argument checks (empty and oversized buffers, hostile
/// pointers, bad timeouts) and timeouts, and who the capability for console input reaches. Runs
/// before anything feeds the console; the kernel starts it with that capability as handle 0.
/// The exit status of the child `pid`, or the error that kept it from running.
fn wait_for(pid: i64) -> i64 {
    if pid < 0 {
        return pid;
    }
    let (p, code) = wait();
    if p == pid { code } else { p }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    let mut bad = 0;
    let mut buf = [0u8; 64];
    let mut check = |name: &str, got: i64, want: i64| {
        if got != want {
            print("contest: ");
            print(name);
            print(" returned the wrong status\n");
            bad += 1;
        }
    };
    check(
        "empty buffer",
        syscall(SYS_CONSOLE_READ, buf.as_mut_ptr() as u64, 0, 0),
        EINVAL,
    );
    check(
        "buffer over the limit",
        syscall(SYS_CONSOLE_READ, buf.as_mut_ptr() as u64, 4097, 0),
        EINVAL,
    );
    check(
        "timeout over the limit",
        syscall(SYS_CONSOLE_READ, buf.as_mut_ptr() as u64, 8, 60_001),
        EINVAL,
    );
    let hostile: [u64; 8] = [
        0x4000_0000,
        0xFFFF_FF80_4008_0000,
        0xFFFF_FF80_0900_0000,
        0x0900_0000,
        0,
        0x1_3000_0000,
        u64::MAX - 4,
        0x1_0000_0000 - 8,
    ];
    for p in hostile {
        check(
            "hostile pointer",
            syscall(SYS_CONSOLE_READ, p, 16, 0),
            EFAULT,
        );
    }
    // a buffer that starts in mapped memory but runs off the end of the stack is refused as a whole
    check(
        "buffer running past the mapping",
        syscall(SYS_CONSOLE_READ, 0x1_0800_0000 - 8, 16, 0),
        EFAULT,
    );
    // nothing to read: 0 returns at once, a short timeout expires after about that long
    check("poll", console_read(&mut buf, 0), ETIMEDOUT);
    // the capability can be copied by its holder and read through
    let copy = console_cap(false);
    check("copy", i64::from(copy >= 0), 1);
    check(
        "stream read",
        stream_read(copy as u64, &mut buf, 0),
        ETIMEDOUT,
    );
    cap_close(copy as u64);
    // a child gets console input only if it is handed over: not by being started
    let plain = spawn_args("sandbox-probe", &["no-console", "quiet"], NO_CAP, 0);
    check("child without the capability", wait_for(plain), 42);
    // and a child given it without R_GRANT can read and cannot pass it on
    let holder = spawn_caps("sandbox-probe", &["console-holder"], &[(0, R_RECV)]);
    check("child with the capability", wait_for(holder), 42);
    let t0 = uptime_ms();
    check("timeout", console_read(&mut buf, 50), ETIMEDOUT);
    let waited = uptime_ms() - t0;
    if !(40..=500).contains(&waited) {
        print("contest: the 50 ms timeout took the wrong time\n");
        bad += 1;
    }
    if bad == 0 {
        print("contest: console read argument and timeout checks OK\n");
    }
    exit(bad)
}
