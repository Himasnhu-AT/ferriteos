#![no_std]
#![no_main]

use userland::*;

const ESRCH: i64 = -3;

/// A process can end only the processes it started. Three roles of one program:
///
/// - no argument: the parent. It starts a victim and a stranger, a second helper that starts a
///   grandchild, and checks what each may and may not do to which.
/// - `stranger PID`: the victim's brother. It may not kill the victim, its own parent or itself.
/// - `helper`: starts a grandchild and tells the parent its pid, then waits to be told to end it.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let Ok(a) = args(ptr, len) else { exit(100) };
    match (a.get(0), a.get(1)) {
        (Some("stranger"), Some(victim)) => stranger(victim),
        (Some("helper"), None) => helper(),
        (Some("sleeper"), None) => {
            sleep_ms(60_000);
            exit(0)
        }
        _ => parent(),
    }
}

fn parent() -> ! {
    let victim = spawn("spin", NO_CAP, 0);
    if victim < 0 {
        exit(1);
    }
    let victim_text = pid_text(victim);
    let stranger = spawn_args("killrules", &["stranger", victim_text.as_str()], NO_CAP, 0);
    if stranger < 0 {
        exit(2);
    }
    // the stranger's verdict is its exit status; the victim must not be the one that exits
    let (pid, code) = wait();
    if pid == victim {
        fail(3, "a process that did not start the victim ended it");
    }
    if pid != stranger || code != 0 {
        fail(4, "the stranger was not refused everywhere");
    }
    // the victim is still running, and its parent can end it, once
    if wait_timeout(100).0 != ETIMEDOUT {
        fail(5, "the victim is gone");
    }
    if kill(victim) != 0 {
        fail(6, "a parent cannot end its own child");
    }
    let (pid, code) = wait();
    if pid != victim || code != 137 {
        fail(7, "the victim did not end as killed");
    }
    if kill(victim) != ESRCH {
        fail(8, "a process that was already collected can be killed");
    }
    // a grandchild is not a child: its grandparent is refused, its parent is not
    let ep = ep_create();
    if ep < 0 {
        exit(9);
    }
    let helper = spawn_args("killrules", &["helper"], ep as u64, R_SEND);
    if helper < 0 {
        exit(10);
    }
    let mut buf = [0u8; 256];
    let (n, back) = recv_timeout(ep as u64, &mut buf, 5000);
    if n != 8 || back < 0 {
        fail(11, "the helper did not report its child");
    }
    let grandchild = i64::from_le_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]);
    if kill(grandchild) != ESRCH {
        fail(12, "a grandparent can kill a grandchild");
    }
    // the helper ends it (its own child) and exits; nothing is left running
    if send(back as u64, b"go", NO_CAP) < 0 {
        exit(13);
    }
    let (pid, code) = wait();
    if pid != helper || code != 0 {
        fail(14, "the helper did not end its own child");
    }
    if wait().0 != ECHILD {
        fail(15, "a child is left");
    }
    print("killrules: a process can only kill its own children OK\n");
    exit(0)
}

fn stranger(victim: &str) -> ! {
    let Ok(victim) = victim.parse::<i64>() else {
        exit(20)
    };
    if kill(victim) != ESRCH {
        exit(21); // killed (or could have killed) a process it did not start
    }
    // not itself, not the system, not something that never existed
    for pid in [getpid() as i64, 0, 1, 499, 500, 1 << 40, -1, i64::MIN] {
        if pid != victim && kill(pid) != ESRCH {
            exit(22);
        }
    }
    exit(0)
}

fn helper() -> ! {
    let own = ep_create();
    // handed on in a message, so it carries the right to be handed on
    let send_end = cap_derive(own as u64, R_SEND | R_GRANT);
    let grandchild = spawn_args("killrules", &["sleeper"], NO_CAP, 0);
    if own < 0 || send_end < 0 || grandchild < 0 {
        exit(30);
    }
    if send(0, &(grandchild as u64).to_le_bytes(), send_end as u64) < 0 {
        exit(31);
    }
    let mut buf = [0u8; 256];
    if recv_timeout(own as u64, &mut buf, 5000).0 != 2 {
        exit(32);
    }
    // the parent's turn to try is over: its own child, it may end
    if kill(grandchild) != 0 || wait() != (grandchild, 137) {
        exit(33);
    }
    exit(0)
}

fn fail(code: u64, what: &str) -> ! {
    print("killrules: ");
    print(what);
    print("\n");
    exit(code)
}

fn pid_text(pid: i64) -> Text {
    let mut t = Text { b: [0; 20], n: 0 };
    let mut digits = [0u8; 20];
    let (mut v, mut i) = (pid as u64, 0);
    loop {
        digits[i] = b'0' + (v % 10) as u8;
        v /= 10;
        i += 1;
        if v == 0 {
            break;
        }
    }
    while i > 0 {
        i -= 1;
        t.b[t.n] = digits[i];
        t.n += 1;
    }
    t
}

struct Text {
    b: [u8; 20],
    n: usize,
}

impl Text {
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.b[..self.n]).unwrap_or("0")
    }
}
