//! The boot test of the service manager, part of login-demo: root describes services in files, and they are
//! started, stopped and restarted, as accounts that root has listed and as nobody else.
use super::{AUDITD, PATIENCE_MS, REGISTRY, arrives, ask_login_service, check, fail};
use authproto::{MANAGER_BADGE, MANAGER_SERVICE, Request as Ask, Status};
use fsproto::wire::*;
use units::wire::{MAX_MSG, Reply, Request, Shown};
use userland::fs::Fs;
use userland::*;

const LIST: &str = units::accounts::FILE;

/// What there is in /etc/units, by file, and with which mode. The program is one from the disk.
const FILES: [(&str, &[u8], u16); 9] = [
    (
        "/etc/units/web.unit",
        b"# stays until it is stopped\nrun = /bin/diskprog serve\nuser = alice\nready = told\nmemory-mib = 8\nprocesses = 2\n",
        0o644,
    ),
    (
        "/etc/units/after.unit",
        b"run = /bin/diskprog serve\nuser = alice\nready = told\nneeds = web\n",
        0o644,
    ),
    (
        "/etc/units/crash.unit",
        b"run = /bin/diskprog crash\nuser = alice\n",
        0o644,
    ),
    (
        "/etc/units/bobs.unit",
        b"run = /bin/diskprog serve\nuser = bob\n",
        0o644,
    ),
    (
        "/etc/units/auth.unit",
        b"run = /bin/diskprog serve\nuser = authd\n",
        0o644,
    ),
    (
        "/etc/units/ghost.unit",
        b"run = /bin/diskprog serve\nuser = nobody-such\n",
        0o644,
    ),
    (
        "/etc/units/noexec.unit",
        b"run = /bin/noexec\nuser = alice\nrestart = never\n",
        0o644,
    ),
    ("/etc/units/broken.unit", b"run = diskprog\n", 0o644),
    (
        "/etc/units/loose.unit",
        b"run = /bin/diskprog serve\nuser = alice\n",
        0o666,
    ),
];
const LINK: &str = "/etc/units/link.unit";

fn put(fs: &Fs, path: &str, text: &[u8], mode: u16) {
    let done = fs
        .open(path, O_WRITE | O_CREATE | O_TRUNC)
        .and_then(|f| f.write(0, text))
        .and_then(|_| fs.chmod(path, mode));
    check(done.is_ok(), "cannot write a file of the service manager's");
}

fn start_manager() -> i64 {
    let way = service_narrow(REGISTRY, MANAGER_SERVICE);
    check(way >= 0, "cannot narrow the service registry");
    let pid = spawn("svcd", way as u64, R_SEND);
    cap_close(way as u64);
    check(pid >= 0, "cannot start the service manager");
    pid
}

/// Asks the login service for the way to the service manager.
fn way_to_manager(session: u64) -> Option<u64> {
    match ask_login_service(session, &Ask::Manager) {
        (Status::ManagerHere, _, cap) if cap >= 0 => Some(cap as u64),
        (Status::NoManager, ..) => None,
        _ => fail("root's session is not lent the service manager"),
    }
}

/// Puts a request to the service manager over root's session, as `svc` does, and hands the answer to `f`.
fn svc<T>(session: u64, req: &Request, f: impl FnOnce(Reply) -> T) -> T {
    let Some(manager) = way_to_manager(session) else {
        fail("there is no service manager")
    };
    check(
        cap_derive(manager, R_SEND | R_GRANT) < 0 && cap_derive(manager, R_SEND | R_HAND) < 0,
        "a session can pass on the way to the service manager",
    );
    let mut m = [0u8; MAX_MSG];
    let n = req
        .encode(&mut m)
        .unwrap_or_else(|_| fail("cannot encode a request to the service manager"));
    let reply = ep_create() as u64;
    let tx = cap_derive(reply, R_SEND | R_GRANT) as u64;
    let sent = send_timeout(manager, &m[..n], tx, PATIENCE_MS);
    cap_close(tx);
    let (n, _) = recv_reply(reply, &mut m, PATIENCE_MS);
    cap_close(reply);
    cap_close(manager);
    check(sent == 0 && n > 0, "the service manager does not answer");
    match Reply::decode(&m[..n as usize]) {
        Ok(r) => f(r),
        Err(_) => fail("the service manager's answer does not decode"),
    }
}

/// Whether the unit is in this state now, with these words about it. In `pid` goes the number it names.
fn is(session: u64, unit: &str, want: Shown, words: &str, pid: &mut u64) -> bool {
    for index in 0.. {
        let row = svc(session, &Request::Unit { index }, |r| match r {
            Reply::Unit { name, shown, why } if name == unit => {
                let number = why.strip_prefix("pid ").and_then(|w| w.split(',').next());
                if let Some(n) = number.and_then(|n| n.parse().ok()) {
                    *pid = n;
                }
                Some(shown == want && why.contains(words))
            }
            Reply::Unit { .. } => None,
            _ => Some(false),
        });
        if let Some(is) = row {
            return is;
        }
    }
    false
}

/// Waits until [is] is true. Returns the process id it names.
fn becomes(session: u64, unit: &str, want: Shown, words: &str) -> u64 {
    let (t0, mut pid) = (uptime_ms(), 0);
    while !is(session, unit, want, words, &mut pid) {
        if uptime_ms() > t0 + PATIENCE_MS {
            uprintln!(
                "login-demo: the unit {unit} is not {}: {words}",
                want.word()
            );
            fail("a unit is not what it should be");
        }
        sleep_ms(50);
    }
    pid
}

fn done(session: u64, req: &Request) {
    let done = svc(session, req, |r| r == Reply::Done);
    check(done, "the service manager does not do what root asks");
}

/// `way_of` gives the capability of a session; `sign_in` makes one.
pub fn test(
    fs: &Fs,
    auth_ep: u64,
    sign_in: &impl Fn(&str, &[u8]) -> u64,
    way_of: &impl Fn(u64) -> u64,
) {
    let status = |to: u64, req: &Ask| {
        let (status, _, cap) = ask_login_service(to, req);
        if cap >= 0 {
            cap_close(cap as u64);
        }
        status
    };
    for (path, text, mode) in FILES {
        put(fs, path, text, mode);
    }
    put(fs, "/etc/web.unit", FILES[0].1, 0o644);
    let _ = fs.unlink(LINK);
    check(
        fs.symlink("/etc/web.unit", LINK).is_ok(),
        "cannot make a link",
    );
    put(
        fs,
        LIST,
        b"# who may run services\nalice\nauthd\nnobody-such\n",
        0o644,
    );

    let (hers, roots) = (sign_in("alice", b"wonderland"), sign_in("root", b"ferrite"));
    let (alice, root) = (way_of(hers), way_of(roots));
    check(
        way_to_manager(root).is_none(),
        "there is a service manager before one was started",
    );
    // without a service manager nobody is given a session without a password
    for way in [auth_ep, alice, root] {
        let session = Ask::UnitSession {
            unit: "web",
            user: "alice",
        };
        for req in [session, Ask::Manage, Ask::ManagerFiles] {
            check(
                status(way, &req) == Status::BadRequest,
                "the login service takes somebody else for the service manager",
            );
        }
    }
    let svcd = start_manager();
    let t0 = uptime_ms();
    loop {
        match way_to_manager(root) {
            Some(cap) => break cap_close(cap),
            None => check(
                uptime_ms() < t0 + PATIENCE_MS,
                "the service manager does not come",
            ),
        };
        sleep_ms(50);
    }
    check(
        status(alice, &Ask::Manager) == Status::Denied,
        "a session that is not root's is lent the service manager",
    );
    check(
        status(auth_ep, &Ask::Manager) == Status::BadRequest,
        "the service manager is lent without a session",
    );

    let first = becomes(root, "web", Shown::Running, "as alice");
    becomes(root, "after", Shown::Running, "as alice");
    arrives(
        fs,
        &["unit", "uid=1000", "program=web", "started", "by=svcd"],
    );
    becomes(root, "crash", Shown::Pausing, "status 3");
    becomes(
        root,
        "bobs",
        Shown::Failed,
        "bob is not in /etc/unit-accounts",
    );
    becomes(root, "auth", Shown::Failed, "account of the system");
    becomes(root, "ghost", Shown::Failed, "no account nobody-such");
    becomes(root, "noexec", Shown::Failed, "may run");
    becomes(root, "broken", Shown::Bad, "line 1");
    becomes(root, "loose", Shown::Bad, "only root can change");
    becomes(root, "link", Shown::Bad, "not a plain file");
    becomes(root, "vfsd", Shown::System, "part of the system");

    // the same answers when the service manager asks for what no file can ask for
    let manager = cap_derive_badged(auth_ep, R_SEND, MANAGER_BADGE) as u64;
    let session_of = |user| {
        let unit = "probe";
        status(manager, &Ask::UnitSession { unit, user })
    };
    check(
        session_of("root") == Status::SystemAccount
            && session_of("authd") == Status::SystemAccount
            && session_of("nobody-such") == Status::NoSuchUser
            && session_of("bob") == Status::NotListed,
        "the login service gives the service manager a session it must not have",
    );
    check(fs.chmod(LIST, 0o666).is_ok(), "cannot change a mode");
    check(
        session_of("alice") == Status::BadList,
        "a list that anybody can write counts",
    );
    check(fs.chmod(LIST, 0o644).is_ok(), "cannot change a mode");
    cap_close(manager);

    // the session of a unit is nobody's sign-in, but its account stays
    let logout = Ask::Logout { session: hers };
    check(status(auth_ep, &logout) == Status::LoggedOut, "a sign-out");
    check(
        status(root, &Ask::DeleteUser { user: "alice" }) == Status::RunsUnit,
        "the account of a running unit can be deleted",
    );

    // root stops, starts and restarts; what needs a unit goes with it
    done(root, &Request::Stop { name: "crash" });
    becomes(root, "crash", Shown::Stopped, "");
    done(root, &Request::Stop { name: "web" });
    becomes(root, "web", Shown::Stopped, "");
    becomes(root, "after", Shown::Waiting, "for web");
    arrives(fs, &["unit", "program=web", "ended", "by=root"]);
    done(root, &Request::Start { name: "web" });
    let second = becomes(root, "web", Shown::Running, "as alice");
    becomes(root, "after", Shown::Running, "as alice");
    arrives(fs, &["unit", "program=web", "started", "by=root"]);
    done(root, &Request::Restart { name: "web" });
    let t0 = uptime_ms();
    let third = loop {
        let pid = becomes(root, "web", Shown::Running, "as alice");
        if pid != second {
            break pid;
        }
        check(uptime_ms() < t0 + PATIENCE_MS, "a unit is not restarted");
        sleep_ms(50);
    };
    check(
        first != second && second != third,
        "a unit was not started anew",
    );
    for (name, words) in [("vfsd", "part of the system"), ("broken", "line 1")] {
        let refused = svc(
            root,
            &Request::Start { name },
            |r| matches!(r, Reply::Refused { why } if why.contains(words)),
        );
        check(refused, "something that is no unit was started");
    }
    let unknown = Request::Start { name: "nothing" };
    check(
        svc(root, &unknown, |r| r == Reply::NoSuchUnit),
        "a unit that is not there was started",
    );

    // an account that is taken off the list: its unit goes on, and is not started again
    put(fs, LIST, b"", 0o644);
    becomes(root, "web", Shown::Running, "as alice");
    done(root, &Request::Stop { name: "web" });
    becomes(root, "web", Shown::Stopped, "");
    let refused = svc(
        root,
        &Request::Start { name: "web" },
        |r| matches!(r, Reply::Refused { why } if why.contains("alice is not in")),
    );
    check(
        refused,
        "an account that is not listed any more runs a unit",
    );

    // a new list and a changed file count when the files are read again
    put(fs, LIST, b"alice\n", 0o644);
    put(fs, FILES[3].0, FILES[0].1, 0o644);
    done(root, &Request::Reload);
    becomes(root, "bobs", Shown::Running, "as alice");
    done(root, &Request::Stop { name: "bobs" });
    done(root, &Request::Stop { name: "web" });
    becomes(root, "bobs", Shown::Stopped, "");
    becomes(root, "web", Shown::Stopped, "");

    // it is gone: the next request is told so at once
    check(
        kill(svcd) == 0 && wait().0 == svcd,
        "cannot end the service manager",
    );
    check(
        way_to_manager(root).is_none(),
        "a service manager that has ended is lent",
    );
    let logout = Ask::Logout { session: roots };
    check(status(auth_ep, &logout) == Status::LoggedOut, "a sign-out");
    check(AUDITD.pid().is_some(), "the audit service does not run");
    // the system that starts after the tests may have the same disk
    for path in FILES
        .map(|f| f.0)
        .into_iter()
        .chain([LINK, LIST, "/etc/web.unit"])
    {
        check(fs.unlink(path).is_ok(), "cannot remove a unit's file");
    }
    for way in [alice, root] {
        cap_close(way);
    }
    uprintln!("login-demo: services run as listed accounts, and root starts and stops them");
}
