//! Boot test of the desktop's path without a display, from the kernel's end of the link to
//! `deskd`: signing in through the login service, the EL0 shell behind the Terminal and the file
//! requests of the file manager and editor. The link is closed at the end (the daemon must stop
//! its services and exit).
//!
//! With the development accounts the session is alice's: authd checks the password, the shell runs
//! as that uid and the file service enforces that identity, a shell that prints a lot does not keep
//! the daemon from its commands, what a session left running dies at sign-out and when the shell
//! exits, and a new session replaces one that was never stopped. Without them (a release image) the
//! check is that nobody can sign in until a first password is chosen, and that it then works.
use crate::selftest::{PATIENCE_MS, next_tick};
use crate::{deskd, desktop, sched};
use alloc::{format, string::String, vec::Vec};
use deskproto::{AuthReply, FromDeskd, ToDeskd};
#[cfg(feature = "dev-accounts")]
use deskproto::{FsRep, FsReq};

/// Reads the daemon's messages until `done` accepts what has arrived; false after `ms`.
fn arrives(
    link: &mut deskd::Link,
    ms: u64,
    what: &str,
    seen: &mut Vec<FromDeskd>,
    mut done: impl FnMut(&[FromDeskd]) -> bool,
) -> bool {
    let t0 = desktop::uptime_ms();
    loop {
        link.poll(seen)
            .unwrap_or_else(|e| panic!("desktop session: {what}: {e}"));
        if done(seen) {
            return true;
        }
        if desktop::uptime_ms() >= t0 + ms {
            return false;
        }
        next_tick();
    }
}

/// Like [arrives]; panics after `ms`.
fn until(
    link: &mut deskd::Link,
    ms: u64,
    what: &str,
    seen: &mut Vec<FromDeskd>,
    done: impl FnMut(&[FromDeskd]) -> bool,
) {
    assert!(
        arrives(link, ms, what, seen, done),
        "desktop session: timed out waiting for {what}; got {} messages, the last {:?}",
        seen.len(),
        seen.last()
    );
}

fn text(seen: &[FromDeskd]) -> String {
    let mut b = Vec::new();
    for m in seen {
        if let FromDeskd::Output { data, .. } = m {
            b.extend_from_slice(data);
        }
    }
    String::from_utf8_lossy(&b).into_owned()
}

fn send(link: &mut deskd::Link, m: &ToDeskd) {
    link.send(m)
        .unwrap_or_else(|e| panic!("desktop session: {e}"));
}

#[cfg(feature = "dev-accounts")]
fn fs(link: &mut deskd::Link, id: u32, req: FsReq) -> FsRep {
    send(link, &ToDeskd::Fs { id, req });
    let mut seen = Vec::new();
    until(link, PATIENCE_MS, "a file reply", &mut seen, |s| {
        s.iter()
            .any(|m| matches!(m, FromDeskd::Fs { id: i, .. } if *i == id))
    });
    seen.into_iter()
        .find_map(|m| match m {
            FromDeskd::Fs { id: i, rep } if i == id => Some(rep),
            _ => None,
        })
        .expect("reply present")
}

/// Puts a name and password to the daemon and returns what the login service said.
fn sign_in(link: &mut deskd::Link, id: u32, unlock: bool, name: &str, password: &str) -> AuthReply {
    send(
        link,
        &ToDeskd::Auth {
            id,
            unlock,
            name: name.into(),
            password: password.as_bytes().to_vec(),
        },
    );
    let mut seen = Vec::new();
    let answer = |m: &FromDeskd| match m {
        FromDeskd::Auth { id: i, reply } if *i == id => Some(reply.clone()),
        _ => None,
    };
    until(link, 90_000, "the answer to a sign-in", &mut seen, |s| {
        s.iter().any(|m| answer(m).is_some())
    });
    seen.iter().find_map(answer).expect("answer present")
}

/// Whether `text` ends in the shell's prompt (root's is `# `).
fn at_prompt(text: &str) -> bool {
    text.ends_with("$ ") || text.ends_with("# ")
}

/// Starts the shell of a granted sign-in and waits for its prompt.
fn start(link: &mut deskd::Link, session: u32) {
    send(link, &ToDeskd::Start { session });
    let mut seen = Vec::new();
    until(link, PATIENCE_MS, "the shell prompt", &mut seen, |s| {
        s.contains(&FromDeskd::Started { session }) && at_prompt(&text(s))
    });
}

/// Types a command line and waits for the prompt that follows it.
fn command(link: &mut deskd::Link, line: &str) -> String {
    send(link, &ToDeskd::Input(format!("{line}\n").into_bytes()));
    let mut seen = Vec::new();
    until(link, PATIENCE_MS, line, &mut seen, |s| {
        text(s).contains('\n') && at_prompt(&text(s))
    });
    text(&seen)
}

#[cfg(feature = "dev-accounts")]
/// True once no live process named `name` is left. A kill only marks a process, so this waits a
/// while, reading the daemon's messages meanwhile; what is still there afterwards is killed, so a
/// failure does not leave it running.
fn all_gone(link: &mut deskd::Link, name: &str) -> bool {
    let mut seen = Vec::new();
    let gone = arrives(link, PATIENCE_MS, name, &mut seen, |_| {
        sched::live_named(name).is_empty()
    });
    for (id, _) in sched::live_named(name) {
        sched::kill(id);
    }
    gone
}

#[cfg(feature = "dev-accounts")]
/// Runs `line`, types `keys` as soon as it has printed `printed` bytes, and then ^C: the prompt must come
/// back with the status of an interrupted program, and the rest of the line must not run.
fn interrupt(
    link: &mut deskd::Link,
    line: &'static str,
    printed: usize,
    keys: &[u8],
    checks: &mut Checks,
) {
    send(
        link,
        &ToDeskd::Input(format!("{line}; echo not-reached\n").into_bytes()),
    );
    let mut seen = Vec::new();
    until(link, PATIENCE_MS, line, &mut seen, |s| {
        text(s)
            .split_once('\n')
            .is_some_and(|(_, out)| out.len() >= printed)
    });
    for part in keys.chunks(256) {
        send(link, &ToDeskd::Input(part.to_vec()));
    }
    let mut seen = Vec::new();
    send(link, &ToDeskd::Input(alloc::vec![3]));
    until(link, PATIENCE_MS, "the prompt after ^C", &mut seen, |s| {
        at_prompt(&text(s))
    });
    let after = text(&seen) + &command(link, "echo status=$?");
    checks.expect(
        after.contains("status=130") && !after.contains("not-reached"),
        line,
    );
    checks.expect(all_gone(link, "sandbox-probe"), "^C ends the program");
}

#[cfg(feature = "dev-accounts")]
/// Starts `spin` from the session's shell and waits until it exists.
fn leave_a_program_running(link: &mut deskd::Link) {
    command(link, "bg spin");
    let mut seen = Vec::new();
    until(
        link,
        PATIENCE_MS,
        "the background program",
        &mut seen,
        |_| !sched::live_named("spin").is_empty(),
    );
}

#[cfg(feature = "dev-accounts")]
/// Reads a supervised daemon's messages until one is accepted by `wanted`, keeping the supervisor
/// going meanwhile: a daemon that is lost is replaced while this waits.
fn supervised<T>(
    daemon: &mut deskd::Supervisor,
    what: &str,
    mut wanted: impl FnMut(&FromDeskd) -> Option<T>,
) -> T {
    let t0 = desktop::uptime_ms();
    loop {
        let mut seen = Vec::new();
        daemon.poll(&mut seen);
        if let Some(t) = seen.iter().find_map(&mut wanted) {
            return t;
        }
        assert!(
            daemon.coming(),
            "service supervision: {what}: the daemon was given up"
        );
        assert!(
            desktop::uptime_ms() < t0 + 120_000,
            "service supervision: timed out waiting for {what}"
        );
        sched::yield_now();
        next_tick();
    }
}

#[cfg(feature = "dev-accounts")]
/// The product's services dying under it: the file service is killed while a request is waiting for
/// its answer, then the session daemon itself is killed. Both times the client is told or the
/// services come back, and what was saved before is still on the disk.
fn supervision() {
    fn ask(daemon: &mut deskd::Supervisor, m: ToDeskd) {
        daemon
            .send(&m)
            .unwrap_or_else(|e| panic!("service supervision: {e}"));
    }
    fn accounts(daemon: &mut deskd::Supervisor) {
        supervised(daemon, "the services", |m| {
            if let FromDeskd::Ready { persistent } = m {
                assert!(
                    *persistent,
                    "service supervision: the disk was not taken up again"
                );
            }
            matches!(m, FromDeskd::Accounts { .. }).then_some(())
        });
    }
    fn session(daemon: &mut deskd::Supervisor, id: u32) {
        ask(
            daemon,
            ToDeskd::Auth {
                id,
                unlock: false,
                name: "alice".into(),
                password: b"wonderland".to_vec(),
            },
        );
        let reply = supervised(daemon, "a sign-in", |m| match m {
            FromDeskd::Auth { reply, .. } => Some(reply.clone()),
            _ => None,
        });
        assert!(
            matches!(reply, AuthReply::Granted { uid: 1000, .. }),
            "service supervision: {reply:?}"
        );
        ask(daemon, ToDeskd::Start { session: id });
        supervised(daemon, "the shell", |m| {
            (*m == FromDeskd::Started { session: id }).then_some(())
        });
    }
    fn file(daemon: &mut deskd::Supervisor, req: FsReq) -> FsRep {
        ask(daemon, ToDeskd::Fs { id: 7, req });
        supervised(daemon, "a file reply", |m| match m {
            FromDeskd::Fs { id: 7, rep } => Some(rep.clone()),
            _ => None,
        })
    }
    let kept = b"written before the file service died".to_vec();
    let write = |name: &str, data: &[u8]| FsReq::Write {
        path: format!("/home/alice/{name}"),
        offset: 0,
        truncate: true,
        data: data.to_vec(),
    };
    let read = || FsReq::Read {
        path: "/home/alice/desk-supervised.txt".into(),
        offset: 0,
        len: 100,
    };

    let mut daemon =
        deskd::Supervisor::start(true).unwrap_or_else(|e| panic!("service supervision: {e}"));
    accounts(&mut daemon);
    session(&mut daemon, 1);
    assert_eq!(
        file(&mut daemon, write("desk-supervised.txt", &kept)),
        FsRep::Wrote(kept.len() as u32)
    );

    // with the disk held the file service cannot answer a write, so it dies owing the reply
    let held = crate::virtio_blk::hold().expect("the disk is idle or becomes idle");
    let req = write("desk-never.txt", b"x");
    ask(&mut daemon, ToDeskd::Fs { id: 7, req });
    let t0 = desktop::uptime_ms();
    while crate::virtio_blk::waiters() == 0 {
        assert!(
            desktop::uptime_ms() < t0 + PATIENCE_MS,
            "service supervision: the file service never went to the disk"
        );
        sched::yield_now();
        next_tick();
    }
    let services = sched::live_named("vfsd");
    assert_eq!(services.len(), 1, "one file service is running");
    assert!(sched::kill(services[0].0));
    let rep = supervised(
        &mut daemon,
        "the answer for a dead file service",
        |m| match m {
            FromDeskd::Fs { id: 7, rep } => Some(rep.clone()),
            _ => None,
        },
    );
    // EPIPE, the dead server noticed, and not the ETIMEDOUT of the client's own deadline
    assert_eq!(
        rep,
        FsRep::Err(-32),
        "service supervision: the waiting client"
    );
    drop(held);

    accounts(&mut daemon);
    session(&mut daemon, 2);
    assert_eq!(file(&mut daemon, read()), FsRep::Data(kept.clone()));

    // the daemon itself: its file service still holds the disk and has to go first
    let first = daemon.pid().expect("a daemon is up");
    assert!(sched::kill(first));
    accounts(&mut daemon);
    assert_ne!(daemon.pid(), Some(first));
    session(&mut daemon, 3);
    assert_eq!(file(&mut daemon, read()), FsRep::Data(kept));

    ask(&mut daemon, ToDeskd::Stop);
    close(daemon.into_link().expect("a daemon is up"));
    crate::println!(
        "selftest: service supervision OK (a client of a killed file service was told, file service and session daemon were restarted, files kept)"
    );
}

#[cfg(feature = "dev-accounts")]
/// The requests of an Editor save, through the daemon and the file service it runs: a temporary
/// file, then a commit that either takes a free name or gives an existing file its contents. (Who
/// may save what is tested on the host, in libs/deskproto/tests/save.rs.)
fn editor_saves(link: &mut deskd::Link) {
    use fsproto::wire::{EACCES, EEXIST, ENOENT};
    let p = |s: &str| String::from(s);
    let temp = "/home/alice/.save~00";
    let dst = "/home/alice/desk-saved.txt";
    let mut id = 40;
    let mut ask = |link: &mut deskd::Link, req: FsReq| {
        id += 1;
        fs(link, id, req)
    };
    let create = || FsReq::Create { path: p(temp) };
    let write = |data: &[u8]| FsReq::Stage {
        path: p(temp),
        offset: 0,
        data: data.to_vec(),
    };
    let commit = |to: &str, over| FsReq::Commit {
        from: p(temp),
        to: p(to),
        over,
        private: false,
    };
    let stat = |path: &str| FsReq::Stat { path: p(path) };
    assert_eq!(ask(link, create()), FsRep::Done);
    assert_eq!(ask(link, create()), FsRep::Err(EEXIST));
    assert!(matches!(
        ask(link, stat(temp)),
        FsRep::Stat { mode: 0o600, .. }
    ));
    let taken = commit("/home/alice/desk-note.txt", None);
    assert_eq!(ask(link, taken), FsRep::Err(EEXIST));
    let FsRep::Saved(file) = ask(link, commit(dst, None)) else {
        panic!("a commit to a free name failed")
    };
    assert!(matches!(
        ask(link, stat(dst)),
        FsRep::Stat {
            size: 0,
            mode: 0o644,
            ..
        }
    ));
    assert_eq!(ask(link, create()), FsRep::Done);
    assert_eq!(ask(link, write(b"12345")), FsRep::Wrote(5));
    assert_eq!(
        ask(link, commit("/etc/passwd", Some(file))),
        FsRep::Err(EACCES)
    );
    assert_eq!(ask(link, commit(dst, Some(file))), FsRep::Saved(file));
    assert_eq!(ask(link, stat(temp)), FsRep::Err(ENOENT));
    let read = FsReq::Read {
        path: p(dst),
        offset: 0,
        len: 100,
    };
    assert_eq!(ask(link, read), FsRep::Data(b"12345".to_vec()));
    assert!(matches!(
        ask(link, stat(dst)),
        FsRep::Stat { mode: 0o644, .. }
    ));
}

#[cfg(feature = "dev-accounts")]
/// Failures of the lifecycle checks, reported together at the end.
struct Checks(Vec<&'static str>);

#[cfg(feature = "dev-accounts")]
impl Checks {
    fn expect(&mut self, ok: bool, what: &'static str) {
        if !ok {
            crate::println!("selftest: desktop session: FAILED: {what}");
            self.0.push(what);
        }
    }
}

#[cfg(feature = "dev-accounts")]
/// A shell that prints far more than fits in the pipes (built-ins, so nothing slows it down), read
/// slowly: a file request sent after the first of it must be answered long before the output ends.
fn printing_does_not_block_commands(link: &mut deskd::Link, checks: &mut Checks) {
    // what one `help` prints: the answer to a typed one, less the echoed line and the prompt
    let help = command(link, "help").len() - "help\n$ ".len();
    const PER_LINE: usize = 36;
    const LINES: usize = 10;
    let mut line = "help;".repeat(PER_LINE - 1);
    line.push_str("help\n");
    let total = help * PER_LINE * LINES;
    assert!(
        total > 64 * 1024,
        "desktop session: too little output to tell"
    );
    for _ in 0..LINES {
        send(link, &ToDeskd::Input(line.clone().into_bytes()));
    }
    let printed = |s: &[FromDeskd]| -> usize {
        s.iter()
            .map(|m| match m {
                FromDeskd::Output { data, .. } => data.len(),
                _ => 0,
            })
            .sum()
    };
    let mut seen = Vec::new();
    let slowly = |link: &mut deskd::Link, seen: &mut Vec<FromDeskd>| {
        // slower than the shell prints, as a desktop that has to repaint is
        sched::sleep_ms(10);
        link.poll_at_most(1024, seen)
            .unwrap_or_else(|e| panic!("desktop session: {e}"));
    };
    until(link, PATIENCE_MS, "the first output", &mut seen, |s| {
        printed(s) > 4096
    });
    // by now the daemon waits for room in its pipe and the shell's pipe has filled up behind it
    for _ in 0..15 {
        slowly(link, &mut seen);
    }
    send(
        link,
        &ToDeskd::Fs {
            id: 21,
            req: FsReq::Stat {
                path: "/home/alice".into(),
            },
        },
    );
    let t0 = desktop::uptime_ms();
    let answered = |s: &[FromDeskd]| {
        s.iter()
            .position(|m| matches!(m, FromDeskd::Fs { id: 21, .. }))
    };
    let at = loop {
        if let Some(at) = answered(&seen) {
            break at;
        }
        assert!(
            desktop::uptime_ms() < t0 + 120_000,
            "desktop session: no answer to a file request during output"
        );
        slowly(link, &mut seen);
    };
    checks.expect(
        printed(&seen[..at]) < total / 2,
        "commands are served while the shell prints",
    );
    until(link, 120_000, "the end of the output", &mut seen, |s| {
        printed(s) >= total && text(&s[s.len().saturating_sub(2)..]).ends_with("$ ")
    });
}

/// Starts the daemon and waits until it says what it found.
fn open_link(disk: bool) -> (deskd::Link, FromDeskd) {
    let mut link = deskd::spawn(disk).unwrap_or_else(|e| panic!("desktop session: {e}"));
    let mut seen = Vec::new();
    until(&mut link, 90_000, "the services", &mut seen, |s| {
        s.iter().any(|m| matches!(m, FromDeskd::Accounts { .. }))
    });
    assert_eq!(
        seen.first(),
        Some(&FromDeskd::Ready { persistent: disk }),
        "where the file service keeps its files"
    );
    let accounts = seen
        .into_iter()
        .find(|m| matches!(m, FromDeskd::Accounts { .. }))
        .expect("accounts present");
    (link, accounts)
}

/// Closing the link stops the daemon and its services.
fn close(link: deskd::Link) {
    let pid = link.pid;
    drop(link);
    let t0 = desktop::uptime_ms();
    while sched::snapshot().iter().any(|t| t.0 == pid) {
        assert!(
            desktop::uptime_ms() < t0 + PATIENCE_MS,
            "deskd did not exit when the link closed"
        );
        sched::yield_now();
        next_tick();
    }
}

pub fn run() {
    let (mut link, accounts) = open_link(false);
    let summary = scenario(&mut link, accounts);
    close(link);
    crate::println!("selftest: desktop session OK ({summary})");
}

/// The desktop's files are on the disk: the first boot of the persistence test (`reboot` false)
/// saves a file through the daemon, the second boot reads it back.
#[cfg(feature = "dev-accounts")]
pub fn persistence(reboot: bool) {
    if !crate::virtio_blk::present() {
        crate::println!("selftest: desktop persistence SKIPPED: no disk");
        return;
    }
    let (mut link, _) = open_link(true);
    let granted = sign_in(&mut link, 1, false, "alice", "wonderland");
    assert!(matches!(granted, AuthReply::Granted { uid: 1000, .. }));
    start(&mut link, 1);
    let path = String::from("/home/alice/desk-kept.txt");
    let text = b"saved at the desktop before a reboot".to_vec();
    if reboot {
        let len = 100;
        let read = FsReq::Read {
            path,
            offset: 0,
            len,
        };
        assert_eq!(
            fs(&mut link, 1, read),
            FsRep::Data(text),
            "a file saved at the desktop before the reboot"
        );
    } else {
        let wrote = FsRep::Wrote(text.len() as u32);
        let write = FsReq::Write {
            path,
            offset: 0,
            truncate: true,
            data: text,
        };
        assert_eq!(fs(&mut link, 1, write), wrote);
    }
    send(&mut link, &ToDeskd::Stop);
    close(link);
    if reboot {
        crate::println!(
            "selftest: desktop persistence OK (a file saved before the reboot is there)"
        );
    } else {
        crate::println!("selftest: desktop persistence: saved a file for the next boot");
        supervision();
    }
}

/// An image without the development accounts: nobody gets in until a first password is chosen.
#[cfg(not(feature = "dev-accounts"))]
fn scenario(link: &mut deskd::Link, accounts: FromDeskd) -> &'static str {
    assert_eq!(
        accounts,
        FromDeskd::Accounts {
            setup: true,
            users: Vec::new()
        },
        "a fresh system without development accounts must ask for a password"
    );
    let attempts = [("root", "ferrite"), ("alice", "guess"), ("root", "")];
    for (id, (name, password)) in (100u32..).zip(attempts) {
        assert!(
            !matches!(
                sign_in(link, id, false, name, password),
                AuthReply::Granted { .. }
            ),
            "{name} signed in to an image without built-in passwords"
        );
    }
    "no built-in password"
}

/// Root adds an account in the desktop's Terminal: once root has signed out, the login screen has it.
/// Then root deletes it, and it is gone from there.
#[cfg(not(feature = "dev-accounts"))]
fn new_account_at_the_desktop(link: &mut deskd::Link) {
    const PASSWORD: &str = "erin's own";
    /// Waits for `what` in the shell's output. What is typed as a password is not shown.
    fn shows(link: &mut deskd::Link, what: &str) {
        let mut seen = Vec::new();
        until(link, 90_000, what, &mut seen, |s| text(s).contains(what));
        assert!(!text(&seen).contains(PASSWORD), "the password is shown");
    }
    /// Signs out and returns the accounts the daemon then tells the login screen about.
    fn sign_out(link: &mut deskd::Link) -> Vec<String> {
        send(link, &ToDeskd::Stop);
        let mut seen = Vec::new();
        let users = |m: &FromDeskd| match m {
            FromDeskd::Accounts {
                setup: false,
                users,
            } => Some(users.clone()),
            _ => None,
        };
        until(link, PATIENCE_MS, "the changed accounts", &mut seen, |s| {
            s.iter().any(|m| users(m).is_some())
        });
        seen.iter().find_map(users).expect("accounts present")
    }
    send(link, &ToDeskd::Input(b"useradd erin\n".to_vec()));
    for prompt in ["New password: ", "Again: "] {
        shows(link, prompt);
        send(link, &ToDeskd::Input([PASSWORD.as_bytes(), b"\n"].concat()));
    }
    shows(link, "erin can sign in now (uid 1000");
    assert_eq!(sign_out(link), ["root", "erin"]);
    let theirs = AuthReply::Granted {
        uid: 1000,
        gid: 1000,
        home: "/home/erin".into(),
    };
    assert_eq!(sign_in(link, 6, false, "erin", PASSWORD), theirs);
    start(link, 6);
    let out = command(link, "id");
    assert!(out.contains("uid=1000 gid=1000"), "{out:?}");
    send(link, &ToDeskd::Stop);
    let root = sign_in(link, 7, false, "root", "selftest only");
    assert!(matches!(root, AuthReply::Granted { uid: 0, .. }));
    start(link, 7);
    let out = command(link, "userdel erin");
    assert!(out.contains("userdel: erin is deleted"), "{out:?}");
    assert_eq!(sign_out(link), ["root"]);
    let gone = sign_in(link, 8, false, "erin", PASSWORD);
    assert_eq!(gone, AuthReply::Denied);
    crate::println!(
        "selftest: accounts OK (one added and deleted at the desktop, the login screen follows)"
    );
}

/// The first password of an image without the development accounts, chosen through the daemon as
/// the login screen does. Runs once the kernel has its entropy source (the salt is random), on a
/// daemon of its own whose files are in memory: the password is gone with it.
#[cfg(not(feature = "dev-accounts"))]
pub fn first_password() {
    use deskproto::SetupReply;
    let (mut link, _) = open_link(false);
    let link_ref = &mut link;
    let setup = |link: &mut deskd::Link, id: u32, password: &str| {
        send(
            link,
            &ToDeskd::Setup {
                id,
                password: password.as_bytes().to_vec(),
            },
        );
        let mut seen = Vec::new();
        let answer = |m: &FromDeskd| match m {
            FromDeskd::Setup { id: i, reply } if *i == id => Some(*reply),
            _ => None,
        };
        until(
            link,
            90_000,
            "the answer to a first password",
            &mut seen,
            |s| s.iter().any(|m| answer(m).is_some()),
        );
        seen.iter().find_map(answer).expect("answer present")
    };
    assert_eq!(setup(link_ref, 1, "short"), SetupReply::TooShort);
    let chosen = "selftest only";
    match setup(link_ref, 2, chosen) {
        SetupReply::Done => {
            assert_eq!(setup(link_ref, 3, "somebody else"), SetupReply::AlreadySet);
            assert_eq!(
                sign_in(link_ref, 4, false, "root", "somebody else"),
                AuthReply::Denied
            );
            assert_eq!(
                sign_in(link_ref, 5, false, "root", chosen),
                AuthReply::Granted {
                    uid: 0,
                    gid: 0,
                    home: "/root".into()
                }
            );
            start(link_ref, 5);
            let out = command(link_ref, "echo hi from the desktop shell");
            assert!(out.contains("\nhi from the desktop shell\n"), "{out:?}");
            new_account_at_the_desktop(link_ref);
            close(link);
            crate::println!(
                "selftest: first password OK (set once through authd, then signs root in at the desktop)"
            );
        }
        SetupReply::NoEntropy => {
            close(link);
            crate::println!("selftest: first password SKIPPED: no random number source");
        }
        other => panic!("desktop session: setting the first password: {other:?}"),
    }
}

#[cfg(feature = "dev-accounts")]
fn scenario(link: &mut deskd::Link, accounts: FromDeskd) -> &'static str {
    assert_eq!(
        accounts,
        FromDeskd::Accounts {
            setup: false,
            users: ["root", "alice", "bob"].map(String::from).to_vec()
        }
    );
    let mut checks = Checks(Vec::new());
    let alice = AuthReply::Granted {
        uid: 1000,
        gid: 100,
        home: "/home/alice".into(),
    };
    let open = |link: &mut deskd::Link, session: u32| {
        assert_eq!(sign_in(link, session, false, "alice", "wonderland"), alice);
        start(link, session);
    };
    // the password is checked, by the login service
    assert_eq!(
        sign_in(link, 100, false, "alice", "not it"),
        AuthReply::Denied
    );
    // and without a sign-in there is no session, also not after a mere unlock
    assert_eq!(sign_in(link, 101, true, "alice", "wonderland"), alice);
    send(link, &ToDeskd::Start { session: 101 });
    let mut seen = Vec::new();
    until(link, PATIENCE_MS, "the refusal to start", &mut seen, |s| {
        s.iter()
            .any(|m| matches!(m, FromDeskd::Fail { session: 101, .. }))
    });
    assert!(
        sched::live_named("sh").is_empty(),
        "a shell runs without a sign-in"
    );

    open(link, 1);
    let shells = sched::live_named("sh");
    checks.expect(
        shells.len() == 1 && shells[0].1 == 1000,
        "the shell runs as the signed-in uid",
    );
    let out = command(link, "echo hi from the desktop shell");
    assert!(out.contains("\nhi from the desktop shell\n"), "{out:?}");
    // the probe checks that it and a program it starts are refused console input, and exits with 42
    command(link, "run sandbox-probe no-console");
    let out = command(link, "echo status=$?");
    checks.expect(
        out.contains("status=42"),
        "a program started from the desktop's shell cannot read the serial console",
    );

    // nor write to it: what a desktop session prints could pass for the console's login prompt
    command(link, "run sandbox-probe no-output");
    let out = command(link, "echo status=$?");
    checks.expect(
        out.contains("status=42"),
        "a program started from the desktop's shell cannot write to the serial console",
    );

    // the session has a terminal, of the size of the window, and a program can do no more with it than
    // it should; the shell reads the next lines although the program left the terminal in a bad state
    send(
        link,
        &ToDeskd::Size {
            columns: 71,
            rows: 19,
        },
    );
    let out = command(link, "run sandbox-probe terminal");
    checks.expect(
        out.contains("sandbox-probe: the terminal of a session OK, 71 by 19\n"),
        "the terminal of the session",
    );
    // ^C ends a program that prints without end, and one that never reads while its input is full
    interrupt(link, "run sandbox-probe flood", 64 * 1024, b"", &mut checks);
    let line = "0123456789\n".repeat(1000);
    let deaf = "run sandbox-probe deaf";
    interrupt(link, deaf, 20, line.as_bytes(), &mut checks);
    // a program is a part of a pipeline like any other
    let out = command(
        link,
        "run sandbox-probe flood | head -n 2 | wc -l; echo $(run hello)",
    );
    checks.expect(
        out.lines().any(|l| l.trim() == "2") && out.contains("\nhello"),
        "programs in pipelines",
    );

    // the shell can reach the login service, nothing it starts can, and a user gets nowhere there
    checks.expect(
        sched::rights_of(shells[0].0, 2) == Some(crate::ipc::R_SEND),
        "the shell may only send to the login service, and not pass that on",
    );
    command(link, "run sandbox-probe no-login-service");
    let out = command(link, "echo status=$?");
    checks.expect(
        out.contains("status=42"),
        "a program started from the desktop's shell has no way to the login service",
    );
    let out = command(link, "userdel bob");
    checks.expect(
        out.contains("userdel: bob: only root can change the accounts"),
        "a user cannot delete an account from the desktop",
    );

    // the file requests of the file manager and the editor, as alice
    let path = || String::from("/home/alice/desk-note.txt");
    let w = fs(
        link,
        1,
        FsReq::Write {
            path: path(),
            offset: 0,
            truncate: true,
            data: b"written by the desktop".to_vec(),
        },
    );
    assert_eq!(w, FsRep::Wrote(22), "write through the daemon");
    let r = fs(
        link,
        2,
        FsReq::Read {
            path: path(),
            offset: 0,
            len: 100,
        },
    );
    assert_eq!(r, FsRep::Data(b"written by the desktop".to_vec()));
    assert!(matches!(
        fs(link, 3, FsReq::Stat { path: path() }),
        FsRep::Stat {
            size: 22,
            dir: false,
            ..
        }
    ));
    assert!(matches!(
        fs(
            link,
            4,
            FsReq::Entry {
                path: "/home/alice".into(),
                index: 0
            }
        ),
        FsRep::Entry(Some(_))
    ));
    // and the shell sees the same file
    let out = command(link, "cat desk-note.txt");
    assert!(out.contains("written by the desktop"), "{out:?}");
    // her identity is enforced: no reading the password hashes, no writing in /etc
    assert_eq!(
        fs(
            link,
            5,
            FsReq::Read {
                path: "/etc/shadow".into(),
                offset: 0,
                len: 10
            }
        ),
        FsRep::Err(fsproto::wire::EACCES)
    );
    assert_eq!(
        fs(
            link,
            6,
            FsReq::Write {
                path: "/etc/evil".into(),
                offset: 0,
                truncate: true,
                data: b"x".to_vec()
            }
        ),
        FsRep::Err(fsproto::wire::EACCES)
    );

    editor_saves(link);

    printing_does_not_block_commands(link, &mut checks);

    // exit ends the session; the shell's status comes back, and what it left running is ended
    leave_a_program_running(link);
    send(link, &ToDeskd::Input(b"exit\n".to_vec()));
    let mut seen = Vec::new();
    until(link, PATIENCE_MS, "the shell to exit", &mut seen, |s| {
        s.contains(&FromDeskd::Exited {
            session: 1,
            code: 0,
        })
    });
    checks.expect(
        all_gone(link, "spin"),
        "a background program dies when its shell exits",
    );

    // a second session sees the files of the first (the file service lives for the whole boot),
    // and Stop ends it, with what it started, without the shell's help
    open(link, 2);
    assert_eq!(
        fs(
            link,
            7,
            FsReq::Read {
                path: path(),
                offset: 0,
                len: 100
            }
        ),
        FsRep::Data(b"written by the desktop".to_vec())
    );
    leave_a_program_running(link);
    send(link, &ToDeskd::Stop);
    assert_eq!(
        fs(link, 8, FsReq::Stat { path: path() }),
        FsRep::Err(fsproto::wire::EACCES),
        "after Stop nobody may use the user's identity"
    );
    checks.expect(
        all_gone(link, "spin"),
        "a background program dies when its user signs out",
    );

    // a Start while a session is still open ends that session and runs the new one
    open(link, 3);
    let old = sched::live_named("sh");
    assert_eq!(sign_in(link, 4, false, "alice", "wonderland"), alice);
    send(link, &ToDeskd::Start { session: 4 });
    let mut seen = Vec::new();
    let replaced = arrives(link, PATIENCE_MS, "the replacing shell", &mut seen, |s| {
        s.contains(&FromDeskd::Started { session: 4 }) && text(s).ends_with("$ ")
    });
    checks.expect(replaced, "a new session replaces one that was not stopped");
    if replaced {
        let now = sched::live_named("sh");
        checks.expect(
            now.len() == 1 && !old.contains(&now[0]),
            "the replaced session's shell is gone",
        );
    }
    send(link, &ToDeskd::Stop);
    checks.expect(all_gone(link, "sh"), "no shell is left after Stop");

    assert!(
        checks.0.is_empty(),
        "desktop session: {} check(s) failed: {:?}",
        checks.0.len(),
        checks.0
    );
    "sign-in through authd, EL0 shell on a terminal as alice, ^C, file requests, identity, output flood, logout and exit kill the job, restart, stop"
}
