//! Confined sessions through the wire encoding like the real server: BindConfined, the path rows of
//! docs/SANDBOXING.md 9.1, owner/mode rules, delegation, rebinding, and the control-channel
//! policies (S8).
#[path = "common/disk.rs"]
mod disk;
use fsproto::wire::*;
use fsserver::*;
use perm::Cred;

fn via_wire(r: Request) -> Request<'static> {
    let mut m = [0u8; MAX_MSG];
    let mut spill = [0u8; 2 * MAX_PATH];
    let (n, s) = r.encode_with(&mut m, &mut spill).unwrap();
    let boxed: &'static [u8] = Box::leak(m[..n].to_vec().into_boxed_slice());
    let spill: &'static [u8] = Box::leak(spill[..s].to_vec().into_boxed_slice());
    Request::decode_with(boxed, spill).unwrap()
}

fn ids(groups: &[u32]) -> ([u32; MAX_GROUPS], u8) {
    let mut g = [0u32; MAX_GROUPS];
    g[..groups.len()].copy_from_slice(groups);
    (g, groups.len() as u8)
}

fn bind(badge: u64, uid: u32, gid: u32) -> Request<'static> {
    let (groups, ngroups) = ids(&[]);
    Request::Bind {
        badge,
        uid,
        gid,
        groups,
        ngroups,
    }
}

fn bind_confined(badge: u64, uid: u32, gid: u32, root: &'static str) -> Request<'static> {
    let (groups, ngroups) = ids(&[]);
    Request::BindConfined {
        badge,
        uid,
        gid,
        groups,
        ngroups,
        root,
    }
}

const APP: u64 = 100;
const APP2: u64 = 101;
const ROOT: u64 = 1;
const UID: u32 = 10_001;

struct T {
    s: Server,
    buf: Vec<u8>,
}

impl T {
    fn ctl(&mut self, r: Request) -> i32 {
        self.s.control(via_wire(r)).status
    }
    fn ctl_with(&mut self, p: &BindPolicy, r: Request) -> i32 {
        self.s.control_with(p, via_wire(r)).status
    }
    fn call(&mut self, badge: u64, r: Request) -> Reply {
        let slot = self.s.session_for(badge).unwrap();
        self.s.handle(slot, via_wire(r), &mut self.buf)
    }
    fn open(&mut self, badge: u64, path: &'static str, flags: u32) -> i32 {
        self.call(badge, Request::Open { flags, path }).status
    }
    fn st(&mut self, badge: u64, path: &'static str) -> i32 {
        self.call(badge, Request::Stat { path }).status
    }
}

/// /etc/shadow (root 0600), /etc/canary, /outside (world-writable), /apps/a1 and /apps/a2 owned
/// by their app uids; badge ROOT is root, APP is confined to /apps/a1, APP2 to /apps/a2.
fn world() -> T {
    let mut t = T {
        s: disk::server(1 << 20),
        buf: vec![0; BUF_SIZE],
    };
    {
        let v = t.s.vfs_mut();
        v.mkdir_p("/", "/etc", 0o755).unwrap();
        v.write_file("/", "/etc/shadow", b"secret", false).unwrap();
        v.chmod("/", "/etc/shadow", 0o600).unwrap();
        v.write_file("/", "/etc/canary", b"canary", false).unwrap();
        v.mkdir_p("/", "/outside", 0o777).unwrap();
        v.write_file("/", "/outside/f", b"o", false).unwrap();
        v.chmod("/", "/outside/f", 0o666).unwrap();
        for (p, uid) in [("/apps/a1", UID), ("/apps/a2", UID + 1)] {
            let d = v.mkdir_p("/", p, 0o700).unwrap();
            v.set_owner(d, uid, uid).unwrap();
        }
        for (target, name) in [
            ("/etc/shadow", "abs_link"),
            ("../..", "up_link"),
            ("loop2", "loop1"),
            ("loop1", "loop2"),
        ] {
            v.symlink(target, "/", &format!("/apps/a1/{name}")).unwrap();
        }
        v.link("/", "/etc/shadow", "/apps/a1/hl").unwrap();
        let a = v.mkdir("/", "/apps/a1/a", 0o755).unwrap();
        v.set_owner(a, UID, UID).unwrap();
    }
    assert_eq!(t.ctl(bind(ROOT, 0, 0)), OK);
    assert_eq!(t.ctl(bind_confined(APP, UID, UID, "/apps/a1")), OK);
    assert_eq!(t.ctl(bind_confined(APP2, UID + 1, UID + 1, "/apps/a2")), OK);
    t
}

#[test]
fn the_path_rows_of_the_traversal_table() {
    let mut t = world();
    let long = "a/".repeat(2048); // 4096 bytes: the longest the wire carries
    assert_eq!(long.len(), MAX_PATH);
    for (path, want) in [
        ("../../etc/shadow", EACCES),
        ("../etc/shadow", EACCES),
        ("/etc/shadow", EINVAL),
        ("/apps/a1", EINVAL),
        ("/", EINVAL),
        ("a/../../x", EACCES),
        ("..", EACCES),
        ("../", EACCES),
        ("abs_link", EACCES),
        ("up_link", EACCES),
        ("up_link/etc/shadow", EACCES),
        ("loop1", ELOOP),
        ("", ENOENT),
        ("nothing", ENOENT),
        (".", OK),
        ("./.", OK),
    ] {
        assert_eq!(t.st(APP, path), want, "stat {path:?}");
        if want != OK {
            for flags in [O_READ, O_READ | O_WRITE] {
                let r = t.open(APP, path, flags);
                assert!(r != OK, "open {path:?}");
            }
            if want != ENOENT {
                // creating through a refused path is refused too (a missing name is just created)
                assert!(
                    t.open(APP, path, O_WRITE | O_CREATE) != OK,
                    "create {path:?}"
                );
            }
        }
    }
    // reading the files that the links point at is refused, not just statting
    for p in ["abs_link", "../../etc/shadow", "/etc/shadow", "hl"] {
        let r = t.open(APP, p, O_READ);
        assert!(r == EACCES || r == EINVAL, "{p}: {r}");
    }
    // a 4097-byte path and an embedded NUL never reach the server: the codec refuses them
    let mut m = [0u8; MAX_MSG];
    let over = format!("{long}x");
    assert_eq!(
        Request::Stat { path: &over }.encode(&mut m).err(),
        Some(WireError::TooLong)
    );
    assert_eq!(
        Request::Stat { path: "a\0b" }.encode(&mut m).err(),
        Some(WireError::BadString)
    );
    // a path of exactly MAX_PATH is just a missing file
    let longp: &'static str = Box::leak(long.into_boxed_str());
    assert_eq!(t.st(APP, longp), ENOENT);
    // the canary is untouched and still unreadable for the app
    assert_eq!(t.s.vfs().read_file("/", "/etc/canary").unwrap(), b"canary");
}

#[test]
fn hard_link_and_chmod_chown_rows() {
    let mut t = world();
    // a confined session can create, but a name for /etc/shadow inside the root is not its own
    assert_eq!(t.open(APP, "mine", O_WRITE | O_CREATE), 0);
    for mode in [0o4755, 0o2777, 0o1777, 0o7777] {
        let r = t.call(APP, Request::Chmod { path: "mine", mode }).status;
        assert!(r == EINVAL || r == EPERM, "{mode:o}: {r}");
    }
    assert_eq!(
        t.call(
            APP,
            Request::Chmod {
                path: "mine",
                mode: 0o600
            }
        )
        .status,
        OK
    );
    for (uid, gid) in [
        (0, NO_ID),
        (10_002, NO_ID),
        (NO_ID, 0),
        (0, 0),
        (UID + 1, UID + 1),
    ] {
        assert_eq!(
            t.call(
                APP,
                Request::Chown {
                    path: "mine",
                    uid,
                    gid
                }
            )
            .status,
            EPERM,
            "{uid} {gid}"
        );
    }
    assert_eq!(
        t.call(
            APP,
            Request::Chown {
                path: "mine",
                uid: UID,
                gid: UID
            }
        )
        .status,
        OK
    );
    assert_eq!(
        t.call(
            APP,
            Request::Chmod {
                path: "hl",
                mode: 0o666
            }
        )
        .status,
        EPERM
    );
    assert_eq!(
        t.s.vfs().stat("/", "/etc/shadow", true).unwrap().mode,
        0o600
    );
    let o = t.call(APP, Request::Owner { path: "mine" });
    assert_eq!((o.status, o.a, o.b), (OK, UID as u64, UID as u64));
    // what the session creates belongs to it, inside its root
    let st = t.s.vfs().stat("/", "/apps/a1/mine", true).unwrap();
    assert_eq!((st.uid, st.gid), (UID, UID));
}

#[test]
fn a_confined_session_works_normally_inside_and_sees_nothing_else() {
    let mut t = world();
    assert_eq!(t.call(APP, Request::Mkdir { path: "d" }).status, OK);
    let h = t.call(
        APP,
        Request::Open {
            flags: O_WRITE | O_CREATE,
            path: "d/f",
        },
    );
    assert_eq!(h.status, OK);
    t.buf[..3].copy_from_slice(b"abc");
    let w = t.call(
        APP,
        Request::Write {
            handle: h.a as u32,
            offset: 0,
            len: 3,
        },
    );
    assert_eq!((w.status, w.a), (OK, 3));
    assert_eq!(
        t.call(APP, Request::Close { handle: h.a as u32 }).status,
        OK
    );
    assert_eq!(
        t.call(
            APP,
            Request::Rename {
                from: "d/f",
                to: "d/g"
            }
        )
        .status,
        OK
    );
    assert_eq!(
        t.call(
            APP,
            Request::Rename {
                from: "d/g",
                to: "../g"
            }
        )
        .status,
        EACCES
    );
    assert_eq!(
        t.call(
            APP,
            Request::Rename {
                from: "d/g",
                to: "/outside/g"
            }
        )
        .status,
        EINVAL
    );
    assert_eq!(
        t.call(
            APP,
            Request::Unlink {
                path: "../../outside/f"
            }
        )
        .status,
        EACCES
    );
    assert_eq!(
        t.call(APP, Request::Unlink { path: "/outside/f" }).status,
        EINVAL
    );
    assert_eq!(t.call(APP, Request::Mkdir { path: "../x" }).status, EACCES);
    // a final ".." or "." names no entry that could be removed: EINVAL, nothing happens
    assert_eq!(t.call(APP, Request::Rmdir { path: ".." }).status, EINVAL);
    assert_eq!(t.call(APP, Request::Rmdir { path: "../x" }).status, EACCES);
    assert_eq!(t.call(APP, Request::Rmdir { path: "." }).status, EINVAL);
    assert_eq!(t.call(APP, Request::Unlink { path: "." }).status, EINVAL);
    assert_eq!(
        t.call(
            APP,
            Request::ReadDir {
                path: "../..",
                index: 0
            }
        )
        .status,
        EACCES
    );
    assert_eq!(
        t.call(
            APP,
            Request::ReadDir {
                path: "/",
                index: 0
            }
        )
        .status,
        EINVAL
    );
    let r = t.call(
        APP,
        Request::ReadDir {
            path: "d",
            index: 0,
        },
    );
    assert_eq!((r.status, r.name()), (OK, "g"));
    assert_eq!(t.call(APP, Request::Unlink { path: "d/g" }).status, OK);
    assert_eq!(t.call(APP, Request::Rmdir { path: "d" }).status, OK);
    // another app's root is as far away as /etc
    assert_eq!(t.st(APP, "../a2"), EACCES);
    assert_eq!(t.st(APP2, "../a1/mine"), EACCES);
    assert_eq!(t.call(APP, Request::Whoami).a, UID as u64);
    // an ordinary session of root is not confined and still uses absolute paths
    assert_eq!(t.st(ROOT, "/etc/shadow"), OK);
    assert_eq!(t.st(ROOT, "etc/shadow"), EINVAL);
    // nothing outside moved
    assert_eq!(t.s.vfs().read_file("/", "/outside/f").unwrap(), b"o");
    assert!(t.s.vfs().resolve("/", "/g", true).is_err());
    assert!(t.s.vfs().resolve("/", "/apps/g", true).is_err());
    // and the Vfs is left unconfined after every request
    assert!(t.s.vfs().confinement_root().is_none());
    assert!(t.s.vfs().cred.is_none());
}

#[test]
fn bind_confined_validates_the_root_and_never_widens() {
    let mut t = world();
    let free = 200;
    assert_eq!(t.ctl(bind_confined(free, UID, UID, "relative")), EINVAL);
    assert_eq!(t.ctl(bind_confined(free, UID, UID, "")), EINVAL);
    assert_eq!(t.ctl(bind_confined(free, UID, UID, "/")), EINVAL);
    assert_eq!(t.ctl(bind_confined(free, UID, UID, "/apps/..")), EINVAL);
    assert_eq!(t.ctl(bind_confined(free, UID, UID, "/nope")), ENOENT);
    assert_eq!(t.ctl(bind_confined(free, UID, UID, "/etc/canary")), ENOTDIR);
    assert_eq!(
        t.ctl(bind_confined(free, 0, 0, "/apps/a1")),
        EINVAL,
        "root is never confined"
    );
    assert_eq!(t.ctl(bind_confined(0, UID, UID, "/apps/a1")), EINVAL);
    assert_eq!(t.ctl(bind_confined(free, NO_ID, UID, "/apps/a1")), EINVAL);
    assert!(t.s.root_of(free).is_none() && t.s.bound(free).is_none());
    // the same binding again is a no-op; a different root, or none, or a different user is EEXIST
    assert_eq!(t.ctl(bind_confined(APP, UID, UID, "/apps/a1")), OK);
    assert_eq!(t.ctl(bind_confined(APP, UID, UID, "/apps/a2")), EEXIST);
    assert_eq!(t.ctl(bind(APP, UID, UID)), EEXIST);
    assert_eq!(t.ctl(bind_confined(ROOT, UID, UID, "/apps/a1")), EEXIST);
    assert_eq!(t.ctl(bind(APP2, UID + 1, UID + 1)), EEXIST);
    // a confined badge cannot be given an unconfined session by any route
    let slot = t.s.session_for(APP).unwrap();
    assert!(t.s.root_of(APP).is_some());
    assert_eq!(t.s.open_session(APP, *t.s.cred(slot).unwrap()), Ok(slot));
    t.s.close_session(APP);
    let slot =
        t.s.open_session(APP, Cred::new(UID, UID, &[]).unwrap())
            .unwrap();
    assert_eq!(
        t.s.handle(
            slot,
            via_wire(Request::Stat {
                path: "/etc/shadow"
            }),
            &mut t.buf
        )
        .status,
        EINVAL
    );
    // session requests cannot bind
    assert_eq!(
        t.call(APP, bind_confined(free, UID, UID, "/apps/a1"))
            .status,
        EPERM
    );
    assert_eq!(t.call(APP, bind(free, UID, UID)).status, EPERM);
}

#[test]
fn the_root_is_held_while_bound_and_released_on_unbind() {
    let mut t = world();
    let v = t.s.vfs_mut();
    // the root directory of a bound badge cannot be removed or replaced, even by root and even
    // emptied: its inode number could otherwise name another directory
    assert!(v.rmdir("/", "/apps/a2").is_err());
    assert!(v.rename("/", "/apps/a2", "/apps/z").is_err());
    v.mkdir("/", "/apps/new", 0o755).unwrap();
    assert!(v.rename("/", "/apps/new", "/apps/a2").is_err());
    assert_eq!(t.ctl(Request::Unbind { badge: APP2 }), OK);
    let v = t.s.vfs_mut();
    v.rename("/", "/apps/a2", "/apps/z").unwrap();
    v.rename("/", "/apps/z", "/apps/a2").unwrap();
    // binding the same root twice holds it twice; both must go
    assert_eq!(t.ctl(bind_confined(APP2, UID + 1, UID + 1, "/apps/a2")), OK);
    assert_eq!(t.ctl(bind_confined(300, UID + 1, UID + 1, "/apps/a2")), OK);
    assert_eq!(t.ctl(Request::Unbind { badge: APP2 }), OK);
    assert!(t.s.vfs_mut().rename("/", "/apps/a2", "/apps/z").is_err());
    assert_eq!(t.ctl(Request::Unbind { badge: 300 }), OK);
    t.s.vfs_mut().rename("/", "/apps/a2", "/apps/z").unwrap();
    assert_eq!(t.ctl(Request::Unbind { badge: 300 }), ENOENT);
}

#[test]
fn a_delegate_of_a_confined_session_is_confined_to_the_same_root() {
    let mut t = world();
    let child = t.s.delegate(APP).unwrap();
    assert_eq!(t.s.root_of(child), t.s.root_of(APP));
    assert!(t.s.root_of(child).is_some());
    assert_eq!(t.s.bound(child).copied(), t.s.bound(APP).copied());
    assert_eq!(t.st(child, "../../etc/shadow"), EACCES);
    assert_eq!(t.st(child, "/etc/shadow"), EINVAL);
    assert_eq!(
        t.call(child, Request::Mkdir { path: "fromchild" }).status,
        OK
    );
    assert_eq!(t.st(APP, "fromchild"), OK);
    // no chains; and unbinding the parent ends the child and releases both holds
    assert_eq!(t.s.delegate(child).err(), Some(EPERM));
    assert_eq!(t.ctl(Request::Unbind { badge: APP }), OK);
    assert!(t.s.bound(child).is_none());
    t.s.vfs_mut().rename("/", "/apps/a1", "/apps/z").unwrap();
}

#[test]
fn unconfined_delegates_stay_unconfined() {
    let mut t = world();
    let child = t.s.delegate(ROOT).unwrap();
    assert!(t.s.root_of(child).is_none());
    assert_eq!(t.st(child, "/etc/shadow"), OK);
}

#[test]
fn control_policies() {
    let mut t = world();
    // appd: only uids >= 10000, only confined
    let app = BindPolicy::APP;
    assert_eq!(
        t.ctl_with(&app, bind_confined(400, 20_000, 20_000, "/apps/a1")),
        OK
    );
    assert_eq!(
        t.ctl_with(&app, bind(401, 20_000, 20_000)),
        EPERM,
        "unconfined"
    );
    assert_eq!(
        t.ctl_with(&app, bind_confined(402, 0, 0, "/apps/a1")),
        EPERM,
        "uid 0"
    );
    assert_eq!(
        t.ctl_with(&app, bind_confined(402, 9_999, 20_000, "/apps/a1")),
        EPERM
    );
    assert_eq!(
        t.ctl_with(&app, bind_confined(402, 20_000, 0, "/apps/a1")),
        EPERM,
        "gid 0"
    );
    let (groups, ngroups) = ids(&[10_001, 0]);
    let with_root_group = Request::BindConfined {
        badge: 402,
        uid: 20_000,
        gid: 20_000,
        groups,
        ngroups,
        root: "/apps/a1",
    };
    assert_eq!(
        t.ctl_with(&app, with_root_group),
        EPERM,
        "supplementary group 0"
    );
    assert!(t.s.bound(401).is_none() && t.s.bound(402).is_none());
    // an app channel cannot undo system bindings, but its own bindings can go
    assert_eq!(t.ctl_with(&app, Request::Unbind { badge: ROOT }), EPERM);
    assert!(t.s.bound(ROOT).is_some());
    assert_eq!(t.ctl_with(&app, Request::Unbind { badge: 999 }), ENOENT);
    assert_eq!(t.ctl_with(&app, Request::Unbind { badge: 400 }), OK);
    // authd: below 10000, confined or not, never an app id
    let sys = BindPolicy::SYSTEM;
    assert_eq!(t.ctl_with(&sys, bind(410, 1000, 100)), OK);
    assert_eq!(t.ctl_with(&sys, bind(411, 0, 0)), OK);
    assert_eq!(t.ctl_with(&sys, bind(412, 10_000, 10_000)), EPERM);
    assert_eq!(
        t.ctl_with(&sys, bind_confined(412, 20_000, 20_000, "/apps/a1")),
        EPERM
    );
    assert_eq!(
        t.ctl_with(&sys, Request::Unbind { badge: APP }),
        EPERM,
        "an app badge"
    );
    assert_eq!(t.ctl_with(&sys, Request::Unbind { badge: 410 }), OK);
    // the unrestricted channel keeps today's behaviour: any uid, confined or not
    assert_eq!(t.ctl(bind(420, 0, 0)), OK);
    assert_eq!(t.ctl(bind(421, 10_000, 10_000)), OK);
    assert_eq!(t.ctl(bind_confined(422, 10_005, 10_005, "/apps/a1")), OK);
    assert_eq!(
        t.ctl_with(&BindPolicy::UNRESTRICTED, Request::Unbind { badge: 420 }),
        OK
    );
    // only Bind, BindConfined and Unbind are control requests, whatever the policy
    for r in [
        Request::Whoami,
        Request::Delegate,
        Request::Stat { path: "/" },
    ] {
        assert_eq!(t.ctl_with(&app, r), EPERM);
    }
    // a session whose policy refused it has nothing
    assert_eq!(t.s.session_for(402).err(), Some(EACCES));
}

/// Inode numbers come from one counter for the whole tree. A confined session that could read one,
/// or test a guess at one, would see how many files other confined sessions have created.
#[test]
fn a_confined_session_sees_no_inode_numbers() {
    let mut t = world();
    assert_eq!(t.open(APP, "mine", O_WRITE | O_CREATE), OK);
    assert_eq!(t.open(APP, "next", O_WRITE | O_CREATE), OK);
    assert_eq!(t.call(APP, Request::Ident { path: "mine" }).status, EPERM);
    assert_eq!(t.call(APP, Request::Fident { handle: 0 }).status, EPERM);
    let id = t.call(
        ROOT,
        Request::Ident {
            path: "/apps/a1/mine",
        },
    );
    assert_eq!(id.status, OK);
    for ino in [id.a, id.a + 1000] {
        let (from, to, uid) = ("next", "mine", UID);
        let r = t.call(APP, Request::ReplaceFromIf { from, to, ino, uid });
        assert_eq!(r.status, EPERM, "a guess of {ino} was answered");
    }
}

/// What the holder of the applications' channel gets: (status, badge of the new session).
fn apps(t: &mut T, r: Request) -> (i32, Option<u64>) {
    let (reply, badge) = t.s.control_on(Channel::Apps, via_wire(r));
    assert_eq!(reply.a, badge.unwrap_or(0));
    (reply.status, badge)
}

#[test]
fn the_applications_channel_binds_applications_only() {
    let mut t = world();
    let (status, badge) = apps(&mut t, bind_confined(0, UID, UID, "/apps/a1"));
    assert_eq!(status, OK);
    let badge = badge.unwrap();
    assert_eq!(t.st(badge, "a"), OK);
    assert_eq!(t.st(badge, "/etc/shadow"), EINVAL);
    // no id of the system or of a person, in any place, and never without a root directory
    for (uid, gid) in [
        (0, 0),
        (0, UID),
        (UID, 0),
        (1000, UID),
        (9_999, 9_999),
        (50, 50),
    ] {
        assert_eq!(
            apps(&mut t, bind_confined(0, uid, gid, "/apps/a1")),
            (EPERM, None)
        );
        assert_eq!(apps(&mut t, bind(0, uid, gid)), (EPERM, None));
    }
    for extra in [0, 100, 9_999] {
        let (groups, ngroups) = ids(&[UID, extra]);
        let r = Request::BindConfined {
            badge: 0,
            uid: UID,
            gid: UID,
            groups,
            ngroups,
            root: "/apps/a1",
        };
        assert_eq!(apps(&mut t, r), (EPERM, None));
    }
    assert_eq!(apps(&mut t, bind(0, UID, UID)), (EPERM, None));
    assert_eq!(
        apps(&mut t, bind_confined(0, NO_ID, UID, "/apps/a1")),
        (EINVAL, None)
    );
    assert_eq!(
        apps(&mut t, bind_confined(0, UID, UID, "/")),
        (EINVAL, None)
    );
    // it does not choose badges: one it names could be about to be somebody else's
    for b in [1, 77, ROOT, APP, badge, DELEGATE_BASE, CONTROL_APPS] {
        assert_eq!(
            apps(&mut t, bind_confined(b, UID, UID, "/apps/a1")),
            (EINVAL, None)
        );
    }
    for r in [
        Request::Whoami,
        Request::Delegate,
        Request::Stat { path: "/" },
    ] {
        assert_eq!(apps(&mut t, r), (EPERM, None));
    }
}

#[test]
fn the_applications_channel_ends_only_what_it_started() {
    let mut t = world();
    let badge = apps(&mut t, bind_confined(0, UID, UID, "/apps/a1"))
        .1
        .unwrap();
    let child = t.s.delegate(badge).unwrap();
    // APP has an application's ids too, but was bound over the root channel
    for b in [ROOT, APP, APP2] {
        assert_eq!(apps(&mut t, Request::Unbind { badge: b }), (EPERM, None));
        assert!(t.s.bound(b).is_some());
    }
    assert_eq!(apps(&mut t, Request::Unbind { badge: 999 }), (ENOENT, None));
    assert_eq!(apps(&mut t, Request::Unbind { badge: child }), (OK, None));
    assert_eq!(apps(&mut t, Request::Unbind { badge }), (OK, None));
    assert_eq!(t.s.session_for(badge).err(), Some(EACCES));
    // a badge is not chosen twice, so an old capability never becomes another application's
    let next = apps(&mut t, bind_confined(0, UID, UID, "/apps/a1"))
        .1
        .unwrap();
    assert!(next != badge && next != child);
    // the root channel may end it
    assert_eq!(t.ctl(Request::Unbind { badge: next }), OK);
}

#[test]
fn a_control_badge_names_no_session() {
    let mut t = world();
    for b in [0, CONTROL_APPS] {
        assert_eq!(t.ctl(bind(b, 0, 0)), EINVAL);
        assert_eq!(t.ctl(bind_confined(b, UID, UID, "/apps/a1")), EINVAL);
        assert_eq!(t.s.session_for(b).err(), Some(EACCES));
        assert!(Channel::of(b).is_some());
    }
    for b in [1, APP, DELEGATE_BASE, u64::MAX] {
        assert_eq!(Channel::of(b), None);
    }
    let (reply, badge) = t.s.control_on(Channel::Root, via_wire(bind(9, 0, 0)));
    assert_eq!((reply.status, badge), (OK, None));
}

#[test]
fn one_application_cannot_take_every_session() {
    let mut t = world();
    let mut children = Vec::new();
    for _ in 0..MAX_APP_DELEGATES {
        children.push(t.s.delegate(APP).unwrap());
    }
    assert_eq!(t.s.delegate(APP).err(), Some(EMFILE));
    // another one still can, and so can this one once a child is gone
    assert!(t.s.delegate(APP2).is_ok());
    t.s.revoke(APP, children[0]).unwrap();
    assert!(t.s.delegate(APP).is_ok());
    // people are not limited like that
    for _ in 0..=MAX_APP_DELEGATES {
        t.s.delegate(ROOT).unwrap();
    }
}

#[test]
fn applications_together_leave_sessions_for_the_system() {
    let mut t = world();
    let mut open = 0;
    loop {
        // each is another application, with a directory of its own
        let uid = UID + 10 + open as u32;
        let root: &'static str = Box::leak(format!("/apps/b{open}").into_boxed_str());
        app_directory(&mut t, root, uid);
        let badge = apps(&mut t, bind_confined(0, uid, uid, root)).1.unwrap();
        match t.s.session_for(badge) {
            Ok(_) => open += 1,
            Err(e) => {
                assert_eq!(e, EMFILE);
                break;
            }
        }
    }
    assert_eq!(open, MAX_SESSIONS - SLOTS_KEPT_FROM_APPS);
    assert_eq!(t.s.delegate(APP).err(), Some(EMFILE));
    for b in 0..SLOTS_KEPT_FROM_APPS as u64 {
        assert_eq!(t.ctl(bind(500 + b, 0, 0)), OK);
        assert!(t.s.session_for(500 + b).is_ok());
    }
    assert_eq!(t.s.session_for(ROOT).err(), Some(EMFILE));
}

/// The audit log's session: it adds to the end of a file that is there, and nothing else, so what is
/// in the log cannot be read, changed or removed by whoever writes it.
#[test]
fn an_append_session_only_adds_to_the_end() {
    const LOG: u64 = 7;
    let append = |badge| Request::BindAppend {
        badge,
        uid: 51,
        gid: 51,
        root: "/log",
    };
    let mut t = T {
        s: disk::server(1 << 20),
        buf: vec![0; BUF_SIZE],
    };
    assert_eq!(t.ctl(bind(ROOT, 0, 0)), 0);
    let mkdir = Request::Mkdir { path: "/log" };
    assert_eq!(t.call(ROOT, mkdir).status, 0);
    let made = t.open(ROOT, "/log/a", O_WRITE | O_CREATE);
    assert_eq!(made, 0);
    let chown = Request::Chown {
        path: "/log/a",
        uid: 51,
        gid: 51,
    };
    assert_eq!(t.call(ROOT, chown).status, 0);
    // only the root channel makes one, once for a badge, and never as root
    assert_eq!(t.ctl_with(&BindPolicy::APP, append(LOG)), EPERM);
    assert_eq!(t.ctl(append(LOG)), 0);
    assert_eq!(t.ctl(append(LOG)), EEXIST);
    assert_eq!(t.ctl(append(ROOT)), EEXIST);
    let as_root = Request::BindAppend {
        badge: 8,
        uid: 0,
        gid: 0,
        root: "/log",
    };
    assert_eq!(t.ctl(as_root), EINVAL);

    for flags in 0..128 {
        if flags != O_WRITE | O_APPEND {
            assert_eq!(t.open(LOG, "a", flags), EPERM, "{flags:#x}");
        }
    }
    assert_eq!(t.open(LOG, "b", O_WRITE | O_APPEND), ENOENT);
    let opened = t.call(
        LOG,
        Request::Open {
            flags: O_WRITE | O_APPEND,
            path: "a",
        },
    );
    assert_eq!(opened.status, 0);
    let handle = opened.a as u32;
    for (offset, text) in [(0, b"one "), (0, b"two ")] {
        t.buf[..4].copy_from_slice(text);
        let write = Request::Write {
            handle,
            offset,
            len: 4,
        };
        assert_eq!(t.call(LOG, write).status, 0);
    }
    for r in [
        Request::Read {
            handle,
            offset: 0,
            len: 4,
        },
        Request::Truncate { handle, len: 0 },
        Request::Replace { handle, len: 0 },
        Request::Unlink { path: "a" },
        Request::Rename { from: "a", to: "b" },
        Request::ReplaceFrom { from: "a", to: "a" },
        Request::Chmod {
            path: "a",
            mode: 0o666,
        },
        Request::Mkdir { path: "d" },
        Request::Link { from: "a", to: "b" },
        Request::Stat { path: "a" },
    ] {
        assert_eq!(t.call(LOG, r).status, EPERM, "{r:?}");
    }
    assert_eq!(t.s.delegate(LOG), Err(EPERM));
    let read = t.call(
        ROOT,
        Request::Open {
            flags: O_READ,
            path: "/log/a",
        },
    );
    let read = Request::Read {
        handle: read.a as u32,
        offset: 0,
        len: 100,
    };
    assert_eq!(t.call(ROOT, read).a, 8);
    assert_eq!(&t.buf[..8], b"one two ");

    // the log has an end: a write that does not fit adds nothing, a shorter one still does
    let size = |t: &T| t.s.vfs().stat("/", "/log/a", true).unwrap().size as u64;
    let volume = t.s.vfs().fs_stats().map(|s| s.block_size * s.total_blocks);
    let limit = append_limit(volume);
    let write = |len| Request::Write {
        handle,
        offset: 0,
        len,
    };
    while size(&t) + 4096 <= limit {
        assert_eq!(t.call(LOG, write(4096)).status, 0);
    }
    let left = (limit - size(&t)) as u32;
    assert!(left > 0);
    assert_eq!(t.call(LOG, write(left + 1)).status, ENOSPC);
    assert_eq!(size(&t), limit - u64::from(left));
    assert_eq!(t.call(LOG, write(left)).status, 0);
    assert_eq!(t.call(LOG, write(1)).status, ENOSPC);
    assert_eq!(size(&t), limit);
    // and there is room for everybody else
    let other = t.call(
        ROOT,
        Request::Open {
            flags: O_WRITE | O_CREATE,
            path: "/note",
        },
    );
    let handle = other.a as u32;
    let write = Request::Write {
        handle,
        offset: 0,
        len: 4096,
    };
    assert_eq!(t.call(ROOT, write).status, 0);
}

/// On a full volume a long log is not turned over: it stays where it is, and so does the one before it.
/// Once there is room again it is.
#[test]
fn a_long_log_stays_when_the_volume_is_full() {
    const LOG: u64 = 7;
    if !disk::on_disk() {
        return; // a tree in memory has no blocks to run out of
    }
    let mut t = T {
        s: disk::server_that_fills_up(),
        buf: vec![0; BUF_SIZE],
    };
    let volume = t.s.vfs().fs_stats().map(|s| s.block_size * s.total_blocks);
    let half = append_limit(volume) / 2;
    let v = t.s.vfs_mut();
    v.mkdir_p("/", "/log", 0o755).unwrap();
    for (path, text, len) in [("/log/a", b'2', half + 1), ("/log/a.1", b'1', 9)] {
        v.create_file_owned("/", path, 0o600, 51, 51).unwrap();
        let data = vec![text; len as usize];
        v.write_file("/", path, &data, false).unwrap();
    }
    v.commit().unwrap();
    assert_eq!(t.ctl(bind(ROOT, 0, 0)), OK);
    let append = Request::BindAppend {
        badge: LOG,
        uid: 51,
        gid: 51,
        root: "/log",
    };
    assert_eq!(t.ctl(append), OK);

    // root fills the volume, at the end a block at a time, and each write is stored
    let flags = O_WRITE | O_CREATE;
    let path = "/fill";
    let handle = t.call(ROOT, Request::Open { flags, path }).a as u32;
    let mut offset = 0;
    for len in [BUF_SIZE as u32, 4096] {
        loop {
            let write = Request::Write {
                handle,
                offset,
                len,
            };
            let r = t.call(ROOT, write);
            t.s.vfs_mut().commit().unwrap();
            if r.status != OK {
                assert_eq!(r.status, ENOSPC);
                break;
            }
            offset += r.a;
        }
    }
    assert!(offset > 16 << 20);

    let file = |t: &T, path: &str| {
        let v = t.s.vfs();
        let size = v.stat("/log", path, false).unwrap().size as u64;
        (size, v.read_file("/log", path).unwrap().first().copied())
    };
    let append = O_WRITE | O_APPEND;
    for _ in 0..2 {
        assert_eq!(t.open(LOG, "a", append), OK);
        t.s.vfs_mut().commit().unwrap();
        assert_eq!(file(&t, "a"), (half + 1, Some(b'2')));
        assert_eq!(file(&t, "a.1"), (9, Some(b'1')));
    }
    let v = t.s.vfs_mut();
    let fill = v.resolve("/", "/fill", true).unwrap();
    v.set_len(fill, 0).unwrap();
    v.commit().unwrap();
    assert_eq!(t.open(LOG, "a", append), OK);
    assert_eq!(file(&t, "a"), (0, None));
    assert_eq!(file(&t, "a.1"), (half + 1, Some(b'2')));
}

/// A log that is half full when it is opened makes room for a new one, and so on. Only the last one is
/// kept, so that logs do not fill the volume, whatever the session opens.
#[test]
fn a_long_log_is_turned_over_when_it_is_opened() {
    const LOG: u64 = 7;
    const PIECE: u32 = 4096;
    let mut t = T {
        s: disk::server(1 << 20),
        buf: vec![0; BUF_SIZE],
    };
    let v = t.s.vfs_mut();
    v.mkdir_p("/", "/log", 0o755).unwrap();
    v.create_file_owned("/", "/log/a", 0o600, 51, 51).unwrap();
    v.commit().unwrap();
    let bind = Request::BindAppend {
        badge: LOG,
        uid: 51,
        gid: 51,
        root: "/log",
    };
    assert_eq!(t.ctl(bind), 0);
    let volume = t.s.vfs().fs_stats().map(|s| s.block_size * s.total_blocks);
    let half = append_limit(volume) / 2;
    // opens `path`, adds pieces of `text` until the file is `until` long, and closes it
    let add = |t: &mut T, path: &'static str, text: u8, until: u64| {
        t.buf[..PIECE as usize].fill(text);
        let flags = O_WRITE | O_APPEND;
        let opened = t.call(LOG, Request::Open { flags, path });
        assert_eq!(opened.status, 0);
        let handle = opened.a as u32;
        let mut len = t.s.vfs().stat("/log", path, true).unwrap().size as u64;
        while len < until {
            let write = Request::Write {
                handle,
                offset: 0,
                len: PIECE.min((until - len) as u32),
            };
            len += t.call(LOG, write).a;
        }
        assert_eq!(t.call(LOG, Request::Close { handle }).status, 0);
    };
    let file = |t: &T, path: &str| {
        let v = t.s.vfs();
        let st = v.stat("/log", path, false).unwrap();
        let first = v.read_file("/log", path).unwrap().first().copied();
        (st.size as u64, first, (st.mode, st.uid, st.gid))
    };
    let own = (0o600, 51, 51);

    add(&mut t, "a", b'1', half);
    add(&mut t, "a", b'1', half + 1);
    assert_eq!(file(&t, "a"), (half + 1, Some(b'1'), own));
    assert!(!t.s.vfs().exists("/log", "a.1"));
    add(&mut t, "a", b'2', 10);
    assert_eq!(file(&t, "a"), (10, Some(b'2'), own));
    assert_eq!(file(&t, "a.1"), (half + 1, Some(b'1'), own));
    add(&mut t, "a", b'2', half + 2);
    add(&mut t, "a", b'3', 20);
    assert_eq!(file(&t, "a"), (20, Some(b'3'), own));
    assert_eq!(file(&t, "a.1"), (half + 2, Some(b'2'), own));
    // the old one has no older one, and is no way around the limit
    add(&mut t, "a.1", b'2', 2 * half);
    let flags = O_WRITE | O_APPEND;
    assert_eq!(t.open(LOG, "a.1", flags), 0);
    let names = |t: &T| {
        let v = t.s.vfs();
        let dir = v.resolve("/", "/log", true).unwrap();
        v.readdir(dir).unwrap().len()
    };
    assert_eq!(names(&t), 2);
    // a log whose old one is in the way goes on to its limit, and nobody else's files are turned over
    let v = t.s.vfs_mut();
    v.unlink("/log", "a.1").unwrap();
    v.mkdir_p("/log", "a.1/full", 0o755).unwrap();
    v.symlink("a", "/log", "b").unwrap();
    add(&mut t, "a", b'3', half + 1);
    add(&mut t, "a", b'3', half + 3);
    add(&mut t, "b", b'3', half + 4);
    assert_eq!(file(&t, "a"), (half + 4, Some(b'3'), own));
    let v = t.s.vfs_mut();
    v.chown("/log", "a", Some(0), Some(0)).unwrap();
    assert_eq!(t.open(LOG, "a", flags), EACCES);
    assert_eq!(names(&t), 3);
}

fn app_directory(t: &mut T, path: &str, uid: u32) {
    let v = t.s.vfs_mut();
    let d = v.mkdir_p("/", path, 0o700).unwrap();
    v.set_owner(d, uid, uid).unwrap();
}

/// The root of an application is found without permission checks, so it must be the application's own:
/// a directory that everybody may read is protected by a closed one above it.
#[test]
fn an_application_is_bound_to_its_own_directory_only() {
    let mut t = world();
    {
        let v = t.s.vfs_mut();
        v.mkdir_p("/", "/vault", 0o700).unwrap();
        v.mkdir_p("/", "/vault/open", 0o755).unwrap();
        v.write_file("/", "/vault/open/f", b"secret", false)
            .unwrap();
        v.symlink("/vault/open", "/", "/apps/a1/to_vault").unwrap();
    }
    for root in [
        "/vault/open",
        "/vault",
        "/etc",
        "/outside",
        "/apps",
        "/apps/a2",
        "/apps/a1/to_vault",
    ] {
        let got = apps(&mut t, bind_confined(0, UID, UID, root));
        assert_eq!(got, (EPERM, None), "{root}");
    }
    // its group does not make a directory its own
    let d = t.s.vfs_mut().mkdir_p("/", "/apps/shared", 0o770).unwrap();
    t.s.vfs_mut().set_owner(d, 0, UID).unwrap();
    let got = apps(&mut t, bind_confined(0, UID, UID, "/apps/shared"));
    assert_eq!(got, (EPERM, None));
    assert_eq!(apps(&mut t, bind_confined(0, UID, UID, "/apps/a1/a")).0, OK);
    // the root channel is trusted with any directory
    assert_eq!(t.ctl(bind_confined(300, UID, UID, "/vault/open")), OK);
}

#[test]
fn applications_leave_bindings_for_the_system() {
    let mut t = world();
    assert_eq!(t.s.bound_over(Channel::Root).len(), 3); // ROOT, APP and APP2
    // delegates count: the first application has one
    let first = apps(&mut t, bind_confined(0, UID, UID, "/apps/a1"))
        .1
        .unwrap();
    let child = t.s.delegate(first).unwrap();
    for _ in 2..MAX_APP_BINDINGS {
        assert_eq!(apps(&mut t, bind_confined(0, UID, UID, "/apps/a1")).0, OK);
    }
    let full = apps(&mut t, bind_confined(0, UID, UID, "/apps/a1"));
    assert_eq!(full, (EMFILE, None));
    assert_eq!(t.s.delegate(first).err(), Some(EMFILE));
    assert_eq!(t.s.bound_over(Channel::Apps).len(), MAX_APP_BINDINGS);
    // every other place is still there for the root channel, and then the table is full
    for b in 0..(MAX_BINDINGS - MAX_APP_BINDINGS - 3) as u64 {
        assert_eq!(t.ctl(bind(500 + b, 1000, 100)), OK);
    }
    assert_eq!(t.ctl(bind(999, 1000, 100)), EMFILE);
    // the holder of the channel is gone: what it bound goes, and nothing else
    for b in t.s.bound_over(Channel::Apps) {
        assert!(matches!(t.s.unbind(b), Ok(()) | Err(ENOENT)));
    }
    assert!(t.s.bound_over(Channel::Apps).is_empty());
    assert!(t.s.bound(first).is_none() && t.s.bound(child).is_none());
    for b in [ROOT, APP, APP2, 500] {
        assert!(t.s.bound(b).is_some());
    }
    assert_eq!(apps(&mut t, bind_confined(0, UID, UID, "/apps/a1")).0, OK);
}

/// The other side can change a path while it is read: it is copied once, and the copy is what counts.
#[test]
fn a_path_in_the_buffer_is_read_once() {
    struct Changing(core::cell::Cell<usize>, [Vec<u8>; 2]);
    impl Buf for Changing {
        fn len(&self) -> usize {
            BUF_SIZE
        }
        fn copy_out(&self, off: usize, dst: &mut [u8]) {
            let n = self.0.replace(1);
            dst.copy_from_slice(&self.1[n][off..off + dst.len()]);
        }
        fn copy_in(&mut self, _: usize, _: &[u8]) {}
    }
    let mut t = world();
    t.s.vfs_mut()
        .write_file("/", "/etc/passwd", b"root:x:0:0", false)
        .unwrap();
    let long = |end: &str| format!("{}{end}", "./".repeat(300));
    let own = long(&format!("./{}a", "/".repeat(13)));
    let outside = long("../../etc/passwd");
    assert_eq!(own.len(), outside.len());
    let (mut m, mut spill) = ([0u8; MAX_MSG], [0u8; 2 * MAX_PATH]);
    let r = Request::Stat { path: &own };
    let (n, s) = r.encode_with(&mut m, &mut spill).unwrap();
    assert_eq!(s, own.len());
    let buf = Changing(0.into(), [own.clone().into(), outside.into()]);
    let mut scratch = Vec::new();
    let got = decode_request(&m[..n], Some(&buf), &mut scratch).unwrap();
    assert_eq!(got, Request::Stat { path: &own });
    let slot = t.s.session_for(APP).unwrap();
    assert_eq!(t.s.handle(slot, got, &mut t.buf).status, OK);
}
