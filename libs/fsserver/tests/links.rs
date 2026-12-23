//! Symbolic and hard links through the file service: who may make them, what follows them.
use fsproto::wire::*;
use fsserver::*;
use perm::Cred;

const ROOT: u64 = 1;
const ALICE: u64 = 2;
const BOB: u64 = 3;
const APP: u64 = 4;

struct T {
    s: Server,
    buf: Vec<u8>,
}

impl T {
    /// /home/alice and /home/bob owned by their users, /etc/shadow readable by root only,
    /// /apps/a1 the root of the confined session APP.
    fn new() -> T {
        let mut s = Server::new(1 << 20);
        s.bind(ROOT, Cred::ROOT).unwrap();
        let v = s.vfs_mut();
        v.mkdir_p("/", "/etc", 0o755).unwrap();
        v.write_file("/", "/etc/shadow", b"secret", false).unwrap();
        v.chmod("/", "/etc/shadow", 0o600).unwrap();
        for (dir, uid) in [
            ("/home/alice", 1000),
            ("/home/bob", 1001),
            ("/apps/a1", 10_001),
        ] {
            let d = v.mkdir_p("/", dir, 0o755).unwrap();
            v.set_owner(d, uid, uid).unwrap();
        }
        s.bind(ALICE, Cred::new(1000, 1000, &[]).unwrap()).unwrap();
        s.bind(BOB, Cred::new(1001, 1001, &[]).unwrap()).unwrap();
        s.bind_confined(APP, Cred::new(10_001, 10_001, &[]).unwrap(), "/apps/a1")
            .unwrap();
        T {
            s,
            buf: vec![0; BUF_SIZE],
        }
    }
    fn call(&mut self, who: u64, r: Request) -> Reply {
        let slot = self.s.session_for(who).unwrap();
        self.s.handle(slot, r, &mut self.buf)
    }
    fn put(&mut self, who: u64, path: &str, data: &[u8]) {
        let flags = O_WRITE | O_CREATE | O_TRUNC;
        let r = self.call(who, Request::Open { flags, path });
        assert_eq!(r.status, OK, "create {path}");
        let handle = r.a as u32;
        self.buf[..data.len()].copy_from_slice(data);
        let len = data.len() as u32;
        let w = Request::Write {
            handle,
            offset: 0,
            len,
        };
        assert_eq!(self.call(who, w).status, OK);
        assert_eq!(self.call(who, Request::Close { handle }).status, OK);
    }
    fn get(&mut self, who: u64, path: &str) -> Result<Vec<u8>, i32> {
        let r = self.call(
            who,
            Request::Open {
                flags: O_READ,
                path,
            },
        );
        if r.status != OK {
            return Err(r.status);
        }
        let handle = r.a as u32;
        let n = self.call(
            who,
            Request::Read {
                handle,
                offset: 0,
                len: 4096,
            },
        );
        assert_eq!(n.status, OK);
        let data = self.buf[..n.a as usize].to_vec();
        assert_eq!(self.call(who, Request::Close { handle }).status, OK);
        Ok(data)
    }
    fn symlink(&mut self, who: u64, target: &str, path: &str) -> i32 {
        self.call(who, Request::Symlink { target, path }).status
    }
    fn link(&mut self, who: u64, from: &str, to: &str) -> i32 {
        self.call(who, Request::Link { from, to }).status
    }
    fn readlink(&mut self, who: u64, path: &str) -> Result<String, i32> {
        let r = self.call(who, Request::Readlink { path });
        if r.status != OK {
            return Err(r.status);
        }
        Ok(match r.buffered() {
            Some(n) => String::from_utf8(self.buf[..n].to_vec()).unwrap(),
            None => r.name().to_string(),
        })
    }
    fn lstat(&mut self, who: u64, path: &str) -> Result<StatInfo, i32> {
        let r = self.call(who, Request::Lstat { path });
        if r.status != OK {
            return Err(r.status);
        }
        Ok(StatInfo::from_reply(&r))
    }
}

#[test]
fn a_symlink_is_made_read_and_followed() {
    let mut t = T::new();
    t.put(ALICE, "/home/alice/f", b"data");
    assert_eq!(t.symlink(ALICE, "f", "/home/alice/l"), OK);
    assert_eq!(t.get(ALICE, "/home/alice/l").unwrap(), b"data");
    assert_eq!(t.readlink(ALICE, "/home/alice/l").unwrap(), "f");
    assert_eq!(t.lstat(ALICE, "/home/alice/l").unwrap().kind, b'l');
    let st = t.call(
        ALICE,
        Request::Stat {
            path: "/home/alice/l",
        },
    );
    assert_eq!(StatInfo::from_reply(&st).kind, b'-');
    // the link belongs to whoever made it
    let o = t.s.vfs().stat("/", "/home/alice/l", false).unwrap();
    assert_eq!((o.uid, o.gid), (1000, 1000));
    assert_eq!(t.readlink(ALICE, "/home/alice/f"), Err(EINVAL));
    assert_eq!(t.readlink(ALICE, "/home/alice/none"), Err(ENOENT));
}

#[test]
fn a_target_of_any_length_up_to_a_path_comes_back() {
    let mut t = T::new();
    for len in [1, INLINE_MAX, INLINE_MAX + 1, MAX_PATH] {
        let target = "t".repeat(len);
        let path = format!("/home/alice/l{len}");
        assert_eq!(t.symlink(ALICE, &target, &path), OK);
        assert_eq!(t.readlink(ALICE, &path).unwrap(), target);
    }
    assert_eq!(t.symlink(ALICE, "", "/home/alice/empty"), ENOENT);
}

#[test]
fn making_a_link_needs_write_access_to_the_directory_and_a_free_name() {
    let mut t = T::new();
    t.put(ALICE, "/home/alice/f", b"data");
    assert_eq!(t.symlink(BOB, "f", "/home/alice/planted"), EACCES);
    assert_eq!(t.symlink(ALICE, "elsewhere", "/home/alice/f"), EEXIST);
    assert_eq!(t.link(BOB, "/home/bob/nothing", "/home/bob/x"), ENOENT);
    t.put(BOB, "/home/bob/f", b"b");
    assert_eq!(t.link(BOB, "/home/bob/f", "/home/alice/planted"), EACCES);
    assert_eq!(t.link(BOB, "/home/bob/f", "/home/bob/f"), EEXIST);
    assert_eq!(t.lstat(ALICE, "/home/alice/planted"), Err(ENOENT));
}

#[test]
fn a_symlink_grants_nothing() {
    let mut t = T::new();
    assert_eq!(t.symlink(ALICE, "/etc/shadow", "/home/alice/s"), OK);
    assert_eq!(t.get(ALICE, "/home/alice/s"), Err(EACCES));
    assert_eq!(t.get(ROOT, "/home/alice/s").unwrap(), b"secret");
}

#[test]
fn loops_are_eloop_and_can_still_be_inspected_and_removed() {
    let mut t = T::new();
    assert_eq!(t.symlink(ALICE, "b", "/home/alice/a"), OK);
    assert_eq!(t.symlink(ALICE, "a", "/home/alice/b"), OK);
    assert_eq!(t.get(ALICE, "/home/alice/a"), Err(ELOOP));
    assert_eq!(t.readlink(ALICE, "/home/alice/a").unwrap(), "b");
    let path = "/home/alice/a";
    assert_eq!(t.call(ALICE, Request::Unlink { path }).status, OK);
}

#[test]
fn a_hard_link_is_the_same_file_and_outlives_its_first_name() {
    let mut t = T::new();
    t.put(ALICE, "/home/alice/f", b"one");
    assert_eq!(t.link(ALICE, "/home/alice/f", "/home/alice/g"), OK);
    assert_eq!(t.lstat(ALICE, "/home/alice/g").unwrap().nlink, 2);
    t.put(ALICE, "/home/alice/g", b"two");
    assert_eq!(t.get(ALICE, "/home/alice/f").unwrap(), b"two");
    let path = "/home/alice/f";
    assert_eq!(t.call(ALICE, Request::Unlink { path }).status, OK);
    assert_eq!(t.get(ALICE, "/home/alice/g").unwrap(), b"two");
    assert_eq!(t.lstat(ALICE, "/home/alice/g").unwrap().nlink, 1);
}

#[test]
fn directories_get_no_second_name() {
    let mut t = T::new();
    assert_eq!(t.link(ALICE, "/home/alice", "/home/alice/me"), EPERM);
    assert_eq!(t.link(ROOT, "/etc", "/etc2"), EPERM);
}

#[test]
fn only_ones_own_files_or_files_open_to_one_can_be_linked() {
    let mut t = T::new();
    assert_eq!(t.link(BOB, "/etc/shadow", "/home/bob/s"), EPERM);
    t.put(ALICE, "/home/alice/readable", b"r");
    assert_eq!(t.link(BOB, "/home/alice/readable", "/home/bob/r"), EPERM);
    t.s.vfs_mut()
        .chmod("/", "/home/alice/readable", 0o666)
        .unwrap();
    assert_eq!(t.link(BOB, "/home/alice/readable", "/home/bob/r"), OK);
    // somebody else's symbolic link is not a file open to anyone
    assert_eq!(t.symlink(ALICE, "readable", "/home/alice/sl"), OK);
    assert_eq!(t.link(BOB, "/home/alice/sl", "/home/bob/sl"), EPERM);
    // no search permission on the way to the source: nothing is learnt about it
    t.s.vfs_mut().chmod("/", "/home/alice", 0o700).unwrap();
    assert_eq!(t.link(BOB, "/home/alice/readable", "/home/bob/r2"), EACCES);
    assert_eq!(t.link(BOB, "/home/alice/nothere", "/home/bob/r2"), EACCES);
}

#[test]
fn a_hard_link_to_a_symlink_names_the_link() {
    let mut t = T::new();
    assert_eq!(t.symlink(ALICE, "/etc/shadow", "/home/alice/s"), OK);
    assert_eq!(t.link(ALICE, "/home/alice/s", "/home/alice/s2"), OK);
    assert_eq!(t.lstat(ALICE, "/home/alice/s2").unwrap().kind, b'l');
    assert_eq!(t.lstat(ALICE, "/home/alice/s2").unwrap().nlink, 2);
}

#[test]
fn exclusive_create_never_follows_a_symlink() {
    let mut t = T::new();
    t.put(ALICE, "/home/alice/real", b"keep");
    for (name, target) in [
        ("dangling", "not-there"),
        ("live", "real"),
        ("loop", "loop"),
    ] {
        let path = format!("/home/alice/{name}");
        assert_eq!(t.symlink(ALICE, target, &path), OK);
        for extra in [0, O_TRUNC, O_PRIVATE] {
            let flags = O_WRITE | O_CREATE | O_EXCL | extra;
            let r = t.call(ALICE, Request::Open { flags, path: &path });
            assert_eq!(r.status, EEXIST, "{name} with {flags}");
        }
        assert_eq!(t.readlink(ALICE, &path).unwrap(), target);
    }
    assert_eq!(t.lstat(ALICE, "/home/alice/not-there"), Err(ENOENT));
    assert_eq!(t.get(ALICE, "/home/alice/real").unwrap(), b"keep");
}

#[test]
fn creating_through_a_link_to_nothing_makes_the_file_it_names() {
    let mut t = T::new();
    let open = |t: &mut T, who, path: &str| {
        let flags = O_WRITE | O_CREATE;
        t.call(who, Request::Open { flags, path }).status
    };
    // relative to the directory of the link, and through a second link
    assert_eq!(t.symlink(ALICE, "made", "/home/alice/one"), OK);
    assert_eq!(t.symlink(ALICE, "/home/alice/one", "/home/alice/two"), OK);
    assert_eq!(open(&mut t, ALICE, "/home/alice/two"), OK);
    assert_eq!(t.lstat(ALICE, "/home/alice/made").unwrap().kind, b'-');
    assert_eq!(t.readlink(ALICE, "/home/alice/one").unwrap(), "made");
    // the directory the file would go into decides, not the one the link is in
    assert_eq!(t.symlink(ALICE, "/etc/planted", "/home/alice/out"), OK);
    assert_eq!(open(&mut t, ALICE, "/home/alice/out"), EACCES);
    assert_eq!(t.lstat(ROOT, "/etc/planted"), Err(ENOENT));
    // nor is a directory made on the way, or a loop followed
    assert_eq!(t.symlink(ALICE, "no/such", "/home/alice/deep"), OK);
    assert_eq!(open(&mut t, ALICE, "/home/alice/deep"), ENOENT);
    assert_eq!(t.symlink(ALICE, "loop", "/home/alice/loop"), OK);
    assert_eq!(open(&mut t, ALICE, "/home/alice/loop"), ELOOP);
    // a confined session stays in its root
    assert_eq!(t.symlink(ROOT, "/etc/planted", "/apps/a1/abs"), OK);
    assert_eq!(t.symlink(ROOT, "../planted", "/apps/a1/up"), OK);
    assert_eq!(open(&mut t, APP, "abs"), EACCES);
    assert_eq!(open(&mut t, APP, "up"), EACCES);
    assert_eq!(t.lstat(ROOT, "/apps/planted"), Err(ENOENT));
    assert_eq!(t.symlink(APP, "mine", "in"), OK);
    assert_eq!(open(&mut t, APP, "in"), OK);
    assert_eq!(t.lstat(APP, "mine").unwrap().kind, b'-');
}

#[test]
fn a_confined_session_cannot_follow_its_links_out() {
    let mut t = T::new();
    // links that point out, put in the root by someone who is not confined
    assert_eq!(t.symlink(ROOT, "/etc/shadow", "/apps/a1/abs"), OK);
    assert_eq!(t.symlink(ROOT, "../..", "/apps/a1/up"), OK);
    assert_eq!(t.symlink(APP, "me2", "me1"), OK);
    assert_eq!(t.symlink(APP, "me1", "me2"), OK);
    assert_eq!(t.get(APP, "abs"), Err(EACCES));
    assert_eq!(t.get(APP, "up/etc/shadow"), Err(EACCES));
    assert_eq!(t.get(APP, "me1"), Err(ELOOP));
    for path in ["abs", "up/etc/new"] {
        let flags = O_WRITE | O_CREATE;
        let r = t.call(APP, Request::Open { flags, path });
        assert_eq!(r.status, EACCES, "{path}");
    }
    assert_eq!(t.readlink(APP, "abs").unwrap(), "/etc/shadow");
    assert_eq!(t.get(ROOT, "/etc/shadow").unwrap(), b"secret");
    // nor can it put a link outside
    assert_eq!(t.symlink(APP, "x", "../planted"), EACCES);
    assert_eq!(t.symlink(APP, "x", "up/planted"), EACCES);
    assert_eq!(t.symlink(APP, "x", "/planted"), EINVAL);
    assert_eq!(t.readlink(APP, "../a1/abs"), Err(EACCES));
    assert_eq!(t.lstat(APP, "/etc/shadow"), Err(EINVAL));
    assert_eq!(t.lstat(APP, "up/etc/shadow"), Err(EACCES));
}

/// A program that is not confined follows links with its own rights, so what a confined one may
/// leave behind for it to follow is limited.
#[test]
fn a_confined_session_cannot_leave_a_link_that_points_out() {
    let mut t = T::new();
    for target in ["/etc/shadow", "/", "..", "../..", "a/../../b", "a/.."] {
        assert_eq!(t.symlink(APP, target, "trap"), EPERM, "{target}");
        assert_eq!(t.lstat(APP, "trap"), Err(ENOENT), "{target}");
    }
    assert_eq!(t.symlink(APP, "data/later", "ok"), OK);
    assert_eq!(t.symlink(APP, "..notdots", "ok2"), OK);
    assert_eq!(t.symlink(ALICE, "../bob", "/home/alice/b"), OK);
}

#[test]
fn a_confined_session_cannot_hard_link_what_is_outside_or_not_its_own() {
    let mut t = T::new();
    t.put(APP, "mine", b"m");
    assert_eq!(t.link(APP, "mine", "mine2"), OK);
    for from in ["../../etc/shadow", "/etc/shadow"] {
        assert_eq!(t.link(APP, from, "stolen"), EPERM, "{from}");
    }
    assert_eq!(t.symlink(ROOT, "/etc", "/apps/a1/etc"), OK);
    assert_eq!(t.link(APP, "etc/shadow", "stolen"), EPERM);
    // a file inside the root that is somebody else's, however open it is
    let v = t.s.vfs_mut();
    v.write_file("/", "/apps/a1/theirs", b"t", false).unwrap();
    v.chmod("/", "/apps/a1/theirs", 0o666).unwrap();
    assert_eq!(t.link(APP, "theirs", "stolen"), EPERM);
    assert_eq!(t.link(APP, "mine", "../out"), EACCES);
    assert_eq!(t.lstat(APP, "stolen"), Err(ENOENT));
}

#[test]
fn stat_replies_carry_the_modification_time_and_touch_moves_it() {
    let mut t = T::new();
    t.s.vfs_mut().now = 1_800_000_000;
    t.put(ALICE, "/home/alice/f", b"x");
    assert_eq!(t.symlink(ALICE, "f", "/home/alice/l"), OK);
    let path = "/home/alice/f";
    let mtime = |t: &mut T| {
        let by_path = StatInfo::from_reply(&t.call(ALICE, Request::Stat { path })).mtime;
        assert_eq!(t.lstat(ALICE, path).unwrap().mtime, by_path);
        let flags = O_READ;
        let handle = t.call(ALICE, Request::Open { flags, path }).a as u32;
        let by_handle = StatInfo::from_reply(&t.call(ALICE, Request::Fstat { handle })).mtime;
        assert_eq!(t.call(ALICE, Request::Close { handle }).status, OK);
        assert_eq!(by_handle, by_path);
        by_path
    };
    assert_eq!(mtime(&mut t), 1_800_000_000);
    t.s.vfs_mut().now = 1_800_000_060;
    assert_eq!(t.call(BOB, Request::Touch { path }).status, EACCES);
    assert_eq!(mtime(&mut t), 1_800_000_000);
    let through = "/home/alice/l";
    assert_eq!(t.call(ALICE, Request::Touch { path: through }).status, OK);
    assert_eq!(mtime(&mut t), 1_800_000_060);
    // the owner may, whatever the mode says
    t.s.vfs_mut().chmod("/", path, 0o400).unwrap();
    t.s.vfs_mut().now = 1_800_000_120;
    assert_eq!(t.call(ALICE, Request::Touch { path }).status, OK);
    assert_eq!(mtime(&mut t), 1_800_000_120);
    let gone = "/home/alice/none";
    assert_eq!(t.call(ALICE, Request::Touch { path: gone }).status, ENOENT);
}
