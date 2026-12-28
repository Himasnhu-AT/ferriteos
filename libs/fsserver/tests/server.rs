#[path = "common/disk.rs"]
mod disk;
use fsproto::wire::*;
use fsserver::*;

const A: u64 = 1;
const B: u64 = 2;

struct T {
    s: Server,
    buf: Vec<u8>,
}

impl T {
    fn new() -> T {
        T {
            s: disk::server(1 << 20),
            buf: vec![0; BUF_SIZE],
        }
    }
    fn call(&mut self, badge: u64, r: Request) -> Reply {
        let slot = self.s.open_session(badge, perm::Cred::ROOT).unwrap();
        // through the wire format, as the real server sees it
        let mut m = [0u8; MAX_MSG];
        let n = r.encode(&mut m).unwrap();
        let req = Request::decode(&m[..n]).unwrap();
        self.s.handle(slot, req, &mut self.buf)
    }
    fn open(&mut self, badge: u64, path: &str, flags: u32) -> u32 {
        let r = self.call(badge, Request::Open { flags, path });
        assert_eq!(r.status, OK, "open {path}");
        r.a as u32
    }
    fn put(&mut self, badge: u64, h: u32, off: u64, data: &[u8]) -> Reply {
        self.buf[..data.len()].copy_from_slice(data);
        self.call(
            badge,
            Request::Write {
                handle: h,
                offset: off,
                len: data.len() as u32,
            },
        )
    }
    fn get(&mut self, badge: u64, h: u32, off: u64, len: u32) -> Vec<u8> {
        let r = self.call(
            badge,
            Request::Read {
                handle: h,
                offset: off,
                len,
            },
        );
        assert_eq!(r.status, OK);
        self.buf[..r.a as usize].to_vec()
    }
}

#[test]
fn create_write_read_stat() {
    let mut t = T::new();
    assert_eq!(t.call(A, Request::Mkdir { path: "/d" }).status, OK);
    let h = t.open(A, "/d/f", O_READ | O_WRITE | O_CREATE);
    let put = t.put(A, h, 0, b"hello world");
    assert_eq!((put.a, put.b), (11, 11), "how much, and where it ended");
    let end = t.open(A, "/d/f", O_WRITE | O_APPEND);
    assert_eq!(t.put(A, end, 0, b"").b, 11);
    assert_eq!(t.get(A, h, 6, 100), b"world");
    assert_eq!(t.get(A, h, 11, 10), b"", "EOF");
    let st = StatInfo::from_reply(&t.call(A, Request::Fstat { handle: h }));
    assert_eq!((st.size, st.kind), (11, b'-'));
    let st = StatInfo::from_reply(&t.call(A, Request::Stat { path: "/d" }));
    assert_eq!(st.kind, b'd');
    assert_eq!(t.call(A, Request::Close { handle: h }).status, OK);
    assert_eq!(
        t.call(A, Request::Close { handle: h }).status,
        EBADF,
        "double close"
    );
}

#[test]
fn full_buffer_transfers_and_oversize_is_rejected() {
    let mut t = T::new();
    let h = t.open(A, "/big", O_READ | O_WRITE | O_CREATE);
    let data: Vec<u8> = (0..BUF_SIZE).map(|i| (i * 7) as u8).collect();
    assert_eq!(t.put(A, h, 0, &data).a, BUF_SIZE as u64);
    assert_eq!(t.get(A, h, 0, BUF_SIZE as u32), data);
    assert_eq!(
        t.call(
            A,
            Request::Read {
                handle: h,
                offset: 0,
                len: BUF_SIZE as u32 + 1
            }
        )
        .status,
        EINVAL
    );
    assert_eq!(
        t.call(
            A,
            Request::Write {
                handle: h,
                offset: 0,
                len: u32::MAX
            }
        )
        .status,
        EINVAL
    );
}

#[test]
fn open_flag_rules() {
    let mut t = T::new();
    assert_eq!(
        t.call(
            A,
            Request::Open {
                flags: 0,
                path: "/x"
            }
        )
        .status,
        EINVAL,
        "no access mode"
    );
    assert_eq!(
        t.call(
            A,
            Request::Open {
                flags: O_READ,
                path: "/missing"
            }
        )
        .status,
        ENOENT
    );
    assert_eq!(
        t.call(
            A,
            Request::Open {
                flags: O_READ | O_EXCL,
                path: "/x"
            }
        )
        .status,
        EINVAL,
        "EXCL needs CREATE"
    );
    assert_eq!(
        t.call(
            A,
            Request::Open {
                flags: O_READ | O_TRUNC,
                path: "/x"
            }
        )
        .status,
        EINVAL,
        "TRUNC needs WRITE"
    );
    assert_eq!(
        t.call(
            A,
            Request::Open {
                flags: O_READ,
                path: "relative"
            }
        )
        .status,
        EINVAL
    );
    let h = t.open(A, "/x", O_WRITE | O_CREATE);
    t.put(A, h, 0, b"data");
    assert_eq!(
        t.call(
            A,
            Request::Open {
                flags: O_WRITE | O_CREATE | O_EXCL,
                path: "/x"
            }
        )
        .status,
        EEXIST
    );
    let h2 = t.open(A, "/x", O_READ | O_WRITE | O_TRUNC);
    assert_eq!(
        StatInfo::from_reply(&t.call(A, Request::Fstat { handle: h2 })).size,
        0
    );
    t.call(A, Request::Mkdir { path: "/dir" });
    assert_eq!(
        t.call(
            A,
            Request::Open {
                flags: O_READ,
                path: "/dir"
            }
        )
        .status,
        EISDIR
    );
}

#[test]
fn access_mode_is_enforced_per_handle() {
    let mut t = T::new();
    let w = t.open(A, "/f", O_WRITE | O_CREATE);
    t.put(A, w, 0, b"abc");
    assert_eq!(
        t.call(
            A,
            Request::Read {
                handle: w,
                offset: 0,
                len: 3
            }
        )
        .status,
        EBADF,
        "write-only"
    );
    let r = t.open(A, "/f", O_READ);
    assert_eq!(t.put(A, r, 0, b"x").status, EBADF, "read-only");
    assert_eq!(
        t.call(A, Request::Truncate { handle: r, len: 0 }).status,
        EBADF
    );
    assert_eq!(t.get(A, r, 0, 3), b"abc");
}

#[test]
fn append_ignores_the_offset() {
    let mut t = T::new();
    let h = t.open(A, "/log", O_WRITE | O_READ | O_CREATE | O_APPEND);
    t.put(A, h, 0, b"one");
    t.put(A, h, 0, b"two");
    assert_eq!(t.get(A, h, 0, 10), b"onetwo");
}

#[test]
fn sessions_are_isolated() {
    let mut t = T::new();
    let h = t.open(A, "/secret", O_READ | O_WRITE | O_CREATE);
    t.put(A, h, 0, b"mine");
    // B has no handles: A's handle number means nothing to B
    t.call(B, Request::Mkdir { path: "/b" });
    assert_eq!(
        t.call(
            B,
            Request::Read {
                handle: h,
                offset: 0,
                len: 4
            }
        )
        .status,
        EBADF
    );
    assert_eq!(t.call(B, Request::Close { handle: h }).status, EBADF);
    // but both see the same filesystem by path
    let hb = t.open(B, "/secret", O_READ);
    assert_eq!(t.get(B, hb, 0, 4), b"mine");
    // out-of-range handle numbers are errors, not panics
    for bad in [16, 17, 1000, u32::MAX] {
        assert_eq!(t.call(A, Request::Close { handle: bad }).status, EBADF);
    }
}

#[test]
fn badge_zero_and_session_limit() {
    let mut s = disk::server(1 << 20);
    assert_eq!(s.open_session(0, perm::Cred::ROOT).err(), Some(EPERM));
    for b in 1..=MAX_SESSIONS as u64 {
        assert!(s.open_session(b, perm::Cred::ROOT).is_ok());
    }
    assert_eq!(s.open_session(99, perm::Cred::ROOT).err(), Some(EMFILE));
    assert_eq!(
        s.open_session(3, perm::Cred::ROOT).unwrap(),
        s.slot(3).unwrap(),
        "same badge, same session"
    );
    s.close_session(3);
    assert!(
        s.open_session(99, perm::Cred::ROOT).is_ok(),
        "slot reusable after close"
    );
    // a request for a slot without a session is a protocol error
    let mut s = disk::server(1 << 20);
    let mut buf = vec![0u8; 16];
    assert_eq!(
        s.handle(0, Request::Stat { path: "/" }, &mut buf).status,
        EPROTO
    );
    assert_eq!(
        s.handle(1000, Request::Stat { path: "/" }, &mut buf).status,
        EPROTO
    );
}

#[test]
fn handle_table_is_bounded_and_close_frees_a_slot() {
    let mut t = T::new();
    let mut hs = vec![];
    for _ in 0..MAX_HANDLES {
        hs.push(t.open(A, "/f", O_READ | O_WRITE | O_CREATE));
    }
    assert_eq!(
        t.call(
            A,
            Request::Open {
                flags: O_READ,
                path: "/f"
            }
        )
        .status,
        EMFILE
    );
    t.call(A, Request::Close { handle: hs[5] });
    let h = t.open(A, "/f", O_READ);
    assert_eq!(h, hs[5], "lowest free slot is reused");
}

#[test]
fn unlink_while_open_and_inode_reuse() {
    let mut t = T::new();
    let h = t.open(A, "/gone", O_READ | O_WRITE | O_CREATE);
    t.put(A, h, 0, b"still here");
    assert_eq!(t.call(B, Request::Unlink { path: "/gone" }).status, OK);
    assert_eq!(t.call(B, Request::Stat { path: "/gone" }).status, ENOENT);
    assert_eq!(t.get(A, h, 0, 20), b"still here");
    // a new file must not alias the unlinked-but-open one
    let h2 = t.open(B, "/new", O_READ | O_WRITE | O_CREATE);
    t.put(B, h2, 0, b"other");
    assert_eq!(t.get(A, h, 0, 20), b"still here");
    t.call(A, Request::Close { handle: h });
    assert_eq!(t.get(B, h2, 0, 20), b"other");
}

#[test]
fn closing_a_session_releases_its_open_files() {
    let mut t = T::new();
    let h = t.open(A, "/scratch", O_READ | O_WRITE | O_CREATE);
    t.put(A, h, 0, b"12345678");
    t.call(A, Request::Unlink { path: "/scratch" });
    let used = t.s.vfs().used_bytes();
    t.s.close_session(A);
    assert_eq!(t.s.vfs().used_bytes(), used - 8);
}

#[test]
fn directory_operations_and_errors() {
    let mut t = T::new();
    assert_eq!(t.call(A, Request::Mkdir { path: "/d" }).status, OK);
    assert_eq!(t.call(A, Request::Mkdir { path: "/d" }).status, EEXIST);
    assert_eq!(t.call(A, Request::Mkdir { path: "/nope/x" }).status, ENOENT);
    assert_eq!(t.call(A, Request::Mkdir { path: "rel" }).status, EINVAL);
    let h = t.open(A, "/d/a", O_WRITE | O_CREATE);
    t.put(A, h, 0, b"1");
    let h = t.open(A, "/d/b", O_WRITE | O_CREATE);
    t.put(A, h, 0, b"2");
    assert_eq!(t.call(A, Request::Rmdir { path: "/d" }).status, ENOTEMPTY);
    assert_eq!(t.call(A, Request::Unlink { path: "/d" }).status, EISDIR);
    let mut names = vec![];
    for i in 0.. {
        let r = t.call(
            A,
            Request::ReadDir {
                path: "/d",
                index: i,
            },
        );
        if r.status == END {
            break;
        }
        assert_eq!(r.status, OK);
        names.push(r.name().to_string());
    }
    assert_eq!(names, ["a", "b"]);
    assert_eq!(
        t.call(
            A,
            Request::ReadDir {
                path: "/d/a",
                index: 0
            }
        )
        .status,
        ENOTDIR
    );
    assert_eq!(
        t.call(
            A,
            Request::Rename {
                from: "/d/a",
                to: "/d/c"
            }
        )
        .status,
        OK
    );
    assert_eq!(t.call(A, Request::Stat { path: "/d/a" }).status, ENOENT);
    assert_eq!(
        t.call(
            A,
            Request::Rename {
                from: "/d",
                to: "/d/sub"
            }
        )
        .status,
        EINVAL,
        "into itself"
    );
    assert_eq!(t.call(A, Request::Unlink { path: "/d/b" }).status, OK);
    assert_eq!(t.call(A, Request::Unlink { path: "/d/c" }).status, OK);
    assert_eq!(t.call(A, Request::Rmdir { path: "/d" }).status, OK);
}

#[test]
fn disk_full_is_an_error_and_leaves_the_file_intact() {
    let mut t = T {
        s: disk::server(10_000),
        buf: vec![0; BUF_SIZE],
    };
    let h = t.open(A, "/f", O_READ | O_WRITE | O_CREATE);
    t.put(A, h, 0, &[1u8; 6000]);
    assert_eq!(t.put(A, h, 6000, &[2u8; 6000]).status, ENOSPC);
    assert_eq!(
        StatInfo::from_reply(&t.call(A, Request::Fstat { handle: h })).size,
        6000
    );
    assert_eq!(
        t.call(
            A,
            Request::Truncate {
                handle: h,
                len: 1 << 40
            }
        )
        .status,
        ENOSPC
    );
    assert_eq!(
        t.call(A, Request::Truncate { handle: h, len: 10 }).status,
        OK
    );
    assert_eq!(
        t.put(A, h, 3000, &[2u8; 6000]).status,
        OK,
        "space was released by the truncate"
    );
}

#[test]
fn attach_requests_are_not_handled_by_the_state_machine() {
    let mut t = T::new();
    assert_eq!(t.call(A, Request::AttachReply).status, EPROTO);
    assert_eq!(t.call(A, Request::AttachShm { pages: 4 }).status, EPROTO);
}

#[test]
fn random_request_sequences_never_panic() {
    // xorshift-driven mix of valid-looking and hostile requests
    let mut t = T::new();
    let mut x = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let paths = [
        "/", "/a", "/a/b", "/a/../b", "/x/y/z", "//", "/a/", "rel", "/d",
    ];
    for _ in 0..3000 {
        let p = paths[(next() % paths.len() as u64) as usize];
        let q = paths[(next() % paths.len() as u64) as usize];
        let h = (next() % 20) as u32;
        let off = if next() % 4 == 0 {
            u64::MAX - next() % 8
        } else {
            next() % 100_000
        };
        let len = (next() % (BUF_SIZE as u64 + 100)) as u32;
        let req = match next() % 21 {
            0 => Request::Open {
                flags: (next() % 64) as u32,
                path: p,
            },
            1 => Request::Close { handle: h },
            2 => Request::Read {
                handle: h,
                offset: off,
                len,
            },
            3 => Request::Write {
                handle: h,
                offset: off,
                len,
            },
            4 => Request::Truncate {
                handle: h,
                len: off,
            },
            5 => Request::Fstat { handle: h },
            6 => Request::Stat { path: p },
            7 => Request::Mkdir { path: p },
            8 => Request::Unlink { path: p },
            9 => Request::Rmdir { path: p },
            10 => Request::Rename { from: p, to: q },
            11 => Request::OpenNode {
                path: p,
                follow: next() % 2 == 0,
                list: next() % 2 == 0,
            },
            12 => Request::From {
                first: h,
                second: (next() % 20) as u32,
            },
            13 => Request::Path { handle: h },
            14 => Request::Attr {
                path: p,
                follow: next() % 2 == 0,
            },
            15 => Request::Fattr { handle: h },
            17 => Request::SetAttr {
                handle: h,
                mode: (next() % 0o1000) as u16,
                uid: NO_ID,
                gid: (next() % 3) as u32,
                mtime: off,
            },
            18 => Request::Access {
                handle: h,
                want: (next() % 8) as u8,
            },
            19 => Request::MkdirMode {
                path: p,
                mode: (next() % 0o2000) as u16,
            },
            16 => Request::List {
                handle: h,
                after: ["", "a", "zz"][(next() % 3) as usize],
            },
            _ => Request::ReadDir {
                path: p,
                index: (next() % 5) as u32,
            },
        };
        let badge = 1 + next() % 3;
        let _ = t.call(badge, req);
    }
}

#[test]
fn system_paths_are_protected_for_every_user_and_every_request() {
    let mut t = T::new();
    for d in ["/etc", "/home", "/home/root", "/tmp", "/scratch"] {
        assert_eq!(t.call(A, Request::Mkdir { path: d }).status, OK);
    }
    for f in ["/etc/passwd", "/scratch/evil"] {
        let h = t.open(A, f, O_READ | O_WRITE | O_CREATE);
        t.call(A, Request::Close { handle: h });
    }
    // the badge acts as root: the protection holds for root too
    for p in [
        "/etc",
        "/etc/",
        "/etc/passwd",
        "/home/root",
        "/home",
        "/tmp",
        "/",
        "/etc/../etc",
        "/etc/.",
    ] {
        assert_eq!(
            t.call(A, Request::Unlink { path: p }).status,
            EPERM,
            "unlink {p}"
        );
        assert_eq!(
            t.call(A, Request::Rmdir { path: p }).status,
            EPERM,
            "rmdir {p}"
        );
        assert_eq!(
            t.call(
                A,
                Request::Rename {
                    from: p,
                    to: "/scratch/moved"
                }
            )
            .status,
            EPERM,
            "rename {p}"
        );
    }
    for to in ["/etc/passwd", "/etc", "/home/root", "/"] {
        let r = t.call(
            B,
            Request::Rename {
                from: "/scratch/evil",
                to,
            },
        );
        assert_eq!(r.status, EPERM, "rename over {to}");
    }
    assert_eq!(
        t.call(
            A,
            Request::Stat {
                path: "/etc/passwd"
            }
        )
        .status,
        OK
    );
    // ordinary paths still work
    assert_eq!(
        t.call(
            A,
            Request::Unlink {
                path: "/scratch/evil"
            }
        )
        .status,
        OK
    );
    assert_eq!(t.call(A, Request::Rmdir { path: "/scratch" }).status, OK);
}

#[test]
fn a_non_root_user_gets_a_refusal_too() {
    let mut s = disk::server(1 << 20);
    let mut buf = vec![0u8; BUF_SIZE];
    let root = s.open_session(1, perm::Cred::ROOT).unwrap();
    for d in ["/etc", "/tmp"] {
        assert_eq!(
            s.handle(root, Request::Mkdir { path: d }, &mut buf).status,
            OK
        );
    }
    let user = s
        .open_session(2, perm::Cred::new(1000, 1000, &[]).unwrap())
        .unwrap();
    for p in ["/etc", "/tmp", "/"] {
        let r = s.handle(user, Request::Rmdir { path: p }, &mut buf);
        assert!(
            r.status == EPERM || r.status == EACCES,
            "rmdir {p}: {}",
            r.status
        );
    }
    assert!(s.vfs().exists("/", "/etc") && s.vfs().exists("/", "/tmp"));
}

#[test]
fn a_private_create_is_readable_by_its_owner_only() {
    let mut t = T::new();
    let mode =
        |t: &mut T, path: &str| StatInfo::from_reply(&t.call(A, Request::Stat { path })).mode;
    t.open(A, "/p", O_WRITE | O_CREATE | O_EXCL | O_PRIVATE);
    assert_eq!(mode(&mut t, "/p"), 0o600);
    t.open(A, "/q", O_WRITE | O_CREATE);
    assert_eq!(mode(&mut t, "/q"), 0o644);
    // only a file the open creates
    t.open(A, "/q", O_WRITE | O_CREATE | O_PRIVATE);
    assert_eq!(mode(&mut t, "/q"), 0o644);
}

#[test]
fn rename_new_never_replaces_anything() {
    let mut t = T::new();
    let h = t.open(A, "/tmp-file", O_WRITE | O_CREATE);
    assert_eq!(t.put(A, h, 0, b"new").a, 3);
    let h = t.open(A, "/taken", O_READ | O_WRITE | O_CREATE);
    assert_eq!(t.put(A, h, 0, b"keep me").a, 7);
    assert_eq!(t.call(A, Request::Mkdir { path: "/dir" }).status, OK);
    let (from, to) = ("/tmp-file", "/taken");
    assert_eq!(t.call(A, Request::RenameNew { from, to }).status, EEXIST);
    assert_eq!(t.get(A, h, 0, 100), b"keep me");
    let to = "/dir";
    assert_eq!(t.call(A, Request::RenameNew { from, to }).status, EEXIST);
    let to = "/free";
    assert_eq!(t.call(A, Request::RenameNew { from, to }).status, OK);
    assert_eq!(t.call(A, Request::Stat { path: from }).status, ENOENT);
    let h = t.open(A, "/free", O_READ);
    assert_eq!(t.get(A, h, 0, 100), b"new");
}

#[test]
fn statfs_describes_the_disk_and_is_not_for_confined_sessions() {
    let mut s = disk::server(1 << 20);
    s.bind(1, perm::Cred::ROOT).unwrap();
    let slot = s.session_for(1).unwrap();
    let mut buf = vec![0u8; BUF_SIZE];
    let r = s.handle(slot, Request::StatFs, &mut buf);
    assert_eq!(r.status, OK);
    if disk::on_disk() {
        assert_eq!(r.a, FsStat::BYTES as u64);
        let stat = FsStat::from_bytes(buf[..FsStat::BYTES].try_into().unwrap());
        assert_eq!((stat.block_size, stat.generation), (4096, 1));
        assert!(stat.free_blocks > 0 && stat.free_blocks < stat.total_blocks);
    } else {
        assert_eq!(r.a, 0);
    }
    s.vfs_mut().mkdir("/", "/box", 0o755).unwrap();
    s.bind_confined(2, perm::Cred::new(1000, 100, &[]).unwrap(), "/box")
        .unwrap();
    let confined = s.session_for(2).unwrap();
    assert_eq!(s.handle(confined, Request::StatFs, &mut buf).status, EPERM);
}
