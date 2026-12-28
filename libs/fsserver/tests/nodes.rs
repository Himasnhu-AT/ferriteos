//! Handles of directories and other names, paths that start in them, attributes and listings.
#[path = "common/disk.rs"]
mod disk;
use fsproto::wire::*;
use fsserver::*;

const ROOT: u64 = 1;
const USER: u64 = 2;
const APP: u64 = 3;

struct T {
    s: Server,
    buf: Vec<u8>,
}

fn bind(badge: u64, uid: u32) -> Request<'static> {
    Request::Bind {
        badge,
        uid,
        gid: uid,
        groups: [0; MAX_GROUPS],
        ngroups: 0,
    }
}

impl T {
    /// /home/u belongs to user 1000 and has the directory d with the file f; the application is
    /// confined to /home/u/app.
    fn new() -> T {
        let mut t = T {
            s: disk::server(1 << 20),
            buf: vec![0; BUF_SIZE],
        };
        assert_eq!(t.s.control(bind(ROOT, 0)).status, OK);
        assert_eq!(t.s.control(bind(USER, 1000)).status, OK);
        for path in ["/etc", "/home", "/home/u"] {
            t.ok(ROOT, Request::Mkdir { path });
        }
        t.create(ROOT, "/etc/passwd", O_CREATE);
        t.ok(
            ROOT,
            Request::Chown {
                path: "/home/u",
                uid: 1000,
                gid: 1000,
            },
        );
        t.ok(USER, Request::Mkdir { path: "/home/u/d" });
        t.create(USER, "/home/u/d/f", O_CREATE);
        t.ok(
            USER,
            Request::Mkdir {
                path: "/home/u/app",
            },
        );
        t.ok(
            USER,
            Request::Mkdir {
                path: "/home/u/app/in",
            },
        );
        let r = t.s.control(Request::BindConfined {
            badge: APP,
            uid: 1000,
            gid: 1000,
            groups: [0; MAX_GROUPS],
            ngroups: 0,
            root: "/home/u/app",
        });
        assert_eq!(r.status, OK);
        t
    }

    fn call(&mut self, badge: u64, r: Request) -> Reply {
        let slot = self.s.session_for(badge).unwrap();
        let mut m = [0u8; MAX_MSG];
        let n = match r.encode(&mut m) {
            // a long name goes through the buffer
            Err(WireError::TooLong) => r.encode_with(&mut m, &mut self.buf).unwrap().0,
            n => n.unwrap(),
        };
        let mut scratch = Vec::new();
        let req = decode_request(&m[..n], Some(&self.buf), &mut scratch).unwrap();
        self.s.handle(slot, req, &mut self.buf)
    }

    fn ok(&mut self, badge: u64, r: Request) -> Reply {
        let reply = self.call(badge, r);
        assert_eq!(reply.status, OK, "{r:?}");
        reply
    }

    fn status(&mut self, badge: u64, r: Request) -> i32 {
        self.call(badge, r).status
    }

    fn create(&mut self, badge: u64, path: &str, flags: u32) {
        let flags = O_WRITE | flags;
        let handle = self.ok(badge, Request::Open { flags, path }).a as u32;
        self.ok(badge, Request::Close { handle });
    }

    fn node(&mut self, badge: u64, path: &str, list: bool) -> u32 {
        let r = Request::OpenNode {
            path,
            follow: true,
            list,
        };
        self.ok(badge, r).a as u32
    }

    fn from(&mut self, badge: u64, first: u32, second: u32) {
        self.ok(badge, Request::From { first, second });
    }

    fn path(&mut self, badge: u64, handle: u32) -> String {
        let r = self.ok(badge, Request::Path { handle });
        match r.buffered() {
            Some(n) => String::from_utf8(self.buf[..n].to_vec()).unwrap(),
            None => r.name().to_owned(),
        }
    }

    fn attr(&mut self, badge: u64, path: &str, follow: bool) -> Result<Attr, i32> {
        let r = self.call(badge, Request::Attr { path, follow });
        self.attr_of(r)
    }

    fn attr_of(&self, r: Reply) -> Result<Attr, i32> {
        if r.status != OK {
            return Err(r.status);
        }
        assert_eq!(r.a as usize, Attr::BYTES);
        let bytes = self.buf[..Attr::BYTES].try_into().unwrap();
        Ok(Attr::from_bytes(bytes))
    }

    fn list(&mut self, badge: u64, handle: u32, after: &str) -> Result<Vec<(String, u8)>, i32> {
        let r = self.call(badge, Request::List { handle, after });
        match r.status {
            OK => {
                let entries = Entries(&self.buf[..r.a as usize]);
                Ok(entries
                    .map(|e| e.map(|e| (e.name.to_owned(), e.kind)).unwrap())
                    .collect())
            }
            END => Ok(vec![]),
            e => Err(e),
        }
    }
}

#[test]
fn relative_paths_start_in_the_chosen_directory() {
    let mut t = T::new();
    let stat = |path| Request::Attr { path, follow: true };
    assert_eq!(t.status(USER, stat("f")), EINVAL, "none is chosen");
    let home = t.node(USER, "/home/u", false);
    let d = t.node(USER, "/home/u/d", false);
    t.from(USER, d, NO_HANDLE);
    let f = t.attr(USER, "f", true).unwrap();
    assert_eq!(f, t.attr(USER, "/home/u/d/f", true).unwrap());
    assert_eq!(f, t.attr(USER, "../d/./f", true).unwrap());
    assert_eq!(t.attr(USER, ".", true).unwrap().kind, b'd');
    assert_eq!(
        t.status(USER, stat("")),
        ENOENT,
        "no name is not the directory"
    );
    // the second path of a request has a directory of its own
    assert_eq!(
        t.status(USER, Request::Rename { from: "f", to: "g" }),
        EINVAL
    );
    t.from(USER, d, home);
    t.ok(USER, Request::Rename { from: "f", to: "g" });
    assert_eq!(t.attr(USER, "/home/u/g", true).unwrap().id, f.id);
    t.from(USER, home, d);
    t.ok(USER, Request::Link { from: "g", to: "i" });
    t.ok(
        USER,
        Request::Unlink {
            path: "/home/u/d/i",
        },
    );
    t.create(USER, "/home/u/d/h", O_CREATE);
    t.ok(USER, Request::ReplaceFrom { from: "g", to: "h" });
    assert!(t.attr(USER, "/home/u/d/h", true).is_ok());
    // another session's paths are its own business
    assert_eq!(t.status(ROOT, stat("f")), EINVAL);
    // a handle that is closed is no place to start from any more, whatever gets its number next
    t.ok(USER, Request::Close { handle: home });
    assert_eq!(t.status(USER, stat("d")), EINVAL);
    let again = t.node(USER, "/etc", false);
    assert_eq!(again, home);
    assert_eq!(t.status(USER, stat("passwd")), EINVAL);
}

#[test]
fn only_directories_are_places_to_start_from() {
    let mut t = T::new();
    let f = t.node(USER, "/home/u/d/f", false);
    let from = |first| Request::From {
        first,
        second: NO_HANDLE,
    };
    assert_eq!(t.status(USER, from(f)), ENOTDIR);
    assert_eq!(t.status(USER, from(9)), EBADF);
    assert_eq!(t.status(USER, Request::Path { handle: f }), ENOTDIR);
}

#[test]
fn an_open_directory_is_followed_when_it_moves() {
    let mut t = T::new();
    let d = t.node(USER, "/home/u/d", true);
    t.from(USER, d, NO_HANDLE);
    assert_eq!(t.path(USER, d), "/home/u/d");
    t.ok(
        ROOT,
        Request::Rename {
            from: "/home/u/d",
            to: "/home/u/e",
        },
    );
    assert_eq!(t.path(USER, d), "/home/u/e");
    assert!(t.attr(USER, "f", true).is_ok());
    let root = t.node(USER, "/", false);
    assert_eq!(t.path(USER, root), "/");
    t.from(USER, root, NO_HANDLE);
    assert!(t.attr(USER, "home/u/e/f", true).is_ok());
}

#[test]
fn an_open_directory_can_be_removed_and_is_not_the_next_one() {
    let mut t = T::new();
    t.ok(
        USER,
        Request::Unlink {
            path: "/home/u/d/f",
        },
    );
    let d = t.node(USER, "/home/u/d", true);
    t.from(USER, d, NO_HANDLE);
    t.ok(ROOT, Request::Rmdir { path: "/home/u/d" });
    // the new directory gets the inode that has just become free
    t.ok(USER, Request::Mkdir { path: "/home/u/d" });
    t.create(USER, "/home/u/d/f", O_CREATE);
    assert_eq!(t.attr(USER, "f", true), Err(ENOENT));
    assert_eq!(t.list(USER, d, ""), Err(ENOENT));
    assert_eq!(t.status(USER, Request::Path { handle: d }), ENOENT);
    assert_eq!(t.status(USER, Request::Fattr { handle: d }), ENOENT);
    let create = Request::Open {
        flags: O_WRITE | O_CREATE,
        path: "new",
    };
    assert_eq!(t.status(USER, create), ENOENT);
    // it can still be chosen, as a process that changes back to it would, and closed
    t.from(USER, d, NO_HANDLE);
    assert_eq!(t.attr(USER, "f", true), Err(ENOENT));
    t.ok(USER, Request::Close { handle: d });
    // closing it has not let go of the directory that is there now
    assert!(t.attr(USER, "/home/u/d/f", true).is_ok());
}

#[test]
fn starting_elsewhere_gives_no_rights() {
    let mut t = T::new();
    t.ok(
        ROOT,
        Request::Mkdir {
            path: "/etc/private",
        },
    );
    t.create(ROOT, "/etc/private/key", O_CREATE);
    let etc = t.node(USER, "/etc", false);
    let private = t.node(USER, "/etc/private", false);
    t.ok(
        ROOT,
        Request::Chmod {
            path: "/etc/private",
            mode: 0o700,
        },
    );
    t.from(USER, private, NO_HANDLE);
    assert_eq!(t.attr(USER, "key", true), Err(EACCES));
    t.from(USER, etc, etc);
    assert_eq!(t.status(USER, Request::Unlink { path: "passwd" }), EACCES);
    // the system's paths are protected from root too, however they are written
    let etc = t.node(ROOT, "/etc", false);
    t.from(ROOT, etc, etc);
    for path in ["passwd", "../etc/passwd", "."] {
        assert_eq!(t.status(ROOT, Request::Unlink { path }), EPERM, "{path}");
    }
    let r = Request::Rename {
        from: "/home/u/d/f",
        to: "passwd",
    };
    assert_eq!(t.status(ROOT, r), EPERM);
}

#[test]
fn a_named_node_is_neither_read_nor_written_nor_locked() {
    let mut t = T::new();
    t.create(ROOT, "/etc/secret", O_CREATE | O_PRIVATE);
    for path in ["/etc/secret", "/home/u/d"] {
        let handle = t.node(USER, path, false);
        let read = Request::Read {
            handle,
            offset: 0,
            len: 1,
        };
        let write = Request::Write {
            handle,
            offset: 0,
            len: 1,
        };
        let lock = Request::Lock {
            handle,
            exclusive: true,
        };
        assert_eq!(t.status(USER, read), EBADF);
        assert_eq!(t.status(USER, write), EBADF);
        assert_eq!(t.status(USER, Request::Truncate { handle, len: 0 }), EBADF);
        assert_eq!(t.status(USER, lock), EBADF);
        assert_eq!(t.list(USER, handle, ""), Err(EBADF));
        let r = t.call(USER, Request::Fattr { handle });
        let by_handle = t.attr_of(r);
        assert_eq!(by_handle, t.attr(USER, path, true));
    }
    let list = |path| Request::OpenNode {
        path,
        follow: true,
        list: true,
    };
    assert_eq!(t.status(USER, list("/etc/passwd")), ENOTDIR);
    t.ok(
        ROOT,
        Request::Chmod {
            path: "/etc",
            mode: 0o711,
        },
    );
    assert_eq!(t.status(USER, list("/etc")), EACCES);
    let listing = t.node(USER, "/home/u", true);
    let read = Request::Read {
        handle: listing,
        offset: 0,
        len: 1,
    };
    assert_eq!(t.status(USER, read), EISDIR);
}

#[test]
fn links_are_followed_when_asked() {
    let mut t = T::new();
    t.ok(
        USER,
        Request::Symlink {
            target: "f",
            path: "/home/u/d/l",
        },
    );
    let link = t.attr(USER, "/home/u/d/l", false).unwrap();
    assert_eq!((link.kind, link.size), (b'l', 1));
    assert_eq!(t.attr(USER, "/home/u/d/l", true).unwrap().kind, b'-');
    let open = |flags| Request::Open {
        flags,
        path: "/home/u/d/l",
    };
    assert_eq!(t.status(USER, open(O_READ | O_NOFOLLOW)), ELOOP);
    assert_eq!(t.status(USER, open(O_WRITE | O_CREATE | O_NOFOLLOW)), ELOOP);
    t.ok(USER, open(O_READ));
    let node = Request::OpenNode {
        path: "/home/u/d/l",
        follow: false,
        list: false,
    };
    let handle = t.ok(USER, node).a as u32;
    // the link stays as long as it is open, like a file
    t.ok(
        USER,
        Request::Unlink {
            path: "/home/u/d/l",
        },
    );
    let r = t.call(USER, Request::Fattr { handle });
    let gone = t.attr_of(r).unwrap();
    assert_eq!((gone.id, gone.nlink), (link.id, 0));
}

#[test]
fn a_new_file_has_the_mode_asked_for_and_is_open_to_its_maker() {
    let mut t = T::new();
    let open = Request::Open {
        flags: O_WRITE | create_mode(0o400),
        path: "/home/u/ro",
    };
    let handle = t.ok(USER, open).a as u32;
    t.buf[0] = b'x';
    t.ok(
        USER,
        Request::Write {
            handle,
            offset: 0,
            len: 1,
        },
    );
    assert_eq!(t.attr(USER, "/home/u/ro", true).unwrap().mode, 0o400);
    // the second time it is a file like any other
    assert_eq!(t.status(USER, open), EACCES);
}

#[test]
fn a_listing_goes_on_after_a_name_whatever_happened_since() {
    let mut t = T::new();
    let names: Vec<String> = (0..600)
        .map(|i| format!("n{i:03}{}", "x".repeat(200)))
        .collect();
    t.ok(
        USER,
        Request::Mkdir {
            path: "/home/u/many",
        },
    );
    for (i, n) in names.iter().enumerate() {
        t.create(
            USER,
            &format!("/home/u/many/{n}")[..],
            O_CREATE | if i % 2 == 0 { O_PRIVATE } else { 0 },
        );
    }
    let d = t.node(USER, "/home/u/many", true);
    let mut seen: Vec<String> = Vec::new();
    let mut requests = 0;
    loop {
        let after = seen.last().cloned().unwrap_or_default();
        let more = t.list(USER, d, &after).unwrap();
        if more.is_empty() {
            break;
        }
        requests += 1;
        // what has been listed is removed, as rm does
        for (name, kind) in more {
            assert_eq!(kind, b'-');
            let path = format!("/home/u/many/{name}");
            t.ok(USER, Request::Unlink { path: &path });
            seen.push(name);
        }
    }
    assert_eq!(seen, names);
    assert!(requests > 1 && requests < 5, "{requests}");
    // a buffer that cannot hold one entry is an error and not the end
    t.create(USER, "/home/u/many/a", O_CREATE);
    t.buf = vec![0; 5];
    assert_eq!(
        t.status(
            USER,
            Request::List {
                handle: d,
                after: ""
            }
        ),
        EINVAL
    );
}

#[test]
fn a_confined_session_stays_beneath_its_root() {
    let mut t = T::new();
    let top = t.node(APP, ".", true);
    let inside = t.node(APP, "in", false);
    assert_eq!(t.path(APP, top), "");
    assert_eq!(t.path(APP, inside), "in");
    t.from(APP, inside, top);
    t.create(APP, "f", O_CREATE);
    t.ok(APP, Request::Rename { from: "f", to: "g" });
    assert_eq!(t.list(APP, top, "").unwrap().len(), 2);
    assert!(t.attr(APP, "../g", true).is_ok());
    assert_eq!(t.attr(APP, "../../d/f", true), Err(EACCES));
    assert_eq!(t.attr(APP, "/home/u/d/f", true), Err(EINVAL));
    // it sees no inode numbers (see Server::unconfined)
    assert_eq!(t.attr(APP, "../g", true).unwrap().id, 0);
    // a directory that is moved out of its root is out of reach
    t.ok(
        ROOT,
        Request::Rename {
            from: "/home/u/app/in",
            to: "/home/u/out",
        },
    );
    assert_eq!(t.status(APP, Request::Path { handle: inside }), EACCES);
    assert_eq!(t.attr(APP, "x", true), Err(EACCES));
}

#[test]
fn all_that_a_session_named_goes_with_it() {
    let mut t = T::new();
    let f = t.node(USER, "/home/u/d/f", false);
    t.node(USER, "/home/u/d", true);
    let r = t.call(USER, Request::Fattr { handle: f });
    let before = t.attr_of(r).unwrap();
    t.ok(
        ROOT,
        Request::Unlink {
            path: "/home/u/d/f",
        },
    );
    t.s.close_session(USER);
    // the file is gone with the last handle: its inode is free again
    t.create(USER, "/home/u/d/f", O_CREATE);
    assert_ne!(t.attr(USER, "/home/u/d/f", true).unwrap().id, before.id);
    t.ok(
        USER,
        Request::Unlink {
            path: "/home/u/d/f",
        },
    );
    t.ok(USER, Request::Rmdir { path: "/home/u/d" });
}

fn set(handle: u32) -> Request<'static> {
    Request::SetAttr {
        handle,
        mode: NO_MODE,
        uid: NO_ID,
        gid: NO_ID,
        mtime: NO_TIME,
    }
}

#[test]
fn attributes_are_set_through_a_handle_by_the_owner() {
    let mut t = T::new();
    let mine = t.node(USER, "/home/u/d/f", false);
    let theirs = t.node(USER, "/etc/passwd", false);
    let with = |handle, new_mode, new_uid, new_gid, new_mtime| match set(handle) {
        Request::SetAttr { handle, .. } => Request::SetAttr {
            handle,
            mode: new_mode,
            uid: new_uid,
            gid: new_gid,
            mtime: new_mtime,
        },
        other => other,
    };
    t.ok(USER, with(mine, 0o600, 1000, 1000, 77));
    let a = t.attr(USER, "/home/u/d/f", true).unwrap();
    assert_eq!((a.mode, a.uid, a.gid, a.mtime), (0o600, 1000, 1000, 77));
    t.ok(USER, set(mine));
    assert_eq!(
        t.attr(USER, "/home/u/d/f", true),
        Ok(a),
        "nothing to change"
    );
    // nothing changes if one part is refused
    for r in [
        with(mine, 0o644, 0, NO_ID, 5),
        with(mine, 0o644, NO_ID, 0, NO_TIME),
        with(theirs, 0o666, NO_ID, NO_ID, NO_TIME),
        with(theirs, NO_MODE, 1000, NO_ID, NO_TIME),
        with(theirs, NO_MODE, NO_ID, NO_ID, 5),
    ] {
        assert_eq!(t.status(USER, r), EPERM, "{r:?}");
    }
    assert_eq!(
        t.status(USER, with(mine, 0o4755, NO_ID, NO_ID, NO_TIME)),
        EINVAL
    );
    assert_eq!(
        t.status(USER, with(theirs, NO_MODE, NO_ID, NO_ID, NOW)),
        EACCES
    );
    assert_eq!(t.attr(USER, "/home/u/d/f", true), Ok(a));
    // who may write a file may say that it was changed now, not when it was changed
    t.ok(
        ROOT,
        Request::Chmod {
            path: "/etc/passwd",
            mode: 0o666,
        },
    );
    t.ok(USER, with(theirs, NO_MODE, NO_ID, NO_ID, NOW));
    assert_eq!(
        t.status(USER, with(theirs, NO_MODE, NO_ID, NO_ID, 5)),
        EPERM
    );
}

#[test]
fn access_is_what_an_open_would_say() {
    let mut t = T::new();
    let f = t.node(USER, "/etc/passwd", false);
    for (want, status) in [(0, OK), (4, OK), (2, EACCES), (6, EACCES), (1, EACCES)] {
        assert_eq!(
            t.status(USER, Request::Access { handle: f, want }),
            status,
            "{want}"
        );
    }
    let d = t.node(USER, "/home/u", false);
    t.ok(USER, Request::Access { handle: d, want: 7 });
}

#[test]
fn a_directory_is_made_with_its_mode() {
    let mut t = T::new();
    let mkdir = |mode| Request::MkdirMode {
        path: "/home/u/p",
        mode,
    };
    assert_eq!(t.status(USER, mkdir(0o1777)), EINVAL);
    t.ok(USER, mkdir(0o700));
    assert_eq!(t.attr(USER, "/home/u/p", true).unwrap().mode, 0o700);
    assert_eq!(t.status(USER, mkdir(0o700)), EEXIST);
}
