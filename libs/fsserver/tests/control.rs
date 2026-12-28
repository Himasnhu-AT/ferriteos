//! Control channel (Bind/Unbind), session retirement, and the identity requests: Whoami, Owner,
//! Chmod and Chown, all through the wire encoding like the real server.
#[path = "common/disk.rs"]
mod disk;
use fsproto::wire::*;
use fsserver::*;
use perm::Cred;

fn via_wire(r: Request) -> Request<'static> {
    // encode and decode so every test also checks the codec; paths are leaked (tests are short)
    let mut m = [0u8; MAX_MSG];
    let n = r.encode(&mut m).unwrap();
    let boxed: &'static [u8] = Box::leak(m[..n].to_vec().into_boxed_slice());
    Request::decode(boxed).unwrap()
}

fn bind(badge: u64, uid: u32, gid: u32, groups: &[u32]) -> Request<'static> {
    let mut g = [0u32; MAX_GROUPS];
    g[..groups.len()].copy_from_slice(groups);
    Request::Bind {
        badge,
        uid,
        gid,
        groups: g,
        ngroups: groups.len() as u8,
    }
}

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
    fn ctl(&mut self, r: Request) -> i32 {
        self.s.control(via_wire(r)).status
    }
    fn call(&mut self, badge: u64, r: Request) -> Reply {
        let slot = self.s.session_for(badge).unwrap();
        self.s.handle(slot, via_wire(r), &mut self.buf)
    }
}

const ROOT: u64 = 1;
const ALICE: u64 = 2;
const BOB: u64 = 3;

fn world() -> T {
    let mut t = T::new();
    assert_eq!(t.ctl(bind(ROOT, 0, 0, &[])), OK);
    assert_eq!(t.ctl(bind(ALICE, 1000, 100, &[10])), OK);
    assert_eq!(t.ctl(bind(BOB, 1001, 100, &[])), OK);
    let v = t.s.vfs_mut();
    let home = v.mkdir("/", "/home", 0o777).unwrap();
    v.set_owner(home, 0, 0).unwrap();
    t
}

#[test]
fn an_unbound_badge_gets_no_session_and_no_root() {
    let mut t = T::new();
    assert_eq!(t.s.session_for(5).err(), Some(EACCES));
    assert_eq!(t.s.session_for(0).err(), Some(EACCES));
    assert_eq!(t.s.free_slots(), MAX_SESSIONS, "nothing was opened");
}

#[test]
fn bound_badges_act_as_their_user_and_whoami_says_so() {
    let mut t = world();
    let r = t.call(ALICE, Request::Whoami);
    assert_eq!((r.status, r.a, r.b), (OK, 1000, 100));
    let r = t.call(ROOT, Request::Whoami);
    assert_eq!((r.status, r.a, r.b), (OK, 0, 0));
    // what alice creates is hers
    let r = t.call(
        ALICE,
        Request::Open {
            flags: O_WRITE | O_CREATE,
            path: "/home/note",
        },
    );
    assert_eq!(r.status, OK);
    let r = t.call(ALICE, Request::Owner { path: "/home/note" });
    assert_eq!((r.status, r.a, r.b), (OK, 1000, 100));
    assert_eq!(
        t.call(ALICE, Request::Owner { path: "/nope" }).status,
        ENOENT
    );
    assert_eq!(t.call(ALICE, Request::Owner { path: "rel" }).status, EINVAL);
}

#[test]
fn bind_rules() {
    let mut t = T::new();
    assert_eq!(t.ctl(bind(0, 0, 0, &[])), EINVAL, "badge 0 cannot be bound");
    assert_eq!(t.ctl(bind(9, 1000, 100, &[])), OK);
    assert_eq!(
        t.ctl(bind(9, 1000, 100, &[])),
        OK,
        "same identity again is a no-op"
    );
    assert_eq!(
        t.ctl(bind(9, 1000, 101, &[])),
        EEXIST,
        "a different identity needs an unbind first"
    );
    assert_eq!(
        t.ctl(bind(9, 0, 0, &[])),
        EEXIST,
        "root cannot be swapped in either"
    );
    assert_eq!(t.s.bound(9), Some(&Cred::new(1000, 100, &[]).unwrap()));
    // invalid ids
    assert_eq!(t.ctl(bind(10, NO_ID, 0, &[])), EINVAL);
    assert_eq!(t.ctl(bind(10, 0, NO_ID, &[])), EINVAL);
    assert_eq!(t.ctl(bind(10, 0, 0, &[1, NO_ID])), EINVAL);
    assert!(t.s.bound(10).is_none());
    // the largest group list is fine
    let g: Vec<u32> = (100..116).collect();
    assert_eq!(t.ctl(bind(11, 5, 5, &g)), OK);
}

#[test]
fn the_binding_table_is_bounded() {
    let mut t = T::new();
    for b in 1..=MAX_BINDINGS as u64 {
        assert_eq!(t.ctl(bind(b, 1000 + b as u32, 100, &[])), OK);
    }
    assert_eq!(t.ctl(bind(99, 1, 1, &[])), EMFILE);
    assert_eq!(t.ctl(Request::Unbind { badge: 3 }), OK);
    assert_eq!(t.ctl(bind(99, 1, 1, &[])), OK, "an unbind frees an entry");
}

#[test]
fn unbind_ends_the_session_and_releases_its_files() {
    let mut t = world();
    let r = t.call(
        ALICE,
        Request::Open {
            flags: O_WRITE | O_CREATE,
            path: "/home/f",
        },
    );
    assert_eq!(r.status, OK);
    assert_eq!(
        t.call(ALICE, Request::Unlink { path: "/home/f" }).status,
        OK
    );
    assert!(!t.s.vfs().exists("/", "/home/f"));
    let before = t.s.free_slots();
    assert_eq!(t.ctl(Request::Unbind { badge: ALICE }), OK);
    assert_eq!(
        t.s.free_slots(),
        before + 1,
        "the session slot is free again"
    );
    assert_eq!(t.s.session_for(ALICE).err(), Some(EACCES));
    assert_eq!(
        t.ctl(Request::Unbind { badge: ALICE }),
        ENOENT,
        "twice is an error, not a no-op"
    );
    assert_eq!(t.ctl(Request::Unbind { badge: 77 }), ENOENT);
    // the same badge can come back as somebody else, with a clean session
    assert_eq!(t.ctl(bind(ALICE, 1001, 100, &[])), OK);
    assert_eq!(t.call(ALICE, Request::Whoami).a, 1001);
    let r = t.call(
        ALICE,
        Request::Read {
            handle: 0,
            offset: 0,
            len: 1,
        },
    );
    assert_eq!(r.status, EBADF, "the old handle table is gone");
}

#[test]
fn control_and_session_requests_do_not_mix() {
    let mut t = world();
    // a session cannot bind or unbind anything
    for r in [bind(50, 0, 0, &[]), Request::Unbind { badge: ROOT }] {
        for who in [ROOT, ALICE] {
            assert_eq!(t.call(who, r).status, EPERM, "{r:?} as {who}");
        }
    }
    assert!(t.s.bound(50).is_none());
    assert!(t.s.bound(ROOT).is_some());
    // the control channel does not do file operations
    for r in [
        Request::Stat { path: "/" },
        Request::Whoami,
        Request::Open {
            flags: O_READ,
            path: "/",
        },
        Request::Chmod { path: "/", mode: 0 },
        Request::AttachReply,
    ] {
        assert_eq!(t.ctl(r), EPERM, "{r:?}");
    }
}

#[test]
fn chmod_rules() {
    let mut t = world();
    assert_eq!(
        t.call(
            ALICE,
            Request::Open {
                flags: O_WRITE | O_CREATE,
                path: "/home/a"
            }
        )
        .status,
        OK
    );
    // the owner
    assert_eq!(
        t.call(
            ALICE,
            Request::Chmod {
                path: "/home/a",
                mode: 0o600
            }
        )
        .status,
        OK
    );
    assert_eq!(t.s.vfs().stat("/", "/home/a", true).unwrap().mode, 0o600);
    // not another user, not even one in the same group
    assert_eq!(
        t.call(
            BOB,
            Request::Chmod {
                path: "/home/a",
                mode: 0o777
            }
        )
        .status,
        EPERM
    );
    assert_eq!(t.s.vfs().stat("/", "/home/a", true).unwrap().mode, 0o600);
    // root
    assert_eq!(
        t.call(
            ROOT,
            Request::Chmod {
                path: "/home/a",
                mode: 0o644
            }
        )
        .status,
        OK
    );
    // anything past the nine permission bits is invalid, for the owner and for root
    for who in [ALICE, ROOT] {
        for mode in [0o1000, 0o4755, 0o7777, 0o10000, u16::MAX] {
            assert_eq!(
                t.call(
                    who,
                    Request::Chmod {
                        path: "/home/a",
                        mode
                    }
                )
                .status,
                EINVAL,
                "{mode:o}"
            );
        }
    }
    assert_eq!(t.s.vfs().stat("/", "/home/a", true).unwrap().mode, 0o644);
    // mode 0 is allowed (the owner locks themselves out of everything but chmod)
    assert_eq!(
        t.call(
            ALICE,
            Request::Chmod {
                path: "/home/a",
                mode: 0
            }
        )
        .status,
        OK
    );
    assert_eq!(
        t.call(
            ALICE,
            Request::Open {
                flags: O_READ,
                path: "/home/a"
            }
        )
        .status,
        EACCES
    );
    assert_eq!(
        t.call(
            ALICE,
            Request::Chmod {
                path: "/home/a",
                mode: 0o644
            }
        )
        .status,
        OK
    );
    // missing path, relative path
    assert_eq!(
        t.call(
            ALICE,
            Request::Chmod {
                path: "/home/none",
                mode: 0
            }
        )
        .status,
        ENOENT
    );
    assert_eq!(
        t.call(ALICE, Request::Chmod { path: "a", mode: 0 }).status,
        EINVAL
    );
    // search permission is needed to reach the file
    assert_eq!(
        t.call(
            ALICE,
            Request::Chmod {
                path: "/home",
                mode: 0o700
            }
        )
        .status,
        EPERM,
        "/home is root's"
    );
    assert_eq!(
        t.call(
            ROOT,
            Request::Chmod {
                path: "/home",
                mode: 0o700
            }
        )
        .status,
        OK
    );
    assert_eq!(
        t.call(
            ALICE,
            Request::Chmod {
                path: "/home/a",
                mode: 0o600
            }
        )
        .status,
        EACCES
    );
}

#[test]
fn chown_rules() {
    let mut t = world();
    assert_eq!(
        t.call(
            ALICE,
            Request::Open {
                flags: O_WRITE | O_CREATE,
                path: "/home/a"
            }
        )
        .status,
        OK
    );
    let owner = |t: &mut T| {
        let r = t.call(ROOT, Request::Owner { path: "/home/a" });
        (r.a as u32, r.b as u32)
    };
    assert_eq!(owner(&mut t), (1000, 100));
    // the owner cannot give the file away, nor take a group they are not in
    assert_eq!(
        t.call(
            ALICE,
            Request::Chown {
                path: "/home/a",
                uid: 1001,
                gid: NO_ID
            }
        )
        .status,
        EPERM
    );
    assert_eq!(
        t.call(
            ALICE,
            Request::Chown {
                path: "/home/a",
                uid: NO_ID,
                gid: 2000
            }
        )
        .status,
        EPERM
    );
    assert_eq!(owner(&mut t), (1000, 100));
    // but may move it to a group they are in (supplementary 10), or change nothing
    assert_eq!(
        t.call(
            ALICE,
            Request::Chown {
                path: "/home/a",
                uid: NO_ID,
                gid: 10
            }
        )
        .status,
        OK
    );
    assert_eq!(owner(&mut t), (1000, 10));
    assert_eq!(
        t.call(
            ALICE,
            Request::Chown {
                path: "/home/a",
                uid: NO_ID,
                gid: NO_ID
            }
        )
        .status,
        OK
    );
    assert_eq!(
        t.call(
            ALICE,
            Request::Chown {
                path: "/home/a",
                uid: 1000,
                gid: 100
            }
        )
        .status,
        OK
    );
    assert_eq!(owner(&mut t), (1000, 100));
    // someone else's file: nothing
    assert_eq!(
        t.call(
            BOB,
            Request::Chown {
                path: "/home/a",
                uid: NO_ID,
                gid: 100
            }
        )
        .status,
        EPERM
    );
    assert_eq!(
        t.call(
            BOB,
            Request::Chown {
                path: "/home/a",
                uid: 1001,
                gid: NO_ID
            }
        )
        .status,
        EPERM
    );
    // root may do anything, including ids nobody has
    assert_eq!(
        t.call(
            ROOT,
            Request::Chown {
                path: "/home/a",
                uid: 50,
                gid: 50
            }
        )
        .status,
        OK
    );
    assert_eq!(owner(&mut t), (50, 50));
    assert_eq!(
        t.call(
            ROOT,
            Request::Chown {
                path: "/home/a",
                uid: 4000,
                gid: NO_ID
            }
        )
        .status,
        OK
    );
    assert_eq!(owner(&mut t), (4000, 50));
    // alice no longer owns it: she cannot chmod it either
    assert_eq!(
        t.call(
            ALICE,
            Request::Chmod {
                path: "/home/a",
                mode: 0o777
            }
        )
        .status,
        EPERM
    );
    assert_eq!(
        t.call(
            ROOT,
            Request::Chown {
                path: "/nope",
                uid: 1,
                gid: 1
            }
        )
        .status,
        ENOENT
    );
}

#[test]
fn shadow_setup_the_way_the_installer_does_it() {
    // root creates /etc/shadow, hands it to the service account and makes it private; afterwards
    // only that account (and root) can read it
    let mut t = world();
    const AUTHD: u64 = 5;
    assert_eq!(t.ctl(bind(AUTHD, 50, 50, &[])), OK);
    assert_eq!(t.call(ROOT, Request::Mkdir { path: "/etc" }).status, OK);
    assert_eq!(
        t.call(
            ROOT,
            Request::Open {
                flags: O_WRITE | O_CREATE | O_EXCL,
                path: "/etc/shadow"
            }
        )
        .status,
        OK
    );
    assert_eq!(
        t.call(
            ROOT,
            Request::Chown {
                path: "/etc/shadow",
                uid: 50,
                gid: 50
            }
        )
        .status,
        OK
    );
    assert_eq!(
        t.call(
            ROOT,
            Request::Chmod {
                path: "/etc/shadow",
                mode: 0o600
            }
        )
        .status,
        OK
    );
    assert_eq!(
        t.call(
            AUTHD,
            Request::Open {
                flags: O_READ,
                path: "/etc/shadow"
            }
        )
        .status,
        OK
    );
    for who in [ALICE, BOB] {
        assert_eq!(
            t.call(
                who,
                Request::Open {
                    flags: O_READ,
                    path: "/etc/shadow"
                }
            )
            .status,
            EACCES
        );
        assert_eq!(
            t.call(
                who,
                Request::Open {
                    flags: O_WRITE,
                    path: "/etc/shadow"
                }
            )
            .status,
            EACCES
        );
        assert_eq!(
            t.call(
                who,
                Request::Chmod {
                    path: "/etc/shadow",
                    mode: 0o666
                }
            )
            .status,
            EPERM
        );
    }
}

#[test]
fn retired_slots_are_never_handed_out_again() {
    let mut t = T::new();
    let a = t.s.open_session(1, Cred::ROOT).unwrap();
    assert_eq!(
        t.s.retire_slot(a).err(),
        Some(EBUSY),
        "a live session's slot cannot be retired"
    );
    t.s.close_session(1);
    assert_eq!(t.s.retire_slot(a), Ok(()));
    assert_eq!(t.s.free_slots(), MAX_SESSIONS - 1);
    let b = t.s.open_session(2, Cred::ROOT).unwrap();
    assert_ne!(a, b);
    assert_eq!(t.s.retire_slot(MAX_SESSIONS).err(), Some(EINVAL));
    // retire everything: no new session can be opened and the error says why
    t.s.close_session(2);
    for i in 0..MAX_SESSIONS {
        let _ = t.s.retire_slot(i);
    }
    assert_eq!(t.s.free_slots(), 0);
    assert_eq!(t.s.open_session(3, Cred::ROOT).err(), Some(EMFILE));
    // retiring twice is harmless
    assert_eq!(t.s.retire_slot(0), Ok(()));
}

// ---- delegated sessions (a shell hands each utility a session of its own) ----

#[test]
fn a_delegate_acts_as_its_parent_and_has_its_own_handles() {
    let mut t = T::new();
    assert_eq!(t.ctl(bind(ALICE, 0, 0, &[])), OK);
    let child = t.s.delegate(ALICE).unwrap();
    assert!(child >= DELEGATE_BASE);
    let who = t.call(child, Request::Whoami);
    assert_eq!((who.status, who.a, who.b), (OK, 0, 0));
    // handles are per session: the parent's open file is not the child's
    let f = t.call(
        ALICE,
        Request::Open {
            flags: O_WRITE | O_CREATE,
            path: "/a",
        },
    );
    assert_eq!(f.status, OK);
    let r = t.call(child, Request::Close { handle: f.a as u32 });
    assert_eq!(r.status, EBADF);
    // same identity, same permissions: a path that does not exist is the same error for both
    let r = t.call(
        child,
        Request::Open {
            flags: O_WRITE | O_CREATE,
            path: "/nodir/x",
        },
    );
    assert_eq!(r.status, ENOENT);
}

#[test]
fn delegates_cannot_delegate_and_unbound_badges_cannot_either() {
    let mut t = T::new();
    assert_eq!(t.ctl(bind(ALICE, 1000, 100, &[])), OK);
    let child = t.s.delegate(ALICE).unwrap();
    assert_eq!(t.s.delegate(child), Err(EPERM));
    assert_eq!(t.s.delegate(BOB), Err(EACCES));
}

#[test]
fn only_the_delegator_can_revoke() {
    let mut t = T::new();
    assert_eq!(t.ctl(bind(ALICE, 1000, 100, &[])), OK);
    assert_eq!(t.ctl(bind(BOB, 1001, 100, &[])), OK);
    let child = t.s.delegate(ALICE).unwrap();
    assert_eq!(t.call(child, Request::Whoami).status, OK);
    assert_eq!(t.s.revoke(BOB, child), Err(EPERM));
    assert_eq!(t.s.revoke(child, child), Err(EPERM));
    assert_eq!(t.s.revoke(ALICE, child), Ok(()));
    // revoked: the badge is unbound and the session is gone
    assert_eq!(t.s.session_for(child), Err(EACCES));
    assert_eq!(t.s.revoke(ALICE, child), Err(ENOENT), "revoking twice");
    assert_eq!(t.s.revoke(ALICE, ALICE), Err(ENOENT), "not a delegate");
    assert_eq!(
        t.s.free_slots(),
        MAX_SESSIONS,
        "the delegate's session is gone"
    );
}

#[test]
fn unbinding_the_parent_ends_its_delegates() {
    let mut t = T::new();
    assert_eq!(t.ctl(bind(ALICE, 1000, 100, &[])), OK);
    let a = t.s.delegate(ALICE).unwrap();
    let b = t.s.delegate(ALICE).unwrap();
    t.call(a, Request::Whoami);
    t.call(b, Request::Whoami);
    assert_eq!(t.s.delegates_of(ALICE), [a, b]);
    assert_eq!(t.ctl(Request::Unbind { badge: ALICE }), OK);
    assert!(t.s.delegates_of(ALICE).is_empty());
    assert_eq!(t.s.session_for(a), Err(EACCES));
    assert_eq!(t.s.session_for(b), Err(EACCES));
    assert_eq!(t.s.free_slots(), MAX_SESSIONS);
}

#[test]
fn delegation_runs_out_of_slots_with_emfile_and_recovers_after_revoke() {
    let mut t = T::new();
    assert_eq!(t.ctl(bind(ALICE, 1000, 100, &[])), OK);
    t.call(ALICE, Request::Whoami); // alice's own session takes one slot
    let mut kids = Vec::new();
    // slots promised to delegates that have not attached yet count as taken
    for _ in 0..MAX_SESSIONS - 1 {
        kids.push(t.s.delegate(ALICE).unwrap());
    }
    assert_eq!(t.s.delegate(ALICE), Err(EMFILE));
    // the delegates attach lazily; the count does not change
    for k in &kids {
        assert_eq!(t.call(*k, Request::Whoami).status, OK);
    }
    assert_eq!(t.s.delegate(ALICE), Err(EMFILE));
    assert_eq!(t.s.revoke(ALICE, kids[0]), Ok(()));
    let again = t.s.delegate(ALICE).unwrap();
    assert!(
        !kids.contains(&again),
        "a revoked badge is not reused at once"
    );
    assert_eq!(t.call(again, Request::Whoami).status, OK);
}

#[test]
fn delegates_and_revokes_are_not_session_requests() {
    let mut t = T::new();
    assert_eq!(t.ctl(bind(ALICE, 1000, 100, &[])), OK);
    // they carry a capability (Delegate's reply) or end a link (Revoke): only the server program handles them
    assert_eq!(t.call(ALICE, Request::Delegate).status, EPROTO);
    assert_eq!(t.call(ALICE, Request::Revoke { badge: 5 }).status, EPROTO);
    // the control channel refuses them
    assert_eq!(t.ctl(Request::Delegate), EPERM);
}

// ---- requests without an answer (a client that is about to be gone) ----

#[test]
fn a_client_that_leaves_lets_go_of_its_files_and_its_slot() {
    let mut t = world();
    let free = t.s.free_slots();
    let new = Request::Open {
        flags: O_WRITE | O_CREATE,
        path: "/home/f",
    };
    let (a, b) = (t.call(ALICE, new), t.call(ALICE, new));
    assert_eq!((a.status, b.status), (OK, OK));
    let slot = t.s.session_for(ALICE).unwrap();
    // one file, with its lock
    let lock = |r: Reply| Request::Lock {
        handle: r.a as u32,
        exclusive: true,
    };
    assert_eq!(t.call(ALICE, lock(a)).status, OK);
    assert_eq!(t.call(ALICE, lock(b)).status, EAGAIN);
    let handle = a.a as u32;
    assert!(!t.s.notice(slot, via_wire(Request::Forget { handle })));
    assert!(
        !t.s.notice(slot, via_wire(Request::Forget { handle })),
        "again"
    );
    assert_eq!(t.call(ALICE, Request::Fstat { handle }).status, EBADF);
    assert_eq!(t.call(ALICE, lock(b)).status, OK);
    // then all of it. The badge is still alice's.
    assert!(t.s.notice(slot, via_wire(Request::Detach)));
    assert_eq!(t.s.free_slots(), free);
    assert!(
        !t.s.notice(slot, via_wire(Request::Detach)),
        "nobody is there"
    );
    let r = t.call(ALICE, Request::Whoami);
    assert_eq!((r.status, r.a), (OK, 1000));
    assert_eq!(t.call(ALICE, lock(b)).status, EBADF);
}

#[test]
fn a_delegate_that_leaves_is_forgotten() {
    let mut t = world();
    let child = t.s.delegate(ALICE).unwrap();
    let slot = t.s.session_for(child).unwrap();
    assert!(t.s.notice(slot, Request::Detach));
    assert_eq!(t.s.session_for(child), Err(EACCES));
    assert!(t.s.delegates_of(ALICE).is_empty());
    assert_eq!(t.s.revoke(ALICE, child), Err(ENOENT));
}

#[test]
fn a_delegate_in_use_is_not_idle() {
    let mut t = world();
    let child = t.s.delegate(ALICE).unwrap();
    assert_eq!(t.s.revoke_idle(BOB, child), Err(EPERM));
    assert_eq!(t.s.revoke_idle(ALICE, child), Ok(()), "never used");
    assert_eq!(t.s.revoke_idle(ALICE, child), Err(ENOENT));
    let child = t.s.delegate(ALICE).unwrap();
    assert_eq!(t.call(child, Request::Whoami).status, OK);
    assert_eq!(t.s.revoke_idle(ALICE, child), Err(EBUSY));
    assert_eq!(
        t.s.revoke_idle(BOB, child),
        Err(EPERM),
        "whether it is in use is not told"
    );
    assert_eq!(t.call(child, Request::Whoami).status, OK, "it goes on");
}

#[test]
fn only_requests_without_an_answer_are_taken_as_such() {
    let mut t = world();
    let slot = t.s.session_for(ALICE).unwrap();
    assert!(!t.s.notice(slot, Request::Mkdir { path: "/home/d" }));
    assert_eq!(
        t.call(ALICE, Request::Stat { path: "/home/d" }).status,
        ENOENT
    );
    for r in [Request::Forget { handle: 0 }, Request::Detach] {
        assert!(!r.answered());
        assert_eq!(t.call(ALICE, r).status, EPROTO);
        assert_eq!(t.ctl(r), EPERM);
    }
}
