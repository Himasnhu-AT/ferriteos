//! The power going out while the system files are being written: the real request handler on the
//! real disk format, stopped after every request in turn and then booted again from the disk.
use authd::accounts;
use authd::argon2::{Params, ZERO_BLOCK};
use authd::firstboot;
use authd::lockout::{Policy, Table};
use authd::phc::PasswordHash;
use authd::sysfs::{self, Errno, SystemFs};
use authd::userdb::UserDb;
use ffs::{BLOCK_SIZE, BlockDevice, IoError};
use fsproto::wire::*;
use fsserver::Server;
use std::{cell::RefCell, rc::Rc};

const CAPACITY: usize = 256 * 1024;
const POWER_OFF: Errno = -32;
const ETIMEDOUT: Errno = -110;

#[derive(Clone)]
struct Disk(Rc<RefCell<Vec<[u8; BLOCK_SIZE]>>>);

impl Disk {
    fn blank() -> Disk {
        Disk(Rc::new(RefCell::new(vec![[0; BLOCK_SIZE]; 512])))
    }
    /// Another disk with the same contents.
    fn copy(&self) -> Disk {
        Disk(Rc::new(RefCell::new(self.0.borrow().clone())))
    }
}

impl BlockDevice for Disk {
    fn block_count(&self) -> u64 {
        self.0.borrow().len() as u64
    }
    fn read_block(&mut self, block: u64, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), IoError> {
        *buf = self.0.borrow()[block as usize];
        Ok(())
    }
    fn write_block(&mut self, block: u64, buf: &[u8; BLOCK_SIZE]) -> Result<(), IoError> {
        self.0.borrow_mut()[block as usize] = *buf;
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

/// A file service on a disk, as vfsd runs it: what a request changed is committed before the
/// request is answered. After `budget` requests the power is off.
struct Machine {
    server: Server,
    buf: Vec<u8>,
    budget: usize,
    requests: usize,
    /// The answer to this request (by number) is lost, and whether the request is carried out.
    lose: Option<(usize, bool)>,
    /// That has happened: nothing is answered until the client attaches again.
    silent: bool,
}

impl Machine {
    fn boot(disk: &Disk) -> Machine {
        let options = persist::Options {
            capacity: Some((CAPACITY, CAPACITY)),
            ..persist::Options::default()
        };
        let opened = persist::open(disk.clone(), options).expect("the disk opens");
        let mut server = Server::new(CAPACITY);
        *server.vfs_mut() = opened.vfs;
        server.bind(1, perm::Cred::ROOT).unwrap();
        Machine {
            server,
            buf: vec![0; BUF_SIZE],
            budget: usize::MAX,
            requests: 0,
            lose: None,
            silent: false,
        }
    }

    /// Counts a request that is to be carried out; true if nobody will hear of it.
    fn begin(&mut self) -> Result<bool, Errno> {
        if self.silent {
            return Err(ETIMEDOUT);
        }
        if self.requests == self.budget {
            return Err(POWER_OFF);
        }
        let lost = self.lose.filter(|(at, _)| *at == self.requests);
        self.requests += 1;
        self.silent = lost.is_some();
        match lost {
            Some((_, false)) => Err(ETIMEDOUT),
            lost => Ok(lost.is_some()),
        }
    }

    /// The client has attached again, and from now on every answer arrives.
    fn reattach(&mut self) {
        self.silent = false;
        self.lose = None;
    }

    fn call(&mut self, r: Request) -> Result<u64, Errno> {
        let lost = self.begin()?;
        let slot = self.server.session_for(1).unwrap();
        let reply = self.server.handle(slot, r, &mut self.buf);
        if r.mutates() {
            self.server.vfs_mut().commit().unwrap();
        }
        if lost {
            return Err(ETIMEDOUT);
        }
        if reply.status < 0 {
            Err(reply.status)
        } else {
            Ok(reply.a)
        }
    }

    fn open(&mut self, path: &str, flags: u32) -> Result<u32, Errno> {
        Ok(self.call(Request::Open { flags, path })? as u32)
    }

    fn read(&mut self, path: &str) -> Option<String> {
        let h = self.open(path, O_READ).ok()?;
        let len = BUF_SIZE as u32;
        let n = self
            .call(Request::Read {
                handle: h,
                offset: 0,
                len,
            })
            .unwrap() as usize;
        let text = String::from_utf8(self.buf[..n].to_vec()).unwrap();
        self.call(Request::Close { handle: h }).unwrap();
        Some(text)
    }
}

impl SystemFs for Machine {
    fn read_all(&mut self, path: &str, buf: &mut [u8]) -> Result<Option<usize>, Errno> {
        let handle = match self.open(path, O_READ) {
            Ok(h) => h,
            Err(ENOENT) => return Ok(None),
            Err(e) => return Err(e),
        };
        let len = buf.len() as u32;
        let offset = 0;
        let n = self.call(Request::Read {
            handle,
            offset,
            len,
        })? as usize;
        buf[..n].copy_from_slice(&self.buf[..n]);
        self.call(Request::Close { handle })?;
        Ok(Some(n))
    }
    fn size(&mut self, path: &str) -> Result<Option<u64>, Errno> {
        if self.begin()? {
            return Err(ETIMEDOUT);
        }
        match self.server.vfs().stat("/", path, true) {
            Ok(st) => Ok(Some(st.size as u64)),
            Err(_) => Ok(None),
        }
    }
    fn mkdir(&mut self, path: &str) -> Result<(), Errno> {
        self.call(Request::Mkdir { path }).map(|_| ())
    }
    fn chmod(&mut self, path: &str, mode: u16) -> Result<(), Errno> {
        self.call(Request::Chmod { path, mode }).map(|_| ())
    }
    fn chown(&mut self, path: &str, uid: u32, gid: u32) -> Result<(), Errno> {
        self.call(Request::Chown { path, uid, gid }).map(|_| ())
    }
    fn write_new(&mut self, path: &str, data: &[u8]) -> Result<(), Errno> {
        let handle = self.open(path, O_WRITE | O_CREATE | O_EXCL | O_PRIVATE)?;
        self.buf[..data.len()].copy_from_slice(data);
        let len = data.len() as u32;
        self.call(Request::Write {
            handle,
            offset: 0,
            len,
        })?;
        self.call(Request::Close { handle }).map(|_| ())
    }
    fn rename(&mut self, from: &str, to: &str) -> Result<(), Errno> {
        self.call(Request::Rename { from, to }).map(|_| ())
    }
    fn unlink(&mut self, path: &str) -> Result<(), Errno> {
        self.call(Request::Unlink { path }).map(|_| ())
    }
    fn replace(&mut self, path: &str, data: &[u8]) -> Result<(), Errno> {
        let handle = self.open(path, O_WRITE)?;
        self.buf[..data.len()].copy_from_slice(data);
        let len = data.len() as u32;
        self.call(Request::Replace { handle, len })?;
        self.call(Request::Close { handle }).map(|_| ())
    }
    fn volume(&mut self) -> Result<Option<u64>, Errno> {
        if self.call(Request::StatFs)? == 0 {
            return Ok(None);
        }
        let mut b = [0; FsStat::BYTES];
        b.copy_from_slice(&self.buf[..FsStat::BYTES]);
        let s = FsStat::from_bytes(&b);
        Ok(Some(s.block_size * s.total_blocks))
    }
}

const TINY: Params = Params {
    m_kib: 16,
    t: 1,
    p: 1,
};

/// The account files of a disk a development image installed: three accounts with a hash. A release
/// image locks those hashes when it reads them, so the shadow it writes for the first password is
/// shorter than the one it replaces.
fn development_files() -> (String, String, String) {
    let mut mem = vec![ZERO_BLOCK; TINY.blocks()];
    let mut shadow = String::new();
    let salts = [
        ("root", b"ferrite-dev-root"),
        ("alice", b"ferrite-dev-alic"),
        ("bob", b"ferrite-dev-bob!"),
    ];
    for (name, salt) in salts {
        let hash = PasswordHash::create(TINY, b"a public password", salt, &mut mem).unwrap();
        shadow += &format!("{name}:{}\n", hash.encode());
    }
    shadow += "authd:!\n";
    let passwd = "root:x:0:0:Super User:/root:/bin/sh\nalice:x:1000:100:Alice:/home/alice:/bin/sh\nbob:x:1001:100:Bob:/home/bob:/bin/sh\nauthd:x:50:50:Login service:/:/bin/false\n";
    let group = "root:x:0:\nusers:x:100:\nauthd:x:50:\n";
    (passwd.into(), group.into(), shadow)
}

#[test]
fn a_power_cut_while_the_first_password_is_stored_leaves_a_shadow_that_parses() {
    let (passwd, group, old) = development_files();
    let mut db = UserDb::parse(&passwd, &group, &old).unwrap();
    firstboot::lock_development_hashes(&mut db);
    let mut mem = vec![ZERO_BLOCK; TINY.blocks()];
    let new = firstboot::with_password(&db, b"correct horse", TINY, &[7; 16], &mut mem)
        .unwrap()
        .to_shadow();
    assert!(
        new.len() < old.len(),
        "the case of interest is a text that gets shorter"
    );

    for cut in 0.. {
        let disk = Disk::blank();
        let mut m = Machine::boot(&disk);
        m.mkdir("/etc").unwrap();
        m.write_new(sysfs::SHADOW, old.as_bytes()).unwrap();
        m.requests = 0;
        m.budget = cut;
        let finished = sysfs::store_shadow(&mut m, &new).is_ok();
        drop(m);
        let found = Machine::boot(&disk).read(sysfs::SHADOW).unwrap();
        UserDb::parse(&passwd, &group, &found)
            .unwrap_or_else(|e| panic!("after a cut behind request {cut}: {e:?}\n{found}"));
        assert!(
            found == old || found == new,
            "after a cut behind request {cut}: {found}"
        );
        if finished {
            assert_eq!(found, new);
            assert!(cut >= 2, "the store took {cut} requests");
            break;
        }
    }
}

fn files() -> authd::defaults::Files {
    let (passwd, group, shadow) = development_files();
    authd::defaults::Files {
        passwd,
        group,
        shadow,
    }
}

const HOMES: [sysfs::Home; 2] = [("/home/alice", 1000, 100), ("/home/bob", 1001, 100)];

fn install(m: &mut Machine) -> Result<bool, sysfs::InstallError> {
    sysfs::install(m, || (files(), HOMES.to_vec()))
}

/// What an install leaves behind, whichever way it got there.
fn check_installed(m: &mut Machine, when: &str) {
    let f = files();
    let want = [
        ("/etc", 0o755, 0, 0, None),
        ("/home", 0o755, 0, 0, None),
        ("/root", 0o700, 0, 0, None),
        ("/home/alice", 0o700, 1000, 100, None),
        ("/home/bob", 0o700, 1001, 100, None),
        ("/etc/passwd", 0o644, 0, 0, Some(f.passwd)),
        ("/etc/group", 0o644, 0, 0, Some(f.group)),
        ("/etc/shadow", 0o600, 50, 50, Some(f.shadow)),
        ("/var", 0o755, 0, 0, None),
        ("/var/lib", 0o755, 0, 0, None),
        (sysfs::STATE_DIR, 0o700, 50, 50, None),
        (sysfs::UNITS_DIR, 0o755, 0, 0, None),
        ("/etc/installed", 0o644, 0, 0, Some("installed\n".into())),
    ];
    for (path, mode, uid, gid, text) in want {
        let st = m
            .server
            .vfs()
            .stat("/", path, false)
            .unwrap_or_else(|e| panic!("{when}: {path}: {e:?}"));
        assert_eq!(
            (st.mode, st.uid, st.gid),
            (mode, uid, gid),
            "{when}: {path}"
        );
        if let Some(text) = text {
            assert_eq!(m.read(path), Some(text), "{when}: {path}");
        }
    }
    let etc = m.server.vfs().resolve("/", "/etc", true).unwrap();
    let names: Vec<String> = m
        .server
        .vfs()
        .readdir(etc)
        .unwrap()
        .into_iter()
        .map(|(n, _)| n)
        .filter(|n| n != "." && n != "..")
        .collect();
    assert_eq!(
        names,
        ["group", "installed", "passwd", "shadow", "units"],
        "{when}"
    );
}

#[test]
fn a_power_cut_at_any_step_of_the_install_is_finished_by_the_next_boot() {
    for cut in 0.. {
        let disk = Disk::blank();
        let mut m = Machine::boot(&disk);
        m.budget = cut;
        let finished = install(&mut m).is_ok();
        drop(m);
        let mut m = Machine::boot(&disk);
        install(&mut m)
            .unwrap_or_else(|e| panic!("the boot after a cut behind request {cut}: {e:?}"));
        drop(m);
        check_installed(
            &mut Machine::boot(&disk),
            &format!("cut behind request {cut}"),
        );
        if finished {
            assert!(cut > 20, "the install took {cut} requests");
            break;
        }
    }
}

#[test]
fn a_power_cut_while_an_interrupted_install_is_being_finished() {
    for first in [3, 9, 15, 21, 27] {
        for cut in 0.. {
            let disk = Disk::blank();
            let mut m = Machine::boot(&disk);
            m.budget = first;
            let _ = install(&mut m);
            drop(m);
            let mut m = Machine::boot(&disk);
            m.budget = cut;
            let finished = install(&mut m).is_ok();
            drop(m);
            let mut m = Machine::boot(&disk);
            let when = format!("cuts behind requests {first} and {cut}");
            install(&mut m).unwrap_or_else(|e| panic!("{when}: {e:?}"));
            drop(m);
            check_installed(&mut Machine::boot(&disk), &when);
            if finished {
                break;
            }
        }
    }
}

#[test]
fn finishing_an_install_never_resets_a_password_that_is_set() {
    let disk = Disk::blank();
    let mut m = Machine::boot(&disk);
    install(&mut m).unwrap();
    let mut mem = vec![ZERO_BLOCK; TINY.blocks()];
    let hash = PasswordHash::create(TINY, b"chosen by a person", &[9; 16], &mut mem).unwrap();
    let chosen = format!("root:{}\nalice:!\nbob:!\nauthd:!\n", hash.encode());
    sysfs::store_shadow(&mut m, &chosen).unwrap();
    // whatever took the marker away
    m.unlink(sysfs::MARKER).unwrap();
    drop(m);
    let mut m = Machine::boot(&disk);
    let asked = sysfs::install(&mut m, || panic!("the accounts are not to be made again"));
    assert_eq!(asked, Ok(true));
    assert_eq!(m.read(sysfs::SHADOW), Some(chosen));
    assert!(m.size(sysfs::MARKER).unwrap().is_some());
}

#[test]
fn an_installed_system_is_left_alone() {
    let disk = Disk::blank();
    let mut m = Machine::boot(&disk);
    assert_eq!(install(&mut m), Ok(true));
    let asked = sysfs::install(&mut m, || panic!("nothing is needed"));
    assert_eq!(asked, Ok(false));
}

#[test]
fn a_disk_from_before_the_login_service_had_a_directory_gets_one() {
    for cut in 0.. {
        let disk = Disk::blank();
        let mut m = Machine::boot(&disk);
        install(&mut m).unwrap();
        m.server.vfs_mut().rmdir("/", sysfs::STATE_DIR).unwrap();
        m.server.vfs_mut().rmdir("/", "/var/lib").unwrap();
        m.server.vfs_mut().rmdir("/", sysfs::UNITS_DIR).unwrap();
        m.server.vfs_mut().commit().unwrap();
        m.requests = 0;
        m.budget = cut;
        let finished = install(&mut m).is_ok();
        drop(m);
        let mut m = Machine::boot(&disk);
        assert_eq!(install(&mut m), Ok(false));
        drop(m);
        let when = format!("a directory added, cut behind request {cut}");
        check_installed(&mut Machine::boot(&disk), &when);
        if finished {
            break;
        }
    }
}

#[test]
fn a_power_cut_while_the_failed_logins_are_stored_leaves_the_old_state_or_the_new_one() {
    let policy = Policy::DEFAULT;
    let mut table = Table::new();
    let mut texts = Vec::new();
    for _ in 0..4 {
        table.record_failure("root", 1_000, &policy).unwrap();
        texts.push(table.save(1_000, &policy));
    }
    for (old, new) in [(None, &texts[0]), (Some(&texts[2]), &texts[3])] {
        for cut in 0.. {
            let disk = Disk::blank();
            let mut m = Machine::boot(&disk);
            install(&mut m).unwrap();
            if let Some(old) = old {
                sysfs::store_lockout(&mut m, old).unwrap();
            }
            m.requests = 0;
            m.budget = cut;
            let finished = sysfs::store_lockout(&mut m, new).is_ok();
            drop(m);
            let mut m = Machine::boot(&disk);
            let found = m.read(sysfs::LOCKOUT);
            assert!(
                found.as_ref() == old || found.as_ref() == Some(new),
                "after a cut behind request {cut}: {found:?}"
            );
            // whatever the cut left behind is not in the way of the next store
            sysfs::store_lockout(&mut m, new).unwrap();
            assert_eq!(m.read(sysfs::LOCKOUT).as_ref(), Some(new));
            if finished {
                assert_eq!(found.as_ref(), Some(new));
                break;
            }
        }
    }
}

fn db_of(f: &authd::defaults::Files) -> UserDb {
    UserDb::parse(&f.passwd, &f.group, &f.shadow).expect("the account files parse")
}

fn files_of(db: &UserDb) -> authd::defaults::Files {
    authd::defaults::Files {
        passwd: db.to_passwd(),
        group: db.to_group(),
        shadow: db.to_shadow(),
    }
}

/// Adds or deletes an account with the power going out behind every request, and once more behind
/// every request of the boot that finishes the change. What counts is all of the old accounts or all
/// of the new ones, at any moment; once the change has been accepted it is the new ones.
#[test]
fn a_power_cut_while_accounts_change_leaves_the_old_accounts_or_the_new_ones() {
    let old = db_of(&files());
    let mut mem = vec![ZERO_BLOCK; TINY.blocks()];
    let hash = PasswordHash::create(TINY, b"carols", &[3; 16], &mut mem).unwrap();
    let (added, id) = old.with_user("carol", 0, hash).unwrap();
    let deleted = old.without_user("alice").unwrap();
    let home = Some((String::from("/home/carol"), id));
    for (new, home, last_id) in [(added, home, id), (deleted, None, 1001)] {
        let change = accounts::State {
            last_id,
            pending: Some(accounts::Change::new(
                &files(),
                files_of(&new),
                home.clone(),
            )),
        };
        for cut in 0.. {
            let disk = Disk::blank();
            let mut m = Machine::boot(&disk);
            install(&mut m).unwrap();
            m.requests = 0;
            m.budget = cut;
            let accepted = accounts::store(&mut m, &change).is_ok();
            let finished = accepted && accounts::finish(&mut m, &change).is_ok();
            drop(m);
            let mut second = 0;
            loop {
                let when = format!("cuts behind requests {cut} and {second}");
                let mut m = Machine::boot(&disk);
                let (files, state) = accounts::read(&mut m).expect(&when);
                let now = db_of(&files);
                let state = state.expect(&when);
                assert!(now == old || now == new, "{when}");
                assert!(
                    !accepted || now == new,
                    "{when}: an accepted change is lost"
                );
                m.requests = 0;
                m.budget = second;
                let done = accounts::finish(&mut m, &state).is_ok();
                drop(m);
                second += 1;
                if !done {
                    continue;
                }
                let mut m = Machine::boot(&disk);
                let now_in_files = authd::defaults::Files {
                    passwd: m.read("/etc/passwd").unwrap(),
                    group: m.read("/etc/group").unwrap(),
                    shadow: m.read("/etc/shadow").unwrap(),
                };
                assert_eq!(db_of(&now_in_files), now, "{when}");
                assert_eq!(accounts::state(&mut m).unwrap().pending, None, "{when}");
                let made = m.server.vfs().stat("/", "/home/carol", false).ok();
                if now == new && home.is_some() {
                    let st = made.expect(&when);
                    assert_eq!((st.mode, st.uid, st.gid), (0o700, id, id), "{when}");
                    assert_eq!(accounts::state(&mut m).unwrap().last_id, id);
                } else {
                    assert!(made.is_none(), "{when}: a home for nobody");
                }
                let st = m.server.vfs().stat("/", "/etc/shadow", false).unwrap();
                assert_eq!((st.mode, st.uid), (0o600, 50), "{when}");
                break;
            }
            if finished {
                assert!(cut > 10, "the change took {cut} requests");
                break;
            }
        }
    }
}

/// The log that a start of the machine finds half full makes room for a new one, and nothing of it is
/// lost by a power cut on the way.
#[test]
fn a_long_audit_log_becomes_the_old_one_at_the_next_start() {
    let disk = Disk::blank();
    let mut m = Machine::boot(&disk);
    install(&mut m).unwrap();
    let limit = append_limit(m.volume().unwrap()) as usize;
    drop(m);
    let write = |path: &str, c: char, len: usize| {
        let mut m = Machine::boot(&disk);
        let v = m.server.vfs_mut();
        v.write_file("/", path, c.to_string().repeat(len).as_bytes(), false)
            .unwrap();
        v.commit().unwrap();
    };
    write(audit::OLD_LOG, 'o', 10);
    write(audit::LOG, 'n', limit / 2);
    let mut m = Machine::boot(&disk);
    install(&mut m).unwrap();
    assert_eq!(m.size(audit::LOG).unwrap(), Some(limit as u64 / 2));
    drop(m);
    write(audit::LOG, 'n', limit / 2 + 1);
    for cut in 0.. {
        let disk = disk.copy();
        let mut m = Machine::boot(&disk);
        m.budget = cut;
        let finished = install(&mut m).is_ok();
        drop(m);
        let mut m = Machine::boot(&disk);
        install(&mut m).unwrap();
        assert_eq!(m.size(audit::LOG).unwrap(), Some(0), "{cut}");
        assert_eq!(m.size(audit::OLD_LOG).unwrap(), Some(limit as u64 / 2 + 1));
        let v = m.server.vfs();
        let log = v.stat("/", audit::LOG, true).unwrap();
        assert_eq!(
            (log.mode, log.uid, log.gid),
            (0o600, audit::UID, audit::GID)
        );
        if finished {
            break;
        }
    }
}

/// carol is added.
fn addition() -> accounts::State {
    let mut mem = vec![ZERO_BLOCK; TINY.blocks()];
    let hash = PasswordHash::create(TINY, b"carols", &[3; 16], &mut mem).unwrap();
    let (new, id) = db_of(&files()).with_user("carol", 0, hash).unwrap();
    let home = Some((String::from("/home/carol"), id));
    accounts::State {
        last_id: id,
        pending: Some(accounts::Change::new(&files(), files_of(&new), home)),
    }
}

fn account_files(m: &mut Machine) -> authd::defaults::Files {
    authd::defaults::Files {
        passwd: m.read("/etc/passwd").unwrap(),
        group: m.read("/etc/group").unwrap(),
        shadow: m.read("/etc/shadow").unwrap(),
    }
}

/// A change counts, and before it is in all files somebody edits one of them: nothing is overwritten,
/// and once the edit is undone the change is finished.
#[test]
fn a_file_changed_by_hand_is_not_overwritten_by_an_earlier_change() {
    let change = addition();
    let new = change.pending.clone().unwrap().files;
    for path in ["/etc/passwd", "/etc/group", "/etc/shadow"] {
        // behind every request of the finish: before, between and after the three files
        for cut in 0.. {
            let disk = Disk::blank();
            let mut m = Machine::boot(&disk);
            install(&mut m).unwrap();
            accounts::store(&mut m, &change).unwrap();
            m.requests = 0;
            m.budget = cut;
            if accounts::finish(&mut m, &change).is_ok() {
                assert!(cut > 10);
                break;
            }
            drop(m);
            let mut m = Machine::boot(&disk);
            if accounts::state(&mut m).unwrap().pending.is_none() {
                continue; // finished, and only the answer was missing
            }
            let before = m.read(path).unwrap();
            let mut edited = before.clone();
            edited.insert_str(0, "eve:");
            m.replace(path, edited.as_bytes()).unwrap();
            let files = account_files(&mut m);
            let got = accounts::finish(&mut m, &change);
            let Err(accounts::Unfinished::Changed { path: said, .. }) = got else {
                panic!("{cut}: {got:?}");
            };
            assert_eq!(said, path, "{cut}");
            assert_eq!(account_files(&mut m), files, "{cut}: something was written");
            // the change counts all the same
            assert_eq!(accounts::read(&mut m).unwrap().0, new);
            m.replace(path, before.as_bytes()).unwrap();
            accounts::finish(&mut m, &change).unwrap();
            assert_eq!(account_files(&mut m), new);
        }
    }
}

/// An edit by hand that leaves the file valid, or one that does not.
fn edited(path: &str, text: &str, valid: bool) -> String {
    let line = |l: &str| match path {
        _ if !valid => format!("eve:{l}"),
        "/etc/passwd" => l.replace(":/bin/sh", ":/bin/ush"),
        "/etc/shadow" if l.starts_with("alice:") => String::from("alice:!"),
        _ => String::from(l),
    };
    let mut s: String = text.lines().map(|l| line(l) + "\n").collect();
    if valid && path == "/etc/group" {
        s += "eve:x:2000:\n";
    }
    assert_ne!(s, text);
    s
}

/// A change and an edit by hand are in each other's way. The advice to drop the change by deleting the
/// file it waits in is given only where the accounts are whole without it: else nobody could sign in.
#[test]
fn a_change_is_said_to_be_droppable_only_if_the_accounts_are_whole_without_it() {
    let old = files();
    let deletion = accounts::State {
        last_id: 0,
        pending: Some(accounts::Change::new(
            &old,
            files_of(&db_of(&old).without_user("bob").unwrap()),
            None,
        )),
    };
    for (what, change) in [("addition", addition()), ("deletion", deletion)] {
        // how often the advice was given and withheld: before the first file has the change, and after
        let mut advice = [0, 0];
        for path in ["/etc/passwd", "/etc/group", "/etc/shadow"] {
            for (valid, cut) in (0..60).flat_map(|cut| [(true, cut), (false, cut)]) {
                let disk = Disk::blank();
                let mut m = Machine::boot(&disk);
                install(&mut m).unwrap();
                accounts::store(&mut m, &change).unwrap();
                m.requests = 0;
                m.budget = cut;
                let _ = accounts::finish(&mut m, &change);
                drop(m);
                let mut m = Machine::boot(&disk);
                if accounts::state(&mut m).unwrap().pending.is_none() {
                    break;
                }
                let begun = account_files(&mut m) != old;
                let text = edited(path, &m.read(path).unwrap(), valid);
                m.replace(path, text.as_bytes()).unwrap();
                let why = accounts::finish(&mut m, &change).unwrap_err();
                let accounts::Unfinished::Changed { droppable, .. } = why else {
                    panic!("{what} {cut}: {why:?}");
                };
                let said = why.to_string();
                assert_eq!(said.contains("or delete"), droppable);
                // the highest id given out is in the file as well, so whoever deletes it has to know that
                assert_eq!(said.contains("files they left"), droppable);
                assert!(said.contains("Undo that"));
                assert_eq!(droppable, valid && !begun, "{what} {path} {cut}");
                advice[usize::from(droppable)] += 1;
                if droppable {
                    // as advised, and the next start has all accounts and the edit
                    m.unlink(accounts::STATE).unwrap();
                    let (now, _) = accounts::read(&mut m).unwrap();
                    assert!(UserDb::parse(&now.passwd, &now.group, &now.shadow).is_ok());
                    assert_eq!(m.read(path), Some(text));
                }
            }
        }
        assert!(advice[0] > 0 && advice[1] > 0, "{what}: {advice:?}");
    }
}

/// The file service does not answer one of the requests in time, whether it has carried it out or not.
#[test]
fn a_change_with_a_lost_answer_counts_if_and_only_if_it_is_stored() {
    let change = addition();
    let quiet = accounts::State::default();
    for done in [false, true] {
        for before in [None, Some(&quiet)] {
            for at in 0.. {
                let mut m = Machine::boot(&Disk::blank());
                install(&mut m).unwrap();
                if let Some(state) = before {
                    accounts::store(&mut m, state).unwrap();
                }
                m.requests = 0;
                m.lose = Some((at, done));
                let got = accounts::commit(&mut m, &change, |m| {
                    m.reattach();
                    Some(m.read(accounts::STATE).unwrap_or_default())
                });
                // (reading back clears it)
                let all_answered = m.lose.is_some() && !m.silent;
                m.reattach();
                let stored = m.read(accounts::STATE) == Some(change.encode());
                match got {
                    sysfs::Stored::Yes => assert!(stored, "{at} {done}"),
                    sysfs::Stored::No(_) => assert!(!stored, "{at} {done}"),
                    sysfs::Stored::Unknown(_) => panic!("{at} {done}: it was read back"),
                }
                if all_answered {
                    assert!(stored && at > 1);
                    break;
                }
            }
        }
    }
}

#[test]
fn a_finish_that_fails_is_done_by_the_next_one() {
    let change = addition();
    let new = change.pending.clone().unwrap().files;
    for done in [false, true] {
        for at in 0.. {
            let mut m = Machine::boot(&Disk::blank());
            install(&mut m).unwrap();
            accounts::store(&mut m, &change).unwrap();
            m.requests = 0;
            m.lose = Some((at, done));
            let first = accounts::finish(&mut m, &change);
            if m.lose.is_some() && !m.silent {
                assert_eq!(first, Ok(()));
                assert!(at > 10);
                break;
            }
            assert!(
                matches!(first, Err(accounts::Unfinished::Fs(_, ETIMEDOUT))),
                "{at} {done}: {first:?}"
            );
            m.reattach();
            // until then the change counts all the same
            assert_eq!(accounts::read(&mut m).unwrap().0, new, "{at} {done}");
            accounts::finish(&mut m, &change).unwrap();
            assert_eq!(account_files(&mut m), new, "{at} {done}");
            assert_eq!(accounts::state(&mut m).unwrap().pending, None);
            let home = m.server.vfs().stat("/", "/home/carol", false).unwrap();
            assert_eq!((home.mode, home.uid), (0o700, change.last_id));
        }
    }
}

#[test]
fn a_state_file_that_is_damaged_does_not_keep_anybody_out() {
    let disk = Disk::blank();
    let mut m = Machine::boot(&disk);
    install(&mut m).unwrap();
    m.write_new(accounts::STATE, b"ferrite accounts 1\nlast-id x\n")
        .unwrap();
    let (found, state) = accounts::read(&mut m).unwrap();
    assert_eq!(found, files());
    assert_eq!(state, Err(accounts::Trouble::Malformed));
}

#[test]
fn accounts_an_older_installer_left_half_made_are_completed() {
    // it created each file empty, wrote it and set mode and owner afterwards
    for empty_shadow in [false, true] {
        let disk = Disk::blank();
        let mut m = Machine::boot(&disk);
        m.mkdir("/etc").unwrap();
        m.write_new("/etc/passwd", files().passwd.as_bytes())
            .unwrap();
        m.write_new("/etc/group", b"").unwrap();
        if empty_shadow {
            m.write_new(sysfs::SHADOW, b"").unwrap();
        }
        install(&mut m).unwrap();
        drop(m);
        check_installed(&mut Machine::boot(&disk), "half-made accounts");
    }
}
