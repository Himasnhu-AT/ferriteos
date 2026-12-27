//! First-boot installer: creates the directory skeleton and the user database in the file service.
//!
//! Runs as root (handle 0 is a file-service session bound to root). Creates /etc, /home, /root,
//! the home directories, and /etc/passwd, /etc/group and /etc/shadow: from the documented
//! development defaults in authd::defaults when built with `dev-accounts`, otherwise a root
//! account without a password (authd::firstboot). Shadow is 0600 owned by the authd service
//! account, so only authd and root can read the password hashes.
//!
//! It runs once per disk: its last step creates `/etc/installed`. When that marker is there the
//! accounts are checked to be present and the installer ends with status 0 without touching them; it
//! only makes the login service's own directory, or sets its mode and owner again.
//! Without the marker an earlier install may have been cut short by a power cut; it is finished,
//! without touching a password that has been set. The steps are in `authd::sysfs`, where host
//! tests cut the power between each of them.
#![no_std]
#![no_main]

extern crate alloc;

#[cfg(feature = "dev-accounts")]
use alloc::vec;
use alloc::{string::String, vec::Vec};
use authd::accounts;
use authd::defaults::Files;
use authd::sysfs::{self, InstallError};
use fsproto::wire::*;
use linked_list_allocator::LockedHeap;
use userland::fs::{Fs, FsError};
use userland::*;

/// 4 MiB of Argon2 memory plus the files and bookkeeping.
const HEAP_SIZE: usize = 6 * 1024 * 1024;

#[global_allocator]
static ALLOC: LockedHeap = LockedHeap::empty();

#[unsafe(link_section = ".bss.heap")]
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

/// The account files to install, the home directories they need under /home with their owners, and
/// what to say about them.
#[cfg(feature = "dev-accounts")]
fn first_accounts() -> (Files, Vec<(&'static str, u32, u32)>, String) {
    use authd::argon2::ZERO_BLOCK;
    use authd::defaults::{self, DEV_PARAMS};
    use authd::phc::PasswordHash;
    let t0 = uptime_ms();
    let mut scratch = vec![ZERO_BLOCK; DEV_PARAMS.blocks()];
    let files = defaults::render(|u, pw| {
        PasswordHash::create(DEV_PARAMS, pw.as_bytes(), &u.salt, &mut scratch)
    })
    .unwrap_or_else(|e| {
        print(&alloc::format!(
            "installer: cannot render the account files: {e:?}\n"
        ));
        exit(1)
    });
    let homes = defaults::USERS
        .iter()
        .filter(|u| u.home.starts_with("/home/"))
        .map(|u| (u.home, u.uid, u.gid))
        .collect();
    let what = alloc::format!(
        "{} accounts (development passwords, see README); hashing took {} ms",
        defaults::USERS.len(),
        uptime_ms() - t0
    );
    (files, homes, what)
}

#[cfg(not(feature = "dev-accounts"))]
fn first_accounts() -> (Files, Vec<(&'static str, u32, u32)>, String) {
    (
        authd::firstboot::files(),
        Vec::new(),
        String::from("root (no password yet: the first sign-in asks for one)"),
    )
}

fn fail(what: &str, e: FsError) -> ! {
    print(&alloc::format!("installer: {what}: {}\n", status_msg(e.0)));
    exit(1)
}

/// Carries on with a change of the accounts that the power going out has cut short (authd::accounts).
/// It counts already, so nobody's sign-in waits for this: what goes wrong is said, and authd tries
/// again before the next change.
fn finish_accounts(fs: &mut Fs) {
    let what = match accounts::state(fs) {
        Ok(state) if state.pending.is_none() => return,
        Ok(state) => match accounts::finish(fs, &state) {
            Ok(()) => String::from("finished a change of the accounts that was cut short"),
            Err((path, e)) => alloc::format!(
                "a change of the accounts is not in all files yet: {path}: {}",
                status_msg(e)
            ),
        },
        Err(why) => alloc::format!("{} is of no use ({why:?})", accounts::STATE),
    };
    print(&alloc::format!("installer: {what}\n"));
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    // SAFETY: HEAP is a private static handed to the allocator exactly once, before any allocation.
    unsafe { ALLOC.lock().init((&raw mut HEAP).cast::<u8>(), HEAP_SIZE) };
    let fs = Fs::connect(0).unwrap_or_else(|e| fail("cannot connect to the file service", e));
    match fs.whoami() {
        Ok((0, 0)) => {}
        Ok((uid, gid)) => {
            print(&alloc::format!(
                "installer: must run as root (this session is {uid}:{gid})\n"
            ));
            exit(1)
        }
        Err(e) => fail("whoami", e),
    }

    let mut what = String::new();
    let mut fs = fs;
    let installed = sysfs::install(&mut fs, || {
        let (files, homes, said) = first_accounts();
        what = said;
        (files, homes)
    });
    if installed.is_ok() {
        finish_accounts(&mut fs);
    }
    match installed {
        Ok(true) => {}
        Ok(false) => {
            print(
                "installer: already installed (/etc/installed exists): accounts and files left as they are\n",
            );
            exit(0)
        }
        Err(InstallError::Fs(path, e)) => fail(path, FsError(e)),
        Err(InstallError::Missing(path)) => {
            print(&alloc::format!("installer: {path} is missing or empty\n"));
            exit(1)
        }
    }
    if what.is_empty() {
        print("installer: finished an interrupted install; the accounts were left as they are\n");
        exit(0)
    }

    print(&alloc::format!(
        "installer: created /etc/passwd, /etc/group and /etc/shadow for {what}\n"
    ));
    exit(0)
}
