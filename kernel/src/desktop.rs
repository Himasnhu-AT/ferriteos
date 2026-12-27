//! The desktop in the kernel: input events, the session (login screen, the EL0 shell behind the
//! Terminal as the signed-in user) and the system statistics. Layout, window management, the login
//! and lock screens, the tray, damage tracking and all painting live in the host-tested `deskui`
//! crate; the shell runs in EL0 (`sh -t`) under the session daemon `deskd`, which this file talks
//! to over two pipes in the host-tested `deskproto` framing (see `deskd.rs`). This file feeds the
//! desktop events, time and numbers, and acts on what it reports (sign-in, sign-out, power).
use crate::deskd::Supervisor;
use crate::gfx::Canvas;
use crate::input::{Event, key_char};
use crate::mm::{self, frame};
use crate::windows::Windows;
use alloc::{string::String, vec::Vec};
use deskproto::session::Gate;
use deskproto::{AuthReply, FromDeskd, SetupReply, ToDeskd};
use deskui::host::Order;
use deskui::{Desk, Key, Kind, Launcher, Mods, Net, Notice, Rect, Stats};

/// A request about signing in that the daemon has not answered yet.
struct Asked {
    id: u32,
    unlock: bool,
}

pub struct Desktop {
    desk: Desk,
    asked: Option<Asked>,
    /// The sign-in the daemon granted: the identity to start its session under, and the home.
    granted: Option<(u32, String)>,
    /// The session daemon and what restarts it; `None` where there is to be none.
    daemon: Option<Supervisor>,
    /// The daemon finished starting the file service.
    daemon_ready: bool,
    /// The file service keeps its files on the disk.
    persistent: bool,
    /// The session at the daemon, and which of the daemon's messages are about it.
    gate: Gate,
    mods: Mods,
    /// Programs that draw their windows themselves.
    windows: Windows,
    /// What each key that is down was pressed as (the shift key may have changed since).
    down: Vec<(u16, Key)>,
}

/// The programs the dock starts: the name of the program, and what the dock calls it.
const LAUNCHERS: [(&str, &str); 1] = [("sketch", "Sketch")];

/// More keys than this are not held down at once; the first ones are forgotten.
const MAX_DOWN: usize = 16;

/// A change of what the desktop is doing: to the kernel log, and to the serial console, which is
/// what scripts/desktop-test.sh follows. Never anything that was typed into a password field.
fn say(what: &str) {
    crate::sys::klog(what);
    crate::println!("desktop: {what}");
}

pub fn uptime_ms() -> u64 {
    let (cnt, frq): (u64, u64);
    // SAFETY: reading the generic timer counter registers has no side effects.
    unsafe {
        core::arch::asm!("mrs {}, cntpct_el0", out(reg) cnt, options(nomem, nostack));
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) frq, options(nomem, nostack));
    }
    assert!(
        frq != 0,
        "CNTFRQ_EL0 is zero: the firmware did not program the generic timer"
    );
    // in 128 bits: cnt * 1000 overflows 64 bits after 213 days of a 1 GHz counter
    (u128::from(cnt) * 1000 / u128::from(frq)) as u64
}

/// The tray's network state from the network stack.
fn net_state() -> Net {
    match crate::netdev::info() {
        Ok(i) => Net::Up { ip: i.ip },
        Err(crate::netdev::ENODEV) => Net::NoDevice,
        Err(crate::netdev::ENETDOWN) => Net::NoLease,
        Err(e) => panic!("netdev::info returned the unexpected errno {e}"),
    }
}

/// Reads the numbers the System Monitor and the tray show.
fn gather_stats() -> Stats {
    let total = frame::total();
    Stats {
        uptime_s: uptime_ms() / 1000,
        frames_used: total - frame::free_count(),
        frames_total: total,
        heap_used_kib: crate::ALLOC.used() / 1024,
        heap_total_kib: mm::HEAP_FRAMES * mm::PAGE / 1024,
        tasks: crate::sched::snapshot().len() + 1,
        // PL031 real-time clock; the desktop decides whether the value is plausible
        unix_time: crate::sys::unix_time(),
        net: net_state(),
        ..Stats::default()
    }
}

impl Desktop {
    pub fn new(w: i32, h: i32, scale: i32) -> Self {
        crate::sys::klog("desktop started");
        // passwords are checked by the login service behind the daemon, not here
        let mut desk = Desk::new(w, h, scale, env!("CARGO_PKG_VERSION"));
        desk.set_remote_auth();
        desk.begin_login()
            .unwrap_or_else(|e| panic!("login screen: {e:?}"));
        desk.set_launchers(
            LAUNCHERS
                .iter()
                .map(|(app, label)| Launcher {
                    app: String::from(*app),
                    label: String::from(*label),
                })
                .collect(),
        );
        let windows = Windows::new(&desk);
        // with `ferrite.login=1` the console login has the disk, the file service and the accounts:
        // a second set of services here would be a second system, in memory and without a password
        let daemon = if crate::sys::login() {
            desk.close_login(Notice::ConsoleLogin);
            say("sign-in is on the serial console");
            None
        } else {
            // also for a disk the boot could not bring up: the daemon must know it is there
            let disk = crate::virtio_blk::attached();
            Some(
                Supervisor::start(disk, windows.sender())
                    .unwrap_or_else(|e| panic!("session daemon: {e}")),
            )
        };
        Desktop {
            desk,
            asked: None,
            granted: None,
            daemon,
            daemon_ready: false,
            persistent: false,
            gate: Gate::new(),
            mods: Mods::default(),
            windows,
            down: Vec::new(),
        }
    }

    /// Re-flows the desktop after the screen size changed.
    pub fn resize(&mut self, w: i32, h: i32, scale: i32) {
        self.desk.resize(w, h, scale);
    }

    /// Advances clocks and statistics; call about once per timer tick.
    pub fn tick(&mut self) {
        self.desk.tick(uptime_ms(), gather_stats);
        // a sign-in or sign-out first, so the daemon's messages are judged against the session it
        // leaves behind
        self.react();
        self.pump_daemon();
        self.react();
        self.pump_windows();
    }

    /// Serves the programs that have windows, and has programs started and ended.
    fn pump_windows(&mut self) {
        for order in self.windows.poll(&mut self.desk, uptime_ms()) {
            match order {
                Order::Start { client, app } => {
                    say(&alloc::format!("starting {app}"));
                    self.send_daemon(&ToDeskd::Open { client, app });
                }
                Order::Stop { client, app, why } => {
                    say(&alloc::format!("{app} is gone: {why}"));
                    self.send_daemon(&ToDeskd::EndApp { client });
                }
                Order::Opened { app } => say(&alloc::format!("{app} opened a window")),
                Order::Full { app } => {
                    say(&alloc::format!("{app} not started: too many programs"));
                }
            }
        }
    }

    /// The repaint that began at `since` is on the screen.
    pub fn painted(&mut self, since: u64) {
        let now = uptime_ms();
        self.windows.host.painted(now, now - since);
    }

    /// Takes what the session daemon sent: the shell's output, the end of the session, replies.
    fn pump_daemon(&mut self) {
        let Some(daemon) = self.daemon.as_mut() else {
            return;
        };
        let was_coming = daemon.coming();
        let mut msgs = Vec::new();
        let lost = daemon.poll(&mut msgs);
        let coming = daemon.coming();
        let disk_unusable = daemon.disk_unusable();
        for m in msgs {
            if !self.gate.admit(&m) {
                continue; // about a session that is over
            }
            match m {
                FromDeskd::NoDisk => {
                    // the daemon ends after this, on purpose
                    say("the disk cannot be used; sign-in is disabled");
                    self.daemon = None;
                    self.asked = None;
                    self.granted = None;
                    self.gate.end();
                    self.desk.fs_abort();
                    self.desk.close_login(Notice::DiskUnusable);
                    return;
                }
                FromDeskd::Ready { persistent } => {
                    self.daemon_ready = true;
                    self.persistent = persistent;
                    say(if persistent {
                        "session daemon ready, files on disk"
                    } else {
                        "session daemon ready, files in memory only"
                    });
                }
                FromDeskd::Accounts { setup, users } => {
                    say(if setup {
                        "asking for the first password"
                    } else {
                        "ready for sign-in"
                    });
                    self.desk.reopen_login();
                    self.desk.set_accounts(users, setup);
                }
                FromDeskd::Auth { id, reply } => self.signed_in(id, reply),
                FromDeskd::Setup { id, reply } => {
                    if self.asked.take_if(|a| a.id == id).is_some() {
                        self.desk.setup_result(match reply {
                            SetupReply::Done => Ok(()),
                            SetupReply::AlreadySet => Err(Notice::AlreadySet),
                            SetupReply::TooShort => Err(Notice::TooShort),
                            SetupReply::NoEntropy => Err(Notice::NoEntropy),
                            SetupReply::Failed => Err(Notice::NotStored),
                        });
                    }
                }
                FromDeskd::Started { .. } => {
                    say("session started");
                    self.desk.term.reset();
                    if !self.persistent {
                        self.terminal_note(
                            "desktop: no usable disk. Files are kept in memory and are lost at power off.\n",
                        );
                    }
                    self.desk.damage_kind(Kind::Terminal);
                }
                FromDeskd::Output { data, .. } => {
                    let cols = self.desk.term_cols();
                    self.desk.term.feed(&data, cols);
                    self.desk.damage_kind(Kind::Terminal);
                }
                FromDeskd::Exited { code, .. } => {
                    crate::sys::klog(&alloc::format!("shell exited with status {code}"));
                    self.desk.logout();
                }
                FromDeskd::Fail { why, .. } => {
                    if !self.gate.live() {
                        // the session did not start: nobody will answer its file requests
                        self.desk.fs_abort();
                    }
                    self.terminal_note(&alloc::format!("desktop: {why}\n"));
                }
                FromDeskd::Fs { id, rep } => self.desk.fs_reply(id, rep),
                FromDeskd::AppEnded { client, code } => {
                    crate::sys::klog(&alloc::format!("program {client} ended with status {code}"));
                    self.windows.host.exited(client);
                }
            }
        }
        if let Some(why) = lost {
            self.link_lost(&why);
        } else if was_coming && !coming {
            if disk_unusable {
                say("the disk cannot be used; sign-in is disabled");
                self.desk.close_login(Notice::DiskUnusable);
            } else {
                say("the session daemon keeps failing; sign-in is disabled");
                self.desk.close_login(Notice::ServiceLost);
            }
        }
    }

    /// The daemon's answer to a sign-in request.
    fn signed_in(&mut self, id: u32, reply: AuthReply) {
        let Some(asked) = self.asked.take_if(|a| a.id == id) else {
            return;
        };
        let result = match reply {
            AuthReply::Granted { uid, gid, home } => match perm::Cred::new(uid, gid, &[]) {
                Ok(cred) => {
                    if !asked.unlock {
                        self.granted = Some((id, home));
                    }
                    Ok(cred)
                }
                Err(_) => Err(Notice::BadAccount),
            },
            AuthReply::Denied => Err(Notice::Denied),
            AuthReply::Locked { retry_after_ms } => Err(Notice::Locked {
                until_ms: uptime_ms().saturating_add(retry_after_ms),
            }),
            AuthReply::Busy => Err(Notice::TableFull),
            AuthReply::Failed => Err(Notice::Unavailable),
        };
        if result.is_err() {
            say(if asked.unlock {
                "unlock refused"
            } else {
                "sign-in refused"
            });
        }
        self.desk.auth_result(result);
    }

    /// The daemon is gone, and with it the session and the file service: whoever was signed in is
    /// signed out, and the login screen waits for the next daemon if there will be one.
    fn link_lost(&mut self, why: &str) {
        self.daemon_ready = false;
        self.asked = None;
        self.granted = None;
        self.gate.end();
        self.desk.fs_abort();
        self.terminal_note(&alloc::format!("desktop: {why}\n"));
        crate::sys::klog(why);
        if self.daemon.as_ref().is_some_and(Supervisor::coming) {
            say("the session daemon stopped; starting it again");
            self.desk.close_login(Notice::Restarting);
        } else {
            say("the session daemon stopped; sign-in is disabled");
            self.desk.close_login(Notice::ServiceLost);
        }
    }

    /// Sends the file requests the applications made to the daemon.
    fn send_fs_requests(&mut self) {
        for (id, req) in self.desk.take_fs_requests() {
            if self.gate.live() {
                self.send_daemon(&ToDeskd::Fs { id, req });
            } else {
                // no session to ask (signed out, or the daemon is gone): the apps say so
                self.desk
                    .fs_reply(id, deskproto::FsRep::Err(apps::xfer::EIO));
            }
        }
    }

    /// Writes a line of the desktop's own into the Terminal.
    fn terminal_note(&mut self, text: &str) {
        let cols = self.desk.term_cols();
        self.desk.term.feed(text.as_bytes(), cols);
        self.desk.damage_kind(Kind::Terminal);
    }

    /// Sends a message to the daemon; a failed link is reported once and dropped.
    fn send_daemon(&mut self, m: &ToDeskd) {
        let Some(daemon) = self.daemon.as_mut().filter(|d| d.up()) else {
            return;
        };
        if let Err(e) = daemon.send(m) {
            daemon.abandon();
            self.link_lost(&e);
        }
    }

    /// Puts what was typed on the login or lock screen to the daemon.
    fn ask(&mut self, unlock: bool, message: impl FnOnce(u32) -> ToDeskd) {
        if !self.daemon.as_ref().is_some_and(Supervisor::up) {
            self.desk.auth_result(Err(Notice::Unavailable));
            self.desk.setup_result(Err(Notice::Unavailable));
            return;
        }
        let id = self.gate.next_id();
        self.asked = Some(Asked { id, unlock });
        let mut m = message(id);
        self.send_daemon(&m);
        if let ToDeskd::Auth { password, .. } | ToDeskd::Setup { password, .. } = &mut m {
            password.fill(0);
            core::hint::black_box(&password);
        }
    }

    /// Repaints what changed into `c`; returns the rectangles (device pixels) to present.
    pub fn render(&mut self, c: &mut Canvas) -> Vec<Rect> {
        self.desk.render_with(c, &self.windows.host)
    }

    pub fn handle(&mut self, e: Event) {
        let (w, h) = (self.desk.w as i64, self.desk.h as i64);
        let (mx, my) = self.desk.pointer();
        match (e.kind, e.code) {
            (3, 0) => self
                .desk
                .pointer_to((e.value as i64 * w / 32768) as i32, my),
            (3, 1) => self
                .desk
                .pointer_to(mx, (e.value as i64 * h / 32768) as i32),
            (2, 0) => self.desk.pointer_by(e.value as i32, 0),
            (2, 1) => self.desk.pointer_by(0, e.value as i32),
            (1, 0x110) => self.desk.button(e.value == 1),
            (1, 42 | 54) => self.set_mods(|m, down| m.shift = down, e.value != 0),
            (1, 29 | 97) => self.set_mods(|m, down| m.ctrl = down, e.value != 0),
            (1, 56 | 100) => self.set_mods(|m, down| m.alt = down, e.value != 0),
            (1, code) if e.value != 0 => self.key(code),
            (1, code) => {
                if let Some(i) = self.down.iter().position(|d| d.0 == code) {
                    let (_, key) = self.down.remove(i);
                    self.desk.key_up(key, self.mods);
                }
            }
            _ => {}
        }
        self.react();
    }

    fn set_mods(&mut self, f: impl FnOnce(&mut Mods, bool), down: bool) {
        f(&mut self.mods, down);
        self.desk.mods_changed(self.mods);
    }

    /// Maps a Linux key code to the desktop's key type.
    fn map_key(&self, code: u16) -> Option<Key> {
        Some(match code {
            28 => Key::Enter,
            14 => Key::Backspace,
            15 => Key::Tab,
            1 => Key::Escape,
            103 => Key::Up,
            108 => Key::Down,
            105 => Key::Left,
            106 => Key::Right,
            102 => Key::Home,
            107 => Key::End,
            111 => Key::Delete,
            104 => Key::PageUp,
            109 => Key::PageDown,
            c => Key::Char(key_char(c, self.mods.shift)?),
        })
    }

    fn key(&mut self, code: u16) {
        let Some(key) = self.map_key(code) else {
            return;
        };
        if !self.down.iter().any(|d| d.0 == code) {
            if self.down.len() == MAX_DOWN {
                self.down.remove(0);
            }
            self.down.push((code, key));
        }
        if self.desk.key(key, self.mods) {
            return; // the desktop used it (login and lock screens, Alt-Tab, popups)
        }
        if self.desk.top_kind() != Some(Kind::Terminal) || !self.gate.live() {
            return;
        }
        let bytes: Vec<u8> = match key {
            Key::Enter => alloc::vec![b'\n'],
            Key::Backspace => alloc::vec![0x7f],
            Key::Char(c) if self.mods.ctrl => match c.to_ascii_lowercase() {
                // the line editor's control keys: interrupt, end of file, kill line, kill word
                'c' => alloc::vec![0x03],
                'd' => alloc::vec![0x04],
                'u' => alloc::vec![0x15],
                'w' => alloc::vec![0x17],
                _ => return,
            },
            Key::Char(c) => {
                let mut b = [0u8; 4];
                c.encode_utf8(&mut b).as_bytes().to_vec()
            }
            _ => return,
        };
        self.send_daemon(&ToDeskd::Input(bytes));
    }

    /// Acts on what the desktop reported: sessions starting and ending, power requests.
    fn react(&mut self) {
        self.send_fs_requests();
        for ev in self.desk.take_events() {
            match ev {
                deskui::Event::LoggedIn { name, cred } => self.start_session(&name, cred),
                deskui::Event::Authenticate {
                    name,
                    password,
                    unlock,
                } => self.ask(unlock, |id| ToDeskd::Auth {
                    id,
                    unlock,
                    name,
                    password: password.expose().to_vec(),
                }),
                deskui::Event::SetPassword { password } => self.ask(false, |id| ToDeskd::Setup {
                    id,
                    password: password.expose().to_vec(),
                }),
                deskui::Event::LoggedOut => {
                    say("logged out");
                    self.end_session();
                }
                deskui::Event::Launch(app) => {
                    // without a session there is nobody to run it as
                    if self.gate.live() {
                        self.windows.host.launch(&self.desk, &app, uptime_ms());
                    }
                }
                deskui::Event::Locked => say("locked"),
                deskui::Event::Unlocked => say("unlocked"),
                deskui::Event::Shutdown => self.power(false),
                deskui::Event::Restart => self.power(true),
            }
        }
    }

    fn start_session(&mut self, name: &str, cred: perm::Cred) {
        // a sign-in is only reported for an answer that left a grant, unless the link broke since
        let Some((session, home)) = self.granted.take() else {
            return;
        };
        say(&alloc::format!("signed in (uid {})", cred.uid()));
        crate::sys::klog(&alloc::format!("login: {name} (uid {})", cred.uid()));
        self.desk.term.reset();
        self.desk.session_started(&home);
        let wait = if self.daemon_ready {
            ""
        } else {
            " (the file service is still starting)"
        };
        self.terminal_note(&alloc::format!(
            "Ferrite OS {} - starting the shell for {name}{wait}\n",
            env!("CARGO_PKG_VERSION")
        ));
        if !self.daemon.as_ref().is_some_and(Supervisor::up) {
            return;
        }
        self.gate.begin(session);
        self.send_daemon(&ToDeskd::Start { session });
    }

    fn end_session(&mut self) {
        if self.gate.end() {
            self.send_daemon(&ToDeskd::Stop);
        }
        // the daemon ends the programs of a session it stops
        self.windows.host.end_all(&mut self.desk);
        crate::sys::klog("logout");
        self.desk.term.reset();
    }

    /// Powers off or restarts the machine. PSCI does not return on success; on failure the reason
    /// goes to the kernel log and the serial console, and the desktop stays up.
    fn power(&mut self, restart: bool) {
        let e = if restart {
            crate::power::restart()
        } else {
            crate::power::power_off()
        };
        crate::println!("desktop: power request failed: {e}");
        crate::sys::klog(&alloc::format!("power request failed: {e}"));
    }
}
