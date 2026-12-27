//! The Ferrite desktop shell as a library: window manager state, layout, theme, damage tracking and
//! painting for the top bar (clock, status tray, user menu), windows (minimise, Alt-Tab), dock and
//! pointer, the login and lock screens, plus the Terminal / System Monitor / About window contents.
//! Pure code with no hardware access: the compositor feeds it input events, the time and system
//! statistics, and presents the rectangles it repainted. Because it is deterministic integer code
//! it is unit-tested on the host and its rendering is pinned by checksums that the boot test also
//! checks on aarch64 (`scene`).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod appwin;
pub mod clock;
mod desk;
pub mod evdev;
pub mod gx;
pub mod host;
mod icons;
pub mod layout;
pub mod login;
mod paint;
mod paint_ui;
pub mod scene;
pub mod term;
pub mod theme;

pub use clock::Wall;
pub use desk::{
    Desk, Event, Key, Kind, Launcher, Mode, Mods, Net, NoAccounts, NoPixels, Pixels, Popup,
    SessionUser, Stats, Win, WinInput, fmt_mib, fmt_uptime,
};
pub use layout::UserItem;
pub use login::{Field, Login, Notice, Secret};
pub use term::TermBuf;
pub use wm::Rect;
