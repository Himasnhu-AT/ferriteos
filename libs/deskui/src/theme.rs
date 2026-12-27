//! Colours and the spacing grid. Every length is a multiple of 4 (most of 8) logical pixels.
use gfx::rgb;

pub const TOP_BAR: i32 = 32;
pub const TITLE_H: i32 = 36;
pub const RADIUS: i32 = 12;
pub const PAD: i32 = 16;
pub const ROW: i32 = 24;
pub const MIN_WIN_W: i32 = 280;
pub const MIN_WIN_H: i32 = 160;
/// Side of the square in a window's corner that resizes it.
pub const GRIP: i32 = 20;
pub const DOCK_ICON: i32 = 56;
pub const DOCK_GAP: i32 = 16;
pub const DOCK_PAD: i32 = 16;
pub const DOCK_H: i32 = DOCK_ICON + 2 * DOCK_PAD;
pub const DOCK_BOTTOM: i32 = 16;
/// Height reserved at the bottom of the screen for the dock (maximised windows stop above it).
pub const DOCK_AREA: i32 = DOCK_H + DOCK_BOTTOM + 16;
pub const SHADOW_BLUR: i32 = 28;
pub const SHADOW_DY: i32 = 10;
/// How far a window's shadow reaches beyond its frame on every side.
pub const SHADOW_MARGIN: i32 = SHADOW_BLUR + SHADOW_DY;
/// Terminal row pitch in pixels (13 px mono text with 3 px of leading).
pub const TERM_ROW: i32 = 20;

pub const WALL_TOP: u32 = rgb(16, 22, 46);
pub const WALL_BOTTOM: u32 = rgb(58, 36, 88);

pub const TEXT: u32 = rgb(236, 239, 245);
pub const TEXT_DIM: u32 = rgb(166, 173, 190);
pub const TEXT_FAINT: u32 = rgb(128, 135, 154);
pub const ACCENT: u32 = rgb(104, 146, 255);
pub const ACCENT_DEEP: u32 = rgb(64, 96, 220);
pub const GOOD: u32 = rgb(72, 200, 140);
pub const WARN: u32 = rgb(255, 189, 46);
pub const ERROR: u32 = rgb(246, 138, 138);

pub const BODY: u32 = rgb(31, 34, 44);
pub const BODY_DIM: u32 = rgb(26, 28, 37);
pub const TERM_BG: u32 = rgb(19, 21, 28);
pub const TITLE_ON: u32 = rgb(54, 58, 76);
pub const TITLE_OFF: u32 = rgb(38, 41, 53);
pub const SEPARATOR: u32 = rgb(14, 15, 21);

pub const TERM_FG: u32 = rgb(208, 215, 228);
pub const TERM_ERR: u32 = rgb(246, 138, 138);
pub const TERM_PROMPT: u32 = rgb(118, 206, 156);
pub const TERM_INPUT: u32 = rgb(244, 246, 250);

pub const BTN_CLOSE: u32 = rgb(255, 95, 86);
pub const BTN_MIN: u32 = rgb(255, 189, 46);
pub const BTN_MAX: u32 = rgb(39, 201, 63);
pub const BTN_OFF: u32 = rgb(74, 77, 90);
