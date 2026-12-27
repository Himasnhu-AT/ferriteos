//! What a keyboard, tablet or mouse says, in the numbers of Linux's evdev (which are those of
//! virtio-input), turned into what the desktop understands. US layout.
use crate::desk::{Desk, Key, Mods};
use alloc::vec::Vec;

/// More keys than this are not held down at once; the first ones are forgotten.
const MAX_DOWN: usize = 16;

/// Event kinds.
const KEY: u16 = 1;
const RELATIVE: u16 = 2;
const ABSOLUTE: u16 = 3;
const BUTTON_LEFT: u16 = 0x110;
/// An absolute position goes from 0 to this, exclusive.
const RANGE: i64 = 32768;

/// The state of the keyboards.
#[derive(Default)]
pub struct Evdev {
    mods: Mods,
    /// What each key that is down was pressed as (the shift key may have changed since).
    down: Vec<(u16, Key)>,
}

impl Evdev {
    pub fn new() -> Self {
        Self::default()
    }

    /// Hands one event to the desktop. Returns the key and the modifiers if a key was pressed that
    /// the desktop itself has no use for.
    pub fn event(
        &mut self,
        desk: &mut Desk,
        kind: u16,
        code: u16,
        value: u32,
    ) -> Option<(Key, Mods)> {
        let (x, y) = desk.pointer();
        let on = |size: i32| (i64::from(value) * i64::from(size) / RANGE) as i32;
        match (kind, code) {
            (ABSOLUTE, 0) => desk.pointer_to(on(desk.w), y),
            (ABSOLUTE, 1) => desk.pointer_to(x, on(desk.h)),
            (RELATIVE, 0) => desk.pointer_by(value as i32, 0),
            (RELATIVE, 1) => desk.pointer_by(0, value as i32),
            (KEY, BUTTON_LEFT) => desk.button(value == 1),
            (KEY, 42 | 54) => self.modifier(desk, |m| &mut m.shift, value != 0),
            (KEY, 29 | 97) => self.modifier(desk, |m| &mut m.ctrl, value != 0),
            (KEY, 56 | 100) => self.modifier(desk, |m| &mut m.alt, value != 0),
            (KEY, _) if value != 0 => return self.press(desk, code),
            (KEY, _) => {
                if let Some(i) = self.down.iter().position(|d| d.0 == code) {
                    let (_, key) = self.down.remove(i);
                    desk.key_up(key, self.mods);
                }
            }
            _ => {}
        }
        None
    }

    fn modifier(&mut self, desk: &mut Desk, which: fn(&mut Mods) -> &mut bool, down: bool) {
        *which(&mut self.mods) = down;
        desk.mods_changed(self.mods);
    }

    fn press(&mut self, desk: &mut Desk, code: u16) -> Option<(Key, Mods)> {
        let key = key(code, self.mods.shift)?;
        if !self.down.iter().any(|d| d.0 == code) {
            if self.down.len() == MAX_DOWN {
                self.down.remove(0);
            }
            self.down.push((code, key));
        }
        (!desk.key(key, self.mods)).then_some((key, self.mods))
    }
}

/// What a key means; None for one that means nothing here.
pub fn key(code: u16, shift: bool) -> Option<Key> {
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
        c => Key::Char(character(c, shift)?),
    })
}

/// The character on a key.
fn character(code: u16, shift: bool) -> Option<char> {
    let (n, s): (char, char) = match code {
        2..=10 => (
            (b'1' + (code - 2) as u8) as char,
            b"!@#$%^&*(".get((code - 2) as usize).copied()? as char,
        ),
        11 => ('0', ')'),
        12 => ('-', '_'),
        13 => ('=', '+'),
        16..=25 => {
            let c = b"qwertyuiop"[(code - 16) as usize] as char;
            (c, c.to_ascii_uppercase())
        }
        30..=38 => {
            let c = b"asdfghjkl"[(code - 30) as usize] as char;
            (c, c.to_ascii_uppercase())
        }
        44..=50 => {
            let c = b"zxcvbnm"[(code - 44) as usize] as char;
            (c, c.to_ascii_uppercase())
        }
        39 => (';', ':'),
        40 => ('\'', '"'),
        51 => (',', '<'),
        52 => ('.', '>'),
        53 => ('/', '?'),
        26 => ('[', '{'),
        27 => (']', '}'),
        41 => ('\u{60}', '~'),
        43 => ('\\', '|'),
        57 => (' ', ' '),
        _ => return None,
    };
    Some(if shift { s } else { n })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    #[test]
    fn rows_of_keys_give_their_characters() {
        let row = |codes: core::ops::RangeInclusive<u16>, shift| -> String {
            codes
                .map(|c| match key(c, shift) {
                    Some(Key::Char(ch)) => ch,
                    k => panic!("{c}: {k:?}"),
                })
                .collect()
        };
        assert_eq!(row(2..=13, false), "1234567890-=");
        assert_eq!(row(2..=13, true), "!@#$%^&*()_+");
        assert_eq!(row(16..=27, false), "qwertyuiop[]");
        assert_eq!(row(16..=27, true), "QWERTYUIOP{}");
        assert_eq!(row(30..=41, false), "asdfghjkl;'`");
        assert_eq!(row(30..=41, true), "ASDFGHJKL:\"~");
        assert_eq!(row(43..=53, false), "\\zxcvbnm,./");
        assert_eq!(row(43..=53, true), "|ZXCVBNM<>?");
        assert_eq!(key(28, true), Some(Key::Enter));
        for none in [0, 42, 59, 0x110, u16::MAX] {
            assert_eq!(key(none, false), None, "{none}");
        }
    }

    #[test]
    fn the_pointer_follows_a_tablet_and_a_mouse() {
        let mut d = Desk::new(1280, 800, 1, "test");
        let mut e = Evdev::new();
        e.event(&mut d, 3, 0, 16384);
        e.event(&mut d, 3, 1, 8192);
        assert_eq!(d.pointer(), (640, 200));
        e.event(&mut d, 2, 0, -5i32 as u32);
        e.event(&mut d, 2, 1, 7);
        assert_eq!(d.pointer(), (635, 207));
        e.event(&mut d, 3, 0, u32::MAX);
        let (x, _) = d.pointer();
        assert!((0..1280).contains(&x), "it stays on the screen: {x}");
    }
}
