//! `sketch`: a small drawing pad, and the first program with a window of its own.
//!
//! Dragging with the button held draws, `c` clears the page, and Escape or the close button ends the
//! program. All it has is the window server capability it was started with.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use linked_list_allocator::LockedHeap;
use userland::*;
use window::{App, BTN_LEFT, Error, Event, Frame, KeyCode, PointerKind, Rect};

const HEAP_SIZE: usize = 2 * 1024 * 1024;
const PAPER: u32 = 0x00fa_f7ef;
const INK: u32 = 0x0023_3a5e;
/// Side of the pen in logical pixels.
const PEN: i32 = 3;
/// Lines the page keeps (8 bytes each). A full page takes no more until it is cleared.
const MAX_LINES: usize = 128 * 1024;

#[global_allocator]
static ALLOC: LockedHeap = LockedHeap::empty();

#[unsafe(link_section = ".bss.heap")]
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

type Point = (i16, i16);

/// The drawing, in logical pixels, so that it survives any change of the window's size.
struct Page {
    lines: Vec<(Point, Point)>,
    /// How many lines the window shows already.
    drawn: usize,
    /// Everything has to be drawn again.
    all: bool,
    /// Where the pen is, while it is down.
    pen: Option<Point>,
}

impl Page {
    fn line_to(&mut self, to: Point) {
        if let Some(from) = self.pen.replace(to)
            && self.lines.len() < MAX_LINES
        {
            self.lines.push((from, to));
        }
    }

    fn clear(&mut self) {
        self.lines.clear();
        self.all = true;
    }

    fn dirty(&self) -> bool {
        self.all || self.drawn < self.lines.len()
    }

    /// Draws what is missing and returns the rectangle it lies in.
    fn paint(&mut self, f: &mut Frame) -> Rect {
        let everything = self.all || f.blank;
        let (w, h) = (f.canvas.w, f.canvas.h);
        let mut changed = Rect::new(0, 0, 0, 0);
        if everything {
            f.canvas.rect(0, 0, w, h, PAPER);
            changed = Rect::new(0, 0, w as u32, h as u32);
        }
        let first = if everything { 0 } else { self.drawn };
        for &(a, b) in &self.lines[first..] {
            let r = stroke(f, a, b);
            changed = changed.bounding(&r).unwrap_or(changed);
        }
        (self.drawn, self.all) = (self.lines.len(), false);
        changed
    }
}

/// Draws one line with a square pen and returns the rectangle around it.
fn stroke(f: &mut Frame, a: Point, b: Point) -> Rect {
    let s = f.scale;
    let at = |v: i16| i32::from(v) * s;
    let (ax, ay, bx, by) = (at(a.0), at(a.1), at(b.0), at(b.1));
    let side = PEN * s;
    let steps = (bx - ax).abs().max((by - ay).abs()).max(1);
    for i in 0..=steps {
        let x = ax + (bx - ax) * i / steps;
        let y = ay + (by - ay) * i / steps;
        f.canvas.rect(x - side / 2, y - side / 2, side, side, INK);
    }
    let (left, top) = (ax.min(bx) - side, ay.min(by) - side);
    let (w, h) = ((ax - bx).abs() + 2 * side, (ay - by).abs() + 2 * side);
    // pointer positions are 16-bit, so the sides are small and positive
    Rect::new(left, top, w as u32, h as u32)
}

fn run() -> Result<(), Error> {
    let mut app = App::connect()?;
    let win = app.open("Sketch", 480, 320)?;
    let mut page = Page {
        lines: Vec::new(),
        drawn: 0,
        all: true,
        pen: None,
    };
    loop {
        // everything that has happened first, then one frame for all of it
        let mut ms = if page.dirty() { 0 } else { FOREVER };
        while let Some(e) = app.wait(ms)? {
            ms = 0;
            let scale = app.size(win).map_or(1, |s| s.2);
            let point = |x: i32, y: i32| {
                let v = |v: i32| (v / scale).clamp(i16::MIN.into(), i16::MAX.into()) as i16;
                (v(x), v(y))
            };
            match e {
                Event::Pointer {
                    kind: PointerKind::Down,
                    x,
                    y,
                    ..
                } => {
                    page.pen = Some(point(x, y));
                    page.line_to(point(x, y)); // a click leaves a dot
                }
                Event::Pointer {
                    kind: PointerKind::Move,
                    x,
                    y,
                    buttons,
                    ..
                } if buttons & BTN_LEFT != 0 => page.line_to(point(x, y)),
                Event::Pointer {
                    kind: PointerKind::Up,
                    ..
                }
                | Event::Focus { gained: false, .. }
                | Event::Dropped { .. } => page.pen = None,
                Event::Key {
                    key: KeyCode::Char('c'),
                    mods: 0,
                    pressed: true,
                    ..
                } => page.clear(),
                Event::Key {
                    key: KeyCode::Escape,
                    pressed: true,
                    ..
                }
                | Event::CloseRequested { .. } => return app.close(win),
                Event::Configure { .. } => page.all = true,
                _ => {}
            }
        }
        if page.dirty() && !app.draw(win, |f| page.paint(f))? {
            // the spare buffer comes back with the next event
            if let Some(e) = app.wait(FOREVER)? {
                app.put_back(e);
            }
        }
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    // SAFETY: HEAP is a private static handed to the allocator exactly once, before any allocation.
    unsafe { ALLOC.lock().init((&raw mut HEAP).cast::<u8>(), HEAP_SIZE) };
    match run() {
        Ok(()) => exit(0),
        Err(e) => {
            uprintln!("sketch: {e}");
            exit(1)
        }
    }
}
