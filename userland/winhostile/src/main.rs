//! `winhostile`: a client that misbehaves towards the window server in the way its argument names. The
//! boot self-test (kernel/src/windows_selftest.rs) runs it and checks why the server let go of it, and
//! that the desktop and the other programs go on. Whatever the program expects of the server it
//! checks itself: it ends with a status other than 0 when that does not come true.
#![no_std]
#![no_main]

extern crate alloc;

use linked_list_allocator::LockedHeap;
use userland::*;
use window::{App, Error, Rect, SERVER};
use wm::proto::{Frames, MAX_MSG, Reply, Request, Role, ServerMsg, VERSION, WmError};

const HEAP_SIZE: usize = 256 * 1024;

#[global_allocator]
static ALLOC: LockedHeap = LockedHeap::empty();

#[unsafe(link_section = ".bss.heap")]
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

fn check(ok: bool, what: &str) {
    if !ok {
        uprintln!("winhostile: FAILED: {what}");
        exit(1)
    }
}

/// Sends without looking at the answers; ends the program when the server has had enough.
fn raw(r: &Request, with: u64) {
    let mut m = [0u8; MAX_MSG];
    let Ok(n) = r.encode(1, &mut m) else { exit(2) };
    check(
        send_timeout(SERVER, &m[..n], with, 10_000) == 0,
        "the server takes no message",
    );
}

/// The next answer on the pipe `read`; events are skipped.
fn answer(read: u64, frames: &mut Frames) -> Reply {
    loop {
        match frames.next_msg() {
            Some(Ok(ServerMsg::Reply { reply, .. })) => return reply,
            Some(Ok(ServerMsg::Event(_))) => {}
            Some(Err(_)) => {
                check(false, "the server sends what is no message");
            }
            None => {
                let n = stream_read(read, frames.room(), 10_000);
                check(n > 0, "the server does not answer");
                frames.filled(n as usize);
            }
        }
    }
}

/// What "share" has its helper paint; the self-test looks for it.
const SHARED: u32 = 0x0012_8a56;

/// Opens a window, hands the pipe and the memory of its contents to a helper process and closes
/// its own handles of both, then shows what the helper painted.
fn share() -> Result<(), Error> {
    let (read, write) = pipe().map_err(Error::Sys)?;
    let mut frames = Frames::new();
    raw(&Request::Hello { version: VERSION }, write);
    cap_close(write);
    answer(read, &mut frames);
    let create = Request::Create {
        role: Role::Toplevel,
        parent: 0,
        x: 0,
        y: 0,
        w: 300,
        h: 200,
        title: "hostile",
    };
    raw(&create, NO_CAP);
    let Reply::Created { id, w, h, .. } = answer(read, &mut frames) else {
        return Err(Error::Protocol);
    };
    let pages = (u64::from(w) * u64::from(h) * 4).div_ceil(PAGE_SIZE);
    let memory = sys(shm_create(pages));
    let attach = Request::Attach {
        id,
        slot: 0,
        w,
        h,
        stride: w,
    };
    raw(&attach, memory);
    check(answer(read, &mut frames) == Reply::Ok, "attach");
    let (painted, paint) = pipe().map_err(Error::Sys)?;
    let caps = [(read, R_RECV), (memory, R_MAP | R_WRITE), (paint, R_SEND)];
    sys(spawn_caps("winhostile", &["helper"], &caps));
    for h in [read, memory, paint] {
        cap_close(h);
    }
    check(
        stream_read(painted, &mut [0], 10_000) == 1,
        "the helper does not paint",
    );
    let commit = Request::Commit {
        id,
        slot: 0,
        x: 0,
        y: 0,
        w,
        h,
    };
    raw(&commit, NO_CAP);
    Ok(())
}

/// The other half of "share": holds the pipe (handle 0) without reading it and goes on writing
/// into the memory (handle 1), whatever becomes of the program that gave it both.
fn helper() -> ! {
    let at = mmap(0, PAGE_SIZE, PROT_READ | PROT_WRITE | MAP_SHARED, 1, 0);
    let at = sys(at) as *mut u32;
    let mut told = false;
    loop {
        for i in 0..PAGE_SIZE as usize / 4 {
            // SAFETY: `at` is the start of the page that was just mapped writable and is never
            // unmapped, and i stays below its number of words. Volatile, since others read it.
            unsafe { at.add(i).write_volatile(SHARED) };
        }
        if !told {
            told = true;
            check(stream_write(2, &[1], 10_000) == 1, "nobody waits");
        }
        sleep_ms(1);
    }
}

fn all(f: &mut window::Frame) -> Rect {
    let (w, h) = (f.canvas.w, f.canvas.h);
    f.canvas.rect(0, 0, w, h, 0x00ff_0000);
    Rect::new(0, 0, w as u32, h as u32)
}

fn window() -> Result<(App, u32), Error> {
    let mut app = App::connect()?;
    let id = app.open("hostile", 300, 200)?;
    app.draw(id, all)?;
    Ok((app, id))
}

fn run(mode: &str) -> Result<(), Error> {
    match mode {
        // bytes that are no message
        "garbage" => {
            let _shown = window()?;
            send_timeout(SERVER, &[0xff; 200], NO_CAP, 10_000);
        }
        // an object nothing asked for
        "stray" => {
            let (_shown, id) = window()?;
            raw(&Request::KeepOpen { id }, sys(ep_create()));
        }
        // more requests than anybody needs, without reading the answers
        "flood" => {
            let (_shown, id) = window()?;
            loop {
                raw(&Request::KeepOpen { id }, NO_CAP);
            }
        }
        // a slow client that never reads: its pipe fills up, then its queue
        "deaf" => {
            let (_shown, id) = window()?;
            loop {
                raw(&Request::KeepOpen { id }, NO_CAP);
                sleep_ms(1);
            }
        }
        // closes the pipe the server writes to
        "hangup" => {
            let (read, write) = pipe().map_err(Error::Sys)?;
            raw(&Request::Hello { version: VERSION }, write);
            cap_close(write);
            cap_close(read);
        }
        // shares with another process what it gave the server; the self-test kills it, not the helper
        "share" => share()?,
        "helper" => helper(),
        // does not answer when the user wants the window closed, but goes on repainting all of it
        "stubborn" => {
            let (mut app, id) = window()?;
            loop {
                app.draw(id, all)?;
                app.wait(20)?;
            }
        }
        // asks for things that are refused, and is still served
        "greedy" => {
            let (mut app, id) = window()?;
            let refused = |r, why| r == Err(Error::Refused(why));
            for other in [0, id - 1, id + 1, u32::MAX] {
                check(
                    refused(app.set_title(other, "mine now"), WmError::NoSuchWindow),
                    "it can name a window that is not its own",
                );
            }
            let mut windows = alloc::vec::Vec::new();
            let why = loop {
                match app.open("one more", 8192, 1) {
                    Ok(id) => windows.push(id),
                    Err(e) => break e,
                }
            };
            check(
                why == Error::Refused(WmError::TooManyWindows) && windows.len() == 7,
                "the number of windows is not limited",
            );
            for id in windows {
                app.close(id)?;
            }
            // memory that is too small for the size it is said to have
            let small = sys(shm_create(1));
            let attach = Request::Attach {
                id,
                slot: 1,
                w: 300,
                h: 200,
                stride: 300,
            };
            raw(&attach, small);
            check(
                refused(app.set_title(id, "after"), WmError::BadBuffer),
                "a buffer that is too small is taken",
            );
            uprintln!("winhostile: requests for too much are refused OK");
            app.close(id)?;
            return Ok(());
        }
        // ends without a word while its window is up
        "vanish" => {
            let _shown = window()?;
            exit(0)
        }
        _ => exit(2),
    }
    // the server has let go of this program: its process is ended from outside
    loop {
        sleep_ms(1000);
    }
}

fn sys(r: i64) -> u64 {
    check(r >= 0, "a system call");
    r as u64
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    // SAFETY: HEAP is a private static handed to the allocator exactly once, before any allocation.
    unsafe { ALLOC.lock().init((&raw mut HEAP).cast::<u8>(), HEAP_SIZE) };
    let args = args(ptr, len);
    let mode = args.as_ref().ok().and_then(|a| a.get(0)).unwrap_or("");
    match run(mode) {
        Ok(()) => exit(0),
        // what "stubborn" comes to when the server drops it
        Err(Error::Gone) if mode == "stubborn" => loop {
            sleep_ms(1000);
        },
        Err(e) => {
            uprintln!("winhostile: FAILED: {mode}: {e}");
            exit(1)
        }
    }
}
