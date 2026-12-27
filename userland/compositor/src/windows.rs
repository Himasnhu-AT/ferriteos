//! The end of the window server that programs talk to: the endpoint for their requests, and the
//! shared memory and pipes that come with them.
//!
//! The protocol, the limits and every decision are in the host-tested `wm` and `deskui::host`; this
//! only moves messages and copies pixels. It runs in the desktop loop, which must never wait for a
//! program, so messages are taken and events are written without waiting, and only so many a round.
use alloc::vec::Vec;
use deskui::Desk;
use deskui::host::{Host, Order};
use userland::*;
use wm::proto::MAX_MSG;
use wm::server::{Attachment, Broken, Sink, Surface};

/// Most messages taken in one round of the desktop loop, from all programs together.
const MAX_PER_ROUND: usize = 256;
/// Pixels in a page.
const PAGE_PX: usize = PAGE_SIZE as usize / 4;
/// What the kernel demands of a buffer for a message.
const MSG_BUF: usize = 256;
const _: () = assert!(MAX_MSG <= MSG_BUF);

/// A program's shared memory, which it goes on writing to while the desktop reads. It is mapped
/// read-only, and the mapping keeps it alive, so the capability is not kept.
pub struct Pages {
    at: u64,
    pages: usize,
}

impl Pages {
    /// Without room for the mapping the memory counts as empty: the server then refuses it as a
    /// buffer, and the program, whose fault it need not be, goes on.
    fn map(cap: u64, pages: usize) -> Pages {
        let len = pages as u64 * PAGE_SIZE;
        match mmap(0, len, PROT_READ | MAP_SHARED, cap, 0) {
            at if at > 0 => Pages {
                at: at as u64,
                pages,
            },
            _ => Pages { at: 0, pages: 0 },
        }
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        if self.pages > 0 {
            munmap(self.at, self.pages as u64 * PAGE_SIZE);
        }
    }
}

impl Surface for Pages {
    fn pages(&self) -> usize {
        self.pages
    }

    fn read(&self, first: usize, out: &mut [u32]) -> bool {
        let inside = (first.checked_add(out.len())).is_some_and(|end| end <= self.pages * PAGE_PX);
        if !inside {
            return false;
        }
        let from = self.at as *const u32;
        for (i, p) in out.iter_mut().enumerate() {
            // SAFETY: the word lies in the mapping (checked above), which lives as long as self. A
            // program may write it at the same moment, hence no reference, and volatile: whatever
            // value is read is a colour.
            *p = unsafe { from.add(first + i).read_volatile() };
        }
        true
    }
}

/// The write end of the pipe a program reads its events from.
pub struct Events(u64);

impl Sink for Events {
    fn write(&mut self, data: &[u8]) -> Result<usize, Broken> {
        match stream_write(self.0, data, 0) {
            ETIMEDOUT => Ok(0),
            n => usize::try_from(n).map_err(|_| Broken),
        }
    }

    fn closed(&self) -> bool {
        stream_write(self.0, &[], 0) < 0
    }
}

impl Drop for Events {
    fn drop(&mut self) {
        cap_close(self.0);
    }
}

/// Finds out what came with a message.
fn attachment(cap: i64) -> Attachment<Pages, Events> {
    let Ok(cap) = u64::try_from(cap) else {
        return Attachment::None;
    };
    if let Ok(pages) = usize::try_from(shm_pages(cap)) {
        let mapped = Pages::map(cap, pages);
        cap_close(cap);
        return Attachment::Surface(mapped);
    }
    // an empty write tells a pipe that can be written to from anything else
    if matches!(stream_write(cap, &[], 0), 0 | EPIPE) {
        return Attachment::Sink(Events(cap));
    }
    cap_close(cap);
    Attachment::Other
}

pub struct Windows {
    ep: u64,
    pub host: Host<Pages, Events>,
}

impl Windows {
    pub fn new(desk: &Desk) -> Windows {
        let ep = ep_create();
        assert!(ep >= 0, "no endpoint for the window server");
        Windows {
            ep: ep as u64,
            host: Host::new(desk),
        }
    }

    /// The endpoint, to make the capabilities of programs from.
    pub fn endpoint(&self) -> u64 {
        self.ep
    }

    /// Takes one message if one comes within `ms`.
    fn take(&mut self, ms: u64) -> bool {
        let mut buf = [0u8; MSG_BUF];
        let (n, cap, badge) = recv_full(self.ep, &mut buf, ms);
        let Ok(n) = usize::try_from(n) else {
            return false;
        };
        self.host.message(badge, &buf[..n], attachment(cap));
        true
    }

    /// Waits until the next tick, or until a program has something to say.
    pub fn wait(&mut self) {
        self.take(1);
    }

    /// One round: takes the programs' messages, passes on input and shows what changed.
    pub fn poll(&mut self, desk: &mut Desk, now: u64) -> Vec<Order> {
        for _ in 0..MAX_PER_ROUND {
            if !self.take(0) {
                break;
            }
        }
        self.host.pump(desk, now)
    }
}
