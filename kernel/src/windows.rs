//! The window server's end in the kernel: the endpoint programs send their requests to, and the
//! shared memory and pipes that come with them.
//!
//! The protocol, the limits and every decision are in the host-tested `wm` and `deskui::host`; this
//! only moves messages and copies pixels. It runs in the desktop loop, which must never wait for a
//! process, so messages are taken and events are written without waiting, and only so many a round.
use crate::ipc::{self, Cap, Obj};
use crate::mm::{phys_to_virt, uspace::Shm};
use crate::pipe;
use alloc::{sync::Arc, vec::Vec};
use deskui::Desk;
use deskui::host::{Host, Order};
use wm::server::{Attachment, Broken, ClientId, Sink, Surface};

/// Most messages taken in one round of the desktop loop, from all programs together.
const MAX_PER_ROUND: usize = 256;
/// Pixels in a page.
const PAGE_PX: usize = crate::mm::PAGE / 4;

/// A program's shared memory, which it goes on writing to while the desktop reads.
pub struct Pages(Arc<Shm>);

impl Surface for Pages {
    fn pages(&self) -> usize {
        self.0.frames.len()
    }

    fn read(&self, first: usize, out: &mut [u32]) -> bool {
        let inside =
            (first.checked_add(out.len())).is_some_and(|end| end <= self.pages() * PAGE_PX);
        if !inside {
            return false;
        }
        let mut at = first;
        let mut rest = out;
        while !rest.is_empty() {
            let (page, px) = (at / PAGE_PX, at % PAGE_PX);
            let n = rest.len().min(PAGE_PX - px);
            let (now, later) = rest.split_at_mut(n);
            let from = phys_to_virt(self.0.frames[page]) as *const u32;
            for (i, p) in now.iter_mut().enumerate() {
                // SAFETY: `from` is the start of a frame that the object, which this keeps alive,
                // owns, mapped in the linear map; px + i < PAGE_PX, so the aligned word is inside
                // it. A program may write it at the same moment, hence no reference, and volatile:
                // whatever value is read is a colour.
                *p = unsafe { from.add(px + i).read_volatile() };
            }
            at += n;
            rest = later;
        }
        true
    }
}

/// The write end of the pipe a program reads its events from.
pub struct Events(Arc<pipe::End>);

impl Sink for Events {
    fn write(&mut self, data: &[u8]) -> Result<usize, Broken> {
        pipe::try_write(&self.0, data).map_err(|_| Broken)
    }
    fn closed(&self) -> bool {
        pipe::reader_gone(&self.0)
    }
}

fn attachment(cap: Option<Cap>) -> Attachment<Pages, Events> {
    match cap {
        None => Attachment::None,
        Some(Cap {
            obj: Obj::Shm(s),
            rights,
            ..
        }) if rights & ipc::R_MAP != 0 => Attachment::Surface(Pages(s)),
        Some(Cap {
            obj: Obj::Pipe(p),
            rights,
            ..
        }) if p.is_write() && rights & ipc::R_SEND != 0 => Attachment::Sink(Events(p)),
        Some(_) => Attachment::Other,
    }
}

pub struct Windows {
    ep: Cap,
    pub host: Host<Pages, Events>,
}

impl Windows {
    pub fn new(desk: &Desk) -> Windows {
        Windows {
            ep: Cap::new_endpoint(),
            host: Host::new(desk),
        }
    }

    /// What the session daemon gets, to make each program's own capability from.
    pub fn sender(&self) -> Cap {
        self.ep
            .derive(ipc::R_SEND | ipc::R_GRANT, None)
            .unwrap_or_else(|e| panic!("window server: {e:?}"))
    }

    /// One round: takes the programs' messages, passes on input and shows what changed.
    pub fn poll(&mut self, desk: &mut Desk, now: u64) -> Vec<Order> {
        let Obj::Endpoint(ep) = &self.ep.obj else {
            unreachable!("made in new()")
        };
        let me = crate::sched::with_current(|t| t.id);
        for _ in 0..MAX_PER_ROUND {
            let m = match ipc::try_recv(ep, me) {
                Ok(Some(m)) => m,
                Ok(None) => break,
                Err(e) => panic!("window server: {e:?}"),
            };
            self.host
                .message(m.badge as ClientId, &m.data, attachment(m.cap));
        }
        self.host.pump(desk, now)
    }
}
