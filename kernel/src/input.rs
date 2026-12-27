//! virtio-input (keyboard / tablet / mouse), polled.
use crate::mm::{frame, phys_to_virt};
use crate::virtio::{self, Queue, Transport};
use alloc::vec::Vec;
use devproto::InputEvent;
use virtq::Buf;

const QN: usize = 64; // QEMU virtio-input allows at most 64

pub struct Dev {
    t: Transport,
    /// A chain's token is the number of its event buffer.
    q: Queue<QN>,
    /// Physical address of the QN event buffers.
    events: usize,
    reported: bool,
}

/// The queue entry for event buffer `i` of the buffers at physical address `events`.
fn event_buf(events: usize, i: u16) -> Buf {
    Buf::writable((events + usize::from(i) * 8) as u64, 8)
}

pub fn init() -> Vec<Dev> {
    let devs: Vec<Dev> = virtio::find(18).into_iter().filter_map(setup).collect();
    crate::println!("input: {} virtio-input device(s)", devs.len());
    devs
}

fn setup(base: usize) -> Option<Dev> {
    let t = Transport::begin(base)?;
    let events = frame::alloc_contig(1)?;
    let mut q = t.queue::<QN>(0).ok()?;
    for i in 0..QN as u16 {
        q.add(i, &[event_buf(events, i)]).ok()?;
    }
    t.driver_ok();
    t.notify(0);
    Some(Dev {
        t,
        q,
        events,
        reported: false,
    })
}

impl Dev {
    /// Hands at most `max` events to `f`; the rest waits in the queue.
    pub fn poll(&mut self, max: usize, mut f: impl FnMut(InputEvent)) {
        let mut requeued = false;
        for _ in 0..max {
            let used = match self.q.pop() {
                Ok(Some(used)) => used,
                Ok(None) => break,
                Err(e) => {
                    if !self.reported {
                        self.reported = true;
                        crate::println!(
                            "input: device no longer used, it broke the protocol: {e:?}"
                        );
                    }
                    break;
                }
            };
            let b = phys_to_virt(self.events) + usize::from(used.token) * 8;
            // SAFETY: the token is the number of one of the QN 8-byte buffers in the frame
            // allocated in setup(), and the device has handed that buffer back.
            let event = unsafe {
                InputEvent {
                    kind: (b as *const u16).read_volatile(),
                    code: ((b + 2) as *const u16).read_volatile(),
                    value: ((b + 4) as *const u32).read_volatile(),
                }
            };
            f(event);
            if self
                .q
                .add(used.token, &[event_buf(self.events, used.token)])
                .is_err()
            {
                break; // a fault, which the next poll reports
            }
            requeued = true;
        }
        if requeued {
            self.t.notify(0);
        }
        self.t.ack_interrupts();
    }
}
