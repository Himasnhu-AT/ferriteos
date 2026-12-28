//! The service registry behind SYS_SERVICE: names, and the endpoint capability each provider offers
//! its clients. Who may do what is decided in [sandbox::services].
//!
//! Lock order: [REGISTRY] is a leaf. Capabilities are cloned under it (which takes no lock) and only
//! dropped after it is released, because dropping one can take the endpoint and scheduler locks.
use crate::ipc::{Cap, Obj, R_GRANT, R_SEND};
use crate::sched;
use sandbox::Class;
use sandbox::services::{Name, Provider, Refused, Registry, Scope};
use spin::Mutex;

static REGISTRY: Mutex<Registry<Cap>> = Mutex::new(Registry::new());

fn locked<R>(f: impl FnOnce(&mut Registry<Cap>) -> R) -> R {
    let d = sched::irq_save();
    let r = f(&mut REGISTRY.lock());
    sched::irq_restore(d);
    r
}

/// The boot test's name for a refusal that takes long, so that the provider ends in the middle of it: a
/// refusal is a matter of microseconds else, and the test would hardly ever meet it.
#[cfg(feature = "selftest")]
const SLOWLY_REFUSED: &[u8] = b"probe-slow";

/// Registers `name` for the calling process. Its clients get `offer`, a capability to send on an
/// endpoint, with the badge it has. `gone` says whether the caller's registry capability was taken back
/// (asked under the lock: it must take none); then nothing is registered and the error is None.
pub fn register(
    scope: &Scope,
    class: Class,
    name: Name,
    offer: Cap,
    gone: impl Fn() -> bool,
) -> Result<(), Option<Refused>> {
    let owner = Provider {
        process: sched::current_pid(),
        job: sched::with_process(|t| t.job),
    };
    // before it can be found, and taken back by [owner_gone]
    crate::ipc::offered(&offer);
    locked(|r| {
        if gone() {
            return Err((None, offer));
        }
        r.register(scope, class, name, owner, offer)
            .map_err(|(why, offer)| (Some(why), offer))
    })
    .map_err(|(why, offer)| {
        #[cfg(feature = "selftest")]
        if name.as_bytes() == SLOWLY_REFUSED {
            sched::sleep_ms(20);
        }
        crate::ipc::offer_ends(&offer, false);
        drop(offer);
        why
    })
}

/// A capability to send to the provider of `name`; `grant`: the caller may pass it on.
pub fn connect(scope: &Scope, name: &Name, grant: bool) -> Result<Cap, Refused> {
    let mut cap = locked(|r| r.find(scope, name).cloned())?;
    cap.rights = if grant { R_SEND | R_GRANT } else { R_SEND };
    Ok(cap)
}

/// The process `owner` has ended: its names are free, and its clients are told.
pub fn owner_gone(owner: u32) {
    while let Some(offer) = locked(|r| r.take_from(owner)) {
        crate::ipc::offer_ends(&offer, true);
        drop(offer);
    }
}

/// The capability for the whole registry, which the kernel gives the programs that start services.
pub fn root_cap() -> Cap {
    Cap::new(
        Obj::Registry(Scope::Any),
        crate::ipc::R_RECV | R_SEND | R_GRANT,
    )
}
