//! The service registry: which process provides a service under which name (SANDBOXING.md 6.9).
//!
//! Neither providing nor looking up is ambient. A caller holds a capability for the registry, with the
//! right to register, to connect or both, and a [Scope]: every name, or one. On top of that the names
//! in [RESERVED_SERVICES] can be registered only by a system process, whatever it was handed. A name
//! belongs to the process that registered it until that process ends.
//!
//! Pure logic: the kernel owns one [Registry] and passes in who is calling.
use crate::Class;

/// Names of the trusted base. `manifest` refuses an application that asks to connect to one of them;
/// its list and this one are compared by a test.
pub const RESERVED_SERVICES: &[&str] = &[
    "audit",
    "authd",
    "appd",
    "compositor",
    "fs",
    "init",
    "kernel",
    "netd",
    "svcd",
    "vfsd",
];

/// Reserved names that only a system process can connect to as well, whatever it was handed: what is
/// offered under them is meant for one part of the system. `svcd` is the service manager's way to the login
/// service, over which that one gives out sessions without a password.
pub const PRIVATE_SERVICES: &[&str] = &["svcd"];

/// Services registered at once. As many places as there are reserved names are kept for those, so that a
/// system service that starts again always finds one, whatever applications have registered.
pub const MAX_SERVICES: usize = 32;
/// Services the processes of one job can provide together, if they are not system processes.
pub const MAX_PER_JOB: usize = 4;
/// Bytes in the longest name.
pub const MAX_NAME: usize = 32;

/// A valid service name: lower-case letters, digits and '-', starting with a letter and not ending
/// with '-', at most [MAX_NAME] bytes (what `manifest::ServiceName` accepts, and the reserved ones).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Name {
    bytes: [u8; MAX_NAME],
    len: usize,
}

impl Name {
    pub fn new(name: &[u8]) -> Option<Name> {
        let ok = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-';
        if name.len() > MAX_NAME
            || !name.first()?.is_ascii_lowercase()
            || name.ends_with(b"-")
            || !name.iter().all(ok)
        {
            return None;
        }
        let mut bytes = [0; MAX_NAME];
        bytes[..name.len()].copy_from_slice(name);
        Some(Name {
            bytes,
            len: name.len(),
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    pub fn is_private(&self) -> bool {
        PRIVATE_SERVICES
            .iter()
            .any(|p| p.as_bytes() == self.as_bytes())
    }

    pub fn is_reserved(&self) -> bool {
        RESERVED_SERVICES
            .iter()
            .any(|r| r.as_bytes() == self.as_bytes())
    }
}

/// The names a capability for the registry is good for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scope {
    Any,
    Only(Name),
}

impl Scope {
    pub fn covers(&self, name: &Name) -> bool {
        match self {
            Scope::Any => true,
            Scope::Only(n) => n == name,
        }
    }

    /// The scope of a copy that is good for `name` only; None if this one does not cover it.
    pub fn narrowed(&self, name: Name) -> Option<Scope> {
        self.covers(&name).then_some(Scope::Only(name))
    }
}

/// Why the registry did not do what it was asked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// The capability is for another name.
    Scope,
    /// The name is reserved (to connect: private) and the caller is not a system process.
    Reserved,
    /// A live process provides a service of this name.
    Taken,
    /// There is no place left for the name (see [MAX_SERVICES]), or the caller's job provides
    /// [MAX_PER_JOB] services already.
    Full,
    /// Nobody provides a service of this name.
    Unknown,
}

// every reserved name fits, and something else too
const _: () = assert!(RESERVED_SERVICES.len() < MAX_SERVICES);

/// Who provides a service.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Provider {
    /// The name is free again when this process ends.
    pub process: u32,
    pub job: u32,
}

struct Entry<T> {
    name: Name,
    owner: Provider,
    offer: T,
}

/// The table of services. `T` is what a provider offers its clients (in the kernel, a capability).
pub struct Registry<T> {
    entries: [Option<Entry<T>>; MAX_SERVICES],
}

impl<T> Default for Registry<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Registry<T> {
    pub const fn new() -> Registry<T> {
        Registry {
            entries: [const { None }; MAX_SERVICES],
        }
    }

    fn entry(&self, name: &Name) -> Option<&Entry<T>> {
        self.entries.iter().flatten().find(|e| e.name == *name)
    }

    /// Registers `offer` under `name` for `owner`. A refusal hands the offer back.
    pub fn register(
        &mut self,
        scope: &Scope,
        class: Class,
        name: Name,
        owner: Provider,
        offer: T,
    ) -> Result<(), (Refused, T)> {
        if !scope.covers(&name) {
            return Err((Refused::Scope, offer));
        }
        if name.is_reserved() && class != Class::System {
            return Err((Refused::Reserved, offer));
        }
        if self.entry(&name).is_some() {
            return Err((Refused::Taken, offer));
        }
        let count = |f: &dyn Fn(&Entry<T>) -> bool| {
            let all = self.entries.iter().flatten();
            all.filter(|e| f(e)).count()
        };
        let others = MAX_SERVICES - RESERVED_SERVICES.len();
        if !name.is_reserved() && count(&|e| !e.name.is_reserved()) >= others
            || class != Class::System && count(&|e| e.owner.job == owner.job) >= MAX_PER_JOB
        {
            return Err((Refused::Full, offer));
        }
        let Some(free) = self.entries.iter_mut().find(|e| e.is_none()) else {
            return Err((Refused::Full, offer));
        };
        *free = Some(Entry { name, owner, offer });
        Ok(())
    }

    /// What the provider of `name` offers to a caller of this class.
    pub fn find(&self, scope: &Scope, class: Class, name: &Name) -> Result<&T, Refused> {
        if !scope.covers(name) {
            return Err(Refused::Scope);
        }
        if name.is_private() && class != Class::System {
            return Err(Refused::Reserved);
        }
        self.entry(name).map(|e| &e.offer).ok_or(Refused::Unknown)
    }

    /// Takes one service of the process `owner` out and returns its offer; None when it has none left.
    pub fn take_from(&mut self, owner: u32) -> Option<T> {
        self.entries
            .iter_mut()
            .find(|e| e.as_ref().is_some_and(|e| e.owner.process == owner))?
            .take()
            .map(|e| e.offer)
    }
}
