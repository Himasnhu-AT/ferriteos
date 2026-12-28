//! Per-job resource quotas (SANDBOXING.md, M23.3): a job may hold only so many pages (process images,
//! stacks and shared memory),
//! and unprivileged jobs may never use the last frames of the machine, so a memory bomb ends in an
//! error and the system services can still allocate.
//!
//! Pure logic with atomics only: the kernel owns one [Meter] per job and passes the numbers in.
use crate::Class;
use crate::rate::Bucket;
use crate::report::Reports;
use audit::{Gate, Gates, Kind};
use core::ops::Deref;
use core::sync::atomic::{AtomicUsize, Ordering};

/// Pages one unprivileged job may hold at once, counting the images and stacks of its processes and
/// the shared memory they create (32 MiB).
pub const SESSION_PAGES: usize = 8192;
/// Pages one system process may hold at once (256 MiB of the 512 MiB machine is the most any single
/// service could ask for). There is no unlimited class.
pub const SYSTEM_PAGES: usize = 65536;
/// Messages per second a job that is not a system process may send. A file operation is one message
/// for up to 64 KiB, so a copy of one large file is held to about 300 MB/s and no slower by this; a
/// loop that only sends is what it stops.
pub const JOB_SENDS_PER_SEC: u32 = 10_000;
/// Messages it may send at once after being quiet.
pub const JOB_SEND_BURST: u32 = 2_000;
/// Messages per second that each process may send besides, from its own share: whatever the rest of its job
/// sends, it can still talk to the services (a shell while one of its programs floods them).
pub const PROCESS_SENDS_PER_SEC: u32 = 100;
/// Messages of that share it may send at once.
pub const PROCESS_SEND_BURST: u32 = 20;
/// Free frames that unprivileged jobs can never take: they stay for system services.
pub const FRAME_RESERVE: usize = 512;

/// Kernel objects one process that is not a system process may have made and not yet be rid of: endpoints,
/// pipes and loans of capabilities. They live in the kernel's heap until the last capability for them is
/// gone, whoever holds it, and count against who made them for as long: twice what a table of 64
/// capabilities can name, for those that were handed on.
pub const PROCESS_OBJECTS: usize = 128;
/// The same for all processes of a job together.
pub const JOB_OBJECTS: usize = 512;
/// The same for one system process.
pub const SYSTEM_OBJECTS: usize = 4096;

/// How many kernel objects (a process, a job) of this class may have.
pub fn object_limits(class: Class) -> (usize, usize) {
    match class {
        Class::System => (SYSTEM_OBJECTS, SYSTEM_OBJECTS),
        Class::Session | Class::App | Class::Helper => (PROCESS_OBJECTS, JOB_OBJECTS),
    }
}

/// TCP sockets one process may have, of any class. Below the 64 capability slots of a process, so a
/// process that holds as many as it may can still open files and pipes. A socket counts until its
/// connection is finished, not only while a capability for it exists.
pub const PROCESS_SOCKETS: usize = 48;
/// TCP sockets the processes of one job may have together.
pub const JOB_SOCKETS: usize = 128;
/// TCP sockets one user other than root may have in all jobs together: three quarters of what is not
/// reserved below, so that somebody signed in twice does not have the network to themselves.
pub const USER_SOCKETS: usize = 192;
/// Sockets of the kernel's table that only system processes may take.
pub const SOCKET_RESERVE: usize = 32;

/// The same limits for UDP sockets, which are in a table of their own.
pub const PROCESS_UDP_SOCKETS: usize = 16;
pub const JOB_UDP_SOCKETS: usize = 32;
pub const USER_UDP_SOCKETS: usize = 42;
pub const UDP_SOCKET_RESERVE: usize = 8;

/// The page limit of a job of this class.
pub fn page_limit(class: Class) -> usize {
    match class {
        Class::System => SYSTEM_PAGES,
        Class::Session | Class::App | Class::Helper => SESSION_PAGES,
    }
}

/// Why a charge was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Refused {
    /// The job would hold more than its limit.
    JobLimit = 0,
    /// Fewer than [FRAME_RESERVE] free frames would be left after the charge.
    FrameReserve = 1,
    /// The process would have more kernel objects than its limit.
    ProcessObjects = 2,
    /// The job would.
    JobObjects = 3,
}

/// How many of something there are, against a fixed limit.
#[derive(Debug)]
pub struct Count {
    used: AtomicUsize,
    limit: usize,
}

impl Count {
    pub const fn new(limit: usize) -> Count {
        Count {
            used: AtomicUsize::new(0),
            limit,
        }
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    /// One more, unless that is over the limit. Exact under concurrency.
    fn take(&self) -> bool {
        self.used
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |n| {
                (n < self.limit).then_some(n + 1)
            })
            .is_ok()
    }

    fn give_back(&self) {
        let prev = self.used.fetch_sub(1, Ordering::AcqRel);
        assert!(prev > 0, "an object was given back twice");
    }
}

/// A kernel object's place in the counts of the process that made it and of that one's job. The object
/// holds it, so that handing it to somebody else does not make room for another. Dropping it takes no
/// lock.
#[derive(Debug)]
pub struct ObjectCharge<C: Deref<Target = Count>, M: Deref<Target = Meter>> {
    process: C,
    job: M,
}

impl<C: Deref<Target = Count>, M: Deref<Target = Meter>> ObjectCharge<C, M> {
    pub fn new(process: C, job: M) -> Result<ObjectCharge<C, M>, Refused> {
        if !process.take() {
            return Err(Refused::ProcessObjects);
        }
        if !job.objects.take() {
            process.give_back();
            return Err(Refused::JobObjects);
        }
        Ok(ObjectCharge { process, job })
    }
}

impl<C: Deref<Target = Count>, M: Deref<Target = Meter>> Drop for ObjectCharge<C, M> {
    fn drop(&mut self) {
        self.job.objects.give_back();
        self.process.give_back();
    }
}

/// A charge held against a [Meter] until it is dropped (a process image, a shared-memory object):
/// the pages go back exactly once, wherever the owner ends.
#[derive(Debug)]
pub struct Charge<M: Deref<Target = Meter>> {
    meter: M,
    pages: usize,
}

impl<M: Deref<Target = Meter>> Charge<M> {
    /// Charges `pages` to `meter` (see [Meter::charge]); `M` is typically an `Arc<Meter>` clone.
    pub fn new(
        meter: M,
        pages: usize,
        free_frames: usize,
        reserve: bool,
    ) -> Result<Charge<M>, Refused> {
        meter.charge(pages, free_frames, reserve)?;
        Ok(Charge { meter, pages })
    }

    pub fn pages(&self) -> usize {
        self.pages
    }
}

impl<M: Deref<Target = Meter>> Drop for Charge<M> {
    fn drop(&mut self) {
        self.meter.credit(self.pages);
    }
}

/// What one job uses of what is limited per job: pages and kernel objects against fixed limits, messages
/// against a rate, lines on the console, and lines in the audit log.
#[derive(Debug)]
pub struct Meter {
    used: AtomicUsize,
    limit: AtomicUsize,
    /// Live processes the job may have (see [Meter::lower]).
    processes: AtomicUsize,
    objects: Count,
    reports: Reports,
    sends: Bucket,
    audit: Gates,
}

/// The share of a new process.
pub const fn process_sends() -> Bucket {
    Bucket::new(PROCESS_SENDS_PER_SEC, PROCESS_SEND_BURST)
}

/// The count of the kernel objects of a new process.
pub fn process_objects(class: Class) -> Count {
    Count::new(object_limits(class).0)
}

impl Meter {
    /// The meter of a new job of this class.
    pub fn of(class: Class) -> Meter {
        Meter {
            objects: Count::new(object_limits(class).1),
            ..Meter::new(page_limit(class))
        }
    }

    /// One that allows `limit` pages, and the kernel objects of an unprivileged job.
    pub const fn new(limit: usize) -> Meter {
        Meter {
            used: AtomicUsize::new(0),
            limit: AtomicUsize::new(limit),
            processes: AtomicUsize::new(crate::MAX_JOB_PROCS),
            objects: Count::new(JOB_OBJECTS),
            reports: Reports::new(),
            sends: Bucket::new(JOB_SENDS_PER_SEC, JOB_SEND_BURST),
            audit: Gates::new(),
        }
    }

    /// Whether a refusal of this kind still gets a record of its own.
    pub fn audit(&self, kind: Kind) -> &Gate {
        self.audit.of(kind)
    }

    /// Counts a message that a process of the job wants to send now, against the process's `own` share
    /// first; false if that is used up and the job has sent too many lately (the caller does not ask for
    /// system processes, which are not limited).
    pub fn may_send(&self, own: &Bucket, now_ms: u64) -> bool {
        own.take(now_ms) || self.sends.take(now_ms)
    }

    /// What the kernel has printed about the job.
    pub fn reports(&self) -> &Reports {
        &self.reports
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    /// Kernel objects the processes of the job have made that still exist.
    pub fn objects(&self) -> usize {
        self.objects.used()
    }

    pub fn limit(&self) -> usize {
        self.limit.load(Ordering::Relaxed)
    }

    /// Live processes the job may have, if it is not a system process.
    pub fn processes(&self) -> usize {
        self.processes.load(Ordering::Relaxed)
    }

    /// Lowers what the job may hold and how many processes it may have; None leaves a limit as it is, and
    /// so does one that is not lower. There is no way back up. What the job has already stays: it gets
    /// nothing more until it is below the limit.
    pub fn lower(&self, pages: Option<usize>, processes: Option<usize>) {
        if let Some(n) = pages {
            self.limit.fetch_min(n, Ordering::AcqRel);
        }
        if let Some(n) = processes {
            self.processes.fetch_min(n, Ordering::AcqRel);
        }
    }

    /// Reserves `pages`. `free_frames` is what the frame allocator has now; an unprivileged job
    /// (`reserve` true) must leave [FRAME_RESERVE] of them. Exact under concurrency: either the whole
    /// charge is taken or nothing is.
    pub fn charge(&self, pages: usize, free_frames: usize, reserve: bool) -> Result<(), Refused> {
        if reserve && free_frames.saturating_sub(pages) < FRAME_RESERVE {
            return Err(Refused::FrameReserve);
        }
        let mut cur = self.used.load(Ordering::Relaxed);
        loop {
            let next = match cur.checked_add(pages) {
                Some(n) if n <= self.limit() => n,
                _ => return Err(Refused::JobLimit),
            };
            match self
                .used
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return Ok(()),
                Err(seen) => cur = seen,
            }
        }
    }

    /// Returns `pages` that were charged. Returning more than is held is a bug in the caller.
    pub fn credit(&self, pages: usize) {
        let prev = self.used.fetch_sub(pages, Ordering::AcqRel);
        assert!(prev >= pages, "quota credit larger than the charge");
    }
}
