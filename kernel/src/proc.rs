//! User processes: building an address space, entering EL0 and the user-mode demo programs.
use crate::mm::uspace::{AddrSpace, MapError, PAGES_PER_CHECK, Perm, USER_BASE};
use crate::sched;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::arch::global_asm;
use sandbox::quota::{Charge, Meter};

/// 128 KiB: the filesystem (ffs) keeps several 4 KiB blocks on the stack at once.
pub const STACK_PAGES: usize = 32;
/// The top of the stack, 128 MiB into the window: an image of up to [spawnargs::MAX_IMAGE] (32 MiB,
/// plus what it zero-fills) sits below it, and the shared-memory window starts 256 MiB in.
pub const STACK_TOP: usize = USER_BASE + 0x0800_0000;

global_asm!(
    r#"
    // Starts a thread in the state of another one (a forked process): x0 = the saved registers
    // (sched::UserCtx), x1 = the top of this thread's kernel stack. Nothing is pushed on the way.
    .global enter_user_ctx
enter_user_ctx:
    msr     daifset, #2
    ldr     x2, [x0, #248]
    msr     elr_el1, x2
    ldr     x2, [x0, #256]
    msr     spsr_el1, x2
    ldr     x2, [x0, #264]
    msr     sp_el0, x2
    ldr     x2, [x0, #272]
    msr     tpidr_el0, x2
    mov     sp, x1
    ldp     x2, x3, [x0, #16]
    ldp     x4, x5, [x0, #32]
    ldp     x6, x7, [x0, #48]
    ldp     x8, x9, [x0, #64]
    ldp     x10, x11, [x0, #80]
    ldp     x12, x13, [x0, #96]
    ldp     x14, x15, [x0, #112]
    ldp     x16, x17, [x0, #128]
    ldp     x18, x19, [x0, #144]
    ldp     x20, x21, [x0, #160]
    ldp     x22, x23, [x0, #176]
    ldp     x24, x25, [x0, #192]
    ldp     x26, x27, [x0, #208]
    ldp     x28, x29, [x0, #224]
    ldr     x30, [x0, #240]
    ldp     x0, x1, [x0, #0]
    eret

    .global enter_user
enter_user:
    // New threads start with IRQs unmasked. An interrupt taken between the writes to ELR/SPSR and
    // the eret would overwrite both with its own return state, so mask them first; the eret
    // unmasks them again (SPSR = 0).
    msr     daifset, #2
    msr     elr_el1, x0
    msr     sp_el0, x1
    msr     spsr_el1, xzr
    mov     sp, x2
    mov     x0, x3              // first two arguments of the entry point: argument block address, length
    mov     x1, x4
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    mov     x8, xzr
    mov     x9, xzr
    mov     x10, xzr
    mov     x11, xzr
    mov     x12, xzr
    mov     x13, xzr
    mov     x14, xzr
    mov     x15, xzr
    mov     x16, xzr
    mov     x17, xzr
    mov     x18, xzr
    mov     x19, xzr
    mov     x20, xzr
    mov     x21, xzr
    mov     x22, xzr
    mov     x23, xzr
    mov     x24, xzr
    mov     x25, xzr
    mov     x26, xzr
    mov     x27, xzr
    mov     x28, xzr
    mov     x29, xzr
    mov     x30, xzr
    eret
"#
);

// The raw programs of the boot self-test.
#[cfg(feature = "selftest")]
global_asm!(
    r#"
    .section .rodata.user, "a"
    .balign 16
    .global user_hello_start
    .global user_hello_end
user_hello_start:
    mov     x19, #3
1:  mov     x0, #1
    adr     x1, 2f
    mov     x2, #16
    mov     x8, #1
    svc     #0
    subs    x19, x19, #1
    b.ne    1b
    mov     x8, #4
    svc     #0
    mov     x8, #3
    svc     #0
    mov     x0, #0
    mov     x8, #2
    svc     #0
2:  .ascii  "hello from EL0!\n"
user_hello_end:

    .balign 16
    .global user_badread_start
    .global user_badread_end
user_badread_start:
    movz    x1, #0x4008, lsl #16        // kernel text at its higher-half address 0xffffff8040080000
    movk    x1, #0xff80, lsl #32
    movk    x1, #0xffff, lsl #48
    ldr     x0, [x1]
    mov     x8, #2
    svc     #0
user_badread_end:

    .balign 16
    .global user_badwrite_start
    .global user_badwrite_end
user_badwrite_start:
    adr     x1, .
    str     x0, [x1]
    mov     x8, #2
    svc     #0
user_badwrite_end:
    .text
"#
);

unsafe extern "C" {
    fn enter_user(entry: usize, user_sp: usize, kstack_top: usize, a0: usize, a1: usize) -> !;
    fn enter_user_ctx(ctx: *const sched::UserCtx, kstack_top: usize) -> !;
    #[cfg(feature = "selftest")]
    static user_hello_start: u8;
    #[cfg(feature = "selftest")]
    static user_hello_end: u8;
    #[cfg(feature = "selftest")]
    static user_badread_start: u8;
    #[cfg(feature = "selftest")]
    static user_badread_end: u8;
    #[cfg(feature = "selftest")]
    static user_badwrite_start: u8;
    #[cfg(feature = "selftest")]
    static user_badwrite_end: u8;
}

/// Entry point of every user process's kernel thread: drops to EL0.
pub extern "C" fn user_main(_arg: usize) {
    let (entry, sp, ktop, (a0, a1), ctx) = sched::with_current(|t| {
        (
            t.user_entry,
            t.user_sp,
            t.kstack_top,
            t.user_args,
            t.ctx.take(),
        )
    });
    if let Some(ctx) = ctx {
        // a forked process continues where its parent was; the registers are copied out of the heap
        // because this function never returns
        let ctx = *ctx;
        if ctx.set_tid != 0 {
            let id = 500 + sched::with_current(|t| t.id);
            // as on Linux a bad address is the program's own loss
            let _ = crate::syscall::user_write(ctx.set_tid, &id.to_le_bytes());
        }
        sched::fp_load(&ctx.fp);
        // SAFETY: the address space is active; ctx holds the registers of a thread that was running
        // in this (copied) space, with SPSR as the hardware saved it; ktop is this thread's kernel stack top.
        unsafe { enter_user_ctx(&ctx, ktop & !15) }
    }
    // SAFETY: the address space is active (the scheduler switched TTBR0 before running this thread),
    // entry/sp are mapped user addresses, a0/a1 are an argument block inside the user stack (or 0, 0),
    // and ktop is this thread's kernel stack top.
    unsafe { enter_user(entry, sp, ktop & !15, a0, a1) }
}

#[derive(Debug)]
pub enum SpawnError {
    UnknownProgram,
    BadArguments,
    Elf(elf::Error),
    Map(crate::mm::uspace::MapError),
    NoMemory,
    TooManyProcesses,
    /// The sandbox policy refused the spawn.
    Denied(sandbox::Deny),
    /// The job's memory quota refused the process image.
    Quota(sandbox::quota::Refused),
    /// The spawning process was killed during the call.
    Killed,
}

impl core::fmt::Display for SpawnError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SpawnError::UnknownProgram => write!(f, "no such program"),
            SpawnError::BadArguments => write!(f, "invalid program arguments"),
            SpawnError::Elf(e) => write!(f, "invalid ELF: {e:?}"),
            SpawnError::Map(e) => write!(f, "cannot map memory: {e:?}"),
            SpawnError::NoMemory => write!(f, "out of memory"),
            SpawnError::TooManyProcesses => write!(f, "too many processes"),
            SpawnError::Denied(d) => write!(f, "refused by the sandbox policy: {d}"),
            SpawnError::Quota(r) => write!(f, "refused by the job memory quota: {r:?}"),
            SpawnError::Killed => write!(f, "the spawning process was killed"),
        }
    }
}

/// Builds an address space containing the code (RX at USER_BASE) and a stack, and starts it.
#[cfg(feature = "selftest")]
pub fn spawn_code(name: &str, code: &[u8]) -> Result<u32, SpawnError> {
    let mut space = Box::new(AddrSpace::new().ok_or(SpawnError::NoMemory)?);
    space
        .map_new(USER_BASE, code.len().max(1), Perm::ReadExec, code)
        .map_err(SpawnError::Map)?;
    space
        .map_new(
            STACK_TOP - STACK_PAGES * 4096,
            STACK_PAGES * 4096,
            Perm::ReadWrite,
            &[],
        )
        .map_err(SpawnError::Map)?;
    sched::spawn_user(
        name,
        space,
        sched::UserInit {
            entry: USER_BASE,
            sp: STACK_TOP,
            ..Default::default()
        },
        Vec::new(),
        sched::Origin::Kernel,
    )
    .map_err(spawn_fail)
}

fn spawn_fail(e: sched::SpawnFail) -> SpawnError {
    match e {
        sched::SpawnFail::Full => SpawnError::TooManyProcesses,
        sched::SpawnFail::NoMemory => SpawnError::NoMemory,
        sched::SpawnFail::Denied(d) => SpawnError::Denied(d),
        sched::SpawnFail::Quota(r) => SpawnError::Quota(r),
        sched::SpawnFail::Killed => SpawnError::Killed,
    }
}

/// Cleans the data cache and invalidates the instruction cache over freshly written code.
fn sync_icache(space: &AddrSpace, va: usize, len: usize) {
    let mut a = va & !63;
    while a < va + len {
        if let Some((pa, _)) = space.translate(a) {
            // SAFETY: cache maintenance by address on a mapped frame; no architectural side effects.
            unsafe {
                core::arch::asm!("dc cvau, {}", in(reg) crate::mm::phys_to_virt(pa), options(nostack))
            };
        }
        a += 64;
    }
    // SAFETY: barriers plus a full instruction-cache invalidate so the new code is fetched from memory.
    unsafe { core::arch::asm!("dsb ish", "ic ialluis", "dsb ish", "isb", options(nostack)) };
}

/// A process image that is built and not yet running.
pub struct Image {
    pub space: Box<AddrSpace>,
    pub entry: usize,
    pub sp: usize,
    pub args: (usize, usize),
    /// Frames of the space: the page tables, the program and the stack.
    pub pages: usize,
    /// What the job is charged while the image is built; give it up once the real charge is made.
    pub hold: Option<Charge<Arc<Meter>>>,
}

/// Loads a validated ELF executable into a new address space and starts it.
pub fn spawn_elf(
    name: &str,
    data: &[u8],
    caps: Vec<crate::ipc::Cap>,
    args: &[u8],
    origin: sched::Origin,
    net_ok: bool,
) -> Result<u32, SpawnError> {
    // the size of the image is the file's to say: a spawn the policy refuses must not build it first
    let program = parse_image(data)?;
    sched::spawn_precheck(name, origin).map_err(spawn_fail)?;
    let img = build_image(&program, name, args, origin)?;
    let Image {
        space,
        entry,
        sp,
        args,
        pages,
        hold,
    } = img;
    // the scheduler charges the exact size, page tables included, to the child's job
    drop(hold);
    sched::spawn_user(
        name,
        space,
        sched::UserInit {
            entry,
            sp,
            args,
            confined: utilspec::is_utility(name),
            net_ok,
            image_pages: pages,
            ..Default::default()
        },
        caps,
        origin,
    )
    .map_err(spawn_fail)
}

/// A program file that was checked, and the system it is for.
pub enum Program<'a> {
    Ferrite(elf::Elf<'a>),
    Linux(elf::LinuxElf<'a>),
}

/// Checks an ELF file against the layout the processes of its system have (see [elf::abi]).
pub fn parse_image(data: &[u8]) -> Result<Program<'_>, SpawnError> {
    let (base, end) = elf::FERRITE_WINDOW;
    const {
        // programs that start others go by the same rule
        assert!(USER_BASE as u64 == elf::FERRITE_WINDOW.0);
        assert!(crate::mm::uspace::USER_END as u64 == elf::FERRITE_WINDOW.1);
    }
    let stack_bottom = STACK_TOP - STACK_PAGES * 4096;
    match elf::abi(data, base, end).map_err(SpawnError::Elf)? {
        elf::Abi::Ferrite => elf::parse(data, base, stack_bottom as u64).map(Program::Ferrite),
        elf::Abi::Linux => elf::parse_linux(data, &crate::linux::load::LAYOUT).map(Program::Linux),
    }
    .map_err(SpawnError::Elf)
}

/// Builds the address space a program starts in. `name` is what it was started by and `args` the
/// argument block without it.
pub fn build_image(
    program: &Program<'_>,
    name: &str,
    args: &[u8],
    origin: sched::Origin,
) -> Result<Image, SpawnError> {
    match program {
        Program::Ferrite(elf) => build_ferrite(elf, args, origin),
        Program::Linux(elf) => crate::linux::load::build(elf, name, args, origin),
    }
}

/// Between two pieces of building an image: may it go on? Building the image of a process's child is a
/// long system call: interrupts get in on the way, and a caller that is killed meanwhile stops,
/// which frees what was built.
pub fn go_on(origin: sched::Origin) -> bool {
    if origin == sched::Origin::Kernel {
        return true;
    }
    sched::preempt_point();
    !sched::killed_user()
}

/// Builds the address space of a Ferrite program: its segments, the stack and the argument block.
fn build_ferrite(
    elf: &elf::Elf<'_>,
    args: &[u8],
    origin: sched::Origin,
) -> Result<Image, SpawnError> {
    let stack_bottom = STACK_TOP - STACK_PAGES * 4096;
    let mut go_on = || go_on(origin);
    let hold = hold_image(origin, elf.pages() as usize + STACK_PAGES)?;
    let mut space = Box::new(AddrSpace::new().ok_or(SpawnError::NoMemory)?);
    for seg in elf.segments() {
        let va = seg.vaddr as usize & !0xfff;
        let off = seg.vaddr as usize & 0xfff;
        let perm = if seg.executable() {
            Perm::ReadExec
        } else if seg.writable() {
            Perm::ReadWrite
        } else {
            Perm::ReadOnly
        };
        let len = off + seg.mem_size as usize;
        space
            .map_new_checked(va, len, perm, off, seg.file, &mut go_on)
            .map_err(|e| match e {
                MapError::Interrupted => SpawnError::Killed,
                e => SpawnError::Map(e),
            })?;
        if seg.executable() {
            // in pieces that are each complete, so the thread may change CPUs between them
            let piece = PAGES_PER_CHECK * 4096;
            for at in (0..len).step_by(piece) {
                if at != 0 && !go_on() {
                    return Err(SpawnError::Killed);
                }
                sync_icache(&space, va + at, piece.min(len - at));
            }
        }
    }
    space
        .map_new(stack_bottom, STACK_PAGES * 4096, Perm::ReadWrite, &[])
        .map_err(SpawnError::Map)?;
    // The argument block (already validated) sits at the very top of the stack; the initial stack
    // pointer is below it, 16-byte aligned.
    let (sp, user_args) = if args.is_empty() {
        (STACK_TOP, (0, 0))
    } else {
        let at = STACK_TOP - args.len().next_multiple_of(16);
        if !space.write(at, args) {
            return Err(SpawnError::NoMemory);
        }
        (at, (at, args.len()))
    };
    let pages = space.owned_pages();
    Ok(Image {
        space,
        entry: elf.entry as usize,
        sp,
        args: user_args,
        pages,
        hold,
    })
}

/// Charges an image to the calling process's job while it is being built. How large it is comes
/// from the file, which an unprivileged caller may have written, so its frames must not be taken
/// first and counted afterwards. A system process starts each child in a job of its own, which the
/// scheduler charges when it creates the child.
pub fn hold_image(
    origin: sched::Origin,
    pages: usize,
) -> Result<Option<Charge<Arc<Meter>>>, SpawnError> {
    if origin == sched::Origin::Kernel {
        return Ok(None);
    }
    let (class, meter) = sched::with_current(|t| (t.ident.class, t.meter.clone()));
    if class == sandbox::Class::System {
        return Ok(None);
    }
    Charge::new(meter, pages, crate::mm::frame::free_count(), true)
        .map(Some)
        .map_err(SpawnError::Quota)
}

/// ELF programs built from userland/ and embedded in the kernel image.
macro_rules! util_programs {
    ($($name:literal),* $(,)?) => {
        [$(($name, include_bytes!(concat!(env!("OUT_DIR"), "/", $name, ".elf")) as &[u8])),*]
    };
}

/// The utility programs (see [utilspec::UTILITIES], which must list the same names).
/// Checks that the embedded utility programs are exactly the ones `utilspec` names (the shell and the
/// kernel's confinement rule use that list).
#[cfg(feature = "selftest")]
pub fn assert_utilities() {
    for name in utilspec::UTILITIES {
        assert!(
            UTIL_PROGRAMS.iter().any(|(n, _)| n == name),
            "utility {name} is not embedded"
        );
    }
    for (name, _) in UTIL_PROGRAMS.iter() {
        assert!(
            utilspec::is_utility(name),
            "{name} is embedded but not in utilspec"
        );
    }
}

static UTIL_PROGRAMS: [(&str, &[u8]); 26] = util_programs!(
    "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "touch", "echo", "wc", "head", "tail", "grep",
    "ps", "kill", "pwd", "stat", "sleep", "uptime", "true", "false", "ln", "readlink", "cksum",
    "df", "date"
);

/// Looks a program up by name: the embedded set, then the utilities.
pub fn find_program(name: &str) -> Option<&'static [u8]> {
    #[cfg(feature = "selftest")]
    if let Some((_, d)) = TEST_PROGRAMS.iter().find(|(n, _)| *n == name) {
        return Some(*d);
    }
    PROGRAMS
        .iter()
        .chain(UTIL_PROGRAMS.iter())
        .find(|(n, _)| *n == name)
        .map(|(_, d)| *d)
}

macro_rules! programs {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_bytes!(concat!(env!("OUT_DIR"), "/", $name, ".elf")) as &[u8])),*]
    };
}

/// The programs of the product image. kernel/build.rs builds exactly these (and the utilities).
pub static PROGRAMS: &[(&str, &[u8])] = programs!(
    "vfsd",
    "sh",
    "ping",
    "installer",
    "authd",
    "login",
    "login-demo",
    "deskd",
    "nc",
    "host",
    "wget",
);

/// The programs that only the boot self-tests run.
#[cfg(feature = "selftest")]
static TEST_PROGRAMS: &[(&str, &[u8])] = programs!(
    "hello",
    "killrules",
    "fpcheck",
    "mmapcheck",
    "forkcheck",
    "threadcheck",
    "sigcheck",
    "mtcheck",
    "proccheck",
    "ptrcheck",
    "init",
    "ipc-demo",
    "crasher",
    "svc-ok",
    "svc-dep",
    "svc-late",
    "svc-orphan",
    "spin",
    "timeouts",
    "sh-demo",
    "wmdemo",
    "vfs-demo",
    "vfs-client",
    "vfs-client2",
    "lockcheck",
    "segv",
    "stress",
    "stress-worker",
    "blocker-recv",
    "blocker-send",
    "capfill",
    "contest",
    "blocker-console",
    "argcheck",
    "args-demo",
    "exec-probe",
    "heap-probe",
    "linux-probe",
    "echo-server",
    "echo-client",
    "sandbox-probe",
    "escape",
    "netcheck",
);

#[cfg(feature = "selftest")]
fn blob(start: *const u8, end: *const u8) -> &'static [u8] {
    // SAFETY: start/end delimit a block of code placed in .rodata by the assembler above.
    unsafe { core::slice::from_raw_parts(start, end as usize - start as usize) }
}

/// The capabilities a program starts with when the kernel itself starts it. Console input exists
/// nowhere else: the login scenario gets it to hand to `login` (which passes it on to the session's
/// shell), and the two boot tests of the console read get it to read with. A program of the same
/// name that a process starts gets nothing from here.
fn kernel_caps(which: &str) -> Vec<crate::ipc::Cap> {
    let console = which == "login-demo"
        || (cfg!(feature = "selftest") && matches!(which, "contest" | "blocker-console"));
    if !console {
        return Vec::new();
    }
    alloc::vec![crate::ipc::Cap {
        obj: crate::ipc::Obj::Console(crate::ipc::Console::In),
        rights: crate::ipc::R_RECV | crate::ipc::R_GRANT,
        badge: 0,
    }]
}

/// Starts an embedded ELF program with arguments.
pub fn spawn_program_args(which: &str, args: &[&str]) -> Result<u32, SpawnError> {
    let data = find_program(which).ok_or(SpawnError::UnknownProgram)?;
    let mut blob = alloc::vec![0u8; spawnargs::MAX_BYTES]; // too large for a kernel stack
    let n = spawnargs::encode(args, &mut blob).map_err(|_| SpawnError::BadArguments)?;
    spawn_elf(
        which,
        data,
        kernel_caps(which),
        &blob[..n],
        sched::Origin::Kernel,
        true,
    )
}

/// Starts a built-in program by name: an embedded ELF, or one of the raw assembly demos.
#[cfg(feature = "selftest")]
pub fn spawn_demo(which: &str) -> Result<u32, SpawnError> {
    if let Some(data) = find_program(which) {
        return spawn_elf(
            which,
            data,
            kernel_caps(which),
            &[],
            sched::Origin::Kernel,
            true,
        );
    }
    let code = match which {
        "asm-hello" => blob(&raw const user_hello_start, &raw const user_hello_end),
        "badread" => blob(&raw const user_badread_start, &raw const user_badread_end),
        "badwrite" => blob(&raw const user_badwrite_start, &raw const user_badwrite_end),
        _ => return Err(SpawnError::UnknownProgram),
    };
    spawn_code(which, code)
}
