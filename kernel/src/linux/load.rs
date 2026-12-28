//! Loading a Linux program: its segments, its stack and what lies on it when it starts.
use super::Process;
use crate::mm::uspace::{
    AddrSpace, Backing, MapError, PROT_EXEC, PROT_READ, PROT_WRITE, USER_BASE, USER_END, USER_HI,
    USER_LO, VmError,
};
use crate::proc::{Image, SpawnError};
use crate::sched;
use alloc::{boxed::Box, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};
use linuxabi::{mem::Heap, stack};

/// Address space for the stack, which gets its pages as it grows into them.
pub const STACK_BYTES: usize = 8 << 20;
/// The stack is the last thing in the user half, below a gap of 64 KiB.
const STACK_TOP: usize = USER_HI - (64 << 10);
/// Kept free below the stack: running over its end is a fault, not a write to something else.
const STACK_GAP: usize = 1 << 20;
/// Most bytes of arguments, environment and pointers to them on a new stack. Larger than what
/// [spawnargs::MAX_BYTES] can ask for.
const START_BYTES: usize = 64 << 10;

/// Where a Linux program's segments may be: anywhere but in the image window of Ferrite's own
/// programs, which mmap and shared memory treat as taken, and the stack.
pub const LAYOUT: elf::LinuxLayout = elf::LinuxLayout {
    lo: USER_LO as u64,
    hi: (STACK_TOP - STACK_BYTES - STACK_GAP) as u64,
    hole: (USER_BASE as u64, USER_END as u64),
    pie_base: 0x55_5000_0000,
};

/// How much of a segment is copied between two looks at whether the caller was killed.
const PIECE: usize = 256 << 10;

fn vm(e: VmError) -> SpawnError {
    SpawnError::Map(match e {
        VmError::NoSpace => MapError::OutOfMemory,
        VmError::Exists => MapError::Overlap,
        VmError::Invalid | VmError::NotMapped => MapError::BadAddress,
    })
}

/// Builds the address space of a Linux program. `name` is what it was started by and becomes its
/// first argument; `args` is the argument block with the others and the environment.
pub fn build(
    p: &elf::LinuxElf<'_>,
    name: &str,
    args: &[u8],
    origin: sched::Origin,
) -> Result<Image, SpawnError> {
    let heap = Heap::after(p.end).ok_or(SpawnError::BadArguments)?;
    // what exists before the first instruction: the bytes of the file, the start of the stack, and up
    // to three page tables for each range
    let tables = 3 * (p.elf.segments().count() + 1) + 1;
    let pages = p.file_pages() as usize + START_BYTES / 4096 + tables;
    let hold = crate::proc::hold_image(origin, pages)?;
    let mut space = Box::new(AddrSpace::new().ok_or(SpawnError::NoMemory)?);
    for seg in p.elf.segments() {
        let va = seg.vaddr as usize;
        let start = va & !0xfff;
        let count = (va + seg.mem_size as usize - start).div_ceil(4096);
        // the segment is a mapping like any other: the program may change or drop it later
        let rw = PROT_READ | PROT_WRITE;
        space
            .mmap(Some(start), count, rw, Backing::Anon)
            .map_err(vm)?;
        for (i, piece) in seg.file.chunks(PIECE).enumerate() {
            if i != 0 && !crate::proc::go_on(origin) {
                return Err(SpawnError::Killed);
            }
            if !space.write(va + i * PIECE, piece) {
                return Err(SpawnError::NoMemory);
            }
        }
        let prot = [
            (elf::PF_R, PROT_READ),
            (elf::PF_W, PROT_WRITE),
            (elf::PF_X, PROT_EXEC),
        ];
        let prot = prot.iter().filter(|(f, _)| seg.flags & f != 0);
        let prot = prot.fold(0, |all, (_, bit)| all | bit);
        if prot != rw {
            // this also makes the code visible to instruction fetches
            space.mprotect(start, count, prot).map_err(vm)?;
        }
    }
    space
        .mmap(
            Some(STACK_TOP - STACK_BYTES),
            STACK_BYTES / 4096,
            PROT_READ | PROT_WRITE,
            Backing::Anon,
        )
        .map_err(vm)?;

    let block = spawnargs::parse(args).map_err(|_| SpawnError::BadArguments)?;
    let mut argv: Vec<&[u8]> = alloc::vec![name.as_bytes()];
    argv.extend(block.iter().map(str::as_bytes));
    let env: Vec<alloc::string::String> = block
        .env()
        .map(|(name, value)| alloc::format!("{name}={value}"))
        .collect();
    let env: Vec<&[u8]> = env.iter().map(|e| e.as_bytes()).collect();
    let stack = stack::initial(
        STACK_TOP as u64,
        START_BYTES as u64,
        &stack::Start {
            name: name.as_bytes(),
            args: &argv,
            env: &env,
            entry: p.elf.entry,
            phdr: p.phdr,
            phnum: p.phnum,
            uid: child_uid(origin),
            random: random(),
        },
    )
    .map_err(|_| SpawnError::BadArguments)?;
    if !space.write(stack.sp as usize, &stack.bytes) {
        return Err(SpawnError::NoMemory);
    }
    let cmdline: Vec<u8> = argv
        .iter()
        .flat_map(|a| [*a, b"\0"])
        .flatten()
        .copied()
        .collect();
    let start = block
        .env()
        .find(|(name, _)| *name == "PWD")
        .map(|(_, dir)| dir);
    space.linux = Some(Process::new(heap, name, &cmdline, start));
    let pages = space.owned_pages();
    Ok(Image {
        space,
        entry: p.elf.entry as usize,
        sp: stack.sp as usize,
        // every register is 0 at the start: x0 would be a function to call at exit
        args: (0, 0),
        pages,
        hold,
    })
}

/// The uid the program will run with (see the inheritance rules at [sched::spawn_user]).
fn child_uid(origin: sched::Origin) -> u32 {
    match origin {
        sched::Origin::Kernel => sandbox::Identity::KERNEL.uid,
        sched::Origin::ProcessAs(uid) => uid,
        sched::Origin::Process | sched::Origin::Thread => sched::with_current(|t| t.ident.uid),
    }
}

/// The 16 bytes a C library makes its stack and pointer guards from. They have to exist, or a static
/// glibc program crashes before main. On a machine without an entropy source they are only different
/// each time, not secret, and the console says so; getrandom itself fails there.
fn random() -> [u8; 16] {
    let mut out = [0; 16];
    if crate::entropy::fill(&mut out).is_ok() {
        return out;
    }
    static SAID: AtomicBool = AtomicBool::new(false);
    if !SAID.swap(true, Ordering::Relaxed) {
        crate::println!(
            "linux: no entropy source: the stack guards of Linux programs can be guessed"
        );
    }
    let mut x = crate::desktop::uptime_ns();
    for half in out.chunks_exact_mut(8) {
        // splitmix64
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = x;
        z = (z ^ z >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        half.copy_from_slice(&(z ^ z >> 31).to_le_bytes());
    }
    out
}
