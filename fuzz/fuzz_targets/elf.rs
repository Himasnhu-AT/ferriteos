//! Feeds arbitrary bytes to the ELF loader parser. The user window matches the kernel's.
#![no_main]
use libfuzzer_sys::fuzz_target;

const USER_LO: u64 = 0x40_0000;
const USER_HI: u64 = 0x8000_0000_0000;

/// The layout the kernel gives Linux programs.
const LINUX: elf::LinuxLayout = elf::LinuxLayout {
    lo: 0x10_0000,
    hi: 1 << 39,
    hole: (0x1_0000_0000, 0x1_4000_0000),
    pie_base: 0x55_5000_0000,
};

fuzz_target!(|data: &[u8]| {
    let _ = elf::abi(data, LINUX.hole.0, LINUX.hole.1);
    if let Ok(p) = elf::parse_linux(data, &LINUX) {
        for s in p.elf.segments() {
            let end = s.vaddr + s.mem_size;
            assert!(s.vaddr >= LINUX.lo && end <= LINUX.hi && end <= p.end);
            assert!(end <= LINUX.hole.0 || s.vaddr >= LINUX.hole.1);
            assert!(s.file.len() as u64 <= s.mem_size);
            assert!(!(s.writable() && s.executable()));
        }
        let _ = p.file_pages();
    }
    if let Ok(elf) = elf::parse(data, USER_LO, USER_HI) {
        // Every accepted segment must honour the invariants the loader relies on.
        for s in elf.segments() {
            assert!(s.vaddr >= USER_LO && s.vaddr + s.mem_size <= USER_HI);
            assert!(s.file.len() as u64 <= s.mem_size);
            assert!(!(s.writable() && s.executable()));
        }
    }
});
