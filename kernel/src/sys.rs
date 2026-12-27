//! Boot options from the device tree, the real-time clock and the kernel log.
use crate::mm;
use alloc::{string::String, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

/// PL031 real-time clock on the QEMU virt machine (seconds since the Unix epoch).
const RTC: usize = mm::mmio(0x0901_0000);

static KLOG: spin::Mutex<Vec<String>> = spin::Mutex::new(Vec::new());

/// Appends a line to the in-memory kernel log.
pub fn klog(msg: &str) {
    crate::sched::without_irq(|| klog_locked(msg))
}

fn klog_locked(msg: &str) {
    let mut l = KLOG.lock();
    if l.len() >= 200 {
        l.remove(0);
    }
    let t = crate::desktop::uptime_ms();
    l.push(alloc::format!("[{:>5}.{:03}] {msg}", t / 1000, t % 1000));
}

/// The time in ms since the Unix epoch at which the machine was switched on, as it follows from the
/// time that was last set; 0 = none was, and the real-time clock counts.
static BOOTED_AT_MS: AtomicU64 = AtomicU64::new(0);

/// Sets the time for process `pid`. The caller has checked that it is a plausible one. Every change is in
/// the kernel log, also a small one, so that many of them do not add up unseen; one of more than a second
/// is on the console too.
pub fn set_unix_time_ms(now: u64, pid: u32) {
    let old = unix_time_ms();
    BOOTED_AT_MS.store(now - crate::desktop::uptime_ms(), Ordering::Relaxed);
    let line = alloc::format!("clock: set from {} to {} by pid {pid}", Utc(old), Utc(now));
    klog(&line);
    if old.abs_diff(now) > 1000 {
        crate::println!("{line}");
    }
}

/// A time in ms since the Unix epoch, written as a date.
struct Utc(u64);
impl core::fmt::Display for Utc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let c = deskui::clock::Civil::from_unix(self.0 / 1000);
        write!(f, "{:04}-{:02}-{:02} ", c.year, c.month, c.day)?;
        write!(f, "{:02}:{:02}:{:02}", c.hour, c.minute, c.second)?;
        write!(f, ".{:03} UTC", self.0 % 1000)
    }
}

/// The time was set, so it does not come from the real-time clock.
pub fn time_was_set() -> bool {
    BOOTED_AT_MS.load(Ordering::Relaxed) != 0
}

/// Seconds since the Unix epoch.
pub fn unix_time() -> u64 {
    unix_time_ms() / 1000
}

fn unix_time_ms() -> u64 {
    match BOOTED_AT_MS.load(Ordering::Relaxed) {
        0 => rtc() * 1000,
        booted_at => booted_at + crate::desktop::uptime_ms(),
    }
}

fn rtc() -> u64 {
    // SAFETY: the RTC data register is a device MMIO word inside the kernel's mapped device region.
    let v = unsafe { core::ptr::read_volatile(RTC as *const u32) };
    v as u64
}

#[cfg(feature = "selftest")]
static LOGIN_TEST: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static LOGIN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "selftest")]
static PERSIST_CHECK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "selftest")]
static BLK_WRITE_TEST: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(feature = "selftest")]
/// `ferrite.blk-write-test=1` was given: the disk is scratch and the virtio-blk self-test may write to it.
pub fn blk_write_test() -> bool {
    BLK_WRITE_TEST.load(core::sync::atomic::Ordering::Relaxed)
}

#[cfg(feature = "selftest")]
/// `ferrite.persist-check=1` was given: this is the second boot of the persistence test.
pub fn persist_check() -> bool {
    PERSIST_CHECK.load(core::sync::atomic::Ordering::Relaxed)
}

#[cfg(feature = "selftest")]
/// `ferrite.login-test=1` was given: run the scripted login scenario (it needs console input).
pub fn login_test() -> bool {
    LOGIN_TEST.load(core::sync::atomic::Ordering::Relaxed)
}

#[cfg(feature = "selftest")]
static POWER_TEST: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

#[cfg(feature = "selftest")]
/// `ferrite.power-test=off|reset` was given: end the headless boot through the firmware.
pub fn power_test() -> Option<fdt::PowerTest> {
    match POWER_TEST.load(core::sync::atomic::Ordering::Relaxed) {
        1 => Some(fdt::PowerTest::Off),
        2 => Some(fdt::PowerTest::Reset),
        _ => None,
    }
}

/// What `ferrite.ntp` was given. It is read before there is a heap.
static NTP: spin::Mutex<([u8; fdt::MAX_NTP], usize)> = spin::Mutex::new(([0; fdt::MAX_NTP], 0));

/// Starts the program that sets the clock from a time server, unless `ferrite.ntp=off` was given.
#[cfg(not(feature = "selftest"))]
pub fn start_time_client() {
    let (name, len) = *NTP.lock();
    let server = core::str::from_utf8(&name[..len]).unwrap_or("");
    if server == "off" {
        crate::println!("clock: ferrite.ntp=off: no time server is asked");
        return;
    }
    let args = [server];
    let args = if len > 0 { &args[..] } else { &[] };
    crate::proc::spawn_program_args("timed", args).unwrap_or_else(|e| panic!("spawn timed: {e}"));
}

/// `ferrite.login=1` was given: start the interactive login on the console.
pub fn login() -> bool {
    LOGIN.load(core::sync::atomic::Ordering::Relaxed)
}

/// Reads the device tree the loader passed in x0 and checks it against the memory layout the kernel
/// was built for. QEMU passes the blob when the kernel is booted as an arm64 Image (see boot.rs); a
/// missing or different layout is a configuration error, so this panics instead of guessing.
pub fn probe_dtb(x0: usize) {
    // the blob sits in the RAM the boot code mapped, wherever the rest of the RAM ends
    let (ram_lo, ram_hi) = (mm::RAM_BASE, mm::RAM_BASE + mm::BOOT_RAM_SIZE);
    assert!(
        x0 != 0,
        "no device tree: x0 is 0 (boot the kernel image with QEMU -kernel; ELF boots pass no DTB)"
    );
    assert!(
        x0.is_multiple_of(8) && (ram_lo..ram_hi - 8).contains(&x0),
        "device tree pointer {x0:#x} is outside RAM"
    );
    // x0 is a physical address; the blob is read through the linear map.
    let blob_va = mm::phys_to_virt(x0);
    // SAFETY: x0 lies inside RAM that is mapped read/write; only the 8-byte header is read here.
    let head = unsafe { core::slice::from_raw_parts(blob_va as *const u8, 8) };
    assert!(
        head[..4] == [0xd0, 0x0d, 0xfe, 0xed],
        "device tree magic missing at {x0:#x}"
    );
    let total = u32::from_be_bytes([head[4], head[5], head[6], head[7]]) as usize;
    assert!(
        (64..=(1 << 20)).contains(&total) && x0 + total <= ram_hi,
        "device tree size {total} is implausible"
    );
    // SAFETY: range checked above to be inside mapped RAM.
    let blob = unsafe { core::slice::from_raw_parts(blob_va as *const u8, total) };
    let f = fdt::Fdt::parse(blob).expect("device tree is malformed");
    let bootargs = f.string("chosen", "bootargs").unwrap_or("");
    let opts = fdt::BootOptions::parse(bootargs)
        .unwrap_or_else(|e| panic!("bad boot argument in '{bootargs}': {e:?}"));
    LOGIN.store(opts.login, core::sync::atomic::Ordering::Relaxed);
    if let Some(server) = opts.ntp {
        let mut ntp = NTP.lock();
        ntp.0[..server.len()].copy_from_slice(server.as_bytes());
        ntp.1 = server.len();
    }
    #[cfg(feature = "selftest")]
    {
        LOGIN_TEST.store(opts.login_test, core::sync::atomic::Ordering::Relaxed);
        POWER_TEST.store(
            match opts.power_test {
                None => 0,
                Some(fdt::PowerTest::Off) => 1,
                Some(fdt::PowerTest::Reset) => 2,
            },
            core::sync::atomic::Ordering::Relaxed,
        );
        PERSIST_CHECK.store(opts.persist_check, core::sync::atomic::Ordering::Relaxed);
        BLK_WRITE_TEST.store(opts.blk_write_test, core::sync::atomic::Ordering::Relaxed);
    }
    crate::power::set_conduit(f.string("psci", "method"));
    let mut cpu_ids = [0u64; crate::cpu::MAX_CPUS];
    let (cpus, total) = match f.cpu_ids(&mut cpu_ids) {
        Ok(n) => (n, n),
        // more CPUs than the kernel has tables for: the first MAX_CPUS are used, and discover() says so
        Err(fdt::CpuListError::TooMany(n)) => (crate::cpu::MAX_CPUS, n),
        Err(e) => panic!("device tree CPU list is unusable: {e:?}"),
    };
    crate::cpu::discover(&cpu_ids[..cpus], total);
    let (base, size) = f.memory().expect("device tree has no memory node");
    crate::println!(
        "dtb: {} bytes at {:#x}, model '{}', {} cpu(s), memory {:?}",
        total,
        x0,
        f.string("", "model").unwrap_or("unknown"),
        f.cpu_count(),
        (base, size)
    );
    assert!(
        base as usize == mm::RAM_BASE && size as usize >= mm::BOOT_RAM_SIZE,
        "RAM layout {base:#x}+{size:#x} does not fit the kernel: it needs RAM from {:#x} and at least {} MiB (QEMU: -m 512M or more)",
        mm::RAM_BASE,
        mm::BOOT_RAM_SIZE >> 20
    );
    // whole 2 MiB blocks (what the map uses), and no more than the allocator has room for
    let usable = (size as usize & !((2 << 20) - 1)).min(mm::MAX_RAM_SIZE);
    if usable < size as usize {
        crate::println!(
            "mm: using {} MiB of the {} MiB of RAM (the kernel's limit, or a partial 2 MiB block)",
            usable >> 20,
            size >> 20
        );
    }
    mm::set_ram_size(usable);
}
