//! The disk policy and the tree on the disk, over an in-memory device.
use ffs::{BLOCK_SIZE, Block, BlockDevice, IoError};
use persist::{OpenError, Options, Origin, open};
use std::cell::RefCell;
use std::rc::Rc;
use vfs::{Errno, Vfs};

#[derive(Default)]
struct State {
    data: Vec<u8>,
    writes: u64,
    reads: u64,
    /// Writes numbered from this one on fail and change nothing (the machine lost power).
    cut_at: Option<u64>,
    /// This write reports success and never lands.
    lose: Option<u64>,
    log: Vec<u64>,
}

/// A disk the test keeps a handle on while a tree owns the device.
#[derive(Clone)]
struct Mem(Rc<RefCell<State>>);

impl Mem {
    fn new(blocks: usize) -> Mem {
        Mem(Rc::new(RefCell::new(State {
            data: vec![0; blocks * BLOCK_SIZE],
            ..State::default()
        })))
    }
    /// Another disk with the same contents and no faults.
    fn copy(&self) -> Mem {
        let m = Mem::new(0);
        m.0.borrow_mut().data = self.bytes();
        m
    }
    fn bytes(&self) -> Vec<u8> {
        self.0.borrow().data.clone()
    }
    fn writes(&self) -> u64 {
        self.0.borrow().writes
    }
    fn reads(&self) -> u64 {
        self.0.borrow().reads
    }
}

impl BlockDevice for Mem {
    fn block_count(&self) -> u64 {
        (self.0.borrow().data.len() / BLOCK_SIZE) as u64
    }
    fn read_block(&mut self, b: u64, buf: &mut Block) -> Result<(), IoError> {
        let mut s = self.0.borrow_mut();
        s.reads += 1;
        let o = b as usize * BLOCK_SIZE;
        buf.copy_from_slice(s.data.get(o..o + BLOCK_SIZE).ok_or(IoError::OutOfRange)?);
        Ok(())
    }
    fn write_block(&mut self, b: u64, buf: &Block) -> Result<(), IoError> {
        let mut s = self.0.borrow_mut();
        let n = s.writes;
        s.writes += 1;
        if s.cut_at.is_some_and(|c| n >= c) {
            return Err(IoError::Device);
        }
        s.log.push(b);
        if s.lose == Some(n) {
            return Ok(());
        }
        let o = b as usize * BLOCK_SIZE;
        s.data
            .get_mut(o..o + BLOCK_SIZE)
            .ok_or(IoError::OutOfRange)?
            .copy_from_slice(buf);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

fn mount(d: &Mem) -> Vfs {
    open(d.clone(), Options::default()).unwrap().vfs
}

fn blank(blocks: usize) -> Mem {
    let d = Mem::new(blocks);
    assert_eq!(
        open(d.clone(), Options::default()).unwrap().origin,
        Origin::Formatted
    );
    d
}

fn fill(v: &mut Vfs, n: u8) {
    v.now = 100 + u64::from(n);
    v.mkdir("/", "/etc", 0o755).unwrap();
    v.mkdir("/", "/home", 0o755).unwrap();
    v.write_file("/", "/etc/shadow", &[n; 300], false).unwrap();
    v.chmod("/", "/etc/shadow", 0o600).unwrap();
    v.chown("/", "/etc/shadow", Some(50), Some(50)).unwrap();
    v.symlink("/etc/shadow", "/", "/home/link").unwrap();
    v.write_file("/", "/home/big", &vec![n; 70_000], false)
        .unwrap();
}

/// Everything about the tree under `/`, contents included, or the first error met reading it.
fn describe(v: &Vfs) -> Result<Vec<String>, Errno> {
    let mut out = Vec::new();
    let mut stack = vec![String::from("/")];
    while let Some(path) = stack.pop() {
        let st = v.stat("/", &path, false)?;
        let ino = v.resolve("/", &path, false)?;
        let mut line = format!(
            "{path} {:o} {}:{} {} {}",
            st.mode, st.uid, st.gid, st.nlink, st.size
        );
        match st.kind {
            'd' => {
                for (name, _) in v.readdir(ino)? {
                    if name != "." && name != ".." {
                        stack.push(format!("{}/{name}", path.trim_end_matches('/')));
                    }
                }
            }
            'l' => line += &format!(" -> {}", v.readlink("/", &path)?),
            _ => line += &format!(" {:08x}", ffs::crc32c(&v.read_file("/", &path)?)),
        }
        out.push(line);
    }
    out.sort();
    Ok(out)
}

#[test]
fn blank_disk_is_formatted_then_remounted_with_the_data() {
    let d = blank(512);
    let mut v = mount(&d);
    fill(&mut v, 7);
    v.protect("/srv/keep").unwrap();
    v.link("/", "/home/big", "/home/again").unwrap();
    v.commit().unwrap();
    let want = describe(&v).unwrap();
    drop(v);
    let o = open(d.clone(), Options::default()).unwrap();
    assert_eq!(o.origin, Origin::Mounted);
    let mut v = o.vfs;
    assert_eq!(describe(&v).unwrap(), want);
    assert_eq!(v.now, 107);
    let st = v.stat("/", "/etc/shadow", true).unwrap();
    assert_eq!((st.mode, st.uid, st.gid, st.size), (0o600, 50, 50, 300));
    v.mkdir_p("/", "/srv/keep", 0o755).unwrap();
    assert_eq!(
        v.rmdir("/", "/srv/keep"),
        Err(Errno::Perm),
        "the protected list was kept"
    );
}

#[test]
fn a_disk_with_data_but_empty_superblocks_is_not_formatted() {
    let d = Mem::new(64);
    d.0.borrow_mut().data[17 * BLOCK_SIZE + 5] = 1;
    let before = d.bytes();
    let e = open(d.clone(), Options::default()).err().unwrap();
    assert_eq!(e, OpenError::NotBlank { block: 17 });
    assert_eq!(d.bytes(), before);
}

#[test]
fn a_disk_that_fails_verification_is_refused_and_left_alone() {
    let d = Mem::new(64);
    d.0.borrow_mut().data[..16].copy_from_slice(b"not a filesystem");
    let before = d.bytes();
    assert_eq!(
        open(d.clone(), Options::default()).err(),
        Some(OpenError::Unrecognised)
    );
    assert_eq!(d.bytes(), before, "a refused disk must not be written");
}

#[test]
fn a_disk_in_the_old_format_is_refused_and_left_alone() {
    let d = Mem::new(256);
    d.0.borrow_mut().data[..BLOCK_SIZE]
        .copy_from_slice(include_bytes!("../../ffs/tests/fixtures/v1-superblock.bin"));
    let before = d.bytes();
    let e = open(d.clone(), Options::default()).err().unwrap();
    assert_eq!(e, OpenError::Version1);
    assert!(e.to_string().contains("old format"));
    assert_eq!((d.bytes(), d.writes()), (before, 0));
}

#[test]
fn a_flipped_bit_anywhere_is_never_silently_accepted() {
    let d = blank(128);
    let mut v = mount(&d);
    fill(&mut v, 3);
    v.commit().unwrap();
    let want = describe(&v).unwrap();
    drop(v);
    // the older superblock describes the freshly formatted volume
    let older = describe(&mount(&blank(128))).unwrap();
    let (mut refused, mut harmless) = (0, 0);
    for blk in 0..128usize {
        for off in [0usize, 100, 4095] {
            let dev = d.copy();
            dev.0.borrow_mut().data[blk * BLOCK_SIZE + off] ^= 0x10;
            let before = dev.bytes();
            match open(dev.clone(), Options::default()) {
                Ok(o) => match describe(&o.vfs) {
                    Ok(got) => {
                        // a damaged newest superblock leaves the commit before it, whole
                        assert!(
                            got == want || (blk < 2 && got == older),
                            "block {blk} offset {off}"
                        );
                        harmless += 1;
                    }
                    Err(e) => {
                        assert_eq!(e, Errno::Io, "block {blk} offset {off}");
                        refused += 1;
                    }
                },
                Err(_) => refused += 1,
            }
            assert_eq!(dev.bytes(), before, "opening and reading wrote to the disk");
        }
    }
    assert!(
        refused > 5 && harmless > 5,
        "refused {refused} harmless {harmless}"
    );
}

#[test]
fn power_cut_at_every_write_leaves_the_old_or_the_new_tree() {
    let d = blank(512);
    let mut v = mount(&d);
    fill(&mut v, 1);
    v.commit().unwrap();
    let old = describe(&v).unwrap();
    drop(v);
    // one transaction that touches contents, names in two directories and several inodes
    let change = |v: &mut Vfs| {
        v.now = 200;
        v.write_file("/", "/home/big", &vec![9; 33_000], false)
            .unwrap();
        v.rename("/", "/home/big", "/etc/moved").unwrap();
        v.mkdir("/", "/etc/sub", 0o700).unwrap();
        v.write_file("/", "/etc/sub/new", b"fresh", false).unwrap();
        v.unlink("/", "/home/link").unwrap();
    };
    let done = d.copy();
    let mut v = mount(&done);
    change(&mut v);
    v.commit().unwrap();
    let new = describe(&v).unwrap();
    drop(v);
    assert_eq!(describe(&mount(&done)).unwrap(), new);
    let mut cuts = 0;
    for cut in 0.. {
        let dev = d.copy();
        dev.0.borrow_mut().cut_at = Some(cut);
        let mut v = mount(&dev);
        change(&mut v);
        let finished = v.commit().is_ok();
        drop(v);
        let after = dev.copy();
        let o = open(after, Options::default())
            .expect("a power cut must never make the disk unmountable");
        let got = describe(&o.vfs).unwrap();
        assert!(
            got == old || got == new,
            "cut at write {cut}: neither old nor new"
        );
        if finished {
            assert_eq!(got, new);
            break;
        }
        cuts += 1;
        assert!(cut < 500);
    }
    assert!(cuts > 8, "only {cuts} cut points exercised");
}

#[test]
fn a_commit_without_changes_does_not_touch_the_disk() {
    let d = blank(256);
    let mut v = mount(&d);
    v.mkdir("/", "/etc", 0o755).unwrap();
    v.write_file("/", "/etc/shadow", b"secret", false).unwrap();
    v.chmod("/", "/etc/shadow", 0o600).unwrap();
    v.commit().unwrap();
    let writes = d.writes();
    v.commit().unwrap();
    assert_eq!(d.writes(), writes);
    // everything a user without rights can ask for is refused and leaves nothing to save
    v.cred = Some(perm::Cred::new(1000, 100, &[]).unwrap());
    assert!(v.write_file("/", "/etc/shadow", b"x", false).is_err());
    assert!(v.write_file("/", "/etc/new", b"x", false).is_err());
    assert!(v.truncate("/", "/etc/shadow", 0).is_err());
    assert!(v.touch("/", "/etc/shadow").is_err());
    assert!(v.mkdir("/", "/etc/d", 0o755).is_err());
    assert!(v.symlink("/x", "/", "/etc/l").is_err());
    assert!(v.link("/", "/etc/shadow", "/etc/l").is_err());
    assert!(v.unlink("/", "/etc/shadow").is_err());
    assert!(v.rename("/", "/etc/shadow", "/etc/s").is_err());
    assert!(v.chmod("/", "/etc/shadow", 0o666).is_err());
    assert!(v.chown("/", "/etc/shadow", Some(1000), None).is_err());
    v.commit().unwrap();
    assert_eq!(d.writes(), writes);
    drop(v);
    // a tree that was just loaded is already saved
    let mut v = mount(&d);
    v.commit().unwrap();
    assert_eq!(d.writes(), writes);
    v.chmod("/", "/etc/shadow", 0o640).unwrap();
    v.commit().unwrap();
    assert!(d.writes() > writes);
}

#[test]
fn one_small_write_in_a_large_tree_is_a_small_commit() {
    let d = blank(8192);
    let mut v = mount(&d);
    v.mkdir("/", "/data", 0o755).unwrap();
    for i in 0..600 {
        v.write_file("/", &format!("/data/file-{i}"), &vec![i as u8; 9000], false)
            .unwrap();
        if i % 20 == 19 {
            v.commit().unwrap();
        }
    }
    v.commit().unwrap();
    while v.idle() {}
    let ino = v.resolve("/", "/data/file-300", true).unwrap();
    let before = d.writes();
    v.write_at(ino, 5000, b"one small write").unwrap();
    v.commit().unwrap();
    // data block, its indirect block, the inode's table block, the table's indirect block and
    // the superblock: of a tree that is over 5 MB
    assert_eq!(d.writes() - before, 5);
    let before = d.writes();
    v.create_file("/", "/data/one-more", 0o644).unwrap();
    v.commit().unwrap();
    assert!(
        d.writes() - before <= 8,
        "{} writes for one new name",
        d.writes() - before
    );
}

#[test]
fn a_tree_larger_than_any_single_allocation_of_the_old_format() {
    // the old format kept the whole tree in one file of at most 4 MiB
    let d = blank(8192);
    let mut v = mount(&d);
    let ino = v.create_file("/", "/large", 0o644).unwrap();
    let chunk = vec![0xab; 64 << 10];
    for i in 0..200usize {
        v.write_at(ino, i * chunk.len(), &chunk).unwrap();
        v.commit().unwrap();
        v.idle();
    }
    drop(v);
    let v = mount(&d);
    let data = v.read_file("/", "/large").unwrap();
    assert_eq!(data.len(), 200 * (64 << 10));
    assert!(data.iter().all(|&b| b == 0xab));
}

#[test]
fn a_second_read_of_a_file_does_not_touch_the_disk() {
    let d = blank(512);
    let mut v = mount(&d);
    v.write_file("/", "/f", &vec![5; 150_000], false).unwrap();
    v.commit().unwrap();
    drop(v);
    let v = mount(&d); // nothing of the file is in memory
    let (reads, cold) = (d.reads(), v.fs_stats().unwrap());
    assert_eq!(v.read_file("/", "/f").unwrap(), vec![5; 150_000]);
    let first = v.fs_stats().unwrap();
    assert!(first.device_reads - cold.device_reads >= 37);
    assert_eq!(first.device_reads - cold.device_reads, d.reads() - reads);
    let reads = d.reads();
    assert_eq!(v.read_file("/", "/f").unwrap(), vec![5; 150_000]);
    let second = v.fs_stats().unwrap();
    assert_eq!(d.reads(), reads, "the second read touched the disk");
    assert_eq!(second.device_reads, first.device_reads);
    assert!(second.cache_hits >= first.cache_hits + 37);
}

#[test]
fn a_dropped_write_is_reported_instead_of_old_data_being_returned() {
    let d = blank(256);
    let mut v = mount(&d);
    v.write_file("/", "/f", &vec![1; 40_000], false).unwrap();
    v.commit().unwrap();
    // the same file rewritten a few times, so free blocks hold plausible older versions
    for n in 2..8 {
        v.write_file("/", "/f", &vec![n; 40_000], false).unwrap();
        v.commit().unwrap();
        while v.idle() {}
    }
    drop(v);
    let old = describe(&mount(&d)).unwrap();
    let change = |dev: &Mem| {
        let mut v = mount(dev);
        v.write_file("/", "/f", &vec![99; 40_000], false).unwrap();
        v.commit()
    };
    let clean = d.copy();
    change(&clean).unwrap();
    let writes = clean.writes();
    let new = describe(&mount(&clean)).unwrap();
    assert_ne!(old, new);
    let mut reported = 0;
    for lost in 0..writes {
        let target = clean.0.borrow().log[lost as usize];
        let dev = d.copy();
        dev.0.borrow_mut().lose = Some(lost);
        // of these only a lost superblock is noticed at once
        assert_eq!(change(&dev).is_err(), target < 2, "write {lost}");
        let outcome = open(dev.copy(), Options::default());
        match outcome.map(|o| describe(&o.vfs)) {
            Err(OpenError::Fs(ffs::Error::Checksum { block })) => {
                assert_eq!(u64::from(block), target);
                reported += 1;
            }
            Ok(Err(Errno::Io)) => reported += 1,
            Ok(Ok(got)) if target < 2 => {
                assert_eq!(got, old, "a lost superblock is the old commit")
            }
            other => panic!("write {lost} to block {target}: {other:?}"),
        }
    }
    assert_eq!(reported, writes - 1);
}

#[test]
fn quota_accounting_is_the_same_after_a_reload() {
    let d = blank(512);
    let mut v = mount(&d);
    v.mkdir_p("/", "/home/alice/deep", 0o755).unwrap();
    v.chown("/", "/home/alice", Some(1000), Some(100)).unwrap();
    v.cred = Some(perm::Cred::new(1000, 100, &[]).unwrap());
    v.write_file("/", "/home/alice/a", &[1; 500], false)
        .unwrap();
    v.cred = None;
    v.link("/", "/home/alice/a", "/home/alice/deep/another-name")
        .unwrap();
    v.symlink("/home/alice/a", "/", "/home/alice/l").unwrap();
    v.create_file("/", "/home/alice/empty", 0o644).unwrap();
    v.create_file("/", "/home/alice/gone", 0o644).unwrap();
    v.unlink("/", "/home/alice/gone").unwrap();
    v.rename("/", "/home/alice/empty", "/home/alice/a-much-longer-name")
        .unwrap();
    v.commit().unwrap();
    let want = (v.used_bytes(), v.owner_usage(1000));
    drop(v);
    let v = mount(&d);
    assert_eq!((v.used_bytes(), v.owner_usage(1000)), want);
}

#[test]
fn a_tree_over_the_capacity_still_mounts_and_can_be_emptied() {
    let d = blank(512);
    let mut v = mount(&d);
    v.write_file("/", "/f", &vec![1; 100_000], false).unwrap();
    v.commit().unwrap();
    drop(v);
    let opts = Options {
        capacity: Some((10_000, 10_000)),
        ..Options::default()
    };
    let mut v = open(d.clone(), opts).unwrap().vfs;
    assert_eq!(v.write_file("/", "/g", &[1], false), Err(Errno::NoSpace));
    v.unlink("/", "/f").unwrap();
    v.commit().unwrap();
    v.write_file("/", "/g", &[1], false).unwrap();
}

#[test]
fn a_full_volume_says_no_space_and_every_accepted_change_commits() {
    let d = blank(512);
    let opts = Options {
        capacity: Some((usize::MAX / 4, 8 << 20)),
        ..Options::default()
    };
    let mut v = open(d.clone(), opts).unwrap().vfs;
    let ino = v.create_file("/", "/hog", 0o644).unwrap();
    let mut at = 0;
    loop {
        match v.write_at(ino, at, &[3; 16384]) {
            Ok(n) => at += n,
            Err(Errno::NoSpace) => break,
            Err(e) => panic!("{e:?}"),
        }
        v.commit().expect("a write that was accepted commits");
        v.idle();
    }
    assert!(at > 1 << 20);
    // names, until those are refused too
    let mut i = 0;
    loop {
        match v.create_file("/", &format!("/name-{i}"), 0o644) {
            Ok(_) => v.commit().expect("a name that was accepted commits"),
            Err(Errno::NoSpace) => break,
            Err(e) => panic!("{e:?}"),
        }
        i += 1;
        if i > 20_000 {
            break;
        }
    }
    v.unlink("/", "/hog").expect("a full disk can be emptied");
    v.commit().unwrap();
    v.write_file("/", "/after", &[4; 200_000], false).unwrap();
    v.commit().unwrap();
    drop(v);
    assert_eq!(
        mount(&d).read_file("/", "/after").unwrap(),
        vec![4; 200_000]
    );
}

#[test]
fn unlinked_while_open_at_a_power_cut_is_gone_after_it() {
    let d = blank(512);
    let mut v = mount(&d);
    while v.idle() {}
    v.write_file("/", "/tmp-file", &vec![1; 300_000], false)
        .unwrap();
    v.commit().unwrap();
    let ino = v.resolve("/", "/tmp-file", true).unwrap();
    v.pin(ino).unwrap();
    v.unlink("/", "/tmp-file").unwrap();
    v.commit().unwrap();
    let mut buf = [0u8; 10];
    assert_eq!(v.read_at(ino, 1000, &mut buf), Ok(10));
    let held = v.fs_stats().unwrap().free_blocks;
    drop(v);
    let v = mount(&d);
    assert_eq!(v.resolve("/", "/tmp-file", true), Err(Errno::NoEnt));
    assert!(v.fs_stats().unwrap().free_blocks >= held + 70);
}

#[test]
fn a_first_format_cut_at_any_write_is_finished_by_the_next_boot() {
    for cut in 0..3 {
        let d = Mem::new(256);
        d.0.borrow_mut().cut_at = Some(cut);
        assert!(open(d.clone(), Options::default()).is_err());
        let again = d.copy();
        let o = open(again, Options::default()).unwrap();
        assert!(o.vfs.fs_stats().unwrap().generation == 1);
    }
}

#[test]
fn a_formatting_marker_with_data_behind_it_is_not_formatted() {
    let d = Mem::new(256);
    d.0.borrow_mut().cut_at = Some(1);
    assert!(open(d.clone(), Options::default()).is_err());
    let dev = d.copy();
    dev.0.borrow_mut().data[200 * BLOCK_SIZE] = 1;
    let before = dev.bytes();
    assert_eq!(
        open(dev.clone(), Options::default()).err(),
        Some(OpenError::Unrecognised)
    );
    assert_eq!(dev.bytes(), before);
}

/// A device that fails the test if anything is written to it or flushed.
struct Untouchable(Mem);

impl BlockDevice for Untouchable {
    fn block_count(&self) -> u64 {
        self.0.block_count()
    }
    fn read_block(&mut self, block: u64, buf: &mut Block) -> Result<(), IoError> {
        self.0.read_block(block, buf)
    }
    fn write_block(&mut self, block: u64, _: &Block) -> Result<(), IoError> {
        panic!("block {block} of a read-only disk was written");
    }
    fn flush(&mut self) -> Result<(), IoError> {
        panic!("a read-only disk was flushed");
    }
}

fn read_only() -> Options {
    Options {
        read_only: true,
        ..Options::default()
    }
}

#[test]
fn a_read_only_disk_serves_reads_refuses_every_change_and_is_never_written() {
    let d = blank(512);
    let mut v = mount(&d);
    fill(&mut v, 4);
    v.commit().unwrap();
    let want = describe(&v).unwrap();
    drop(v);
    let mut v = open(Untouchable(d.clone()), read_only()).unwrap().vfs;
    assert!(v.read_only());
    assert_eq!(describe(&v).unwrap(), want);
    let ro = Errno::ReadOnly;
    let ino = v.resolve("/", "/home/big", true).unwrap();
    assert_eq!(v.write_file("/", "/home/new", b"x", false), Err(ro));
    assert_eq!(v.write_file("/", "/home/big", b"x", false), Err(ro));
    assert_eq!(v.write_file("/", "/home/big", b"x", true), Err(ro));
    assert_eq!(v.write_at(ino, 0, b"x"), Err(ro));
    assert_eq!(v.truncate("/", "/home/big", 0), Err(ro));
    assert_eq!(v.set_len(ino, 1), Err(ro));
    assert_eq!(v.replace_contents(ino, b"x"), Err(ro));
    assert_eq!(v.touch("/", "/home/big"), Err(ro));
    assert_eq!(v.mkdir("/", "/newdir", 0o755), Err(ro));
    assert_eq!(v.mkdir("/", "/home", 0o755), Err(Errno::Exist));
    assert_eq!(v.symlink("/x", "/", "/home/l2"), Err(ro));
    assert_eq!(v.link("/", "/home/big", "/home/l3"), Err(ro));
    assert_eq!(v.unlink("/", "/home/big"), Err(ro));
    assert_eq!(v.rename("/", "/home/big", "/home/other"), Err(ro));
    assert_eq!(v.chmod("/", "/home/big", 0o600), Err(ro));
    assert_eq!(v.chown("/", "/home/big", Some(1), None), Err(ro));
    assert_eq!(v.protect("/srv"), Err(ro));
    v.commit().unwrap();
    assert!(!v.idle());
    assert_eq!(describe(&v).unwrap(), want);
}

#[test]
fn a_blank_read_only_disk_is_unusable() {
    let d = Mem::new(256);
    assert_eq!(
        open(Untouchable(d), read_only()).err(),
        Some(OpenError::NothingToRead)
    );
}

#[test]
fn a_half_formatted_read_only_disk_is_unusable() {
    let d = Mem::new(256);
    d.0.borrow_mut().cut_at = Some(1);
    assert!(open(d.clone(), Options::default()).is_err());
    assert_eq!(
        open(Untouchable(d.copy()), read_only()).err(),
        Some(OpenError::NothingToRead)
    );
}

/// The same requests against a tree in memory and one on a disk, each change committed and the
/// disk mounted again now and then: both trees always hold the same.
#[test]
fn a_tree_on_a_disk_behaves_like_one_in_memory() {
    let opts = Options {
        capacity: Some((1 << 20, 1 << 20)),
        charge_unit: 1,
        ..Options::default()
    };
    let d = blank(4096);
    let mut disk = open(d.clone(), opts).unwrap().vfs;
    let mut mem = Vfs::new();
    mem.capacity = 1 << 20;
    mem.metadata_capacity = 1 << 20;
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut below = |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    let paths = [
        "/a",
        "/b",
        "/c",
        "/d",
        "/a/x",
        "/a/y",
        "/b/x",
        "/b/z",
        "/a/x/deep",
        "/c/q",
    ];
    for step in 0..3000u64 {
        let p = paths[below(paths.len() as u64) as usize];
        let q = paths[below(paths.len() as u64) as usize];
        let data = vec![step as u8; below(20_000) as usize];
        let at = below(30_000) as usize;
        let which = below(11);
        let run = |v: &mut Vfs| -> String {
            v.now = step;
            match which {
                0 => format!("{:?}", v.mkdir("/", p, 0o755)),
                1 | 2 => format!("{:?}", v.write_file("/", p, &data, false)),
                3 => format!("{:?}", v.write_file("/", p, &data[..data.len() / 3], true)),
                4 => format!(
                    "{:?}",
                    v.resolve("/", p, true)
                        .and_then(|i| v.write_at(i, at, &data))
                ),
                5 => format!("{:?}", v.truncate("/", p, at)),
                6 => format!("{:?}", v.unlink("/", p)),
                7 => format!("{:?}", v.rmdir("/", p)),
                8 => format!("{:?}", v.rename("/", p, q)),
                9 => format!("{:?}", v.link("/", p, q)),
                _ => format!("{:?}", v.symlink(p, "/", q)),
            }
        };
        let (a, b) = (run(&mut mem), run(&mut disk));
        // which inode number a new node gets is the tree's own business
        if which != 0 {
            assert_eq!(a, b, "step {step}");
        }
        // the running books of both trees, before anything is recounted
        assert_eq!(disk.used_bytes(), mem.used_bytes(), "at step {step}");
        assert_eq!(disk.owner_usage(0), mem.owner_usage(0), "at step {step}");
        disk.commit().unwrap();
        disk.idle();
        if step % 97 == 96 {
            drop(disk);
            disk = open(d.clone(), opts).unwrap().vfs;
            assert_eq!(describe(&disk), describe(&mem), "after step {step}");
            assert_eq!(disk.used_bytes(), mem.used_bytes(), "after step {step}");
            assert_eq!(disk.owner_usage(0), mem.owner_usage(0), "after step {step}");
        }
    }
}

/// The sizes of the streams that are read into memory come from the disk: found by fuzzing.
#[test]
fn a_superblock_claiming_gigabytes_of_metadata_is_refused_before_anything_is_allocated() {
    let disk = Mem::new(256);
    drop(open(disk.clone(), Options::default()).unwrap());
    // the size fields of the inode table (48) and of the metadata stream (64)
    for (at, size) in [(64, 0x7b00_0000u64), (48, 0x0300_0000)] {
        let bad = disk.copy();
        {
            let mut s = bad.0.borrow_mut();
            for slot in s.data[..2 * BLOCK_SIZE].chunks_exact_mut(BLOCK_SIZE) {
                if !slot.starts_with(b"FERRITE2") || slot[12..16] != [0; 4] {
                    continue;
                }
                slot[at..at + 8].copy_from_slice(&size.to_le_bytes());
                let crc = ffs::crc32c(&slot[..508]);
                slot[508..512].copy_from_slice(&crc.to_le_bytes());
            }
        }
        let e = open(bad, Options::default()).err().expect("it mounted");
        assert!(!format!("{e}").contains("memory"), "{e}");
    }
}

/// Setting a time changes nothing but the inode, and a link nothing but names: neither may get as
/// far as a commit on a disk that cannot take one.
#[test]
fn touch_symlink_and_link_are_refused_on_a_read_only_disk() {
    let d = blank(256);
    let mut v = mount(&d);
    v.write_file("/", "/f", b"kept", false).unwrap();
    v.commit().unwrap();
    drop(v);
    let before = d.bytes();
    let options = Options {
        read_only: true,
        ..Options::default()
    };
    let mut v = open(d.clone(), options).unwrap().vfs;
    let ino = v.resolve("/", "/f", true).unwrap();
    v.now = 12345;
    assert_eq!(v.touch_ino(ino), Err(Errno::ReadOnly));
    assert_eq!(v.touch("/", "/f"), Err(Errno::ReadOnly));
    assert_eq!(v.symlink("f", "/", "/s"), Err(Errno::ReadOnly));
    assert_eq!(v.link("/", "/f", "/h"), Err(Errno::ReadOnly));
    v.commit().unwrap();
    assert_eq!(d.bytes(), before);
}
