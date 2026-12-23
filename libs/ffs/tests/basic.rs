//! Contents, sizes, space accounting, the page cache and read-only mounts.
mod common;
use common::*;
use ffs::{BLOCK_SIZE, BlockDevice, Error, IoError, Kind, Volume};

const BS: u64 = BLOCK_SIZE as u64;

fn drain<D: BlockDevice>(v: &mut Volume<D>) {
    while v.idle() {}
}

#[test]
fn files_roundtrip_including_indirect_blocks_and_holes() {
    let mut v = mount(fresh(2048));
    for (ino, len) in [
        (1, 0),
        (2, 1),
        (3, 4095),
        (4, 4096),
        (5, 4097),
        (6, 300_000),
    ] {
        create(&mut v, ino);
        v.write(ino, 0, &pat(ino as u8, len)).unwrap();
    }
    create(&mut v, 7);
    let far = 512 * 512 * BS + 17; // needs three levels
    v.write(7, far, b"far away").unwrap();
    v.commit(1).unwrap();
    let mut v = mount(v.into_device());
    for (ino, len) in [
        (1, 0),
        (2, 1),
        (3, 4095),
        (4, 4096),
        (5, 4097),
        (6, 300_000),
    ] {
        assert_eq!(read_all(&mut v, ino).unwrap(), pat(ino as u8, len));
    }
    assert_eq!(v.size(7).unwrap(), far + 8);
    let mut buf = [1u8; 30];
    v.read(7, far - 22, &mut buf).unwrap();
    assert_eq!(&buf[..22], &[0; 22]);
    assert_eq!(&buf[22..], b"far away");
    let mut hole = vec![9u8; 100_000];
    v.read(7, 12345, &mut hole).unwrap();
    assert!(hole.iter().all(|&b| b == 0));
}

#[test]
fn random_operations_match_a_model_across_commits_and_remounts() {
    let mut v = mount(fresh(8192));
    let mut model: Vec<Vec<u8>> = vec![Vec::new(); 4];
    for i in 0..4 {
        create(&mut v, i + 1);
    }
    let mut r = Rng(0x5eed);
    for step in 0..2500 {
        let f = r.below(4) as usize;
        let ino = f as u32 + 1;
        let m = &mut model[f];
        match r.below(10) {
            0..=5 => {
                let at = r.below(3_000_000) as usize;
                let most = if r.below(4) == 0 { 90_000 } else { 9000 };
                let len = r.below(most) as usize;
                let data = pat(step as u8, len);
                v.write(ino, at as u64, &data).unwrap();
                if m.len() < at + len {
                    m.resize(at + len, 0);
                }
                m[at..at + len].copy_from_slice(&data);
            }
            6 => {
                let len = r.below(3_200_000) as usize;
                v.set_len(ino, len as u64).unwrap();
                m.resize(len, 0);
            }
            7 => {
                let data = pat(step as u8, r.below(20_000) as usize);
                v.replace(ino, &data).unwrap();
                *m = data;
            }
            8 => {
                if !m.is_empty() {
                    let at = r.below(m.len() as u64) as usize;
                    let len = (r.below(70_000) as usize).min(m.len() - at);
                    let mut got = vec![0; len];
                    v.read(ino, at as u64, &mut got).unwrap();
                    assert!(got == m[at..at + len], "step {step}");
                }
            }
            _ => {
                v.commit(step).unwrap();
                v.idle();
                if r.below(3) == 0 {
                    drain(&mut v);
                    let free = v.free_blocks();
                    v = mount(v.into_device());
                    assert_eq!(v.free_blocks(), free, "the running map and a mount agree");
                }
            }
        }
    }
    v.commit(9999).unwrap();
    let mut v = mount(v.into_device());
    for (f, m) in model.iter().enumerate() {
        assert!(read_all(&mut v, f as u32 + 1).unwrap() == *m, "file {f}");
    }
}

#[test]
fn shrinking_zeroes_the_tail_and_frees_the_blocks() {
    let mut v = mount(fresh(2048));
    create(&mut v, 1);
    v.commit(1).unwrap();
    let empty = v.free_blocks();
    v.write(1, 0, &pat(1, 700 * 4096)).unwrap();
    v.commit(2).unwrap();
    drain(&mut v);
    assert!(v.free_blocks() <= empty - 700);
    v.set_len(1, 100).unwrap();
    v.commit(3).unwrap();
    drain(&mut v);
    assert_eq!(v.free_blocks(), empty - 1);
    v.set_len(1, 5000).unwrap();
    let data = read_all(&mut v, 1).unwrap();
    assert_eq!(&data[..100], &pat(1, 100)[..]);
    assert!(data[100..].iter().all(|&b| b == 0));
    v.set_len(1, 0).unwrap();
    v.commit(4).unwrap();
    drain(&mut v);
    assert_eq!(v.free_blocks(), empty);
}

#[test]
fn partial_overwrite_keeps_the_neighbours() {
    let mut v = mount(fresh(512));
    create(&mut v, 1);
    let mut want = pat(4, 20_000);
    v.write(1, 0, &want).unwrap();
    v.commit(1).unwrap();
    v.write(1, 5000, &[0xee; 6000]).unwrap();
    want[5000..11000].fill(0xee);
    v.commit(2).unwrap();
    assert_eq!(read_all(&mut mount(v.into_device()), 1).unwrap(), want);
}

#[test]
fn committed_blocks_are_never_written_again_before_the_next_commit() {
    let mut v = mount(fresh(2048));
    create(&mut v, 1);
    v.write(1, 0, &pat(1, 900_000)).unwrap();
    v.commit(1).unwrap();
    drain(&mut v);
    let before = v.into_device();
    let mut v = mount(before.clone());
    v.device_mut().reset_counters();
    // far more than is held in memory, so blocks are spilled before the commit
    v.write(1, 100, &pat(2, 1_500_000)).unwrap();
    assert!(!v.device_mut().log.is_empty(), "nothing was spilled");
    // without a commit, a power cut that keeps every write leaves the old contents
    let cut = v.device_mut().power_loss(PowerLoss::KeepAll);
    assert_eq!(read_all(&mut mount(cut), 1).unwrap(), pat(1, 900_000));
}

#[test]
fn the_cost_of_a_commit_follows_the_size_of_the_change() {
    let mut v = mount(fresh(16384));
    for ino in 1..=300 {
        create(&mut v, ino);
        v.write(ino, 0, &pat(ino as u8, 100_000)).unwrap();
        v.commit(u64::from(ino)).unwrap();
        v.idle();
    }
    drain(&mut v);
    v.device_mut().reset_counters();
    v.write(150, 50_000, b"one small write").unwrap();
    v.commit(1000).unwrap();
    // the data block, its indirect block, the inode table block, the table's indirect block and
    // the superblock
    assert_eq!(v.device_mut().writes, 5);
    assert_eq!(v.device_mut().flushes, 2);
}

#[test]
fn a_commit_with_nothing_to_say_touches_nothing() {
    let mut v = mount(fresh(64));
    v.commit(5).unwrap();
    assert_eq!((v.device_mut().writes, v.device_mut().flushes), (0, 0));
    assert_eq!(v.generation(), 1);
}

#[test]
fn a_second_read_comes_from_the_page_cache() {
    let mut v = mount(fresh(512));
    create(&mut v, 1);
    v.write(1, 0, &pat(3, 120_000)).unwrap();
    v.commit(1).unwrap();
    let mut v = mount(v.into_device()); // a cold cache
    v.device_mut().reset_counters();
    assert_eq!(read_all(&mut v, 1).unwrap(), pat(3, 120_000));
    let first = v.stats();
    assert!(v.device_mut().reads >= 30);
    assert!(first.device_reads >= 30);
    v.device_mut().reset_counters();
    assert_eq!(read_all(&mut v, 1).unwrap(), pat(3, 120_000));
    let second = v.stats();
    assert_eq!(v.device_mut().reads, 0, "the second read touched the disk");
    assert_eq!(second.device_reads, first.device_reads);
    assert!(second.cache_hits >= first.cache_hits + 30);
}

#[test]
fn a_cached_block_is_not_returned_for_what_its_number_is_reused_for() {
    let mut v = mount(fresh(64));
    for round in 0..200u32 {
        create(&mut v, 1);
        v.replace(1, &pat(round as u8, 3 * 4096)).unwrap();
        v.commit(u64::from(round)).unwrap();
        drain(&mut v);
        assert_eq!(read_all(&mut v, 1).unwrap(), pat(round as u8, 3 * 4096));
    }
}

#[test]
fn transfer_moves_contents_without_touching_a_block() {
    let mut v = mount(fresh(4096));
    create(&mut v, 1);
    create(&mut v, 2);
    v.write(1, 0, &pat(1, 3_000_000)).unwrap();
    v.write(2, 0, &pat(2, 40_000)).unwrap();
    v.commit(1).unwrap();
    let mut v = mount(v.into_device());
    v.device_mut().reset_counters();
    v.transfer(1, 2).unwrap();
    assert_eq!((v.device_mut().reads, v.device_mut().writes), (0, 0));
    v.commit(2).unwrap();
    let mut v = mount(v.into_device());
    assert_eq!(read_all(&mut v, 2).unwrap(), pat(1, 3_000_000));
    assert_eq!(v.size(1).unwrap(), 0);
}

#[test]
fn removing_a_large_file_is_put_off_and_done_in_steps() {
    let mut v = mount(fresh(16384));
    create(&mut v, 1);
    v.commit(1).unwrap();
    let empty = v.free_blocks();
    let chunk = pat(1, 1 << 20);
    for i in 0..40 {
        v.write(1, i << 20, &chunk).unwrap();
        v.commit(2 + i).unwrap();
        v.idle();
    }
    drain(&mut v);
    v.device_mut().reset_counters();
    v.remove(1).unwrap();
    v.commit(100).unwrap();
    // one read: the commit looks at the superblock it wrote
    assert_eq!(v.device_mut().reads, 1, "the remove itself walked the file");
    assert!(v.device_mut().writes < 8);
    assert!(v.idle() || v.free_blocks() > empty - 100);
    drain(&mut v);
    assert!(v.free_blocks() >= empty);
}

#[test]
fn a_full_disk_refuses_cleanly_and_deleting_still_works() {
    let mut v = mount(fresh(512));
    create(&mut v, 1);
    create(&mut v, 2);
    v.write(2, 0, &pat(2, 5000)).unwrap();
    v.commit(1).unwrap();
    let mut len = 0u64;
    loop {
        match v.write(1, len, &pat(1, 16384)) {
            Ok(()) => {
                len += 16384;
                v.commit(2)
                    .expect("a write that was accepted can be committed");
                v.idle();
            }
            Err(Error::NoSpace) => break,
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!(len > 300 * 4096);
    assert_eq!(v.size(1).unwrap(), len);
    assert_eq!(read_all(&mut v, 2).unwrap(), pat(2, 5000));
    assert_eq!(
        v.reserve_node().is_ok(),
        v.free_blocks() >= v.reserved_blocks() + 12
    );
    v.remove(1).unwrap();
    v.commit(3).unwrap();
    // the space comes back to the next writer that needs it, without anyone calling idle
    create(&mut v, 1);
    v.write(1, 0, &pat(3, 250 * 4096)).unwrap();
    v.commit(4).unwrap();
    assert_eq!(
        read_all(&mut mount(v.into_device()), 1).unwrap(),
        pat(3, 250 * 4096)
    );
}

#[test]
fn a_file_with_no_links_is_reclaimed_at_mount() {
    let mut v = mount(fresh(512));
    create(&mut v, 1);
    v.commit(1).unwrap();
    let empty = v.free_blocks();
    v.write(1, 0, &pat(1, 200_000)).unwrap();
    v.set_inode(1, Kind::File, 0o644, 0, 0, 0, 0, 0).unwrap();
    v.commit(2).unwrap();
    let v = mount(v.into_device());
    assert_eq!(v.inodes()[1].kind, None);
    assert_eq!(v.free_blocks(), empty);
}

#[test]
fn geometry_is_checked() {
    assert_eq!(ffs::format(&mut RamDisk::new(8)), Err(Error::NoSpace));
    assert!(Volume::mount(RamDisk::new(64), false, 0).is_err());
    // a device that is smaller than the volume on it
    let d = fresh(128);
    let mut small = RamDisk::new(64);
    for b in 0..64 {
        small.raw_mut(b).copy_from_slice(d.raw(b));
    }
    assert_eq!(
        Volume::mount(small, false, 0).err(),
        Some(Error::Corrupt(
            "the device is smaller than the volume on it"
        ))
    );
}

/// A device that fails the test if anything is written to it or flushed.
struct Untouchable(RamDisk);

impl BlockDevice for Untouchable {
    fn block_count(&self) -> u64 {
        self.0.block_count()
    }
    fn read_block(&mut self, block: u64, buf: &mut ffs::Block) -> Result<(), IoError> {
        self.0.read_block(block, buf)
    }
    fn write_block(&mut self, block: u64, _: &ffs::Block) -> Result<(), IoError> {
        panic!("block {block} of a read-only volume was written");
    }
    fn flush(&mut self) -> Result<(), IoError> {
        panic!("a read-only volume was flushed");
    }
}

#[test]
fn a_read_only_mount_reads_refuses_changes_and_never_writes() {
    let mut v = mount(fresh(512));
    create(&mut v, 1);
    v.write(1, 0, &pat(1, 50_000)).unwrap();
    create(&mut v, 2);
    v.write(2, 0, &pat(2, 50_000)).unwrap();
    v.set_inode(2, Kind::File, 0o644, 0, 0, 0, 0, 0).unwrap();
    v.commit(1).unwrap();
    // inode 2 has no links: a writable mount would have something to clean up
    let mut v = Volume::mount(Untouchable(v.into_device()), true, CACHE).unwrap();
    assert_eq!(read_all(&mut v, 1).unwrap(), pat(1, 50_000));
    let ro = Err(Error::ReadOnly);
    assert_eq!(v.write(1, 0, b"x"), ro);
    assert_eq!(v.set_len(1, 3), ro);
    assert_eq!(v.replace(1, b"x"), ro);
    assert_eq!(v.transfer(1, 0), ro);
    assert_eq!(v.remove(1), ro);
    assert_eq!(v.write_meta(b"x"), ro);
    assert_eq!(v.reserve_node(), ro);
    assert_eq!(v.set_inode(3, Kind::File, 0, 0, 0, 1, 0, 0), ro);
    assert_eq!(v.commit(2), ro);
    assert!(!v.idle());
    assert_eq!(read_all(&mut v, 1).unwrap(), pat(1, 50_000));
}
