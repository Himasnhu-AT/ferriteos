//! Damage to the disk is reported, never returned as data.
mod common;
use common::*;
use ffs::{BLOCK_SIZE, Error, Super, Volume, block_crc};

/// A committed volume with a file of 40 blocks (so: with an indirect block) and a small one.
fn sample() -> RamDisk {
    let mut v = mount(fresh(256));
    create(&mut v, 1);
    v.write(1, 0, &pat(1, 40 * BLOCK_SIZE)).unwrap();
    create(&mut v, 2);
    v.write(2, 0, &pat(2, 900)).unwrap();
    v.write_meta(b"protected paths").unwrap();
    v.commit(1).unwrap();
    let mut d = v.into_device();
    d.reset_counters();
    d
}

fn everything(d: RamDisk) -> Result<(Snapshot, Vec<u8>), Error> {
    let mut v = Volume::mount(d, false, CACHE)?;
    let meta = v.read_meta()?;
    Ok((snapshot(&mut v)?, meta))
}

/// The blocks generation 2 (the sample's) is made of, besides its superblock.
fn live_blocks(d: &RamDisk) -> Vec<u64> {
    let v = mount(d.clone());
    let mut out = Vec::new();
    let mut add = |d: &RamDisk, root: ffs::Ptr, size: u64| {
        if root.is_null() {
            return;
        }
        out.push(u64::from(root.block));
        if size > BLOCK_SIZE as u64 {
            for p in d.raw(u64::from(root.block)).chunks_exact(8) {
                let b = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
                if b != 0 {
                    out.push(u64::from(b));
                }
            }
        }
    };
    let sb = Super::decode(d.raw(0).try_into().unwrap()).unwrap();
    add(d, sb.itable.root, sb.itable.size);
    add(d, sb.meta.root, sb.meta.size);
    for i in v.inodes() {
        add(d, i.data.root, i.data.size);
    }
    out
}

#[test]
fn a_flipped_bit_in_any_live_block_is_detected() {
    let d = sample();
    let blocks = live_blocks(&d);
    assert!(blocks.len() > 43);
    for &b in &blocks {
        for bit in [0, 7, 9001, BLOCK_SIZE * 8 - 1] {
            let mut bad = d.clone();
            bad.flip_bit(b, bit);
            match everything(bad) {
                Err(Error::Checksum { block }) => assert_eq!(u64::from(block), b),
                other => panic!("block {b} bit {bit}: {other:?}"),
            }
        }
    }
}

/// The lost write: the device says yes and does nothing, so the block keeps what it held before.
/// For every single write of a commit in turn, what is read afterwards is either the new contents
/// or an error. A lost superblock write fails the commit itself and leaves the previous one, whole.
#[test]
fn a_write_the_device_dropped_is_reported_instead_of_returning_old_data() {
    // a volume whose free blocks hold plausible old data
    let mut v = mount(sample());
    for round in 0..12 {
        v.replace(1, &pat(10 + round, 40 * BLOCK_SIZE)).unwrap();
        v.commit(2 + u64::from(round)).unwrap();
        while v.idle() {}
    }
    let base = v.into_device();
    let old = everything(base.clone()).unwrap();
    let change = |d: RamDisk| {
        let mut v = mount(d);
        v.replace(1, &pat(99, 40 * BLOCK_SIZE)).unwrap();
        let done = v.commit(50);
        (done, v.into_device())
    };
    let mut clean = base.clone();
    clean.reset_counters();
    let (done, clean) = change(clean);
    done.unwrap();
    let new = everything(clean.clone()).unwrap();
    let mut reported = 0;
    for lost in 0..clean.writes {
        let target = clean.log[lost as usize];
        let mut d = base.clone();
        d.reset_counters();
        d.lose = Some(lost);
        let (done, d) = change(d);
        if target < 2 {
            assert!(
                matches!(done, Err(Error::Checksum { block }) if u64::from(block) == target),
                "a lost superblock write was not reported: {done:?}"
            );
        } else {
            done.unwrap();
        }
        match everything(d) {
            Err(Error::Checksum { block }) => {
                assert_eq!(u64::from(block), target);
                reported += 1;
            }
            Ok(got) if target < 2 => assert_eq!(got, old),
            other => panic!("write {lost} to block {target}: {other:?}"),
        }
    }
    assert_eq!(reported, clean.writes - 1);
    assert_ne!(old, new);
}

#[test]
fn a_damaged_data_block_fails_that_file_only() {
    let d = sample();
    let mut v = mount(d.clone());
    let victim = u64::from(v.inodes()[2].data.root.block);
    let mut bad = v.into_device();
    bad.flip_bit(victim, 3);
    v = mount(bad);
    assert!(matches!(read_all(&mut v, 2), Err(Error::Checksum { .. })));
    assert_eq!(read_all(&mut v, 1).unwrap(), pat(1, 40 * BLOCK_SIZE));
}

#[test]
fn a_write_that_fails_verification_of_old_contents_changes_nothing() {
    let v = mount(sample());
    let victim = u64::from(v.inodes()[2].data.root.block);
    let mut bad = v.into_device();
    bad.flip_bit(victim, 3);
    let mut v = mount(bad);
    let (free, before) = (v.free_blocks(), v.inodes()[2]);
    assert!(matches!(v.write(2, 10, b"xx"), Err(Error::Checksum { .. })));
    assert!(matches!(v.set_len(2, 500), Err(Error::Checksum { .. })));
    assert_eq!((v.free_blocks(), v.inodes()[2]), (free, before));
}

#[test]
fn a_misdirected_write_is_detected() {
    let mut v = mount(sample());
    v.replace(2, &pat(5, BLOCK_SIZE)).unwrap();
    let mut probe = mount(v.into_device());
    probe.device_mut().reset_counters();
    probe.replace(2, &pat(6, BLOCK_SIZE)).unwrap();
    probe.commit(2).unwrap();
    let target = probe.device_mut().log[0];
    let mut d = sample();
    d.misdirect = Some((target, 250));
    let mut v = mount(d);
    v.replace(2, &pat(6, BLOCK_SIZE)).unwrap();
    v.commit(2).unwrap();
    let mut v = mount(v.into_device());
    assert!(matches!(read_all(&mut v, 2), Err(Error::Checksum { .. })));
}

#[test]
fn the_right_bytes_at_the_wrong_address_fail_verification() {
    let data = [7u8; BLOCK_SIZE];
    assert_ne!(block_crc(9, &data), block_crc(10, &data));
    let v = mount(sample());
    let (a, b) = (v.inodes()[1].data.root.block, v.inodes()[2].data.root.block);
    let mut d = v.into_device();
    d.copy_block(u64::from(a), u64::from(b));
    let mut v = mount(d);
    assert!(matches!(read_all(&mut v, 2), Err(Error::Checksum { block }) if block == b));
}

/// Damage that carries correct checksums is what a bug or a crafted image produces.
#[test]
fn validly_checksummed_nonsense_is_an_error_not_a_panic() {
    let d = sample();
    let sb = Super::decode(d.raw(0).try_into().unwrap()).unwrap();
    assert_eq!(sb.generation, 2);
    let table = u64::from(sb.itable.root.block);
    let patch = |f: &dyn Fn(&mut [u8])| {
        let mut bad = d.clone();
        f(bad.raw_mut(table));
        let crc = block_crc(table as u32, bad.raw(table).try_into().unwrap());
        let slot = bad.raw_mut(0);
        slot[60..64].copy_from_slice(&crc.to_le_bytes());
        let sum = ffs::crc32c(&slot[..508]);
        slot[508..512].copy_from_slice(&sum.to_le_bytes());
        everything(bad)
    };
    // record 2's root pointer aimed at record 1's blocks
    let twice = patch(&|t| t.copy_within(64 + 16..64 + 32, 128 + 16));
    assert!(twice.is_err(), "{twice:?}");
    let outside = patch(&|t| t[128 + 24..128 + 28].copy_from_slice(&100_000u32.to_le_bytes()));
    assert!(matches!(outside, Err(Error::Corrupt(_))), "{outside:?}");
    let kind = patch(&|t| t[128] = 9);
    assert_eq!(kind.err(), Some(Error::Corrupt("inode of an unknown kind")));
    let huge = patch(&|t| t[128 + 16..128 + 24].copy_from_slice(&u64::MAX.to_le_bytes()));
    assert!(matches!(huge, Err(Error::Corrupt(_))), "{huge:?}");
    let short = patch(&|t| t[64 + 16..64 + 24].copy_from_slice(&5000u64.to_le_bytes()));
    assert!(short.is_err(), "{short:?}");
}
