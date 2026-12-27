//! Replays the checked-in seeds of the fuzz target `wm` (fuzz/corpus/wm), so that they run on every
//! stable `cargo hosttest`, and some made-up noise after them.
mod drive;
use drive::drive;
use std::{fs, path::PathBuf};

#[test]
fn replays_fuzz_corpus() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/wm");
    let entries = fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    let mut seeds = Vec::new();
    for e in entries {
        seeds.push(fs::read(e.expect("dir entry").path()).expect("read"));
    }
    assert!(seeds.len() >= 3, "the seeds are missing");
    for seed in &seeds {
        drive(seed);
    }
    // each seed with one byte changed at a time, and cut off at every length
    for seed in &seeds {
        for i in 0..seed.len() {
            for flip in [0x01, 0x80, 0xff] {
                let mut s = seed.clone();
                s[i] ^= flip;
                drive(&s);
            }
            drive(&seed[..i]);
        }
    }
}
