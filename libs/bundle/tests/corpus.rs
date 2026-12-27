//! Replays the fuzz seeds (fuzz/corpus/bundle) through what the cargo-fuzz target runs.
mod tree;

use std::{fs, path::PathBuf};

#[test]
fn replays_fuzz_corpus() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/bundle");
    let mut n = 0;
    for e in fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        tree::drive(&fs::read(e.expect("dir entry").path()).expect("read"));
        n += 1;
    }
    assert!(n >= 5, "only {n} seeds");
}
