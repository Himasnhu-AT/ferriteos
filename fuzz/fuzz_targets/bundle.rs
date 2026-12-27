//! Damages a folder with two good apps as the input says, then lists and loads what is left: no panic,
//! no path outside the folder, and whatever is accepted keeps every rule of the format (checked by
//! other code than the loader's, see libs/bundle/tests/tree/mod.rs).
#![no_main]
use libfuzzer_sys::fuzz_target;

#[path = "../../libs/bundle/tests/tree/mod.rs"]
mod tree;

fuzz_target!(|data: &[u8]| tree::drive(data));
