//! Feeds arbitrary messages of several clients, mixed with what the desktop does, to the window server
//! and checks what must hold after every step.
#![no_main]
use libfuzzer_sys::fuzz_target;

#[path = "../../libs/wm/tests/drive/mod.rs"]
mod drive;

fuzz_target!(|data: &[u8]| drive::drive(data));
