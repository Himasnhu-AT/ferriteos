use std::{env, fs};

fn main() {
    let dir = env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    println!("cargo:rustc-link-arg-bins=-T{dir}/../user.ld");
    println!("cargo:rerun-if-changed=../user.ld");
    // the version the desktop shows is the system's, which is the kernel's
    let kernel = format!("{dir}/../../kernel/Cargo.toml");
    println!("cargo:rerun-if-changed={kernel}");
    let manifest = fs::read_to_string(&kernel).expect("the kernel's Cargo.toml");
    let version = manifest
        .lines()
        .find_map(|l| l.strip_prefix("version = \"")?.strip_suffix('"'))
        .expect("a version in the kernel's Cargo.toml");
    println!("cargo:rustc-env=FERRITE_VERSION={version}");
}
