fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    println!("cargo:rustc-link-arg-bins=-T{dir}/user.ld");
    println!("cargo:rerun-if-changed=user.ld");
    standalone(&dir, "diskprog");
    standalone(&dir, "padprog");
}

/// Builds NAME/main.rs, a program for the boot tests to run from the filesystem, into
/// OUT_DIR/NAME.elf. It is not a binary of this package because other binaries include its bytes.
fn standalone(dir: &str, name: &str) {
    println!("cargo:rerun-if-changed={name}");
    let var = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"));
    let out = format!("{}/{name}.elf", var("OUT_DIR"));
    let status = std::process::Command::new(var("RUSTC"))
        .args([
            "--edition",
            "2024",
            "--crate-name",
            name,
            "--crate-type",
            "bin",
        ])
        .args(["--target", &var("TARGET")])
        .args([
            "-C",
            "opt-level=s",
            "-C",
            "panic=abort",
            "-C",
            "strip=symbols",
        ])
        .args(["-C", "relocation-model=static"])
        .arg(format!("-Clink-arg=-T{dir}/user.ld"))
        .arg("-Clink-arg=-zmax-page-size=4096")
        .arg("-o")
        .arg(&out)
        .arg(format!("{dir}/{name}/main.rs"))
        .status()
        .unwrap_or_else(|_| panic!("failed to run rustc for {name}"));
    assert!(status.success(), "building {name} failed");
}
