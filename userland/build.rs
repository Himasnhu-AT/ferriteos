fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    println!("cargo:rustc-link-arg-bins=-T{dir}/user.ld");
    println!("cargo:rerun-if-changed=user.ld");
    let own = format!("-Clink-arg=-T{dir}/user.ld");
    let own = [
        "-Crelocation-model=static",
        &own,
        "-Clink-arg=-zmax-page-size=4096",
    ];
    standalone(&dir, "diskprog", "diskprog", &own);
    standalone(&dir, "padprog", "padprog", &own);
    // the Linux program, laid out by the linker as one is: at a fixed address, and movable
    let fixed = [
        "-Crelocation-model=static",
        "-Clink-arg=--image-base=0x400000",
    ];
    standalone(&dir, "linuxprog", "linuxprog", &fixed);
    let pie = [
        "-Crelocation-model=pic",
        "-Clink-arg=-pie",
        "-Clink-arg=--no-dynamic-linker",
        "--cfg=pie",
    ];
    standalone(&dir, "linuxprog", "linuxprog-pie", &pie);
}

/// Builds NAME/main.rs, a program for the boot tests to run from the filesystem or from memory, into
/// OUT_DIR/OUTPUT.elf. It is not a binary of this package because other binaries include its bytes.
fn standalone(dir: &str, name: &str, output: &str, how: &[&str]) {
    println!("cargo:rerun-if-changed={name}");
    let var = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"));
    let out = format!("{}/{output}.elf", var("OUT_DIR"));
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
        .args(["--check-cfg", "cfg(pie)"])
        .args(how)
        .arg("-o")
        .arg(&out)
        .arg(format!("{dir}/{name}/main.rs"))
        .status()
        .unwrap_or_else(|_| panic!("failed to run rustc for {name}"));
    assert!(status.success(), "building {name} failed");
}
