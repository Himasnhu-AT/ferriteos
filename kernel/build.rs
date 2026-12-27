use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    println!(
        "cargo:rustc-link-arg-bins=-T{}",
        manifest.join("linker.ld").display()
    );
    println!("cargo:rustc-link-arg-bins=--oformat=binary");
    println!("cargo:rerun-if-changed=linker.ld");
    // every path the embedded programs are built from (cargo only watches what is listed here)
    for p in [
        "../userland/src",
        "../userland/sh",
        "../userland/vfsd",
        "../userland/utils",
        "../userland/window",
        "../userland/sketch",
        "../userland/compositor",
        "../userland/winhostile",
        "../userland/windowcheck",
        "../userland/wmdemo",
        "../userland/diskprog",
        "../userland/padprog",
        "../userland/build.rs",
        "../userland/Cargo.lock",
        "../libs",
    ] {
        println!("cargo:rerun-if-changed={p}");
    }
    println!("cargo:rerun-if-changed=../userland/user.ld");
    println!("cargo:rerun-if-changed=../userland/Cargo.toml");

    // The programs of the product image, and the ones only the boot self-tests run (the `selftest`
    // feature). Both lists match the ones in src/proc.rs. A product build compiles and embeds only the
    // first, without their test code (userland/build.rs still compiles diskprog and padprog, which nothing in a
    // product build includes).
    let selftest = env::var_os("CARGO_FEATURE_SELFTEST").is_some();
    let mut names = vec![
        "vfsd",
        "sh",
        "ping",
        "installer",
        "authd",
        "login",
        "login-demo",
        "deskd",
        "compositor",
        "nc",
        "host",
        "wget",
        "sketch",
        // the utility programs (userland/utils), one binary each
        "ls",
        "cat",
        "cp",
        "mv",
        "rm",
        "mkdir",
        "rmdir",
        "touch",
        "echo",
        "wc",
        "head",
        "tail",
        "grep",
        "ps",
        "kill",
        "pwd",
        "stat",
        "sleep",
        "uptime",
        "true",
        "false",
        "ln",
        "readlink",
        "cksum",
        "df",
        "date",
    ];
    if selftest {
        names.extend([
            "hello",
            "killrules",
            "fpcheck",
            "mmapcheck",
            "forkcheck",
            "threadcheck",
            "sigcheck",
            "mtcheck",
            "proccheck",
            "ptrcheck",
            "init",
            "ipc-demo",
            "crasher",
            "svc-ok",
            "svc-dep",
            "svc-late",
            "svc-orphan",
            "spin",
            "timeouts",
            "sh-demo",
            "wmdemo",
            "winhostile",
            "windowcheck",
            "vfs-demo",
            "vfs-client",
            "vfs-client2",
            "lockcheck",
            "segv",
            "stress",
            "stress-worker",
            "blocker-recv",
            "blocker-send",
            "capfill",
            "contest",
            "blocker-console",
            "argcheck",
            "args-demo",
            "exec-probe",
            "heap-probe",
            "echo-server",
            "echo-client",
            "sandbox-probe",
            "escape",
            "netcheck",
        ]);
    }

    // Build the user programs (separate workspace, own target dir) and expose them as OUT_DIR/<name>.elf.
    // They are built for the hard-float target: the kernel saves and restores the FP/SIMD registers of
    // every user thread. The kernel itself stays soft-float, so that it never touches them.
    let user = manifest.join("../userland");
    let target_dir = out.join("user-target");
    let mut cmd = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    cmd.current_dir(&user)
        .args([
            "build",
            "--release",
            "--workspace",
            "--target",
            "aarch64-unknown-none",
            "--target-dir",
        ])
        .arg(&target_dir);
    for name in &names {
        cmd.args(["--bin", name]);
    }
    let mut features = Vec::new();
    if env::var_os("CARGO_FEATURE_DEV_ACCOUNTS").is_some() {
        features.push("userland/dev-accounts");
    }
    if selftest {
        features.push("userland/selftest");
    }
    if !features.is_empty() {
        cmd.args(["--features", &features.join(",")]);
    }
    for v in [
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTC_WRAPPER",
        "CARGO_TARGET_DIR",
        "CARGO_BUILD_TARGET",
        "CARGO_MAKEFLAGS",
        "MAKEFLAGS",
        "MFLAGS",
    ] {
        cmd.env_remove(v);
    }
    let st = cmd.status().expect("failed to run cargo for userland");
    assert!(st.success(), "building userland failed");
    let rel = target_dir.join("aarch64-unknown-none/release");
    for name in names {
        fs::copy(rel.join(name), out.join(format!("{name}.elf")))
            .unwrap_or_else(|e| panic!("copy {name}: {e}"));
    }
}
