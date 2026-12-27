# Contributing to Ferrite OS

Thanks for helping. Any size of contribution is useful, and you don't need to have written an OS before.

## Find something to work on

The work is split into two releases, each with a parent issue:

- [Private beta (#79)](https://github.com/Himasnhu-AT/ferriteos/issues/79): runs in QEMU. Start here.
- [Public beta (#80)](https://github.com/Himasnhu-AT/ferriteos/issues/80): runs on a laptop.

1. Open a subissue and pick an unchecked box. Items marked **S** are the easiest.
2. Comment `taking: <item>` on the subissue so nobody doubles up.
3. Stuck or unsure? Ask on the subissue.

Found something that isn't listed? Open an issue. Security problems go through [SECURITY.md](SECURITY.md), not a public issue.

## Set up

You need:

- Rust. The version is pinned in `rust-toolchain.toml`, so `rustup` picks it up by itself
- `qemu-system-aarch64`
- `python3` for the boot, product and power tests
- `openssl` with Ed25519 for the HTTPS part of the boot test (skipped with a message otherwise)

```sh
git clone https://github.com/Himasnhu-AT/ferriteos.git
cd ferriteos
cargo hosttest        # library tests, no QEMU needed
sh scripts/ktest.sh   # boots the kernel in QEMU and checks it
```

## Run the tests

For most changes `cargo hosttest` while you work and `sh scripts/ktest.sh` before you open the PR is enough.

| What | Command | What it proves |
|---|---|---|
| Host unit tests of all `no_std` libraries | `cargo hosttest`, or about 3x faster `cargo nextest run --workspace --exclude kernel` with [cargo-nextest](https://nexte.st) | parsers, filesystem, crypto-free logic, network stack, compositor, permissions |
| Full headless boot test | `sh scripts/ktest.sh` | boots the test kernel (features `selftest,dev-accounts`) in QEMU and checks 100+ output lines: MMU audit, scheduler, IPC, file service, shell session, **scripted login**, virtio-blk, virtio-net (DHCP + ping), compositor checksum; then boots the same disk again (files and accounts survive) and a kernel without the development accounts (first password, kept across a reboot) |
| Product boot test | `sh scripts/desktop-test.sh` | boots kernels built without the self-tests, headless: sign in, lock, unlock and log out at the desktop (driven over QMP), disks that cannot be used, the console login, and that no test code is in the images; needs `python3` |
| Same as the boot test, without devices | `KTEST_NO_DISK=1 sh scripts/ktest.sh`, `KTEST_NO_NET=1 sh scripts/ktest.sh`, `KTEST_NO_RNG=1 sh scripts/ktest.sh` | the explicit "device missing" paths (without virtio-rng TCP fails closed) |
| All boot-test configurations at once | `sh scripts/ktest-all.sh`, `sh scripts/ktest-all.sh release` | the boot test on 1, 2 and 4 CPUs and without disk, NIC and entropy device, several at a time; this is what CI runs. The fourth and later boots (images without the development accounts) are the same machine whatever the NIC, the entropy device and the RAM of the configuration are, so only the ones on 1, 2 and 4 CPUs have them. Logs in `target/ktest-logs/` |
| Fuzzing | `sh scripts/fuzz-all.sh` | every cargo-fuzz target for 30 s, in parallel; needs nightly and `cargo-fuzz` |
| Kernel fault tests | `sh scripts/fault-tests.sh` | W^X violation, kernel stack overflow (thread and boot stack), heap exhaustion each end in the expected diagnostic |
| Desktop in a window | `cargo krun` | virtio-gpu desktop with anti-aliased fonts, mouse and keyboard, dock, damage-region repaint, Terminal running the EL0 `sh`, Files, Text Editor, Calculator, Settings; with the development accounts and a disk kept in `target/disk.img`. The runner asks QEMU for a Cocoa window (macOS) |
| Build only | `cargo kbuild`, `cargo kbuild-selftest` | the product kernel with the development accounts; the test kernel |

The kernel has two cargo features that matter here; the aliases in `.cargo/config.toml` set them. `dev-accounts` builds in the public accounts
listed below (`kbuild`, `krun` and `kbuild-selftest` enable it). `selftest` adds the boot self-tests, the scripted scenarios and the programs they
run, including the `init` demo supervisor (only `kbuild-selftest` and the fault-test features enable it). A build with neither is the product: it boots
straight to the desktop or the console login.

## Find your way around

| Folder | What is in it |
|---|---|
| `kernel/` | the kernel |
| `libs/` | `no_std` crates that build and test on your machine: filesystem, network, TLS, desktop, ... |
| `userland/` | programs that run on Ferrite: shell, utilities, `vfsd`, `authd`, ... (separate workspace) |
| `scripts/` | boot, fault and release scripts |
| `fuzz/` | cargo-fuzz targets |
| `docs/` | [architecture](docs/ARCHITECTURE.md), [roadmap](docs/ROADMAP.md), [sandboxing](docs/SANDBOXING.md), [SMP](docs/SMP.md), [dependencies](docs/DEPENDENCIES.md) |

## Code rules

- Errors are explicit. No silent fallbacks. Parsers are strict.
- Every `unsafe` block has a `SAFETY` comment.
- If logic can be tested on the host, put it in a `libs/` crate and test it there.
- A bug fix comes with a test that fails without the fix.
- A new syscall needs an entry in `libs/sandbox/src/authority.rs`.
- No new dependency without an issue first. See [DEPENDENCIES.md](docs/DEPENDENCIES.md).

## Open a pull request

1. Branch from `main`. One checkbox = one PR.
2. Run `cargo fmt`, clippy and the tests.
3. Write `Part of #<subissue>` in the description. Don't write `Closes`, or merging will close the whole subissue.
4. CI has to be green. The box gets ticked when the PR merges.

By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
