# Dependency allow-list

All pure Rust, no_std, no build scripts that invoke a C/C++ compiler (enforced by deny.toml).

| Crate | Used for | Notes |
|---|---|---|
| spin 0.10 | Mutex for frame allocator | tiny, widely used |
| linked_list_allocator 0.10 | kernel heap | |
| font8x8 0.3 | legacy 8x8 bitmap font (`Canvas::text` in `libs/gfx`; the kernel writes its one message on the screen with it, the desktop uses the baked fonts below) | data only, no code |

Bundled data, not crates (see `NOTICE`): `libs/gfx/fonts/*.fgf` are anti-aliased glyph coverage atlases baked from Inter (UI, proportional) and JetBrains Mono (Terminal), both SIL OFL 1.1, by `tools/fontgen/gen.py` (developer tooling: Python with Pillow and fontTools, run by hand, not part of any build). Why baked bitmaps and no font crate: the kernel target is soft-float, so a run-time outline rasteriser would be slow and its float rounding could differ from the host; reading integer coverage tables gives bit-identical pixels on the host and on aarch64 (the desktop checksum is checked in both places), adds no third-party code to audit (no new `cargo vet` exemption, no new `cargo deny` licence) and costs about 260 KiB of read-only data. The price is fixed sizes (13 px UI and mono, 11 px captions, 24 px headings) and a Latin-1 plus a few symbols character set; other characters draw as a visible box.

A new dependency needs an issue and review first.
Own implementations: MMU/page tables, frame allocator, device tree parser, desktop and graphics, IPC, filesystem, network stack, cryptography and TLS.
Rejected: any -sys crate, bindgen, libc, OpenSSL, C allocators.

## Supply-chain tooling

| Tool | Where | What it gates |
|---|---|---|
| cargo-deny | `deny.toml`, job `check` in `ci.yml` (root workspace and `userland/`) | licenses, bans (no C/C++ build chains), sources, yanked crates |
| cargo-audit | job `release-readiness` in `nightly.yml` (daily) | RUSTSEC advisories for `Cargo.lock`, `userland/Cargo.lock` and `fuzz/Cargo.lock`; warnings (unmaintained, unsound) fail the job |
| cargo-vet | `supply-chain/`, job `check` in `ci.yml` | every third-party crate is audited, covered by an imported audit (Google, Mozilla, Bytecode Alliance, Embark, ISRG) or exempted. Exemptions are limited to the six crates the kernel links: spin, lock_api, scopeguard, spinning_top, linked_list_allocator, font8x8. Adding a dependency requires `cargo vet` to pass, i.e. an audit or a reviewed exemption. |
| cargo-fuzz | `fuzz/`, job `fuzz` in `nightly.yml`, or `sh scripts/fuzz-all.sh` locally | fifteen targets (`bundle`, `elf`, `fdt`, `ffs`, `fsh`, `http`, `manifest`, `net_frame`, `net_dhcp`, `net_dns`, `net_tcp`, `tls_handshake`, `tls_record`, `tls_x509`, `wm`); each is fuzzed for 30 s per run on a nightly compiler |
| corpus replay | `libs/{bundle,elf,fdt,fsh,wm}/tests/corpus.rs` | the seed corpus in `fuzz/corpus/<target>` runs through the same entry points on stable in `cargo hosttest`; `ok-*` seeds must parse, `err-*` seeds must be rejected (`wm` seeds are whole sessions, checked after every step; `bundle` seeds are damage done to a good app) |
| miri | job `miri` in `nightly.yml` | the host tests of a subset of crates (listed in the job), on nightly |

`fuzz/` is developer tooling, not part of the OS. `libfuzzer-sys` compiles LLVM libFuzzer with a C++ toolchain and needs nightly, so `fuzz/` is its own workspace and is explicitly excluded from the cargo-deny checks (see the comment in `deny.toml`). Nothing in it is linked into a kernel or userland image. Add a minimised, reviewed crashing input to `fuzz/corpus/<target>/` as an `err-*` or `ok-*` seed when a fuzz run finds a bug and the fix lands.
