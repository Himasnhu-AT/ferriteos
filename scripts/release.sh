#!/bin/sh
# Reproducible release build of HEAD: kernel image (userland embedded), blank data disk, SHA256SUMS.
#   scripts/release.sh            build HEAD into dist/
#   scripts/release.sh --verify   also build HEAD a second time from scratch and fail unless every artifact is
#                                 byte-identical
# Only committed files are built: HEAD is exported (git archive) to a fixed directory, FERRITE_RELEASE_STAGE
# (default /tmp/ferrite-release), and built there with a fresh target directory, so uncommitted edits cannot leak in.
# Why a fixed directory: cargo hashes the absolute path of path dependencies that lie outside a workspace
# (userland/ uses ../libs) into symbol names, and --remap-path-prefix does not reach that hash. The same stage
# path therefore gives the same bytes; builds from different stage paths differ in symbol hashes only.
# Also: --locked (Cargo.lock is law), the pinned toolchain in rust-toolchain.toml, and source, registry and
# sysroot paths remapped to fixed names in the kernel and the embedded userland. Release builds keep overflow
# checks (see Cargo.toml). Artifacts are not signed (no key exists yet).
# The "disk" is the blank 8 MiB virtio-blk image the first-boot installer formats; there is no boot loader.
# The image is built without any feature: no boot self-tests or test programs (selftest) and no
# development accounts (dev-accounts), so it has no built-in password: the login screen,
# or the console login, asks for root's password on first use. Storing it needs the random number source
# (virtio-rng-device). With the desktop in a window:
#   qemu-system-aarch64 -M virt,gic-version=3 -cpu max -m 512M -kernel <kernel> -drive if=none,id=d0,file=<disk>,format=raw -device virtio-blk-device,drive=d0 -device virtio-rng-device -device virtio-gpu-device -device virtio-keyboard-device -device virtio-tablet-device -serial stdio
# or in a terminal, with the login on the serial console:
#   qemu-system-aarch64 -M virt,gic-version=3 -cpu max -m 512M -kernel <kernel> -drive if=none,id=d0,file=<disk>,format=raw -device virtio-blk-device,drive=d0 -device virtio-rng-device -nographic -append ferrite.login=1
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
stage=${FERRITE_RELEASE_STAGE:-/tmp/ferrite-release}
verify=0
case "${1:-}" in
  "") ;;
  --verify) verify=1 ;;
  *) echo "usage: scripts/release.sh [--verify]"; exit 2 ;;
esac
case "$stage" in /?*) ;; *) echo "release: FERRITE_RELEASE_STAGE must be an absolute path"; exit 1 ;; esac

sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$@"
  elif command -v shasum >/dev/null; then shasum -a 256 "$@"
  else echo "release: sha256sum or shasum is required"; exit 1
  fi
}

# build OUT_DIR VERSION: exports HEAD to the stage, builds it and writes the artifacts to OUT_DIR
build() {
  out=$1 ver=$2
  rm -rf "$stage"
  mkdir -p "$stage/src"
  (cd "$root" && git archive HEAD) | tar -x -C "$stage/src"
  src=$stage/src tdir=$stage/target
  sysroot=$(cd "$src" && rustc --print sysroot)
  cargo_home=${CARGO_HOME:-$HOME/.cargo}
  # the same flags as .cargo/config.toml (an env var replaces that key) plus the path remapping
  flags="-C relocation-model=static -C target-cpu=generic -C force-frame-pointers=yes"
  flags="$flags --remap-path-prefix=$src=/ferrite --remap-path-prefix=$tdir=/ferrite-target --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$sysroot=/rust"
  (
    cd "$src"
    LC_ALL=C TZ=UTC CARGO_TARGET_AARCH64_UNKNOWN_NONE_SOFTFLOAT_RUSTFLAGS="$flags" \
    CARGO_TARGET_AARCH64_UNKNOWN_NONE_RUSTFLAGS="$flags" \
      cargo build --release --locked -p kernel --target aarch64-unknown-none-softfloat --target-dir "$tdir"
  )
  image=$tdir/aarch64-unknown-none-softfloat/release/kernel
  # no feature is enabled above; fail rather than ship the boot self-tests or the development accounts
  for marker in 'selftest:' wonderland; do
    if grep -a -q -F -- "$marker" "$image"; then
      echo "release: the image contains '$marker': it was not built as a product image"
      exit 1
    fi
  done
  rm -rf "$out"
  mkdir -p "$out"
  cp "$image" "$out/ferrite-$ver-kernel.bin"
  dd if=/dev/zero of="$out/ferrite-$ver-disk.img" bs=1048576 count=8 2>/dev/null
  (cd "$out" && sha256 "ferrite-$ver-kernel.bin" "ferrite-$ver-disk.img" >SHA256SUMS)
}

cd "$root"
ver=$(sed -n 's/^version = "\(.*\)"$/\1/p' kernel/Cargo.toml | head -n 1)
[ -n "$ver" ] || { echo "release: no version in kernel/Cargo.toml"; exit 1; }
if [ -n "$(git status --porcelain)" ]; then
  echo "release: note: uncommitted changes are NOT part of this build (HEAD is built)"
fi
build "$root/dist" "$ver"
echo "release: dist/ ready"
cat dist/SHA256SUMS

if [ "$verify" = 1 ]; then
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  build "$tmp/out" "$ver"
  if cmp -s dist/SHA256SUMS "$tmp/out/SHA256SUMS"; then
    echo "release: reproducible (a second build from scratch has identical checksums)"
  else
    echo "release: NOT reproducible, checksums differ:"
    diff dist/SHA256SUMS "$tmp/out/SHA256SUMS" || true
    exit 1
  fi
fi
