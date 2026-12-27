#!/bin/sh
# Boots the product kernel, built without the `selftest` feature: the desktop headless (QEMU -display
# none, with a GPU, a keyboard and a tablet), driven over QMP
# and checked on what the display shows, and the console login over the serial
# line, asserting on the lines they print there. Two images: one with the development accounts
# (`cargo kbuild`) and one without any feature, which is what a release is. The driver is
# scripts/desktop_test.py; arguments select scenarios (default: all of them).
set -eu
cd "$(dirname "$0")/.."
command -v python3 >/dev/null || { echo "desktop-test: python3 is required"; exit 1; }
cargo kbuild
cargo build -p kernel --target aarch64-unknown-none-softfloat --target-dir target/desktop-test-release
exec python3 -I scripts/desktop_test.py \
  target/aarch64-unknown-none-softfloat/debug/kernel \
  target/desktop-test-release/aarch64-unknown-none-softfloat/debug/kernel "$@"
