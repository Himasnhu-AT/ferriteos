#!/bin/sh
# Every configuration of the boot test (scripts/ktest.sh) for one profile, in parallel: builds once, then
# boots KTEST_JOBS configurations at a time (default: half the CPUs, at most 4). The 4-CPU boot runs last
# and alone, since it needs the cores to itself. Logs are in target/ktest-logs/.
#
# usage: sh scripts/ktest-all.sh [debug|release]
set -eu
cd "$(dirname "$0")/.."
logs=target/ktest-logs

if [ "${1:-}" = --one ]; then
  profile=$2 name=$3
  case $name in
    default) set -- ;;
    smp2) set -- KTEST_SMP=2 ;;
    smp4) set -- KTEST_SMP=4 ;;
    no-disk) set -- KTEST_NO_DISK=1 ;;
    no-net) set -- KTEST_NO_NET=1 ;;
    no-rng) set -- KTEST_NO_RNG=1 ;;
    ram4g) set -- KTEST_RAM=4G ;;
    *) echo "ktest-all: unknown configuration '$name'"; exit 1 ;;
  esac
  log=$logs/$profile-$name.log
  start=$(date +%s)
  # how many times a kernel started, and what this configuration leaves to another one
  boots() { echo "$(grep -a -c '^Ferrite OS v.* booting' "$log" || true) boots"; }
  if env "$@" KTEST_NO_BUILD=1 KTEST_PROFILE="$profile" sh scripts/ktest.sh >"$log" 2>&1; then
    echo "pass  $profile $name  ($(($(date +%s) - start))s, $(boots))"
    grep -a '^fourth and later boots SKIPPED' "$log" | sed "s/^/      $name: /" || true
  else
    echo "FAIL  $profile $name  ($(($(date +%s) - start))s, $(boots))  log: $log"
    touch "$logs/$profile-$name.failed"
  fi
  exit 0
fi

profile=${1:-debug}
case "$profile" in
  debug) cargo kbuild-selftest ;;
  release) cargo kbuild-selftest --release ;;
  *) echo "usage: sh scripts/ktest-all.sh [debug|release]"; exit 1 ;;
esac
# the fourth and fifth boot use a kernel without the development accounts
cargo build -p kernel --target aarch64-unknown-none-softfloat --features selftest --target-dir target/ktest-release-accounts

cpus=$(getconf _NPROCESSORS_ONLN)
jobs=${KTEST_JOBS:-$((cpus / 2))}
[ "$jobs" -ge 1 ] || jobs=1
[ "${KTEST_JOBS:-}" ] || [ "$jobs" -le 4 ] || jobs=4
mkdir -p "$logs"
all="default smp2 no-net no-rng no-disk ram4g smp4"
for n in $all; do rm -f "$logs/$profile-$n.failed"; done
echo "ktest-all: $profile, $jobs at a time"
printf '%s\n' default smp2 no-net no-rng no-disk ram4g | xargs -P "$jobs" -I{} sh scripts/ktest-all.sh --one "$profile" {}
sh scripts/ktest-all.sh --one "$profile" smp4

failed=0
for n in $all; do
  [ -f "$logs/$profile-$n.failed" ] || continue
  failed=1
  echo "======== $profile $n: last 80 lines of $logs/$profile-$n.log"
  tail -n 80 "$logs/$profile-$n.log"
done
exit $failed
