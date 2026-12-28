#!/bin/sh
# Headless boot test: builds the kernel with the `selftest` feature, boots it in QEMU (serial only) and
# checks what its self-tests print. The product kernel is booted by scripts/desktop-test.sh.
# Add "--features fault-test" style checks separately. Exit status is the kernel's semihosting status.
set -eu
cd "$(dirname "$0")/.."
# KTEST_PROFILE=release boots the selftest kernel built in the release profile (overflow checks on, optimised); the default is debug.
profile=${KTEST_PROFILE:-debug}
# KTEST_NO_BUILD=1 boots the kernels that are already built. scripts/ktest-all.sh sets it: it builds once
# and then runs several of these at a time, which must not replace an image another one is booting.
case "$profile" in
  debug) [ "${KTEST_NO_BUILD:-0}" = 1 ] || cargo kbuild-selftest ;;
  release) [ "${KTEST_NO_BUILD:-0}" = 1 ] || cargo kbuild-selftest --release ;;
  *) echo "ktest: KTEST_PROFILE must be debug or release, got '$profile'"; exit 1 ;;
esac
# A zeroed raw disk (64 MiB: the login scenario stores programs of 3 and 20 MiB on it) is attached as virtio-blk. The first boot formats it (the file service keeps
# the login scenario's files there) and a second boot on the same image checks that they survived (see
# the end of this script). KTEST_NO_DISK=1 boots without a disk instead and then requires the kernel's
# explicit "virtio-blk SKIPPED" line; there is no other way to skip the disk test.
dir=$(mktemp -d)
log=$dir/log
disk=$dir/disk.img
srv=""
# KTEST_KEEP_LOG=FILE keeps the serial log of the last boot (for finding out why a check failed)
trap '[ -z "${KTEST_KEEP_LOG:-}" ] || cp "$log" "$KTEST_KEEP_LOG" 2>/dev/null; rm -rf "$dir"; [ -z "$srv" ] || kill "$srv" 2>/dev/null || true' EXIT
disk_mb=64
dd if=/dev/zero of="$disk" bs=1048576 count=$disk_mb 2>/dev/null
disk_args="-drive if=none,id=d0,file=$disk,format=raw -device virtio-blk-device,drive=d0"
if [ "${KTEST_NO_DISK:-0}" = 1 ]; then disk_args=""; fi
# the disk is scratch, so the virtio-blk self-test may write to it (no other boot passes this)
blk_append=" ferrite.blk-write-test=1"
# A virtio-net NIC on QEMU user networking (slirp: gateway 10.0.2.2, DNS 10.0.2.3, DHCP lease 10.0.2.15).
# KTEST_NO_NET=1 boots without it and then requires the kernel's explicit "virtio-net SKIPPED" line.
net_args="-netdev user,id=n0 -device virtio-net-device,netdev=n0"
if [ "${KTEST_NO_NET:-0}" = 1 ]; then net_args=""; fi
# A virtio-rng device is the kernel's entropy source for TCP initial sequence numbers. KTEST_NO_RNG=1
# boots without it and then requires the explicit "TCP disabled" lines (sockets must fail closed).
rng_args="-device virtio-rng-device"
if [ "${KTEST_NO_RNG:-0}" = 1 ]; then rng_args=""; fi
# With a NIC, throwaway servers on the host, reached through slirp (10.0.2.2 is the host): a DNS server
# that knows a few names, a UDP server that sends each datagram back reversed, and an HTTP server with a
# random file, which the guest fetches with wget and of which it prints the byte count and CRC-32 it saw.
# The ports reach the guest through fw_cfg. Without a NIC or without TCP the kernel prints an explicit
# SKIPPED.
fw_args=""
http_port=""
if [ "${KTEST_NO_NET:-0}" != 1 ] && [ "${KTEST_NO_RNG:-0}" != 1 ]; then
  command -v python3 >/dev/null || { echo "ktest: python3 is required for the HTTP test (or set KTEST_NO_NET=1)"; exit 1; }
  mkdir "$dir/www"
  cat >"$dir/serve.py" <<'PYEOF'
import http.server, os, socket, struct, sys, threading, time, zlib, functools
www, out = sys.argv[1], sys.argv[2]
data = os.urandom(300000)
open(os.path.join(www, "blob.bin"), "wb").write(data)
open(os.path.join(out, "crc"), "w").write("%08x" % (zlib.crc32(data) & 0xFFFFFFFF))
class H(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass
def dns(sock):
    # n0 to n9 (10.99.0.0 to 10.99.0.9) are asked for by ten programs, and answered when all ten have
    # been: the guest gets answers only if its lookups run at the same time.
    # q00 to q19 (10.99.1.0 to 10.99.1.19) are asked for by twenty processes of one job, which may have
    # sixteen lookups, and "other" (10.99.2.0) by another job. The first answers go out when there are
    # sixteen of the twenty and the other one, and no more have come for half a second; then the rest is
    # asked for and answered in the same way. No answer if there are ever more than sixteen.
    wire = lambda host: bytes([len(host)]) + host.encode() + b"\x07ferrite\x04test\x00"
    ten = {wire("n%d" % i): (10, 99, 0, i) for i in range(10)}
    job = {wire("q%02d" % i): (10, 99, 1, i) for i in range(20)}
    other = {wire("other"): (10, 99, 2, 0)}
    known = {**ten, **job, **other}
    asked, answered, since = {}, set(), None
    def answer(names):
        for name in sorted(names, reverse=True):
            _, m, who = asked.pop(name)
            record = b"\xc0\x0c" + struct.pack(">HHIH4B", 1, 1, 60, 4, *known[name])
            sock.sendto(m[:2] + struct.pack(">5H", 0x8180, 1, 1, 0, 0) + m[12:] + record, who)
            answered.add(name)
    sock.settimeout(0.1)
    while True:
        try: m, who = sock.recvfrom(512)
        except socket.timeout: m = b""
        now = time.monotonic()
        if m[12:-4] in known: asked[m[12:-4]] = (now, m, who)
        # a question is repeated at least every 4 s for as long as somebody waits for the answer
        asked = {k: v for k, v in asked.items() if now - v[0] < 5}
        answer(asked.keys() & answered)  # the answer was lost
        if ten.keys() <= asked.keys(): answer(ten)
        waiting = asked.keys() & job.keys()
        full = waiting and len(waiting) == min(16, len(job.keys() - answered))
        if full and other.keys() <= asked.keys() | answered:
            since = since or now
            if now - since >= 0.5: answer(waiting | (asked.keys() & other.keys()))
        else: since = None
def udp(sock):
    while True:
        m, who = sock.recvfrom(65535)
        sock.sendto(m[::-1], who)
echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
echo.bind(("127.0.0.1", 0))
open(os.path.join(out, "udp-port"), "w").write(str(echo.getsockname()[1]))
threading.Thread(target=udp, args=(echo,), daemon=True).start()
names = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
names.bind(("127.0.0.1", 0))
open(os.path.join(out, "dns-port"), "w").write(str(names.getsockname()[1]))
threading.Thread(target=dns, args=(names,), daemon=True).start()
srv = http.server.ThreadingHTTPServer(("0.0.0.0", 0), functools.partial(H, directory=www))
if len(sys.argv) > 4:
    # a TLS 1.3-only server on a second port, with an Ed25519 certificate; the guest pins its hash
    import ssl, hashlib
    cert, key = sys.argv[3], sys.argv[4]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    tls = http.server.ThreadingHTTPServer(("0.0.0.0", 0), functools.partial(H, directory=www))
    tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
    der = ssl.PEM_cert_to_DER_cert(open(cert).read())
    open(os.path.join(out, "tls-pin"), "w").write(hashlib.sha256(der).hexdigest())
    open(os.path.join(out, "tls-port"), "w").write(str(tls.server_address[1]))
    threading.Thread(target=tls.serve_forever, daemon=True).start()
open(os.path.join(out, "port.tmp"), "w").write(str(srv.server_address[1]))
os.rename(os.path.join(out, "port.tmp"), os.path.join(out, "port"))
srv.serve_forever()
PYEOF
  # an Ed25519 certificate for the TLS test; without openssl's Ed25519 support the TLS test is skipped
  tls_args=""
  if command -v openssl >/dev/null && openssl req -x509 -newkey ed25519 -nodes -days 2 -subj /CN=ferrite.test \
    -addext subjectAltName=DNS:ferrite.test -keyout "$dir/tls.key" -out "$dir/tls.crt" 2>/dev/null; then
    tls_args="$dir/tls.crt $dir/tls.key"
  else
    echo "ktest: the HTTPS test is skipped: openssl with Ed25519 support is not available"
  fi
  # shellcheck disable=SC2086
  python3 "$dir/serve.py" "$dir/www" "$dir" $tls_args &
  srv=$!
  i=0
  while [ ! -f "$dir/port" ]; do
    i=$((i + 1))
    [ "$i" -lt 100 ] || { echo "ktest: the HTTP test server did not start"; exit 1; }
    sleep 0.1
  done
  http_port=$(cat "$dir/port")
  fw_args="-fw_cfg name=opt/ferrite/http-port,string=$http_port -fw_cfg name=opt/ferrite/dns-port,string=$(cat "$dir/dns-port") -fw_cfg name=opt/ferrite/udp-port,string=$(cat "$dir/udp-port")"
  if [ -n "$tls_args" ]; then
    fw_args="$fw_args -fw_cfg name=opt/ferrite/https-port,string=$(cat "$dir/tls-port") -fw_cfg name=opt/ferrite/https-pin,string=$(cat "$dir/tls-pin")"
  fi
fi
# KTEST_RAM=4G boots with that much RAM (QEMU -m); the kernel must take its size from the device tree and use all of it.
ram=${KTEST_RAM:-512M}
case $ram in
  *G) ram_mib=$((${ram%G} * 1024)) ;;
  *M) ram_mib=${ram%M} ;;
  *) echo "ktest: KTEST_RAM must be a size like 512M or 4G, got '$ram'"; exit 1 ;;
esac
# KTEST_SMP=N boots with N CPUs (QEMU -smp N); the kernel must bring them all up with PSCI and the
# SMP self-test must see threads run on every one. Default: one CPU.
smp=${KTEST_SMP:-1}
case $smp in [1-8]) ;; *) echo "ktest: KTEST_SMP must be a CPU count from 1 to 8 (the kernel's limit), got '$smp'"; exit 1 ;; esac
status=0
# a random value the first boot writes to the disk and the second boot must read back
token=$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
# The login scenario reads the console: ferrite.login-test=1 enables it, and the serial input is a fifo
# that a feeder fills, step by step, after it has seen each prompt in the log. Nothing is timed by
# sleeping except the wait for a lockout to expire; every other step waits for the text it needs and
# fails with a message naming it.
fifo=$dir/in
mkfifo "$fifo"
exec 3<>"$fifo" # keeps the write end open for the whole run, so QEMU never sees end of input
# shellcheck disable=SC2086
timeout 600 qemu-system-aarch64 -M virt,gic-version=3 -cpu max -smp "$smp" -m "$ram" -nographic -semihosting $disk_args $net_args $rng_args $fw_args \
  -append "ferrite.login-test=1$blk_append" -kernel target/aarch64-unknown-none-softfloat/$profile/kernel <"$fifo" >"$log" 2>&1 &
qpid=$!

# await TEXT SECONDS: waits for the next occurrence of TEXT in the log after the previous one
pos=0
await() {
  text=$1 secs=${2:-30} i=0
  while :; do
    off=$(tail -c +$((pos + 1)) "$log" | grep -a -b -o -F -m1 -- "$text" | head -n 1 | cut -d: -f1)
    if [ -n "$off" ]; then
      pos=$((pos + off + ${#text}))
      return 0
    fi
    i=$((i + 1))
    if [ "$i" -gt $((secs * 10)) ]; then
      echo "feeder: timed out after ${secs}s waiting for: $text" >"$dir/feeder.err"
      kill "$qpid" 2>/dev/null
      exit 1
    fi
    sleep 0.1
  done
}
feed() { printf "$1" >&3; }

day_before=$(date -u +%Y-%m-%d)

far=$(printf 'far%0200d' 0)
feeder() {
  # an unknown user, then four wrong passwords for a real one: the fourth failure locks the account
  # counted from power-on: every boot self-test runs before the prompt
  await "login: " 150 && feed 'ghost\n'
  await "Password: " && feed 'nosuchpassword\n'
  await "Login incorrect" 90
  for pw in wrongone wrongtwo wrongthree wrongfour; do
    await "login: " && feed 'alice\n'
    await "Password: " && feed "$pw\n"
    await "Login incorrect" 90
  done
  # the right password is refused while the account is locked, and says so
  await "login: " && feed 'alice\n'
  await "Password: " && feed 'wonderland\n'
  await "Login locked: too many failed attempts, try again in " 30
  sleep 4 # the first lock is 3 s
  await "login: " && feed 'alice\n'
  await "Password: " && feed 'wonderland\n'
  await "login: starting a session for alice" 90
  # the shell: one command per prompt
  await '$ ' && feed 'id\n'
  for c in 'pwd' 'echo written by alice > session-note' 'cat /etc/shadow' 'cat /etc/passwd | head -n 1' \
    'echo x > /etc/evil' 'echo x > /home/bob/intruder'; do
    await '$ ' && feed "$c\n"
  done
  # console editing through the real serial line: backspace (DEL), ^U, a line split across reads,
  # CR LF, two commands typed ahead, a line that is too long
  await '$ ' && feed 'echo hexx\177\177llo\n'
  await '$ ' && feed 'echo discarded\025echo killed\n'
  await '$ ' && feed 'echo par'
  sleep 1
  feed 'tial\n'
  await '$ ' && feed 'echo crlf\r\n'
  await '$ ' && feed 'echo one\necho two\n'
  await '$ '
  # a program that reads the terminal gets edited lines, and ^D ends its input
  await '$ ' && feed 'cat\n'
  sleep 1
  feed 'parroz\177t\n'
  await 'parrot' && feed '\004'
  await '$ ' && feed 'echo cat-status=$?\n'
  # what is typed ahead behind a program is for the program, not the next command
  await '$ ' && feed 'cat\ntyped-ahead for the program\n'
  await 'typed-ahead for the program' && feed '\004'
  # a program finds a terminal, and leaves it in a bad state
  await '$ ' && feed 'run sandbox-probe terminal\n'
  await '$ ' && feed 'echo terminal-status=$?\n'
  # ^C ends a program that prints without end, and one that never reads while its input is full
  await '$ ' && feed 'run sandbox-probe flood; echo not-reached\n'
  await 'flood flood'
  sleep 1
  feed '\003'
  await '$ ' && feed 'echo flood-status=$?\n'
  await '$ ' && feed 'run sandbox-probe deaf\n'
  await 'does not listen' && feed "$(printf '%07000d' 0)\n\003"
  await '$ ' && feed 'echo deaf-status=$?\n'
  # a program that has lost the terminal gets it again when it reads
  await '$ ' && feed 'run sandbox-probe gives-away\n'
  await 'the terminal is with the shell' && feed 'for the program\n'
  await '$ ' && feed 'echo gives-away-status=$?\n'
  # and a utility, which runs with a filter
  await '$ ' && feed 'sleep 60000\n'
  sleep 1
  feed '\003'
  await '$ ' && feed 'echo utility-status=$?\n'
  # a program from a file is a part of a pipeline like any other
  await '$ ' && feed 'run /bin/diskprog piped | cat > from-a-program; cat < from-a-program\n'
  # cursor keys, history and tab completion (escape sequences as a terminal sends them)
  await '$ ' && feed 'echo hist-one\n'
  await '$ ' && feed '\033[A\n'
  await '$ ' && feed 'echo abd\033[Dc\n'
  await '$ ' && feed 'xcho mid\033[H\033[3~e\033[Fdle\n'
  await '$ ' && feed 'echo down-restores-the-draft\033[A\033[B\n'
  await '$ ' && feed 'cat session-n\t\n'
  await '$ ' && feed 'ec\tcompleted-a-command\n'
  await '$ ' && feed 'cat /nonexistent5 2>&1\n'
  await '$ ' && feed 'X=viaconsole\n'
  await '$ ' && feed 'echo $X\n'
  await '$ ' && feed 'echo "today: $(uptime)"\n'
  await '$ ' && feed "$(printf 'echo %01050d' 0)\n"
  await '$ ' && feed "echo persist-$token > persist-token\n"
  await '$ ' && feed 'stat persist-token\n'
  await '$ ' && feed 'ln -s persist-token soft-link\n'
  await '$ ' && feed 'ln persist-token hard-link\n'
  # a redirect makes the file a link to nothing names; cp onto a link changes the file under all its names
  await '$ ' && feed 'ln -s fresh to-fresh; echo made-through-a-link > to-fresh; cat fresh\n'
  await '$ ' && feed 'echo old > one; ln one two; ln -s one three; echo copied-onto-a-link > new; cp new three; cat two\n'
  # programs from the filesystem (login-demo stored them): one that runs, one without the execute
  # bit, one that is not a program
  await '$ ' && feed "run /bin/diskprog one 'two words'\n"
  await '$ ' && feed 'echo disk-status=$?\n'
  await '$ ' && feed 'run /bin/noexec\n'
  await '$ ' && feed 'run /bin/garbage\n'
  # a program under a path of more than 200 characters
  await '$ ' && feed "mkdir $far; cp /bin/diskprog $far/prog; run $far/prog far\n"
  # a program of over 3 MiB: the shell reads all of it and the kernel starts it
  await '$ ' && feed 'run /bin/pad3\n'
  await '$ ' && feed 'echo pad-status=$?\n'
  # and one of over 20 MiB: the shell's buffer is given back as the program starts, so the two copies
  # do not add up in the session's memory quota
  await '$ ' && feed 'run /bin/pad20\n'
  await '$ ' && feed 'echo big-status=$?\n'
  # a program the session's shell starts is not given the console the shell reads
  await '$ ' && feed 'run sandbox-probe no-console\n'
  await '$ ' && feed 'echo console-probe=$?\n'
  # nor the shell's way to the login service, which gets her nowhere either
  await '$ ' && feed 'run sandbox-probe no-login-service\n'
  await '$ ' && feed 'echo login-service-probe=$?\n'
  await '$ ' && feed 'userdel bob\n'
  await '$ ' && feed 'useradd eve\n'
  # ps shows her her own processes and nobody else's
  await '$ ' && feed 'ps\n'
  # recalled from the history after the restart
  await '$ ' && feed 'echo typed-before-the-restart\n'
  # left running on purpose: the end of the session must end it
  await '$ ' && feed 'bg spin\n'
  await '$ ' && feed 'exit 0\n'
  await "login: done" 30
}
feeder &
fpid=$!
wait "$qpid" || status=$?
kill "$fpid" 2>/dev/null || true
exec 3>&-
# the output of the program that prints without end is some MiB
out=$(grep -a -v '^flood flood' "$log")
echo "$out"
if [ -s "$dir/feeder.err" ]; then
  cat "$dir/feeder.err"
  echo "boot test FAILED: the scripted console session stopped"
  exit 1
fi
if [ "$status" -ne 0 ]; then
  echo "boot test FAILED: qemu exited with status $status (124 = timeout/hang)"
  exit 1
fi
# a normal boot never takes a kernel exception or panic, whatever else it printed
if echo "$out" | grep -q '^\*\*\* \(EXCEPTION\|KERNEL PANIC\)'; then
  echo "boot test FAILED: the kernel took an exception or panicked"
  exit 1
fi
echo "$out" | grep -q "selftest: frame allocator + heap OK"
# all the RAM the device tree reports is the kernel's: the boot line, the allocator, and data in the last frame
echo "$out" | grep -q "^mm: higher-half kernel at .*, $ram_mib MiB RAM, "
echo "$out" | grep -q "selftest: RAM OK ($ram_mib MiB from the device tree, all of it in the allocator, the last frame 0x[0-9a-f]* holds data)"
echo "$out" | grep -q "selftest: timer IRQ OK"
echo "$out" | grep -q "selftest: scheduler OK"
if [ "$smp" = 1 ]; then
  echo "$out" | grep -q "^smp: 1 CPU online (single-CPU machine)"
else
  echo "$out" | grep -q "^smp: $smp CPUs online "
fi
echo "$out" | grep -q "selftest: smp OK ($smp CPU(s) online, threads ran on every CPU, timer ticks on every CPU, busy ticks per CPU "
echo "$out" | grep -q "selftest: kernel stack guard pages OK (1024 slots, boot stack guarded)"
# 1024 threads exist at once and run, the next spawn is refused, and stacks and frames come back
echo "$out" | grep -q "selftest: thread limit OK (1024 threads ran at once, the next spawn was refused, everything came back)"
echo "$out" | grep -q "selftest: shared-memory mapping OK (all or nothing on table allocation failure, page tables charged and released)"
echo "$out" | grep -q "hello from EL0!"
echo "$out" | grep -q "hello from a real ELF in EL0!"
echo "$out" | grep -q "data segment ok"
echo "$out" | grep -q "ptrcheck: all hostile pointers rejected"
echo "$out" | grep -q "ipc-demo: done"
echo "$out" | grep -q "init: crasher failed permanently after 3 restarts"
echo "$out" | grep -q "init: svc-ok ready"
echo "$out" | grep -q "init: svc-dep ready"
# a dependent starts only after its dependency reported ready
ok_line=$(echo "$out" | grep -n "init: svc-ok ready" | head -1 | cut -d: -f1)
dep_line=$(echo "$out" | grep -n "init: starting svc-dep" | head -1 | cut -d: -f1)
[ "$ok_line" -lt "$dep_line" ]
echo "$out" | grep -q "init: svc-late not ready after 200 ms, killing"
echo "$out" | grep -q "init: svc-late exited with status 137"
echo "$out" | grep -q "init: skipping svc-orphan: svc-late is not ready"
echo "$out" | grep -q "init: segv exited with status 139"
# EL0 touching the kernel's higher-half text is a permission fault (DFSC 0b0011xx), not just an unmapped address
echo "$out" | grep -q "user fault in pid [0-9]*: EC=0x24 ESR=0x9200000[def] ELR=0x[0-9a-f]* FAR=0xffffff8040080000"
echo "$out" | grep -q "selftest: higher-half map OK (.* pages audited, .* guard pages unmapped, .* text pages RX, no W+X, identity map removed)"
echo "$out" | grep -q "init: spin exited with status 137"
echo "$out" | grep -q "init: crasher failed with status 1, restart in 10 ms"
echo "$out" | grep -q "init: crasher failed with status 1, restart in 40 ms"
echo "$out" | grep -q "init: all services settled"
echo "$out" | grep -q "echo-client: capabilities, IPC and shared memory OK"
echo "$out" | grep -q "stress: 200 messages from 4 senders OK"
echo "$out" | grep -q "capfill: table limits enforced"
echo "$out" | grep -q "timeouts: recv/send/wait timeouts and kill rules OK"
# mmap, demand paging, munmap, mprotect
echo "$out" | grep -q "mmapcheck: mmap, demand paging, munmap and mprotect OK"
echo "$out" | grep -q "forkcheck: fork, copy-on-write and exec OK"
echo "$out" | grep -q "threadcheck: threads, mutexes and condition variables OK"
echo "$out" | grep -q "threadcheck: 5[0-9][0-9] threads ran at once in one process"
echo "$out" | grep -q "sigcheck: signals OK"
echo "$out" | grep -q "mtcheck: threads, mmap, fork and signals OK"
echo "$out" | grep -q "proccheck: threads act for their process, signals interrupt and reach them OK"
# process groups and sessions, stopping and continuing, on every CPU count the boot tests run with
echo "$out" | grep -q "jobcheck: groups, sessions, stop, continue and wait OK"
echo "$out" | grep -q "ttycheck: terminals, their keys, jobs, waits, ends, rights and limits OK"
echo "$out" | grep -q "selftest: mmap OK "
# FP/SIMD at EL0: two programs at once, each with its own registers (a wrong result exits non-zero and the boot test panics)
echo "$out" | grep -q "fpcheck: two programs did floating-point math at once, each got its own result and registers"
# a process cannot kill what it did not start (a sibling, its parent, a grandchild, itself): refused, and the victim lives on
echo "$out" | grep -q "killrules: a process can only kill its own children OK"
echo "$out" | grep -q "vfsd: serving"
echo "$out" | grep -q "vfs-client: misdeclared transfer buffers refused"
echo "$out" | grep -q "vfs-client: failed connections leave nothing behind"
echo "$out" | grep -q "vfs-client: file API OK"
echo "$out" | grep -q "vfs-client2: isolated session OK"
echo "$out" | grep -q "vfs-demo: file service OK"
echo "$out" | grep -q "lockcheck: a second process waited for the lock and got it when it was released"
echo "$out" | grep -q "lockcheck: the lock of a killed process was taken back"
echo "$out" | grep -q "lockcheck: advisory locks OK"
# console read: argument checks and timeouts (no input is fed at this point)
echo "$out" | grep -q "contest: console read argument and timeout checks OK"
# spawn arguments reach the program exactly as sent; hostile ones are refused (the exit status of
# argcheck is the real check, the lines show the console side)
echo "$out" | grep -q "args-demo: spawn arguments OK"
echo "$out" | tr -d '\r' | grep -q 'argcheck: \[empty-arg\] \[\] \[x\] \[\]$'
echo "$out" | tr -d '\r' | grep -q 'argcheck: \[utf8\] \[héllo\] \[日本\]$'
echo "$out" | tr -d '\r' | grep -q 'argcheck: \[one\]$'
# the programs run at once, and one of them prints a line long enough to be written in pieces, so another
# line can land in the middle of it: these are matched at the end of a line, not as whole lines
# a child reads the variables its parent set (argcheck exits 1 otherwise, which args-demo reports)
echo "$out" | tr -d '\r' | grep -q 'argcheck: env \[GREETING=hello\] \[EMPTY=\] \[A=b=c\]$'
echo "$out" | tr -d '\r' | grep -q 'argcheck:$'
# headless compositor scene rendered on aarch64 through wm + gfx; the checksum is the one the host tests pin
echo "$out" | grep -q "wm-demo: compositor scene checksum 5d7959f4ab195aef OK"
# the desktop (deskui: anti-aliased fonts, windows, dock, pointer) rendered on aarch64; same checksum as the host test
echo "$out" | grep -q "wm-demo: desktop scene checksum 15a3f0163f0e4a31 OK"
# scripted shell session (sh-demo stores userland/sh/session.sh as /test.sh, sh runs it): every line is an
# exact, whole-line match; the pids and tick counts in the ps lines are matched as numbers
# the serial console ends lines with CR LF; printf (not echo) keeps backslashes in the output intact
clean=$(printf '%s\n' "$out" | tr -d '\r')
sh_line() { printf '%s\n' "$clean" | grep -qxF -- "$1" || { echo "boot test FAILED: missing shell output line: $1"; exit 1; }; }
sh_re() { printf '%s\n' "$clean" | grep -qE -- "$1" || { echo "boot test FAILED: missing shell output matching: $1"; exit 1; }; }
for l in \
  "sh: session start" "/home/user" "hello world" "second line" "a.txt" "b.txt" \
  "-rw-r--r--       24 a.txt" "-rw-r--r--       24 b.txt" "c.txt" "user" \
  "2 4 24 docs/a.txt" "1 2 12" "pipeline-status=0" \
  "cat: /nonexistent: no such file or directory" "cat-status=1" \
  "mkdir: /home/user/docs: file exists" "mkdir-status=1" \
  "rm: docs: is a directory (use -r)" "rm-status=1" \
  "or-ran" "and-ran" 'single $? quoted double 1' \
  "sh: /test.sh:31: syntax error: unexpected EOF while looking for matching quote" \
  "wildcard docs first.txt" \
  "nosuchcmd: command not found (programs are started with 'run NAME')" "notfound-status=127" \
  "24576 /big10" "24576 /big11" "nested script ran" \
  "run-status=0" "run: nosuchprog: no such program" "  PID S   TICKS NAME" "killed-status=137" \
  "kill: 1: not a child of this shell (only processes it started can be killed)" \
  "glob /g/x.txt /g/y.txt" "sh: /g/*.zzz: no match (quote the word to use it literally)" "1 1 6" \
  "cat: write error: broken pipe" "broken-pipe-status=0" \
  "sh: ls: cannot start: too many open files" "emfile-status=1" "after-emfile" \
  "bgjob" "wait-status=0" "none" \
  "home" "test.sh" "sh: every utility ran" "sh: session end" "sh: script finished with status 0" "sh-demo: shell session OK"; do
  sh_line "$l"
done
# 255-byte names and a path of 15 of them, through sh, the utilities and vfsd
for l in "found at the end of a 3842-byte path" "h" "$(printf '%0255d' 0 | tr 0 n)" "3841" "long-paths-status=0"; do
  sh_line "$l"
done
# symbolic and hard links through sh, ln, readlink and vfsd; rm -r did not follow the link it removed
for l in "/ln-file" "read through a link" "lrwxrwxrwx        8 /ln-soft -> /ln-file"; do
  sh_line "$l"
done
sh_re '^/ln-hard: file, 20 bytes, mode 644, 2 links'
[ "$(printf '%s\n' "$clean" | grep -cxF "read through a link")" = 2 ] || { echo "boot test FAILED: rm -r removed the file a symbolic link named"; exit 1; }
sh_line 'sh: $HOME: variable is not set'
sh_line "err-status=1"
sh_line "cat: /nonexistent2: no such file or directory"
sh_line "cat: /nonexistent4: no such file or directory"
sh_line 'var=varvalue quoted varvalue single $V esc$V'
sh_line 'sh: $V: variable is not set'
# built-ins in a pipeline and with a redirect ("jobs" sees the shell's own background program)
sh_line "jobs-seen=1"
sh_line "built-ins: cd exit wait jobs help id sh run bg set unset useradd userdel passwd"
sh_line "uid=0 gid=0"
# command substitution: more than a pipe holds (/big9 is 12288 bytes), an output that is too long, a
# built-in's output, changes that stay inside, the status of an assignment, the deepest nesting
sh_line "12288"
sh_line 'sh: the output of $(...) is longer than 24576 bytes'
sh_line "subst-status=2"
sh_line "ls: /subst-no: no such file or directory"
for l in "varvalues: 9" "uid=0 gid=0 / /home/user" "assign-status=1" "eight deep"; do
  sh_line "$l"
done
sh_line "2"
# an error that was redirected never reached the console, and each message exists exactly once
for m in nonexistent2 nonexistent4; do
  [ "$(printf '%s\n' "$clean" | grep -cxF "cat: /$m: no such file or directory")" -eq 1 ] || { echo "boot test FAILED: /$m error not exactly once"; exit 1; }
done
sh_re '^\[[0-9]+\] spin$'
# 'r' = ready, 'R' = running on another CPU (with more than one CPU the background job is running, not queued)
sh_re '^ +[0-9]+ [rR] +[0-9]+ spin$'
# commands that must have been refused ran nothing
! printf '%s\n' "$clean" | grep -qxF -- "and-skipped" || { echo "boot test FAILED: the shell ran what follows a failed command and &&"; exit 1; }
! printf '%s\n' "$clean" | grep -qF -- "the shell failed" || { echo "boot test FAILED: the shell failed"; exit 1; }
# the session ran in order
a=$(printf '%s\n' "$clean" | grep -nxF "sh: session start" | head -1 | cut -d: -f1)
b=$(printf '%s\n' "$clean" | grep -nxF "killed-status=137" | head -1 | cut -d: -f1)
c=$(printf '%s\n' "$clean" | grep -nxF "sh: session end" | head -1 | cut -d: -f1)
[ "$a" -lt "$b" ] && [ "$b" -lt "$c" ] || { echo "boot test FAILED: the shell session ran out of order"; exit 1; }
# text login (scripted over the serial console by the feeder above): failures, lockout, then a session
# (the prompts have no newline, so other output can share their line: match text, not whole lines)
login_text() { printf '%s\n' "$clean" | grep -qF -- "$1" || { echo "boot test FAILED: missing login output: $1"; exit 1; }; }
login_text "authd: serving"
login_text "installer: created /etc/passwd, /etc/group and /etc/shadow for 4 accounts"
login_text "Login locked: too many failed attempts, try again in "
login_text "login: starting a session for alice"
# line editing through the real serial line: history (up recalls and reruns), left and delete keys,
# home and end, a draft that survives up and down, tab completion of a file name, 2>&1, variables
[ "$(printf '%s\n' "$clean" | grep -cxF "hist-one")" -eq 2 ] || { echo "boot test FAILED: history did not rerun the command"; exit 1; }
sh_line "abcd"
sh_line "middle"
sh_line "down-restores-the-draft"
[ "$(printf '%s\n' "$clean" | grep -cxF "written by alice")" -eq 1 ] || { echo "boot test FAILED: tab completion did not finish the file name"; exit 1; }
sh_line "cat: /nonexistent5: no such file or directory"
sh_line "completed-a-command"
# the terminal of the session: a program's lines, signals, streams
[ "$(printf '%s\n' "$clean" | grep -cxF "parrot")" -eq 1 ] || { echo "boot test FAILED: a program did not get the line that was typed for it"; exit 1; }
sh_line "cat-status=0"
sh_line "typed-ahead for the program"
sh_line "sandbox-probe: the terminal of a session OK, 80 by 24"
sh_line "terminal-status=42"
sh_line "flood-status=130"
sh_line "deaf-status=130"
sh_line "gives-away-status=42"
sh_line "utility-status=130"
! printf '%s\n' "$clean" | grep -qxF "not-reached" || { echo "boot test FAILED: ^C did not end the command line"; exit 1; }
sh_line "diskprog: running as uid 1000 class 2, arguments [piped]"
sh_line "viaconsole"
# command substitution at the console (the line as typed has a prompt before it)
sh_re '^today: up [0-9]+ ms$'
sh_line "made-through-a-link"
sh_line "copied-onto-a-link"
login_text "uid=1000 gid=100"
sh_line "diskprog: running as uid 1000 class 2, arguments [one] [two words]"
sh_line "disk-status=7"
sh_line "diskprog: running as uid 1000 class 2, arguments [far]"
sh_line "run: /bin/noexec: permission denied (not executable)"
sh_line "run: /bin/garbage: not a program this system can run"
if [ "${KTEST_NO_DISK:-0}" != 1 ]; then
  # a program of over 3 MiB read from the disk by the shell, checked byte for byte by the program
  sh_line "padprog: all of the file's data arrived"
  sh_line "pad-status=3"
  sh_line "big-status=20"
fi
login_text "cat: /etc/shadow: permission denied"
login_text "sh: /etc/evil: permission denied"
login_text "sh: line too long (at most 1000 characters); not run"
login_text "sandbox-probe: console input refused, also to what this program starts"
login_text "sandbox-probe: no way to the login service"
sh_line "console-probe=42"
sh_line "login-service-probe=42"
sh_line "userdel: bob: only root can change the accounts"
sh_line "useradd: only root can change the accounts"
if [ "${KTEST_NO_RNG:-0}" = 1 ]; then
  login_text "login-demo: adding an account SKIPPED: no random number source"
else
  login_text "login-demo: accounts are added and deleted by root's session and by nobody else"
  login_text "login-demo: passwords are changed by their owners, who say the old one, and by root"
fi
# a file that was just written has today's date, from the real-time clock (either day, over midnight)
sh_re "^/home/alice/persist-token: file, [0-9]+ bytes, mode 644, 1 links, modified ($day_before|$(date -u +%Y-%m-%d)) [0-9]{2}:[0-9]{2}:[0-9]{2} UTC\$"
# the `date` program prints the real-time clock's date and time (either day, over midnight)
sh_re "^($day_before|$(date -u +%Y-%m-%d)) [0-9]{2}:[0-9]{2}:[0-9]{2} UTC\$"
sh_re '^ +[0-9]+ [rRSBT] +[0-9]+ sh$'
! printf '%s\n' "$clean" | grep -qE '^ +[0-9]+ [rRSBT] +[0-9]+ (authd|vfsd|login|login-demo)$' || { echo "boot test FAILED: ps showed a user the system's processes"; exit 1; }
login_text "login: session ended (status 0)"
login_text "login: stopped 1 program(s) the session left running"
login_text "login-demo: login session OK"
login_text "selftest: login OK"
# the desktop Terminal's path without a display: kernel link to deskd, EL0 sh on a terminal as alice, file requests, identity
echo "$out" | grep -q "selftest: desktop session OK"
# unknown user and wrong password answer identically (5 refusals: ghost + four wrong passwords)
[ "$(printf '%s\n' "$clean" | grep -c '^Login incorrect$')" -ge 5 ] || { echo "boot test FAILED: expected 5 refusals"; exit 1; }
# the development passwords are never echoed or logged
for pw in wonderland nosuchpassword wrongone wrongtwo wrongthree wrongfour; do
  ! printf '%s\n' "$clean" | grep -qF -- "$pw" || { echo "boot test FAILED: a password appeared in the console output"; exit 1; }
done
echo "$out" | grep -q "selftest: ipc OK"
# kill takes effect by the next tick (however many processes are runnable) and returns the memory (no sleep-based settling)
echo "$out" | grep -q "selftest: kill OK (2 of 30 runnable processes gone by the next tick, frames returned)"
# spawn policy: an unprivileged process cannot start system programs, a spawn bomb and a spawn chain are stopped
echo "$out" | grep -q "sandbox: pid [0-9]* (class Session, uid 0, depth 1) may not start authd (system program)"
echo "$out" | grep -q "may not start sandbox-probe (job process limit)"
echo "$out" | grep -q "may not start sandbox-probe (spawn depth limit)"
echo "$out" | grep -q "sandbox-probe: unprivileged process confined"
echo "$out" | grep -q "sandbox-probe: spawn policy OK"
# a uid is set only through the checked kernel path, by a system process; an unprivileged process cannot choose one
echo "$out" | grep -q "sandbox: pid [0-9]* (class Session, uid 1000, depth 1) may not start sandbox-probe (only a system process may choose the uid of a child)"
echo "$out" | grep -q "sandbox: pid [0-9]* (class System, uid 0, depth 0) may not start sandbox-probe (not a valid uid)"
echo "$out" | grep -q "sandbox: pid [0-9]* started sandbox-probe as pid [0-9]* with uid 1000"
# the login session's shell is started as the user by the same path
echo "$out" | grep -q "sandbox: pid [0-9]* started sh as pid [0-9]* with uid 1000"
echo "$out" | grep -q "login: starting a session for alice (uid 1000)"
# the application had its session dropped 300 times, which is not worth 300 lines: 16 at once, then one a second
dropped=$(echo "$out" | grep -c "^vfsd: client .*, dropping session" || true)
[ "$dropped" -ge 1 ] && [ "$dropped" -lt 150 ] || { echo "boot test FAILED: the file service printed $dropped lines about dropped sessions"; exit 1; }
# sandboxed application: confined file session, no system program, no network, nothing outside its root changed
# SANDBOXING.md 9.1: every group of rows ran to its end, and every row by its name
for group in files handles processes memory messages services ambient bomb; do
  echo "$out" | grep -q "escape: $group: all [0-9]* attempts to get out were refused as specified" || { echo "boot test FAILED: the escape suite's group $group did not finish"; exit 1; }
done
for group in files handles processes memory messages services ambient; do
  echo "$out" | grep -qF "login-demo: after $group: nothing left behind, the services answer" || { echo "boot test FAILED: something was left behind after the escape suite's group $group"; exit 1; }
done
# what they were refused is in the audit log, and a flood of refusals neither fills it, nor holds anybody up, nor hides what comes behind it
echo "$out" | grep -qF "login-demo: audit log OK (every kind of refusal is there, a flood is cut short and counted, and hides nothing)" || { echo "boot test FAILED: the audit log"; exit 1; }
while IFS= read -r row; do
  echo "$out" | grep -q "escape: $row: [1-9][0-9]* attempts refused" || { echo "boot test FAILED: the escape suite did not run: $row"; exit 1; }
done <<'ROWS'
paths out of the root
links
own files cannot be given away or made setuid
root-only files stay closed
links that lead out are not followed
handles it was not given
forged and stale handles
rights and badges
what was lent and taken back
a full handle table
a login prompt printed by the kernel
system programs and other users
other processes
a spawn bomb
a memory bomb
shared memory
running data and writing code
a flood of messages
the login service
the service registry
requests to the file service
a login prompt on the console
the network
ambient calls
ROWS
echo "$out" | grep -q "login-demo: login and init started next to a spawn bomb"
# during a flood of messages, and during those of requests whose answers are taken never, and late
[ "$(echo "$out" | grep -c "login-demo: the file service answered 50 requests during the flood, the slowest in [0-9]* ms")" = 3 ] || { echo "boot test FAILED: the file service did not answer others during each of the three floods"; exit 1; }
echo "$out" | grep -q "login-demo: the sessions after a new holder of the channel start in empty places"
echo "$out" | grep -q "login-demo: the applications' control channel binds no system identity ([0-9]* refused)"
echo "$out" | grep -q "login-demo: sandboxed application stayed in its root"
# it had the kernel refuse 300 programs called "/login: " and the like: the name is printed as one escaped
# word that is cut (printf, not echo: the backslashes are part of it) and never followed by a colon, and
# only some of the lines appear
login_text 'may not start /login\x3a\x20 (job process limit)'
login_text 'may not start /\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20... (job process limit)'
login_text 'may not start /___________login (job process limit)'
! printf '%s\n' "$clean" | grep -qE 'may not start .*login:' || { echo "boot test FAILED: the kernel printed a login prompt for an application"; exit 1; }
[ "$(printf '%s\n' "$clean" | grep -c 'uid 10000, .* may not start /')" -lt 100 ] || { echo "boot test FAILED: every refusal of an application was printed"; exit 1; }
echo "$out" | grep -q "login-demo: a file was mapped, shared with a fork and written back"
if [ "${KTEST_NO_DISK:-0}" != 1 ]; then
  echo "$out" | grep -q "login-demo: a 20 MiB program ran from the disk"
else
  echo "$out" | grep -q "login-demo: no disk: the big program test is skipped"
fi
! echo "$out" | grep -q "a fake login prompt" || { echo "boot test FAILED: a program without the console capability wrote to the console"; exit 1; }
! echo "$out" | grep -q "escape: FAILED" || { echo "boot test FAILED: the sandboxed application reported a failed check"; exit 1; }
# per-job memory quota: the user's memory bomb ends at the limit, in an error
echo "$out" | grep -q "may not create shared memory: job memory quota (JobLimit)"
echo "$out" | grep -q "sandbox-probe: user process confined (no uid change, memory quota enforced)"
echo "$out" | grep -q "selftest: sandbox OK"
echo "$out" | grep -q "selftest: kill race OK"
echo "$out" | grep -q "sandbox-probe: kernel primitives OK"
echo "$out" | grep -q "sandbox-probe: a client of the file service was stopped 60 times in "
echo "$out" | grep -q "sandbox-probe: a client that took no answer was over after "
echo "$out" | grep -q "sandbox-probe: late answers of the file service OK"
# syscall filter, console and process-list checks are part of that probe; the fuzzer reports itself
! echo "$out" | grep -q "sandbox-probe: FAILED" || { echo "boot test FAILED: the sandbox probe reported a failed check"; exit 1; }
echo "$out" | grep -q "sandbox-probe: syscall fuzz OK ([0-9]* calls in [0-9]* ms)"
echo "$out" | grep -q "selftest: kernel primitives OK"
echo "$out" | grep -q "selftest: confinement OK"
echo "$out" | grep -q "exec-probe: programs from memory OK"
echo "$out" | grep -q "selftest: programs from memory OK"
echo "$out" | grep -q "selftest: kernel heap exhaustion OK"
[ "$(echo "$out" | tr -d '\r' | grep -cxF "sandbox-probe: long write line")" -eq 64 ] || { echo "boot test FAILED: a long console write lost or split lines"; exit 1; }
if [ "${KTEST_NO_DISK:-0}" = 1 ]; then
  echo "$out" | grep -q "selftest: virtio-blk SKIPPED: no virtio-blk device attached"
  echo "$out" | grep -q "^vfsd: no block device: files live in memory only"
else
  echo "$out" | grep -q "selftest: virtio-blk OK (.* sectors, first/last/middle patterned and restored"
  echo "$out" | grep -q "selftest: virtio-blk timeout OK"
  # the file service found the disk blank and formatted it; the image now holds a filesystem
  echo "$out" | grep -q "^vfsd: formatted a blank disk ($((disk_mb * 256)) blocks of 4096 bytes)"
  # once, and before anything mounted it; the restarts of the service later in this boot find it formatted
  first=$(printf '%s\n' "$clean" | grep -E "^vfsd: (formatted|mounted)" | sed -n 1p)
  case $first in "vfsd: formatted a blank disk"*) ;; *) echo "boot test FAILED: the first use of the blank disk was: $first"; exit 1 ;; esac
  [ "$(printf '%s\n' "$clean" | grep -c "^vfsd: formatted")" -eq 1 ] || { echo "boot test FAILED: the disk was formatted more than once"; exit 1; }
  echo "$out" | grep -q "^virtio-blk: flushed at shutdown"
  [ "$(cksum <"$disk")" != "$(head -c $((disk_mb * 1048576)) /dev/zero | cksum)" ] || { echo "boot test FAILED: nothing was written to the disk"; exit 1; }
fi
if [ "${KTEST_NO_NET:-0}" = 1 ]; then
  echo "$out" | grep -q "selftest: virtio-net SKIPPED: no virtio-net device attached"
  ! echo "$out" | grep -q "selftest: net DHCP OK" || { echo "boot test FAILED: DHCP worked without a network device"; exit 1; }
else
  # QEMU user networking is deterministic: fixed lease, gateway, DNS server and MAC
  echo "$out" | grep -q "^net: virtio-net up, mac 52:54:00:12:34:56"
  echo "$out" | grep -q "^net: DHCP lease 10.0.2.15 mask 255.255.255.0 gateway 10.0.2.2 dns 10.0.2.3 server 10.0.2.2 "
  echo "$out" | grep -q "selftest: net DHCP OK (ip 10.0.2.15 mask 255.255.255.0 gateway 10.0.2.2 dns 10.0.2.3 mac 52:54:00:12:34:56)"
  echo "$out" | grep -q "selftest: net ICMP OK (kernel ping 10.0.2.2 replied in [0-9]* ms)"
  # the EL0 ping tool: three replies out of three, then a success exit
  echo "$out" | grep -q "ping: PING 10.0.2.2 (default gateway)"
  echo "$out" | grep -q "ping: reply from 10.0.2.2: seq=1 time=[0-9]* ms"
  echo "$out" | grep -q "ping: 3/3 replies from 10.0.2.2"
  echo "$out" | grep -q "selftest: virtio-net OK (DHCP, ARP, ICMP echo from kernel and EL0)"
  # DNS depends on the host's resolver: the line must exist (answer or explicit error), its content is not asserted
  echo "$out" | grep -q "selftest: net DNS "
fi
# TCP: with an entropy source the loopback tests run even without a NIC; without one TCP fails closed
if [ "${KTEST_NO_RNG:-0}" = 1 ]; then
  echo "$out" | grep -q "^net: TCP disabled: no entropy source"
  echo "$out" | grep -q "^net: DNS disabled: no entropy source"
  echo "$out" | grep -q "^net: UDP sockets disabled: no entropy source"
  echo "$out" | grep -q "selftest: tcp SKIPPED: no entropy source"
  ! echo "$out" | grep -q "selftest: tcp OK" || { echo "boot test FAILED: TCP worked without an entropy source"; exit 1; }
else
  echo "$out" | grep -q "^net: TCP on (288 sockets, 48 per process, 16 KiB buffers each way, seed from virtio-rng)"
  echo "$out" | grep -q "^net: UDP on (64 sockets, 16 per process, 32 KiB queues)"
  echo "$out" | grep -q "nc: connection from 127.0.0.1:"
  echo "$out" | grep -q "^hello tcp"
  echo "$out" | grep -q "nc: received 9 bytes"
  echo "$out" | grep -q "netcheck: all socket checks passed"
  # six programs hold every socket that is not reserved for the system, each up to its quota
  echo "$out" | grep -q "^netcheck: 256 sockets at once in 6 programs"
  # one user's jobs stop at three quarters of those, and another user still gets one
  echo "$out" | grep -q "^netcheck: 192 sockets per user in 4 jobs, and another user has some"
  echo "$out" | grep -q "^netcheck: 42 UDP sockets per user in 3 jobs, and another user has some"
  # four processes of one job share its quota; a fork that accepts on its parent's listener is charged
  echo "$out" | grep -q "^netcheck: 128 TCP and 32 UDP sockets per job, and an accepted one counts for who accepts"
  echo "$out" | grep -q "selftest: tcp OK (loopback nc, socket API, errors, rights, net_ok ratchet, kill-safe, 256 at once"
  if [ -n "$http_port" ]; then
    # a program sends datagrams to the host and gets the answers
    echo "$clean" | grep -qxF "netcheck: datagrams of up to 1472 bytes went to the host and came back"
    echo "$out" | grep -q "selftest: net udp OK (datagrams through slirp)"
    # ten programs, one name each; the test's own DNS server answers only when it has all ten questions
    echo "$out" | grep -q "selftest: net dns OK (10 programs resolved names at the same time; 20 lookups of one job shared its 16 places)"
    for i in 0 1 2 3 4 5 6 7 8 9; do
      echo "$clean" | grep -qxF "n$i.ferrite.test has address 10.99.0.$i"
    done
    # one job asked for more than it may at once: some had to wait, all got their answer, and another job was not held up
    echo "$out" | grep -q "^netcheck: 20 lookups of one job and one of another at the same time"
    crc=$(cat "$dir/crc")
    echo "$out" | grep -q "wget: HTTP 200, 300000 bytes, crc32 $crc"
    echo "$out" | grep -q "selftest: net http OK (wget through slirp)"
    if [ -n "$tls_args" ]; then
      # the guest saw the server only through the pin: wget prints the authentication it achieved
      echo "$out" | grep -q "wget: TLS 1.3 .*, server authentication: Pinned"
      [ "$(echo "$out" | grep -c "wget: HTTP 200, 300000 bytes, crc32 $crc")" = 2 ]
      echo "$out" | grep -q "selftest: net https OK (wget --pin, TLS 1.3 through slirp)"
    else
      echo "$out" | grep -q "selftest: net https SKIPPED"
    fi
  else
    echo "$out" | grep -q "selftest: net http SKIPPED: no NIC"
    ! echo "$out" | grep -q "selftest: net dns OK" || { echo "boot test FAILED: names were looked up without a NIC"; exit 1; }
  fi
fi
# SYS_GETRANDOM: seeded from virtio-rng, or explicitly disabled (netcheck checks ENOTSUP in that case)
if [ "${KTEST_NO_RNG:-0}" = 1 ]; then
  echo "$out" | grep -q "^entropy: SYS_GETRANDOM disabled: no entropy source"
else
  echo "$out" | grep -q "^entropy: SYS_GETRANDOM seeded from virtio-rng"
fi
echo "$out" | grep -q "selftest: user mode OK"
if [ "${KTEST_NO_DISK:-0}" != 1 ]; then
  echo "$out" | grep -q "selftest: service supervision OK"
fi
echo "$out" | grep -q "dtb: .*memory (1073741824, $((ram_mib * 1048576)))"
echo "$out" | grep -q "Hello Ferrite"
# Second boot on the same disk image: the accounts the installer made and the files alice wrote are
# still there, nothing is formatted, the installer sees it already ran, and alice can log in with the
# password hash that was stored on the disk.
if [ "${KTEST_NO_DISK:-0}" != 1 ]; then
  log=$dir/log2
  fifo2=$dir/in2
  mkfifo "$fifo2"
  exec 3<>"$fifo2"
  pos=0
  feeder2() {
    await "login: " && feed 'alice\n'
    await "Password: " && feed 'wonderland\n'
    await "login: starting a session for alice" 90
    # the third line from the end of the last session
    await '$ ' && feed '\033[A\033[A\033[A\n'
    # the same file read twice, with the page cache counters before, between and after (one line: each
    # line typed is written to the history file)
    await '$ ' && feed 'df; cksum persist-token; df; cksum persist-token; df\n'
    await '$ ' && feed 'cat persist-token\n'
    await '$ ' && feed 'cat session-note\n'
    await '$ ' && feed 'readlink soft-link\n'
    await '$ ' && feed 'cat soft-link\n'
    await '$ ' && feed 'stat hard-link\n'
    await '$ ' && feed 'echo one file, two names > hard-link\n'
    await '$ ' && feed 'cat persist-token\n'
    await '$ ' && feed 'exit 0\n'
    await "login: done" 30
  }
  # shellcheck disable=SC2086
  timeout 180 qemu-system-aarch64 -M virt,gic-version=3 -cpu max -m 512M -nographic -semihosting $disk_args \
    -append "ferrite.login-test=1 ferrite.persist-check=1" -kernel target/aarch64-unknown-none-softfloat/$profile/kernel <"$fifo2" >"$log" 2>&1 &
  qpid=$!
  feeder2 &
  fpid=$!
  status=0
  wait "$qpid" || status=$?
  kill "$fpid" 2>/dev/null || true
  exec 3>&-
  out2=$(cat "$log")
  echo "$out2"
  if [ -s "$dir/feeder.err" ]; then
    cat "$dir/feeder.err"
    echo "second boot FAILED: the scripted console session stopped"
    exit 1
  fi
  [ "$status" -eq 0 ] || { echo "second boot FAILED: qemu exited with status $status (124 = timeout/hang)"; exit 1; }
  ! echo "$out2" | grep -q '^\*\*\* \(EXCEPTION\|KERNEL PANIC\)' || { echo "second boot FAILED: exception or panic"; exit 1; }
  clean2=$(printf '%s\n' "$out2" | tr -d '\r')
  p2() { printf '%s\n' "$clean2" | grep -qE -- "$1" || { echo "second boot FAILED: missing: $1"; exit 1; }; }
  p2 "^selftest: virtio-blk OK "
  # generation 1 is the empty volume a format makes: anything above it was committed by the first boot
  p2 "^vfsd: mounted the disk: filesystem check clean, generation ([2-9]|[1-9][0-9]+) "
  ! printf '%s\n' "$clean2" | grep -q "^vfsd: formatted" || { echo "second boot FAILED: the disk was formatted again"; exit 1; }
  p2 "^installer: already installed "
  ! printf '%s\n' "$clean2" | grep -q "installer: created" || { echo "second boot FAILED: the installer ran again"; exit 1; }
  printf '%s\n' "$clean2" | grep -qxF "persist-$token" || { echo "second boot FAILED: the token written by the first boot did not come back"; exit 1; }
  p2 "^written by alice$"
  p2 "^typed-before-the-restart$"
  [ "$(printf '%s\n' "$clean2" | grep -cxF "persist-$token")" = 2 ] || { echo "second boot FAILED: the symbolic link does not lead to the token"; exit 1; }
  p2 "^persist-token$"
  p2 "^/home/alice/hard-link: file, [0-9]+ bytes, mode 644, 2 links, modified ($day_before|$(date -u +%Y-%m-%d)) "
  p2 "^one file, two names$"
  p2 "^login-demo: /home/alice/session-note is owned by uid 1000 gid 100"
  p2 "^login-demo: /etc/shadow is mode 0600 owned by uid 50 gid 50"
  p2 "^selftest: login OK "
  p2 "^selftest: desktop persistence OK "
  p2 "^selftest: persistence OK "
  p2 "^virtio-blk: flushed at shutdown"
  # "cache: H blocks from memory, R read from disk, W written", three times: this boot had not read
  # the file, so the first read of it comes from the disk and the second does not
  set -- $(printf '%s\n' "$clean2" | sed -n 's/^cache: \([0-9]*\) blocks from memory, \([0-9]*\) read from disk, .*/\1 \2/p')
  [ "$#" -eq 6 ] || { echo "second boot FAILED: df did not print the cache counters three times"; exit 1; }
  [ "$4" -gt "$2" ] || { echo "second boot FAILED: the first read of a file did not read the disk ($2 -> $4)"; exit 1; }
  [ "$6" -eq "$4" ] || { echo "second boot FAILED: the second read of a file read the disk ($4 -> $6)"; exit 1; }
  [ "$5" -gt "$3" ] || { echo "second boot FAILED: the second read of a file was not counted as a cache hit ($3 -> $5)"; exit 1; }
  echo "page cache: $(($4 - $2)) block(s) read from disk by the first read of a file, $(($6 - $4)) by the second"
  echo "second boot passed: files, accounts and password hashes survived a reboot"

  # Third boot, without any boot argument, on a disk of random bytes: a normal boot must not write to
  # the disk at all, not even a test pattern that it restores (the modification time would show that).
  ro=$dir/ro.img
  dd if=/dev/urandom of="$ro" bs=1048576 count=8 2>/dev/null
  touch -t 200001010000 "$ro" "$dir/ro.stamp"
  sum=$(cksum <"$ro")
  status=0
  out3=$(timeout 180 qemu-system-aarch64 -M virt,gic-version=3 -cpu max -m 512M -nographic -semihosting \
    -drive if=none,id=d0,file="$ro",format=raw -device virtio-blk-device,drive=d0 \
    -kernel target/aarch64-unknown-none-softfloat/$profile/kernel </dev/null 2>&1) || status=$?
  echo "$out3"
  [ "$status" -eq 0 ] || { echo "third boot FAILED: qemu exited with status $status (124 = timeout/hang)"; exit 1; }
  echo "$out3" | grep -q "^selftest: virtio-blk OK (16384 sectors, read-only checks" || { echo "third boot FAILED: the read-only disk self-test did not run"; exit 1; }
  [ "$(cksum <"$ro")" = "$sum" ] || { echo "third boot FAILED: a boot without arguments changed the disk"; exit 1; }
  [ -z "$(find "$ro" -newer "$dir/ro.stamp")" ] || { echo "third boot FAILED: a boot without arguments wrote to the disk"; exit 1; }
  echo "third boot passed: a boot without arguments did not write to the disk"

  # The boots from here on are of a machine of their own: a new disk, always 512 MiB and an entropy device,
  # never a NIC. Only the number of CPUs is this configuration's. So one that differs from another in one
  # of those would boot the very same machines again; it leaves them to that one.
  if [ "${KTEST_NO_NET:-0}" = 1 ] || [ "${KTEST_NO_RNG:-0}" = 1 ] || [ "$ram" != 512M ]; then
    echo "fourth and later boots SKIPPED: the same machines as in the configuration without KTEST_NO_NET, KTEST_NO_RNG and KTEST_RAM, which boots them"
    echo "boot test passed"
    exit 0
  fi

  # Fourth and fifth boot: an image built without the development accounts, as a release is (this one
  # has the self-tests in it; scripts/desktop-test.sh boots the image without them). It
  # contains no password; the console asks for root's first one, stores it on a fresh disk, and the
  # next boot of that disk signs in with it.
  [ "${KTEST_NO_BUILD:-0}" = 1 ] || cargo build -p kernel --target aarch64-unknown-none-softfloat --features selftest --target-dir target/ktest-release-accounts
  image=target/ktest-release-accounts/aarch64-unknown-none-softfloat/debug/kernel
  ! grep -a -q -F wonderland "$image" || { echo "fourth boot FAILED: a development password is in an image built without them"; exit 1; }
  fresh=$dir/fresh.img
  dd if=/dev/zero of="$fresh" bs=1048576 count=8 2>/dev/null
  root_session() {
    await "Password: " && feed 'correct horse\n'
    await "login: starting a session for root (uid 0)" 90
    await '# ' && feed 'echo kept > /root/kept\n'
    await '# ' && feed 'cat /etc/shadow\n' # root may: see stored_with
    await '# ' && feed "${last:-exit 0\\n}"
    await "$(printf '\030\033\\\033[?1047l')" 30 # the start of what resets the serial terminal
    await "login: session ended (status 0)" 30
  }
  # root's password is stored with these parameters, as the shell of a boot that began with it shows
  stored_with() { # PARAMETERS LOG
    tr -d '\r' <"$2" | grep -a -qF "root:\$argon2id\$v=19\$$1\$"
  }
  # what a build without the development accounts hashes passwords with (OWASP's minimum or more)
  production='m=19456,t=2,p=1'
  feeder4() {
    await "New password: " 180
    # the system is installed and nobody has a password yet: kept for the seventh boot
    cp "$fresh" "$dir/unset.img"
    feed 'correct horse\n'
    await "Again: " && feed 'correct house\n'
    await "login: the passwords do not match"
    await "New password: " && feed 'correct horse\n'
    await "Again: " && feed 'correct horse\n'
    await "login: password set; sign in as root" 90
    await "login: " && feed 'root\n'
    await "Password: " && feed 'ferrite\n'
    await "Login incorrect" 90
    await "login: " && feed 'root\n'
    root_session
  }
  feeder5() {
    await "no display device: headless mode" 180
    await "login: " 120 && feed 'root\n'
    root_session
  }
  feeder6() {
    await "no display device: headless mode" 180
    await "login: " 120 && feed 'root\n'
    await "Password: " && feed 'correct horse\n'
    await "login: starting a session for root (uid 0)" 90
    for c in 'df' 'cat /root/kept' 'echo x > /root/ro-new' 'echo x >> /root/kept' 'touch /root/ro-touch' \
      'touch /root/kept' 'ln -s kept /root/ro-symlink' 'ln /root/kept /root/ro-hardlink' \
      'mkdir /root/ro-dir' 'mv /root/kept /root/ro-moved' 'rm /root/kept' 'cat /root/kept'; do
      await '# ' && feed "$c\n"
    done
    await '# ' && feed 'exit 0\n'
    await "login: session ended" 30
  }
  drive_opts=""
  # the self-tests run once with this image, in the fourth boot; the later ones are about the disk
  skip=""
  console_boot() { # FEEDER LOG: boots the image with the console login until the feeder is done
    log=$2
    : >"$log"
    fifo4=$dir/in-$1
    mkfifo "$fifo4"
    exec 3<>"$fifo4"
    pos=0
    timeout 480 qemu-system-aarch64 -M virt,gic-version=3 -cpu max -smp "$smp" -m 512M -nographic -semihosting \
      -drive if=none,id=d0,file="$fresh",format=raw$drive_opts -device virtio-blk-device,drive=d0 -device virtio-rng-device \
      -append "ferrite.login=1$skip" -kernel "$image" <"$fifo4" >"$log" 2>&1 &
    qpid=$!
    ( $1 ) || true
    kill "$qpid" 2>/dev/null || true
    wait "$qpid" 2>/dev/null || true
    exec 3>&-
    rm -f "$fifo4" # the same feeder can drive another boot
    cat "$log"
    if [ -s "$dir/feeder.err" ]; then
      cat "$dir/feeder.err"
      echo "$1 FAILED: the scripted console session stopped"
      exit 1
    fi
  }
  console_boot feeder4 "$dir/log4"
  grep -a -q "installer: created .* for root (no password yet" "$dir/log4" || { echo "fourth boot FAILED: the installer did not make a system without a password"; exit 1; }
  grep -a -q "^selftest: first password OK" "$dir/log4" || { echo "fourth boot FAILED: a first password was not set through the desktop's daemon"; exit 1; }
  grep -a -q "^authd: the first password is set, hashed with $production" "$dir/log4" || { echo "fourth boot FAILED: the login service of a release does not say that it hashes with the production parameters"; exit 1; }
  grep -a -q "^selftest: accounts OK" "$dir/log4" || { echo "fourth boot FAILED: an account was not added and deleted at the desktop"; exit 1; }
  echo "fourth boot passed: an image without development accounts has no password until one is chosen"
  skip=" ferrite.skip-selftests=1"
  console_boot feeder5 "$dir/log5"
  grep -a -q "^selftest: SKIPPED: boot argument ferrite.skip-selftests=1" "$dir/log5" || { echo "fifth boot FAILED: the self-tests ran again"; exit 1; }
  ! grep -a -q "This system has no password yet" "$dir/log5" || { echo "fifth boot FAILED: the chosen password was not kept"; exit 1; }
  stored_with "$production" "$dir/log5" || { echo "fifth boot FAILED: /etc/shadow does not hold a hash with the production parameters"; exit 1; }
  echo "fifth boot passed: the chosen password survived a reboot, hashed with the production parameters"
  cp "$fresh" "$dir/people.img" # for the eleventh boot

  # Sixth boot: the same disk, which now holds a filesystem, attached read-only. It is mounted and
  # served; every change is refused, and not one byte of the image is written.
  touch -t 200001010000 "$fresh" "$dir/fresh.stamp"
  sum=$(cksum <"$fresh")
  drive_opts=",readonly=on"
  console_boot feeder6 "$dir/log6"
  clean6=$(tr -d '\r' <"$dir/log6")
  p6() { printf '%s\n' "$clean6" | grep -qE -- "$1" || { echo "sixth boot FAILED: missing: $1"; exit 1; }; }
  p6 "^vfsd: mounted the disk read-only: filesystem check clean, generation [0-9]+ "
  p6 "^disk: 8192 KiB, [0-9]+ KiB free, read-only, generation [0-9]+$"
  [ "$(printf '%s\n' "$clean6" | grep -cxF "kept")" -eq 2 ] || { echo "sixth boot FAILED: a file of the read-only disk could not be read before and after the refused changes"; exit 1; }
  for what in "ro-new" "kept:" "ro-touch" "touch: /root/kept" "ro-symlink" "ro-hardlink" "ro-dir" "mv: " "rm: "; do
    printf '%s\n' "$clean6" | grep -i "read-only file system" | grep -qF -- "$what" || { echo "sixth boot FAILED: no read-only refusal mentioning $what"; exit 1; }
  done
  [ "$(cksum <"$fresh")" = "$sum" ] || { echo "sixth boot FAILED: the read-only disk image changed"; exit 1; }
  [ -z "$(find "$fresh" -newer "$dir/fresh.stamp")" ] || { echo "sixth boot FAILED: the read-only disk image was written to"; exit 1; }
  echo "sixth boot passed: a formatted read-only disk is served read-only"

  # Seventh to ninth boot: a disk whose password was hashed with weaker parameters, as every image
  # did once (here the kernel with the development accounts sets it). The next sign-in on an image
  # with the production parameters accepts it and stores it with those; after a reboot it still
  # signs in, and is not hashed again.
  fresh=$dir/unset.img
  drive_opts=""
  weak='m=4096,t=2,p=1'
  feeder7() {
    await "New password: " 180 && feed 'correct horse\n'
    await "Again: " && feed 'correct horse\n'
    await "login: password set; sign in as root" 90
  }
  feeder8() {
    await "no display device: headless mode" 180
    await "login: " 120 && feed 'root\n'
    # keys that were typed ahead in a session are not for the next prompt: no name is entered there
    last='exit 0\nghost\nghost\n'
    root_session
    last=''
    await "login: "
    sleep 2
    if tail -c +$((pos + 1)) "$log" | grep -a -q "Password: "; then
      echo "feeder: keys of a session reached the next sign-in" >"$dir/feeder.err"
      exit 1
    fi
    feed 'root\n'
    root_session
  }
  release_image=$image
  image=target/aarch64-unknown-none-softfloat/$profile/kernel
  console_boot feeder7 "$dir/log7"
  grep -a -q "^authd: the first password is set, hashed with $weak" "$dir/log7" || { echo "seventh boot FAILED: the password was not stored with the weaker parameters"; exit 1; }
  image=$release_image
  console_boot feeder8 "$dir/log8"
  # (the message can land behind the shell's prompt, so it is not looked for as a line)
  [ "$(tr -d '\r' <"$dir/log8" | grep -a -oF "authd: the password of root is now hashed with $production (it was $weak)" | wc -l)" -eq 1 ] || { echo "eighth boot FAILED: a password with a weak hash was not hashed again, once, at the sign-in"; exit 1; }
  # and four wrong passwords lock the account as the production policy says: for 30 s
  feeder9() {
    feeder5
    for pw in wrongone wrongtwo wrongthree wrongfour; do
      await "login: " && feed 'root\n'
      await "Password: " && feed "$pw\n"
      await "Login incorrect" 90
    done
    await "login: " && feed 'root\n'
    await "Password: " && feed 'correct horse\n'
    await "Login locked: too many failed attempts, try again in " 30
    await " seconds"
  }
  console_boot feeder9 "$dir/log9"
  # more than the 3 s of an image with the development accounts; the last attempt has to come within
  # 26 s of the fourth failure
  tr -d '\r' <"$dir/log9" | grep -a -qE "try again in ([4-9]|[1-2][0-9]|30) seconds$" || { echo "ninth boot FAILED: the lock is not the one of the production policy"; exit 1; }
  ! grep -a -q "authd: the password of root" "$dir/log9" || { echo "ninth boot FAILED: the stronger hash was not kept"; exit 1; }
  stored_with "$production" "$dir/log9" || { echo "ninth boot FAILED: /etc/shadow does not hold the stronger hash"; exit 1; }
  echo "ninth boot passed: a password with a weak hash was hashed again at the next sign-in, and the production lockout holds"

  # Tenth boot: the power went off right after the fourth failure was answered, and the lock is still
  # there. Its 30 s may have passed meanwhile; then the next failure locks again, which it would not do
  # if the four had been forgotten. So of two wrong passwords one is refused because of a lock.
  feeder10() {
    await "no display device: headless mode" 180
    for pw in wrongfive wrongsix; do
      await "login: " 120 && feed 'root\n'
      await "Password: " && feed "$pw\n"
      await "Login " 90
    done
    await "login: " 30
  }
  console_boot feeder10 "$dir/log10"
  grep -a -q "Login locked: too many failed attempts" "$dir/log10" || { echo "tenth boot FAILED: a restart forgot the failed sign-ins"; exit 1; }
  ! grep -a -q "authd: /var/lib/authd/lockout" "$dir/log10" || { echo "tenth boot FAILED: the stored failed sign-ins could not be used"; exit 1; }
  echo "tenth boot passed: an account that was locked is still locked after a restart"

  # Eleventh and twelfth boot: root makes an account, its owner signs in, and the power goes off. The
  # account is still there, is deleted, and cannot sign in any more. Its files stay and belong to
  # nobody else: neither its name nor its uid is given to a new account as long as they are there.
  fresh=$dir/people.img
  sign_in() { # NAME PASSWORD PROMPT
    await "login: " 120 && feed "$1\n"
    await "Password: " && feed "$2\n"
    await "login: starting a session for $1 " 90
    await "$3"
  }
  sign_out() {
    feed 'exit 0\n'
    await "login: session ended (status 0)" 30
  }
  new_account() { # NAME PASSWORD, at root's prompt
    feed "useradd $1\n"
    await "New password: " && feed "$2\n"
    await "Again: " && feed "$2\n"
  }
  new_password() { # PASSWORD, for a passwd that has just been typed (or has the old password)
    await "New password: " && feed "$1\n"
    await "Again: " && feed "$1\n"
    await "passwd: the password is changed" 90
  }
  feeder11() {
    await "no display device: headless mode" 180
    sign_in root 'correct horse' '# '
    new_account carol 'short'
    await "useradd: carol: a password has at least 8 characters" 30
    await '# '
    new_account carol 'battery staple'
    await "useradd: carol can sign in now (uid 1000, home /home/carol)" 90
    await '# '
    feed 'passwd carol\n'
    new_password 'from root'
    await '# '
    sign_out
    # her own she changes herself, and only with the old one
    sign_in carol 'from root' '$ '
    # what is typed while the old one is checked would be the new one: it is not shown, nor does it become a
    # command when the old one was wrong
    feed 'passwd\n'
    await "Current password: " && feed 'battery staple\ntyped too early\n'
    await "passwd: that is not the password" 90
    await '$ '
    feed 'cat .sh_history\n' && await '$ '
    # ^C at a question, or while the answer is checked, is for the whole command line
    feed 'passwd; echo went-on\n'
    await "Current password: " && feed '\003'
    await '$ ' && feed 'echo at-the-question=$?\n' && await '$ '
    feed 'passwd; echo went-on\n'
    await "Current password: " && feed 'from root\n\003'
    await "passwd: nothing was changed" 90
    await '$ ' && feed 'echo while-checked=$?\n' && await '$ '
    # the check of the old one takes a few tenths of a second: this comes in the middle, or else at the next
    # question, and is not shown at either
    feed 'passwd\n'
    await "Current password: " && feed 'from root\n' && sleep 0.05 && feed 'typed while checked\n'
    await "Again: " 90 && feed '\003'
    await "passwd: nothing was changed" && await '$ '
    feed 'passwd\n'
    await "Current password: " && feed 'from root\n'
    new_password 'battery staple'
    await '$ '
    for c in 'id' 'pwd' 'echo mine > note' 'userdel root'; do
      feed "$c\n" && await '$ '
    done
    sign_out
  }
  console_boot feeder11 "$dir/log11"
  clean11=$(tr -d '\r' <"$dir/log11")
  p11() { printf '%s\n' "$clean11" | grep -qxF -- "$1" || { echo "eleventh boot FAILED: missing: $1"; exit 1; }; }
  p11 "uid=1000 gid=1000"
  p11 "/home/carol"
  p11 "passwd" # in the history
  p11 "at-the-question=130"
  p11 "while-checked=130"
  ! printf '%s\n' "$clean11" | grep -qxF "went-on" || { echo "eleventh boot FAILED: a command ran after ^C at a password"; exit 1; }
  p11 "userdel: root: only root can change the accounts"
  echo "eleventh boot passed: root made an account and its owner signed in"
  feeder12() {
    await "no display device: headless mode" 180
    sign_in carol 'battery staple' '$ '
    feed 'cat note\n' && await '$ '
    sign_out
    sign_in root 'correct horse' '# '
    # the first line of the audit log is from the first boot of this disk; no development accounts
    feed 'head -n 1 /var/log/audit/log\n'
    await " boot pid=0 job=0 uid=0 class=system program=kernel call=0 detail=0x0" 30
    await '# '
    feed 'userdel carol\n'
    await "userdel: carol is deleted; its files stay, and still belong to uid 1000" 60
    await '# '
    new_account carol 'other password'
    await "useradd: carol: its home directory exists already" 60
    await '# '
    new_account dave 'other password'
    await "useradd: dave can sign in now (uid 1001, home /home/dave)" 90
    await '# '
    sign_out
    await "login: " && feed 'carol\n'
    await "Password: " && feed 'battery staple\n'
    await "Login incorrect" 90
    sign_in dave 'other password' '$ '
    feed 'cat /home/carol/note\n' && await '$ '
    sign_out
    # the first password was not for ever
    sign_in root 'correct horse' '# '
    feed 'passwd\n'
    await "Current password: " && feed 'correct horse\n'
    new_password 'better horse'
    await '# '
    sign_out
    await "login: " && feed 'root\n'
    await "Password: " && feed 'correct horse\n'
    await "Login incorrect" 90
    sign_in root 'better horse' '# '
    # for the thirteenth boot: a disk from before there was an audit log
    feed 'mv /var/log /var/old\n' && await '# '
    sign_out
  }
  console_boot feeder12 "$dir/log12"
  clean12=$(tr -d '\r' <"$dir/log12")
  p12() { printf '%s\n' "$clean12" | grep -qxF -- "$1" || { echo "twelfth boot FAILED: missing: $1"; exit 1; }; }
  [ "$(printf '%s\n' "$clean12" | grep -cxF "mine")" -eq 1 ] || { echo "twelfth boot FAILED: the new account's file did not survive, or somebody else read it"; exit 1; }
  p12 "cat: /home/carol/note: permission denied"
  for pw in 'battery staple' 'other password' 'from root' 'better horse' 'typed too early' 'typed while checked'; do
    ! printf '%s\n' "$clean11$clean12" | grep -qF -- "$pw" || { echo "twelfth boot FAILED: a password appeared in the console output"; exit 1; }
  done
  echo "twelfth boot passed: an account and its changed password outlived the power going off, a deleted one cannot sign in, and root changed its own password"

  # Thirteenth boot: that disk read-only, so there is no audit log and none can be made. The reason is
  # said, and people sign in.
  drive_opts=",readonly=on"
  feeder13() {
    await "no display device: headless mode" 180
    sign_in root 'better horse' '# '
    feed 'ls /var/log\n' && await "/var/log: no such file or directory" && await '# '
    sign_out
  }
  console_boot feeder13 "$dir/log13"
  tr -d '\r' <"$dir/log13" | grep -a -q "no audit log, /var/log/audit: .*; what is refused is not logged" || { echo "thirteenth boot FAILED: it does not say that there is no audit log"; exit 1; }
  echo "thirteenth boot passed: without an audit log, on a read-only disk, people can sign in"
fi
echo "boot test passed"
