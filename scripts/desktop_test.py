"""Boots the product kernel in QEMU and drives its desktop (over QMP) and its console login.
Run through scripts/desktop-test.sh.

usage: desktop_test.py DEV_KERNEL RELEASE_KERNEL [SCENARIO...]
"""
import calendar, json, os, re, shutil, socket, struct, subprocess, sys, tempfile, threading, time


class Failed(Exception):
    pass


class Machine:
    def __init__(self, kernel, disk=None, readonly=False, append="", extra=()):
        # short: a unix socket path is limited to about 100 bytes on macOS
        self.dir = tempfile.mkdtemp(prefix="fdt-", dir="/tmp" if len(tempfile.gettempdir()) > 60 else None)
        sock = os.path.join(self.dir, "qmp")
        args = [
            "qemu-system-aarch64", "-M", "virt,gic-version=3", "-cpu", "max", "-m", "512M",
            "-smp", os.environ.get("KTEST_SMP", "1"),
            "-display", "none", "-serial", "stdio", "-monitor", "none", "-semihosting",
            "-device", "virtio-gpu-device,xres=1280,yres=800", "-device", "virtio-keyboard-device",
            "-device", "virtio-tablet-device", "-device", "virtio-rng-device",
            "-qmp", "unix:%s,server=on,wait=off" % sock,
            "-kernel", kernel,
        ]
        args += extra
        if disk is not None:
            path = os.path.join(self.dir, "disk.img")
            with open(path, "wb") as f:
                f.write(disk)
            ro = ",readonly=on" if readonly else ""
            args += ["-drive", "if=none,id=d0,file=%s,format=raw%s" % (path, ro),
                     "-device", "virtio-blk-device,drive=d0"]
        if append:
            args += ["-append", append]
        self.log = bytearray()
        self.pos = 0
        self.cv = threading.Condition()
        self.p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.t = threading.Thread(target=self._read, daemon=True)
        self.t.start()
        self.qmp = None
        self.sockpath = sock

    def _read(self):
        while True:
            b = self.p.stdout.read1(4096)
            with self.cv:
                if not b:
                    self.cv.notify_all()
                    return
                self.log += b
                self.cv.notify_all()

    def text(self):
        with self.cv:
            return self.log.decode("utf-8", "replace")

    def expect(self, needle, secs=30):
        """Waits for the next occurrence of needle after the previous one."""
        n = needle.encode()
        end = time.monotonic() + secs
        with self.cv:
            while True:
                i = self.log.find(n, self.pos)
                if i >= 0:
                    self.pos = i + len(n)
                    return
                if b"*** KERNEL PANIC" in self.log or b"*** EXCEPTION" in self.log:
                    raise Failed("the kernel panicked while waiting for: " + needle)
                if b"selftest:" in self.log:
                    raise Failed("a product kernel ran a boot self-test while waiting for: " + needle)
                left = end - time.monotonic()
                if left <= 0:
                    raise Failed("timed out after %ss waiting for: %s" % (secs, needle))
                if self.p.poll() is not None and not self.t.is_alive():
                    raise Failed("QEMU ended (status %s) while waiting for: %s" % (self.p.returncode, needle))
                self.cv.wait(min(left, 0.5))

    def type(self, text):
        """Sends text to the serial console."""
        self.p.stdin.write(text.encode())
        self.p.stdin.flush()

    def expect_anywhere(self, needle):
        if needle not in self.text():
            raise Failed("the serial log does not contain: " + needle)

    def never(self, needle):
        if needle in self.text():
            raise Failed("the serial log contains: " + needle)

    def command(self, name, **arguments):
        if self.qmp is None:
            s = socket.socket(socket.AF_UNIX)
            s.connect(self.sockpath)
            self.qmp = s.makefile("rwb")
            json.loads(self.qmp.readline())  # greeting
            self._call("qmp_capabilities", {})
        return self._call(name, arguments)

    def _call(self, name, arguments):
        self.qmp.write(json.dumps({"execute": name, "arguments": arguments}).encode() + b"\n")
        self.qmp.flush()
        while True:
            r = json.loads(self.qmp.readline())
            if "error" in r:
                raise Failed("QMP %s: %s" % (name, r["error"]))
            if "return" in r:
                return r["return"]

    def close(self):
        self.p.kill()
        self.p.wait()
        shutil.rmtree(self.dir, ignore_errors=True)


BOOT_SECS = 240
MIB = 1024 * 1024


def unusable(kernel, disk, readonly=False):
    """A machine with a disk the file service cannot use must not offer to choose a password."""
    m = Machine(kernel, disk=disk, readonly=readonly)
    try:
        m.expect("desktop: ", BOOT_SECS)
        end = time.monotonic() + 60
        while "desktop: the disk cannot be used" not in m.text():
            m.never("desktop: asking for the first password")
            m.never("desktop: ready for sign-in")
            if time.monotonic() > end:
                raise Failed("the desktop never said that the disk cannot be used")
            time.sleep(0.2)
        time.sleep(3)
        m.never("desktop: asking for the first password")
        m.never("desktop: ready for sign-in")
        m.never("files in memory only")
    except Failed:
        print(m.text()[-4000:])
        raise
    finally:
        m.close()


def disk_garbage(dev, release):
    unusable(release, os.urandom(8 * MIB))


def disk_readonly(dev, release):
    unusable(release, bytes(8 * MIB), readonly=True)


def disk_too_small(dev, release):
    unusable(release, bytes(4096))


def disk_unusable_dev(dev, release):
    """With the development accounts such a machine stays usable, in memory, and never asks for a password."""
    m = Machine(dev, disk=os.urandom(8 * MIB))
    try:
        m.expect("desktop: session daemon ready, files in memory only", BOOT_SECS)
        m.expect("desktop: ready for sign-in", 30)
        m.never("desktop: asking for the first password")
    except Failed:
        print(m.text()[-4000:])
        raise
    finally:
        m.close()


def wait_for_lease(m):
    end = time.monotonic() + 30
    while "net: DHCP lease 10.0.2.15" not in m.text():
        if time.monotonic() > end:
            raise Failed("the network did not get its DHCP lease")
        time.sleep(0.2)


def console_login(dev, release):
    """With ferrite.login=1 there is one set of services, the console's, whatever the display shows. With
    ferrite.ntp=off nothing sets the clock, although there is a network."""
    m = Machine(release, disk=bytes(8 * MIB), append="ferrite.login=1 ferrite.ntp=off",
                extra=["-netdev", "user,id=n0", "-device", "virtio-net-device,netdev=n0"])
    try:
        m.expect("desktop: ", BOOT_SECS)
        m.expect("This system has no password yet", 120)
        time.sleep(8)
        m.never("desktop: asking for the first password")
        m.never("desktop: session daemon ready")
        if m.text().split("Hello Ferrite", 1)[1].count("authd: serving") != 1:
            raise Failed("more than one login service was started")
        m.expect_anywhere("desktop: sign-in is on the serial console")
        m.expect_anywhere("clock: ferrite.ntp=off: no time server is asked")
        wait_for_lease(m)
        time.sleep(3)  # with a lease the time client would speak up at once
        m.never("timed:")
        m.never("clock: set from")
    except Failed:
        print(m.text()[-4000:])
        raise
    finally:
        m.close()


class Screen:
    """Keyboard and pointer of a machine, whose screen is 1280x800 (see Machine)."""

    W, H = 1280, 800
    # the user menu: its button at the right end of the top bar, and its first two entries
    USER_BUTTON = (1248, 16)
    LOCK = (1224, 110)
    LOG_OUT = (1224, 142)

    def __init__(self, m):
        self.m = m

    def key(self, qcode):
        self.m.command("send-key", keys=[{"type": "qcode", "data": qcode}], **{"hold-time": 40})
        time.sleep(0.15)

    def enter(self, text):
        for ch in text:
            self.key(ch)
        self.key("ret")

    def click(self, at):
        x, y = at
        self.m.command("input-send-event", events=[
            {"type": "abs", "data": {"axis": "x", "value": x * 32767 // self.W}},
            {"type": "abs", "data": {"axis": "y", "value": y * 32767 // self.H}},
        ])
        time.sleep(0.4)
        for down in (True, False):
            self.m.command("input-send-event", events=[{"type": "btn", "data": {"down": down, "button": "left"}}])
            time.sleep(0.2)
        time.sleep(0.6)


def sign_in_lock_unlock(dev, release):
    """A wrong password is refused and the right one signs in, at the login screen and at the lock screen."""
    m = Machine(dev)
    s = Screen(m)
    password, wrong = "wonderland", "rabbithole"
    # the login service makes the next attempt wait after a failed one
    pause = 8
    try:
        m.expect("desktop: ready for sign-in", BOOT_SECS)
        time.sleep(2)
        s.key("down")  # from root, the first account, to alice
        s.enter(wrong)
        m.expect("desktop: sign-in refused")
        m.never("desktop: signed in")
        time.sleep(pause)
        s.enter(password)
        m.expect("desktop: signed in (uid 1000)")
        m.expect("desktop: session started")
        time.sleep(2)

        s.click(s.USER_BUTTON)
        s.click(s.LOCK)
        m.expect("desktop: locked")
        time.sleep(1)
        s.enter(wrong)
        m.expect("desktop: unlock refused")
        m.never("desktop: unlocked")
        m.never("desktop: logged out")
        time.sleep(pause)
        s.enter(password)
        m.expect("desktop: unlocked")
        time.sleep(1)

        s.click(s.USER_BUTTON)
        s.click(s.LOG_OUT)
        m.expect("desktop: logged out")
        time.sleep(2)
        # and the login screen works again
        s.key("down")
        s.enter(password)
        m.expect("desktop: signed in (uid 1000)")
        m.expect("desktop: session started")
        for typed in (password, wrong):
            m.never(typed)
    except Failed:
        print(m.text()[-4000:])
        raise
    finally:
        m.close()


def no_test_code(dev, release):
    """Neither image contains the self-tests or the programs and files that only they use."""
    markers = [
        "selftest:", "crasher", "sandbox-probe", "escape:", "diskprog", "stress-worker", "blocker-recv",
        "heap-probe", "exec-probe", "netcheck", "svc-orphan", "argcheck", "wm-demo", "sh-demo",
        "hello from EL0", "/etc/canary", "/bin/garbage",
    ]
    for kernel in (dev, release):
        with open(kernel, "rb") as f:
            image = f.read()
        found = [s for s in markers if s.encode() in image]
        if found:
            raise Failed("%s contains test code: %s" % (kernel, ", ".join(found)))
    with open(release, "rb") as f:
        if b"wonderland" in f.read():
            raise Failed("a development password is in the image built without them")


def serve_time(sock):
    """An NTP server with this machine's time. Before each answer it sends one with a wrong cookie and time; the
    first two questions get nothing else."""
    asked = 0
    while True:
        try:
            q, who = sock.recvfrom(512)
        except OSError:
            return  # closed: the scenario is over
        if len(q) != 48 or q[0] != 0x23:
            continue
        now = lambda ahead=0: struct.pack(">Q", int((time.time() + 2208988800 + ahead) * 2**32) % 2**64)
        head = struct.pack(">BBbbII4s8x", 0x24, 2, 0, -20, 0, 0, b"TEST")
        sock.sendto(head + bytes(8) + now(86400 * 400) * 2, who)
        asked += 1
        if asked > 2:
            sock.sendto(head + q[40:48] + now() + now(), who)


def console_session(dev, release):
    """ferrite.login=1 on the product: the disk and the network come up, the clock is set from a time server
    although the real-time clock is years behind, and a session works on the console."""
    ntp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ntp.bind(("127.0.0.1", 0))  # the guest reaches it as 10.0.2.2
    threading.Thread(target=serve_time, args=(ntp,), daemon=True).start()
    m = Machine(dev, disk=bytes(8 * MIB), append="ferrite.login=1 ferrite.ntp=10.0.2.2:%d" % ntp.getsockname()[1],
                extra=["-netdev", "user,id=n0", "-device", "virtio-net-device,netdev=n0",
                       "-rtc", "base=2001-02-03T04:05:06"])
    try:
        m.expect("virtio-blk: 16384 sectors", BOOT_SECS)
        m.expect("vfsd: formatted a blank disk", 120)
        m.expect("installer: created", 120)
        m.expect("login: ", 120)
        m.type("alice\n")
        m.expect("Password: ")
        m.type("wonderland\n")
        m.expect("login: starting a session for alice", 90)
        m.expect("$ ")
        start = m.pos
        m.type("ls /\n")
        m.expect("$ ")
        root = m.log[start:m.pos].decode("utf-8", "replace")
        if "home" not in root or "etc" not in root:
            raise Failed("ls / did not show the installed system: " + root)
        # what the scripted login scenario makes for itself has no place on a product disk
        for name in ("apps", "bin"):
            if name in root.split():
                raise Failed("the console login created /" + name)
        end = time.monotonic() + 120
        while "timed: the clock follows the time server" not in m.text():
            if time.monotonic() > end:
                raise Failed("the clock was not set from the time server")
            time.sleep(0.2)
        # it failed twice before, said so once, and did not touch the clock: it was still in 2001
        before = m.text().split("timed: the clock follows the time server", 1)[0]
        if before.count("the clock is left alone, trying again") != 1:
            raise Failed("not exactly one line says that the clock is left alone")
        changes = re.findall(r"clock: set from (\S+) \S+ UTC to (\S+) \S+ UTC by pid", before)
        if len(changes) != 1 or changes[0][0] != "2001-02-03" or changes[0][1] < "2025":
            raise Failed("the changes of the clock in the log are wrong: %s" % changes)
        start = m.pos
        m.type("date\n")
        m.expect("$ ")
        shown = re.search(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) UTC", m.log[start:m.pos].decode("utf-8", "replace"))
        if not shown:
            raise Failed("date printed no time")
        guest = calendar.timegm(time.strptime(shown.group(1), "%Y-%m-%d %H:%M:%S"))
        if abs(guest - time.time()) > 30:
            raise Failed("date printed %s, which is not the time" % shown.group(1))
        m.type("echo product-shell-ok > note\n")
        m.expect("$ ")
        m.type("cat note\n")
        m.expect("product-shell-ok")
        m.expect("$ ")
        m.type("exit 0\n")
        m.expect("login: session ended (status 0)")
        wait_for_lease(m)
    except Failed:
        print(m.text()[-4000:])
        raise
    finally:
        m.close()
        ntp.close()


SCENARIOS = [no_test_code, sign_in_lock_unlock, disk_garbage, disk_readonly, disk_too_small, disk_unusable_dev,
             console_login, console_session]


def main():
    dev, release, wanted = sys.argv[1], sys.argv[2], sys.argv[3:]
    unknown = set(wanted) - {s.__name__ for s in SCENARIOS}
    if unknown:
        sys.exit("desktop-test: no such scenario: " + ", ".join(sorted(unknown)))
    failed = 0
    for s in SCENARIOS:
        if wanted and s.__name__ not in wanted:
            continue
        t0 = time.monotonic()
        try:
            s(dev, release)
            print("desktop-test: %s OK (%.0fs)" % (s.__name__, time.monotonic() - t0), flush=True)
        except Failed as e:
            failed += 1
            print("desktop-test: %s FAILED: %s" % (s.__name__, e), flush=True)
    if failed:
        sys.exit(1)
    print("desktop test passed")


if __name__ == "__main__":
    main()
