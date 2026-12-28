# Architecture notes

How Ferrite is put together today. Planned changes are in [ROADMAP.md](ROADMAP.md) and are marked as plans here.

## What exists today

Working and tested:
- **Boot and memory:** higher-half kernel (TTBR1), W^X, no identity map, per-page audit at boot, frame allocator, heap, kernel stack guard pages.
- **Processes:** EL0 programs from ELF, built in or read from the filesystem (`run /path args`; the execute bit is checked by the shell only, there is no `chmod` utility, and a normal boot puts nothing in `/bin`), preemptive scheduler on all CPUs, kill, wait, timeouts.
- **IPC and capabilities:** endpoints, badges, rights that only shrink, shared memory, bounded tables, leak checks at the end of the boot test. Console input and console output are capabilities, `ps` shows a process only the processes of its own uid, and every process has a syscall filter that can only narrow.
- **Resource limits:** memory pages per job, processes per job and per user, endpoints, pipes and loans per process and per job, TCP and UDP sockets per process, per job and per user, a kernel heap reserve (unprivileged processes get ENOMEM before the heap runs out) and filesystem space per user.
- **File service:** `vfsd` with sessions per badge, bounded handle tables, access modes, shared-buffer transfers, permissions checked per path component. Symbolic and hard links, 255-byte names, 4096-byte paths, advisory file locks, modification times.
- **Users:** `authd` (Argon2id verified against RFC 9106 vectors), lockout, `login`, `sh`, uid/gid permission checks, home directories with mode 0700.
- **Storage:** a virtio-blk driver and `ffs` (copy-on-write, every block checksummed by its parent; crash-tested at every write). `vfsd` keeps names and inodes in memory and file contents on the disk behind a page cache, and commits a change before it answers the request that made it. The on-disk format is described in `libs/ffs/src/lib.rs`.
- **Network:** virtio-net, ARP, IPv4, ICMP, UDP, DHCP, DNS, TCP (NewReno, window scaling, RFC 5961, randomised ISNs from virtio-rng) and UDP with capability-style sockets (256 TCP and 56 UDP sockets at once, with quotas per process and per job), loopback, and the `nc`, `wget` (http, and https with an explicit `--pin`, `--ca-ed25519` or `--insecure`) and `host` tools (host-tested, boot-tested against QEMU user networking). Without virtio-rng sockets and DNS are off. No IPv6 or SACK; TLS 1.3 client only, Ed25519 certificates only.
- **GUI:** the desktop (`libs/deskui`, host-tested, anti-aliased fonts, native 2x rendering) boots to a graphical login (Argon2id, lockout, Shut down / Restart), then shows the session user in the top bar with a clock (RTC), power (QEMU: AC only), network and
  volume (no audio device: shown as such) tray, quick settings, minimise to the dock, Alt-Tab, and lock / log out (logging out of a locked session takes the password). The Terminal runs the EL0 `sh` on a terminal of its own as the signed-in user, and Files, Text Editor, Calculator and Settings work on the same file service through the session daemon `deskd`; files survive a reboot when there is a disk. If `vfsd`, `authd` or `deskd` dies, the desktop starts them again, up to five times in a row (not in an image without `dev-accounts` that has no disk, where the accounts die with them; the services of the `ferrite.login=1` console login are not supervised). The Editor saves a file in one step and never saves over a file that replaced the one it opened: it says so, and the next Ctrl+S writes the text as a copy in the home directory (also after the file service has been restarted). The names `.save~00` to `.save~99` in a home directory are reserved for saves in progress: at the first save of a session, empty ones are removed and ones with text in them (a save that was cut off) are renamed to a free `recovered-N.txt` in that directory.
  Limits: the compositor (`libs/wm`) and the desktop are not connected (the desktop is drawn by the kernel); the apps have no rename, copy or selection, and their settings are not saved; no audio driver, no battery on QEMU, no password change; the PSCI calls behind the power buttons are boot-tested, clicking the buttons is not.

Multi-CPU: the kernel starts the CPUs the device tree lists (PSCI) and schedules on all of them from one locked queue with three priority classes ([SMP.md](SMP.md)); the classes are weak by design (short aging) and have no host-independent test of their effect.

### Signing in

The desktop shows a login screen. `ferrite.login=1` (QEMU `-append`) starts the text login on the serial console instead. Both check the same
`/etc/shadow` through `authd`. With a virtio-blk disk the file service keeps its tree there (a blank disk is formatted on first boot, the accounts are
installed once); without one it is in memory and is gone at power off.

An image built without `dev-accounts` has one login account, root, and no built-in password. The login screen, or the console login, asks for root's
first password (at least 8 bytes) and stores it with a random salt, which needs `virtio-rng-device`. If a disk is attached but the file service cannot use
it, such an image refuses sign-in: it does not fall back to a fresh system in memory. An image with `dev-accounts` goes on in memory at the desktop; the
console login does not start on such a disk in either image.

Root adds and deletes accounts in the shell with `useradd NAME` and `userdel NAME`. They are built into the shell because they need the session's capability for
`authd`, which the shell gets from `login` or `deskd` (handle 2, send only) and hands to nothing it starts. Its badge is the session's id, so `authd` knows who
asks and does this only for a live session of root's; for any other request that capability is refused. A new account gets a uid above every one ever given out
(1000 to 9999), a group of its own and a home directory with mode 0700. An account that is signed in or has programs running cannot be deleted, nor can root or a
service's account. The files of a deleted account stay, and its name can be used again once its home directory is gone. At most 16 accounts can sign in, which is
what the login screen has places for.

`passwd` changes the password of whoever is signed in. It asks for the old one first, which `authd` checks and counts like a sign-in: wrong ones lock the name,
also for signing in. The old one is good for one attempt within 5 minutes; it is given back when no new one follows, and lost when somebody else changes the
password or when nobody takes the answer that it is right. `passwd NAME` is for root and needs no old password, unless the name is root's own. A new password from root ends a lock. Sessions that are open stay
open. A service's account cannot get a password. The change goes the way described next, like every change of an account.

An account is spread over three files that are only valid together. `authd` therefore writes a change whole to `/var/lib/authd/accounts` first (`libs/authd/src/accounts.rs`).
From then on it counts, and whoever reads the accounts looks there first. Then it is carried through to `/etc/passwd`, `/etc/group` and `/etc/shadow`; the installer
finishes that at the next boot if the power went off. If one of the three files was edited by hand since `authd` read it, a change is refused until the next start.
A file edited by hand while a change was still on its way into it is not overwritten either: the change counts, says on the console that it waits, and further
changes are refused until somebody undoes the edit and restarts. Only while none of the three files has the change yet can it be dropped instead, by deleting
`/var/lib/authd/accounts`; `authd` says so on the console when that is so. The memory of the ids given out goes with it: a new account can then get the id of a
deleted one, and with it the files that one left, so those have to be looked for first. Later that file must stay: without it the
three files do not go together, and `authd` does not start.

The development accounts are listed in the [README](../README.md#try-it). Passwords use Argon2id: 19 MiB and 2 passes (OWASP's minimum), and 4 MiB and 2 passes in an
image with `dev-accounts`, whose passwords are public anyway. A password is checked with the parameters its hash was stored with; if they are weaker than what the
image gives new passwords, `authd` hashes it again and stores it right after the next successful sign-in. Three wrong attempts
for a name are free. The 4th locks the name for 30 s, and each further one for twice as long as the one before, up to 15 minutes; while it is locked no
password is checked. A successful sign-in clears the count, and so does a day without a wrong attempt. Somebody at the keyboard can so try 9 passwords in the
first 16 minutes and 96 a day after that. One wrong attempt shuts the owner out for at most 15 minutes, but somebody who tries again each time a lock ends keeps them
out for as long as they go on. An image with `dev-accounts` starts at 3 s instead of 30.

The counts and locks survive a restart of `authd` and of the machine: `authd` stores them in `/var/lib/authd/lockout` before it answers a failed attempt, in
its own directory (0700, made by the installer, also on a disk that was installed before there was one). Locks go on by the real-time clock while the machine is off; if that clock
is behind, no time counts as passed. What is typed as a name may be a password, so names are stored as one of 1024 hash buckets, and after a restart every name goes on
from the highest count and the longest lock in its bucket, whether it is an account or not. A restart can therefore lock an account because of failures of another name in
its bucket. A name that has signed in since then is written down with a count of its own. If the file is damaged, `authd` says so and the first wrong password for a name
locks it until some time has passed. On a disk that is full or read-only it cannot be stored: `authd` says so, goes on counting in memory, tries again at the next attempt,
and a restart forgets what was not stored by then.

### Running a release image

`sh scripts/release.sh` builds HEAD without any feature into `dist/`: `ferrite-<version>-kernel.bin`, a blank `ferrite-<version>-disk.img` and
`SHA256SUMS`. With the desktop in a window:

```sh
qemu-system-aarch64 -M virt,gic-version=3 -cpu max -m 512M -kernel <kernel> -drive if=none,id=d0,file=<disk>,format=raw -device virtio-blk-device,drive=d0 -device virtio-rng-device -device virtio-gpu-device -device virtio-keyboard-device -device virtio-tablet-device -serial stdio
```

or in a terminal, with the login on the serial console:

```sh
qemu-system-aarch64 -M virt,gic-version=3 -cpu max -m 512M -kernel <kernel> -drive if=none,id=d0,file=<disk>,format=raw -device virtio-blk-device,drive=d0 -device virtio-rng-device -nographic -append ferrite.login=1
```

## Drivers, memory and display
- `virtio.rs`: shared virtio-mmio transport (legacy v1 + modern v2). The split virtqueue itself is `libs/virtq` (host-tested, `forbid(unsafe_code)`: descriptor allocation, publishing, completions with the device-written id and index checked), used by the blk, net, rng, gpu and input drivers; timeouts, waiting and notification are each driver's own.
- `virtio_net.rs`: virtio-net driver (polled, RX/TX queues, device-reported lengths validated). `netdev.rs`: owns the NIC and the `net::Stack` (`libs/net`: Ethernet, ARP, IPv4, ICMP echo, UDP and TCP with their sockets, DHCP client, DNS stub resolver, all host-tested), the `netd` thread, and the `SYS_NET_INFO`/`SYS_NET_PING` backends used by the EL0 `ping` program. The driver is in the kernel because EL0 cannot map device registers or obtain DMA memory (see ROADMAP history, M12).
- `gpu.rs`: virtio-gpu 2D driver. The host window size is read with GET_DISPLAY_INFO; a config-change event triggers a re-query, a new resource and a new scanout (live resize / fullscreen).
- `display.rs`: picks virtio-gpu, falls back to ramfb (fixed 1280x800). The UI renders at a logical size and is pixel-doubled when the screen is >= 2560x1400.
- `libs/kvm` (host-tested, `forbid(unsafe_code)`): higher-half layout (VA = KBASE + PA), checked address conversion, AArch64 descriptor encoding, the kernel page-table builder and a W^X auditor. `mm/mmu.rs` owns the static tables and system registers, `boot.rs` turns the MMU on and jumps to the higher half, and `mmu::selftest` re-audits the live tables at boot.
- `libs/gfx` (host-tested, `forbid(unsafe_code)`): software canvas over a `&mut [u32]`/`Vec<u32>` with clipping, alpha, anti-aliased rounded rects/strokes/soft shadows/discs/capsules, anti-aliased proportional and monospace text from baked font atlases (`font.rs`: measure, fit, ellipsize, wrap, sub-pixel pen, visible fallback box), the arrow pointer, and the legacy 8x8 font (only used by the `wm` demo scene). `gfx.rs` in the kernel just aliases it onto a heap `Vec`; `display.rs` copies only the damaged rectangles to the framebuffer. `libs/deskui` (host-tested, `forbid(unsafe_code)`): the desktop shell as a library: window state, focus, grabs, layout on a 4/8 px grid, theme, damage tracking (`wm::Region`), painting of bar/windows/dock/pointer and of the window contents (the apps' logic is `libs/apps`), plus the headless demo scene whose checksum the host tests and the boot test pin. `deskui` also owns the session state machine (login, desktop, lock screen), the tray and quick settings, minimise and Alt-Tab, and scales all painting by an integer factor (`Gx`, native 2x fonts). `libs/power` and `libs/audio` are the power-supply and audio-device abstractions (QEMU: AC online, no battery, no audio device). `desktop.rs` keeps only input mapping, acting on session events, the statistics gatherer and the link to the session daemon (below); `power.rs` issues PSCI off/reset.
- Real hardware note: DMA-visible buffers will need cache maintenance (not needed under QEMU TCG).

## App loading

Today: the desktop and its apps (`libs/deskui`, `libs/apps`) are linked into the kernel, and the userland programs (shell, utilities, services) are embedded in the kernel image as ELF bytes by `kernel/build.rs`. Changing any of them means building a new kernel image. `run /path` can start an ELF of up to 32 MiB from the file service (a session is also held to its job's memory quota, which a program of about 14 MiB reaches).

Planned ([#83](https://github.com/Himasnhu-AT/ferriteos/issues/83)): each app is a folder under `/apps/<Name>.app/` with a manifest, a binary and assets, started sandboxed by a launcher (`appd`) and drawing into a window from a user-space compositor. Services and system programs are loaded from `/system/`; the file service and what it needs to start come from a small boot image.

## Processes and system calls
- Terminals (#85): `kernel/src/tty.rs` has the object (two capabilities, waiting, signals, limits), `libs/tty` the line discipline and the rules for sessions and foreground groups, `libs/termios` the settings as programs see them. A call that a stop signal cuts short is made again when the process continues, and a process that was stopped while it waited for input takes none. The signal that stops a reader in the background is sent under the lock of the terminal, so a SIGCONT that follows a change of the foreground always comes after it. `login` and `deskd` hold the master side of a session's terminal and copy without waiting on either side (`libs/termios/src/keys.rs` keeps the keys that find no room); the shell and what it starts hold the slave side as handles 0 to 2 (`userland/src/stdio.rs`), and a program meant for people calls `stdio::attach` first.
- Memory and processes (#82): an address space is a set of regions (`kernel/src/mm/uspace/lazy.rs`) over page tables; pages are made at their first fault (anonymous memory is zero, shared-memory objects map their frames), charged to the job's quota then, and copy-on-write marks private pages after `SYS_FORK`. A process is one or more kernel threads that share its space, job and quota; the record of the first holds what the process owns (capabilities, filters, network right, confinement, parent), and the others (`SYS_THREAD`) use it (`sched::with_process`). An exec from another thread swaps the two records' roles and then ends the rest. `kernel/src/futex.rs` blocks threads on a word (shared-memory words are found by frame, others by space and address). `kernel/src/signal.rs` delivers signals by building a frame on the user stack on the way back to EL0 (from a system call, a resolved fault or the timer interrupt); the full register set is saved on every entry from EL0. A process belongs to a process group and a session (`libs/jobctl` has the rules, `sched.rs` the state, in the record of the first thread). SIGSTOP, SIGTSTP, SIGTTIN and SIGTTOU stop a process when they are sent: threads in user mode are interrupted, and every thread waits in one place, `signal::leave_kernel`, on its way back to EL0. A thread in a system call is not disturbed: it finishes the call and stops then, so it holds nothing while it is stopped. A request to a service and the wait for its answer can be one call (`SYS_CALL`), and a service never waits for a stopped client that uses it (one that sends and receives in two calls can be stopped in between, and the service gives its answer up after a time); signal handlers run after the answer for the same reason. SIGCONT continues, a parent can wait for both events (`SYS_WAIT` with flags), and SIGKILL and the end of the job reach a stopped process at once. User programs are built for the hard-float target (`aarch64-unknown-none`) and the kernel for the soft-float one, so the kernel never touches the FP/SIMD registers; those of every user thread are saved with it and in signal frames. The image window is 1 GiB at 4 GiB (stack 128 MiB in, shared-memory window 256 MiB in); `mmap` fills the space below it from 256 MiB up to 4 GiB.
- Signals and job control differ from POSIX in two small ways that are not intended: a signal to a child that has ended but was not waited for yet is refused (`ESRCH`; POSIX lets it succeed), and a process that is stopped while it exits can be reported as stopped before it is reported as ended.
- Desktop services: `kernel/src/deskd.rs` starts and supervises `deskd` (`userland/src/bin/deskd.rs`, protocol and logic in `libs/deskproto`). `deskd` starts `vfsd` (on the disk when one is attached), the installer and `authd`, puts sign-ins to `authd`, runs the session's `sh -t` on a terminal whose master side it keeps, and carries out the apps' file requests as the signed-in user. With `ferrite.login=1` the console login owns these services instead and no `deskd` is started.
- A system call passes three checks at the top of `syscall::dispatch`, in this order: the caller's syscall filter (`libs/sandbox/src/filter.rs`, EPERM), the kernel heap reserve (`kernel/src/mm/heap.rs`, ENOMEM for calls that create heap objects), and the call's entry in `libs/sandbox/src/authority.rs` (no entry: ENOSYS, or EPERM for a process with a filter; a gate the caller does not pass: EPERM). **A new system call needs an entry in that table**, naming what it requires of its caller; a compile-time assertion and `libs/sandbox/tests/dispatch.rs` compare the table with the kernel.
- A handle is a slot number and a count of the slot's uses (`libs/handles/src/lib.rs`): programs must not assume that handles are small or that a closed one comes back. A job of processes that are not system processes may send 10 000 messages per second; each process has 100 per second of its own besides; over that `SYS_SEND` and `SYS_CALL` are EAGAIN and nothing was sent, which `userland::send_timeout` and `userland::call` wait out within their timeout.
- Refusals are recorded in one place, after the call (`audit_refusal` in `kernel/src/syscall.rs`), and by `crate::audit::record` where a quota or the spawn policy refuses; what a job's records have not counted yet is recorded when its last process ends (`job_ended`). `auditd`, started by `deskd` or the console login, fetches the records (`SYS_AUDIT`) and adds a line for each to `/var/log/audit/log`. If it dies the program that started it starts it again, up to four times (`userland::Auditd`); sessions go on without it, and so does a machine whose disk has no place for the log.
- A capability can be lent and taken back (`SYS_LEND`; `libs/loans`, `sched::end_loan`). Each `Cap` names the loan it is on, if any; every look into a capability table ignores one whose loan is over, and ending a loan also searches all tables under the scheduler lock and drops what it finds outside of it. A system call notes the lent capabilities it works with (`sched::held`), which is how a blocked one is found and woken.
- The file service has two control channels: the unrestricted one, and one that binds only confined sessions of applications (uid 10000 and up; `userland::fs::AppControl`), which is what a program that starts applications is to be given.
- Services are found by name through a registry in the kernel (`kernel/src/service.rs`, `SYS_SERVICE`), and both registering and looking up need a capability for it, which `deskd` and the console login's supervisor get from the kernel. They register `authd`; the clients of today still get their endpoints from their parent.
- Console input is a capability the kernel gives only to the program that runs the login, which hands it to the login alone. Console output (`SYS_WRITE`) is one the kernel gives every program it starts; children have it from their parent, except a program that is started as a user, which has it only if it is handed over (nobody does that for a session: its programs print to the session's terminal, which the login shows on the console). Without it `SYS_WRITE` is `EPERM`, and what the program prints is lost.
- Programs are either embedded in the kernel image or started from bytes the caller has read (`SYS_SPAWN_IMAGE`, what `run /path` uses); both get the same policy, uid, quotas and confinement.
- The `selftest` cargo feature adds the boot self-tests, their hooks and the programs they run; a kernel without it contains none of them.
