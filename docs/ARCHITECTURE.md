# Architecture notes

How Ferrite is put together today. Planned changes are in [ROADMAP.md](ROADMAP.md) and are marked as plans here.

## What exists today

Working and tested:
- **Boot and memory:** higher-half kernel (TTBR1), W^X, no identity map, per-page audit at boot, frame allocator, heap, kernel stack guard pages.
- **Processes:** EL0 programs from ELF, built in or read from the filesystem (`run /path args`; the execute bit is checked by the shell only, there is no `chmod` utility, and a normal boot puts nothing in `/bin`), preemptive scheduler on all CPUs, kill, wait, timeouts.
- **IPC and capabilities:** endpoints, badges, rights that only shrink, shared memory, bounded tables, leak checks at the end of the boot test. Console input is a capability (console output is not), `ps` shows a process only the processes of its own uid, and every process has a syscall filter that can only narrow.
- **Resource limits:** memory pages per job, processes per job, a kernel heap reserve (unprivileged processes get ENOMEM before the heap runs out) and filesystem space per user.
- **File service:** `vfsd` with sessions per badge, bounded handle tables, access modes, shared-buffer transfers, permissions checked per path component. Symbolic and hard links, 255-byte names, 4096-byte paths, advisory file locks, modification times.
- **Users:** `authd` (Argon2id verified against RFC 9106 vectors), lockout, `login`, `sh`, uid/gid permission checks, home directories with mode 0700.
- **Storage:** a virtio-blk driver and `ffs` (copy-on-write, every block checksummed by its parent; crash-tested at every write). `vfsd` keeps names and inodes in memory and file contents on the disk behind a page cache, and commits a change before it answers the request that made it. The on-disk format is described in `libs/ffs/src/lib.rs`.
- **Network:** virtio-net, ARP, IPv4, ICMP, UDP, DHCP, DNS, TCP (NewReno, window scaling, RFC 5961, randomised ISNs from virtio-rng) with capability-style sockets, loopback, and the `nc`, `wget` (http, and https with an explicit `--pin`, `--ca-ed25519` or `--insecure`) and `host` tools (host-tested, boot-tested against QEMU user networking). Without virtio-rng TCP and DNS are off. No UDP sockets, IPv6 or SACK; TLS 1.3 client only, Ed25519 certificates only.
- **GUI:** the desktop (`libs/deskui`, host-tested, anti-aliased fonts, native 2x rendering) boots to a graphical login (Argon2id, lockout, Shut down / Restart), then shows the session user in the top bar with a clock (RTC), power (QEMU: AC only), network and
  volume (no audio device: shown as such) tray, quick settings, minimise to the dock, Alt-Tab, and lock / log out (logging out of a locked session takes the password). The Terminal runs the EL0 `sh` on pipes as the signed-in user, and Files, Text Editor, Calculator and Settings work on the same file service through the session daemon `deskd`; files survive a reboot when there is a disk. If `vfsd`, `authd` or `deskd` dies, the desktop starts them again, up to five times in a row (not in an image without `dev-accounts` that has no disk, where the accounts die with them; the services of the `ferrite.login=1` console login are not supervised). The Editor saves a file in one step and never saves over a file that replaced the one it opened: it says so, and the next Ctrl+S writes the text as a copy in the home directory (also after the file service has been restarted). The names `.save~00` to `.save~99` in a home directory are reserved for saves in progress: at the first save of a session, empty ones are removed and ones with text in them (a save that was cut off) are renamed to a free `recovered-N.txt` in that directory.
  A program of its own process can have a window too: `sketch`, in the dock, is one (see [Windows of programs](#windows-of-programs)).
  Limits: the built-in apps are part of the compositor, the program that draws the desktop; the apps have no rename, copy or selection, and their settings are not saved; no audio driver, no battery on QEMU, no password change; the PSCI calls behind the power buttons are boot-tested, clicking the buttons is not.

Multi-CPU: the kernel starts the CPUs the device tree lists (PSCI) and schedules on all of them from one locked queue with three priority classes ([SMP.md](SMP.md)); the classes are weak by design (short aging) and have no host-independent test of their effect.

### Signing in

The desktop shows a login screen. `ferrite.login=1` (QEMU `-append`) starts the text login on the serial console instead. Both check the same
`/etc/shadow` through `authd`. With a virtio-blk disk the file service keeps its tree there (a blank disk is formatted on first boot, the accounts are
installed once); without one it is in memory and is gone at power off.

An image built without `dev-accounts` has one login account, root, and no built-in password. The login screen, or the console login, asks for root's
first password (at least 8 bytes) and stores it with a random salt, which needs `virtio-rng-device`. If a disk is attached but the file service cannot use
it, such an image refuses sign-in: it does not fall back to a fresh system in memory. An image with `dev-accounts` goes on in memory at the desktop; the
console login does not start on such a disk in either image.

The development accounts are listed in the [README](../README.md#try-it). Passwords use Argon2id (4 MiB, 2 passes; below the 19 MiB recommendation because the hash was sized when a user image window was 8 MiB). The 4th wrong attempt locks the
name for 3 s, then 6 s, 12 s, ...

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
- `virtio_net.rs`: virtio-net driver (polled, RX/TX queues, device-reported lengths validated). `netdev.rs`: owns the NIC and the `net::Stack` (`libs/net`: Ethernet, ARP, IPv4, ICMP echo, UDP, DHCP client, DNS stub resolver, all host-tested), the `netd` thread, and the `SYS_NET_INFO`/`SYS_NET_PING` backends used by the EL0 `ping` program. The driver is in the kernel because EL0 cannot map device registers or obtain DMA memory (see ROADMAP history, M12).
- `gpu.rs`: virtio-gpu 2D driver. The host window size is read with GET_DISPLAY_INFO; a config-change event triggers a re-query, a new resource and a new scanout (live resize / fullscreen).
- `display.rs`: picks virtio-gpu, falls back to ramfb (fixed 1280x800). The framebuffer belongs to the kernel for good; the compositor's picture is copied into it, so the device never reads a process's memory and the kernel can take the screen over at any time (`clear`, `say`; a virtio-gpu that does not answer is reset). The UI renders at a logical size and is pixel-doubled when the screen is >= 2560x1400.
- `device.rs`, `SYS_DEVICE` (64): the screen, the input devices and the machine (statistics, power) for the compositor, each behind a capability of its own. The operations, records and limits are in `libs/devproto` (host-tested). A rectangle outside the screen, a picture of another size or mode, or an operation of another device is refused and shows nothing.
- `compositor.rs`: starts the compositor and keeps it running, see [The compositor](#the-compositor).
- `libs/kvm` (host-tested, `forbid(unsafe_code)`): higher-half layout (VA = KBASE + PA), checked address conversion, AArch64 descriptor encoding, the kernel page-table builder and a W^X auditor. `mm/mmu.rs` owns the static tables and system registers, `boot.rs` turns the MMU on and jumps to the higher half, and `mmu::selftest` re-audits the live tables at boot.
- `libs/gfx` (host-tested, `forbid(unsafe_code)`): software canvas over a `&mut [u32]`/`Vec<u32>` with clipping, alpha, anti-aliased rounded rects/strokes/soft shadows/discs/capsules, anti-aliased proportional and monospace text from baked font atlases (`font.rs`: measure, fit, ellipsize, wrap, sub-pixel pen, visible fallback box), the arrow pointer, and a legacy 8x8 font (which the kernel writes its one message on the screen with, when the compositor keeps failing). `libs/deskui` (host-tested, `forbid(unsafe_code)`): the desktop shell as a library: window state, focus, grabs, layout on a 4/8 px grid, theme, damage tracking (`wm::Region`), painting of bar/windows/dock/pointer and of the window contents (the apps' logic is `libs/apps`), plus the headless demo scenes whose checksums the host tests and the boot test pin. `deskui` also owns the session state machine (login, desktop, lock screen), the tray and quick settings, minimise and Alt-Tab, and scales all painting by an integer factor (`Gx`, native 2x fonts). `libs/power` and `libs/audio` are the power-supply and audio-device abstractions (QEMU: AC online, no battery, no audio device). `evdev.rs` maps the key and pointer numbers. `power.rs` in the kernel issues PSCI off/reset.
- Real hardware note: DMA-visible buffers will need cache maintenance (not needed under QEMU TCG).

## Windows of programs
A program draws its window itself, into shared memory, and talks to the window server over IPC. The protocol and its rules are the module documentation of `libs/wm/src/proto.rs`; `userland/window` is the client library and `userland/sketch` a small program that uses it.

- **Starting.** A click on a program in the dock makes the desktop pick a client number (never used twice) and ask `deskd` to start the program as the signed-in user, without network access and in a job of its own. All the program gets is a send capability to the window server whose badge is that number. When the program ends, `deskd` says so; when the server lets go of a client, `deskd` kills its job. Logging out, or the end of the shell, ends every program.
- **Messages.** Requests are IPC messages (hello, create, attach a buffer, commit a rectangle, detach, title, close). Replies and events (keys, pointer, focus, new size, "please close", buffer released) come back on a pipe that the client hands over in its hello. A window has two buffer slots; the server only reads them, a row at a time and with volatile reads, while it paints.
- **Who does what.** `libs/wm` (host-tested, fuzz target `wm`) decodes messages and keeps clients, windows, buffers and queues. `libs/deskui` (`host.rs`, host-tested) joins it to the desktop: focus, input, sizes, the dock. `userland/compositor/src/windows.rs` moves messages, copies pixels out of read-only mappings and writes pipes, in the desktop loop and without ever waiting for a program.
- **Hostile clients.** A client can name only its own windows. Buffers must have exactly the pages their size needs. A client that sends something that is not in the protocol, sends too many requests, does not read its pipe or closes it, does not answer a request to close for 5 s, or has no window for 20 s is dropped with its windows and killed; the others do not notice. Repaints that programs cause take at most about half of the desktop's time. A window that opens takes the focus only if the user started the program and has not pressed anything since. Nothing typed or clicked while the screen is locked reaches a program.
- **Limits.** 32 programs, 64 windows, 8 per program. Popups, a clipboard and a way for programs to start each other are #84.

### The compositor

`userland/compositor` is an ordinary process of the class `system` that draws everything on the screen and gets everything that is typed and pointed at: the login and lock screens, the windows, the built-in apps. The kernel has no desktop code.

- **Devices.** The drivers stay in the kernel. The kernel starts the compositor with three capabilities, for the screen, the input devices and the machine, that it cannot pass on; `sandbox::KERNEL_PROGRAMS` keeps every process, system processes included, from starting a second one. It draws into shared memory and names the rectangles that changed; the kernel checks them and copies them into its own framebuffer.
- **Trust.** Passwords pass through the compositor on their way to `authd`, so it is part of the trusted base, like `authd` itself. It prints nothing that was typed.
- **When it dies,** signed in or locked, the session is over. The kernel makes the screen black, kills everything the compositor started (`deskd`, the services, the session's programs), throws away what was typed meanwhile and starts a new one after a pause, which begins at the login screen: it is told nothing of the old session, so it cannot come back unlocked. Unsaved text in the Editor is lost. After six deaths in a row (each within two minutes of its start) the kernel gives up and says so on the screen.
- **Limits.** A compositor that hangs without ending is not noticed. It looks for input and changes every 10 ms instead of waiting for them.

## App loading

Today: the desktop's apps (`libs/apps`; not `sketch`) are linked into the compositor, and it and the other userland programs (shell, utilities, services) are embedded in the kernel image as ELF bytes by `kernel/build.rs`. Changing any of them means building a new kernel image. `run /path` can start an ELF of up to 32 MiB from the file service (a session is also held to its job's memory quota, which a program of about 14 MiB reaches).

Planned ([#83](https://github.com/Himasnhu-AT/ferriteos/issues/83)): each app is a folder under `/apps/<Name>.app/` with a manifest, a binary and assets (the format is in [APPS.md](APPS.md); `libs/bundle` reads and checks one, on the host so far), started sandboxed by a launcher (`appd`) and drawing into a window from a user-space compositor. Services and system programs are loaded from `/system/`; the file service and what it needs to start come from a small boot image.

## Processes and system calls
- Memory and processes (#82): an address space is a set of regions (`kernel/src/mm/uspace/lazy.rs`) over page tables; pages are made at their first fault (anonymous memory is zero, shared-memory objects map their frames), charged to the job's quota then, and copy-on-write marks private pages after `SYS_FORK`. A process is one or more kernel threads that share its space, job and quota; the record of the first holds what the process owns (capabilities, filters, network right, confinement, parent), and the others (`SYS_THREAD`) use it (`sched::with_process`). An exec from another thread swaps the two records' roles and then ends the rest. `kernel/src/futex.rs` blocks threads on a word (shared-memory words are found by frame, others by space and address). `kernel/src/signal.rs` delivers signals by building a frame on the user stack on the way back to EL0 (from a system call, a resolved fault or the timer interrupt); the full register set is saved on every entry from EL0. User programs are built for the hard-float target (`aarch64-unknown-none`) and the kernel for the soft-float one, so the kernel never touches the FP/SIMD registers; those of every user thread are saved with it and in signal frames. The image window is 1 GiB at 4 GiB (stack 128 MiB in, shared-memory window 256 MiB in); `mmap` fills the space below it from 256 MiB up to 4 GiB.
- Desktop services: the compositor starts and supervises `deskd` (`userland/src/bin/deskd.rs`; protocol, link and supervisor in `libs/deskproto`). `deskd` starts `vfsd` (on the disk when one is attached), the installer and `authd`, puts sign-ins to `authd`, runs the session's `sh -t`, starts the programs that have windows and carries out the apps' file requests as the signed-in user. With `ferrite.login=1` the console login owns these services instead and no `deskd` is started.
- A system call passes three checks at the top of `syscall::dispatch`, in this order: the caller's syscall filter (`libs/sandbox/src/filter.rs`, EPERM), the kernel heap reserve (`kernel/src/mm/heap.rs`, ENOMEM for calls that create heap objects), and the call's entry in `libs/sandbox/src/authority.rs` (no entry: ENOSYS; a gate the caller does not pass: EPERM). **A new system call needs an entry in that table**, naming what it requires of its caller; a compile-time assertion and `libs/sandbox/tests/dispatch.rs` compare the table with the kernel.
- Console input is a capability the kernel gives only to the program that runs the login. Console output (`SYS_WRITE`) needs no capability and is refused only to confined processes.
- Programs are either embedded in the kernel image or started from bytes the caller has read (`SYS_SPAWN_IMAGE`, what `run /path` uses); both get the same policy, uid, quotas and confinement.
- The `selftest` cargo feature adds the boot self-tests, their hooks and the programs they run; a kernel without it contains none of them.
