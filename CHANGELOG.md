# Changelog

All notable changes to Ferrite OS. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The project is pre-1.0: any minor
version may change the syscall ABI, the on-disk format and the manifest format.

## [Unreleased]

### Added
- Kernel: process groups, sessions, and stopping and continuing processes ([#85](https://github.com/Himasnhu-AT/ferriteos/issues/85)). `SYS_PROCESS_GROUP` (120) and `SYS_KILL_GROUP` (121) are new. A process puts its children only into a new group, its own, or one that has a child of it already, and a forked copy places itself only once; POSIX allows any group of the session. `SYS_KILL` accepts SIGSTOP; SIGTSTP, SIGTTIN and SIGTTOU stop a process by default (they ended it). SIGCONT can be sent to every process of the caller's session and job. `SYS_WAIT` takes flags (stopped and continued children too) and which child or group to wait for. `SA_NOCLDSTOP` is accepted. A filter that takes `SYS_KILL` away takes `SYS_KILL_GROUP` away too. A stopped process takes nothing from a pipe or the console. `ps` shows a stopped process as `T`.
- `SYS_CALL` (122) sends a request and waits for the answer in one call; the file-service client uses it. The process neither stops nor runs a signal handler in between. A filter that takes `SYS_SEND` or `SYS_RECV_REPLY` away takes it away too.
- Kernel: terminals ([#85](https://github.com/Himasnhu-AT/ferriteos/issues/85)). `SYS_TTY_OPEN` (123) makes a pair of handles, `SYS_TTY_CONTROL` (124) is their `ioctl` with the numbers of Linux; `SYS_STREAM_READ` and `SYS_STREAM_WRITE` move the bytes. Line editing, echo, raw mode, the keys that send signals, the controlling terminal and the foreground group. Changing a terminal takes a right of its own (`R_CONTROL`), and a system process cannot take one for its session. A process of another session than the one that has the terminal can write to it, not read or change it; in the background, ignoring SIGTTOU helps only a group that lent the terminal, and only the foreground and such a group can change the size. A terminal is lent through at most 16 groups, one inside the other (`EUSERS`).
- Network: 256 TCP sockets at once for programs (it was 8 for the whole system), and 32 more that only system processes can take. A process may have 48 (`SYS_SOCKET` and `SYS_ACCEPT` then return EMFILE) and a job 128; a connection counts until it is finished, not only until it is closed. A listener's backlog can be 16 ([#86](https://github.com/Himasnhu-AT/ferriteos/issues/86)).
- Network: UDP sockets for programs. `SYS_SOCKET` with argument 1 makes one, and the calls for TCP sockets work on it: `SYS_SOCK_SEND` takes a destination in its fifth argument, `SYS_SOCK_RECV` a place for the sender's address (`net_udp`, `sock_send_to` and `sock_recv_from` in the userland library). 64 in the system, 16 per process.
- Network: names are looked up at the same time, 32 in the system and 16 per job (it was one; a second lookup failed with EBUSY). One more waits for a place until its timeout; some places are kept for system processes and for jobs that have no lookup.
- TLS client: servers that answer with a HelloRetryRequest can be reached. The client offers NIST P-256 next to x25519 and switches to it when asked; `libs/crypto` has a constant-time P-256 key exchange for that.
- Kernel: memory and processes ([#82](https://github.com/Himasnhu-AT/ferriteos/issues/82)).
  - **mmap, munmap, mprotect** (`SYS_MMAP` 34, `SYS_MUNMAP` 36, `SYS_MPROTECT` 37): anonymous memory and shared-memory objects (private or shared views), mapped lazily (demand paging) anywhere from 1 MiB to 4 GiB and above; a program can use more than 1 GiB. A page-table change in a shared space is broadcast to every CPU.
  - **fork and exec** (`SYS_FORK` 53, `SYS_EXEC` 54): fork shares every private page copy-on-write; exec replaces the image (an embedded program or bytes in memory) and keeps pid, job and capabilities.
  - **Threads** (`SYS_THREAD` 38) that share the address space of their process, and **futexes** (`SYS_FUTEX` 39), also between processes over shared memory: mutexes and condition variables are built in user space.
  - **Signals** (`SYS_SIGACTION` 55, `SYS_SIGRETURN` 56, `SYS_SIGPROCMASK` 57; `SYS_KILL` takes a signal number): handlers run on the way back to user mode, also for a program that never makes a system call; a wait that a signal reaches (sleep, futex, receive and send, wait, pipe, console, socket) returns EINTR, or with SA_RESTART is made again (a futex wait too when it has no time limit; `sleep` always returns EINTR, as on Linux). Such a call that a stop or a signal without a handler cut short is made again as well, with its whole timeout. The others (`sleep`, a futex wait with a time limit, connect, ping and resolve) return EINTR when a stop signal that was sent to the waiting thread itself (`SYS_THREAD` operation 3) reaches them. SIGCHLD when a child ends, SIGSEGV for a refused access (a memory-quota refusal included), and an alternate stack (`SYS_SIGALTSTACK` 58).
  - What a process owns (capabilities, filters, network right) is shared by its threads: any thread can spawn, fork, wait, kill and exec; an exit or fault in any thread ends the process. A job may hold 32 processes, and 512 processes and threads together. A signal can be sent to one thread of the own process (`SYS_THREAD` operation 3).
  - **mmap of a file** (`File::map` in the userland library): private, or shared with forked processes and written back with `sync`. The file is read when it is mapped, not page by page.
  - **Floating point and SIMD** registers are saved and restored per thread, so two user programs can do float math at once on several CPUs. User programs are built for the hard-float target (`aarch64-unknown-none`), so the compiler may use these registers; the kernel stays soft-float.
  - The kernel reads the RAM size from the device tree (`-m 4G` gives 4 GiB), has 1024 threads (it had 128; unprivileged processes are limited to 128), keeps programs of up to 32 MiB (it was 1 MiB) when they are run from the filesystem, and has `date` (the clock) and environment variables for spawned programs (`spawn_args_env`).
  - Tests: `mmapcheck`, `forkcheck`, `threadcheck`, `sigcheck`, `fpcheck`, `proccheck`, `killrules` (a process cannot kill what it did not start) and `mtcheck` (threads, mmap, fork and signals together) run in the boot test on 1, 2 and 4 CPUs; the boot-test disk is 64 MiB and holds a 3 MiB and a 20 MiB program that run from it.
- A new filesystem (`ffs` version 2): copy-on-write, every block checksummed, files stored individually behind a page cache and limited by the size of the disk. **Disks formatted by earlier builds are refused** (and left untouched); delete `target/disk.img` to get a new one. A disk attached with `readonly=on` is served read-only.
- The shell has command substitution, `echo "today: $(uptime)"`, and `${NAME}` ([#85](https://github.com/Himasnhu-AT/ferriteos/issues/85)). The output is one word, at most 24 KiB; `bg` and `&` cannot be used inside `$(...)`. The words of a line can have 96 KiB in all, and a pipeline 32 commands.
- Each session has a terminal of its own, on the serial console and in the desktop's Terminal: **Ctrl+C ends the program that runs** and the rest of the command line, also when the program prints without end or does not read, and programs can switch line editing and echo off and learn the size of the window. The settings a program leaves behind are undone. When a byte is lost on the serial line while somebody signs in, the rest of that line is thrown away and not shown; it could be the end of a password. Ctrl+Z does nothing, and there is no `fg`, nor a `bg` that continues a stopped job. `run` works in pipelines, with redirects and in `$(...)`. `sh -i` is gone; `sh -t HOME` with a terminal as handle 1 is the interactive shell. A program that prints with `SYS_WRITE` alone prints nothing in a session: its output is handle 1 (`stdio::attach` in the userland library).
- The shell keeps its history across sessions, in `~/.sh_history`, except lines that begin with a space. `ls` hides names that begin with a dot; `ls -a` shows them. When the file service is late for one line, that line is written with a later one; the history does not end.
- A program that the file service answered too late can go on: only that request fails (`ETIMEDOUT`), and a file it opened is closed again. Before, the service ended the session at the next one.
- The shell refuses a line with more than 1500 words and operators and goes on with the next one. A script with 64 KiB of `a;` in a line used up its memory and ended it.
- Tab completes command names in the shell where a command starts, also after `|` and `$(`.
- Shell built-ins work in pipelines and with `>` and `>>`: `jobs | grep spin`, `help > file`.
- The shell accepts command lines of up to 1000 characters (it was 200). A disk of 128 MiB or more can hold about 60 000 files (it was half of that): names are kept in the file service's memory. A commit whose superblock write the disk dropped is reported.
- Symbolic and hard links (`ln`, `ln -s`, `readlink`), names up to 255 bytes and paths up to 4096 (also for `run` and in the Files app), `cp` onto a link or a file with several names, advisory file locks, modification times from the real-time clock, `cksum` and `df`. New system calls: `SYS_CLOCK` (51), `SYS_PEER_DEAD` (52).
- Tests: QEMU is killed in the middle of replacing a file (`scripts/powercut-test.sh`), a large file is compared across a reboot (`scripts/bigfile-test.sh`), and the disk format is fuzzed (`ffs` target).
- `useradd NAME` and `userdel NAME` in the shell, for root: a new account has a password (typed twice, not shown), a group of its own and a private home directory, and can sign in at once; the login screen lists it as soon as root has signed out. Deleting an account leaves its files, and its uid is not used again. At most 16 accounts can sign in. A power cut during a change leaves the old accounts or the new ones. `passwd` changes one's own password (it asks for the old one, and wrong answers count like failed sign-ins), and `passwd NAME`, for root, anybody else's. Nothing that is typed until they are done is shown; ^C ends them and the rest of the command line, and when they fail, what was typed ahead is thrown away. All three work at the terminal only: in a pipeline, in the background, in `$(...)` or with a redirect the shell refuses them and says why.
- Files saved at the desktop are kept on the virtio-blk disk and survive a reboot. The console login and the desktop check the same `/etc/shadow` through `authd`.
- First boot without built-in passwords: an image built without the `dev-accounts` feature has only a root account and asks for its password at the login screen or the console login.
- `run /path args` in the shell starts a program from a file on the file service (at most 32 MiB; the shell checks the execute bit). New system calls behind it and the items under Security: `SYS_SPAWN_IMAGE` (35), `SYS_FILTER` (33), `SYS_RECV_REPLY` (32), `SYS_SHM_MAP_EXACT` (29), `SYS_KILL_JOB` (30), `SYS_SPAWN_CAPS_USER` (31).
- The desktop restarts `vfsd`, `authd` and its session daemon when one of them dies, with a growing pause, and gives up after five failures in a row (an image without `dev-accounts` and without a disk is not restarted).
- `scripts/desktop-test.sh`: a boot test of the product kernel (desktop sign-in, lock, unlock and log out over QMP; unusable disks; the console login).
- `libs/virtq`: one host-tested split virtqueue shared by the virtio-blk, net, rng, gpu and input drivers.
- CI: a Miri job over a subset of the host-tested crates, all twelve cargo-fuzz targets, supply-chain checks for the userland workspace, and a system-call fuzzer in the boot test.
- Release tooling: `scripts/release.sh` builds the kernel image and a blank data disk reproducibly and writes `SHA256SUMS`
  (`--verify` rebuilds from scratch and compares; the build uses a fixed stage directory because cargo hashes absolute paths of out-of-workspace path dependencies into symbols). A tag `v*` runs the release workflow.
- CI: stable toolchain job next to the pinned one, boot-test matrix (test kernel in the debug and release profiles; with and
  without disk, NIC and entropy device), userland clippy, a reproducibility check, and an unsafe ratchet (`scripts/check-unsafe.sh`).
- `KTEST_PROFILE=release` runs the boot test against the test kernel built in the release profile.

### Changed
- The syscall filter covers call numbers 0 to 127 (it was 0 to 63). `SYS_FILTER` takes the mask of calls 64 to 127 in x2 and returns that half in x2, as does `SYS_SANDBOX_INFO` selector 2; a caller that leaves it zero gives those calls up.
- Release builds keep arithmetic overflow checks (kernel and userland); an overflow is a fail-stop panic, not a silent wrap.
- The boot self-tests, the scripted scenarios and the programs they run are behind the `selftest` cargo feature. Without it the kernel boots straight to the desktop or the console login. `scripts/release.sh` refuses an image that contains self-tests or development accounts.
- The public development accounts exist only with the `dev-accounts` feature (`cargo kbuild` and `cargo krun` enable it).
- Home directories are created with mode 0700, and `cp` gives a copy under a new name the source's permission bits.
- The Editor saves through a temporary file and replaces the contents of the target in one request; a new document never takes the name of an existing file. Log out, Shut down and Restart ask first when the Editor holds unsaved text.
- With `ferrite.login=1` sign-in is on the serial console only; the desktop does not start a second set of services.
- A TCP socket is single use: once connected or accepted it cannot connect, bind or listen again. DNS needs virtio-rng, like TCP.

### Removed
- `libs/widget` and `libs/session`, which nothing used, and the in-kernel shell in `libs/fsh`; `libs/fsh` is now only the parser that the userspace shell uses.

### Fixed
- A program that gets signals all the time no longer waits for ever for a file service that does not answer: a request ends with `ETIMEDOUT` after about 4 seconds, however many signals are handled meanwhile.
- Data loss: a normal boot no longer writes test patterns to the disk; a failed `cp` keeps the existing destination; an Editor whose open failed no longer saves over the file; a first format or an installation interrupted by a power cut is finished on the next boot.
- A slow virtio-blk request no longer marks the disk broken until reboot (the driver sleeps, times out after 10 s and waits for the outstanding request before the next one).
- Kernel: a kill that raced with the victim going to sleep was lost; senders to a server that had exited waited forever; an interrupt during entry to a new thread could replace its user entry point; TPIDR_EL0 was not switched between threads.
- Network: a 1518-byte VLAN frame panicked the kernel; a DNS or ping answer could be delivered to another process; a DHCP client that had given up never tried again; a new connection from the same address and port could take the place of a socket in TIME-WAIT that a program had shut down but not closed.
- Desktop: background programs outlived their session; a late message from one session could act on the next user's session.

### Security
- A user other than root can have at most 192 TCP and 42 UDP sockets in all jobs together, so somebody signed in twice cannot take every socket there is.
- What a program is given can be taken back: `SYS_LEND` (106) lends a capability, and ending the loan closes every copy of it, wherever it was passed on, and ends calls that wait with one. Shared memory cannot be lent.
- A process can have made at most 128 endpoints, pipes and loans that still exist, and a job 512; a user other than root can have at most 96 processes, 640 threads and 48 of the 64 terminals.
- Audit log: what the kernel refuses a program (system calls, programs it may not start, memory and message limits, processes it may not end) and every fault that ends one is a line in `/var/log/audit/log`, which only root can read. A program that is refused things in a loop is cut short in the log, counted, and holds nothing up; the first refusal of each call always has its line. The log has a size it cannot grow beyond: when it is half full it becomes `log.1` and a new one begins, and a machine whose disk has no room for one says so and works without. New system call `SYS_AUDIT` (105), for the log's own service only.
- The attack table of `docs/SANDBOXING.md` (9.1) runs in the boot test, every row: a sandboxed application tries to leave its directory, guess handles, flood services, exhaust memory and processes, and run data, and login and `init` work meanwhile.
- A closed handle never names another capability later: handles are no longer small consecutive numbers. `SYS_CAP_DERIVE` with a right the capability does not have is `EPERM` (the right was left out silently).
- A job that is not the system's may send 10 000 messages per second, and each of its processes 100 besides; over that `SYS_SEND` is `EAGAIN`.
- Shared memory (`MAP_SHARED`) cannot be mapped or made executable: `SYS_MMAP` and `SYS_MPROTECT` answer `EINVAL`. A private view of a shared-memory object that may be run has its own copy of the pages.
- `SYS_SEND` with a timeout of 0 does not wait at all (it waited until the next clock tick), and `SYS_RECV` with a timeout of 0 ends early when a client that such a send has missed comes to receive. A client that takes the file service's answers late, or never, cannot hold up the others.
- A file session that starts in the place of one that ended with its parent finds nothing of it there: its buffer and its reply endpoint are let go.
- The file service has a control channel that can only start confined application sessions, each in a directory that the application owns, and limits how many sessions an application can hold.
- A process with a syscall filter gets `EPERM` for a call number that does not exist (it was `ENOSYS`).
- Service registry (`SYS_SERVICE`, 104): providing a service under a name and finding one need a capability, and the names of system services can be registered only by a system process. When a provider ends, its clients are told instead of waiting.
- A name that a program chose is printed by the kernel as one escaped word of at most 64 characters, and what the kernel prints about refusals and faults is limited per job (16 lines at once, then one per second), so a program without console output cannot have the kernel print a login prompt for it.
- Console output is a capability: a program that is started as a user, such as a desktop session's shell or a sandboxed application, can write to the console only if it was handed it, and no session is: keys typed ahead at sign-out no longer reach the next sign-in, and the serial terminal is reset before it. Programs that print with `SYS_WRITE` in a desktop session now get `EPERM` (nothing they printed there was shown in the Terminal).
- Failed sign-ins and the locks they cause are kept across restarts of the login service and of the machine.
- Production lockout policy in every image without the development accounts: the 4th wrong password for a name locks it for 30 s (it was 3 s), then for 1, 2, 4, 8 and at most 15 minutes; a day without a wrong attempt clears the count.
- Passwords are hashed with production parameters (Argon2id, 19 MiB, 2 passes) in every image without the development accounts; until now all images used 4 MiB. A password that is stored with weaker parameters is hashed again at its next successful sign-in. A development image from before this change cannot use a disk whose password was set by a newer release image: its login service does not have the memory.
- Console input is a capability: the login passes it to the session's shell, and a program that was not handed it cannot read what is typed.
- `ps` lists only the processes of the caller's uid (system processes see all).
- Per-process syscall filter: a 128-bit allowlist that can only be narrowed and is inherited by children; the utilities the shell starts get a small one. What each system call requires of its caller is declared in one table, and a call number without an entry is refused.
- A program started by a confined process is confined too, and a utility can end only processes of its own user.
- Kernel heap reserve: with less than 32 MiB of kernel heap free, calls that create kernel objects fail with ENOMEM for unprivileged processes. Page tables for shared-memory mappings are charged to the job, and a mapping that cannot be completed maps nothing.
- Per-user quota in the file service: one user can take at most 3/8 of its space and metadata, all users together 7/8.
- Logging out of a locked session requires the password. A disk that holds the accounts but cannot be used disables sign-in instead of offering a first password. Guessing under many made-up names no longer resets an account's failure count.
- An Editor save goes only into the file that was opened, so another user who controls the directory cannot receive the text. If the file was replaced, the text is saved as a copy in the home directory instead.
- TLS: certificates with nameConstraints are refused (they are not enforced), and the number of empty records or key updates a server can send in a row is limited.
- DNS transaction ids and source ports come from a CSPRNG seeded by virtio-rng, and answers naming loopback or other special addresses are refused.

### Known gaps (hardening, tracked in #97)
- No stack protector: it needs a nightly compiler for this target. The kernel relies on guard pages (fault-tested) and Rust's bounds checks.
- No KASLR, user ASLR, PAC/BTI or sanitiser builds yet. Miri runs on a subset of the host-tested crates only.

## Version plan for the first beta

The kernel crate is 0.0.3; library crates are 0.1.0 and are not published. To cut `v0.1.0-beta.1`:
1. Finish the private beta checklist (#79) and make sure CI is green on `main`.
2. Set `version = "0.1.0-beta.1"` in `kernel/Cargo.toml` (the version `scripts/release.sh` stamps on the artifacts) and run `cargo update -w`
   so `Cargo.lock` follows; commit with the changelog section renamed to `[0.1.0-beta.1] - <date>`.
3. Tag the commit `v0.1.0-beta.1` and push the tag. The release workflow refuses a tag that does not match `kernel/Cargo.toml`, rebuilds,
   checks reproducibility and attaches `ferrite-<version>-kernel.bin`, `ferrite-<version>-disk.img` and `SHA256SUMS` to a pre-release.
4. After the tag, start the next cycle: add a fresh `[Unreleased]` section to this file.

Artifacts are not signed yet (no signing key exists; tracked in #97). Verify downloads against `SHA256SUMS`.
