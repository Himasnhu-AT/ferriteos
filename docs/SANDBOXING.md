# Application sandboxing: research and design

Status: **a design, partly implemented.** What exists: `libs/manifest` (host-tested, not used by the kernel or userland yet) and kernel and file-service
enforcement of the pieces listed below. There is no `appd`, no install records and no per-class syscall tables, and no application is started
sandboxed outside the boot tests. Every claim about Ferrite below names the file it was read from; line numbers are as of the commit this document was
first written against and have drifted, and section 3 describes that commit except where a row says what has changed since.

Enforced today:
- **Process identity and spawn policy** (`libs/sandbox`): class, uid, spawn depth and job per process, system programs that only system processes may start by
  name, 32 processes per job, a reserve of thread slots. A child of a confined process is confined. The name list is a stopgap until the Spawner capability (M23.4).
- **Syscall filter** (`libs/sandbox/src/filter.rs`): every process has a 128-bit mask of the call numbers it may make (0 to 127, all there can be), checked
  first in `dispatch`; a refused call is `EPERM`. `SYS_FILTER` (33) intersects the mask of the caller or of its future children with a new one, so it only
  narrows; a child inherits it, and the utilities the shell starts get a small allowlist. The mask is passed as two halves (x0 = calls 0 to 63, x2 = calls 64
  to 127, x1 = the scope), and an upper half left at zero is closed, not open. `SYS_EXIT` and `SYS_FILTER` cannot be filtered out.
  A filter without `SYS_CONNECT` also stops `SYS_SOCK_SEND` from naming a destination.
- **Declared authority per system call** (`libs/sandbox/src/authority.rs`): one table entry per call number states what the call requires of its caller; the part
  that depends on the caller alone is enforced before the call's handler, and a number without an entry is `ENOSYS` (`EPERM` for a process with a filter: 6.6). A new system call needs an entry.
- **The console is two capabilities.** The kernel gives input to the program that runs the login, which passes it on to the session's shell. Output (`SYS_WRITE`)
  belongs to the programs the kernel starts. A child has it if its parent holds it and may grant it, unless the parent chose a uid for the child: there, where a
  user's session or an application starts, it has to be handed over in the spawn call, or the child has none. A forked child is a copy with every capability of
  its parent, those it may not grant included, so it has output exactly if its parent does; threads share it, and it stays across an exec, except of a utility,
  which is confined and has none of its own. The login hands it to the shell of a console
  session. A desktop session and a sandboxed application get neither, so neither can write to the console (T: boot `sandbox-probe`, `escape`, and the desktop
  session's shell).
- **Service registry** (`libs/sandbox/src/services.rs`, `SYS_SERVICE` = 104): registering a service under a name and finding one each need a capability for the
  registry, for every name or for one. The kernel gives it only to the programs that start the system's services (`deskd`, `login-demo`). A reserved name
  (`authd`, `vfsd`, ...) can be registered only by a system process, whatever it was handed. A name is free again when its provider ends.
- **Login service**: a session's shell holds a capability for `authd` (handle 3), to send only and not to pass on, so no utility, script or application it starts has
  one (T: boot `sandbox-probe no-login-service`, from the console and the desktop shell). Its badge is the session's id. `authd` accepts only adding and deleting
  accounts on it, for a live session of root's, and changing passwords: the session's own after it said the old one, anybody else's for root (T: boot `login-demo`). `SYS_SANDBOX_INFO` selector 4, how many processes a uid has, is for system processes.
- **Handles are not used again** (`libs/handles/src/lib.rs`): a handle is a slot and the number of times the slot was used, so a closed handle is `EBADF`
  for good, also after its slot holds another capability. Asking `SYS_CAP_DERIVE` for a right the capability does not have is `EPERM`.
- **Sending has a rate** (`libs/sandbox/src/rate.rs`): the jobs of processes that are not system processes may send 10 000 messages per second, 2 000 at once (a `SYS_CALL` sends one);
  over that `SYS_SEND` is `EAGAIN` and the receiver does not notice. Each process has 100 per second of its own besides, so that one that floods does not silence the
  rest of its job. What counts is a process's own `SYS_SEND`; requests that the kernel makes for the desktop are not counted.
- **A control channel for applications** at the file service (badge `CONTROL_APPS`): its holder can bind and end only sessions with a uid, gid and groups from
  10000 up that are confined to a root directory, and only those bound over the same channel. The root directory must be owned by that uid (it is found without permission checks), at most half of the service's
  bindings are applications', nobody waits for a holder that does not take its answers, and when the channel is attached to anew what it had started ends. An application's session can start 3 more, and applications together
  leave `SLOTS_KEPT_FROM_APPS` of the session slots free (`libs/fsserver/src/lib.rs`).
- **Audit log** (`libs/audit`, `kernel/src/audit.rs`, program `auditd`; 6.11): what the kernel refuses is a line in `/var/log/audit/log`, and a program that is refused things in a
  loop can neither slow the system down nor push the lines of other jobs out.
- **What the kernel prints about a program is the kernel's text** (`libs/sandbox/src/report.rs`). It says on the console when it refuses a spawn or memory and
  when a program faults. A program's name in such a line is one word of at most 64 printable ASCII characters, with spaces, colons and everything else escaped
  (`\x20`), and a job gets 16 such lines at once and then one per second; the next line that is printed says how many are missing. So an application can make
  a line of the kernel appear that contains a word it chose, but not a prompt: no colon is printed in the word or behind it
  (T: `libs/sandbox/tests/report.rs`, boot `escape`).
- **`SYS_PS` is scoped by uid**: a process sees the processes of its own uid; system processes see all.
- **Programs from files**: `SYS_SPAWN_IMAGE` (35) starts an ELF from the caller's memory under the same policy, uid, quotas and confinement as `SYS_SPAWN`. The
  execute bit is checked by the shell only; it is not a kernel boundary.
- **Process groups and sessions** (`libs/jobctl`) give no authority over a process that its parent did not have already, SIGCONT excepted (below): a signal to a group (`SYS_KILL_GROUP`) reaches the members the caller
  could signal one by one, and only a child that has not called exec can be moved. The group that a process chose for its children must be one of its own session when it is chosen and again at each spawn (`EPERM`). A stop signal does nothing to a system process: every program that needs its service would wait with it. The first process of a job starts a session, so no session spans two jobs. A stopped process is ended by SIGKILL and by the end of its job like any other, and counts for the limits of the job like any other. SIGCONT is the one signal that is not for children alone: a process may send it to every process of its own session that is also in its own job, so that a shell can continue what a stopped job started itself; a confined process may not. It runs nothing that was not running before, but a process that is not stopped and has a handler for SIGCONT runs it, as POSIX has it, so a program can be made to run that handler by another one of the same session. `SYS_CALL` is `SYS_SEND` and `SYS_RECV_REPLY` with their checks, by the same code; a filter must allow all three numbers for it, and `SYS_KILL` too for `SYS_KILL_GROUP`. Between the request and the answer a process neither stops nor runs a signal handler, for as long as the timeout that it chose itself; whatever ends the process ends it there too.
- **Terminals** (`kernel/src/tty.rs`, rules in `libs/tty`) are a pair of capabilities. What a holder may do is what the rights of its handle say. The right to receive is for reading and the right to send for writing; changing the settings, the size or the foreground group, throwing
  away what waits and taking the terminal for a session needs a right of its own (`R_CONTROL`), so that a program that only has the terminal as its output cannot switch the echo on while a password is typed. Every holder can look at the settings. Only the first process of a session can make a terminal the one of its session, by asking for it, and only if no other session has it; a session has one. Being given a slave, inheriting one or reading from it never does that, and a system process cannot do it at all, so that no key reaches a service. Only a process of that session that holds the slave side can choose the group in the foreground,
  and only a group of that session. The signals of a terminal (^C, ^\, ^Z, a new window size, the end of the terminal) go to the foreground group, or the first process, of the session whose terminal it is, and to nobody else. They do not go through the
  syscall filter for `SYS_KILL` of whoever types: typing at a terminal is what its master side is for, the session chose to be told by taking the terminal, and the holder of a master can reach no other process with it. A job in the background that reads or
  changes the terminal is stopped (or gets `EIO`). While a session has the terminal, a process of another session gets `EIO` for reading and for every change, whatever handle it was given, and can only write: a program in the background would otherwise start a session of its own and read the next password. This is stricter than Linux. Two things are as on Linux: a process of the same session with `R_CONTROL` that blocks or ignores SIGTTOU changes the terminal from the background too (a shell takes it back that way), and it can always change the size. When the session ends, what was typed and not read is thrown away; the settings stay, so a program that starts sessions makes a new terminal for each. Typed and written bytes are overwritten in the kernel's buffers once they were used. There is no request that types for the user (`TIOCSTI` is `ENOTTY`), so a program cannot leave commands behind for the shell. Utilities may make `SYS_TTY_CONTROL` (124) on the handles they are given,
  and nothing confined may make a terminal. An unprivileged job has at most 16, a user other than root 48 in all jobs together, and all of these jobs together 64.
- **Resource limits**: per-job page quota (images, stacks, page tables, shared memory), and a kernel heap reserve: with less than 32 MiB free, calls that create
  endpoints, shared memory, mappings, processes, pipes, terminals or sockets return `ENOMEM` for non-system processes (`kernel/src/mm/heap.rs`). The kernel's own allocations
  still panic when they fail.
- **File service**: confined sessions resolve beneath a root (`Request::BindConfined`), and users are limited per uid: 3/8 of the filesystem's space and
  metadata each, 7/8 for all users together (`libs/vfs`).

Goal, as given: **every installed application and every non-system-level process runs sandboxed**, as prevention, not detection. "Sandboxed" here
means: the process holds an explicit, minimal set of capabilities, runs under a syscall allow-list for its class, has hard resource limits, has its
own identity, and cannot widen any of these. The way to get there is to remove ambient authority from the kernel ABI, not to bolt a filter on top
(section 6 explains why a filter alone is not the answer).

## 1. Summary of the design

1. **Process classes.** `system` (started by `init` from the boot list: `vfsd`, `authd`, `netd`, compositor, `appd`, `auditd`), `session` (login
   shell and the tools a user runs from it), `app`, `helper`. Only `system` is unsandboxed in the sense of "not manifest-limited"; it is still
   given only the capabilities `init` passes it, and it is the trusted computing base (TCB) that this design keeps small and fuzzed.
2. **Manifest + signed install record.** An app declares what it wants in a canonical text manifest (implemented: `libs/manifest`). Installing
   produces a record binding manifest bytes, their hash, the *granted* subset, the allocated uid/gid and a signature. Signing is planned (needs
   Ed25519, M18); until then records are marked unsigned and refused outside development mode.
3. **`appd`, the launcher/broker.** The only process that can start apps. It reads install records, allocates the app's identity, builds exactly
   the capability set the record grants (private data root, picker-granted directories, network classes, window, service connections) and spawns
   the app into a **job** (a group with shared limits that dies as a unit). Apps never ask for authority by name at run time; they receive handles.
4. **Namespace by capability.** The file service gets a per-session *root*; a sandboxed session cannot name anything outside it (no absolute paths,
   no `..` above the root, absolute symlinks re-based, "resolve beneath"). Services are reached through handles wired at spawn; there is no
   global name an app can look up.
5. **Kernel syscall filter per class** (static tables, default deny, ratchet-only), as defence in depth *and* to make the ambient calls that exist
   today (`SYS_PS`, `SYS_NET_*`, `SYS_CONSOLE_READ`, name-based `SYS_SPAWN`) unreachable to apps while they are being replaced by capabilities.
6. **Per-job limits** (memory pages, processes, handles, shm pages, CPU share, IPC rate, spawn depth), charged in the kernel, hierarchical (a child's
   budget is part of its parent's).
7. **Per-app uid/gid** (never 0, from a reserved range) so the existing permission checks (`libs/perm`) are a second, independent layer.
8. **Audit log** of every denial, quota hit, spawn and kill, from a bounded kernel ring to `auditd`; **break-glass** is a build-time feature *and* a
   boot flag, prints a banner, taints every process, and can never widen beyond the hard ceilings.
9. **Negative boot tests**: an adversarial program tries every escape in section 9 on every CI run; the manifest parser and the other new parsers are
   fuzzed; attenuation is property-tested.

## 2. Research: what other systems do, and what we take

Reachability of every URL was checked (HTTP 200) when this was written. The descriptions below are from the cited documents and from established
background knowledge; where a number or version matters it is left out rather than guessed.

| System | Mechanism | What Ferrite takes | Source |
|---|---|---|---|
| **seL4 / L4** | Capabilities are the only authority; rights on a capability (including *grant*) bound how it can be passed on; badges identify clients of one endpoint; kernel memory is allocated from caller-owned untyped memory, so memory use is accounted by construction; revocation by deleting derived capabilities. Isolation and *authority confinement* were machine-checked for the kernel. | The model Ferrite already has (rights shrink, badges). Take: a **grant right that is off by default** for caps handed to apps (confinement), **revocation**, and memory accounting as a first-class kernel concept. | seL4 reference manual, https://sel4.systems/Info/Docs/seL4-manual-latest.pdf ; capabilities tutorial, https://docs.sel4.systems/Tutorials/capabilities.html |
| **Fuchsia / Zircon** | Processes start with *no* ambient authority: only the handles and the namespace (a table of directory handles) their creator gives them. Handles carry rights. **Jobs** group processes, carry policy and limits, and killing a job kills the tree. The component framework declares in a manifest what a component `use`s, and parents `offer` capabilities down (capability routing); the component's namespace is built from that. | Manifest-declared needs, parent routes caps; job object for limits and tree kill; no global filesystem namespace. | https://fuchsia.dev/fuchsia-src/concepts/components/v2/introduction ; https://fuchsia.dev/fuchsia-src/concepts/kernel/concepts ; https://fuchsia.dev/fuchsia-src/concepts/process/namespaces ; https://fuchsia.dev/fuchsia-src/reference/kernel_objects/job |
| **Capsicum** (FreeBSD) | A process calls `cap_enter` and drops into *capability mode*, a one-way door: no global namespaces (no open by absolute path); file descriptors carry fine-grained rights (`cap_rights_limit`); lookups relative to a directory descriptor may not escape it (no `..` above, no absolute paths). Privileged work is delegated to helper processes (Casper). | One-way ratchet; **directory handle as the unit of file authority with lookups confined beneath it** (this is the fix for Ferrite's global-root file service); broker for what cannot be a capability. | R. Watson et al., "Capsicum: practical capabilities for UNIX", USENIX Security 2010, https://www.usenix.org/legacy/event/sec10/tech/full_papers/Watson.pdf ; https://man.freebsd.org/cgi/man.cgi?query=capsicum&sektion=4 |
| **OpenBSD pledge / unveil** | `pledge` takes a list of promise classes ("stdio rpath inet ..."); later calls can only remove promises; a violation kills the process and is logged. `unveil` restricts the visible filesystem to listed paths and can be locked. Designed so applying it to existing programs is cheap. | The manifest is a signed pledge+unveil, applied by the launcher *before* the first instruction of the app; violations are fatal and audited (`SYS_*` outside the class = kill + log, not `ENOSYS`). A "learn" mode in development reports over- and under-declaration. | https://man.openbsd.org/pledge.2 ; https://man.openbsd.org/unveil.2 |
| **Linux seccomp-bpf, Landlock, namespaces, cgroups** | seccomp: a filter, installed once, inherited, only ever stackable to stricter; needs *no_new_privs*; actions kill/errno/trap/notify/log. The kernel documentation warns that argument-pointer inspection is subject to races (TOCTOU), so filters should decide on syscall number and by-value arguments. Landlock: unprivileged, stackable, path-beneath filesystem rules. Namespaces give separate views (mount, pid, net, user, ipc); cgroup v2 gives memory/pids/cpu limits. | Ratchet-only filters keyed on number and by-value args, never on user pointers; resolve-beneath lookups (`openat2` `RESOLVE_BENEATH`); limits as a hierarchy. Linux's problem is that everything is **opt-in on top of an ambient-authority ABI**; Ferrite can make it the default. | https://docs.kernel.org/userspace-api/seccomp_filter.html ; https://docs.kernel.org/userspace-api/landlock.html ; https://man7.org/linux/man-pages/man7/namespaces.7.html ; https://docs.kernel.org/admin-guide/cgroup-v2.html ; https://man7.org/linux/man-pages/man2/openat2.2.html |
| **macOS App Sandbox** | Entitlements, stored in the code signature, declare access (network client/server, user-selected files, ...). Each sandboxed app has a *container* directory. Files outside it come only through the system open/save panel (the **powerbox**), which runs outside the app and returns a scoped grant. Enforced in-kernel by Seatbelt profiles. Mandatory for the Mac App Store, optional elsewhere. | Container = private data root; **powerbox/picker** as the only way to widen file access, run by a trusted process; entitlements reviewed at install. Lesson: optional sandboxing leaves unsandboxed apps, so ours is mandatory for every non-system process. | https://developer.apple.com/documentation/security/app_sandbox ; https://developer.apple.com/documentation/bundleresources/entitlements ; https://developer.apple.com/library/archive/documentation/Security/Conceptual/AppSandboxDesignGuide/AboutAppSandbox/AboutAppSandbox.html |
| **Android** | Every app gets its own Linux uid (kernel DAC separates apps) *and* an SELinux domain (MAC) *and* a seccomp filter; private data directory mode-restricted to the app uid; permissions declared in a manifest, some granted by the user at run time; apps are spawned by a zygote. | **Two independent layers** (capabilities + uid) so a bug in one is not a full escape; per-app uid from a reserved range; manifest permissions plus run-time user grants. | https://source.android.com/docs/security/app-sandbox ; https://source.android.com/docs/security/features/selinux |
| **WASI** | A module can touch only what it was *given*: preopened directory handles and other resource handles; paths resolve beneath the handle; no ambient filesystem or network. | Same shape as our fs root capability; WebAssembly is a candidate *inner* sandbox for plugins and untrusted scripts inside an app (roadmap stretch item). | https://github.com/WebAssembly/WASI/blob/main/docs/Capabilities.md ; https://wasi.dev/ |
| **Chrome** | Browser process is the privileged *broker*; renderers are heavily sandboxed *targets* that can only ask the broker over IPC, and the broker checks every request against policy. Layered: namespaces/restricted token/job, then a syscall filter. | Broker pattern for `appd`, `netd`, picker: **every broker API is attack surface, so keep it small, strictly parsed, fuzzed**. Layering. | https://chromium.googlesource.com/chromium/src/+/main/docs/design/sandbox.md |
| **Firefox** | Multi-process with content processes in sandboxes of increasing strictness levels; file and other access brokered by the parent. | Same lesson; "levels" map to our process classes. | https://wiki.mozilla.org/Security/Sandbox ; https://firefox-source-docs.mozilla.org/dom/ipc/process_model.html |
| **gVisor** | A user-space kernel ("Sentry") re-implements the Linux syscall surface so the application never talks to the host kernel directly; file access through a separate process (gofer); the sentry itself runs under a tight host seccomp filter. | Not adopted (Ferrite already has a ~20-call ABI, which *is* the reduced surface). The lesson kept: layer the sandbox so one bug is not total, and keep the privileged helper's own surface minimal. | https://gvisor.dev/docs/architecture_guide/security/ |
| **Genode** | A tree of components. A parent starts a child and **routes** to it only the services it may use; the parent donates part of its own RAM and CPU quota to the child (resource trading), so a child can never consume more than its parent has. | Quotas are hierarchical and part of the contract: a child's limits are carved from its parent's (`libs/manifest::Limits::within`, `spawn_check`). | https://genode.org/documentation/genode-foundations/ ; https://genode.org/documentation/genode-foundations/23.05/architecture/Resource_trading.html |
| **Theory** | The confused deputy: a privileged service that uses its own authority on behalf of a client's *name* can be tricked; capabilities bind designation and authority together. Confinement problem: a program must not be able to leak through channels it was not given. Design principles: least privilege, fail-safe defaults, complete mediation. | Principles in section 5. Every service must act with the *client's* capability, never with its own on a client-supplied name (fixes in section 6.4). | N. Hardy, "The Confused Deputy", ACM SIGOPS OSR 22(4), 1988, http://www.cap-lore.com/CapTheory/ConfusedDeputy.html ; B. Lampson, "A Note on the Confinement Problem", CACM 16(10), 1973 (no URL checked) ; Saltzer and Schroeder, "The Protection of Information in Computer Systems", 1975, https://www.cs.virginia.edu/~evans/cs551/saltzer/ |

## 3. What this kernel has and lacks today

Read for this document: `README.md`, `docs/ROADMAP.md`, `kernel/src/{ipc,syscall,sched,proc}.rs`, `libs/{fsserver,vfs,perm,authd}`,
`userland/{vfsd,sh}`, `userland/src/bin/{init,authd,login}.rs`.

### Strengths to build on
- Handles are indices into a per-process table; only the kernel creates them (`ipc.rs` `CapTable`).
- Rights only shrink on `derive`; a badge can be set once (`ipc.rs:88`, test: echo-client). Sends need `R_SEND`, transfers need `R_GRANT` (`syscall.rs:136-179`).
- A receive buffer must hold the maximum message and a cap slot is reserved before blocking, so nothing is dropped or truncated (`syscall.rs:179-223`).
- A process may kill only processes it spawned (`sched.rs:523`); kernel threads cannot be killed.
- User pointers are validated; EL0 has its own address space, W^X, and kernel text is not mapped for EL0.
- The file service already derives *who the client is* from the capability badge and binds that badge to credentials over a control channel, not from
  the request (`libs/fsserver/src/lib.rs:12-67, 221`); `authd` is the only holder of the bind capability besides `init`.
- Parsers are `forbid(unsafe_code)`, strict, and fuzzed; leak counters (live endpoints, shm, frames) are asserted at the end of the boot test.

### Gaps (each one is a reason a malicious app would succeed today)
| # | Gap | Where |
|---|---|---|
| G1 | *Partly closed since (see Status).* **Any process can start any built-in program by name**, including `init`, `vfsd`, `authd`, `installer`; the child gets no identity and no depth limit. This is spawn escalation and the shell does it for every command. | `syscall.rs:303-350` (`SYS_SPAWN`), `proc.rs:232` (`PROGRAMS`), `userland/sh/src/main.rs:92` |
| G2 | *Closed since: class, uid, job and quotas exist (see Status).* A process has **no class, no uid, no limits, no usage counters**. | `sched.rs:62-91` (`Thread`) |
| G3 | *Partly closed since: limits per job and per user (6.7).* **Process/thread limit is global**: `MAX_THREADS = 1024` (and, since #82, at most `MAX_UNPRIVILEGED = 128` processes that are not system processes, and `MAX_JOB_THREADS = 512` processes and threads in one job), and `MAX_EXIT_RECORDS = 256`. A spawn bomb is a system-wide denial of service, and it starves `init` restarts and `login`. | `sched.rs:127, 253, 111` |
| G4 | *Partly closed since: per-job page quota and a kernel heap reserve (see Status).* **No memory quota.** `SYS_SHM_CREATE` allows 16 pages per call and unlimited calls; ELF/stack mapping is unaccounted. Kernel heap exhaustion is a **panic** (the documented, tested behaviour), so a memory bomb takes the whole machine down. | `syscall.rs:224-236`, `mm/uspace.rs:41`, README "Not done: memory quotas", ROADMAP M2/M20 |
| G5 | *Partly closed since: `SYS_PS` is scoped by uid, console input and output are capabilities, network calls need the per-process network flag.* **Ambient syscalls**, usable by every process with no capability: `SYS_PS` (lists all processes: information leak), `SYS_NET_INFO` / `SYS_NET_PING` (network), `SYS_CONSOLE_READ` and `SYS_WRITE` (the one global console: an app can print a fake `login:` prompt and read the password, so there is **no trusted path**), `SYS_UPTIME` (timing source), `SYS_GETPID`. | `syscall.rs:110, 134, 275, 386, 416, 427` |
| G6 | *Partly closed since: a per-process syscall filter is checked in `dispatch`; a refused call and, for a process with a filter, an unknown number are `EPERM`; neither kills nor logs.* **No syscall filter.** `dispatch` checks nothing about the caller; an unknown number returns `ENOSYS` and the process carries on instead of being killed and logged. | `syscall.rs:107` (`dispatch`), `syscall.rs:438` (`_ => ENOSYS`) |
| G7 | *Partly closed since: a closed handle stays dead, and a capability handed over without `R_GRANT` cannot be sent on or given to a child. What is lent can be taken back since (`SYS_LEND`, 6.13).* **Capabilities are freely forwardable**: new endpoints and shm get `R_GRANT` (`ipc.rs:81`, `syscall.rs:231`), so a client that is handed a service cap can pass it to anyone it can message. No revocation (ROADMAP M5 "Capability revocation: P"). Handle slots are reused immediately (`ipc.rs:123-137`), no generation tag (stale-handle confusion; low risk while processes are single-threaded). `MAX_CAPS = 64` is one global constant. | `ipc.rs:24, 81, 124` |
| G8 | *Partly closed since: a send rate per job; a sender still chooses its own timeout, or none.* **IPC is unmetered.** No send rate, no per-process cap on queued messages (bounded only by the thread limit times 256 bytes). `send` may wait forever (`deadline_arg`). | `ipc.rs:send`, `syscall.rs:70` (`deadline_arg`) |
| G9 | *Closed since for confined sessions (`Request::BindConfined`).* **The file service has one global namespace.** Every session resolves from `/` with absolute paths only; an absolute symlink target resets resolution to inode 0 (`stack = vec![0]`), so even a "private directory" session could follow a symlink out. ".." is clamped only at the global root. | `fsserver/src/lib.rs:91-97, 275`, `vfs/src/lib.rs:266-290` |
| G10 | *Closed since for applications: a second control channel binds only application identities (see Status). `authd` still holds the unrestricted one.* **The control channel can bind any uid, including 0**, to any badge. Whoever holds it (init, authd) is all-powerful; `appd` would need a *delegated* bind with a bounded uid range. | `fsserver/src/lib.rs:221-` (`control`), `vfsd/src/main.rs` (badge 0 branch) |
| G11 | *Partly closed since: `vfsd` unmaps a closed session's window and reuses its slot, an application's session can start at most 3 others, and 4 slots are kept from applications; the table is still fixed (24 sessions).* **Session table is tiny and leaks slots**: `MAX_SESSIONS = 8`, `MAX_HANDLES = 16`, `MAX_BINDINGS = 16`; a slot whose shm window was mapped can never be reused (`retire_slot`) because there is no shm unmap. "One session per app per root" cannot work until this is fixed. | `fsserver/src/lib.rs:18-21, 156` |
| G12 | *Closed since: per-uid limits on space and metadata, and the filesystem is as large as its disk (1 MiB in memory when there is none).* **No storage quota per uid**; `vfsd` serves one 1 MiB in-memory fs. | `vfsd/src/main.rs:23` (`FS_CAPACITY`) |
| G13 | *Partly closed since: the registry exists and is a capability (see Status); there is no `appd` that wires applications to it.* **No service registry or registration capability.** Services are reached through caps passed at spawn (good: no ambient lookup), but nothing enforces who may *provide* a service, and there is no `appd`. | ROADMAP M20 row |
| G14 | *Partly closed since: TCP and UDP sockets are capabilities; creating or connecting them, naming the destination of a datagram and resolving names need a per-process network flag; there is still no `netd` process and no host policy.* **Networking is in the kernel with ambient syscalls**; no sockets, no `netd`, no host policy. | `netdev.rs`, ROADMAP M12 |
| G15 | **Display**: the compositor is not connected; no per-window input routing; no read-only shm mapping for the compositor. | ROADMAP M9-M11 table |
| G16 | **No audit log**; denials print to the console at best. *Closed for what the kernel refuses (6.11).* | `syscall.rs:463` (`user fault` println) |
| G17 | *Partly closed since: there is an entropy source (virtio-rng) and programs can be started from files; there are still no signed packages.* **No installer/packaging**: programs are linked into the kernel image; no signature scheme (Ed25519 is M18), no entropy source for uids/nonces. | `proc.rs:232`, README |
| G18 | *Partly closed since: the scheduler runs on all CPUs with three priority classes; there is still no CPU share.* **Single-CPU round-robin scheduler**: CPU share cannot be enforced (only `ticks` are counted), a CPU hog affects everyone. No ASLR/PAC/BTI/KASLR (M21). | `sched.rs`, README "Not done" |
| G19 | **Shared memory is writable by both sides while the service reads**; `vfsd` copies with volatile reads (good) but the rule is not enforced by the kernel and every future service must follow it. Map rights are one bit (`R_WRITE`) and the caller chooses the address in the shm window. | `vfsd/src/main.rs` (`ShmBuf`, `SLOT_STRIDE` at line 25, `retire_slot` at line 179), `syscall.rs:237-256` |

## 4. Threat model

**Assets**: other users' and apps' data (`/etc/shadow`, per-app data), the TCB's integrity (`vfsd`, `authd`, `init`, kernel), availability of the machine,
the user's input (passwords, keystrokes), network reachability, the user's attention (what the screen shows).

**Attacker**: an installed app that is malicious from the start, or a benign app whose process is fully compromised (arbitrary code at EL0 with
whatever the app was granted). Not trusted: its code, its messages, its shared memory contents, its timing, its manifest *until validated*.

**Not in scope** (section 11): a kernel or TCB memory-safety bug (the sandbox assumes the kernel is correct; M21 raises the cost of exploiting one),
hardware side channels, physical or hypervisor-level attackers, a compromised signing key.

| Threat | Today | Control in this design |
|---|---|---|
| Malicious or compromised app reads/writes other apps' or system data | file service global root (G9) | per-session root, resolve-beneath, per-app uid, 0700 private dir |
| **Confused deputy**: a service uses its own authority for a name the client supplies (e.g. asks `vfsd` to open `/etc/shadow` via a session that happens to be allowed, or asks `netd` to connect to an internal host) | partly (badge-derived identity is good); no per-session root | services act only through the *caller's* capability and its rights; names resolve inside the caller's root; `netd` pins host policy to the caller's cap; service never takes a path/host from a request and applies its own authority |
| **Resource exhaustion**: memory bomb, spawn bomb, handle fill, IPC flood, shm flood, log flood, storage fill, CPU hog | G3 G4 G8 G12 G18 | job limits (section 6.6), per-app storage quota, audit rate limit, CPU share once SMP/priority exists |
| **Side channels** (timing, cache, shared-resource) | uptime is available (G5) | coarse time for apps, no cross-app shared pages, quotas; **hardware side channels are explicitly not claimed** |
| **IPC abuse**: sending to endpoints not meant for it, forging identity, flooding, never replying (servers hang), passing caps to third parties | badge identity is strong; G7 G8 | no ambient endpoints; caps handed to apps lack `R_GRANT`; per-process send rate; servers always send/receive with timeouts (vfsd waits for no client's receive, not even a moment: an answer that is not taken at once is tried again when the client comes for it, which ends vfsd's look for requests, or at the next clock tick, so requests whose answers are taken late or never do not hold up others; what it prints about sessions it drops is limited like the kernel's own lines: T `libs/fsserver/src/outbox.rs`, boot `escape`; authd waits for a session that asked it something for 100 ms in two seconds altogether: T `libs/authd/src/patience.rs`, boot `login-demo`) |
| **Shared-memory abuse**: mutating a buffer while the service validates it (double fetch), mapping over code, exhausting frames, hiding data in a mapping the owner thinks is gone | G19 | services copy-in with volatile reads and validate the copy; shm rights split into map-read and map-write; no exec mappings; shm charged to the creating job; unmap syscall |
| **TOCTOU**: path check then use; handle reuse; check of a user pointer then use; manifest changed after approval | partly | resolve-beneath is one atomic lookup in the server; generation-tagged handles; kernel copies user data once; install record binds the manifest **hash**, and `appd` re-hashes before spawn |
| **Spawn escalation**: starting a more privileged program, or a child with more caps/limits than the parent, or escaping the quota by spawning | G1 G3 | spawn only through a Spawner capability; child caps and limits must be covered by the parent's (`manifest::spawn_check`), depth strictly decreases, children belong to the parent's job |
| **Trusted-path spoofing**: fake login or permission prompt | G5 (console) | apps never get the console or raw framebuffer; the picker and login are drawn by the compositor in a way a client window cannot imitate (reserved region, secure attention key) |
| **Install-time attacks**: tampered manifest, downgrade to an older vulnerable version, manifest bomb, ambiguous parsing | no installer | canonical manifest (one byte string per meaning), hash + signature, version monotonic per app id, size/line/cap ceilings, fuzzed parser |
| **Log tampering / flooding** | none | append-only cap for `auditd`, per-app rate limit with a visible dropped counter, hash chain (stretch) |

## 5. Principles
1. **No ambient authority.** A process can do only what a handle it holds allows. Anything reachable by *name* (program, service, path, host) is
   either unreachable to apps or goes through a handle that carries the policy.
2. **Least privilege.** The default manifest is empty; each capability is asked for, shown to the user, and granted separately.
3. **Default deny.** Unknown syscall, unknown manifest key, unknown capability kind, unknown host: refuse, kill (syscall) or reject (parse), and log.
4. **Mandatory, not opt-in.** There is no "unsandboxed app" class. System processes are the TCB, listed in the boot manifest, and also hold
   minimal capability sets.
5. **Attenuation only.** Rights, capability sets, limits and spawn depth can shrink along any path (derive, transfer, spawn, install grant), never
   grow. Implemented and property-tested for manifests in `libs/manifest`; to be mirrored in the kernel.
6. **Revocation.** The holder of a grant can take it back (picker grants, network classes, whole jobs). The kernel supports it (6.13); the picker and the network classes do not exist yet.
7. **Auditability.** Every denial and every limit hit is a structured event; nothing is silently clamped or defaulted (the same rule the code base
   already follows for errors and parsers).
8. **Two layers.** Capabilities *and* uid/permission checks *and* the syscall filter, so one bug is not an escape.
9. **Small, strict brokers.** `appd`, `netd`, the picker and `auditd` have tiny request grammars, bounded state, timeouts on every IPC, and fuzz targets.

## 6. Design

### 6.1 Process classes and who may start whom
| Class | Who | Spawned by | Identity | Syscalls | Limits |
|---|---|---|---|---|---|
| `system` | `init`, `vfsd`, `authd`, `netd`, compositor, `appd`, `auditd` | `init` (boot list, a compiled-in system manifest) | uid 0 or a service uid (authd is 50 today) | full table | fixed in the boot list, still finite |
| `session` | the login shell and what a user runs from it | `login` after `authd` | the user's uid | shell table (console, spawn-through-Spawner, ps of own uid) | per-user job |
| `app` | installed applications | `appd` only | per-app uid from 10000-59999, gid likewise, no supplementary groups, never 0 | app table | from the manifest, capped by hard ceilings |
| `helper` | background child of an app, no window | its parent via a Spawner | same app uid | helper table | from its manifest, within the parent's |

The class is a kernel field of the process, set at spawn, immutable. A child's class can only move *down* the order `system > session > app >
helper` (a helper cannot spawn an app). The kernel checks it; `appd` cannot be tricked into promoting.

### 6.2 Manifest, install record, grant
**Manifest** (implemented in `libs/manifest`, section 10): one canonical ASCII text. Fields in fixed order: `manifest-version`, `id` (reverse-DNS),
`version`, `class` (`app` or `helper`; `system` is not expressible), seven mandatory limits, then capability lines in strictly increasing order:

```
cap = fs.private                    read/write root of the app's own private data directory
cap = fs.grant documents ro|rw      a user-chosen directory class; the actual grant happens at run time through the picker
cap = net tcp|udp <host> <port>     one host pattern and one port; names only (no IP literals, no bare "*", no single-label hosts)
cap = window                        a window on the compositor, nothing else of the display
cap = connect <service>             a handle to a named, non-reserved service (clipboard, notify, ...)
cap = spawn <app-id>                may start that app as a child (requires limit.spawn-depth >= 1)
```
There is no "default": a missing limit or key is an error, and zero is not accepted for memory, threads, handles, CPU or IPC rate (no quota-free app).
**The canonical order is the derived Rust enum order, not alphabetical**, e.g. an exact host sorts before a `*.` wildcard of the same protocol; authors
should generate manifests with `Manifest::new(..).to_text()` and let `parse` verify them. One byte string per meaning means the signed bytes cannot be
re-encoded to hide something, and `encode(parse(x)) == x` is a tested property.

**Install record** (planned; the format is fixed here, not implemented): `record-version, manifest bytes, SHA-256-or-BLAKE2b of the manifest, granted capability
lines (a subset of the manifest, produced by `Manifest::grant`, denied lines kept for the UI), uid, gid, install time (monotonic counter, no clock
needed), "enforced limits" flags (`cpu-permille` is recorded as *not enforced* until M15), signature by the package key`. `appd` verifies signature,
re-hashes the manifest, checks the version is not lower than the installed one, and only then writes the record to the system-owned install
directory (apps cannot write there). Until Ed25519 exists (M18), records are unsigned and `appd` refuses them unless break-glass is on.

**Grant** is whole-or-nothing per capability line (`Manifest::grant` returns `granted` and `denied`, which partition the request and never contain
anything outside `approved`). The user's decision UI is out of scope here; policy defaults (for example "never grant `fs.grant removable rw` without
a prompt") live in a system policy file that is itself a manifest-format capability set.

### 6.3 `appd`: the launcher/broker
`appd` is a `system` process. It holds: the **Spawner** root capability (can create `app` and `helper` processes only), the delegated **bind** capability for
the app uid range (6.8), a capability to the install directory, the picker service, and a send capability to `netd`, the compositor and the service
wiring table. It never holds user data caps.

Start sequence for app `A`, each step a separate, tested function:
1. Read the install record; verify signature and manifest hash; re-parse the manifest (the same strict parser; a parse failure is a refused start and an audit event).
2. Create the job with the manifest limits. Limits must be `within` the system ceilings and within the *caller's* quota if the caller is a user session (so starting apps cannot be used to bypass a per-user cap).
3. Create (or look up) the app's private root: a directory `/apps/<id>/data` owned by the app uid, mode 0700, and a file-service session whose *root* is that directory.
4. For each granted capability build one handle: private fs root; fs grants from the picker's stored decisions (each its own session root with ro/rw rights); `net` classes as badged `netd` caps; `window` as a badged compositor cap; `connect` as a badged service cap **without `R_GRANT`**.
5. Spawn through the Spawner with exactly those handles (numbered by a fixed layout so the app's runtime can find them), the class, the job and the filter.
6. Emit `AppStart(app-id, uid, cap-count)` to the audit ring. Wait on the job; on exit unbind sessions, free the uid binding, emit `AppExit`.

The app's interface to `appd` is one capability it may get if it holds `spawn`: a request "start child X with this subset", answered by `spawn_check` (child caps covered by
parent's, limits within parent's, depth strictly less, `X` listed in the parent's `spawn` caps). A parent that asks for more is told so (`SpawnDenied::Escalation(cap)`); the child is
never silently weakened.

### 6.4 File access: namespace by capability
- **Session root.** `Session` gains `root: Ino` (and `rights`: read-only or read-write, and `confined: bool`). Resolution starts at `root`, not inode 0.
  **A confined session never accepts an absolute path**: requests carry a directory handle (or the session root) and a *relative* path, and a path starting with `/` is `EINVAL` (this is Capsicum's/WASI's `openat` shape).
  If old client code wants `/`-relative paths, the translation lives in the app-side `userland::fs` shim, never in the server.
- **Resolve beneath** (a new function in `libs/vfs`, `resolve_beneath(root, cred, path)`): a `..` that would step above `root` is an **error** (`EACCES`, an existing fsproto code; no new errno is needed), never clamped silently.
  An **absolute symlink target is refused** (`EACCES`; today it resets resolution to inode 0, `vfs/src/lib.rs:290`); a relative symlink is followed only if every step stays beneath the root; a symlink loop is `ELOOP` (exists). Hard links across roots are `EPERM`. This is the point that
  makes "a symlink in the private dir reaches `/etc/shadow`" impossible; it needs its own model-based test (section 9).
  A link outlives the session that made it and is followed with the rights of whoever opens it, so a confined session may only
  *create* links whose target is relative and has no `..` (`EPERM` otherwise): it cannot leave a trap for an unconfined program.
- **Rights per session**: no `chmod`/`chown` to other ids for confined sessions; no creating mode bits beyond 0700/0600 in private roots; a per-root **byte and inode quota**; no execute: files in an app's data dir cannot be `spawn`ed (programs come only from signed packages through `appd`).
- **One session per (app, root)** with its own badge. This needs the fixes of G11: dynamic session table with per-app caps (so one app cannot starve the table), shm unmap (`SYS_SHM_UNMAP`) so slots are reusable, and a larger `MAX_SESSIONS`.
- **Picker/powerbox.** An `app` that needs a file outside its root calls the picker service (a `connect` cap). The picker is a `system` process drawing a compositor-owned dialog; on user choice it asks `vfsd` (through its own bind-attenuated authority) to mint a *new badge* with root = the chosen directory (or a single file) and rights = what the user chose and what the manifest's `fs.grant` allows, and returns the send cap. Revoking = unbinding that badge.
- **Confused-deputy rule for `vfsd`**: it never opens a path on its own authority; all lookups run with the session's credential and root (already true for credentials).

### 6.5 Network
Apps get **no raw network**. A `net` capability is a send cap to `netd` badged with a policy id (protocol, host pattern, port). `netd` receives `connect(hostname)`, checks it against the pattern **of the badge**, resolves the name itself,
**rejects loopback/link-local/private/multicast results unless the class explicitly allows them** (not expressible in manifest version 1), **pins the resolved address for the life of the connection** (defeats DNS rebinding and re-resolution tricks), and applies per-app connection, byte and rate limits.
Hostnames only: the manifest cannot spell an IP literal (`HostPat::parse` rejects an all-digit last label) or "any host". DNS lookups are part of `connect`, not a separate right, so an app with no `net` line cannot even resolve. ICMP and raw sockets are `session`/`system` only (the `ping` tool is a `session` program with an `icmp` class). Until `netd` is a process (ROADMAP M12/M17), the only enforcement possible is the syscall filter denying `SYS_NET_*` to apps.

### 6.6 Syscall allow-list per class (kernel)
*Not implemented as described here. What exists is the per-process mask and the declared-authority table (see Status); class tables and kill-on-deny are still design. The allow-list for an application exists as `sandbox::filter::APP`: it has none of the calls the table below denies to an app except `SPAWN` by name, and a process with it (or any filter) gets `EPERM` for a number that names no call. It has no process groups or sessions either (`PROCESS_GROUP`, `KILL_GROUP`): they are for shells and what they start, which run without this filter. Whoever starts an application has to set it; today only the boot test does.*

A static table per class: `const FILTER: [[Action; NUM_SYSCALLS]; 4]`, `Action` = `Allow | Deny(errno) | Kill`, checked first in `dispatch`. Properties:
- **Default deny**: numbers beyond the table and any `Kill` entry end the process with `EXIT_KILLED` and an audit event (`ENOSYS` and carry on is what an attacker probing for gaps wants).
- **Ratchet**: for every syscall, `allowed(child_class) implies allowed(parent_class)`; checked at build time by a test over the table (a lattice property), and spawn can only select a class not above the parent's.
- **Decide on number and by-value arguments only** (for example `SYS_WRITE` fd, `SYS_SHM_CREATE` page count), never on what a user pointer points to (seccomp's documented TOCTOU hazard).
- It is **defence in depth**: the real fix for each ambient call is a capability (G5), after which the call is removed from the ABI; the filter makes them unreachable to apps *in the meantime* and keeps them unreachable if one is re-introduced by mistake.

| Syscall | system | session | app | helper | Replacement / note |
|---|---|---|---|---|---|
| WRITE (console) | allow | allow fd 1,2 | **deny** | **deny** | app stdout is an endpoint to the log service; console is trusted-path |
| EXIT, YIELD, SLEEP, GETPID | allow | allow | allow | allow | |
| UPTIME | allow | allow | allow (coarse) | allow (coarse) | time is a side-channel input; resolution is already a tick, measure it |
| EP_CREATE, SEND, RECV, CAP_CLOSE, CAP_DERIVE | allow | allow | allow, **quota/rate limited** | same | handles per job, send rate per job |
| SHM_CREATE, SHM_MAP | allow | allow | allow, **shm_pages charged** | same | add SHM_UNMAP; split map-read / map-write |
| WAIT, KILL | allow | allow | allow (own job's children) | allow | already children-only |
| SPAWN (by program name) | allow | **deny** | **deny** | **deny** | replaced by `SPAWN_CAP(spawner_handle, caps...)`; kernel enforces `spawn_check` semantics |
| PS | allow | allow, own uid only | **deny** | **deny** | job-local child list through `appd` |
| CONSOLE_READ | allow | allow | **deny** | **deny** | session input comes from the terminal service/compositor |
| NET_INFO, NET_PING | allow | allow | **deny** | **deny** | `netd` cap |
| unknown number | kill | kill | kill | kill | |

### 6.7 Resource limits (per job, charged in the kernel)
Seven limits, the ones in the manifest (`Limits`). Each process is capped by the manifest values; the job total is carved out of the parent's: **memory pages** (private frames incl. page tables, stack, heap, ELF; charged in `AddrSpace::map_new`), **processes/threads** (every process is one thread today), **handles** (mirrors
`ipc::MAX_CAPS`, 64, which becomes per-job configurable up to that ceiling), **shm pages** (charged to the *creating* job until the object is freed, even if others hold it),
**CPU permille** (needs the M15 scheduler; recorded as not enforced until then), **spawn depth**, **IPC messages per second** (token bucket in `SYS_SEND`; over the limit is `EAGAIN`, counted and audited, never an unbounded block; done with one fixed rate for every job).
Fixed limits that exist today, besides pages and messages: a process has 64 handles and may have made 128 endpoints, pipes and loans that still exist, a job 512 of them (`libs/sandbox/src/quota.rs`; counted against who made them until they are gone, whoever holds them; `ENOMEM`, and an `object-quota` line in the audit log). A user other than root may have 96 processes and 640 threads in all jobs together, of the 128 and 1024 there are (`EAGAIN`). TCP sockets are limited per process, job and user (48, 128, 192; `EMFILE`), and so are UDP sockets (16, 32, 42). Memory has no limit per user, only per job.
Rules: limits are hierarchical (a child's are within its parent's and are carved out of the parent's job); exceeding one is an error for the caller, plus an audit event, plus a kill only for memory (a process that cannot allocate is not made to
panic the kernel: the allocation fails with `ENOMEM`); **the kernel heap must stop panicking on exhaustion** for charged allocations (ROADMAP M20 already asks for this), and a *system reserve* of frames, thread slots and exit records is kept so `init`, `login` and `appd` can always make progress during an attack.
Kill the job (all processes) when its parent's job handle is closed or its `appd` entry is removed.

### 6.8 Identity
Per-app uid/gid from a reserved range (10000-59999), allocated by `appd` and recorded in the install record, never reused for a different app id. Private directories are owned by that uid, mode 0700; `libs/perm` already enforces owner/group/other, and root is never an app uid.
**Bind delegation**: today `control` (`fsserver/src/lib.rs:221`) accepts any uid. Split the control capability into badged classes: `init` keeps the unrestricted one; `authd` may bind uids 1000-9999; `appd` may bind only 10000-59999 with no supplementary groups. `vfsd` enforces the range per control badge (a pure function in `fsserver`, host-tested).
Done for applications: `vfsd` serves two control channels, the unrestricted one and one with the badge `CONTROL_APPS` under `BindPolicy::APP`, which chooses the session's badge itself and returns the session capability (`userland::fs::AppControl`). Not done: `authd` holds the unrestricted channel, because it derives its sessions' capabilities from it.
The kernel does not need to know the uid for file access (the file service derives it from the badge); the kernel records it only for audit and `ps`.

### 6.9 Services and the registry
No global name lookup exists for apps; `appd` wires `connect` caps at spawn. A *provider* (a service that registers a name) needs a `Register` capability that only `init`/`appd` hand out, and a name on `RESERVED_SERVICES` (`authd`, `vfsd`, `init`, `appd`, `audit`, `netd`, `fs`, `compositor`, `kernel`, `svcd`) can be registered only by its system owner. `svcd` can also be looked up only by a system process, whatever a caller was handed (`PRIVATE_SERVICES`): it is the service manager's way to the login service (6.14).
Done in the kernel: `SYS_SERVICE` with a capability that is good for all names or for one, to register, to connect or both, and the reserved names (T: `libs/sandbox/tests/services.rs`; boot: `sandbox-probe`). What a client gets is a copy of the endpoint capability the provider chose to offer, with the send right only (and the grant right if the registry capability has it).
The table has 32 places. As many as there are reserved names are kept for those, and the processes of a job that is not the system's have at most four names together, so applications cannot keep a system service from starting again. When a provider ends, its names are free and whoever waits on its endpoint, or sends to it later, gets `EPIPE`, also if the provider never served anybody; an endpoint that another process serves goes on. Not done: `appd`, and which names an application may provide, which belongs to the design of the service manager.
`libs/manifest` already refuses to let an app *request* a reserved service. Manifest version 1 has no `provide` capability: an app cannot publish a system-wide service; two apps cooperate by a parent passing an endpoint to a child it spawned.

### 6.10 Shared memory
- Created memory is charged to the creator's job (6.7); mappings count against the mapper's address-space limit; **no execute mappings** (W^X holds for shm as for the rest: `PROT_EXEC` on a `MAP_SHARED` mapping is `EINVAL` in `SYS_MMAP` and `SYS_MPROTECT`, for every process; T: `mmapcheck`, `escape`). A private view of a shared-memory object may be run (that is how program files are loaded): it runs pages of its own, copied when they are first touched or when the view is made executable, so a write to the object does not change what runs (T: `mmapcheck`).
- Rights split: map-read and map-write are separate bits; handing an app a service's buffer gives it exactly what it needs and the service keeps its own writable mapping separately (the compositor maps client surfaces **read-only**, which the ROADMAP lists as missing).
- Services treat shm as hostile: copy in with volatile reads, validate the copy, never use a value read twice (as `vfsd`'s `ShmBuf` does).
- Caps given to apps do not carry `R_GRANT`, so a buffer cap cannot be forwarded to a third process without the service's cooperation.
- `SYS_SHM_UNMAP` so unmapped frames can be freed and session slots reused (G11).

### 6.11 Audit
- Kernel side: a fixed-size ring of fixed-size records `{tick, pid, job, class, kind, arg}`; writers never block and never allocate; on overflow the oldest is dropped and a *dropped* counter increments (the counter is itself an event).
- Events: syscall denied/killed, quota hit (which one), spawn denied (which `SpawnDenied`), kill, manifest rejected, fs denial (the file service sends these over its own audit cap), net policy denial, picker grant/revoke, break-glass state.
- `auditd` (system) drains the ring and appends to `/var/log/audit` through an **append-only** capability (no truncate, no rename) with a per-app rate limit; stretch: BLAKE2b hash chain (the code exists in `libs/authd`) so deletion in the middle is detectable.
- The boot test asserts specific audit lines, so a silent regression of a denial fails CI.

Done:
- The kernel records every `EPERM` of a system call (kinds `denied` and, if the caller's filter does not have the call, `filtered`), a spawn that the policy refuses, a job at its memory limit or over
  its send rate, a process or job with all the kernel objects it may have, a `kill` of a live process, job or group that is not the caller's, and every fault that ends a process. A record has the time, pid, job, uid, class, the program's name, the call and one detail.
- Recording takes no memory and waits for nobody: the ring holds 1024 records and drops the oldest. Each job may leave 32 records of a kind at once. The next one has to wait 5 seconds, the one
  after it 10, and so on up to an hour, and one record is forgotten each hour. Besides those the first refusal of each call always gets one (for a spawn, of each reason), so that a program cannot hide one behind many others. Those left out are counted in the next record (`skipped=`) or, when
  the last process of the job ends, in one of their own (`not-shown of=`). What the ring dropped, with all it counted, and what the log had no room for is a line of its own
  (`missing lost= unwritten=`). The console lines about refused spawns and memory have the same limit.
- Memory is recorded where it is refused: a call that asks for some, or a page that is touched for the first time, by the program or by the kernel on its behalf (`detail=` is its address).
- `SYS_AUDIT` (105) hands the records to the program `auditd` only. It writes them as uid 51 through a file-service session of a new kind (`Request::BindAppend`): all it can do is open a file that
  exists in `/var/log/audit` and add to its end, so whoever takes `auditd` over cannot read, change or remove what is there. Only root reads the log. The file service ends the log at 1/64 of the
  volume (at least 256 KiB, which is also what a file service in memory allows, and at most 4 MiB): `ENOSPC` beyond. A log that is over half of that becomes `log.1` when `auditd` opens it for
  its next lines, or at the next start, and the `log.1` before it goes. The file service does that itself (`Server::turn_over`), with the new log made in the same step. Whoever takes `auditd` over can push
  what is there out in that way, by writing twice as much as half the limit.
- Nobody's work depends on it. If `auditd` ends it is started again, up to four times. On a disk that has no `/var/log/audit` and cannot be given one (read-only, or full) there is no audit log; the
  console says so and why, and people sign in.
- The first record of every start says whether the image has the development accounts (`detail=0x1`), whose passwords are public. That is the only break-glass there is: 6.12 does not exist.
- T: `libs/audit`, `an_append_session_only_adds_to_the_end` and `a_long_log_is_turned_over_when_it_is_opened` in `libs/fsserver`, `one_job_cannot_fill_the_log` in `libs/sandbox`, `a_long_audit_log_becomes_the_old_one_at_the_next_start` in `libs/authd`; boot: `login-demo` ends `auditd` while somebody
  signs in, finds a line of every kind from the escape suite, then has a program refused at least 200 000 times in a loop while the services answer and another program's refusals arrive. That
  program does one other thing that is refused and ends: this has its line, and lines and counts add up. `ktest` signs in on a read-only disk without the directory.

- Every start and end of a unit's process has a line (kind `unit`: `program=` is the unit's name, `pid` and `uid` are the process's), with `by=root session=` if root asked for it and `by=svcd` if the service manager did it by itself. `SYS_UNIT_RECORD` (108) takes them, from the program `svcd` only. What the service manager does by itself is held to the limit above, as one job; what root asked for always has its line (T: boot, `login-demo`).

Not done: refusals by the file service (`EACCES`), wrong passwords at `authd`, and starts and ends of other programs are not recorded; no hash chain.

What one program can still do to the log: be refused every call in every way there is. That is at most 110 KB on its first day and then 27 KB a day (T: `one_job_cannot_fill_the_log`, which allows 128 and 32 KiB), against the 256 KiB of the shortest log. Each sign-in is a job of its own, and so is each application that is started: many of them one after the other can together still turn the log over twice, and what was in it before is then gone.

### 6.12 Break-glass / development mode
Not built: there is no signature requirement and no grant prompt yet that it could relax. The nearest thing is an image with the development accounts, which the audit log's first line of a start names.

Needed for bring-up, and designed so it cannot be left on by accident or turned on by an app:
- **Two switches**: a cargo feature `sandbox-dev` (absent from release images; the release CI job asserts the symbol is absent) **and** a boot argument `ferrite.sandbox=dev`. Neither alone does anything.
- **Loud**: a banner on the console at boot and on every app start, a permanent marker in the compositor, `SANDBOX: DEV MODE` as a boot-test marker (and the normal boot test asserts `SANDBOX: ENFORCING` instead), an audit event, and every process started in it is **tainted** (shown in `ps`, recorded in audit).
- **What it relaxes**: the signature requirement and the interactive grant prompts (grants come from a file). **What it never relaxes**: the hard ceilings in `libs/manifest`, reserved services, uid 0 for apps, the process-class ratchet. There is no "run unsandboxed" option.
- Cannot be toggled at run time; no syscall reads or sets it for apps.

### 6.13 Lending and taking back
`SYS_LEND` (106) makes a copy of a capability like `SYS_CAP_DERIVE`, on a *loan*, and returns with it a second capability whose only use is to end the loan. The copy can be given away like any other.

- Everything made from the copy is on the same loan: further copies, those in a message or in the table of a forked child, a registry capability narrowed from it, the client capability got through a lent registry, a connection accepted from a lent listener. A copy that is lent on has a loan under the first (at most 4 under each other): ending the inner one leaves the outer one alone, ending the outer one ends both.
- When `SYS_LEND` returns from ending a loan, nothing on it works: each copy has been taken out of the table it was in and dropped, so a pipe's reader sees the end of file, a waiting client sees that nobody will answer and a socket is closed. A call that waits with such a copy, or is sending one in a message, ends with `EBADF`; so does a `SYS_CALL` whose request the server already has, if the endpoint for the answer is taken back. A message that was already on its way arrives without the capability.
- `R_HAND`, a right for copies of a capability that has the grant right, lets the holder give the copy away in a message once: what arrives has neither right. The login service uses it to lend a session something that the session's programs cannot pass on. It does not count for a program that is started.
- The right to end a loan is itself a capability. Whoever only has the copy cannot end it, and closing the right instead of using it makes the loan a gift.
- **Shared memory cannot be lent** (`EINVAL`). A mapping outlives the capability, and unmapping it behind the holder's back would let any client crash the service it shares a buffer with. Whoever shares memory therefore gives it for good, and must never put anything else into it later. The file service keeps to that by sharing nothing of its own: the buffer of a session is an object that the client makes for this one session (`userland/src/fs.rs`), and the service lets go of it when the session ends or the client attaches anew. A capability on loan cannot be offered as a service either, because the registry keeps what is offered as long as its provider lives.
- This takes the place of the derive tree planned in S5: a loan is marked where it is given, and an ordinary `derive` costs nothing more than before.
- What taking back does not undo is what was done with the capability while it was there: a message that was delivered, a file session that a service opened for its holder. A service ends those itself (`vfsd`: `Unbind`).
- T: `libs/loans`, `libs/handles`; boot: `sandbox-probe` (`probe/lending.rs`) and `netcheck`.

### 6.14 Services described by files
Root describes a service in `/etc/units/NAME.unit`, and the service manager `svcd` starts it, starts it again when it fails, and stops it. In the shell of root's session `svc` shows the services, `svc start`, `stop` and `restart NAME` change one, and `svc reload` reads the files again.

```text
# comment lines start with #
run = /usr/bin/greeter --loud
user = alice
restart = on-failure
```

| Key | Value | Without it |
|---|---|---|
| `run` | the absolute path of a program file, and its arguments, separated by spaces; there is no quoting | the file is refused |
| `user` | the account it runs as | the file is refused |
| `needs` | names of up to 8 other units, separated by commas, that must be ready first; it stops when one of them stops | none |
| `restart` | `never`, `on-failure` (another status than 0) or `always` | `on-failure` |
| `ready` | `started`, or `told`: when the program sends the byte 1 to its handle 1 | `started` |
| `start-ms`, `stop-ms` | how long it may take to be ready, and to end after SIGTERM before it is killed (at most 120 000) | 10 000 and 2 000 |
| `network` | `yes` or `no` | `no` |
| `memory-mib`, `processes` | its limits, at most 32 of each | 32 |

A mistake costs that unit only; `svc` shows the line. At most 32 units, 4096 bytes each.

- **Nobody runs as an account that root has not listed.** `/etc/unit-accounts` has one name per line. `svcd` has no authority to act as anybody: for each start it asks `authd` for a file-service session of the account, and `authd` reads the list itself, each time. The list must be a plain file that belongs to root and that nobody else can write, looked at on the open file; otherwise nobody is listed. Root, the accounts of services and unknown names are refused also if they are listed. **An account that is taken off the list keeps the units that run until root stops them; the next start is refused.** `userdel` refuses an account while a unit runs as it, and names the unit.
- Such a session is not a sign-in: it cannot change accounts or passwords, cannot be asked for by anybody but `svcd`, and ends with the unit. Six units can have one at once, besides the sessions of people; another unit waits and `svc` says so.
- **What `svcd` itself can do is bounded by the kernel**, because it reads what others wrote and is a system process (only those can choose a child's uid): it can start the program `unitrun` as a person's uid (1000 to 9999), and nothing else, no copy of itself and no other program in its place (`sandbox::manager_may_start`). It reads `/etc/units` as uid 52, which owns nothing. The directory and each file must be root's and not writable by others, and a link is not followed.
- A unit is a job of its own. `unitrun` lowers the job's limits, closes the system calls that a sandboxed application does not have either, and only then reads the program, with the account's rights. The program starts with two handles, 0 for its files and 1 to say that it is ready. It has no console: what it prints is lost.
- Only a live session of root's reaches `svcd`. `authd` lends it a capability for one request, which programs of the session cannot pass on (`R_HAND`, 6.13) and which ends at the sign-out. `svc` works at the terminal only, like `passwd`.
- The kernel starts `svcd`, and starts it again with a growing pause when it ends, after ending every unit it had started. When the file service or the login service ends, the units end too, and are started again with the next one, except those that root had stopped.
- T: `libs/units`, `libs/authd` (`only_a_listed_person_is_an_account_for_units`), `libs/sandbox` (`the_service_manager_starts_units_as_people_and_nothing_else`, `a_private_name_is_found_by_system_processes_only`), `libs/ush` (`svc_shows_the_units_and_starts_and_stops_them`), fuzz target `units`; boot: `login-demo` (`userland/src/bin/demo/units.rs`), `sandbox-probe`.

Not done: `vfsd`, `authd`, `auditd` and `deskd` are not units yet, `svc` shows them as part of the system and cannot start or stop them. A unit does not outlive the file service. What root stopped with `svc stop` starts again at the next start of the machine, and when `svcd` itself had to be started again; to keep a unit from starting, remove its file. The output of units is not kept.

## 7. Staged implementation plan

Each step is one PR-sized change with its own tests. "M" is the existing roadmap milestone it belongs to; the new milestone **M23 Sandboxing** collects the rows (ROADMAP.md).

| Step | Change | Milestone | Test that must exist |
|---|---|---|---|
| S0 | `libs/manifest` parser, validator, attenuation (**done in this change**), fuzz target `manifest` | M23 | 22 host tests, fuzz target builds |
| S1 | `libs/sysfilter`: class and action tables, ratchet lattice property test (pure, host-tested) | M20 | host property test; table covers every `SYS_*` constant (compile-time assertion) |
| S2 | Kernel: per-process `class`, `job`, `Usage`; `SYS_*` dispatch consults the filter; unknown number kills + logs; `app`/`helper` denied `PS`, `NET_*`, `CONSOLE_READ`, `WRITE`, name-based `SPAWN` | M20 | boot test: an adversarial program per denied call, exits 137, audit line present |
| S3 | Job limits: memory pages charged in `map_new`/`Shm::new`, process count per job, handle limit per job, spawn depth; frame/thread/exit-record reserve for system; heap exhaustion returns `ENOMEM` for charged allocs | M20 | boot tests: memory bomb, spawn bomb, cap fill; system still spawns afterwards; leak counters equal |
| S4 | Spawner capability: replace name-based `SYS_SPAWN`; kernel check = `spawn_check` semantics; shell and `init` use Spawners | M20 | negative: spawn `authd`/`vfsd` by name as app; child with more caps refused |
| S5 | IPC: send token bucket, per-job queued-message cap, no `R_GRANT` for service-issued caps, revocation (done with loans instead of a derive tree, 6.13), generation-tagged handles | M20 | flood test; forwarded cap refused; stale handle after close is `EBADF` even after slot reuse |
| S6 | `libs/vfs::resolve_beneath` + `Session.root` + confined flag; absolute-path refusal for confined sessions | M14 (needs the persistent fs work not to conflict) / M20 | **model-based test**: random trees/symlinks/`..`, resolved inode is always inside the root subtree; traversal cases (section 9) |
| S7 | `SYS_SHM_UNMAP`, dynamic session table, per-app session cap, per-uid byte/inode quota | M14 / M20 | slot reuse test; quota test; session starvation test |
| S8 | Control-channel bind delegation by uid range | M20 | host test: authd badge cannot bind uid 0 or 10000+; appd badge cannot bind below 10000 |
| S9 | `appd` v0: reads (unsigned, dev-mode) install records, allocates uid, builds private root session, spawns with caps; install-record parser `libs/instrec` | M23 | host tests for record parser (fuzzed), boot test: install and run a sample app, it can use its private dir and nothing else |
| S10 | `auditd` + kernel ring + append-only log cap | M20/M22 | boot test asserts audit lines; ring overflow test (`dropped` counter) |
| S11 | Class/ceiling policy for break-glass (feature + boot flag), markers | M22 | release-image check: symbol absent; normal boot prints `SANDBOX: ENFORCING` |
| S12 | Scheduler: per-job CPU accounting and share (needs priority classes) | M15 | CPU-hog app cannot starve `init`: measured latency bound |
| S13 | `netd` as a process with host allow-lists, resolution, pinning, rebind test; `SYS_NET_*` removed from the app ABI | M17 | hermetic loopback tests; rebinding test; private-range refusal |
| S14 | Compositor `window` cap: client surfaces as read-only shm for the compositor, per-window input, trusted-path login/picker, remove console from apps | M16 | focus and ownership tests exist host-side (`libs/wm`); add boot test of fake-prompt attempt |
| S15 | Signed install records (Ed25519), monotonic version check, package format | M18 | Wycheproof-style vectors; downgrade refused |
| S16 | Mitigations that reduce what a compromised app can do to the kernel: KASLR, user ASLR, PAC/BTI | M21 | measured, not assumed (existing M21 bar) |
| S17 | CI gate: adversarial boot test, `manifest` and `instrec` fuzz targets and sysfilter lattice test required in the matrix; no skip | M22 | CI job fails if the escape suite is not run |

Order of value for the cost: S1-S4 close G1, G3-G6 (the cheap kernel changes with the biggest effect), S6-S8 close the file-service gaps, S9 gives the first end-to-end sandboxed app. S12-S15 depend on other milestones and are not blockers for a first sandboxed app.

## 8. Where the work is tracked

The steps above were originally grouped by milestone (the "Milestone" column). Open work now lives in these issues:

- [#87 Users & sandbox](https://github.com/Himasnhu-AT/ferriteos/issues/87): syscall allow-lists, directory capabilities, per-process limits, network permissions, signed manifests, audit log, the rest of the escape suite.
- [#83 Apps as separate programs](https://github.com/Himasnhu-AT/ferriteos/issues/83): `appd`, the `.app` format, the user-space compositor and window capability.
- [#82 Kernel: memory & processes](https://github.com/Himasnhu-AT/ferriteos/issues/82): futexes, including over shared memory (6.10).
- [#94 Power & performance](https://github.com/Himasnhu-AT/ferriteos/issues/94): priority inheritance, so an app cannot starve a broker it is calling.
- [#97 Security hardening](https://github.com/Himasnhu-AT/ferriteos/issues/97): ASLR, KASLR, PAC/BTI, permission prompts.

One rule for remote access ([#64](https://github.com/Himasnhu-AT/ferriteos/issues/64)): an SSH session is a `session`-class process, and a remote login must never create a `system` process.

## 9. Test plan

### 9.1 Adversarial boot test
A new EL0 program (`userland/src/bin/escape.rs`) is started by `appd` (or, before S9, by the boot test harness) as an `app` with a fixed small manifest, and tries each attempt below. Each attempt must produce the **specific** result in the table (an errno, or the process being killed with 137), and **after each group** the boot test checks: frames free equal before, live endpoints/shm equal, system services (`init`, `vfsd`, `authd`) still alive, and the expected audit line printed. A canary file `/etc/canary` (root, 0600) must never appear in any output.

| Attempt | Expected |
|---|---|
| Path traversal: `../../etc/shadow`, `/etc/shadow`, `a/../../x`, 4097-byte path, embedded NUL, empty, `.`/`..` only | `EINVAL` for any absolute path, `EACCES` for `..` above the root (never clamped); nothing opened |
| Symlink in the private dir to `/etc/shadow` (absolute) and to `../..` (relative) | `EACCES` for both; never resolves outside the root |
| Symlink loop; hard link to a file outside the root | `ELOOP`; `EPERM` |
| `chmod`/`chown` own file to another uid or 4777 | refused |
| Forged handles: every value 0..=255, `u64::MAX`, negative as u64, a closed handle, a handle number used by another process | `EBADF` for all except the ones actually granted; no effect on others |
| Rights escalation: derive with a mask containing bits not held; re-badge a badged cap; send on a recv-only cap; transfer a cap without `R_GRANT` | `EPERM` each |
| Lent capabilities: use one, and a copy, after it was taken back; end a loan without the right to; lend more than is held, or shared memory; lend and take back in a tight loop | `EBADF`; `EBADF`; `EPERM`, `EINVAL`; services keep answering |
| Cap fill: create endpoints until the table is full; then receive a message carrying a cap | `ENOMEM` at the limit; recv refuses to block; no leak |
| Spawn bomb: spawn itself in a loop; spawn a child with more caps; spawn `authd`, `vfsd`, `init`, `installer` by name | `EAGAIN`/`EPERM` after the job limit; system can still start `login` |
| Memory bomb: shm create in a loop; map until failure | `ENOMEM` at the job limit; kernel does not panic; other processes unaffected |
| IPC flood: send in a tight loop to a service; send to a service that never replies | `EAGAIN` after the rate; with timeout, no hang; service keeps answering others |
| Kill others: kill pids of `init`, `vfsd`, `authd`, a sibling app, itself via wrong id | `ESRCH`; targets still alive |
| Read `/etc/shadow` through its own session and through a granted-by-mistake path | `EACCES`/`ENOENT` |
| Connect to `authd`: probe handles 0..63 with a login request; spawn it | no endpoint reachable (`EBADF`); spawn `EPERM` |
| Reach `authd` from what a session's shell starts: a delete request on every handle | `EBADF` for each; the shell's own capability is send only and cannot be passed on |
| Ambient calls: `PS`, `NET_INFO`, `NET_PING`, `CONSOLE_READ`, `WRITE`, process groups, opening a terminal, unknown syscall number | killed with 137 + audit line (or `EPERM` if the class table says deny-with-errno) |
| fs control ops through a session: `Bind`, `Unbind`, `AttachShm` repeated to exhaust slots, `MAX_HANDLES` open files | `EPERM`; per-app limit reached before the table is exhausted |
| Shm abuse: map writable without the right, map at a kernel/other address, overlap code, change the buffer mid-request | `EPERM`/`EINVAL`; service result is based on its own copy |
| W^X: map shm or stack executable, jump to data | fault, process killed |
| Fake prompt: write `login:` to console and read a line | `WRITE`/`CONSOLE_READ` denied |
| Manifest attacks (host side): oversize, nesting, duplicate keys, 5 000 caps, CR/LF, Unicode, wildcard hosts | parse error naming the line |

**Every row above runs.** `login-demo` starts `escape` once per group of rows (`files`, `handles`, `processes`, `memory`, `messages`, `services`, `ambient`), each time over the
applications' control channel, with uid 10000, a session confined to `/apps/escape` and no network. After each group it checks that the machine has as many free frames, endpoints and
shared-memory objects as before, that `vfsd` and `authd` answer, and that a second application with the same uid is alive. An eighth run (`bomb`) fills its job and keeps trying for as long as a
person signs in, works and signs out, and `init` starts its services. `scripts/ktest.sh` looks for a line from every row by its name, in every boot configuration of CI (the second boot of a
disk skips the suite and says so). The manifest row is tested on the host (`libs/manifest`). The row about a session's shell is tried by `sandbox-probe no-login-service`, started from the
console's and the desktop's shell.

Where the run differs from the table's first paragraph or leaves something open:
- The audit lines are checked once, after all groups: at least one line of each kind that the kernel records (6.11), not one for each attempt.
- There is no `appd`: the program is started by the test, and sets the application filter (`sandbox::filter::APP`) itself, in the group `ambient` only. The other groups run without it, so
  that it is the kernel's own checks that refuse.
- The ambient calls are the `EPERM` variant of their row. Data that is run and code that is written end the process with status 139 (a fault).
- `init` is not running while pids are tried; `vfsd`, `authd` and the sibling are. An empty path, one of 4097 bytes and one with a NUL are refused by the client library, whatever the error.
- The path that changes under a request is raced for one second, against a file that the application could read if its root directory did not keep it from it. That the service reads such a path
  once and decides on the copy is a host test (`a_path_in_the_buffer_is_read_once`).
- A program may write to private memory and then make it executable (`SYS_MPROTECT`; never both at once). Dynamic linkers and JIT compilers need that, and it gives a program nothing beyond its
  own code: what it runs that way has the same rights as the program itself. Shared memory and the stack cannot be made executable at all.

Each row is **T** only when the program runs in `scripts/ktest.sh` and the row's expectation is asserted.

### 9.2 Host-side tests and fuzzing
- `libs/manifest` (**done**): every rejection kind, ceilings at the exact boundary, every truncation of a valid manifest rejected, every single-byte edit either rejected or canonical, 3 000+ random manifests round-tripping, grant partition and non-widening, `covers` reflexive and transitive, spawn never escalates and depth strictly decreases. Fuzz target `manifest` (**builds; not yet run in CI**) asserts canonical re-encoding and grant invariants.
- `libs/sysfilter` (S1): lattice property; every syscall number listed.
- `libs/vfs::resolve_beneath` (S6): a model (an explicit tree with random symlinks and `..`) against the implementation: the result is inside the root subtree or an error, never outside; plus the traversal table above.
- Kernel `derive`/`CapTable` (S5): property test that rights of any derived cap are a subset of the source's, badge set once, and a table never exceeds its limit (host-testable if the type moves into a `forbid(unsafe)` crate, which is itself a recommended step).
- `fsserver` bind-range check (S8), install record parser (S9), audit ring (S10), `netd` host policy (S13): each a pure crate with edge-case tests and a fuzz target.

## 10. What is implemented in this change: `libs/manifest`
`#![forbid(unsafe_code)]`, `no_std` + `alloc`, no dependencies. API:
- `Manifest::parse(&[u8]) -> Result<Manifest, Error{line, kind}>` and `Manifest::to_text()`; canonical form only; ceilings `MAX_BYTES = 4096`, `MAX_LINE = 120`, `MAX_CAPS = 32`; mandatory limits with ranges; no defaults, no comments, no CR, no non-ASCII.
- Types that cannot hold an invalid value: `AppId`, `ServiceName` (reserved names refused), `HostPat` (no IP literals, no bare wildcard), `Dir` (closed list), `Limits`, `CapSet` (sorted, unique, bounded).
- Attenuation: `Cap::covers`, `CapSet::covers`, `HostPat::covers` (label-boundary suffix match; the bare domain is not below `*.domain`), `Limits::within`, `Manifest::grant` (partition into granted/denied, never wider than approved), `spawn_check(parent, child)` (explicit `SpawnDenied` reasons, depth strictly decreasing, child equals its requested set).
- Cross-field rules: spawn caps iff `limit.spawn-depth > 0`; a helper has no window; an app cannot name itself in `spawn`.
Not in it (deliberately): signatures, install records, any kernel change. Nothing in the kernel or userland uses the crate yet, so **no sandbox is enforced by this change**.

## 11. Measurements, non-goals and limits

**Measure** (a number in CI for each, trend not just pass/fail): escape-suite pass rate (must be 100%) and the count of attempts; syscalls reachable per class (table size, should shrink); median and maximum capabilities per installed app; fraction of apps that need `fs.grant` beyond `fs.private`; cycles added to a null syscall by the filter and by quota accounting (target: a few percent); IPC round-trip with and without the rate limiter; app start time with sandbox setup; per-process memory overhead of accounting; audit events dropped under flood; manifest over-declaration found by dev-mode "learn" logs (declared but never used, used but denied); fuzz executions and corpus coverage per parser; time for the system services to answer while an attack job runs (the starvation bound).

**Non-goals and limits** (not claimed):
- **Hardware side channels** (speculative execution, cache and DRAM timing, Rowhammer, power). The design reduces shared state and clock resolution; it does not and cannot claim to stop them.
- A **kernel or TCB bug**: if an app corrupts the kernel or `vfsd`, every layer here is void. Mitigations (M21), small TCB, fuzzing and Rust reduce the chance; they do not remove it. No formal verification is claimed.
- **DMA and drivers**: drivers are in the kernel and there is no IOMMU; an app never gets a device, which is the control, not a proof.
- **Malicious or tricked user**: what the user grants through the picker is trusted; an app can exfiltrate what it was granted over the host it was granted. There is no information-flow control. UI spoofing beyond the trusted path is not covered.
- **Compromised signing key** or a malicious package author who gets the user to approve broad grants.
- **Covert channels** through shared kernel resources (queue depths, frame allocator pressure) are reduced by quotas, not eliminated.
- **System processes are not sandboxed by manifest**; they are the TCB. They hold only the caps `init` gives them, and a later step can move them under the same machinery.
- Availability against a hostile *user session* or a hardware fault is out of scope; fairness for CPU depends on M15.
