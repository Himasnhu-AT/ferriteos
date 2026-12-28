# SMP: bring-up, scheduler and locking audit

Status: the kernel starts every CPU the device tree lists (PSCI CPU_ON), schedules threads on all of
them from one locked run queue with three priority classes, and boots and passes the whole boot test
at 1, 2 and 4 CPUs (`KTEST_SMP=N sh scripts/ktest.sh`). Not done: per-CPU run queues and work stealing
(a deliberate choice, see below), priority inheritance for IPC servers, CPU affinity, a shutdown path
that parks the other CPUs first. Open work is tracked in
[#94](https://github.com/Himasnhu-AT/ferriteos/issues/94).

## Bring-up

1. `sys::probe_dtb` reads the `/cpus/cpu@N` `reg` values (`fdt::Fdt::cpu_ids`, host-tested) and the PSCI
   conduit. `cpu::discover` makes the boot CPU index 0 (its MPIDR must be in the list, or the kernel
   panics) and numbers the others in tree order. At most `smp::MAX_CPUS` (8) are used; if the tree lists
   more, the kernel says so and leaves the rest off.
2. After the interrupt controller and scheduler are up, `cpu::start_secondaries` fills a per-CPU
   `CpuBoot` block (MAIR, TCR, TTBR1, SCTLR, CPACR copied from the boot CPU's live registers, the
   temporary identity root, the stack top, the CPU index, the Rust entry), cleans it to the point of
   coherency (the new CPU reads it with caches off) and calls PSCI `CPU_ON` with the physical address of
   `secondary_start` (boot.rs) and the block as context. A refused CPU_ON or a CPU that is not online
   after 2 s is a panic naming the CPU; there is no silent fallback to fewer CPUs.
3. `secondary_start` runs with the MMU off, loads the registers, enables the MMU through the boot CPU's
   identity map (`BOOT_L1`, never modified after boot, so it is still valid), sets the stack and
   TPIDR_EL1 (= CPU index) and jumps to `cpu::secondary_entry` in the higher half. That drops the
   identity map, installs the vectors, brings up the CPU's redistributor (found by matching its MPIDR
   affinity to `GICR_TYPER`, `smp::gic::find_redistributor`), CPU interface and timer, registers its
   idle thread with the scheduler, marks itself online and enters the idle loop.
4. The secondary boot stacks are static 32 KiB buffers without guard pages (thread stacks have guards).

## Scheduler

* One run queue (`SCHED`, a spin mutex taken only with IRQs masked) for all CPUs. This is the
  "locked global queue" option: at the thread limit (1024) a scan under the lock is still cheap, and a single
  queue needs no stealing or balancing logic whose races would have to be audited as well. Per-CPU
  queues with stealing are the upgrade if lock contention ever shows up.
* Each CPU has a pinned idle thread (CPU 0's is an ordinary thread, the others are the CPUs' boot
  contexts). Idle threads never compete with real threads.
* Choosing the next thread is `smp::policy::pick` (host-tested): killed threads first; then class
  System > Interactive > Background; within a class the thread that has been ready longest. A thread
  whose class wait bound has passed competes as System (aging: 1 tick for Interactive, 4 for
  Background), so nothing starves. Kernel threads and system processes are System, session and app
  processes Interactive, helpers Background; an Interactive thread that uses 3 whole slices in a row
  without blocking runs as Background until it blocks again (CPU hogs stay behind interactive work).
* Preemption: every CPU's timer calls `sched::tick`. The system tick counter (`irq::ticks`) is advanced
  by CPU 0's timer only, so deadlines and `HZ` do not depend on the CPU count. A tick is timed from the
  handling of the one before, so what an interrupt comes late adds up: the counter can run behind, never ahead.
* IPIs: SGI 1 (`irq::IPI_RESCHEDULE`) asks a CPU to run the scheduler. It is sent when a thread becomes
  ready (spawn, wake, message delivery) to one idle CPU, and when a thread is killed to the CPU it runs
  on, so a kill takes effect at once on any CPU. A stale idle flag costs a needless IPI or a missed one,
  which the next tick covers.
* Switching without a race: a thread's `on_cpu` flag is set when a CPU picks it and cleared by
  `switch_to` (store-release) only after its stack pointer is saved. The picker and the reaper skip
  threads with the flag set, so no CPU resumes a stale stack pointer and no stack is freed while in use.
  A thread that blocked itself and is woken before it switched away is still its CPU's current thread;
  that CPU keeps it.

## Audit: shared state

Every `static` and lock in the kernel, and what makes it safe with several CPUs. There is no
`static mut`. Lock order: object locks (endpoint, pipe, NET) before `SCHED`; `SCHED` before the leaf
locks (heap, frame allocator, kernel-stack bitmap, console). A leaf lock never takes another lock. A
process's address-space lock is taken without holding `SCHED`; heap and frame allocations happen under it.
Every spin lock is taken with IRQs masked, so a CPU never takes an interrupt that wants a lock its own
thread holds; other CPUs simply spin until it is released.

| State | Protection |
|---|---|
| `sched::SCHED` (thread table, per-CPU current, exit records) | spin mutex, IRQs masked; see above |
| `Thread::on_cpu` | atomic; set under SCHED, cleared by `switch_to` |
| `sched::IDLE`, `BUSY_TICKS`, `LAST_EXIT_TICK` (self-test builds only) | atomics, Relaxed (hints and statistics) |
| `mm::frame::FRAMES_ALLOC` | spin mutex via `with_frames` (IRQs masked) |
| `mm::kstack::USED` | spin mutex via `with_used` (IRQs masked); the self-test claims every slot under one hold |
| kernel heap (`IrqSafeHeap`) | `LockedHeap` spin lock plus IRQ masking |
| `console::OUT` (UART output) | spin mutex, IRQs masked, held for one `print!` or for one chunk of a `write_bytes` (a long write releases it between chunks; a line of up to 2 KiB is not split); owner CPU recorded so a panic inside a print does not deadlock |
| `virtio_blk::DEV` (the disk) | spin mutex held only to take the device out of its slot or put it back, never across a request; other threads wait by sleeping (`WAITERS`); the holding process is `OWNER`, an atomic changed by compare-and-swap |
| `entropy::POOL` | spin mutex, IRQs masked |
| `console::RX` (input ring) | spin mutex; only CPU 0's timer drains the UART, readers take it with IRQs masked |
| `sys::KLOG` | spin mutex, IRQs masked |
| `netdev::NET` (stack, NIC, sockets) | spin mutex via `with_net` (IRQs masked); `CLOSE_REQ`, `CLOSE_ANY`, `LIVE_SOCKETS` atomics (a drop sets its `CLOSE_REQ` entry and then `CLOSE_ANY`; the pump clears `CLOSE_ANY` before it reads the entries, so a request is never missed) |
| terminals (`tty::State`), `tty::SESSIONS`, `tty::HELD` | one spin mutex for each terminal inside an `Arc`, held for at most 256 bytes of work, whatever they do to the line (a read by a program copies up to 4 KiB), and between two such pieces interrupts are let in; the other two are lists. IRQs masked. Order: `SESSIONS`, a terminal, then an address space or SCHED. Signals are raised and threads woken with none of them held |
| endpoints (`ipc::Endpoint`), pipes (`pipe::State`) | one spin mutex each inside an `Arc`; taken with IRQs masked, before SCHED |
| `ipc::LIVE_ENDPOINTS`, `pipe::LIVE_PIPES`, `uspace::LIVE_SHM`, `syscall::EXITS_OK/USER_FAULTS/SPAWN_DENIALS` | atomics (counters) |
| capability table, filters, network right of a process; mailbox of a thread | the first three in the `Thread` record of the process's first thread, reached by every thread of it under SCHED (`with_process`); the mailbox in the receiving thread's record |
| address space of a thread (`Thread::space`) | a spin mutex of its own inside an `Arc`, locked by the process or by one of its threads for user copies, mappings and page faults, outside SCHED. Threads of a process share the one space, so it is held only for short operations that do not block (a fault, a copy, a map), never across a sleep or a wait |
| `futex::WAITERS` (threads waiting on a word) | spin mutex, IRQs masked. A wait compares the word and registers the waiter under this lock, then marks itself blocked (so a wake cannot fall between the two); a wake removes waiters under it and wakes them after the registration. Lock order: `futex::WAITERS` before `SCHED`; the space lock is taken (to read the word) before it, never under it |
| `frame::EXTRA_HOLDERS` (holders of a frame beyond its first, for copy-on-write and shared pages) | spin mutex, IRQs masked; a leaf (nothing is taken under it); `SHARED_FRAMES` is its counter |
| `signal` state: `Thread::sig_pending`, `sig_blocked`, `sig_stack`; handlers in `AddrSpace::sig` | the first three inside the `Thread`, under SCHED (a sender gives a signal to one thread that does not block it; one that none can take stays with the first); the handlers under the space lock. Delivery runs on the way back to EL0 on the thread's own CPU |
| job control: `Thread::group`, `session`, `control`, `execed`, `child_group`; `ExitRec::group` | in the record of the process's first thread, under SCHED. A stop sets `control` and collects the CPUs to interrupt in one hold; `hold_while_stopped` checks it and blocks the thread in one hold, so a continue cannot fall between. `Thread::owed` is the thread's own and says that signals wait for the end of a `SYS_CALL`; `Thread::sig_fatal` marks the pending signals that do not. The signal actions (space lock) are read before SCHED is taken, and SIGCHLD to the parent is raised after it is released |
| user FP/SIMD registers (`Thread::fp`) | saved and restored by `switch_to` for threads with an address space (`fp_save`, `fp_restore`), so they are in memory whenever a thread is not on a CPU; the kernel itself is soft-float and does not touch them |
| `heap::COPYING` | atomic: bytes of program images being copied for unprivileged callers; raised before the free-heap check |
| user address spaces (page tables) | owned by one thread or shared by the threads of a process, which can run on several CPUs at once: every change to a page that another CPU may have in its TLB (munmap, mprotect, a copy-on-write fault, fork making pages read-only) is followed by `tlbi ...is` and `dsb ish`; before that: owned by one thread, which runs on one CPU at a time; `switch_root` flushes the CPU's TLB on every root change and `unmap_shm` broadcasts (`tlbi vmalle1is`), so no CPU keeps entries of a space it is not running |
| kernel page tables (`mmu::Tbl`, `unsafe impl Sync`) | written only in single-CPU early boot, before any secondary starts; read-only afterwards |
| `mmu::BOOT_L1` | never modified after boot; read by hardware walks of a starting CPU |
| `irq::TICKS`, `RELOAD`, `CPU_TICKS`, `CPU_IPIS` | atomics; TICKS written by CPU 0 only |
| `power::CONDUIT`, `sys::LOGIN`, `LOGIN_TEST` | atomics written once at boot |
| `cpu::MPIDR`, `CONFIGURED` | written in early boot before secondaries start; `ONLINE` atomic, bit set by the CPU itself |
| `cpu::BOOT` blocks, `cpu::STACKS` (`unsafe impl Sync`) | each written by the boot CPU before its CPU_ON, then used by exactly one CPU |
| exception stacks (`trap.rs`) | one 16 KiB stack per CPU, picked by TPIDR_EL1 |
| display, input, GPU devices | used only by the boot thread (`kmain`); it is an ordinary thread and may migrate, but there is one logical user at a time |
| instruction cache after loading code | `ic ialluis` and `dsb ish` (inner-shareable broadcast) in `proc::sync_icache` |

Rules that used to be "syscalls run with interrupts masked, one CPU" and are now explicit:

* A syscall still runs with IRQs masked on its CPU. That no longer means exclusive access: shared state
  needs one of the locks above.
* A killed process is torn down by itself at a kernel exit boundary (syscall return, IRQ return); the
  victim may be running on another CPU, which is why `kill` sends an IPI there.
* `sched::with_current_ident` (used by the fatal exception report) only try-locks SCHED.
* Code that reads `cpu::cpu_id()` for per-CPU data runs with IRQs masked, so the thread cannot move.

## Testing

* Host: `cargo test -p smp -p fdt` (priority policy with a starvation bound, PSCI status decoding,
  redistributor walk, SGI encoding, device-tree CPU list).
* QEMU: `sh scripts/ktest.sh` (1 CPU), `KTEST_SMP=2 sh scripts/ktest.sh`, `KTEST_SMP=4 sh scripts/ktest.sh`.
  Besides the whole existing boot test, the kernel's `selftest: smp OK` line requires: every configured CPU
  online, a thread seen running on every CPU, timer interrupts on every CPU.
* Not covered by any test: a machine with more than 8 CPUs, a machine without PSCI, real hardware.
