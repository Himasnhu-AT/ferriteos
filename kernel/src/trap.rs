//! Exception vectors: synchronous faults are reported (ESR/ELR/FAR + backtrace) and stop the kernel;
//! IRQs save the caller-saved registers, run the handler and return with eret.
use core::arch::{asm, global_asm};

global_asm!(
    r#"
    .section .text.vectors, "ax"
    .balign 0x800
    .global exception_vectors
exception_vectors:
    .macro ventry kind
    .balign 0x80
    .if \kind == 5
    b       irq_entry
    .elseif \kind == 9
    b       lower_irq_entry
    .elseif \kind == 8
    b       lower_sync_entry
    .else
    mov     x0, #\kind
    b       exception_entry
    .endif
    .endm
    .irp k, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    ventry \k
    .endr
exception_entry:
    // Every exception that lands here is fatal. Leave the faulting stack (it may be a stack that just
    // overflowed into its guard page, where pushing anything would fault again) for a dedicated one.
    // (one stack per CPU, picked by the CPU index in TPIDR_EL1, so two CPUs faulting at once do not share one)
    mov     x1, sp
    adrp    x2, exc_stack_base
    add     x2, x2, :lo12:exc_stack_base
    mrs     x3, tpidr_el1
    add     x3, x3, #1
    add     x2, x2, x3, lsl #14
    mov     sp, x2
    bl      exception_handler
1:  wfe
    b       1b

    .macro save_user
    sub     sp, sp, #272
    stp     x0, x1, [sp, #0]
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    stp     x8, x9, [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]
    stp     x18, x19, [sp, #144]
    stp     x20, x21, [sp, #160]
    stp     x22, x23, [sp, #176]
    stp     x24, x25, [sp, #192]
    stp     x26, x27, [sp, #208]
    stp     x28, x29, [sp, #224]
    str     x30, [sp, #240]
    mrs     x0, elr_el1
    mrs     x1, spsr_el1
    stp     x0, x1, [sp, #248]
    .endm

    .macro restore_user
    ldp     x0, x1, [sp, #248]
    msr     elr_el1, x0
    msr     spsr_el1, x1
    ldp     x2, x3, [sp, #16]
    ldp     x4, x5, [sp, #32]
    ldp     x6, x7, [sp, #48]
    ldp     x8, x9, [sp, #64]
    ldp     x10, x11, [sp, #80]
    ldp     x12, x13, [sp, #96]
    ldp     x14, x15, [sp, #112]
    ldp     x16, x17, [sp, #128]
    ldp     x18, x19, [sp, #144]
    ldp     x20, x21, [sp, #160]
    ldp     x22, x23, [sp, #176]
    ldp     x24, x25, [sp, #192]
    ldp     x26, x27, [sp, #208]
    ldp     x28, x29, [sp, #224]
    ldr     x30, [sp, #240]
    ldp     x0, x1, [sp, #0]
    add     sp, sp, #272
    eret
    .endm

lower_sync_entry:
    save_user
    mov     x0, sp
    bl      lower_sync_handler
    restore_user

// An interrupt taken in user mode: the same full frame as a system call, so that a signal can be
// delivered on the way out (see signal.rs) and the handler can return to exactly this state.
lower_irq_entry:
    save_user
    bl      irq_handler
    mov     x0, sp
    bl      lower_irq_tail
    restore_user

irq_entry:
    sub     sp, sp, #192
    stp     x0, x1, [sp, #0]
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    stp     x8, x9, [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]
    stp     x18, x29, [sp, #144]
    str     x30, [sp, #160]
    mrs     x0, elr_el1
    mrs     x1, spsr_el1
    stp     x0, x1, [sp, #176]
    bl      irq_handler
    ldp     x0, x1, [sp, #176]
    msr     elr_el1, x0
    msr     spsr_el1, x1
    ldp     x2, x3, [sp, #16]
    ldp     x4, x5, [sp, #32]
    ldp     x6, x7, [sp, #48]
    ldp     x8, x9, [sp, #64]
    ldp     x10, x11, [sp, #80]
    ldp     x12, x13, [sp, #96]
    ldp     x14, x15, [sp, #112]
    ldp     x16, x17, [sp, #128]
    ldp     x18, x29, [sp, #144]
    ldr     x30, [sp, #160]
    ldp     x0, x1, [sp, #0]
    add     sp, sp, #192
    eret

    .section .bss.exc_stack, "aw", @nobits
    .balign 16
exc_stack_base:
    .skip   {EXC_STACKS_BYTES}
"#,
    EXC_STACKS_BYTES = const crate::cpu::MAX_CPUS * 16384,
);

unsafe extern "C" {
    static exception_vectors: u8;
}

/// CPACR_EL1 with FP/SIMD enabled at EL0 and EL1 and everything else as at reset (FPEN, bits 21:20).
const FPEN_ON: u64 = 0b11 << 20;

/// Installs the vector table and the EL0 trap controls of the calling CPU (every CPU calls this).
pub fn init() {
    // SAFETY: only takes the address of the vector table symbol and writes VBAR_EL1.
    unsafe {
        let addr = core::ptr::addr_of!(exception_vectors) as u64;
        asm!("msr vbar_el1, {}", "isb", in(reg) addr, options(nomem, nostack));
    }
    // What EL0 may do is set here and not inherited from the reset state: FP/SIMD without a trap
    // (the scheduler saves and restores it for every user thread, see sched::FpState; the kernel
    // itself is soft-float and never touches the registers, so what an interrupt leaves in them
    // is the interrupted program's), no access to the timers and counters, no masking of
    // interrupts (SCTLR_EL1.UMA).
    let (cpacr, cntkctl, sctlr): (u64, u64, u64);
    // SAFETY: CPACR_EL1.FPEN = 0b11 enables FP/SIMD at EL0 and EL1 (the context switch uses it at
    // EL1); the kernel uses no EL0 timer access; SCTLR is read, modified in the one bit and written
    // back. The values are read back for the check below.
    unsafe {
        asm!(
            "msr cpacr_el1, {fpen}",
            "msr cntkctl_el1, xzr",
            "mrs {s}, sctlr_el1",
            "bic {s}, {s}, #(1 << 9)",
            "msr sctlr_el1, {s}",
            "isb",
            "mrs {p}, cpacr_el1",
            "mrs {k}, cntkctl_el1",
            "mrs {s}, sctlr_el1",
            fpen = in(reg) FPEN_ON,
            p = out(reg) cpacr,
            k = out(reg) cntkctl,
            s = out(reg) sctlr,
            options(nostack)
        )
    };
    assert!(
        cpacr == FPEN_ON && cntkctl == 0 && sctlr & (1 << 9) == 0,
        "EL0 trap controls did not take: CPACR {cpacr:#x}, CNTKCTL {cntkctl:#x}, SCTLR {sctlr:#x}"
    );
}

#[unsafe(no_mangle)]
extern "C" fn exception_handler(kind: u64, fault_sp: u64) -> ! {
    let (esr, elr, far): (u64, u64, u64);
    // SAFETY: reading system registers has no side effects.
    unsafe {
        asm!("mrs {}, esr_el1", out(reg) esr, options(nomem, nostack));
        asm!("mrs {}, elr_el1", out(reg) elr, options(nomem, nostack));
        asm!("mrs {}, far_el1", out(reg) far, options(nomem, nostack));
    }
    let names = ["sync", "irq", "fiq", "serror"];
    crate::println!(
        "\n*** EXCEPTION ({} from {}) ESR={:#x} EC={:#x} ELR={:#x} FAR={:#x}",
        names[(kind & 3) as usize],
        ["EL1/SP0", "EL1/SPx", "EL0/A64", "EL0/A32"][(kind >> 2) as usize],
        esr,
        esr >> 26,
        elr,
        far
    );
    report_stack_overflow(esr, far, fault_sp);
    backtrace();
    crate::semihosting::exit(2)
}

/// Names a kernel stack overflow: a translation fault (data abort at EL1, DFSC 0b0001xx) on the guard
/// page of a thread stack or of the boot stack, hit either by the access itself or via the stack pointer.
fn report_stack_overflow(esr: u64, far: u64, sp: u64) {
    let is_el1_data_abort = esr >> 26 == 0x25;
    let is_translation_fault = (esr & 0x3c) == 0x4;
    if !is_el1_data_abort || !is_translation_fault {
        return;
    }
    let hit = |a: u64| crate::mm::kstack::guard_slot(a as usize).is_some();
    if hit(far) || hit(sp) {
        let named = crate::sched::with_current_ident(|id, name| {
            crate::println!(
                "*** kernel stack overflow in thread {id} '{}' (sp={sp:#x}, fault at {far:#x})",
                sandbox::report::Shown(name)
            );
        });
        if !named {
            crate::println!(
                "*** kernel stack overflow in an unknown thread (scheduler busy) (sp={sp:#x}, fault at {far:#x})"
            );
        }
    } else {
        let bg = crate::mm::mmu::boot_guard() as u64;
        let in_boot = |a: u64| (bg..bg + crate::mm::PAGE as u64).contains(&a);
        if in_boot(far) || in_boot(sp) {
            crate::println!(
                "*** kernel stack overflow in the boot stack (kmain) (sp={sp:#x}, fault at {far:#x})"
            );
        }
    }
}

unsafe extern "C" {
    static __stack_top: u8;
}

/// Prints return addresses by walking the frame-pointer chain (the kernel is built with frame pointers).
pub fn backtrace() {
    let mut fp: u64;
    // SAFETY: reads the frame pointer register.
    unsafe { asm!("mov {}, x29", out(reg) fp, options(nomem, nostack)) };
    let top = core::ptr::addr_of!(__stack_top) as u64;
    crate::println!("backtrace:");
    for depth in 0..16 {
        if fp == 0 || !fp.is_multiple_of(16) || fp + 16 > top {
            break;
        }
        // SAFETY: fp points into the boot stack (bounded by __stack_top); each frame stores [prev fp, lr].
        let (next, lr) = unsafe { (*(fp as *const u64), *((fp + 8) as *const u64)) };
        crate::println!("  #{depth} {lr:#x}");
        if next <= fp {
            break;
        }
        fp = next;
    }
}
