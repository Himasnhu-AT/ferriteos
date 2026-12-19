#![no_std]
#![no_main]

use core::arch::asm;
use userland::*;

/// Hardware floating point and SIMD at EL0. The kernel saves and restores the vector registers of
/// every user thread when it switches between them; this checks it with registers that live across
/// thousands of switches (the loops are assembly, so nothing but the kernel can keep them intact):
///
/// - no argument: the parent. It fills every vector register, FPCR and FPSR with a pattern, starts two
///   workers that run at once, and checks when they are done that none of them left a trace in its
///   registers.
/// - `worker A` and `worker B`: must find every register zero at entry (nothing of the parent or an
///   earlier program), set their own rounding mode, and add a step to a double 1.5 million times
///   (and to a vector of two 64-bit integers), giving up the CPU every 65536 additions. The sum is
///   exact, so any register that was not theirs for a moment gives a different number.
const ITERS: u64 = 4_000_000;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let Ok(a) = args(ptr, len) else { exit(100) };
    match (a.get(0), a.get(1)) {
        (Some("worker"), Some(which)) => worker(which == "B"),
        _ => parent(),
    }
}

/// Every vector register, FPCR and FPSR as bytes: 32 x 16, then FPCR and FPSR as u64.
#[repr(C, align(16))]
struct Regs {
    v: [u8; 512],
    fpcr: u64,
    fpsr: u64,
}

fn read_regs() -> Regs {
    let mut r = Regs {
        v: [0; 512],
        fpcr: 0,
        fpsr: 0,
    };
    // SAFETY: stores the registers into r, which is 16-byte aligned and large enough; no other
    // memory or register is touched (x1, x2 are scratch and declared).
    unsafe {
        asm!(
            ".arch_extension fp",
            ".arch_extension simd",
            "stp q0, q1, [x0, #0]",
            "stp q2, q3, [x0, #32]",
            "stp q4, q5, [x0, #64]",
            "stp q6, q7, [x0, #96]",
            "stp q8, q9, [x0, #128]",
            "stp q10, q11, [x0, #160]",
            "stp q12, q13, [x0, #192]",
            "stp q14, q15, [x0, #224]",
            "stp q16, q17, [x0, #256]",
            "stp q18, q19, [x0, #288]",
            "stp q20, q21, [x0, #320]",
            "stp q22, q23, [x0, #352]",
            "stp q24, q25, [x0, #384]",
            "stp q26, q27, [x0, #416]",
            "stp q28, q29, [x0, #448]",
            "stp q30, q31, [x0, #480]",
            "mrs x1, fpcr",
            "mrs x2, fpsr",
            "add x3, x0, #512",
            "stp x1, x2, [x3]",
            in("x0") &mut r as *mut Regs,
            out("x1") _,
            out("x2") _,
            out("x3") _,
            options(nostack)
        );
    }
    r
}

/// The pattern the parent keeps in its registers: every byte 0x5a, rounding toward zero in FPCR,
/// the cumulative saturation flag set in FPSR.
const PATTERN_FPCR: u64 = 0b11 << 22;
const PATTERN_FPSR: u64 = 1 << 27;

fn fill_pattern() {
    // SAFETY: writes only vector registers, FPCR and FPSR.
    unsafe {
        asm!(
            ".arch_extension fp",
            ".arch_extension simd",
            ".irp r, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
            r"movi v\r\().16b, #0x5a",
            ".endr",
            "msr fpcr, {c}",
            "msr fpsr, {s}",
            c = in(reg) PATTERN_FPCR,
            s = in(reg) PATTERN_FPSR,
            options(nostack)
        );
    }
}

fn parent() -> ! {
    fill_pattern();
    let a = spawn_args("fpcheck", &["worker", "A"], NO_CAP, 0);
    let b = spawn_args("fpcheck", &["worker", "B"], NO_CAP, 0);
    if a < 0 || b < 0 {
        fail(1, "cannot start the workers");
    }
    for _ in 0..2 {
        let (pid, code) = wait();
        if pid < 0 {
            fail(2, "wait failed");
        }
        if code != 0 {
            fail(3, "a worker got a wrong result (see its line above)");
        }
    }
    // the workers ran on the same CPUs between the parent's instructions: its registers are its own
    let r = read_regs();
    if r.v.iter().any(|&b| b != 0x5a) || r.fpcr != PATTERN_FPCR || r.fpsr != PATTERN_FPSR {
        fail(
            4,
            "the registers of the parent were changed by another program",
        );
    }
    print(
        "fpcheck: two programs did floating-point math at once, each got its own result and registers\n",
    );
    exit(0)
}

fn worker(b: bool) -> ! {
    // nothing of any earlier program is visible
    let r = read_regs();
    if r.v.iter().any(|&x| x != 0) || r.fpcr != 0 || r.fpsr != 0 {
        fail(10, "a new program sees registers an earlier one left");
    }
    // A: step 0.5, integers {1, 2}, default rounding; B: step 0.25, integers {3, 5}, round toward zero
    let (step, lanes, fpcr): (f64, [u64; 2], u64) = if b {
        (0.25, [3, 5], 0b11 << 22)
    } else {
        (0.5, [1, 2], 0)
    };
    let (sum, lo, hi, fpcr_after): (u64, u64, u64, u64);
    // SAFETY: the loop keeps its state in v0, v1, v30, v31, x9 and x10 (the compiler uses no vector
    // register: the target has no FP); the system call it makes (yield) may only change x0, x1, x2.
    unsafe {
        asm!(
            ".arch_extension fp",
            ".arch_extension simd",
            "msr fpcr, {fpcr}",
            "fmov d0, xzr",
            "fmov d1, {step}",
            "movi v31.2d, #0",
            "ld1 {{v30.2d}}, [{lanes}]",
            "mov x9, {iters}",
            "2:",
            "fadd d0, d0, d1",
            "add v31.2d, v31.2d, v30.2d",
            "and x10, x9, #0xffff",
            "cbnz x10, 3f",
            "mov x8, #3", // SYS_YIELD
            "svc #0",
            "3:",
            "subs x9, x9, #1",
            "b.ne 2b",
            "fmov {sum}, d0",
            "mov {lo}, v31.d[0]",
            "mov {hi}, v31.d[1]",
            "mrs {fpcr_after}, fpcr",
            fpcr = in(reg) fpcr,
            step = in(reg) step.to_bits(),
            lanes = in(reg) lanes.as_ptr(),
            iters = in(reg) ITERS,
            sum = out(reg) sum,
            lo = out(reg) lo,
            hi = out(reg) hi,
            fpcr_after = out(reg) fpcr_after,
            out("x8") _,
            out("x9") _,
            out("x10") _,
            out("x0") _,
            out("x1") _,
            out("x2") _,
            options(nostack)
        );
    }
    let want = (ITERS as f64 * step).to_bits();
    let ok = sum == want && lo == ITERS * lanes[0] && hi == ITERS * lanes[1] && fpcr_after == fpcr;
    if !ok {
        print(if b {
            "fpcheck: worker B got a wrong result\n"
        } else {
            "fpcheck: worker A got a wrong result\n"
        });
        exit(11);
    }
    exit(0)
}

fn fail(code: u64, what: &str) -> ! {
    print("fpcheck: ");
    print(what);
    print("\n");
    exit(code)
}
