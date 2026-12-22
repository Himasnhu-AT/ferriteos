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

// userland is built for the hard-float target: the compiler may use these registers anywhere
const _: () = assert!(cfg!(target_feature = "neon"));

entry_with_fp!(run);

extern "C" fn run(ptr: usize, len: usize, fp: u64) -> ! {
    let Ok(a) = args(ptr, len) else { exit(100) };
    match (a.get(0), a.get(1)) {
        (Some("worker"), Some(which)) => worker(which == "B", fp),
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

/// The pattern the parent keeps in its registers: every byte 0x5a, rounding toward zero in FPCR,
/// the cumulative saturation flag set in FPSR.
const PATTERN_FPCR: u64 = 0b11 << 22;
const PATTERN_FPSR: u64 = 1 << 27;

/// Fills every vector register, FPCR and FPSR with the pattern, waits for two children and stores the
/// registers in `r`; returns what each wait returned (pid, exit code). One block of assembly: compiled
/// code is free to use these registers, so none may run while the pattern is held.
fn wait_twice_keeping_pattern(r: &mut Regs) -> [(i64, i64); 2] {
    let (pid_a, code_a, pid_b, code_b): (u64, u64, u64, u64);
    // SAFETY: stores the registers into r, which is 16-byte aligned and large enough. The two system
    // calls (wait) set only x0 and x1. FPCR and FPSR are put back to zero, as compiled code expects
    // them, and every register written is declared.
    unsafe {
        asm!(
            ".irp r, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
            r"movi v\r\().16b, #0x5a",
            ".endr",
            "msr fpcr, {c}",
            "msr fpsr, {s}",
            "mov x8, #14", // SYS_WAIT, with no timeout
            "mov x0, #-1",
            "mov x1, xzr",
            "mov x2, xzr",
            "mov x3, xzr",
            "mov x4, xzr",
            "svc #0",
            "mov x9, x0",
            "mov x10, x1",
            "mov x0, #-1",
            "mov x1, xzr",
            "svc #0",
            "mov x11, x0",
            "mov x12, x1",
            "stp q0, q1, [{r}, #0]",
            "stp q2, q3, [{r}, #32]",
            "stp q4, q5, [{r}, #64]",
            "stp q6, q7, [{r}, #96]",
            "stp q8, q9, [{r}, #128]",
            "stp q10, q11, [{r}, #160]",
            "stp q12, q13, [{r}, #192]",
            "stp q14, q15, [{r}, #224]",
            "stp q16, q17, [{r}, #256]",
            "stp q18, q19, [{r}, #288]",
            "stp q20, q21, [{r}, #320]",
            "stp q22, q23, [{r}, #352]",
            "stp q24, q25, [{r}, #384]",
            "stp q26, q27, [{r}, #416]",
            "stp q28, q29, [{r}, #448]",
            "stp q30, q31, [{r}, #480]",
            "mrs x13, fpcr",
            "mrs x14, fpsr",
            "add x15, {r}, #512",
            "stp x13, x14, [x15]",
            "msr fpcr, xzr",
            "msr fpsr, xzr",
            r = in(reg) r as *mut Regs,
            c = in(reg) PATTERN_FPCR,
            s = in(reg) PATTERN_FPSR,
            out("x0") _, out("x1") _, out("x2") _, out("x3") _, out("x4") _, out("x8") _,
            out("x9") pid_a, out("x10") code_a, out("x11") pid_b, out("x12") code_b,
            out("x13") _, out("x14") _, out("x15") _,
            out("v0") _, out("v1") _, out("v2") _, out("v3") _, out("v4") _, out("v5") _,
            out("v6") _, out("v7") _, out("v8") _, out("v9") _, out("v10") _, out("v11") _,
            out("v12") _, out("v13") _, out("v14") _, out("v15") _, out("v16") _, out("v17") _,
            out("v18") _, out("v19") _, out("v20") _, out("v21") _, out("v22") _, out("v23") _,
            out("v24") _, out("v25") _, out("v26") _, out("v27") _, out("v28") _, out("v29") _,
            out("v30") _, out("v31") _,
            options(nostack)
        );
    }
    [(pid_a as i64, code_a as i64), (pid_b as i64, code_b as i64)]
}

fn parent() -> ! {
    let a = spawn_args("fpcheck", &["worker", "A"], NO_CAP, 0);
    let b = spawn_args("fpcheck", &["worker", "B"], NO_CAP, 0);
    if a < 0 || b < 0 {
        fail(1, "cannot start the workers");
    }
    let mut r = Regs {
        v: [0; 512],
        fpcr: 0,
        fpsr: 0,
    };
    // the workers run on the same CPUs while the parent waits, holding the pattern
    for (pid, code) in wait_twice_keeping_pattern(&mut r) {
        if pid < 0 {
            fail(2, "wait failed");
        }
        if code != 0 {
            fail(3, "a worker got a wrong result (see its line above)");
        }
    }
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

/// Floating point as the compiler generates it, across switches to other programs.
fn compiled_sum(step: f64) -> bool {
    const N: u32 = 200_000;
    let mut sum = 0.0f64;
    for i in 0..N {
        sum += core::hint::black_box(step);
        if i % 4096 == 0 {
            yield_now();
        }
    }
    sum == f64::from(N) * step
}

fn worker(b: bool, at_start: u64) -> ! {
    // nothing of any earlier program is visible
    if at_start != 0 {
        fail(10, "a new program sees registers an earlier one left");
    }
    // A: step 0.5, integers {1, 2}, default rounding; B: step 0.25, integers {3, 5}, round toward zero
    let (step, lanes, fpcr): (f64, [u64; 2], u64) = if b {
        (0.25, [3, 5], 0b11 << 22)
    } else {
        (0.5, [1, 2], 0)
    };
    let (sum, lo, hi, fpcr_after): (u64, u64, u64, u64);
    // SAFETY: the loop keeps its state in v0, v1, v30, v31, x9 and x10, all declared, and puts FPCR
    // back to zero; the system call it makes (yield) may only change x0, x1, x2.
    unsafe {
        asm!(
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
            "msr fpcr, xzr",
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
            out("v0") _,
            out("v1") _,
            out("v30") _,
            out("v31") _,
            options(nostack)
        );
    }
    let want = (ITERS as f64 * step).to_bits();
    let ok = sum == want
        && lo == ITERS * lanes[0]
        && hi == ITERS * lanes[1]
        && fpcr_after == fpcr
        && compiled_sum(step);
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
