//! How much of the audit log one job can use up, with the system calls and the reasons there are.
use audit::{Event, Gates, Kind, Line};
use sandbox::authority::TABLE;

const HOUR: u64 = 3_600_000;

/// What tells one refusal of a kind from another, as the kernel gives it to the gate: everything that a
/// program can be refused, and more.
fn reasons(kind: Kind) -> Vec<u64> {
    let calls = TABLE.iter().map(|r| r.call);
    let named = |names: &[&str]| {
        let calls: Vec<u64> = TABLE
            .iter()
            .filter(|r| names.contains(&r.name))
            .map(|r| r.call)
            .collect();
        assert_eq!(calls.len(), names.len());
        calls
    };
    match kind {
        // of a filter also every number that is no call
        Kind::Filtered => (0..=128).collect(),
        Kind::Denied | Kind::Memory => calls.chain([0]).collect(),
        Kind::Spawn => (0..sandbox::Deny::COUNT as u64).collect(),
        Kind::Objects => named(&["EP_CREATE", "PIPE", "LEND"]),
        Kind::Rate => named(&["SEND", "CALL"]),
        Kind::Kill => named(&["KILL", "KILL_JOB", "KILL_GROUP"]),
        // not in a call
        Kind::Fault => vec![0],
        // only when the job is over, and when the machine starts
        Kind::Rest | Kind::Boot => vec![],
    }
}

/// The longest line of a job in a program with a long name on a machine that runs for a year.
fn bytes(kind: Kind, call: u64, skipped: u32) -> u64 {
    let event = Event {
        at_ms: 365 * 24 * HOUR,
        kind,
        class: 1,
        call: call as u16,
        pid: 1_000_000,
        job: 1_000_000,
        uid: 4_000_000_000,
        skipped,
        detail: 0x1_ffff_ffff,
        name: audit::name("/apps/some.example/program"),
    };
    let line = Line {
        event: &event,
        started_at: 1_800_000_000,
    };
    line.to_string().len() as u64 + 1
}

#[test]
fn one_job_cannot_fill_the_log() {
    let gates = Gates::new();
    let reasons = Kind::ALL.map(|kind| (kind, reasons(kind)));
    let mut days = [0; 3];
    for (day, sum) in (0u64..).zip(&mut days) {
        for ms in (day * 24 * HOUR..(day + 1) * 24 * HOUR).step_by(1_000) {
            for (kind, reasons) in &reasons {
                let Some((first, others)) = reasons.split_first() else {
                    continue;
                };
                // as often as that is a line, and then everything else there is to be refused
                while let Some(skipped) = gates.of(*kind).admit(ms, *first) {
                    *sum += bytes(*kind, *first, skipped);
                }
                for what in others.iter().filter(|_| ms % HOUR == 0) {
                    if let Some(skipped) = gates.of(*kind).admit(ms, *what) {
                        *sum += bytes(*kind, *what, skipped);
                    }
                }
            }
        }
    }
    let smallest = fsproto::wire::append_limit(None);
    println!("{days:?} bytes a day of {smallest}");
    // the first refusal of each call and of each kind has its line, whatever there was before
    assert!(days[0] < 128 * 1024, "{days:?}");
    // from then on
    assert!(days[1] < 32 * 1024 && days[2] < 32 * 1024, "{days:?}");
    // a log that is over half of its limit is turned over, and the one before it stays
    assert!(days[0] <= smallest / 2 && 4 * days[1] <= smallest / 2);
}
