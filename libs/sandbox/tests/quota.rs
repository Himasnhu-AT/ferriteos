use sandbox::Class;
use sandbox::quota::*;

#[test]
fn charge_stops_exactly_at_the_limit() {
    let m = Meter::new(10);
    assert_eq!(m.charge(4, 10_000, true), Ok(()));
    assert_eq!(m.charge(6, 10_000, true), Ok(()));
    assert_eq!(m.used(), 10);
    assert_eq!(m.charge(1, 10_000, true), Err(Refused::JobLimit));
    assert_eq!(m.used(), 10, "a refused charge takes nothing");
    m.credit(10);
    assert_eq!(m.used(), 0);
    assert_eq!(m.charge(11, 10_000, true), Err(Refused::JobLimit));
    assert_eq!(m.charge(usize::MAX, 10_000, false), Err(Refused::JobLimit));
}

#[test]
fn a_job_can_only_give_up_what_it_may_have() {
    let m = Meter::new(10);
    assert_eq!(m.processes(), sandbox::MAX_JOB_PROCS);
    m.charge(6, 10_000, true).unwrap();
    m.lower(Some(4), Some(2));
    assert_eq!((m.limit(), m.processes()), (4, 2));
    // what it has stays, and it gets nothing more until it is below
    assert_eq!(m.used(), 6);
    assert_eq!(m.charge(1, 10_000, true), Err(Refused::JobLimit));
    m.credit(3);
    assert_eq!(m.charge(1, 10_000, true), Ok(()));
    assert_eq!(m.charge(1, 10_000, true), Err(Refused::JobLimit));
    // there is no way back up
    m.lower(Some(usize::MAX), Some(usize::MAX));
    m.lower(None, None);
    assert_eq!((m.limit(), m.processes()), (4, 2));
}

#[test]
fn unprivileged_jobs_leave_the_frame_reserve() {
    let m = Meter::new(1000);
    assert_eq!(m.charge(1, FRAME_RESERVE + 1, true), Ok(()));
    assert_eq!(m.charge(1, FRAME_RESERVE, true), Err(Refused::FrameReserve));
    assert_eq!(m.charge(1, 0, true), Err(Refused::FrameReserve));
    // a system job is not held back by the reserve
    assert_eq!(m.charge(1, 1, false), Ok(()));
    assert_eq!(m.used(), 2);
}

#[test]
#[should_panic(expected = "quota credit")]
fn crediting_more_than_charged_is_a_bug() {
    let m = Meter::new(10);
    m.charge(1, 10_000, false).unwrap();
    m.credit(2);
}

#[test]
fn every_class_has_a_finite_nonzero_limit() {
    for c in [Class::Helper, Class::App, Class::Session, Class::System] {
        let l = page_limit(c);
        assert!(l > 0 && l < 1 << 20, "{c:?}");
    }
    assert!(page_limit(Class::Session) < page_limit(Class::System));
}

#[test]
fn concurrent_charges_never_exceed_the_limit() {
    let m = std::sync::Arc::new(Meter::new(100));
    let ok = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hs: Vec<_> = (0..8)
        .map(|_| {
            let (m, ok) = (m.clone(), ok.clone());
            std::thread::spawn(move || {
                for _ in 0..50 {
                    if m.charge(1, 10_000, true).is_ok() {
                        ok.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    assert_eq!(ok.load(std::sync::atomic::Ordering::Relaxed), 100);
    assert_eq!(m.used(), 100);
}

#[test]
fn a_charge_returns_its_pages_when_dropped() {
    let m = std::sync::Arc::new(Meter::new(10));
    {
        let c = Charge::new(m.clone(), 6, 10_000, true).unwrap();
        assert_eq!((c.pages(), m.used()), (6, 6));
        assert!(Charge::new(m.clone(), 5, 10_000, true).is_err());
        let d = Charge::new(m.clone(), 4, 10_000, true).unwrap();
        assert_eq!(m.used(), 10);
        drop(d);
        assert_eq!(m.used(), 6);
    }
    assert_eq!(m.used(), 0);
}

#[test]
fn a_flood_leaves_every_other_process_of_the_job_its_share() {
    let m = Meter::new(1);
    let (flood, shell) = (process_sends(), process_sends());
    let mut sent = 0;
    while m.may_send(&flood, 1000) {
        sent += 1;
    }
    assert_eq!(sent, JOB_SEND_BURST + PROCESS_SEND_BURST);
    let mut got = 0;
    for ms in 1000..2000 {
        // the flood takes whatever the job has at once
        while m.may_send(&flood, ms) {}
        got += u32::from(m.may_send(&shell, ms));
    }
    // the burst, and the rate for a second
    let share = PROCESS_SEND_BURST + PROCESS_SENDS_PER_SEC;
    assert!((share - 1..=share).contains(&got), "{got}");
}

#[test]
fn objects_count_against_who_made_them_and_the_job_until_they_are_gone() {
    use std::sync::Arc;
    let job = Arc::new(Meter::of(Class::Session));
    let process = || Arc::new(process_objects(Class::Session));
    let make = |p: &Arc<Count>| ObjectCharge::new(p.clone(), job.clone());
    let first = process();
    let mut held: Vec<_> = (0..PROCESS_OBJECTS)
        .map(|_| make(&first).unwrap())
        .collect();
    assert_eq!(make(&first).err(), Some(Refused::ProcessObjects));
    // others of the job still can, until the job has all it may
    let mut others = Vec::new();
    while job.objects() < JOB_OBJECTS {
        let p = process();
        others.extend((0..PROCESS_OBJECTS).map_while(|_| make(&p).ok()));
    }
    let late = process();
    assert_eq!(make(&late).err(), Some(Refused::JobObjects));
    assert_eq!(
        late.used(),
        0,
        "a refusal by the job costs the process nothing"
    );
    // one object goes: there is room for one, whoever makes it
    held.pop();
    assert_eq!(
        (first.used(), job.objects()),
        (PROCESS_OBJECTS - 1, JOB_OBJECTS - 1)
    );
    let one = make(&late).unwrap();
    assert_eq!(make(&late).err(), Some(Refused::JobObjects));
    // another job is not concerned
    let other = Arc::new(Meter::of(Class::Session));
    assert!(ObjectCharge::new(process(), other).is_ok());
    // what a process made outlives it: its count goes with the last of them
    drop(first);
    drop((held, others, one));
    assert_eq!(job.objects(), 0);
}

#[test]
fn a_process_cannot_take_all_the_objects_of_its_job() {
    for class in [Class::Session, Class::App, Class::Helper] {
        let (process, job) = object_limits(class);
        assert!(process * 2 <= job, "{class:?}");
    }
}
