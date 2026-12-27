#![no_main]
//! Unit files from the disk, and the order of whatever units they describe.
use libfuzzer_sys::fuzz_target;
use units::{Action, Manager, Origin, Unit};

fuzz_target!(|data: &[u8]| {
    // several files, one after the other; the unit's name is its place
    let files = data.split(|b| *b == 0).enumerate();
    let units: Vec<_> = files
        .filter_map(|(i, text)| Some((format!("u{i}"), Unit::parse(text, Origin::Disk).ok()?)))
        .collect();
    let given = units.len();
    let (mut m, bad) = Manager::new(units);
    assert_eq!(m.len() + bad.len(), given);
    // with nothing going wrong every unit that is left gets started, once
    let mut started = 0;
    while let Some(a) = m.next(0) {
        let Action::Start(i) = a else {
            panic!("nothing is to stop")
        };
        m.ready(i, 0);
        started += 1;
    }
    assert_eq!(started, m.len());
});
