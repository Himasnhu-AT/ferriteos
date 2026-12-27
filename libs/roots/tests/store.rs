//! The shipped store is complete, readable and usable: a root that our verifiers cannot use would be
//! dead weight, and one that cannot be read would make every https connection fail.
use tls::sig::Key;
use tls::x509::RootStore;

const LIST: &str = include_str!("../roots.txt");

#[test]
fn every_root_has_a_key_we_verify_with() {
    let roots: Vec<_> = RootStore(roots::STORE)
        .roots(None)
        .map(|r| r.expect("a root that cannot be read"))
        .collect();
    let listed = LIST
        .split("[in the store: ")
        .nth(1)
        .and_then(|s| s.split_once(']'))
        .expect("the list names a count");
    let lines = listed.1.split("[left out").next().unwrap();
    let lines = lines.lines().filter(|l| !l.is_empty()).count();
    assert_eq!(listed.0.parse(), Ok(roots.len()));
    assert_eq!(lines, roots.len());
    assert!(roots.len() > 100, "a public bundle has well over 100 roots");
    for r in &roots {
        assert!(!matches!(r.key, Key::Unsupported(_)), "{r:?}");
    }
}

#[test]
fn a_root_is_found_by_its_name() {
    for r in RootStore(roots::STORE).roots(None) {
        let r = r.unwrap();
        let mut same = RootStore(roots::STORE).roots(Some(r.subject));
        assert!(same.any(|s| s.unwrap().key == r.key));
    }
    let nobody = [0x30, 0x00];
    assert_eq!(RootStore(roots::STORE).roots(Some(&nobody)).count(), 0);
}

#[test]
fn no_root_is_there_twice() {
    let mut all: Vec<_> = RootStore(roots::STORE)
        .roots(None)
        .map(|r| r.unwrap())
        .map(|r| (r.subject, format!("{:?}", r.key)))
        .collect();
    let n = all.len();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), n);
}

#[test]
fn the_date_of_the_list_is_plausible() {
    const YEAR: u64 = 365 * 86400;
    let day: u64 = include_str!("../roots.day").trim().parse().unwrap();
    let made = day * 86400;
    assert_eq!(roots::MADE, made);
    assert!(made > 56 * YEAR, "{made}");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    assert!(made <= now.unwrap().as_secs(), "made in the future");
}
