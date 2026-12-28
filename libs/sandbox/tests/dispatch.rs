//! The authority table against the kernel's dispatcher, read from its source: a system call that is
//! added, removed or renumbered on one side only fails here.
use sandbox::authority::TABLE;
use std::collections::BTreeMap;

const KERNEL: &str = include_str!("../../../kernel/src/syscall.rs");

/// The `pub const SYS_NAME: u64 = N;` lines of the kernel, as number -> name.
fn constants() -> BTreeMap<u64, &'static str> {
    let mut found = BTreeMap::new();
    for line in KERNEL.lines() {
        let Some(rest) = line.strip_prefix("pub const SYS_") else {
            continue;
        };
        let (name, rest) = rest.split_once(": u64 = ").expect("a u64 constant");
        let number = rest
            .strip_suffix(';')
            .expect("one line")
            .parse()
            .expect("a number");
        assert_eq!(
            found.insert(number, name),
            None,
            "two names for call {number}"
        );
    }
    found
}

/// The patterns of the arms of the dispatcher's `match`.
fn arms() -> Vec<&'static str> {
    let body = KERNEL
        .split_once("\n    f.x[0] = match f.x[8] {\n")
        .expect("the dispatcher's match")
        .1
        .split_once("\n    };\n}")
        .expect("the end of the match")
        .0;
    body.lines()
        .filter_map(|l| l.strip_prefix("        "))
        .filter(|l| !l.starts_with([' ', '}', '/']))
        .map(|l| l.split_once(" =>").expect("an arm on one line").0)
        .collect()
}

#[test]
fn every_call_constant_has_an_entry_and_every_entry_a_constant() {
    let declared: BTreeMap<u64, &str> = TABLE.iter().map(|r| (r.call, r.name)).collect();
    assert_eq!(constants(), declared);
}

#[test]
fn every_call_can_be_filtered() {
    use sandbox::filter::{ALL, EXIT, FILTER, LIMIT, allows};
    for (number, name) in constants() {
        assert!(number < LIMIT, "{name}: no filter covers {number}");
        let always = number == EXIT || number == FILTER;
        assert_eq!(allows(ALL & !(1 << number), number), always, "{name}");
    }
}

#[test]
fn every_call_is_dispatched_by_its_constant_and_nothing_else_is() {
    let mut dispatched = Vec::new();
    let arms = arms();
    for pattern in &arms {
        if *pattern == "_" {
            continue;
        }
        let pattern = pattern.split(" if ").next().unwrap_or(pattern);
        for alternative in pattern.split(" | ") {
            let name = alternative
                .strip_prefix("SYS_")
                .unwrap_or_else(|| panic!("an arm that is not a SYS_ constant: {alternative}"));
            dispatched.push(name);
        }
    }
    assert_eq!(arms.last(), Some(&"_"));
    // a call may have a guarded arm before its main one
    dispatched.sort_unstable();
    dispatched.dedup();
    let mut declared: Vec<&str> = TABLE.iter().map(|r| r.name).collect();
    declared.sort_unstable();
    assert_eq!(dispatched, declared);
}

/// The names, so that a call that is added is looked at here before an application can make it.
#[test]
fn an_application_cannot_make_an_ambient_call() {
    use sandbox::filter::{APP, allows, for_utility};
    let refused: Vec<&str> = constants()
        .iter()
        .filter(|(number, _)| !allows(APP, **number))
        .map(|(_, name)| *name)
        .collect();
    assert_eq!(
        refused,
        [
            "WRITE",
            "PS",
            "CONSOLE_READ",
            "NET_INFO",
            "NET_PING",
            "CONSOLE_CAP",
            "SPAWN_USER",
            "KILL_JOB",
            "SPAWN_CAPS_USER",
            "NET_DROP",
            "BLK_OPEN",
            "BLK_READ",
            "BLK_WRITE",
            "BLK_FLUSH",
            "AUDIT",
            "PROCESS_GROUP",
            "KILL_GROUP",
            "TTY_OPEN",
        ]
    );
    assert_eq!(for_utility("cat") & !APP, 0);
}
