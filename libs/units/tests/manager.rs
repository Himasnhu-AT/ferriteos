//! In which order units run, and what happens when they end.
use deskproto::supervise::DELAYS_MS;
use units::{Action, Failure, Lookup, MAX_UNITS, Manager, Origin, Problem, State, Unit};

fn unit(needs: &[&str], more: &str) -> Unit {
    let needs = match needs {
        [] => String::new(),
        n => format!("needs = {}\n", n.join(",")),
    };
    Unit::parse(
        format!("run = x\n{needs}{more}").as_bytes(),
        Origin::BuiltIn,
    )
    .unwrap()
}

fn units(list: &[(&str, &[&str])]) -> (Manager, Vec<(String, Problem)>) {
    Manager::new(
        list.iter()
            .map(|(n, needs)| (n.to_string(), unit(needs, "")))
            .collect(),
    )
}

/// Everything there is to do now, as "start vfsd".
fn todo(m: &mut Manager, now: u64) -> Vec<String> {
    let mut all = Vec::new();
    while let Some(a) = m.next(now) {
        all.push(match a {
            Action::Start(i) => format!("start {}", m.name(i)),
            Action::Ask(i) => format!("ask {}", m.name(i)),
            Action::Kill(i) => format!("kill {}", m.name(i)),
        });
        assert!(all.len() < 1000, "it never ends");
    }
    all
}

fn at(m: &Manager, name: &str) -> usize {
    m.find(name).unwrap()
}

/// vfsd, authd on top of it, and a session service on top of both.
fn three() -> Manager {
    let (mut m, bad) = units(&[
        ("shell", &["authd", "vfsd"]),
        ("authd", &["vfsd"]),
        ("vfsd", &[]),
    ]);
    assert!(bad.is_empty());
    assert_eq!(
        todo(&mut m, 0),
        ["start vfsd", "start authd", "start shell"]
    );
    m
}

#[test]
fn a_unit_waits_until_what_it_needs_says_it_is_ready() {
    let (mut m, _) = Manager::new(vec![
        ("b".into(), unit(&["a"], "")),
        ("a".into(), unit(&[], "ready = told\n")),
    ]);
    let (a, b) = (at(&m, "a"), at(&m, "b"));
    assert_eq!(todo(&mut m, 0), ["start a"]);
    assert_eq!((m.waits_for(b), m.lookup(b)), (Some(a), Lookup::Soon));
    m.ready(a, 5);
    assert_eq!(todo(&mut m, 5), ["start b"]);
    assert_eq!((m.lookup(a), m.waits_for(b)), (Lookup::Up, None));
}

#[test]
fn units_that_cannot_run_do_not_keep_the_others_from_running() {
    let (mut m, mut bad) = units(&[
        ("good", &[]),
        ("lost", &["nowhere"]),
        ("on-lost", &["good", "lost"]),
        ("x", &["y"]),
        ("y", &["z", "good"]),
        ("z", &["x"]),
        ("on-circle", &["x"]),
        ("self", &["self"]),
        ("good", &[]),
    ]);
    bad.sort_by(|a, b| a.0.cmp(&b.0));
    let needs = |n: &str| Problem::Needs(n.into());
    let want = [
        ("good", Problem::NameTaken),
        ("lost", needs("nowhere")),
        ("on-circle", needs("x")),
        ("on-lost", needs("lost")),
        ("self", Problem::Circle),
        ("x", Problem::Circle),
        ("y", Problem::Circle),
        ("z", Problem::Circle),
    ];
    assert_eq!(bad, want.map(|(n, p)| (n.to_string(), p)));
    assert_eq!(todo(&mut m, 0), ["start good"]);
}

#[test]
fn there_is_a_limit_to_how_many() {
    let all = (0..=MAX_UNITS).map(|i| (format!("u{i}"), unit(&[], "")));
    let (m, bad) = Manager::new(all.collect());
    assert_eq!(m.len(), MAX_UNITS);
    assert_eq!(bad, [(format!("u{MAX_UNITS}"), Problem::TooMany)]);
}

#[test]
fn stopping_goes_backwards_and_waits_for_each() {
    let mut m = three();
    m.stop_all();
    assert_eq!(todo(&mut m, 10), ["ask shell"]);
    m.ended(at(&m, "shell"), 0, 20);
    assert_eq!(todo(&mut m, 20), ["ask authd"]);
    // it does not stop: it is killed at its deadline, and vfsd is left alone until it is gone
    assert_eq!(m.wake_at(), Some(2020));
    assert_eq!(todo(&mut m, 2019), [""; 0]);
    assert_eq!(todo(&mut m, 2020), ["kill authd"]);
    assert_eq!((todo(&mut m, 9999), m.wake_at()), (vec![], None));
    m.ended(at(&m, "authd"), 137, 10_000);
    assert_eq!(todo(&mut m, 10_000), ["ask vfsd"]);
    assert!(!m.all_down());
    m.ended(at(&m, "vfsd"), 0, 10_001);
    assert!(m.all_down() && todo(&mut m, 1 << 40).is_empty());
    assert_eq!(m.lookup(at(&m, "vfsd")), Lookup::Gone);
}

#[test]
fn a_restart_takes_along_what_needs_it() {
    let mut m = three();
    let (vfsd, authd, shell) = (at(&m, "vfsd"), at(&m, "authd"), at(&m, "shell"));
    m.restart(authd);
    assert_eq!(m.lookup(authd), Lookup::Soon);
    assert_eq!(todo(&mut m, 1), ["ask shell"]);
    m.ended(shell, 0, 2);
    assert_eq!(todo(&mut m, 2), ["ask authd"]);
    m.ended(authd, 0, 3);
    // no pause: nothing failed
    assert_eq!(todo(&mut m, 3), ["start authd", "start shell"]);
    assert_eq!(m.state(vfsd), State::Up);
}

#[test]
fn what_needs_a_unit_that_died_comes_back_after_it() {
    let mut m = three();
    let (vfsd, authd, shell) = (at(&m, "vfsd"), at(&m, "authd"), at(&m, "shell"));
    m.ended(vfsd, 139, 100);
    assert_eq!(m.state(vfsd), State::Pausing(100 + DELAYS_MS[0]));
    assert_eq!([vfsd, authd].map(|i| m.lookup(i)), [Lookup::Soon; 2]);
    // authd waits for the shell although vfsd is gone already
    assert_eq!(todo(&mut m, 100), ["ask shell"]);
    m.ended(shell, 1, 110);
    assert_eq!(todo(&mut m, 110), ["ask authd"]);
    m.ended(authd, 1, 120);
    assert_eq!(todo(&mut m, 120), [""; 0]);
    let then = 100 + DELAYS_MS[0];
    assert_eq!(m.wake_at(), Some(then));
    assert_eq!(
        todo(&mut m, then),
        ["start vfsd", "start authd", "start shell"]
    );
}

#[test]
fn a_unit_that_fails_again_and_again_is_given_up_until_somebody_starts_it() {
    let mut m = three();
    let (vfsd, authd, shell) = (at(&m, "vfsd"), at(&m, "authd"), at(&m, "shell"));
    let mut now = 0;
    for pause in DELAYS_MS {
        m.ended(authd, 7, now);
        todo(&mut m, now);
        m.ended(shell, 0, now);
        now += pause;
        assert_eq!(todo(&mut m, now), ["start authd", "start shell"]);
    }
    m.ended(authd, 7, now);
    assert_eq!(m.state(authd), State::Failed(Failure::TooOften(Some(7))));
    assert_eq!([authd, shell].map(|i| m.lookup(i)), [Lookup::Gone; 2]);
    assert_eq!(m.lookup(vfsd), Lookup::Up);
    todo(&mut m, now);
    m.ended(shell, 0, now);
    assert!(todo(&mut m, 1 << 40).is_empty());
    // starting what needs it starts it as well, with all its tries
    m.start(shell);
    assert_eq!(m.lookup(shell), Lookup::Soon);
    assert_eq!(todo(&mut m, now), ["start authd", "start shell"]);
    m.ended(authd, 7, now);
    assert_eq!(m.state(authd), State::Pausing(now + DELAYS_MS[0]));
}

#[test]
fn a_unit_that_does_not_get_ready_is_killed_and_tried_again() {
    let (mut m, _) = Manager::new(vec![(
        "a".into(),
        unit(&[], "ready = told\nstart-ms = 50\n"),
    )]);
    assert_eq!(todo(&mut m, 0), ["start a"]);
    assert_eq!(m.wake_at(), Some(50));
    assert_eq!(todo(&mut m, 50), ["kill a"]);
    m.ready(0, 51); // too late
    assert_eq!(m.lookup(0), Lookup::Soon);
    m.ended(0, 137, 52);
    assert_eq!(m.state(0), State::Pausing(52 + DELAYS_MS[0]));
}

#[test]
fn what_the_end_of_a_unit_means_is_its_own_choice() {
    let end = |restart: &str, status| {
        let (mut m, _) = Manager::new(vec![(
            "a".into(),
            unit(&[], &format!("restart = {restart}\n")),
        )]);
        todo(&mut m, 0);
        m.ended(0, status, 0);
        m.state(0)
    };
    let again = State::Pausing(DELAYS_MS[0]);
    assert_eq!(end("never", 0), State::Finished);
    assert_eq!(end("never", 3), State::Failed(Failure::Once(Some(3))));
    assert_eq!(end("on-failure", 0), State::Finished);
    assert_eq!(end("on-failure", 3), again);
    assert_eq!(end("always", 0), again);
    assert_eq!(end("always", 3), again);
}

#[test]
fn a_unit_can_need_one_that_only_does_something_and_ends() {
    let (mut m, _) = Manager::new(vec![
        ("vfsd".into(), unit(&[], "")),
        // it says that it is ready by ending
        (
            "install".into(),
            unit(&["vfsd"], "restart = never\nready = told\n"),
        ),
        ("authd".into(), unit(&["install"], "")),
    ]);
    assert_eq!(todo(&mut m, 0), ["start vfsd", "start install"]);
    m.ended(at(&m, "install"), 0, 1);
    assert_eq!(todo(&mut m, 1), ["start authd"]);
    // it is done again for a file service that starts again
    m.ended(at(&m, "vfsd"), 1, 2);
    assert_eq!(todo(&mut m, 2), ["ask authd"]);
    m.ended(at(&m, "authd"), 0, 3);
    let then = 2 + DELAYS_MS[0];
    assert_eq!(todo(&mut m, then), ["start vfsd", "start install"]);
}

#[test]
fn a_program_that_cannot_be_started_is_a_failure() {
    let mut m = three();
    let vfsd = at(&m, "vfsd");
    m.could_not_start(vfsd, 0);
    assert_eq!(m.state(vfsd), State::Pausing(DELAYS_MS[0]));
}

#[test]
fn asking_for_a_start_while_it_stops_starts_it_afterwards() {
    let mut m = three();
    let shell = at(&m, "shell");
    m.stop(shell);
    assert_eq!(todo(&mut m, 0), ["ask shell"]);
    m.start(shell);
    assert_eq!(todo(&mut m, 1), [""; 0]);
    m.ended(shell, 5, 2);
    assert_eq!(todo(&mut m, 2), ["start shell"]);
    // and an end that comes before the stop that was asked for is the stop
    m.restart(shell);
    m.ended(shell, 0, 3);
    assert_eq!(todo(&mut m, 3), ["start shell"]);
}

#[test]
fn units_that_need_many_others_cost_no_time() {
    // each needs the eight before it: a walk along every way through them would not end
    let names: Vec<String> = (0..MAX_UNITS).map(|i| format!("u{i}")).collect();
    let all = (0..MAX_UNITS).map(|i| {
        let needs: Vec<&str> = names[i.saturating_sub(8)..i].iter().map(|n| &**n).collect();
        (names[i].clone(), unit(&needs, ""))
    });
    let (mut m, bad) = Manager::new(all.collect());
    assert!(bad.is_empty());
    m.stop_all();
    m.start(MAX_UNITS - 1);
    assert_eq!(m.lookup(MAX_UNITS - 1), Lookup::Soon);
    assert_eq!(todo(&mut m, 0).len(), MAX_UNITS);
}

/// A desktop daemon and a compositor on top of vfsd, joined.
fn pair() -> Manager {
    let (mut m, bad) = Manager::new(vec![
        ("deskd".into(), unit(&["vfsd"], "with = compositor\n")),
        ("vfsd".into(), unit(&[], "")),
        ("compositor".into(), unit(&["gpu"], "")),
        ("gpu".into(), unit(&[], "")),
        ("panel".into(), unit(&["deskd"], "")),
    ]);
    assert!(bad.is_empty());
    let first = todo(&mut m, 0);
    assert_eq!(first.len(), 5);
    let at = |n: &str| first.iter().position(|a| a == n).unwrap();
    // one right after the other, when what either needs is there
    assert_eq!(at("start deskd").abs_diff(at("start compositor")), 1);
    assert!(at("start deskd").min(at("start compositor")) > at("start vfsd").max(at("start gpu")));
    m
}

#[test]
fn two_that_live_together_die_together() {
    for (dead, other) in [("deskd", "compositor"), ("compositor", "deskd")] {
        let mut m = pair();
        let (d, o, panel) = (at(&m, dead), at(&m, other), at(&m, "panel"));
        m.ended(d, 9, 100);
        assert_eq!([d, o].map(|i| m.lookup(i)), [Lookup::Soon; 2]);
        // the panel names only deskd, and is stopped before either of the two
        assert_eq!(todo(&mut m, 100), ["ask panel"]);
        m.ended(panel, 0, 101);
        assert_eq!(todo(&mut m, 101), [format!("ask {other}")]);
        // the other one's end is no failure, whatever its status, and nobody starts before the pause is over
        m.ended(o, 7, 102);
        assert_eq!(m.state(o), State::Down);
        assert_eq!(todo(&mut m, 103), [""; 0]);
        let again = todo(&mut m, 100 + DELAYS_MS[0]);
        assert_eq!(again.len(), 3, "{again:?}");
        assert_eq!([d, o].map(|i| m.lookup(i)), [Lookup::Up; 2]);
    }
}

#[test]
fn what_needs_one_of_two_starts_both() {
    // in the order that a file for the panel can have: between the two
    let (mut m, bad) = Manager::new(vec![
        ("deskd".into(), unit(&[], "with = compositor\n")),
        ("panel".into(), unit(&["deskd"], "")),
        ("compositor".into(), unit(&[], "")),
    ]);
    assert!(bad.is_empty());
    let (deskd, compositor, panel) = (at(&m, "deskd"), at(&m, "compositor"), at(&m, "panel"));
    assert!(panel > deskd.max(compositor));
    m.stop_all();
    m.start(panel);
    assert_eq!(todo(&mut m, 0).len(), 3);
    // also after one of the two has ended because its work was done
    m.ended(deskd, 0, 1);
    todo(&mut m, 1);
    m.ended(panel, 0, 1);
    todo(&mut m, 1);
    m.ended(compositor, 0, 1);
    assert_eq!(todo(&mut m, 1), [""; 0]);
    assert_eq!(m.lookup(panel), Lookup::Gone);
    m.start(panel);
    assert_eq!(m.lookup(panel), Lookup::Soon);
    assert_eq!(todo(&mut m, 1).len(), 3);
}

#[test]
fn one_of_two_is_not_started_or_stopped_alone() {
    let mut m = pair();
    let (deskd, compositor, panel) = (at(&m, "deskd"), at(&m, "compositor"), at(&m, "panel"));
    m.stop(panel);
    todo(&mut m, 1);
    m.ended(panel, 0, 1);
    m.stop(compositor);
    let mut asked = todo(&mut m, 2);
    asked.sort();
    assert_eq!(asked, ["ask compositor", "ask deskd"]);
    m.ended(deskd, 0, 3);
    m.ended(compositor, 0, 3);
    assert_eq!(todo(&mut m, 1 << 40), [""; 0]);
    assert_eq!([deskd, compositor].map(|i| m.lookup(i)), [Lookup::Gone; 2]);
    m.start(deskd);
    assert_eq!([deskd, compositor].map(|i| m.lookup(i)), [Lookup::Soon; 2]);
    assert_eq!(todo(&mut m, 4).len(), 2);
    m.restart(deskd);
    assert_eq!(todo(&mut m, 5).len(), 2);
    m.ended(deskd, 0, 6);
    assert_eq!(todo(&mut m, 6), [""; 0], "the other one still runs");
    m.ended(compositor, 0, 7);
    assert_eq!(todo(&mut m, 7).len(), 2);
}

#[test]
fn a_pair_whose_second_one_cannot_be_started_does_not_run_by_half() {
    let mut m = pair();
    let (deskd, compositor) = (at(&m, "deskd"), at(&m, "compositor"));
    m.stop(at(&m, "panel"));
    todo(&mut m, 1);
    m.ended(at(&m, "panel"), 0, 1);
    m.restart(deskd);
    todo(&mut m, 2);
    m.ended(deskd, 0, 3);
    m.ended(compositor, 0, 3);
    let Some(Action::Start(first)) = m.next(3) else {
        panic!("nothing starts")
    };
    m.could_not_start(first, 3);
    // the second one was not started for this
    assert_eq!(todo(&mut m, 3), [""; 0]);
    assert_eq!(todo(&mut m, 3 + DELAYS_MS[0]).len(), 2);
    let second = if first == deskd { compositor } else { deskd };
    m.could_not_start(second, 1000);
    assert_eq!(todo(&mut m, 1000), [format!("ask {}", m.name(first))]);
}

#[test]
fn a_partner_must_be_there_and_free() {
    let with = |n: &str, needs: &[&str]| unit(needs, &format!("with = {n}\n"));
    let (m, mut bad) = Manager::new(vec![
        ("a".into(), with("b", &[])),
        ("b".into(), with("a", &[])), // both may say it
        ("c".into(), with("a", &[])),
        ("d".into(), with("d", &[])),
        ("e".into(), with("nowhere", &[])),
        ("f".into(), with("g", &["g"])),
        ("g".into(), unit(&[], "")),
        // what one lacks, both lack
        ("h".into(), with("i", &[])),
        ("i".into(), unit(&["lost"], "")),
    ]);
    bad.sort_by(|a, b| a.0.cmp(&b.0));
    let w = |n: &str| Problem::With(n.into());
    let lost = || Problem::Needs("lost".into());
    let want = [
        ("c", w("a")),
        ("d", w("d")),
        ("e", w("nowhere")),
        ("f", w("g")),
        ("h", lost()),
        ("i", lost()),
    ];
    assert_eq!(bad, want.map(|(n, p)| (n.to_string(), p)));
    assert_eq!(m.len(), 3);
}

/// Whatever happens in whatever order: one run of a unit at a time, started only while all it needs is
/// there, asked to stop only when nothing that needs it runs, and in the end everything can be stopped.
#[test]
fn random_events_never_break_the_rules() {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = move |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n
    };
    for _ in 0..500 {
        let n = 2 + random(6) as usize;
        // two next to each other live together, half of the time, and others can need them
        let joined = (random(2) == 0).then(|| random(n as u64 - 1) as usize);
        let all = (0..n).map(|i| {
            let needs: Vec<String> = (0..i)
                .filter(|j| random(3) == 0 && !(joined == Some(*j) && i == j + 1))
                .map(|j| format!("u{j}"))
                .collect();
            let needs: Vec<&str> = needs.iter().map(|s| &**s).collect();
            let restart = ["never", "on-failure", "always"][random(3) as usize];
            let ready = ["told", "started"][random(2) as usize];
            let with = match joined {
                Some(j) if i == j + 1 => format!("with = u{j}\n"),
                _ => String::new(),
            };
            let more = format!(
                "restart = {restart}\nready = {ready}\nstart-ms = 40\nstop-ms = 30\n{with}"
            );
            (format!("u{i}"), unit(&needs, &more))
        });
        let (mut m, bad) = Manager::new(all.collect());
        assert!(bad.is_empty());
        let needs: Vec<Vec<usize>> = (0..n)
            .map(|i| m.unit(i).needs.iter().map(|x| at(&m, x)).collect())
            .collect();
        let (mut now, mut runs) = (0, vec![false; n]);
        let pair = joined.map(|j| {
            let name = |j: usize| format!("u{j}");
            (at(&m, &name(j)), at(&m, &name(j + 1)))
        });
        let act = |m: &mut Manager, runs: &mut Vec<bool>, now: u64| {
            let mut count = 0;
            while let Some(a) = m.next(now) {
                count += 1;
                assert!(count < 1000, "it never ends");
                match a {
                    Action::Start(i) => {
                        assert!(!runs[i], "two at once");
                        for need in &needs[i] {
                            assert!(matches!(m.state(*need), State::Up | State::Finished));
                        }
                        runs[i] = true;
                    }
                    Action::Ask(i) => {
                        assert!(runs[i]);
                        assert!((0..n).all(|d| !runs[d] || !needs[d].contains(&i)));
                    }
                    Action::Kill(i) => assert!(runs[i]),
                }
            }
            if let Some((a, b)) = pair
                && runs[a] != runs[b]
            {
                // the one that is left is on its way out, or waits for what needs it to go
                let left = if runs[a] { a } else { b };
                let used = (0..n).any(|d| runs[d] && needs[d].contains(&left));
                assert!(used || matches!(m.state(left), State::Stopping { .. }));
            }
        };
        for _ in 0..200 {
            act(&mut m, &mut runs, now);
            now += random(60);
            let i = random(n as u64) as usize;
            match random(8) {
                0 => m.start(i),
                1 => m.stop(i),
                2 => m.restart(i),
                3 | 4 => m.ready(i, now),
                5 if runs[i] => {
                    runs[i] = false;
                    m.could_not_start(i, now);
                    // only one that was not told to stop yet
                    if matches!(m.state(i), State::Stopping { .. }) {
                        m.ended(i, 1, now);
                    }
                }
                _ if runs[i] => {
                    runs[i] = false;
                    m.ended(i, random(2), now);
                }
                _ => {}
            }
        }
        m.stop_all();
        for _ in 0..n {
            act(&mut m, &mut runs, now);
            now += 1000;
            act(&mut m, &mut runs, now);
            for (i, run) in runs.iter_mut().enumerate() {
                if *run && matches!(m.state(i), State::Stopping { .. }) {
                    *run = false;
                    m.ended(i, 137, now);
                }
            }
        }
        assert!(m.all_down() && m.next(now + (1 << 40)).is_none());
        assert_eq!(runs, vec![false; n]);
    }
}

#[test]
fn a_start_that_was_refused_is_not_tried_again() {
    let mut m = three();
    let vfsd = at(&m, "vfsd");
    m.stop(vfsd);
    let all = todo(&mut m, 0);
    assert_eq!(all.len(), 1, "the last one first: {all:?}");
    let (mut m, _) = units(&[("a", &[]), ("b", &["a"])]);
    let (a, b) = (at(&m, "a"), at(&m, "b"));
    assert_eq!(m.next(0), Some(Action::Start(a)));
    m.refused(a);
    assert_eq!(m.state(a), State::Failed(Failure::Once(None)));
    assert_eq!((m.next(1 << 40), m.wake_at()), (None, None));
    assert_eq!(m.waits_for(b), Some(a));
    // until somebody asks for it
    m.start(a);
    assert_eq!(todo(&mut m, 5), ["start a", "start b"]);
}

#[test]
fn a_start_that_was_put_off_does_not_count_against_the_unit() {
    let (mut m, _) = units(&[("a", &[])]);
    let mut now = 0;
    for _ in 0..10 * DELAYS_MS.len() {
        assert_eq!(todo(&mut m, now), ["start a"]);
        m.postpone(0, now + 2000);
        assert_eq!(m.state(0), State::Pausing(now + 2000));
        assert_eq!(m.next(now + 1999), None);
        now += 2000;
    }
    // one that is not being started is not put off either
    m.stop(0);
    m.postpone(0, now + 1);
    m.refused(0);
    assert!(m.all_down() && m.next(1 << 40).is_none());
}

#[test]
fn units_that_are_the_same_go_on_when_the_files_are_read_again() {
    let list = |b: &str| {
        let all = vec![
            ("a".into(), unit(&[], "")),
            ("b".into(), unit(&[], b)),
            ("c".into(), unit(&[], "")),
        ];
        Manager::new(all).0
    };
    let mut old = list("");
    assert_eq!(todo(&mut old, 0), ["start a", "start b", "start c"]);
    let c = at(&old, "c");
    old.stop(c);
    assert_eq!(todo(&mut old, 1), ["ask c"]);
    old.ended(c, 0, 2);
    // nothing but the one that has changed is started
    let mut new = list("ready = told\n");
    new.go_on_from(old);
    assert_eq!(todo(&mut new, 3), ["start b"]);
    assert_eq!(new.state(at(&new, "a")), State::Up);
    assert!(!new.wanted(at(&new, "c")));
}
