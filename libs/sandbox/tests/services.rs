use sandbox::Class;
use sandbox::services::*;

fn name(s: &str) -> Name {
    Name::new(s.as_bytes()).unwrap_or_else(|| panic!("{s:?}"))
}

/// A provider whose job has no other process.
fn alone(id: u32) -> Provider {
    Provider {
        process: id,
        job: id,
    }
}

const UNPRIVILEGED: [Class; 3] = [Class::Session, Class::App, Class::Helper];

#[test]
fn names_are_what_a_manifest_can_ask_for_and_the_reserved_ones() {
    assert_eq!(RESERVED_SERVICES, manifest::RESERVED_SERVICES);
    let long = "a".repeat(MAX_NAME);
    let too_long = "a".repeat(MAX_NAME + 1);
    let mut tried = vec![
        "clipboard",
        "a",
        "a1",
        "a-b",
        "a--b",
        "",
        "-a",
        "a-",
        "1a",
        "A",
        "aB",
        "a.b",
        "a b",
        "a\0",
        "a_b",
        "\u{e9}",
        "../a",
        &long,
        &too_long,
    ];
    tried.extend(RESERVED_SERVICES);
    for s in tried {
        let ours = Name::new(s.as_bytes());
        match manifest::ServiceName::new(s) {
            Ok(_) => assert!(ours.is_some_and(|n| !n.is_reserved()), "{s:?}"),
            Err(manifest::Kind::ReservedService) => {
                assert!(ours.is_some_and(|n| n.is_reserved()), "{s:?}")
            }
            Err(_) => assert_eq!(ours, None, "{s:?}"),
        }
    }
    assert_eq!(Name::new(b"a\xff"), None);
    assert_eq!(name("clipboard").as_bytes(), b"clipboard");
}

#[test]
fn a_reserved_name_is_for_system_processes_whatever_the_capability() {
    for s in RESERVED_SERVICES {
        let n = name(s);
        for class in UNPRIVILEGED {
            for scope in [Scope::Any, Scope::Only(n)] {
                let mut r = Registry::new();
                let got = r.register(&scope, class, n, alone(1), 7);
                assert_eq!(got, Err((Refused::Reserved, 7)), "{s} {class:?}");
                assert_eq!(
                    r.find(&Scope::Any, Class::System, &n),
                    Err(Refused::Unknown)
                );
            }
        }
        let mut r = Registry::new();
        assert_eq!(
            r.register(&Scope::Any, Class::System, n, alone(1), 7),
            Ok(())
        );
        assert_eq!(r.find(&Scope::Any, Class::System, &n), Ok(&7));
    }
}

#[test]
fn a_capability_for_one_name_is_good_for_no_other() {
    let (mine, other) = (name("notes"), name("mail"));
    let only = Scope::Any.narrowed(mine).unwrap();
    assert_eq!(only, Scope::Only(mine));
    assert_eq!(only.narrowed(other), None);
    assert_eq!(only.narrowed(mine), Some(only));
    let mut r = Registry::new();
    for class in [Class::System, Class::App] {
        assert_eq!(
            r.register(&only, class, other, alone(1), ()),
            Err((Refused::Scope, ()))
        );
    }
    r.register(&Scope::Any, Class::App, other, alone(1), ())
        .unwrap();
    // not even whether the other one exists
    assert_eq!(r.find(&only, Class::System, &other), Err(Refused::Scope));
    assert_eq!(r.find(&only, Class::System, &mine), Err(Refused::Unknown));
    assert_eq!(r.register(&only, Class::App, mine, alone(2), ()), Ok(()));
    assert_eq!(r.find(&only, Class::System, &mine), Ok(&()));
}

#[test]
fn a_name_belongs_to_its_provider_until_that_ends() {
    let mut r = Registry::new();
    let any = Scope::Any;
    r.register(&any, Class::System, name("authd"), alone(1), "first")
        .unwrap();
    r.register(&any, Class::System, name("clock"), alone(1), "second")
        .unwrap();
    r.register(&any, Class::App, name("notes"), alone(2), "third")
        .unwrap();
    for owner in [1, 2] {
        let again = r.register(&any, Class::System, name("authd"), alone(owner), "thief");
        assert_eq!(again, Err((Refused::Taken, "thief")));
    }
    assert_eq!(r.find(&any, Class::System, &name("authd")), Ok(&"first"));
    let mut gone = [r.take_from(1).unwrap(), r.take_from(1).unwrap()];
    gone.sort_unstable();
    assert_eq!(gone, ["first", "second"]);
    assert_eq!(r.take_from(1), None);
    assert_eq!(
        r.find(&any, Class::System, &name("authd")),
        Err(Refused::Unknown)
    );
    assert_eq!(r.find(&any, Class::System, &name("notes")), Ok(&"third"));
    r.register(&any, Class::System, name("authd"), alone(3), "next")
        .unwrap();
    assert_eq!(r.find(&any, Class::System, &name("authd")), Ok(&"next"));
}

/// Applications can fill the places that are theirs, and every system service still finds its own.
#[test]
fn every_reserved_name_fits_whatever_applications_registered() {
    let mut r = Registry::new();
    let any = Scope::Any;
    let theirs = MAX_SERVICES - RESERVED_SERVICES.len();
    for i in 0..theirs {
        let n = name(&format!("s{i}"));
        // several processes: one cannot have that many
        let owner = 100 + (i / MAX_PER_JOB) as u32;
        assert_eq!(r.register(&any, Class::App, n, alone(owner), i), Ok(()));
    }
    let more = name("more");
    for class in UNPRIVILEGED.into_iter().chain([Class::System]) {
        let got = r.register(&any, class, more, alone(99), 99);
        assert_eq!(got, Err((Refused::Full, 99)), "{class:?}");
    }
    for (i, s) in RESERVED_SERVICES.iter().enumerate() {
        let got = r.register(&any, Class::System, name(s), alone(1), 1000 + i);
        assert_eq!(got, Ok(()), "{s}");
    }
    // a system service that starts again has its place, and an application that ends leaves one
    while r.take_from(1).is_some() {}
    assert_eq!(
        r.register(&any, Class::App, more, alone(99), 99),
        Err((Refused::Full, 99))
    );
    assert_eq!(
        r.register(&any, Class::System, name("authd"), alone(2), 7),
        Ok(())
    );
    assert!(r.take_from(100).is_some());
    assert_eq!(r.register(&any, Class::App, more, alone(99), 99), Ok(()));
}

#[test]
fn a_job_that_is_not_the_systems_provides_a_few_services_at_most() {
    for class in UNPRIVILEGED {
        let mut r = Registry::new();
        let any = Scope::Any;
        for i in 0..MAX_PER_JOB {
            let n = name(&format!("s{i}"));
            assert_eq!(r.register(&any, class, n, alone(1), i), Ok(()));
        }
        let more = name("more");
        assert_eq!(
            r.register(&any, class, more, alone(1), 9),
            Err((Refused::Full, 9))
        );
        assert_eq!(r.register(&any, class, more, alone(2), 9), Ok(()));
        // another process of the job does not get more, and the one it starts from does not matter
        let child = Provider { process: 7, job: 1 };
        let got = r.register(&any, class, name("child"), child, 9);
        assert_eq!(got, Err((Refused::Full, 9)));
        assert!(r.take_from(1).is_some());
        assert_eq!(r.register(&any, class, name("last"), child, 9), Ok(()));
        let got = r.register(&any, class, name("again"), alone(1), 9);
        assert_eq!(got, Err((Refused::Full, 9)));
        // the one process that starts the system's services registers more than that
        for i in 0..2 * MAX_PER_JOB {
            let n = name(&format!("system{i}"));
            assert_eq!(r.register(&any, Class::System, n, alone(3), i), Ok(()));
        }
    }
}

#[test]
fn a_private_name_is_found_by_system_processes_only() {
    for s in PRIVATE_SERVICES {
        let n = name(s);
        assert!(n.is_reserved(), "{s}");
        let mut r = Registry::new();
        let done = r.register(&Scope::Any, Class::System, n, alone(1), 7);
        assert_eq!(done, Ok(()));
        for scope in [Scope::Any, Scope::Only(n)] {
            assert_eq!(r.find(&scope, Class::System, &n), Ok(&7));
            for class in UNPRIVILEGED {
                assert_eq!(r.find(&scope, class, &n), Err(Refused::Reserved));
            }
        }
    }
    // the others are for everybody who holds a way to them
    let mut r = Registry::new();
    let done = r.register(&Scope::Any, Class::System, name("authd"), alone(1), 7);
    assert_eq!(done, Ok(()));
    assert_eq!(r.find(&Scope::Any, Class::App, &name("authd")), Ok(&7));
}
