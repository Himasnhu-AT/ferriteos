use sandbox::Class;
use sandbox::services::*;

fn name(s: &str) -> Name {
    Name::new(s.as_bytes()).unwrap_or_else(|| panic!("{s:?}"))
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
                let got = r.register(&scope, class, n, 1, 7);
                assert_eq!(got, Err((Refused::Reserved, 7)), "{s} {class:?}");
                assert_eq!(r.find(&Scope::Any, &n), Err(Refused::Unknown));
            }
        }
        let mut r = Registry::new();
        assert_eq!(r.register(&Scope::Any, Class::System, n, 1, 7), Ok(()));
        assert_eq!(r.find(&Scope::Any, &n), Ok(&7));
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
            r.register(&only, class, other, 1, ()),
            Err((Refused::Scope, ()))
        );
    }
    r.register(&Scope::Any, Class::App, other, 1, ()).unwrap();
    // not even whether the other one exists
    assert_eq!(r.find(&only, &other), Err(Refused::Scope));
    assert_eq!(r.find(&only, &mine), Err(Refused::Unknown));
    assert_eq!(r.register(&only, Class::App, mine, 2, ()), Ok(()));
    assert_eq!(r.find(&only, &mine), Ok(&()));
}

#[test]
fn a_name_belongs_to_its_provider_until_that_ends() {
    let mut r = Registry::new();
    let any = Scope::Any;
    r.register(&any, Class::System, name("authd"), 1, "first")
        .unwrap();
    r.register(&any, Class::System, name("clock"), 1, "second")
        .unwrap();
    r.register(&any, Class::App, name("notes"), 2, "third")
        .unwrap();
    for owner in [1, 2] {
        let again = r.register(&any, Class::System, name("authd"), owner, "thief");
        assert_eq!(again, Err((Refused::Taken, "thief")));
    }
    assert_eq!(r.find(&any, &name("authd")), Ok(&"first"));
    let mut gone = [r.take_from(1).unwrap(), r.take_from(1).unwrap()];
    gone.sort_unstable();
    assert_eq!(gone, ["first", "second"]);
    assert_eq!(r.take_from(1), None);
    assert_eq!(r.find(&any, &name("authd")), Err(Refused::Unknown));
    assert_eq!(r.find(&any, &name("notes")), Ok(&"third"));
    r.register(&any, Class::System, name("authd"), 3, "next")
        .unwrap();
    assert_eq!(r.find(&any, &name("authd")), Ok(&"next"));
}

#[test]
fn a_full_table_refuses_and_has_room_again() {
    let mut r = Registry::new();
    for i in 0..MAX_SERVICES {
        r.register(&Scope::Any, Class::App, name(&format!("s{i}")), i as u32, i)
            .unwrap();
    }
    let more = name("more");
    assert_eq!(
        r.register(&Scope::Any, Class::App, more, 99, 99),
        Err((Refused::Full, 99))
    );
    assert_eq!(r.take_from(5), Some(5));
    assert_eq!(r.register(&Scope::Any, Class::App, more, 99, 99), Ok(()));
}
