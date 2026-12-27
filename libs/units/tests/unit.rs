//! What a unit file may say.
use units::{Error, Kind, MAX_BYTES, Origin, Ready, Restart, Unit, name_of_file, valid_name};

fn disk(text: &str) -> Result<Unit, Error> {
    Unit::parse(text.as_bytes(), Origin::Disk)
}

const LEAST: &str = "run = /bin/a\nuser = alice\n";

#[test]
fn a_full_file_is_read() {
    let u = disk(
        "# says hello\n\nrun = /usr/bin/greeter  --loud a=b\nuser=alice\nneeds = vfsd, authd\n\
         restart = always\nready = told\nstart-ms = 500\nstop-ms = 0\nnetwork = yes\n\
         memory-mib = 8\nprocesses = 1",
    )
    .unwrap();
    assert_eq!(u.run, ["/usr/bin/greeter", "--loud", "a=b"]);
    assert_eq!(u.user.as_deref(), Some("alice"));
    assert_eq!(u.needs, ["vfsd", "authd"]);
    assert_eq!((u.restart, u.ready), (Restart::Always, Ready::Told));
    assert_eq!((u.start_ms, u.stop_ms), (500, 0));
    assert_eq!((u.network, u.memory_mib, u.processes), (true, 8, 1));
}

#[test]
fn what_is_left_out_is_the_careful_choice() {
    let u = disk(LEAST).unwrap();
    assert!(!u.network && u.needs.is_empty());
    assert_eq!((u.restart, u.ready), (Restart::OnFailure, Ready::Started));
}

#[test]
fn every_mistake_names_its_line() {
    for (text, line, kind) in [
        ("", 0, Kind::Missing("run")),
        ("user = a\n", 0, Kind::Missing("run")),
        ("run = /bin/a\n", 0, Kind::Missing("user")),
        ("run\n", 1, Kind::NoValue),
        ("\nrum = /bin/a\n", 2, Kind::UnknownKey),
        ("Run = /bin/a\n", 1, Kind::UnknownKey),
        ("run = /bin/a\nrun = /bin/a\n", 2, Kind::Twice),
        ("run = /bin/a\r\n", 1, Kind::BadByte),
        ("#\u{fc}\n", 1, Kind::BadByte),
        ("run\t= /bin/a\n", 1, Kind::BadByte),
    ] {
        assert_eq!(disk(text), Err(Error { line, kind }), "{text:?}");
    }
    let long = "#".repeat(MAX_BYTES + 1);
    let too_large = Kind::TooLarge;
    assert_eq!(disk(&long).unwrap_err().kind, too_large);
    assert_eq!(
        disk(&format!("{LEAST}{}", &long[LEAST.len() + 1..])).err(),
        None
    );
}

#[test]
fn values_that_do_not_fit_are_refused() {
    for (key, values) in [
        (
            "needs",
            &[
                "",
                "vfsd,",
                "vfsd authd",
                "vfsd,vfsd",
                "Vfsd",
                "a,b,c,d,e,f,g,h,i",
            ][..],
        ),
        ("restart", &["", "yes", "Always"]),
        ("ready", &["", "no"]),
        (
            "start-ms",
            &[
                "",
                "0",
                "-1",
                "+1",
                "01",
                "1.5",
                "120001",
                "99999999999999999999",
            ],
        ),
        ("stop-ms", &["", "00", "120001"]),
        ("network", &["", "true", "1"]),
        ("memory-mib", &["0", "33", "unlimited"]),
        ("processes", &["0", "33"]),
    ] {
        for v in values {
            let want = Error {
                line: 3,
                kind: Kind::BadValue(key),
            };
            assert_eq!(
                disk(&format!("{LEAST}{key} = {v}\n")),
                Err(want),
                "{key} = {v}"
            );
        }
    }
    let seventeen = format!("/bin/a{}", " x".repeat(16));
    for run in [
        "",
        "sh",
        "bin/a",
        "/",
        "/bin/",
        "//bin/a",
        "/bin/../etc/a",
        "/bin/./a",
        "/bin/a 'b c'",
        "/bin/a \"b\"",
        "/bin/a b\\ c",
        &seventeen,
    ] {
        let e = disk(&format!("run = {run}\nuser = alice\n")).unwrap_err();
        assert_eq!((e.line, e.kind), (1, Kind::BadValue("run")), "{run}");
    }
}

#[test]
fn a_file_on_the_disk_is_never_root_or_the_system() {
    for user in ["root", "", "0", "a b"] {
        let e = disk(&format!("run = /bin/a\nuser = {user}\n")).unwrap_err();
        assert_eq!(e.kind, Kind::BadValue("user"), "{user}");
    }
}

#[test]
fn only_a_built_in_unit_takes_another_down_with_it() {
    let parse = |t: &str, origin| Unit::parse(t.as_bytes(), origin);
    let two = "run = deskd\nwith = compositor\n";
    let unit = parse(two, Origin::BuiltIn).unwrap();
    assert_eq!(unit.with.as_deref(), Some("compositor"));
    for with in ["", "a,b", "Compositor"] {
        assert!(parse(&format!("run = deskd\nwith = {with}\n"), Origin::BuiltIn).is_err());
    }
    let e = parse(&format!("{LEAST}with = vfsd\n"), Origin::Disk).unwrap_err();
    assert_eq!((e.line, e.kind), (3, Kind::BadValue("with")));
}

#[test]
fn a_built_in_unit_names_a_program_of_the_image() {
    let parse = |t: &str| Unit::parse(t.as_bytes(), Origin::BuiltIn);
    assert_eq!(parse("run = vfsd --disk\n").unwrap().user, None);
    for run in ["/bin/vfsd", "../vfsd"] {
        assert!(parse(&format!("run = {run}\n")).is_err());
    }
}

#[test]
fn nothing_in_a_file_makes_the_parser_panic() {
    let whole = format!("{LEAST}needs = a, b\nrestart = always\nstart-ms = 10\nnetwork = no\n");
    let mut x = 88172645463325252u64;
    for _ in 0..20_000 {
        let mut text = whole.clone().into_bytes();
        for _ in 0..3 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let at = x as usize % text.len();
            match x >> 60 {
                0..4 => text[at] = (x >> 40) as u8,
                4..8 => text.truncate(at + 1),
                8..12 => text.insert(at, b" =\n,/#"[(x >> 40) as usize % 6]),
                _ => drop(text.remove(at)),
            }
            if text.is_empty() {
                text.push(b'=');
            }
        }
        for origin in [Origin::BuiltIn, Origin::Disk] {
            if let Ok(u) = Unit::parse(&text, origin) {
                assert!(!u.run.is_empty() && u.user.as_deref() != Some("root"));
                assert!(origin == Origin::BuiltIn || u.user.is_some());
            }
        }
    }
}

#[test]
fn names() {
    for good in ["a", "vfsd", "a-1", &"a".repeat(32)] {
        assert!(valid_name(good), "{good}");
        assert_eq!(name_of_file(&format!("{good}.unit")), Some(good));
    }
    for bad in [
        "",
        "1a",
        "-a",
        "a-",
        "A",
        "a.b",
        "a/b",
        "\u{e4}",
        &"a".repeat(33),
    ] {
        assert!(!valid_name(bad), "{bad}");
        assert_eq!(name_of_file(&format!("{bad}.unit")), None);
    }
    assert_eq!(name_of_file("vfsd"), None);
    assert_eq!(name_of_file("vfsd.unit~"), None);
}
