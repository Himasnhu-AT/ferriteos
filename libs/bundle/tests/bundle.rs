//! Every rule of the format, with an app that breaks only that one.
mod tree;

use bundle::*;
use tree::*;

type Fail = Error<&'static str>;

fn load_one(app: Node) -> Result<Bundle, Fail> {
    let name = app.name.strip_suffix(SUFFIX).expect("suffix").to_string();
    load(&mut Tree::new(vec![app]), "/apps", &name, &rules())
}

fn notes() -> Node {
    app("Notes.app", "org.example.notes")
}

/// The good app after `change` must be refused, by [load] and by [scan] alike.
#[track_caller]
fn refused(change: impl FnOnce(&mut Node), path: &str, problem: Problem<&'static str>) {
    let mut a = notes();
    change(&mut a);
    let want = Error {
        path: format!("/apps/Notes.app{path}"),
        problem,
    };
    assert_eq!(load_one(a.clone()).unwrap_err(), want);
    let c = scan(&mut Tree::new(vec![a]), "/apps", &rules()).unwrap();
    assert_eq!((c.apps, c.refused), (vec![], vec![want]));
}

/// As [refused], for what only shows when the program is read.
#[track_caller]
fn not_loaded(change: impl FnOnce(&mut Node), path: &str, problem: Problem<&'static str>) {
    let mut a = notes();
    change(&mut a);
    let path = format!("/apps/Notes.app{path}");
    assert_eq!(load_one(a).unwrap_err(), Error { path, problem });
}

#[test]
fn a_good_app_is_loaded_whole() {
    let b = load_one(notes()).unwrap();
    assert_eq!(b.image, elf(4));
    assert_eq!(b.info.name, "Notes");
    assert_eq!(b.info.path, "/apps/Notes.app");
    assert_eq!(b.info.program, "notes");
    assert_eq!(b.info.manifest.to_text(), MANIFEST);
    let assets: Vec<_> = (b.info.assets.iter())
        .map(|a| (a.path.as_str(), a.size))
        .collect();
    assert_eq!(assets, [("palette", 2), ("sounds/click.raw", 3)]);

    // assets are optional
    let mut a = notes();
    a.children.retain(|c| c.name != "assets");
    assert_eq!(load_one(a).unwrap().info.assets, []);
}

#[test]
fn nothing_may_be_missing_or_too_much() {
    let without = |name: &'static str| move |a: &mut Node| a.children.retain(|c| c.name != name);
    refused(without("manifest"), "/manifest", Problem::Missing);
    refused(without("bin"), "/bin", Problem::Missing);
    refused(
        |a| a.child("bin").children.clear(),
        "/bin",
        Problem::Missing,
    );
    refused(
        |a| a.children.push(file("README", b"")),
        "/README",
        Problem::Unexpected,
    );
    refused(
        |a| a.children.insert(0, file(".hidden", b"")),
        "/.hidden",
        Problem::Unexpected,
    );
    refused(
        |a| (a.child("bin").children).push(program("other", &elf(1))),
        "/bin",
        Problem::ManyPrograms,
    );
    let gone = load(&mut Tree::new(vec![]), "/apps", "Notes", &rules()).unwrap_err();
    assert_eq!(
        (gone.path.as_str(), gone.problem),
        ("/apps/Notes.app", Problem::Missing)
    );
}

#[test]
fn everything_has_its_kind() {
    refused(
        |a| a.child("manifest").kind = Kind::Folder,
        "/manifest",
        Problem::NotAFile,
    );
    refused(
        |a| a.child("manifest").kind = Kind::Special,
        "/manifest",
        Problem::NotAFile,
    );
    refused(
        |a| a.child("bin").kind = Kind::File,
        "/bin",
        Problem::NotAFolder,
    );
    refused(
        |a| a.child("assets").kind = Kind::File,
        "/assets",
        Problem::NotAFolder,
    );
    refused(|a| a.kind = Kind::File, "", Problem::NotAFolder);
}

#[test]
fn links_are_refused_wherever_they_are() {
    let link = |n: &mut Node| n.kind = Kind::Link;
    refused(link, "", Problem::Link);
    refused(|a| link(a.child("manifest")), "/manifest", Problem::Link);
    refused(|a| link(a.child("bin")), "/bin", Problem::Link);
    refused(
        |a| link(a.child("bin").child("notes")),
        "/bin/notes",
        Problem::Link,
    );
    refused(|a| link(a.child("assets")), "/assets", Problem::Link);
    refused(
        |a| link(a.child("assets").child("sounds").child("click.raw")),
        "/assets/sounds/click.raw",
        Problem::Link,
    );
}

#[test]
fn nobody_else_may_own_or_write_anything() {
    type Pick = fn(&mut Node) -> &mut Node;
    let places: [(&str, Pick); 7] = [
        ("", |a| a),
        ("/manifest", |a| a.child("manifest")),
        ("/bin", |a| a.child("bin")),
        ("/bin/notes", |a| a.child("bin").child("notes")),
        ("/assets", |a| a.child("assets")),
        ("/assets/palette", |a| a.child("assets").child("palette")),
        ("/assets/sounds", |a| a.child("assets").child("sounds")),
    ];
    for (path, pick) in places {
        refused(|a| pick(a).owner = 1000, path, Problem::Owner(1000));
        refused(|a| pick(a).mode |= 0o020, path, Problem::Writable);
        refused(|a| pick(a).mode |= 0o002, path, Problem::Writable);
    }
    // the folder the apps are in, too: who may write there can swap a whole app
    for (change, problem) in [
        (
            (|n| n.owner = 7) as fn(&mut Node),
            Problem::Owner::<&str>(7),
        ),
        (|n| n.mode = 0o777, Problem::Writable),
        (|n| n.kind = Kind::Link, Problem::Link),
        (|n| n.kind = Kind::File, Problem::NotAFolder),
    ] {
        let mut t = Tree::new(vec![notes()]);
        change(&mut t.apps);
        let want = Error {
            path: "/apps".into(),
            problem,
        };
        assert_eq!(scan(&mut t, "/apps", &rules()).unwrap_err(), want);
        assert_eq!(load(&mut t, "/apps", "Notes", &rules()).unwrap_err(), want);
    }
    // another owner is as good, when the rules say so (an app under development)
    let mine = Rules {
        owner: 1000,
        ..rules()
    };
    fn give(n: &mut Node) {
        n.owner = 1000;
        n.children.iter_mut().for_each(give);
    }
    let mut t = Tree::new(vec![notes()]);
    give(&mut t.apps);
    assert!(load(&mut t, "/apps", "Notes", &mine).is_ok());
}

#[test]
fn names_of_apps() {
    let longest = "x".repeat(MAX_NAME);
    for good in ["A", "2048", "Text Editor", "Tic-Tac-Toe", &longest] {
        assert!(valid_name(good), "{good:?}");
        assert!(load_one(app(&format!("{good}.app"), "org.example.notes")).is_ok());
    }
    let too_long = "x".repeat(MAX_NAME + 1);
    for bad in [
        "",
        " ",
        " A",
        "A ",
        "A  B",
        "-A",
        "A-",
        "A.B",
        "..",
        "A/B",
        "../A",
        "A\n",
        "Caf\u{e9}",
        "\u{202e}A",
        &too_long,
    ] {
        assert!(!valid_name(bad), "{bad:?}");
        let e = load(&mut Tree::new(vec![]), "/apps", bad, &rules()).unwrap_err();
        assert_eq!(e.problem, Problem::BadName, "{bad:?}");
    }
    // in a listing everything must be an app
    for folder_name in ["Notes", "Notes.APP", ".app", "Notes.app.old", ".Notes.app"] {
        let mut t = Tree::new(vec![app(folder_name, "org.example.notes")]);
        let c = scan(&mut t, "/apps", &rules()).unwrap();
        assert!(c.apps.is_empty());
        assert_eq!(c.refused[0].problem, Problem::BadName, "{folder_name}");
    }
}

#[test]
fn names_inside() {
    let longest = "p".repeat(MAX_PROGRAM_NAME + 1);
    for bad in ["Notes", "2notes", "no tes", "notes.elf", "-n", &longest] {
        refused(
            |a| a.child("bin").child("notes").name = bad.into(),
            &format!("/bin/{bad}"),
            Problem::BadName,
        );
    }
    let longest = "a".repeat(MAX_ASSET_NAME + 1);
    for bad in [".DS_Store", "..", "a\tb", "\u{e9}", &longest] {
        refused(
            |a| a.child("assets").child("palette").name = bad.into(),
            &format!("/assets/{bad}"),
            Problem::BadName,
        );
    }
    let mut a = notes();
    a.child("assets").child("palette").name = "a".repeat(MAX_ASSET_NAME);
    a.child("bin").child("notes").name = "p".repeat(MAX_PROGRAM_NAME);
    assert!(load_one(a).is_ok());
}

#[test]
fn the_manifest_is_parsed_strictly() {
    refused(
        |a| a.child("manifest").data.push(b'x'),
        "/manifest",
        Problem::Manifest(manifest::Error {
            line: 14,
            kind: manifest::Kind::NoFinalNewline,
        }),
    );
    refused(
        |a| a.child("manifest").data = vec![b'a'; manifest::MAX_BYTES + 1],
        "/manifest",
        Problem::TooLarge,
    );
}

#[test]
fn the_program_must_be_one_that_can_run() {
    refused(
        |a| a.child("bin").child("notes").mode = 0o644,
        "/bin/notes",
        Problem::NotExecutable,
    );
    // that others may execute it does not help
    refused(
        |a| a.child("bin").child("notes").mode = 0o655,
        "/bin/notes",
        Problem::NotExecutable,
    );
    refused(
        |a| a.child("bin").child("notes").says = Some(MAX_PROGRAM + 1),
        "/bin/notes",
        Problem::TooLarge,
    );
    not_loaded(
        |a| a.child("bin").child("notes").data = b"#!/bin/sh\n".to_vec(),
        "/bin/notes",
        Problem::Program(elf::Error::TooShort),
    );
    not_loaded(
        |a| a.child("bin").child("notes").data[31] = 1,
        "/bin/notes",
        Problem::Program(elf::Error::BadEntry),
    );
    // the manifest says 256 pages
    not_loaded(
        |a| a.child("bin").child("notes").data = elf(257),
        "/bin/notes",
        Problem::OverItsLimit(257),
    );
    let mut a = notes();
    a.child("bin").child("notes").data = elf(256);
    assert!(load_one(a).is_ok());
}

#[test]
fn assets_are_limited() {
    // two are there already, and the folder of one of them
    let fill = |a: &mut Node, n: usize| {
        for i in 3..n {
            a.child("assets").children.push(file(&format!("{i}"), b""));
        }
    };
    let mut a = notes();
    fill(&mut a, MAX_ASSETS);
    assert_eq!(load_one(a).unwrap().info.assets.len(), MAX_ASSETS - 1);
    refused(
        |a| fill(a, MAX_ASSETS + 1),
        "/assets/sounds",
        Problem::TooMany,
    );
    refused(|a| fill(a, MAX_ASSETS + 100), "/assets", Problem::TooMany);

    let nest = |a: &mut Node, levels: usize| {
        let mut n = file("deep", b"");
        for _ in 1..levels {
            n = folder("d", vec![n]);
        }
        a.child("assets").children.push(n);
    };
    let mut a = notes();
    nest(&mut a, MAX_ASSET_DEPTH);
    assert!(load_one(a).is_ok());
    refused(
        |a| nest(a, MAX_ASSET_DEPTH + 1),
        "/assets/d/d/d/d",
        Problem::TooDeep,
    );

    let mut a = notes();
    a.child("assets").child("palette").says = Some(MAX_ASSET_BYTES - 3);
    assert!(load_one(a).is_ok());
    refused(
        |a| a.child("assets").child("palette").says = Some(MAX_ASSET_BYTES - 2),
        "/assets",
        Problem::TooLarge,
    );
    refused(
        |a| {
            a.child("assets").child("palette").says = Some(u64::MAX);
            a.child("assets").child("sounds").child("click.raw").says = Some(u64::MAX);
        },
        "/assets",
        Problem::TooLarge,
    );
}

#[test]
fn a_file_that_changes_in_the_middle_is_noticed() {
    refused(
        |a| a.child("manifest").says = Some(10),
        "/manifest",
        Problem::Changed,
    );
    for says in [119, 121] {
        not_loaded(
            |a| a.child("bin").child("notes").says = Some(says),
            "/bin/notes",
            Problem::Changed,
        );
    }
}

#[test]
fn files_that_cannot_be_read_are_errors() {
    for path in [
        "/apps",
        "/apps/Notes.app",
        "/apps/Notes.app/manifest",
        "/apps/Notes.app/bin",
        "/apps/Notes.app/bin/notes",
        "/apps/Notes.app/assets",
        "/apps/Notes.app/assets/sounds",
    ] {
        let mut t = Tree::new(vec![notes()]);
        t.broken.push(path.into());
        let want = Error {
            path: path.into(),
            problem: Problem::Source("broken"),
        };
        assert_eq!(load(&mut t, "/apps", "Notes", &rules()).unwrap_err(), want);
    }
}

#[test]
fn a_bad_app_does_not_hide_the_others() {
    let mut bad = app("Broken.app", "org.example.broken");
    bad.child("manifest").data.clear();
    let mut t = Tree::new(vec![
        app("Zebra.app", "org.example.zebra"),
        bad,
        file("notes.txt", b""),
        app("Ant.app", "org.example.ant"),
    ]);
    let c = scan(&mut t, "/apps", &rules()).unwrap();
    let names: Vec<_> = c.apps.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, ["Ant", "Zebra"]);
    let told: Vec<_> = c.refused.iter().map(|e| e.to_string()).collect();
    assert_eq!(
        told,
        [
            "/apps/Broken.app/manifest: Empty",
            "/apps/notes.txt: not a valid name"
        ]
    );
    let none = scan(&mut Tree::new(vec![]), "/apps", &rules()).unwrap();
    assert!(none.apps.is_empty() && none.refused.is_empty());
}

#[test]
fn of_two_apps_that_could_be_taken_for_each_other_none_is_listed() {
    let c = scan(
        &mut Tree::new(vec![
            app("Fake.app", "org.example.notes"),
            app("Notes.app", "org.example.notes"),
            app("Other.app", "org.example.other"),
        ]),
        "/apps",
        &rules(),
    )
    .unwrap();
    assert_eq!(c.apps.len(), 1);
    assert_eq!(c.apps[0].name, "Other");
    assert_eq!(c.refused.len(), 2);
    assert!((c.refused.iter()).all(|e| matches!(e.problem, Problem::SameId(_))));

    let c = scan(
        &mut Tree::new(vec![
            app("Notes.app", "org.example.notes"),
            app("notes.app", "org.example.other"),
        ]),
        "/apps",
        &rules(),
    )
    .unwrap();
    assert!(c.apps.is_empty());
    assert!((c.refused.iter()).all(|e| e.problem == Problem::SameName));
}

#[test]
fn too_many_apps_are_an_error() {
    let many = |n: usize| {
        let apps = (0..n).map(|i| app(&format!("A{i}.app"), &format!("org.example.a{i}")));
        scan(&mut Tree::new(apps.collect()), "/apps", &rules())
    };
    assert_eq!(many(MAX_APPS).unwrap().apps.len(), MAX_APPS);
    assert_eq!(many(MAX_APPS + 1).unwrap_err().problem, Problem::TooMany);
}

#[test]
fn damaged_apps_are_refused_or_still_good() {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..4000 {
        let steps = 1 + next() as usize % 3;
        let data: Vec<u8> = (0..steps * 8)
            .map(|i| match i % 8 {
                0..=3 => (next() % 4) as u8,
                _ => next() as u8,
            })
            .collect();
        drive(&data);
    }
}
