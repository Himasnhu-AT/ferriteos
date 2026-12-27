//! Who a unit may run as.
use units::accounts::{MAX_BYTES, listed, valid_account};
use units::{Error, Kind};

#[test]
fn only_whole_names_in_the_file_count() {
    let text = b"# may run units\n\n  alice \nmail_robot\n";
    assert_eq!(listed(text, "alice"), Ok(true));
    assert_eq!(listed(text, "mail_robot"), Ok(true));
    for other in ["ali", "alice2", "bob", "", "# may run units", "robot"] {
        assert_eq!(listed(text, other), Ok(false), "{other}");
    }
    assert_eq!(listed(b"", "alice"), Ok(false));
    // the last line counts without its end too
    assert_eq!(listed(b"bob\nalice", "alice"), Ok(true));
}

#[test]
fn a_file_with_a_mistake_lists_nobody() {
    let bad = |line| {
        Err(Error {
            line,
            kind: Kind::BadValue("name"),
        })
    };
    assert_eq!(listed(b"alice\nroot\n", "alice"), bad(2));
    assert_eq!(listed(b"alice bob\n", "alice"), bad(1));
    assert_eq!(listed(b"alice\n\nAlice\n", "alice"), bad(3));
    assert_eq!(listed(b"alice\r\n", "alice"), bad(1));
    let not_text = Error {
        line: 2,
        kind: Kind::BadByte,
    };
    assert_eq!(listed(b"alice\n\xff\n", "alice"), Err(not_text));
    let long = [b'#'; MAX_BYTES + 1];
    assert!(listed(&long, "alice").is_err());
}

#[test]
fn root_is_no_account_for_a_unit() {
    assert!(!valid_account("root"));
    assert!(valid_account("alice") && valid_account("mail_robot"));
    for bad in ["", "_x", "a/b", "a b", "x-", &"a".repeat(33)] {
        assert!(!valid_account(bad), "{bad}");
    }
}
