//! wget's command line: https is verified unless a flag says otherwise.
use net::hex::{self, HexError};
use net::http::Scheme;
use net::wget_opts::{OptError, Options, Trust, parse};

fn p<'a>(a: &[&'a str]) -> Result<Options<'a>, OptError> {
    parse(a.iter().copied())
}

const PIN: &str = "00112233445566778899aabbccddeeff00112233445566778899AABBCCDDEEFF";

#[test]
fn accepted_command_lines() {
    let o = p(&["http://h/"]).unwrap();
    assert_eq!(
        (o.show_body, o.trust, o.sni, o.url),
        (false, None, None, "http://h/")
    );
    let o = p(&["-p", "--insecure", "https://h/"]).unwrap();
    assert_eq!((o.show_body, o.trust), (true, Some(Trust::Insecure)));
    let o = p(&["--sni", "x.test", "--pin", PIN, "https://10.0.2.2:99/f"]).unwrap();
    assert_eq!(o.sni, Some("x.test"));
    let Some(Trust::Pin(k)) = o.trust else {
        panic!()
    };
    assert_eq!(k[0], 0x00);
    assert_eq!(k[15], 0xff);
    assert_eq!(k[31], 0xff);
    let o = p(&["--ca", "0aFF", "https://h"]).unwrap();
    assert_eq!(o.trust, Some(Trust::CaHex("0aFF")));
}

#[test]
fn refused_command_lines_each_have_their_error() {
    assert_eq!(p(&[]), Err(OptError::NoUrl));
    assert_eq!(p(&["-p"]), Err(OptError::NoUrl));
    assert_eq!(p(&["a", "b"]), Err(OptError::ExtraArgument));
    assert_eq!(p(&["--pin"]), Err(OptError::MissingValue));
    assert_eq!(p(&["--sni"]), Err(OptError::MissingValue));
    assert_eq!(p(&["--ca"]), Err(OptError::MissingValue));
    assert_eq!(p(&["-x", "u"]), Err(OptError::UnknownOption));
    assert_eq!(p(&["--insecure=1", "u"]), Err(OptError::UnknownOption));
    assert_eq!(
        p(&["--insecure", "--insecure", "u"]),
        Err(OptError::Conflict)
    );
    assert_eq!(
        p(&["--insecure", "--pin", PIN, "u"]),
        Err(OptError::Conflict)
    );
    assert_eq!(
        p(&["--sni", "a", "--sni", "b", "u"]),
        Err(OptError::Conflict)
    );
    assert_eq!(p(&["-p", "-p", "u"]), Err(OptError::Conflict));
    assert_eq!(
        p(&["--pin", "00", "u"]),
        Err(OptError::BadPin(HexError::BadDigit))
    );
    assert_eq!(
        p(&["--pin", &PIN[1..], "u"]),
        Err(OptError::BadPin(HexError::OddLength))
    );
    assert_eq!(
        p(&["--pin", &format!("{PIN}00"), "u"]),
        Err(OptError::BadPin(HexError::TooLong))
    );
    assert_eq!(
        p(&["--pin", &PIN.replace('0', "g"), "u"]),
        Err(OptError::BadPin(HexError::BadDigit))
    );
    assert_eq!(
        p(&["--ca", "abc", "u"]),
        Err(OptError::BadCa(HexError::OddLength))
    );
    assert_eq!(
        p(&["--ca", "zz", "u"]),
        Err(OptError::BadCa(HexError::BadDigit))
    );
    assert_eq!(
        p(&["--ca", "", "u"]),
        Err(OptError::BadCa(HexError::BadDigit))
    );
}

#[test]
fn https_defaults_to_the_system_roots_and_http_takes_no_tls_options() {
    let none = p(&["https://h/"]).unwrap();
    assert_eq!(none.trust, None);
    assert_eq!(none.check_scheme(Scheme::Https), Ok(()));
    assert_eq!(none.check_scheme(Scheme::Http), Ok(()));
    let ins = p(&["--insecure", "http://h/"]).unwrap();
    assert_eq!(
        ins.check_scheme(Scheme::Http),
        Err(OptError::TlsOptionOnHttp)
    );
    assert_eq!(ins.check_scheme(Scheme::Https), Ok(()));
    let sni = p(&["--sni", "n", "http://h/"]).unwrap();
    assert_eq!(
        sni.check_scheme(Scheme::Http),
        Err(OptError::TlsOptionOnHttp)
    );
}

#[test]
fn hex_is_strict() {
    let mut b = [0u8; 4];
    assert_eq!(hex::decode("DeadBeef", &mut b), Ok(4));
    assert_eq!(b, [0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(hex::decode("", &mut b), Ok(0));
    assert_eq!(hex::decode("abc", &mut b), Err(HexError::OddLength));
    assert_eq!(hex::decode("0x12", &mut b), Err(HexError::BadDigit));
    assert_eq!(hex::decode("12 3", &mut b), Err(HexError::BadDigit));
    assert_eq!(hex::decode("0102030405", &mut b), Err(HexError::TooLong));
    assert_eq!(hex::decode("01020304zz", &mut b), Err(HexError::BadDigit));
    assert_eq!(hex::decode32(&"ab".repeat(32)), Ok([0xab; 32]));
    assert_eq!(hex::decode32(&"ab".repeat(31)), Err(HexError::BadDigit));
}
