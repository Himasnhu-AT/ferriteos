//! curl's command line.
use net::curl_opts::{MAX_REPEAT, Options, parse};
use net::hex::HexError;
use net::http::{FieldError, ReqBody, Scheme};
use net::wget_opts::{OptError, Trust};

fn p<'a>(a: &[&'a str]) -> Result<Options<'a>, OptError> {
    parse(a.iter().copied())
}

fn body(o: &Options) -> String {
    o.body_parts().collect()
}

#[test]
fn accepted_command_lines() {
    let o = p(&["http://h/"]).unwrap();
    assert_eq!((o.method, o.url), ("GET", "http://h/"));
    assert_eq!((o.show_head, o.fail, o.body()), (false, false, None));
    assert!(!o.raw && p(&["--raw", "u"]).unwrap().raw);
    assert_eq!((o.headers.get(), body(&o)), (&[][..], String::new()));

    let post = p(&[
        "-i",
        "-f",
        "-H",
        "A: 1",
        "u",
        "-d",
        "x=1",
        "-HB:2",
        "-dy=2",
        "--data-raw",
        "@z",
    ]);
    let o = post.unwrap();
    assert_eq!((o.method, o.show_head, o.fail), ("POST", true, true));
    assert_eq!(o.headers.get(), [("A", "1"), ("B", "2")]);
    assert_eq!(body(&o), "x=1&y=2&@z");
    let form = ReqBody {
        len: 10,
        content_type: Some("application/x-www-form-urlencoded"),
    };
    assert_eq!(o.body(), Some(form));

    for a in [["-XPUT", "u", "-d", "1"], ["-X", "PUT", "-d1", "u"]] {
        let o = p(&a).unwrap();
        assert_eq!((o.method, body(&o)), ("PUT", "1".into()));
    }
    let long = [
        "--request",
        "PATCH",
        "--include",
        "--header",
        "A:",
        "--fail",
    ];
    let o = p(&[&long[..], &["--data", "", "u"]].concat()).unwrap();
    assert_eq!((o.method, o.show_head, o.fail), ("PATCH", true, true));
    assert_eq!(o.headers.get(), [("A", "")]);
    assert_eq!(o.body().unwrap().len, 0);

    for a in ["-I", "--head"] {
        let o = p(&[a, "u"]).unwrap();
        assert_eq!((o.method, o.show_head, o.body()), ("HEAD", true, None));
    }
    // a method that has a body says that it is empty, the others say nothing
    let len = |m| p(&["-X", m, "u"]).unwrap().body().map(|b| b.len);
    assert_eq!([len("POST"), len("PUT"), len("PATCH")], [Some(0); 3]);
    assert_eq!([len("GET"), len("DELETE")], [None; 2]);
}

#[test]
fn the_tls_options_are_those_of_wget() {
    let o = p(&["--insecure", "--sni", "n", "-d", "a", "https://h"]).unwrap();
    assert_eq!((o.tls.trust, o.tls.sni), (Some(Trust::Insecure), Some("n")));
    assert_eq!(o.tls.check_scheme(Scheme::Https), Ok(()));
    let refused = Err(OptError::TlsOptionOnHttp);
    assert_eq!(o.tls.check_scheme(Scheme::Http), refused);
    let o = p(&["https://h"]).unwrap();
    let refused = Err(OptError::HttpsNeedsPolicy);
    assert_eq!(o.tls.check_scheme(Scheme::Https), refused);
    let pin = Err(OptError::BadPin(HexError::BadDigit));
    assert_eq!(p(&["--pin", "00", "u"]), pin);
    let two = ["--insecure", "--ca-ed25519", "00", "u"];
    assert_eq!(p(&two), Err(OptError::Conflict));
}

#[test]
fn refused_command_lines_each_have_their_error() {
    for (a, e) in [
        (&[][..], OptError::NoUrl),
        (&["-i"], OptError::NoUrl),
        (&["u", "v"], OptError::ExtraArgument),
        (&["u", "-X"], OptError::MissingValue),
        (&["u", "-H"], OptError::MissingValue),
        (&["u", "-d"], OptError::MissingValue),
        (&["u", "--sni"], OptError::MissingValue),
        (&["-L", "u"], OptError::UnknownOption),
        (&["-if", "u"], OptError::UnknownOption),
        (&["-\u{fc}", "u"], OptError::UnknownOption),
        (&["-i", "--include", "u"], OptError::Conflict),
        (&["-f", "-f", "u"], OptError::Conflict),
        (&["-I", "-I", "u"], OptError::Conflict),
        (&["--raw", "u", "--raw"], OptError::Conflict),
        (&["-XA", "-XB", "u"], OptError::Conflict),
        (&["-I", "-XGET", "u"], OptError::Conflict),
        (&["-I", "-da", "u"], OptError::Conflict),
        (&["-X", "GET /x", "u"], OptError::BadMethod),
        (&["-X", "CONNECT", "u"], OptError::BadMethod),
        (&["-X", "", "u"], OptError::BadMethod),
        (&["-d", "@file", "u"], OptError::DataFromFile),
        (
            &["-H", "A: b\r\nC: d", "u"],
            OptError::BadHeader(FieldError::BadValue),
        ),
        (
            &["-H", "Content-Length: 1", "u"],
            OptError::BadHeader(FieldError::Framing),
        ),
        (&["-H", "A", "u"], OptError::BadHeader(FieldError::NoColon)),
    ] {
        assert_eq!(p(a), Err(e), "{a:?}");
    }
    for option in ["-da", "-HA:b"] {
        let mut a = vec!["u"];
        a.extend([option; MAX_REPEAT]);
        assert!(p(&a).is_ok());
        a.push(option);
        assert_eq!(p(&a), Err(OptError::TooMany));
    }
}
