//! URL and HTTP response-head parsing: every rule has its own case.
use net::http::{
    Body, BodyError, FieldError, Head, HeadError, Host, MAX_HEAD, ReqBody, Request, Scheme, Url,
    UrlError, parse_field, valid_method,
};

#[test]
fn urls_that_are_accepted() {
    let u = Url::parse("http://example.com/index.html?a=b").unwrap();
    assert_eq!(u.host, Host::Name("example.com"));
    assert_eq!((u.port, u.path), (80, "/index.html?a=b"));
    let u = Url::parse("HTTP://10.0.2.2:8080/x").unwrap();
    assert_eq!(u.host, Host::Addr([10, 0, 2, 2]));
    assert_eq!((u.port, u.path, u.host_text), (8080, "/x", "10.0.2.2"));
    assert_eq!(
        Url::parse("http://a-b.c9/").unwrap().host,
        Host::Name("a-b.c9")
    );
    assert_eq!(Url::parse("http://host").unwrap().path, "/");
    assert_eq!(Url::parse("http://host:65535").unwrap().port, 65535);
    // https: scheme recorded, default port 443, the port is only written to Host when not default
    let u = Url::parse("HTTPS://example.com/x").unwrap();
    assert_eq!((u.scheme, u.port), (Scheme::Https, 443));
    assert_eq!(Url::parse("http://h").unwrap().scheme, Scheme::Http);
    assert_eq!(Url::parse("https://h:80").unwrap().port, 80);
    let mut b = [0u8; 256];
    let n = u.request("t", &mut b).unwrap();
    assert!(
        std::str::from_utf8(&b[..n])
            .unwrap()
            .contains("Host: example.com\r\n")
    );
    let n = Url::parse("https://h:80/")
        .unwrap()
        .request("t", &mut b)
        .unwrap();
    assert!(
        std::str::from_utf8(&b[..n])
            .unwrap()
            .contains("Host: h:80\r\n")
    );
    let n = Url::parse("http://h:443/")
        .unwrap()
        .request("t", &mut b)
        .unwrap();
    assert!(
        std::str::from_utf8(&b[..n])
            .unwrap()
            .contains("Host: h:443\r\n")
    );
    // the fragment never reaches the server
    assert_eq!(Url::parse("http://h/p#frag").unwrap().path, "/p");
    assert_eq!(Url::parse("http://h?q=1").unwrap().path, "?q=1");
    let mut b = [0u8; 256];
    let n = Url::parse("http://h?q=1")
        .unwrap()
        .request("t", &mut b)
        .unwrap();
    assert!(b[..n].starts_with(b"GET /?q=1 HTTP/1.0\r\n"));
}

#[test]
fn urls_that_are_refused_each_with_its_own_error() {
    for (u, e) in [
        ("", UrlError::Empty),
        ("ftp://h/", UrlError::Scheme),
        ("h/x", UrlError::Scheme),
        ("httpx://h", UrlError::Scheme),
        ("https:/h/", UrlError::Scheme),
        ("https://", UrlError::BadHost),
        ("https://u:p@h/", UrlError::UserInfo),
        ("https://h:0/", UrlError::BadPort),
        ("http://h/a b", UrlError::BadChar),
        ("http://h/a\r\nHost: evil", UrlError::BadChar),
        ("http://h/\u{e9}", UrlError::BadChar),
        ("http://h/\x01", UrlError::BadChar),
        ("http://", UrlError::BadHost),
        ("http:///x", UrlError::BadHost),
        ("http://-a.b/", UrlError::BadHost),
        ("http://a-.b/", UrlError::BadHost),
        ("http://a..b/", UrlError::BadHost),
        ("http://a_b/", UrlError::BadHost),
        ("http://1.2.3/", UrlError::BadHost),
        ("http://1.2.3.4.5/", UrlError::BadHost),
        ("http://256.1.1.1/", UrlError::BadHost),
        ("http://01.2.3.4/", UrlError::BadHost),
        ("http://a.123/", UrlError::BadHost),
        ("http://u:p@h/", UrlError::UserInfo),
        ("http://h:/", UrlError::BadPort),
        ("http://h:0/", UrlError::BadPort),
        ("http://h:65536/", UrlError::BadPort),
        ("http://h:8x/", UrlError::BadPort),
        ("http://h:123456/", UrlError::BadPort),
    ] {
        assert_eq!(Url::parse(u), Err(e), "{u:?}");
    }
    let long = format!("http://h/{}", "a".repeat(1100));
    assert_eq!(Url::parse(&long), Err(UrlError::TooLong));
    let label = format!("http://{}.com/", "a".repeat(64));
    assert_eq!(Url::parse(&label), Err(UrlError::BadHost));
}

#[test]
fn request_is_exact_and_bounded() {
    let u = Url::parse("http://example.com:81/a?b=c").unwrap();
    let mut b = [0u8; 512];
    let n = u.request("ferrite-wget", &mut b).unwrap();
    assert_eq!(
        &b[..n],
        &b"GET /a?b=c HTTP/1.0\r\nHost: example.com:81\r\nUser-Agent: ferrite-wget\r\nAccept: */*\r\nConnection: close\r\n\r\n"[..]
    );
    let u = Url::parse("http://10.0.2.2/").unwrap();
    let n = u.request("x", &mut b).unwrap();
    assert!(
        std::str::from_utf8(&b[..n])
            .unwrap()
            .contains("Host: 10.0.2.2\r\n")
    );
    // too small a buffer is reported, never truncated silently
    for cap in 0..n {
        assert_eq!(u.request("x", &mut b[..cap]), None, "cap {cap}");
    }
}

#[test]
fn a_request_with_a_method_headers_and_a_body_is_exact() {
    let url = Url::parse("https://example.com?x").unwrap();
    let mut b = [0u8; 512];
    let mut write = |method, headers: &[(&str, &str)], body| {
        let r = Request {
            method,
            url: &url,
            agent: "a",
            headers,
            body,
        };
        let n = r.write(&mut b).unwrap();
        for cap in 0..n {
            assert_eq!(r.write(&mut b[..cap]), None, "cap {cap}");
        }
        let n = r.write(&mut b).unwrap();
        String::from_utf8(b[..n].to_vec()).unwrap()
    };
    let form = ReqBody {
        len: 1234567890123,
        content_type: Some("text/x"),
    };
    assert_eq!(
        write("PUT", &[("X-A", "1"), ("x-a", "2")], Some(form)),
        "PUT /?x HTTP/1.0\r\nHost: example.com\r\nUser-Agent: a\r\nAccept: */*\r\nContent-Type: text/x\r\n\
         Content-Length: 1234567890123\r\nX-A: 1\r\nx-a: 2\r\nConnection: close\r\n\r\n"
    );
    // the caller's headers take the place of ours, and an empty one removes ours
    let mine = [
        ("host", "other"),
        ("USER-AGENT", "b"),
        ("accept", ""),
        ("content-type", "c/d"),
    ];
    assert_eq!(
        write("POST", &mine, Some(ReqBody { len: 0, ..form })),
        "POST /?x HTTP/1.0\r\nContent-Length: 0\r\nhost: other\r\nUSER-AGENT: b\r\ncontent-type: c/d\r\n\
         Connection: close\r\n\r\n"
    );
}

#[test]
fn request_headers_and_methods_are_checked() {
    assert_eq!(parse_field("X-Y:  a: b \t"), Ok(("X-Y", "a: b")));
    assert_eq!(parse_field("X:"), Ok(("X", "")));
    assert_eq!(parse_field("X: a\tb"), Ok(("X", "a\tb")));
    assert_eq!(parse_field("X: \u{fc}"), Ok(("X", "\u{fc}")));
    for (s, e) in [
        ("", FieldError::NoColon),
        ("X", FieldError::NoColon),
        (": a", FieldError::BadName),
        ("X : a", FieldError::BadName),
        ("X\r\nY: a", FieldError::BadName),
        ("X: a\r\nY: b", FieldError::BadValue),
        ("X: a\n", FieldError::BadValue),
        ("X: a\0", FieldError::BadValue),
        ("content-LENGTH: 5", FieldError::Framing),
        ("Transfer-Encoding: chunked", FieldError::Framing),
        ("Connection: keep-alive", FieldError::Framing),
    ] {
        assert_eq!(parse_field(s), Err(e), "{s:?}");
    }
    for m in ["GET", "POST", "PROPFIND", "x-y"] {
        assert!(valid_method(m), "{m}");
    }
    let long = "A".repeat(33);
    for m in ["", "GET /", "A\r\nB", "CONNECT", &long] {
        assert!(!valid_method(m), "{m}");
    }
}

#[test]
fn some_answers_have_no_body_whatever_they_announce() {
    let of = |method, s: &str| Body::answering(method, &head(s).unwrap().unwrap());
    let ok = "HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\n";
    assert_eq!(of("GET", ok).feed(0), Ok(false));
    for (method, s) in [
        ("HEAD", ok),
        ("HEAD", "HTTP/1.0 200 OK\r\n\r\n"),
        ("POST", "HTTP/1.0 204 No Content\r\n\r\n"),
        (
            "GET",
            "HTTP/1.0 304 Not Modified\r\nContent-Length: 5\r\n\r\n",
        ),
    ] {
        assert_eq!(of(method, s).feed(0), Ok(true), "{method} {s}");
        assert_eq!(of(method, s).feed(1), Err(BodyError::TooMuch));
        assert_eq!(of(method, s).finish(), Ok(()));
    }
}

fn head(s: &str) -> Result<Option<Head>, HeadError> {
    Head::parse(s.as_bytes())
}

#[test]
fn response_heads() {
    let h = head("HTTP/1.1 200 OK\r\nContent-Length: 12\r\nX: y\r\n\r\nbody")
        .unwrap()
        .unwrap();
    assert_eq!((h.status, h.content_length, h.len), (200, Some(12), 45));
    let h = head("HTTP/1.0 404 \r\n\r\n").unwrap().unwrap();
    assert_eq!((h.status, h.content_length), (404, None));
    let h = head("HTTP/1.0 204\r\n\r\n").unwrap().unwrap();
    assert_eq!(h.status, 204);
    let text = "HTTP/1.0 302 Found\r\nlocation:   http://x/y  \r\n\r\n";
    let h = head(text).unwrap().unwrap();
    let (a, b) = h.location.unwrap();
    assert_eq!(&text[a..b], "http://x/y");
    // header names are case-insensitive
    let h = head("HTTP/1.1 200 OK\r\nCONTENT-length:5\r\n\r\n")
        .unwrap()
        .unwrap();
    assert_eq!(h.content_length, Some(5));
    // identity transfer encoding is fine
    assert!(
        head("HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\n\r\n")
            .unwrap()
            .is_some()
    );
}

#[test]
fn incomplete_heads_ask_for_more_at_every_cut() {
    let full = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n";
    for n in 0..full.len() {
        assert_eq!(Head::parse(&full.as_bytes()[..n]), Ok(None), "cut at {n}");
    }
    assert!(Head::parse(full.as_bytes()).unwrap().is_some());
}

#[test]
fn malformed_heads_each_have_an_error() {
    for (h, e) in [
        ("HTTP/2 200 OK\r\n\r\n", HeadError::BadStatusLine),
        ("HTTP/1.1 20 OK\r\n\r\n", HeadError::BadStatusLine),
        ("HTTP/1.1 2000 OK\r\n\r\n", HeadError::BadStatusLine),
        ("HTTP/1.1 099 x\r\n\r\n", HeadError::BadStatusLine),
        ("HTTP/1.1 600 x\r\n\r\n", HeadError::BadStatusLine),
        ("HTTP/1.1 2x0 x\r\n\r\n", HeadError::BadStatusLine),
        ("HTTP/1.1 200\x01\r\n\r\n", HeadError::BadStatusLine),
        ("HTTP/1.1 200 O\x01K\r\n\r\n", HeadError::BadStatusLine),
        ("http/1.1 200 OK\r\n\r\n", HeadError::BadStatusLine),
        ("\r\n\r\n", HeadError::BadStatusLine),
        ("HTTP/1.1 200 OK\nA: b\n\n", HeadError::BadHeader),
        ("HTTP/1.1 200 OK\r\nno colon\r\n\r\n", HeadError::BadHeader),
        ("HTTP/1.1 200 OK\r\n: empty\r\n\r\n", HeadError::BadHeader),
        (
            "HTTP/1.1 200 OK\r\nBad Name: x\r\n\r\n",
            HeadError::BadHeader,
        ),
        ("HTTP/1.1 200 OK\r\nA: b\x00c\r\n\r\n", HeadError::BadHeader),
        (
            "HTTP/1.1 200 OK\r\nA: b\nc: d\r\n\r\n",
            HeadError::BadHeader,
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            HeadError::BadContentLength,
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 1x\r\n\r\n",
            HeadError::BadContentLength,
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Length:\r\n\r\n",
            HeadError::BadContentLength,
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999\r\n\r\n",
            HeadError::BadContentLength,
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            HeadError::BadContentLength,
        ),
        (
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            HeadError::UnsupportedEncoding,
        ),
    ] {
        assert_eq!(Head::parse(h.as_bytes()), Err(e), "{h:?}");
    }
    // the same length twice is harmless
    assert!(
        head("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n")
            .unwrap()
            .is_some()
    );
    // a head that never ends is cut off at a limit
    let mut big = b"HTTP/1.1 200 OK\r\n".to_vec();
    while big.len() < MAX_HEAD {
        big.extend_from_slice(b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
    }
    assert_eq!(Head::parse(&big), Err(HeadError::TooLarge));
}

#[test]
fn body_accounting() {
    let h = head("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n")
        .unwrap()
        .unwrap();
    let mut b = Body::new(&h);
    assert_eq!(b.feed(4), Ok(false));
    assert_eq!(b.finish(), Err(BodyError::Truncated));
    assert_eq!(b.feed(6), Ok(true));
    assert_eq!(b.finish(), Ok(()));
    assert_eq!(b.feed(1), Err(BodyError::TooMuch));
    assert_eq!(b.received, 10);
    // without a length the body runs to the end of the connection
    let h = head("HTTP/1.0 200 OK\r\n\r\n").unwrap().unwrap();
    let mut b = Body::new(&h);
    assert_eq!(b.feed(100_000), Ok(false));
    assert_eq!(b.finish(), Ok(()));
}

#[test]
fn random_bytes_never_panic() {
    let mut x = 0x1234_5678_9abc_def1u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let seeds: Vec<Vec<u8>> = vec![
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nLocation: /x\r\n\r\nhello".to_vec(),
        b"HTTP/1.0 301 Moved\r\nLocation: http://a/b\r\n\r\n".to_vec(),
    ];
    for _ in 0..20_000 {
        let mut b = seeds[(next() % 2) as usize].clone();
        for _ in 0..1 + next() % 4 {
            let i = (next() % b.len() as u64) as usize;
            match next() % 3 {
                0 => b[i] = next() as u8,
                1 => b.truncate(i),
                _ => b.insert(i, next() as u8),
            }
            if b.is_empty() {
                b.push(b'H');
            }
        }
        if let Ok(Some(h)) = Head::parse(&b) {
            assert!(h.len <= b.len());
            if let Some((a, e)) = h.location {
                assert!(a <= e && e <= b.len());
            }
        }
        let s = String::from_utf8_lossy(&b).into_owned();
        let _ = Url::parse(&s);
    }
}
