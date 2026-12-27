use sandbox::report::*;

fn shown(name: &str) -> String {
    Shown(name).to_string()
}

#[test]
fn an_ordinary_name_is_printed_as_it_is() {
    for name in ["", "sandbox-probe", "/bin/ls", "/home/alice/a_b+c~1.2/prog"] {
        assert_eq!(shown(name), name);
    }
}

#[test]
fn what_could_pass_for_other_output_is_escaped() {
    assert_eq!(shown("/login: "), "/login\\x3a\\x20");
    assert_eq!(shown("/a\r\nb\x1b[2J"), "/a\\x0d\\x0ab\\x1b[2J");
    assert_eq!(shown("/\u{e9}\u{9b}\x7f"), "/\\xc3\\xa9\\xc2\\x9b\\x7f");
    // a name that spells an escape does not look like one
    assert_eq!(shown("/\\x20"), "/\\x5cx20");
}

#[test]
fn a_long_name_is_cut_and_says_so() {
    let exact = "/".repeat(NAME_SHOWN);
    assert_eq!(shown(&exact), exact);
    assert_eq!(shown(&format!("{exact}x")), format!("{exact}..."));
    // padding costs more room than it would take on the screen, and an escape is not cut in half
    let padded = format!("/{}login: ", " ".repeat(4000));
    assert_eq!(shown(&padded), format!("/{}...", "\\x20".repeat(15)));
}

#[test]
fn whatever_the_name_it_is_one_short_printable_word() {
    for c in (0..=0x2ff).filter_map(char::from_u32) {
        for n in [1, 7, 63, 64, 65, 5000] {
            let s = shown(&c.to_string().repeat(n));
            assert!(s.len() <= NAME_SHOWN + 3, "{c:?} {n}");
            assert!(s.bytes().all(|b| b.is_ascii_graphic() && b != b':'), "{s}");
        }
    }
}

#[test]
fn a_job_gets_a_burst_and_then_one_line_at_a_time() {
    let r = Reports::new();
    for start in [0, 1_000_000] {
        for i in 0..REPORTS_AT_ONCE {
            assert!(r.admit(start).is_some(), "line {i} at {start}");
        }
        assert_eq!(r.admit(start), None);
        assert_eq!(r.admit(start + REPORT_EVERY_MS - 1), None);
        // the next line says how many are missing, once
        assert_eq!(r.admit(start + REPORT_EVERY_MS), Some(2));
        assert_eq!(r.admit(start + REPORT_EVERY_MS), None);
        assert_eq!(r.admit(start + 2 * REPORT_EVERY_MS), Some(1));
        assert_eq!(r.admit(start + 4 * REPORT_EVERY_MS), Some(0));
    }
}

#[test]
fn the_end_of_time_is_no_overflow() {
    let r = Reports::new();
    for _ in 0..100 {
        r.admit(u64::MAX);
    }
}

#[test]
fn jobs_do_not_take_each_others_lines() {
    let (a, b) = (Reports::new(), Reports::new());
    while a.admit(0).is_some() {}
    assert_eq!(b.admit(0), Some(0));
}

#[test]
fn processes_of_a_job_on_several_cpus_share_one_burst() {
    let r = Reports::new();
    let printed: u64 = std::thread::scope(|s| {
        let hs: Vec<_> = (0..8)
            .map(|_| s.spawn(|| (0..100).filter(|_| r.admit(5).is_some()).count() as u64))
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).sum()
    });
    assert_eq!(printed, REPORTS_AT_ONCE);
}
