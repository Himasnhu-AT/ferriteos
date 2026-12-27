use deskui::TermBuf;

fn shown(t: &TermBuf) -> Vec<&str> {
    t.lines.iter().map(|l| l.0.as_str()).collect()
}

#[test]
fn lines_prompt_and_partial_line() {
    let mut t = TermBuf::new();
    t.feed(b"hello\nworld\n$ ls", 80);
    assert_eq!(shown(&t), ["hello", "world"]);
    assert_eq!(t.prompt, "$ ls");
    assert!(t.input.is_empty());
    t.feed(b"\nfile\n$ ", 80);
    assert_eq!(shown(&t), ["hello", "world", "$ ls", "file"]);
    assert_eq!(t.prompt, "$ ");
}

#[test]
fn the_shells_erase_sequence_removes_the_character() {
    let mut t = TermBuf::new();
    t.feed(b"$ abx\x08 \x08c", 80);
    assert_eq!(t.prompt, "$ abc");
    // erasing everything typed leaves the prompt with the caret right behind it
    t.feed(b"\x08 \x08\x08 \x08\x08 \x08", 80);
    assert_eq!(t.prompt, "$ ");
}

#[test]
fn carriage_return_overwrites_and_control_bytes_are_ignored() {
    let mut t = TermBuf::new();
    t.feed(b"abcdef\rXY\x07\x01\x1b\n", 80);
    assert_eq!(shown(&t), ["XYcdef"]);
    // tabs as the terminal behind it counts them (libs/tty), so that erasing one takes away all of it
    t.feed(b"a\tb\n", 80);
    assert_eq!(shown(&t)[1], "a       b");
}

#[test]
fn long_lines_wrap_at_the_width() {
    let mut t = TermBuf::new();
    t.feed(b"abcdefghij\n", 4);
    assert_eq!(shown(&t), ["abcd", "efgh", "ij"]);
}

#[test]
fn utf8_split_across_reads_and_invalid_bytes() {
    let mut t = TermBuf::new();
    let s = "\u{65e5}\u{672c}".as_bytes();
    t.feed(&s[..2], 80);
    assert_eq!(t.prompt, "");
    t.feed(&s[2..4], 80);
    assert_eq!(t.prompt, "\u{65e5}");
    t.feed(&s[4..], 80);
    assert_eq!(t.prompt, "\u{65e5}\u{672c}");
    t.feed(b"\xff\n", 80);
    assert_eq!(shown(&t), ["\u{65e5}\u{672c}\u{fffd}"]);
}

#[test]
fn scrollback_is_bounded_and_zero_width_terminates() {
    let mut t = TermBuf::new();
    for _ in 0..deskui::term::MAX_LINES + 10 {
        t.feed(b"x\n", 80);
    }
    assert_eq!(t.lines.len(), deskui::term::MAX_LINES);
    let mut z = TermBuf::new();
    z.feed(b"abc\n", 0);
    assert_eq!(shown(&z), ["a", "b", "c"]);
    z.reset();
    assert!(z.lines.is_empty() && z.prompt.is_empty());
}
