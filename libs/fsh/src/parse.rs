//! Shell tokenizer and parser: quoting, pipes, redirections, && || ; and comments, and in strict mode
//! command substitution and `${NAME}`.
use alloc::{format, string::String, vec::Vec};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegKind {
    Plain,
    Single,
    Double,
    /// `${NAME}` (strict mode only): the text is the name.
    Param,
    /// `$(...)` (strict mode only): the text is what stands between the parentheses.
    Subst,
}

#[derive(Clone, Debug)]
pub struct Seg {
    pub kind: SegKind,
    pub text: String,
    /// The commands of a `$(...)`; empty for the other kinds.
    pub commands: Vec<Item>,
}

impl Seg {
    fn new(kind: SegKind, text: String) -> Seg {
        Seg {
            kind,
            text,
            commands: Vec::new(),
        }
    }
}

/// How deep `$(...)` can be nested.
pub const SUBST_DEPTH_MAX: usize = 8;

#[derive(Clone, Debug, Default)]
pub struct Word(pub Vec<Seg>);

impl Word {
    /// The word's text if it is a single unquoted literal (used for NAME=value detection).
    pub fn plain_text(&self) -> Option<&str> {
        match self.0.first() {
            Some(Seg {
                kind: SegKind::Plain,
                text,
                ..
            }) => Some(text),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Redir {
    In,
    Out,
    Append,
    ErrOut,
    ErrAppend,
    ErrToOut,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conn {
    Semi,
    And,
    Or,
    /// `&` (strict mode only): the item runs in the background and the next one starts at once.
    Bg,
}

#[derive(Clone, Debug)]
enum Tok {
    Word(Word),
    Pipe,
    And,
    Or,
    Semi,
    Bg,
    Redir(Redir),
}

#[derive(Clone, Debug, Default)]
pub struct SimpleCmd {
    pub words: Vec<Word>,
    pub redirs: Vec<(Redir, Option<Word>)>,
}

#[derive(Clone, Debug, Default)]
pub struct Pipeline {
    pub cmds: Vec<SimpleCmd>,
}

#[derive(Clone, Debug)]
pub struct Item {
    pub pipe: Pipeline,
    /// Connector to the NEXT item.
    pub conn: Conn,
}

fn push_seg(word: &mut Word, kind: SegKind, text: &mut String) {
    if !text.is_empty() || kind != SegKind::Plain {
        word.0.push(Seg::new(kind, core::mem::take(text)));
    }
}

const UNTERMINATED_QUOTE: &str = "unexpected EOF while looking for matching quote";

/// Finds the end of a `$(...)` whose content starts at `i`: the index of the `)` that closes it. A `)`
/// that is quoted, escaped, in a comment or part of a substitution inside this one does not.
fn subst_end(chars: &[char], mut i: usize, depth: usize) -> Result<usize, String> {
    const UNTERMINATED: &str = "unexpected EOF while looking for matching ')'";
    if depth > SUBST_DEPTH_MAX {
        return Err(format!("$(...) is nested more than {SUBST_DEPTH_MAX} deep"));
    }
    let mut in_double = false;
    let mut word_start = true;
    loop {
        let c = *chars.get(i).ok_or(if in_double {
            UNTERMINATED_QUOTE
        } else {
            UNTERMINATED
        })?;
        i += 1;
        let at_start = core::mem::replace(&mut word_start, false);
        match c {
            '\\' => i += 1,
            '"' => in_double = !in_double,
            '$' if chars.get(i) == Some(&'(') => i = subst_end(chars, i + 1, depth + 1)? + 1,
            _ if in_double => {}
            '\'' => {
                let len = chars[i..].iter().position(|&c| c == '\'');
                i += len.ok_or(UNTERMINATED_QUOTE)? + 1;
            }
            '#' if at_start => {
                let len = chars[i..].iter().position(|&c| c == '\n');
                i += len.ok_or(UNTERMINATED)?;
            }
            '(' => return Err("'(' is not supported (quote it to use it literally)".into()),
            ')' => return Ok(i - 1),
            ' ' | '\t' | '\r' | '\n' | ';' | '|' | '&' | '<' | '>' => word_start = true,
            _ => {}
        }
    }
}

/// The `$(...)` or `${NAME}` that starts at `i` (strict mode), and the index after it.
fn expansion(chars: &[char], i: usize, depth: usize) -> Result<(Seg, usize), String> {
    let from = i + 2;
    if chars[i + 1] == '{' {
        let len = chars[from..].iter().position(|&c| c == '}');
        let end = from + len.ok_or("unexpected EOF while looking for matching '}'")?;
        let name: String = chars[from..end].iter().collect();
        let first = name.chars().next().unwrap_or('0');
        let valid =
            !first.is_ascii_digit() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid {
            return Err(format!(
                "${{{name}}}: only ${{NAME}} is supported between braces"
            ));
        }
        return Ok((Seg::new(SegKind::Param, name), end + 1));
    }
    if chars.get(from) == Some(&'(') {
        return Err("arithmetic with $((...)) is not supported".into());
    }
    let end = subst_end(chars, from, depth + 1)?;
    let text: String = chars[from..end].iter().collect();
    let commands = parse_mode(&text, true, depth + 1)?;
    let seg = Seg {
        kind: SegKind::Subst,
        text,
        commands,
    };
    Ok((seg, end + 1))
}

/// Copies a balanced $( ... ) or $(( ... )) or \${ ... } construct starting at chars[i] == '$'.
fn take_group(chars: &[char], mut i: usize, out: &mut String) -> Result<usize, String> {
    let (open, close) = if chars.get(i + 1) == Some(&'{') {
        ('{', '}')
    } else {
        ('(', ')')
    };
    out.push('$');
    i += 1;
    let mut depth = 0;
    while i < chars.len() {
        let c = chars[i];
        out.push(c);
        i += 1;
        if c == open {
            depth += 1;
        } else if c == close {
            depth -= 1;
            if depth == 0 {
                return Ok(i);
            }
        }
    }
    Err("unexpected EOF while looking for matching ')'".into())
}

/// strict: constructs a host cannot honour are errors instead of being approximated (a lone `&`
/// becomes `;` and `>&2` becomes plain stdout in the lenient mode).
/// `depth` counts the `$(...)` around `src`.
fn tokenize(src: &str, strict: bool, depth: usize) -> Result<Vec<Tok>, String> {
    let chars: Vec<char> = src.chars().collect();
    let mut toks = Vec::new();
    let mut word = Word::default();
    let mut text = String::new();
    let mut in_word = false;
    let mut i = 0;
    macro_rules! flush {
        () => {
            push_seg(&mut word, SegKind::Plain, &mut text);
            if in_word {
                toks.push(Tok::Word(core::mem::take(&mut word)));
                #[allow(unused_assignments)]
                {
                    in_word = false;
                }
            }
        };
    }
    while i < chars.len() {
        let c = chars[i];
        match c {
            ' ' | '\t' | '\r' => {
                flush!();
                i += 1;
            }
            '\n' => {
                flush!();
                toks.push(Tok::Semi);
                i += 1;
            }
            '#' if !in_word => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '\'' => {
                in_word = true;
                push_seg(&mut word, SegKind::Plain, &mut text);
                i += 1;
                let mut lit = String::new();
                while i < chars.len() && chars[i] != '\'' {
                    lit.push(chars[i]);
                    i += 1;
                }
                if i >= chars.len() {
                    return Err(UNTERMINATED_QUOTE.into());
                }
                i += 1;
                word.0.push(Seg::new(SegKind::Single, lit));
            }
            '"' => {
                in_word = true;
                push_seg(&mut word, SegKind::Plain, &mut text);
                i += 1;
                let mut lit = String::new();
                loop {
                    let Some(&d) = chars.get(i) else {
                        return Err(UNTERMINATED_QUOTE.into());
                    };
                    match d {
                        '"' => {
                            i += 1;
                            break;
                        }
                        '\\' if matches!(chars.get(i + 1), Some('"' | '\\' | '$')) => {
                            if chars[i + 1] == '$' && strict {
                                // a literal '$' becomes its own single-quoted segment, so a later
                                // expander never has to tell `\$` from an escaped backslash plus `$`
                                word.0
                                    .push(Seg::new(SegKind::Double, core::mem::take(&mut lit)));
                                word.0.push(Seg::new(SegKind::Single, "$".into()));
                                i += 2;
                                continue;
                            }
                            // keep the escape for '$' so the expander treats it literally
                            if chars[i + 1] == '$' {
                                lit.push('\\');
                            }
                            lit.push(chars[i + 1]);
                            i += 2;
                        }
                        '$' if matches!(chars.get(i + 1), Some('(' | '{')) => {
                            if strict {
                                word.0
                                    .push(Seg::new(SegKind::Double, core::mem::take(&mut lit)));
                                let (seg, next) = expansion(&chars, i, depth)?;
                                word.0.push(seg);
                                i = next;
                                continue;
                            }
                            i = take_group(&chars, i, &mut lit)?
                        }
                        _ => {
                            lit.push(d);
                            i += 1;
                        }
                    }
                }
                word.0.push(Seg::new(SegKind::Double, lit));
            }
            '\\' => {
                in_word = true;
                push_seg(&mut word, SegKind::Plain, &mut text);
                match chars.get(i + 1) {
                    Some('\n') => {}
                    Some(&n) => {
                        let mut s = String::new();
                        s.push(n);
                        word.0.push(Seg::new(SegKind::Single, s));
                    }
                    None => {}
                }
                i += 2;
            }
            '$' if matches!(chars.get(i + 1), Some('(' | '{')) => {
                in_word = true;
                if strict {
                    push_seg(&mut word, SegKind::Plain, &mut text);
                    let (seg, next) = expansion(&chars, i, depth)?;
                    word.0.push(seg);
                    i = next;
                    continue;
                }
                i = take_group(&chars, i, &mut text)?;
            }
            '|' => {
                flush!();
                if chars.get(i + 1) == Some(&'|') {
                    toks.push(Tok::Or);
                    i += 2;
                } else {
                    toks.push(Tok::Pipe);
                    i += 1;
                }
            }
            '&' => {
                if chars.get(i + 1) == Some(&'&') {
                    flush!();
                    toks.push(Tok::And);
                    i += 2;
                } else if strict {
                    flush!();
                    toks.push(Tok::Bg);
                    i += 1;
                } else if in_word && text.is_empty() && word.0.is_empty() {
                    i += 1;
                } else {
                    flush!();
                    toks.push(Tok::Semi); // background jobs run in the foreground for now
                    i += 1;
                }
            }
            ';' => {
                flush!();
                toks.push(Tok::Semi);
                i += 1;
            }
            '<' => {
                flush!();
                toks.push(Tok::Redir(Redir::In));
                i += 1;
            }
            '>' => {
                // "2>" / "2>>" / "2>&1": the pending word is exactly "2"
                let is_err = in_word && word.0.is_empty() && text == "2";
                if is_err {
                    text.clear();
                    in_word = false;
                } else {
                    flush!();
                }
                let append = chars.get(i + 1) == Some(&'>');
                i += if append { 2 } else { 1 };
                if is_err && chars.get(i) == Some(&'&') && chars.get(i + 1) == Some(&'1') {
                    i += 2;
                    toks.push(Tok::Redir(Redir::ErrToOut));
                } else if chars.get(i) == Some(&'&') && chars.get(i + 1) == Some(&'2') {
                    if strict {
                        return Err("'>&2' is not supported".into());
                    }
                    i += 2; // 1>&2 / >&2: treated as plain stdout
                } else {
                    toks.push(Tok::Redir(match (is_err, append) {
                        (true, true) => Redir::ErrAppend,
                        (true, false) => Redir::ErrOut,
                        (false, true) => Redir::Append,
                        (false, false) => Redir::Out,
                    }));
                }
            }
            _ => {
                in_word = true;
                text.push(c);
                i += 1;
            }
        }
    }
    flush!();
    Ok(toks)
}

pub fn parse(src: &str) -> Result<Vec<Item>, String> {
    parse_mode(src, false, 0)
}

/// Like [parse], but rejects `>&2`, which the lenient parser approximates, and takes `$(...)` and
/// `${NAME}` apart, which it leaves in the text.
pub fn parse_strict(src: &str) -> Result<Vec<Item>, String> {
    parse_mode(src, true, 0)
}

fn parse_mode(src: &str, strict: bool, depth: usize) -> Result<Vec<Item>, String> {
    let toks = tokenize(src, strict, depth)?;
    let mut items: Vec<Item> = Vec::new();
    let mut pipe = Pipeline::default();
    let mut cmd = SimpleCmd::default();
    let mut pending_redir: Option<Redir> = None;
    let finish = |items: &mut Vec<Item>,
                  pipe: &mut Pipeline,
                  cmd: &mut SimpleCmd,
                  conn: Conn|
     -> Result<(), String> {
        if cmd.words.is_empty() && cmd.redirs.is_empty() {
            if pipe.cmds.is_empty() {
                // empty statement (";;" or leading ";"): only valid after ';'
                return if conn == Conn::Semi {
                    Ok(())
                } else {
                    Err("syntax error near unexpected token".into())
                };
            }
            return Err("syntax error: expected command after '|'".into());
        }
        pipe.cmds.push(core::mem::take(cmd));
        items.push(Item {
            pipe: core::mem::take(pipe),
            conn,
        });
        Ok(())
    };
    for t in toks {
        if let Some(r) = pending_redir {
            match t {
                Tok::Word(w) => {
                    cmd.redirs.push((r, Some(w)));
                    pending_redir = None;
                    continue;
                }
                _ => return Err("syntax error: missing redirection target".into()),
            }
        }
        match t {
            Tok::Word(w) => cmd.words.push(w),
            Tok::Redir(Redir::ErrToOut) => cmd.redirs.push((Redir::ErrToOut, None)),
            Tok::Redir(r) => pending_redir = Some(r),
            Tok::Pipe => {
                if cmd.words.is_empty() && cmd.redirs.is_empty() {
                    return Err("syntax error near unexpected token '|'".into());
                }
                pipe.cmds.push(core::mem::take(&mut cmd));
            }
            Tok::Semi => finish(&mut items, &mut pipe, &mut cmd, Conn::Semi)?,
            Tok::And => finish(&mut items, &mut pipe, &mut cmd, Conn::And)?,
            Tok::Or => finish(&mut items, &mut pipe, &mut cmd, Conn::Or)?,
            Tok::Bg => finish(&mut items, &mut pipe, &mut cmd, Conn::Bg)?,
        }
    }
    if pending_redir.is_some() {
        return Err("syntax error: missing redirection target".into());
    }
    if !cmd.words.is_empty() || !cmd.redirs.is_empty() || !pipe.cmds.is_empty() {
        finish(&mut items, &mut pipe, &mut cmd, Conn::Semi)?;
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(src: &str) -> Vec<Vec<(SegKind, String)>> {
        let items = parse(src).unwrap();
        items[0].pipe.cmds[0]
            .words
            .iter()
            .map(|w| w.0.iter().map(|s| (s.kind, s.text.clone())).collect())
            .collect()
    }

    #[test]
    fn quoting() {
        let w = words("echo 'a b' \"c d\" e\\ f");
        assert_eq!(w.len(), 4);
        assert_eq!(w[1][0], (SegKind::Single, "a b".into()));
        assert_eq!(w[2][0], (SegKind::Double, "c d".into()));
        assert_eq!(w[3].len(), 3);
        assert!(parse("echo 'oops").is_err());
    }

    #[test]
    fn operators() {
        let items = parse("a | b && c || d ; e").unwrap();
        assert_eq!(items.len(), 4);
        assert_eq!(items[0].pipe.cmds.len(), 2);
        assert_eq!(items[0].conn, Conn::And);
        assert_eq!(items[1].conn, Conn::Or);
        assert_eq!(items[2].conn, Conn::Semi);
        assert!(parse("a |").is_err());
        assert!(parse("| a").is_err());
        assert!(parse("a >").is_err());
    }

    #[test]
    fn redirects_and_comments() {
        let items = parse("cat < in > out 2>> err # comment").unwrap();
        let c = &items[0].pipe.cmds[0];
        assert_eq!(c.words.len(), 1);
        assert_eq!(
            c.redirs.iter().map(|r| r.0).collect::<Vec<_>>(),
            [Redir::In, Redir::Out, Redir::ErrAppend]
        );
        let c = &parse("ls nofile 2>&1 | wc").unwrap()[0].pipe.cmds[0].clone();
        assert_eq!(c.redirs[0].0, Redir::ErrToOut);
    }

    #[test]
    fn strict_rejects_approximations() {
        assert!(parse_strict("a >&2").is_err());
        // a lone `&` is a background job in strict mode (and a plain `;` in the lenient one)
        let bg = parse_strict("sleep 1 & echo x").unwrap();
        assert_eq!(bg.len(), 2);
        assert_eq!(bg[0].conn, Conn::Bg);
        assert_eq!(bg[1].conn, Conn::Semi);
        assert_eq!(parse_strict("a | b &").unwrap()[0].conn, Conn::Bg);
        assert_eq!(parse("a & b").unwrap()[0].conn, Conn::Semi);
        for src in ["&", "a & &", "a && & b", "| &", "a > &"] {
            assert!(parse_strict(src).is_err(), "{src}");
        }
        // everything else is unchanged
        assert!(parse_strict("a && b || c; d | e > f 2> g").is_ok());
        assert!(parse_strict("echo $? '$(x)' \"a&b\"").is_ok());
        assert_eq!(
            parse_strict("a | b").unwrap().len(),
            parse("a | b").unwrap().len()
        );
        // an escaped dollar sign is a segment of its own; an escaped backslash before $? is not an escape
        let w = &parse_strict("echo \"a\\$b\\\\$?\"").unwrap()[0].pipe.cmds[0].words[1];
        let segs: Vec<(SegKind, &str)> = w.0.iter().map(|s| (s.kind, s.text.as_str())).collect();
        assert_eq!(
            segs,
            [
                (SegKind::Double, "a"),
                (SegKind::Single, "$"),
                (SegKind::Double, "b\\$?")
            ]
        );
    }

    #[test]
    fn substitution_is_one_word() {
        let w = words("echo $(echo a b) \"x $(echo c d) y\"");
        assert_eq!(w.len(), 3);
        assert_eq!(w[1][0].1, "$(echo a b)");
    }

    /// The segments of the second word of `src`, as (kind, text).
    fn segs(src: &str) -> Vec<(SegKind, String)> {
        let items = parse_strict(src).unwrap_or_else(|e| panic!("{src}: {e}"));
        let word = &items[0].pipe.cmds[0].words[1];
        word.0.iter().map(|s| (s.kind, s.text.clone())).collect()
    }

    #[test]
    fn strict_mode_takes_expansions_apart() {
        let one = |kind, text: &str| vec![(kind, String::from(text))];
        assert_eq!(segs("echo $(date)"), one(SegKind::Subst, "date"));
        assert_eq!(segs("echo $()"), one(SegKind::Subst, ""));
        assert_eq!(segs("echo ${x_1}"), one(SegKind::Param, "x_1"));
        assert_eq!(
            segs("echo a$(b c)d${e}f"),
            [
                (SegKind::Plain, "a".into()),
                (SegKind::Subst, "b c".into()),
                (SegKind::Plain, "d".into()),
                (SegKind::Param, "e".into()),
                (SegKind::Plain, "f".into()),
            ]
        );
        assert_eq!(
            segs("echo \"a $(b \"c d\") ${e}\""),
            [
                (SegKind::Double, "a ".into()),
                (SegKind::Subst, "b \"c d\"".into()),
                (SegKind::Double, " ".into()),
                (SegKind::Param, "e".into()),
                (SegKind::Double, "".into()),
            ]
        );
        // a parenthesis that is quoted, escaped, in a comment or in another substitution closes nothing
        for inner in [
            "echo ')'",
            "echo \")\"",
            "echo \\)",
            "echo \"\\\")\"",
            "echo a # b)\n",
            "echo a#b",
            "echo $(echo ')')",
            "echo \"$(echo \")\")\"",
            "a; b && c | d > e",
        ] {
            let want = one(SegKind::Subst, inner);
            assert_eq!(segs(&format!("echo $({inner})")), want);
            assert_eq!(segs(&format!("echo \"$({inner})\""))[1..2], want);
        }
        // the commands are parsed with the line
        let items = parse_strict("x $(a | b; $(c) d)").unwrap();
        let commands = &items[0].pipe.cmds[0].words[1].0[0].commands;
        assert_eq!(commands.len(), 2);
        assert_eq!(commands[0].pipe.cmds.len(), 2);
        assert_eq!(commands[1].pipe.cmds[0].words[0].0[0].text, "c");
        // no expansion in single quotes or after a backslash
        assert_eq!(segs("echo '$(a) ${b}'"), one(SegKind::Single, "$(a) ${b}"));
        assert_eq!(
            segs("echo \\${b}"),
            [
                (SegKind::Single, "$".into()),
                (SegKind::Plain, "{b}".into())
            ]
        );
    }

    #[test]
    fn strict_mode_refuses_what_it_cannot_expand() {
        for (src, why) in [
            ("echo $(date", "matching ')'"),
            ("echo \"$(date\"", "matching quote"),
            ("echo $(echo ')", "matching quote"),
            ("echo $(echo \")", "matching quote"),
            ("echo $(echo \\)", "matching ')'"),
            ("echo $(echo a # b)", "matching ')'"),
            ("echo $(a |)", "expected command"),
            ("echo $(a >)", "missing redirection target"),
            ("echo $((1 + 2))", "arithmetic"),
            ("echo $( (a) )", "'(' is not supported"),
            ("echo ${x", "matching '}'"),
            ("echo ${}", "only ${NAME}"),
            ("echo ${1}", "only ${NAME}"),
            ("echo ${x:-y}", "only ${NAME}"),
            ("echo \"${x y}\"", "only ${NAME}"),
        ] {
            let e = parse_strict(src).expect_err(src);
            assert!(e.contains(why), "{src}: {e}");
        }
        let nested = |n: usize| "x $(".repeat(n) + &")".repeat(n);
        assert!(parse_strict(&nested(SUBST_DEPTH_MAX)).is_ok());
        for n in [SUBST_DEPTH_MAX + 1, 100_000] {
            let e = parse_strict(&nested(n)).unwrap_err();
            assert!(e.contains("nested more than"), "{e}");
        }
    }
}
