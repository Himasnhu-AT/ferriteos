//! Wildcards: `*` (any run of characters), `?` (one character) and `[abc]`, `[a-z]`, `[!abc]`
//! (one character of a set). Strict by design:
//! - only unquoted characters are wildcards (the shell passes each character with a flag saying so);
//! - a pattern that cannot be understood (`[` never closed, `[]`, a reversed range) is an error;
//! - a pattern that matches nothing is an error, never the pattern itself as a word;
//! - `/` is never matched by a wildcard; names starting with a dot are matched only by a pattern
//!   component that starts with a literal dot;
//! - a result that would begin with `-` is written with `./` in front, so a file name can never be
//!   taken for an option (`rm *` next to a file called `-rf`);
//! - the results are sorted, and bounded ([MAX_MATCHES] results of [WORDS_MAX] bytes together,
//!   [DIR_MAX] entries per directory).
use crate::{E, Sys, WORDS_MAX, errmsg, path};
use alloc::{format, string::String, vec::Vec};

/// Most names one pattern may expand to.
pub const MAX_MATCHES: usize = 256;
/// Most entries of one directory that are examined.
pub const DIR_MAX: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GlobError {
    UnterminatedClass,
    EmptyClass,
    BadRange,
    NoMatch,
    TooMany,
    TooLong,
    DirTooBig,
    Fs(E),
}

impl GlobError {
    /// The message for the shell, naming the pattern as the user typed it.
    pub fn text(&self, pattern: &str) -> String {
        match self {
            GlobError::UnterminatedClass => format!("{pattern}: '[' without a closing ']'"),
            GlobError::EmptyClass => format!("{pattern}: empty character class"),
            GlobError::BadRange => {
                format!("{pattern}: a range in a character class runs backwards")
            }
            GlobError::NoMatch => {
                format!("{pattern}: no match (quote the word to use it literally)")
            }
            GlobError::TooMany => format!("{pattern}: more than {MAX_MATCHES} matches"),
            GlobError::TooLong => {
                format!("{pattern}: the matches are longer than {WORDS_MAX} bytes")
            }
            GlobError::DirTooBig => {
                format!("{pattern}: a directory has more than {DIR_MAX} entries")
            }
            GlobError::Fs(e) => format!("{pattern}: {}", errmsg(*e)),
        }
    }
}

/// Whether a character is an active wildcard.
pub fn is_wildcard((c, active): (char, bool)) -> bool {
    active && matches!(c, '*' | '?' | '[')
}

/// Whether the word has an active wildcard.
pub fn has_wildcard(p: &[(char, bool)]) -> bool {
    p.iter().copied().any(is_wildcard)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tok {
    Lit(char),
    Any,
    One,
    Class {
        neg: bool,
        ranges: Vec<(char, char)>,
    },
}

/// Compiles one path component.
pub fn compile(p: &[(char, bool)]) -> Result<Vec<Tok>, GlobError> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < p.len() {
        let (c, active) = p[i];
        i += 1;
        match (c, active) {
            ('*', true) => {
                if out.last() != Some(&Tok::Any) {
                    out.push(Tok::Any);
                }
            }
            ('?', true) => out.push(Tok::One),
            ('[', true) => {
                let mut neg = false;
                if matches!(p.get(i), Some(('!', true))) {
                    neg = true;
                    i += 1;
                }
                let mut ranges: Vec<(char, char)> = Vec::new();
                let mut closed = false;
                while i < p.len() {
                    let (c, a) = p[i];
                    i += 1;
                    if a && c == ']' {
                        closed = true;
                        break;
                    }
                    let is_range = matches!(p.get(i), Some(('-', true)))
                        && p.get(i + 1).is_some_and(|&(e, ea)| !(ea && e == ']'));
                    if is_range {
                        let hi = p[i + 1].0;
                        i += 2;
                        if hi < c {
                            return Err(GlobError::BadRange);
                        }
                        ranges.push((c, hi));
                    } else {
                        ranges.push((c, c));
                    }
                }
                if !closed {
                    return Err(GlobError::UnterminatedClass);
                }
                if ranges.is_empty() {
                    return Err(GlobError::EmptyClass);
                }
                out.push(Tok::Class { neg, ranges });
            }
            (c, _) => out.push(Tok::Lit(c)),
        }
    }
    Ok(out)
}

fn one(t: &Tok, c: char) -> bool {
    match t {
        Tok::Lit(l) => *l == c,
        Tok::One => true,
        Tok::Class { neg, ranges } => ranges.iter().any(|&(lo, hi)| lo <= c && c <= hi) != *neg,
        Tok::Any => false,
    }
}

/// Whether `name` (one path component) matches. A name starting with a dot is matched only when the
/// pattern starts with a literal dot.
pub fn matches(toks: &[Tok], name: &str) -> bool {
    if name.starts_with('.') && toks.first() != Some(&Tok::Lit('.')) {
        return false;
    }
    let n: Vec<char> = name.chars().collect();
    let (mut t, mut s) = (0usize, 0usize);
    // position to resume from after the last star: (token after the star, name position)
    let mut star: Option<(usize, usize)> = None;
    while s < n.len() {
        match toks.get(t) {
            Some(Tok::Any) => {
                star = Some((t + 1, s));
                t += 1;
            }
            Some(tok) if one(tok, n[s]) => {
                t += 1;
                s += 1;
            }
            _ => match star {
                Some((st, ss)) => {
                    star = Some((st, ss + 1));
                    t = st;
                    s = ss + 1;
                }
                None => return false,
            },
        }
    }
    while toks.get(t) == Some(&Tok::Any) {
        t += 1;
    }
    t == toks.len()
}

fn join(base: &str, name: &str) -> String {
    match base {
        "" => name.into(),
        "/" => format!("/{name}"),
        b => format!("{b}/{name}"),
    }
}

/// Expands a pattern against the file system: the sorted list of existing paths, written the way the
/// pattern was (relative stays relative).
pub fn expand<S: Sys>(
    sys: &mut S,
    cwd: &str,
    pattern: &[(char, bool)],
) -> Result<Vec<String>, GlobError> {
    let absolute = pattern.first().is_some_and(|&(c, _)| c == '/');
    let comps: Vec<&[(char, bool)]> = pattern
        .split(|&(c, _)| c == '/')
        .filter(|c| !c.is_empty())
        .collect();
    let mut cands: Vec<String> = Vec::new();
    cands.push(if absolute { "/".into() } else { String::new() });
    for (ci, comp) in comps.iter().enumerate() {
        let last = ci + 1 == comps.len();
        let mut next: Vec<String> = Vec::new();
        let mut bytes = 0;
        let mut add = |next: &mut Vec<String>, found: String| {
            bytes += found.len();
            if bytes > WORDS_MAX {
                return Err(GlobError::TooLong);
            }
            next.push(found);
            Ok(())
        };
        if has_wildcard(comp) {
            let toks = compile(comp)?;
            for base in &cands {
                let dir = path::resolve(cwd, if base.is_empty() { "." } else { base })
                    .map_err(GlobError::Fs)?;
                let mut names: Vec<String> = Vec::new();
                let mut i = 0u32;
                // only the names that match are kept: a directory can have a MiB of names
                loop {
                    match sys.read_dir(&dir, i) {
                        Ok(Some(n)) => {
                            if i as usize >= DIR_MAX {
                                return Err(GlobError::DirTooBig);
                            }
                            i += 1;
                            if matches(&toks, &n) {
                                if next.len() + names.len() >= MAX_MATCHES {
                                    return Err(GlobError::TooMany);
                                }
                                names.push(n);
                            }
                        }
                        Ok(None) => break,
                        // a directory that is not there (or not one) simply has no matches
                        Err(fsproto::wire::ENOENT | fsproto::wire::ENOTDIR) => break,
                        Err(e) => return Err(GlobError::Fs(e)),
                    }
                }
                names.sort();
                for n in names {
                    add(&mut next, join(base, &n))?;
                }
            }
        } else {
            let lit: String = comp.iter().map(|&(c, _)| c).collect();
            for base in &cands {
                add(&mut next, join(base, &lit))?;
            }
            // a literal tail names something that may not exist: only existing paths are results
            if last {
                let mut kept = Vec::new();
                for c in next {
                    let abs = path::resolve(cwd, &c).map_err(GlobError::Fs)?;
                    match sys.lstat(&abs) {
                        Ok(_) => kept.push(c),
                        Err(fsproto::wire::ENOENT | fsproto::wire::ENOTDIR) => {}
                        Err(e) => return Err(GlobError::Fs(e)),
                    }
                }
                next = kept;
            }
        }
        cands = next;
        if cands.is_empty() {
            return Err(GlobError::NoMatch);
        }
    }
    cands.sort();
    cands.dedup();
    if cands.is_empty() {
        return Err(GlobError::NoMatch);
    }
    for c in cands.iter_mut().filter(|c| c.starts_with('-')) {
        c.insert_str(0, "./");
    }
    Ok(cands)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pat(s: &str) -> Vec<(char, bool)> {
        s.chars().map(|c| (c, true)).collect()
    }

    fn m(p: &str, name: &str) -> bool {
        matches(&compile(&pat(p)).unwrap(), name)
    }

    #[test]
    fn stars_and_questions() {
        assert!(m("*", "a"));
        assert!(m("*", ""));
        assert!(m("a*", "a"));
        assert!(m("a*b", "ab"));
        assert!(m("a*b", "axxb"));
        assert!(!m("a*b", "axxbc"));
        assert!(m("*.txt", "a.txt"));
        assert!(!m("*.txt", "a.txtx"));
        assert!(m("*a*a*", "banana"));
        assert!(!m("*a*a*a*", "banana".get(..5).unwrap()));
        assert!(m("?", "x"));
        assert!(!m("?", ""));
        assert!(!m("?", "xy"));
        assert!(m("a?c", "abc"));
        assert!(m("**", "anything"));
        assert!(m("é?", "éx"), "characters, not bytes");
    }

    #[test]
    fn classes() {
        assert!(m("[abc]", "b"));
        assert!(!m("[abc]", "d"));
        assert!(m("[a-c]x", "bx"));
        assert!(!m("[a-c]x", "dx"));
        assert!(m("[!a-c]", "d"));
        assert!(!m("[!a-c]", "a"));
        assert!(
            m("[a-]", "-"),
            "a dash before the closing bracket is literal"
        );
        assert!(m("[a-]", "a"));
        assert!(m("[-a]", "-"), "a leading dash is literal");
        assert!(m("[a-cx-z]", "y"));
        assert!(m("file[0-9]", "file7"));
        assert!(!m("file[0-9]", "filex"));
    }

    #[test]
    fn bad_patterns_are_errors() {
        assert_eq!(compile(&pat("[abc")), Err(GlobError::UnterminatedClass));
        assert_eq!(compile(&pat("[")), Err(GlobError::UnterminatedClass));
        assert_eq!(compile(&pat("[!")), Err(GlobError::UnterminatedClass));
        assert_eq!(compile(&pat("[]")), Err(GlobError::EmptyClass));
        assert_eq!(compile(&pat("[!]")), Err(GlobError::EmptyClass));
        assert_eq!(compile(&pat("[z-a]")), Err(GlobError::BadRange));
    }

    #[test]
    fn quoted_characters_are_literal() {
        let p: Vec<(char, bool)> = "a*[".chars().map(|c| (c, false)).collect();
        assert!(!has_wildcard(&p));
        let t = compile(&p).unwrap();
        assert!(matches(&t, "a*["));
        assert!(!matches(&t, "abc"));
        // a quoted bracket inside an active class is just a member
        let mut p = pat("[a");
        p.push(('-', false));
        p.push(('z', false));
        p.push((']', true));
        let t = compile(&p).unwrap();
        assert!(matches(&t, "-") && matches(&t, "z") && matches(&t, "a") && !matches(&t, "b"));
    }

    #[test]
    fn dot_files_need_a_dot_in_the_pattern() {
        assert!(!m("*", ".hidden"));
        assert!(!m("?hidden", ".hidden"));
        assert!(!m("[.]hidden", ".hidden"));
        assert!(m(".*", ".hidden"));
        assert!(m(".hidden", ".hidden"));
        assert!(m("*", "a.b"));
    }

    #[test]
    fn wildcard_detection() {
        assert!(has_wildcard(&pat("a*")));
        assert!(has_wildcard(&pat("[x]")));
        assert!(has_wildcard(&pat("?")));
        assert!(!has_wildcard(&pat("plain.txt")));
        assert!(!has_wildcard(&[]));
    }

    #[test]
    fn many_stars_do_not_blow_up() {
        // backtracking is linear per star position, not exponential
        let p = "*a".repeat(30) + "b";
        let name = "a".repeat(200);
        assert!(!m(&p, &name));
    }
}
