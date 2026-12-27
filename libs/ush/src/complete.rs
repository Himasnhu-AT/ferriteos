//! Completion for the interactive shell: which names could finish the word being typed. That is the
//! name of a command where a command starts (at the start of the line and after one of `; | & (`), and
//! a file name everywhere else, and for a word with a slash in it.
//!
//! Only plain names are offered: a name with a character that the shell would have to quote (a
//! space, a quote, a wildcard, ...) is left out rather than inserted in a form that would mean
//! something else, and a word that already contains such a character is not completed at all. Names
//! starting with a dot are offered only when the typed prefix starts with a dot. Directories end
//! in a slash.
use crate::builtins::BUILTINS;
use crate::path::resolve;
use crate::{E, Res, Sys};
use alloc::{format, string::String, vec::Vec};
use utilspec::UTILITIES;

/// Most directory entries looked at for one completion; a directory with more is an error.
pub const SCAN_MAX: u32 = 4096;
/// Returned when a directory has more than [SCAN_MAX] entries.
pub const ETOOMANY: E = -7;

/// Whether the shell reads this character as part of a plain word.
fn plain(c: char) -> bool {
    c.is_ascii_alphanumeric() || "._-+,@%:=~/".contains(c)
}

/// Whether the word after `before`, the line in front of it, names a command.
fn starts_command(before: &str) -> bool {
    let before = before.trim_end_matches(' ');
    // `2>&` is the start of a redirect
    before.is_empty() || (before.ends_with([';', '|', '&', '(']) && !before.ends_with(">&"))
}

/// The candidates that complete `word`, which follows `before` on the line; sorted. Every candidate
/// starts with `word`.
pub fn candidates<S: Sys>(sys: &mut S, cwd: &str, before: &str, word: &str) -> Res<Vec<String>> {
    if word.contains('/') || !starts_command(before) {
        return files(sys, cwd, word);
    }
    let all = BUILTINS.iter().map(|b| &b.0).chain(UTILITIES);
    let mut names: Vec<String> = all
        .filter(|n| n.starts_with(word))
        .map(|n| String::from(*n))
        .collect();
    names.sort();
    Ok(names)
}

/// The file names that complete `word` (a path as typed: relative to `cwd` or absolute), sorted.
/// Every candidate starts with `word`. A word with characters the shell would treat specially
/// has no candidates.
pub fn files<S: Sys>(sys: &mut S, cwd: &str, word: &str) -> Res<Vec<String>> {
    if !word.chars().all(plain) {
        return Ok(Vec::new());
    }
    let (dir_part, prefix) = match word.rfind('/') {
        Some(i) => word.split_at(i + 1),
        None => ("", word),
    };
    let dir = resolve(cwd, if dir_part.is_empty() { "." } else { dir_part })?;
    let mut names: Vec<String> = Vec::new();
    let mut index = 0;
    loop {
        if index >= SCAN_MAX {
            return Err(ETOOMANY);
        }
        match sys.read_dir(&dir, index)? {
            None => break,
            Some(n) => {
                index += 1;
                let hidden = n.starts_with('.') && !prefix.starts_with('.');
                if n.starts_with(prefix) && !hidden && n.chars().all(plain) {
                    names.push(n);
                }
            }
        }
    }
    names.sort();
    let mut out = Vec::with_capacity(names.len());
    for n in names {
        // a link that leads nowhere is still a name
        let found = resolve(&dir, &n).and_then(|p| sys.stat(&p).or_else(|_| sys.lstat(&p)));
        let is_dir = match found {
            Ok(st) => st.kind == b'd',
            // a name that vanished between listing and looking is not offered
            Err(_) => continue,
        };
        out.push(format!("{dir_part}{n}{}", if is_dir { "/" } else { "" }));
    }
    Ok(out)
}
