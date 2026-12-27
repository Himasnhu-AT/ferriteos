//! Who the service manager may start units as: [FILE], one account name per line, which only root can
//! change. It is the login service that reads it, for every session the service manager asks for, so
//! being able to describe a unit is not enough to act as somebody.
use crate::{Error, Kind, valid_name};

pub const FILE: &str = "/etc/unit-accounts";
/// Largest such file, in bytes.
pub const MAX_BYTES: usize = 4096;

/// Whether `name` is in the file with this text. A file with a mistake in it lists nobody: the error
/// names the line.
pub fn listed(text: &[u8], name: &str) -> Result<bool, Error> {
    if text.len() > MAX_BYTES {
        return Err(Error {
            line: 0,
            kind: Kind::TooLarge,
        });
    }
    let mut found = false;
    for (i, line) in text.split(|b| *b == b'\n').enumerate() {
        let err = |kind| Error { line: i + 1, kind };
        let line = core::str::from_utf8(line).map_err(|_| err(Kind::BadByte))?;
        let line = line.trim_matches(' ');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !valid_account(line) {
            return Err(err(Kind::BadValue("name")));
        }
        found |= line == name;
    }
    Ok(found)
}

/// Whether `name` can be the account of a unit. Root is none, whatever a file says.
pub fn valid_account(name: &str) -> bool {
    valid_name(&name.replace('_', "-")) && name != "root"
}
