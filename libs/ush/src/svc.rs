//! The built-in `svc`: what the units of the service manager do, and starting and stopping them. Like the
//! built-ins of [crate::accounts] it is part of the shell because the way to the service manager goes to
//! root's sessions alone, one request at a time, and to nothing they start.
use crate::{EPERM, EPIPE, ESRCH, ETIMEDOUT, Procs, Shell, errmsg};
use alloc::{format, string::String, vec::Vec};
use fsproto::wire::ENOSYS;
use units::wire::{Reply, Request, Shown};

const USAGE: &str =
    "usage: svc [status [NAME]] | svc start NAME | svc stop NAME | svc restart NAME | svc reload";

/// More rows than a service manager has.
const MAX_ROWS: u32 = 1024;

struct Row {
    name: String,
    shown: Shown,
    why: String,
}

/// Puts one request to the service manager and hands its answer to `f`.
fn ask<P: Procs, T>(
    sys: &mut P,
    req: &Request,
    f: impl FnOnce(Reply) -> Result<T, String>,
) -> Result<T, String> {
    let bytes: Vec<u8> = sys.service_manager(req).map_err(|e| match e {
        ENOSYS => String::from("this shell has no way to the login service"),
        EPERM => "only root can see and change what the service manager does".into(),
        ESRCH | EPIPE => "the service manager is not running".into(),
        ETIMEDOUT => "the service manager does not answer".into(),
        e => format!("the service manager cannot be asked: {}", errmsg(e)),
    })?;
    match Reply::decode(&bytes) {
        Ok(r) => f(r),
        Err(_) => Err("the service manager's answer makes no sense".into()),
    }
}

fn unexpected<T>(_: Reply) -> Result<T, String> {
    Err("the service manager answered something else than it was asked".into())
}

fn rows<P: Procs>(sys: &mut P) -> Result<Vec<Row>, String> {
    let mut all = Vec::new();
    for index in 0..MAX_ROWS {
        let row = ask(sys, &Request::Unit { index }, |r| match r {
            Reply::Unit { name, shown, why } => Ok(Some(Row {
                name: name.into(),
                shown,
                why: why.into(),
            })),
            Reply::NoSuchUnit => Ok(None),
            other => unexpected(other),
        })?;
        match row {
            Some(row) => all.push(row),
            None => break,
        }
    }
    Ok(all)
}

/// Prints the units, or the one called `only`.
fn status<P: Procs>(sh: &Shell, sys: &mut P, only: Option<&str>) -> Result<(), String> {
    let mut all = rows(sys)?;
    if let Some(name) = only {
        all.retain(|r| r.name == name);
        if all.is_empty() {
            return Err(format!("{name}: no such unit"));
        }
    }
    let wide = all.iter().map(|r| r.name.len()).max().unwrap_or(0);
    let line = |r: &Row| {
        let text = format!("{:wide$}  {:8}  {}", r.name, r.shown.word(), r.why);
        format!("{}\n", text.trim_end())
    };
    let text: String = all.iter().map(line).collect();
    sh.say(sys, &text);
    Ok(())
}

pub(crate) fn svc<P: Procs>(sh: &mut Shell, sys: &mut P, args: &[String]) -> i32 {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let (name, request) = match words[..] {
        [] | ["status"] => (None, None),
        ["status", name] => (Some(name), None),
        ["start", name] => (Some(name), Some(Request::Start { name })),
        ["stop", name] => (Some(name), Some(Request::Stop { name })),
        ["restart", name] => (Some(name), Some(Request::Restart { name })),
        ["reload"] => (None, Some(Request::Reload)),
        _ => {
            Shell::err(sys, "svc", USAGE);
            return 2;
        }
    };
    if let Some(name) = name
        && !units::valid_name(name)
    {
        Shell::err(sys, "svc", &format!("{name}: not a name for a unit"));
        return 1;
    }
    let of = |why: &str| match name {
        Some(name) => format!("{name}: {why}"),
        None => why.into(),
    };
    let done = match request {
        Some(request) => ask(sys, &request, |r| match r {
            Reply::Done => Ok(()),
            Reply::NoSuchUnit => Err(of("no such unit")),
            Reply::Refused { why } => Err(of(why)),
            other => unexpected(other),
        }),
        None => Ok(()),
    };
    // after a change: what has come of it so far
    let done = done.and_then(|()| match (request, name) {
        (Some(Request::Reload), _) => {
            sh.say(sys, "svc: the units' files are being read again\n");
            Ok(())
        }
        _ => status(sh, sys, name),
    });
    match done {
        Ok(()) => 0,
        Err(why) => {
            Shell::err(sys, "svc", &why);
            1
        }
    }
}
