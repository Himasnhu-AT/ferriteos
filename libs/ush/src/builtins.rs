//! The built-ins: commands that change the shell itself or need its process table. They print to
//! the console, or into the `$(...)`, pipeline or file their output goes to.
use crate::path::resolve;
use crate::{E, ENOMEM, ESRCH, Procs, ReadErr, SCRIPT_MAX, Shell, errmsg, read_all, status_of};
use alloc::{format, string::String, vec::Vec};
use fsproto::wire::{EACCES, EINVAL, EISDIR, ENOTDIR, O_READ};

pub(crate) const BUILTINS: &[&str] = &[
    "cd", "exit", "wait", "jobs", "help", "id", "sh", "run", "bg", "set", "unset", "useradd",
    "userdel", "passwd", "svc",
];

pub(crate) fn is_builtin(name: &str) -> bool {
    BUILTINS.contains(&name)
}

/// Those that use the session's way to the login service. Whoever types one sees what it asks and what
/// came of it: they run at the terminal only.
pub(crate) fn asks_login_service(name: &str) -> bool {
    matches!(name, "useradd" | "userdel" | "passwd" | "svc")
}

const HELP: &str = "built-ins: cd exit wait jobs help id sh run bg set unset useradd userdel passwd svc\n\
    programs: echo cat ls cp mv rm mkdir rmdir touch ln readlink pwd stat wc head tail grep ps kill sleep uptime date true false cksum df\n\
    other programs: run NAME [ARG...] for a built-in one, run PATH [ARG...] for an executable file\n\
    syntax: ; && || | & < > >> 2> 2>> 2>&1 'quotes' \"quotes\" \\x NAME=value $NAME ${NAME} $? $! $(COMMANDS) and wildcards * ? [a-z] (a pattern that matches nothing is an error, so is an unset variable)\n\
    not supported: exported variables, job suspension, 2> and & after a built-in, | and > after run, bg, useradd, userdel, passwd and svc\n";

pub(crate) fn run<P: Procs>(sh: &mut Shell, sys: &mut P, name: &str, args: &[String]) -> i32 {
    match name {
        "cd" => cd(sh, sys, args),
        "exit" => exit(sh, sys, args),
        "wait" => wait(sh, sys, args),
        "jobs" => jobs(sh, sys, args),
        "help" => no_args(sys, "help", args, |sys| sh.say(sys, HELP)),
        "id" => id(sh, sys, args),
        "sh" => script(sh, sys, args),
        "run" => run_program(sh, sys, args),
        "bg" => bg(sh, sys, args),
        "set" => no_args(sys, "set", args, |sys| {
            let text: String = sh.vars.iter().map(|(n, v)| format!("{n}={v}\n")).collect();
            sh.say(sys, &text);
        }),
        "unset" => unset(sh, sys, args),
        "useradd" => crate::accounts::useradd(sh, sys, args),
        "userdel" => crate::accounts::userdel(sh, sys, args),
        "passwd" => crate::accounts::passwd(sh, sys, args),
        "svc" => crate::svc::svc(sh, sys, args),
        _ => {
            Shell::err(sys, name, "not a built-in");
            127
        }
    }
}

fn unset<P: Procs>(sh: &mut Shell, sys: &mut P, args: &[String]) -> i32 {
    if args.is_empty() {
        Shell::err(sys, "unset", "usage: unset NAME...");
        return 2;
    }
    for a in args {
        match sh.vars.iter().position(|(n, _)| n == a) {
            Some(i) => {
                sh.vars.remove(i);
            }
            None => {
                Shell::err(sys, "unset", &format!("{a}: variable is not set"));
                return 1;
            }
        }
    }
    0
}

fn num(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn no_args<P: Procs>(sys: &mut P, who: &str, args: &[String], f: impl FnOnce(&mut P)) -> i32 {
    if !args.is_empty() {
        Shell::err(sys, who, "takes no arguments");
        return 2;
    }
    f(sys);
    0
}

fn cd<P: Procs>(sh: &mut Shell, sys: &mut P, args: &[String]) -> i32 {
    if args.len() > 1 {
        Shell::err(sys, "cd", "too many arguments");
        return 2;
    }
    let target = args.first().map(String::as_str).unwrap_or("/");
    let p = match resolve(&sh.cwd, target) {
        Ok(p) => p,
        Err(e) => {
            Shell::err(sys, "cd", &format!("{target}: {}", errmsg(e)));
            return 1;
        }
    };
    match sys.stat(&p) {
        Ok(st) if st.kind == b'd' => {
            sh.cwd = p;
            0
        }
        Ok(_) => {
            Shell::err(sys, "cd", &format!("{target}: {}", errmsg(ENOTDIR)));
            1
        }
        Err(e) => {
            Shell::err(sys, "cd", &format!("{target}: {}", errmsg(e)));
            1
        }
    }
}

fn exit<P: Procs>(sh: &mut Shell, sys: &mut P, args: &[String]) -> i32 {
    let code = match args {
        [] => sh.status,
        [a] => match num(a).and_then(|v| u8::try_from(v).ok()) {
            Some(v) => i32::from(v),
            None => {
                Shell::err(sys, "exit", &format!("{a}: not an exit status (0-255)"));
                return 2;
            }
        },
        _ => {
            Shell::err(sys, "exit", "too many arguments");
            return 2;
        }
    };
    sh.exit = Some(code);
    code
}

fn id<P: Procs>(sh: &mut Shell, sys: &mut P, args: &[String]) -> i32 {
    if !args.is_empty() {
        Shell::err(sys, "id", "usage: id");
        return 2;
    }
    match sys.whoami() {
        Ok((uid, gid)) => {
            sh.say(sys, &format!("uid={uid} gid={gid}\n"));
            0
        }
        Err(e) => {
            Shell::err(sys, "id", errmsg(e));
            1
        }
    }
}

fn pid_arg<P: Procs>(sys: &mut P, who: &str, args: &[String]) -> Option<u64> {
    match args {
        [a] => match num(a) {
            Some(p) => Some(p),
            None => {
                Shell::err(sys, who, &format!("{a}: not a process id"));
                None
            }
        },
        _ => {
            Shell::err(sys, who, "usage: PID");
            None
        }
    }
}

fn wait<P: Procs>(sh: &mut Shell, sys: &mut P, args: &[String]) -> i32 {
    if args.is_empty() {
        while !sh.children.is_empty() {
            let pids = sh.children.clone();
            for p in pids {
                if let Err(e) = sh.wait_for(sys, p) {
                    Shell::err(sys, "wait", &format!("{p}: {}", errmsg(e)));
                    return 1;
                }
            }
        }
        sh.jobs.clear();
        return 0;
    }
    let Some(pid) = pid_arg(sys, "wait", args) else {
        return 2;
    };
    match sh.wait_for(sys, pid) {
        Ok(code) => status_of(code),
        Err(ESRCH) => {
            Shell::err(
                sys,
                "wait",
                &format!("{pid}: not a child of this shell (or already waited for)"),
            );
            127
        }
        Err(e) => {
            Shell::err(sys, "wait", &format!("{pid}: {}", errmsg(e)));
            1
        }
    }
}

/// Lists the background jobs: running ones, and finished ones once (with their status).
fn jobs<P: Procs>(sh: &mut Shell, sys: &mut P, args: &[String]) -> i32 {
    if !args.is_empty() {
        Shell::err(sys, "jobs", "takes no arguments");
        return 2;
    }
    sh.reap_finished(sys);
    let mut out = String::new();
    let mut still: Vec<(u64, String)> = Vec::new();
    for (pid, label) in core::mem::take(&mut sh.jobs) {
        match sh.reaped_status(pid) {
            Some(code) => out.push_str(&format!("[{pid}] done {} {label}\n", status_of(code))),
            None => {
                out.push_str(&format!("[{pid}] running {label}\n"));
                still.push((pid, label));
            }
        }
    }
    sh.jobs = still;
    sh.say(sys, &out);
    0
}

/// Runs a script file in this shell (like `.` in POSIX shells: `cd` and `exit` affect the caller).
fn script<P: Procs>(sh: &mut Shell, sys: &mut P, args: &[String]) -> i32 {
    let [f] = args else {
        Shell::err(sys, "sh", "usage: sh FILE");
        return 2;
    };
    if sh.depth >= sh.max_depth {
        Shell::err(
            sys,
            "sh",
            &format!("{f}: scripts nested more than {} deep", sh.max_depth),
        );
        return 1;
    }
    let p = match resolve(&sh.cwd, f) {
        Ok(p) => p,
        Err(e) => {
            Shell::err(sys, "sh", &format!("{f}: {}", errmsg(e)));
            return 1;
        }
    };
    let text = match read_all(sys, &p, SCRIPT_MAX)
        .and_then(|d| String::from_utf8(d).map_err(|_| ReadErr::NotUtf8))
    {
        Ok(t) => t,
        Err(e) => {
            Shell::err(sys, "sh", &format!("{f}: {}", e.text(SCRIPT_MAX)));
            return 1;
        }
    };
    sh.depth += 1;
    let status = Shell::run_script(sh, sys, &p, &text);
    sh.depth -= 1;
    status
}

/// Starts a program of the kernel's built-in set that is not a utility (it talks to the console
/// itself and gets no stage header).
fn spawn_raw<P: Procs>(sh: &mut Shell, sys: &mut P, who: &str, args: &[String]) -> Option<u64> {
    let Some((name, prog_args)) = args.split_first() else {
        Shell::err(sys, who, "usage: NAME [ARG...]");
        return None;
    };
    if utilspec::is_utility(name) {
        Shell::err(
            sys,
            who,
            &format!("{name} is a utility: start it by its name, not with {who}"),
        );
        return None;
    }
    let refs: Vec<&str> = prog_args.iter().map(String::as_str).collect();
    let mut blob = alloc::vec![0u8; spawnargs::MAX_BYTES];
    if let Err(e) = spawnargs::encode(&refs, &mut blob) {
        let why = match e {
            spawnargs::ArgsError::TooMany => {
                format!("too many arguments (at most {})", spawnargs::MAX_ARGS)
            }
            spawnargs::ArgsError::TooLong | spawnargs::ArgsError::NoSpace => format!(
                "arguments too long (at most {} bytes in all, counting one per argument)",
                spawnargs::MAX_BYTES
            ),
            // no environment is encoded here; the arms are for the arguments only
            spawnargs::ArgsError::BadString
            | spawnargs::ArgsError::Unterminated
            | spawnargs::ArgsError::TooManyEnv
            | spawnargs::ArgsError::BadEnv => "invalid argument".into(),
        };
        Shell::err(sys, who, &why);
        return None;
    }
    if name.contains('/') {
        return match spawn_file(sh, sys, name, prog_args) {
            Ok(pid) => {
                sh.children.push(pid);
                Some(pid)
            }
            Err(why) => {
                Shell::err(sys, who, &format!("{name}: {why}"));
                None
            }
        };
    }
    match sys.spawn(name, prog_args) {
        Ok(pid) => {
            sh.children.push(pid);
            Some(pid)
        }
        Err(fsproto::wire::ENOENT) => {
            Shell::err(sys, who, &format!("{name}: no such program"));
            None
        }
        Err(e) => {
            Shell::err(sys, who, &format!("{name}: {}", errmsg(e)));
            None
        }
    }
}

/// Starts the executable file `name`. Whether the file may be read is the file service's decision;
/// the execute bit is checked here, against the owner and mode it reports (the service does not
/// tell a session its supplementary groups, so only the primary group counts).
fn spawn_file<P: Procs>(
    sh: &Shell,
    sys: &mut P,
    name: &str,
    prog_args: &[String],
) -> Result<u64, String> {
    let fail = |e: E| String::from(errmsg(e));
    let path = resolve(&sh.cwd, name).map_err(fail)?;
    let mut argv = Vec::with_capacity(prog_args.len() + 1);
    argv.push(path.clone());
    argv.extend_from_slice(prog_args);
    let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
    let mut blob = alloc::vec![0u8; spawnargs::MAX_BYTES];
    let n = spawnargs::encode(&refs, &mut blob)
        .map_err(|_| String::from("arguments too long (the path counts as one)"))?;
    if spawnargs::parse(&blob[..n])
        .ok()
        .and_then(|a| spawnargs::image_name(&a))
        .is_none()
    {
        return Err(format!(
            "a program's path can have at most {} bytes and no control characters",
            spawnargs::MAX_PATH
        ));
    }
    let st = sys.stat(&path).map_err(fail)?;
    match st.kind {
        b'-' => {}
        b'd' => return Err(fail(EISDIR)),
        _ => return Err("not a regular file".into()),
    }
    let (uid, gid) = sys.owner(&path).map_err(fail)?;
    let (me, my_group) = sys.whoami().map_err(fail)?;
    let cred = perm::Cred::new(me, my_group, &[]).map_err(|_| fail(EACCES))?;
    let meta = perm::Meta {
        uid,
        gid,
        mode: st.mode,
        is_dir: false,
    };
    if perm::check(&cred, &meta, perm::Access::X).is_err() {
        return Err("permission denied (not executable)".into());
    }
    let size = usize::try_from(st.size)
        .ok()
        .filter(|s| *s <= spawnargs::MAX_IMAGE)
        .ok_or_else(|| {
            format!(
                "larger than the {}-byte limit for programs",
                spawnargs::MAX_IMAGE
            )
        })?;
    let mut image = Vec::new();
    image.try_reserve_exact(size).map_err(|_| fail(ENOMEM))?;
    image.resize(size, 0);
    let f = sys.open(&path, O_READ).map_err(fail)?;
    let mut done = 0;
    let read = loop {
        if done == size {
            break Ok(());
        }
        match sys.read(&f, done as u64, &mut image[done..]) {
            Ok(0) => break Err(String::from("the file changed while it was read")),
            Ok(n) => done += n,
            Err(e) => break Err(fail(e)),
        }
    };
    let closed = sys.close(f);
    read?;
    closed.map_err(fail)?;
    match sys.spawn_image(image, &argv) {
        Ok(pid) => Ok(pid),
        Err(EINVAL) => Err("not a program this system can run".into()),
        Err(e) => Err(fail(e)),
    }
}

fn run_program<P: Procs>(sh: &mut Shell, sys: &mut P, args: &[String]) -> i32 {
    let Some(pid) = spawn_raw(sh, sys, "run", args) else {
        return 2;
    };
    match sh.wait_for(sys, pid) {
        Ok(code) => status_of(code),
        Err(e) => {
            Shell::err(sys, "run", &format!("waiting for {pid}: {}", errmsg(e)));
            1
        }
    }
}

fn bg<P: Procs>(sh: &mut Shell, sys: &mut P, args: &[String]) -> i32 {
    let Some(pid) = spawn_raw(sh, sys, "bg", args) else {
        return 2;
    };
    sh.last_bg = Some(pid);
    sh.jobs.push((pid, args[0].clone()));
    sh.say(sys, &format!("[{pid}] {}\n", args[0]));
    0
}
