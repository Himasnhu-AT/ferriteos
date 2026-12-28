//! The built-ins: commands that change the shell itself or need its process table. They print to
//! the console, or into the `$(...)`, pipeline or file their output goes to.
use crate::path::resolve;
use crate::{
    E, EINTR, ENOMEM, ESRCH, INTERRUPTED, Procs, Program, ReadErr, SCRIPT_MAX, SUSPENDED, Shell,
    errmsg, read_all, status_of,
};
use alloc::{format, string::String, vec::Vec};
use fsproto::wire::{EACCES, EISDIR, ENOTDIR, O_READ};

/// The built-ins, and whether the output of each may be captured: go to a pipe, a file or a `$(...)`. One
/// that may not runs only as a command of its own, in the foreground, with the terminal: it moves jobs
/// between foreground and background, or asks the user something.
pub(crate) const BUILTINS: &[(&str, bool)] = &[
    ("cd", true),
    ("exit", true),
    ("wait", true),
    ("jobs", true),
    ("fg", false),
    ("bg", false),
    ("help", true),
    ("id", true),
    ("sh", true),
    ("run", true),
    ("set", true),
    ("unset", true),
];

pub(crate) fn is_builtin(name: &str) -> bool {
    BUILTINS.iter().any(|b| b.0 == name)
}

/// Is `name` a built-in whose output may not be captured?
pub(crate) fn needs_terminal(name: &str) -> bool {
    BUILTINS.contains(&(name, false))
}

const HELP: &str = "built-ins: cd exit wait jobs fg bg help id sh run set unset\n\
    programs: echo cat ls cp mv rm mkdir rmdir touch ln readlink pwd stat wc head tail grep ps kill sleep uptime date true false cksum df\n\
    other programs: run NAME [ARG...] for a built-in one, run PATH [ARG...] for an executable file\n\
    syntax: ; && || | & < > >> 2> 2>> 2>&1 'quotes' \"quotes\" \\x NAME=value $NAME ${NAME} $? $! $(COMMANDS) and wildcards * ? [a-z] (a pattern that matches nothing is an error, so is an unset variable)\n\
    jobs: & starts one in the background, ^C ends and ^Z stops the one in the foreground; fg [PID] and bg [PID] continue one, bg NAME is run NAME &\n\
    not supported: exported variables, 2> and & after a built-in\n";

pub(crate) fn run<P: Procs>(sh: &mut Shell, sys: &mut P, name: &str, args: &[String]) -> i32 {
    match name {
        "cd" => cd(sh, sys, args),
        "exit" => exit(sh, sys, args),
        "wait" => wait(sh, sys, args),
        "jobs" => jobs(sh, sys, args),
        "fg" | "bg" => go_on(sh, sys, name, args),
        "help" => no_args(sys, "help", args, |sys| sh.say(sys, HELP)),
        "id" => id(sh, sys, args),
        "sh" => script(sh, sys, args),
        "set" => no_args(sys, "set", args, |sys| {
            let text: String = sh.vars.iter().map(|(n, v)| format!("{n}={v}\n")).collect();
            sh.say(sys, &text);
        }),
        "unset" => unset(sh, sys, args),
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
    if sh.capture.is_none() && !sh.may_leave(sys) {
        // what comes after it was not meant to run: `cd /build || exit 1; rm -r x`
        sh.stop = true;
        return 1;
    }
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
        match sh.wait_for_all(sys) {
            Ok(()) => {}
            Err(EINTR) => return INTERRUPTED,
            Err(e) => {
                Shell::err(sys, "wait", errmsg(e));
                return 1;
            }
        }
        let jobs = core::mem::take(&mut sh.jobs);
        sh.jobs = jobs.into_iter().filter(|j| sh.is_stopped(j)).collect();
        if !sh.jobs.is_empty() {
            Shell::err(
                sys,
                "wait",
                "there are stopped jobs (fg or bg continues one)",
            );
            return SUSPENDED;
        }
        return 0;
    }
    let Some(pid) = pid_arg(sys, "wait", args) else {
        return 2;
    };
    match sh.wait_for(sys, pid) {
        Ok(Some(code)) => status_of(code),
        Ok(None) => {
            let why = format!("{pid}: is stopped (fg or bg continues it)");
            Shell::err(sys, "wait", &why);
            SUSPENDED
        }
        Err(ESRCH) => {
            Shell::err(
                sys,
                "wait",
                &format!("{pid}: not a child of this shell (or already waited for)"),
            );
            127
        }
        Err(EINTR) => INTERRUPTED,
        Err(e) => {
            Shell::err(sys, "wait", &format!("{pid}: {}", errmsg(e)));
            1
        }
    }
}

/// Does `bg ARG...` start a program? A number is a job, and no program has such a name.
pub(crate) fn starts_program(args: &[String]) -> bool {
    args.first().is_some_and(|a| num(a).is_none())
}

/// `fg [PID]` and `bg [PID]`: continue a job, by default the one that was stopped last. If none is stopped,
/// `fg` brings the one back that was started last.
fn go_on<P: Procs>(sh: &mut Shell, sys: &mut P, who: &str, args: &[String]) -> i32 {
    let foreground = who == "fg";
    let pid = match args {
        [] => None,
        _ => match pid_arg(sys, who, args) {
            Some(pid) => Some(pid),
            None => return 2,
        },
    };
    sh.reap_finished(sys);
    let mut last = sh.jobs.iter().rev();
    let job = match pid {
        Some(pid) => last.find(|j| j.pid == pid),
        None => last.clone().find(|j| sh.is_stopped(j)).or_else(|| {
            let mut running = last.filter(|j| foreground && sh.is_running(j));
            running.next()
        }),
    };
    let Some(job) = job else {
        let why = match pid {
            Some(pid) => format!("{pid}: no such job"),
            None => String::from("no job to continue"),
        };
        Shell::err(sys, who, &why);
        return 1;
    };
    let (pid, label) = (job.pid, job.label.clone());
    if !sh.is_stopped(job) && !(foreground && sh.is_running(job)) {
        let why = if sh.is_running(job) {
            "runs already"
        } else {
            "has ended"
        };
        Shell::err(sys, who, &format!("{pid}: {why}"));
        return 1;
    }
    if foreground {
        sys.console(format!("{label}\n").as_bytes());
    } else {
        sh.say(sys, &format!("[{pid}] {label}\n"));
    }
    if !sh.go_on(sys, pid, foreground) {
        return 1;
    }
    if foreground {
        sh.finish(sys, pid, false)
    } else {
        0
    }
}

/// Lists the jobs in the background: running and stopped ones, and finished ones once (with their status).
fn jobs<P: Procs>(sh: &mut Shell, sys: &mut P, args: &[String]) -> i32 {
    if !args.is_empty() {
        Shell::err(sys, "jobs", "takes no arguments");
        return 2;
    }
    sh.reap_finished(sys);
    let mut out = String::new();
    let mut still = Vec::new();
    for job in core::mem::take(&mut sh.jobs) {
        let (pid, label) = (job.pid, &job.label);
        match sh.reaped_status(pid) {
            // a job whose last command has ended is done, though others can be left that are stopped
            Some(code) if !sh.is_stopped(&job) => {
                out.push_str(&format!("[{pid}] done {} {label}\n", status_of(code)));
            }
            _ => {
                let state = if sh.is_stopped(&job) {
                    "stopped"
                } else {
                    "running"
                };
                out.push_str(&format!("[{pid}] {state} {label}\n"));
                still.push(job);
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

/// Is this something that `who`, `run` or `bg`, can start, as far as can be told from the words?
pub(crate) fn check_run(who: &str, args: &[String]) -> Result<(), String> {
    let Some((name, prog_args)) = args.split_first() else {
        return Err("usage: NAME [ARG...]".into());
    };
    if utilspec::is_utility(name) {
        return Err(format!(
            "{name} is a utility: start it by its name, not with {who}"
        ));
    }
    let refs: Vec<&str> = prog_args.iter().map(String::as_str).collect();
    let mut blob = alloc::vec![0u8; spawnargs::MAX_BYTES];
    match spawnargs::encode(&refs, &mut blob) {
        Ok(_) => Ok(()),
        Err(spawnargs::ArgsError::TooMany) => Err(format!(
            "too many arguments (at most {})",
            spawnargs::MAX_ARGS
        )),
        Err(spawnargs::ArgsError::TooLong | spawnargs::ArgsError::NoSpace) => Err(format!(
            "arguments too long (at most {} bytes in all, counting one per argument)",
            spawnargs::MAX_BYTES
        )),
        // no environment is encoded here; the arms are for the arguments only
        Err(
            spawnargs::ArgsError::BadString
            | spawnargs::ArgsError::Unterminated
            | spawnargs::ArgsError::TooManyEnv
            | spawnargs::ArgsError::BadEnv,
        ) => Err("invalid argument".into()),
    }
}

/// The program that the words after `run` name, which passed [check_run], and its arguments as
/// [Procs::start_program] takes them.
pub(crate) fn load<P: Procs>(
    sh: &Shell,
    sys: &mut P,
    args: &[String],
) -> Result<(Program, Vec<String>), String> {
    let (name, prog_args) = (&args[0], &args[1..]);
    if !name.contains('/') {
        return Ok((Program::Named(name.clone()), prog_args.to_vec()));
    }
    load_file(sh, sys, name, prog_args).map_err(|why| format!("{name}: {why}"))
}

/// Reads the executable file `name`. Whether the file may be read is the file service's decision;
/// the execute bit is checked here, against the owner and mode it reports (the service does not
/// tell a session its supplementary groups, so only the primary group counts).
fn load_file<P: Procs>(
    sh: &Shell,
    sys: &mut P,
    name: &str,
    prog_args: &[String],
) -> Result<(Program, Vec<String>), String> {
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
    Ok((Program::File(image), argv))
}
