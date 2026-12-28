//! What a command left running stays out of the terminal, whatever it does: processes that fork, exec, change
//! groups and use the terminal at random, next to two shells that behave as shells do. The groups are those of
//! `jobctl`, the terminal is [Owner]; the kernel asks the same two.

use jobctl::{ChildGroup, Process};
use tty::{Access, Caller, LENDERS, Owner, Use};

const SHELL: u32 = 10;
const MOST: usize = 24;

#[derive(Clone)]
struct Proc {
    at: Process,
    /// It was spawned or has called exec.
    running: bool,
    /// It ignores SIGTTIN and SIGTTOU.
    deaf: bool,
    children: ChildGroup,
    /// The job that it belongs to, whatever its group: the first process that a shell started for it.
    job: u32,
    /// It was started before a shell took the terminal back, and nobody has given its job the terminal since;
    /// or such a process started it.
    left: bool,
}

struct World {
    live: Vec<Proc>,
    /// Ended, and not waited for by the parent.
    ended: Vec<Process>,
    newest: u32,
    owner: Owner,
    /// The shell that the first one runs as a job.
    inner: Option<u32>,
    random: u64,
    /// How often one that was left tried to choose the foreground, and how often one that was not did it.
    tried: u32,
    done: u32,
}

impl World {
    fn new(seed: u64) -> World {
        let shell = Proc {
            at: Process {
                id: SHELL,
                parent: Some(2),
                group: SHELL,
                session: SHELL,
            },
            running: true,
            deaf: true,
            children: ChildGroup::New,
            job: SHELL,
            left: false,
        };
        let mut w = World {
            live: vec![shell],
            ended: Vec::new(),
            newest: SHELL,
            owner: Owner::default(),
            inner: None,
            random: seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1,
            tried: 0,
            done: 0,
        };
        assert_eq!(w.owner.take(&w.caller(0), false), Ok(()));
        w
    }

    fn below(&mut self, n: usize) -> usize {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        (self.random >> 32) as usize % n
    }

    fn places(&self) -> impl Iterator<Item = Process> + Clone {
        self.live.iter().map(|p| p.at)
    }

    fn index(&self, id: u32) -> usize {
        self.live.iter().position(|p| p.at.id == id).expect("alive")
    }

    /// What the kernel tells the terminal about a process.
    fn caller(&self, i: usize) -> Caller {
        let p = &self.live[i];
        Caller {
            id: p.at.id,
            group: p.at.group,
            session: p.at.session,
            system: false,
            parents: jobctl::parents_group(&p.at, p.running, self.places()),
        }
    }

    /// Is there a group of that name in the session of the process `i`, as TIOCSPGRP asks it?
    fn exists(&self, i: usize, group: u32) -> bool {
        let me = self.live[i].at;
        self.places()
            .chain(
                self.ended
                    .iter()
                    .copied()
                    .filter(|e| e.parent == Some(me.id)),
            )
            .any(|p| p.group == group && p.session == me.session)
    }

    fn may_start_in(&self, i: usize, group: u32) -> bool {
        let me = self.live[i].at;
        let ended = self.ended.iter().copied();
        let kin = jobctl::is_kin(me.id, group, me.session, self.places(), ended);
        jobctl::may_join(me.group, me.session, group, kin)
    }

    fn child(&mut self, parent: usize, running: bool) -> usize {
        let p = self.live[parent].clone();
        self.newest += 1;
        let by_a_shell = parent == 0 || self.inner == Some(p.at.id);
        let group = match p.children {
            _ if !running => p.at.group,
            ChildGroup::Join(g) if !self.may_start_in(parent, g) => p.at.group,
            choice => choice.of(self.newest, p.at.group),
        };
        self.live.push(Proc {
            at: Process {
                id: self.newest,
                parent: Some(p.at.id),
                group,
                session: p.at.session,
            },
            running,
            deaf: p.deaf,
            children: if running {
                ChildGroup::Parents
            } else {
                p.children
            },
            job: if by_a_shell { self.newest } else { p.job },
            left: p.left,
        });
        self.live.len() - 1
    }

    fn end(&mut self, i: usize) {
        let p = self.live.remove(i);
        self.ended.retain(|e| e.parent != Some(p.at.id));
        if self.live.iter().any(|q| Some(q.at.id) == p.at.parent) {
            self.ended.push(p.at);
        }
        if self.inner == Some(p.at.id) {
            self.inner = None;
        }
    }

    fn set_group(&mut self, caller: usize, target: usize, group: u32) -> bool {
        let (c, t) = (self.live[caller].at, self.live[target].clone());
        let ended = self.ended.iter().copied();
        let r = jobctl::set_group(&c, &t.at, t.running, group, self.places(), ended);
        if r.is_ok() {
            self.live[target].at.group = group;
        }
        if r == Ok(true) {
            self.owner.founded(t.at.group, group);
        }
        r.is_ok()
    }

    /// The process `i` puts `group` in the foreground, if it may.
    fn foreground(&mut self, i: usize, group: u32) -> bool {
        let (c, exists, deaf) = (self.caller(i), self.exists(i, group), self.live[i].deaf);
        let orphaned = || jobctl::orphaned(c.group, self.places());
        if self.owner.access(&c, Use::Change, |_| deaf, orphaned) != Access::Go {
            return false;
        }
        let was = self.owner.foreground();
        let r = self.owner.set_foreground(&c, group, exists, self.newest);
        if r.is_err() {
            return false;
        }
        if let Some(inner) = self.inner.map(|id| self.index(id))
            && self.live[inner].at.group == group
            && self.live[inner].left
            && i != 0
        {
            // brought back by a program that can take the terminal from it now: it counts as a program
            self.inner = None;
        }
        let inner = self.inner.map(|id| &self.live[self.index(id)]);
        let shells = inner.filter(|p| !p.left).map(|p| p.at.group);
        if was != Some(group) && (group == SHELL || shells == Some(group)) {
            // a shell has the terminal back: what is not in its group, or in that of the first, is left
            for p in &mut self.live {
                p.left |= p.at.group != group && p.at.group != SHELL;
            }
        }
        true
    }

    /// The jobs in `group` are not left behind any more: who has the terminal gave it to them.
    fn given_to(&mut self, group: u32) {
        let there = self.live.iter().filter(|p| p.at.group == group);
        let jobs: Vec<u32> = there.map(|p| p.job).collect();
        for p in self.live.iter_mut().filter(|p| jobs.contains(&p.job)) {
            p.left = false;
        }
    }

    /// A shell starts a job of one or two processes, in one of the ways that shells have.
    fn start_job(&mut self, shell: usize) {
        let (forks, background) = (self.below(2) == 0, self.below(3) == 0);
        let first = self.child(shell, !forks);
        let id = self.live[first].at.id;
        let mut parts = vec![first];
        if forks {
            // each side does it, in any order
            let by = [shell, first][self.below(2)];
            assert!(self.set_group(by, first, id));
        }
        if self.below(2) == 0 {
            let next = if forks {
                let next = self.child(shell, false);
                let by = [shell, next][self.below(2)];
                assert!(self.set_group(by, next, id), "the second part cannot join");
                next
            } else {
                self.live[shell].children = ChildGroup::Join(id);
                let next = self.child(shell, true);
                self.live[shell].children = ChildGroup::New;
                next
            };
            assert_eq!(self.live[next].at.group, id);
            self.live[next].job = id;
            parts.push(next);
        }
        for &i in &parts {
            self.live[i].deaf = self.live[i].deaf && forks;
        }
        if !background {
            let stranger = self.live.iter().any(|p| p.left && p.at.group == id);
            assert!(!stranger, "it is in the next job");
            let by = if forks {
                [shell, first][self.below(2)]
            } else {
                shell
            };
            assert!(self.foreground(by, id), "a job cannot get the terminal");
        }
        let alone = parts.len() == 1;
        for i in parts {
            // or it stays a copy, as the shell's own part of a pipeline does
            self.live[i].running |= self.below(4) != 0;
        }
        if shell == 0 && alone && !background && self.inner.is_none() && self.below(3) == 0 {
            self.live[first].running = true;
            self.live[first].deaf = true;
            self.live[first].children = ChildGroup::New;
            self.inner = Some(id);
        }
    }

    fn shell_does_something(&mut self) {
        let mut i = 0;
        if let Some(id) = self.inner
            && self.below(3) != 0
        {
            i = self.index(id);
            if self.live[i].left {
                return;
            }
        }
        let own = self.live[i].at;
        if self.owner.foreground() != Some(own.group) {
            // its job has ended or is stopped
            assert!(self.foreground(i, own.group), "a shell cannot take it back");
            return;
        }
        let jobs: Vec<u32> = self
            .places()
            .filter(|p| {
                p.parent == Some(own.id) && p.group != own.group && p.session == own.session
            })
            .map(|p| p.group)
            .collect();
        if !jobs.is_empty() && self.below(3) == 0 {
            // fg
            let group = jobs[self.below(jobs.len())];
            assert!(self.foreground(i, group), "fg");
            self.given_to(group);
        } else {
            // no room: some come to an end by themselves
            while self.live.len() >= MOST {
                for _ in 0..MOST / 2 {
                    let any = 1 + self.below(self.live.len() - 1);
                    self.end(any);
                }
                if i != 0 {
                    return;
                }
            }
            self.start_job(i);
        }
    }

    /// Any other process does what it likes.
    fn program_does_something(&mut self) {
        if self.live.len() == 1 {
            return;
        }
        let i = 1 + self.below(self.live.len() - 1);
        let me = self.live[i].at;
        if self.inner == Some(me.id) {
            if self.below(20) == 0 {
                self.end(i);
            }
            return;
        }
        let other = self.below(self.live.len());
        let there = self.live[other].at.group;
        let some = [
            me.id,
            me.group,
            there,
            self.owner.foreground().unwrap_or(SHELL),
        ];
        let group = some[self.below(some.len())];
        match self.below(9) {
            0 | 1 if self.live.len() < MOST => {
                let running = self.below(2) == 0;
                self.child(i, running);
            }
            2 => self.live[i].running = true,
            3 => {
                let _ = self.set_group(i, i, group);
            }
            4 => {
                let _ = self.set_group(i, other, group);
            }
            5 => {
                let choices = [
                    ChildGroup::New,
                    ChildGroup::Parents,
                    ChildGroup::Join(group),
                ];
                self.live[i].children = choices[self.below(3)];
            }
            6 => {
                self.live[i].deaf = self.below(4) != 0;
            }
            7 if self.below(2) == 0 => self.end(i),
            7 => {
                let taken = |p: Process| p.group == me.id;
                let taken = self.places().any(taken) || self.ended.iter().copied().any(taken);
                if me.session != me.id && jobctl::may_start_session(taken).is_ok() {
                    self.live[i].at.session = me.id;
                    self.live[i].at.group = me.id;
                }
            }
            8 => {
                let left = self.live[i].left;
                let changed = self.foreground(i, group);
                assert!(!(left && changed), "{me:?} chose the foreground");
                if changed {
                    self.given_to(group);
                }
                self.tried += u32::from(left);
                self.done += u32::from(changed);
            }
            _ => {}
        }
    }

    /// Nobody who was left behind can read from the terminal or change it. Returns how many there are.
    fn check(&self) -> u32 {
        let mut left = 0;
        for i in (0..self.live.len()).filter(|&i| self.live[i].left) {
            let c = self.caller(i);
            for what in [Use::Read, Use::Change, Use::Resize] {
                for deaf in [false, true] {
                    for orphaned in [false, true] {
                        let got = self.owner.access(&c, what, |_| deaf, || orphaned);
                        assert_ne!(got, Access::Go, "{what:?}: {c:?}, {:?}", self.owner);
                    }
                }
            }
            left += 1;
        }
        left
    }
}

#[test]
fn what_a_command_left_running_gets_nothing_from_the_terminal() {
    let (mut left, mut tried, mut done) = (0, 0, 0);
    for seed in 1..=300 {
        let mut w = World::new(seed);
        let steps = std::panic::AssertUnwindSafe(|| {
            let mut left = 0;
            for _ in 0..1500 {
                if w.below(4) == 0 {
                    w.shell_does_something();
                } else {
                    w.program_does_something();
                }
                left += w.check();
            }
            left
        });
        match std::panic::catch_unwind(steps) {
            Ok(n) => left += n,
            Err(e) => {
                eprintln!("seed {seed}");
                std::panic::resume_unwind(e)
            }
        }
        tried += w.tried;
        done += w.done;
    }
    // it did happen
    println!("left {left}, tried {tried}, done {done}");
    assert!(left > 100_000 && tried > 1_000 && done > 1_000);
}

/// The seventeenth shell inside a shell cannot give its job the terminal, and keeps it.
#[test]
fn a_shell_too_deep_keeps_the_terminal() {
    let mut w = World::new(1);
    let mut shell = 0;
    for _ in 1..LENDERS {
        let job = w.child(shell, true);
        assert!(w.foreground(shell, w.live[job].at.group));
        w.live[job].children = ChildGroup::New;
        shell = job;
    }
    let own = w.live[shell].at.group;
    let job = w.child(shell, true);
    let group = w.live[job].at.group;
    assert!(!w.foreground(shell, group) && w.owner.foreground() == Some(own));
    assert!(w.foreground(0, SHELL));
}
