use crate::unit::{Ready, Restart, Unit};
use alloc::{string::String, vec::Vec};
use deskproto::supervise::Restarts;

/// Why a unit cannot be managed at all. The others are not affected, except those that need it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Problem {
    /// It needs a unit that does not exist, or that has a problem itself.
    Needs(String),
    /// It needs itself, directly or through others.
    Circle,
    /// It is to live and die with a unit that does not exist, that is itself or that it needs, or that has
    /// a partner already.
    With(String),
    /// Another unit has the name already.
    NameTaken,
    /// There are [crate::MAX_UNITS] already.
    TooMany,
}

/// Why a unit is not running and will not be started again by itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Failure {
    /// It is not to be started again after a failure. The status it ended with, if it ran.
    Once(Option<u64>),
    /// It failed again and again. The status it ended with last, if it ran.
    TooOften(Option<u64>),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// Not running: it was stopped, or something it needs is not there.
    Down,
    /// Running and not ready yet, since then.
    Starting(u64),
    Up,
    /// Asked to stop, or killed, at that time.
    Stopping {
        since: u64,
        killed: bool,
        /// It is ending because it failed, not because somebody wanted it to.
        failed: bool,
    },
    /// It failed and is started again at that time.
    Pausing(u64),
    /// It has done its work and ended with status 0.
    Finished,
    Failed(Failure),
}

/// What the service manager has to do to the unit with this number.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    /// Start it, then call [Manager::could_not_start] if that failed.
    Start(usize),
    /// Ask it to stop.
    Ask(usize),
    Kill(usize),
}

/// What somebody who looks up a unit's service is told.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lookup {
    /// It is there.
    Up,
    /// It will be: ask again.
    Soon,
    /// It will not be unless somebody starts it.
    Gone,
}

struct Entry {
    name: String,
    unit: Unit,
    /// Places in the list, all before this one's.
    needs: Vec<usize>,
    /// The place of the unit it lives and dies with.
    partner: Option<usize>,
    /// Its partner has been started, and it is to be started next.
    due: bool,
    state: State,
    /// It is to run.
    wanted: bool,
    /// It is to stop and then to start again.
    again: bool,
    restarts: Restarts,
}

impl Entry {
    fn runs(&self) -> bool {
        matches!(
            self.state,
            State::Starting(_) | State::Up | State::Stopping { .. }
        )
    }
    /// It is there for those that need it, and is to stay.
    fn serves(&self) -> bool {
        matches!(self.state, State::Up | State::Finished) && self.wanted && !self.again
    }
}

/// The units and what is to become of them. Tell it what happened, then carry out what [Manager::next]
/// says until it says nothing more, then wait for the next event, but not beyond [Manager::wake_at].
///
/// A unit runs only while all it needs is ready. When one of those ends or is to stop, the unit is
/// stopped first, and starts again when it is back. Two that live and die together need what either of them
/// needs, start one right after the other, and neither runs on without the other.
pub struct Manager {
    /// Those that are needed come before those that need them.
    list: Vec<Entry>,
}

impl Manager {
    /// Puts the units in order. Those that cannot be managed come back with the reason.
    pub fn new(units: Vec<(String, Unit)>) -> (Manager, Vec<(String, Problem)>) {
        let mut bad = Vec::new();
        let mut left: Vec<(String, Unit)> = Vec::new();
        for (name, unit) in units {
            if left.iter().any(|(n, _)| *n == name) {
                bad.push((name, Problem::NameTaken));
            } else if left.len() == crate::MAX_UNITS {
                bad.push((name, Problem::TooMany));
            } else {
                left.push((name, unit));
            }
        }
        let pairs = pair_up(&mut left, &mut bad);
        let mut list: Vec<Entry> = Vec::new();
        // each round takes the first unit whose needs are all in the list
        while let Some(i) = left.iter().position(|(_, u)| {
            u.needs
                .iter()
                .all(|need| list.iter().any(|e| e.name == *need))
        }) {
            let (name, unit) = left.remove(i);
            let needs = (0..list.len())
                .filter(|&e| unit.needs.contains(&list[e].name))
                .collect();
            list.push(Entry {
                name,
                unit,
                needs,
                partner: None,
                due: false,
                state: State::Down,
                wanted: true,
                again: false,
                restarts: Restarts::default(),
            });
        }
        // both of a pair need the same, so they are both here or both not
        for (a, b) in pairs {
            let place = |n: &str| list.iter().position(|e| e.name == n);
            if let (Some(a), Some(b)) = (place(&a), place(&b)) {
                list[a].partner = Some(b);
                list[b].partner = Some(a);
            }
        }
        // The rest needs something that is not there, or is in a circle, or needs one of those. Taking
        // out whatever has a need that is nowhere leaves the circles and what hangs on them.
        while let Some((i, need)) = left.iter().enumerate().find_map(|(i, (_, u))| {
            let nowhere = |n: &&String| {
                !list.iter().any(|e| e.name == **n) && !left.iter().any(|(l, _)| l == *n)
            };
            Some((i, u.needs.iter().find(nowhere)?.clone()))
        }) {
            bad.push((left.remove(i).0, Problem::Needs(need)));
        }
        while let Some(i) = left.iter().position(|(name, _)| reaches(&left, name, name)) {
            // all of one circle, before what only leads to it
            let circle: Vec<String> = left
                .iter()
                .map(|(n, _)| n)
                .filter(|n| reaches(&left, &left[i].0, n) && reaches(&left, n, &left[i].0))
                .cloned()
                .collect();
            left.retain(|(n, _)| !circle.contains(n));
            bad.extend(circle.into_iter().map(|n| (n, Problem::Circle)));
        }
        for (name, unit) in left {
            let missing = |n: &&String| !list.iter().any(|e| e.name == **n);
            let need = unit.needs.iter().find(missing).cloned().unwrap_or_default();
            bad.push((name, Problem::Needs(need)));
        }
        (Manager { list }, bad)
    }

    pub fn len(&self) -> usize {
        self.list.len()
    }
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }
    pub fn find(&self, name: &str) -> Option<usize> {
        self.list.iter().position(|e| e.name == name)
    }
    pub fn name(&self, i: usize) -> &str {
        &self.list[i].name
    }
    pub fn unit(&self, i: usize) -> &Unit {
        &self.list[i].unit
    }
    pub fn state(&self, i: usize) -> State {
        self.list[i].state
    }

    /// The unit it waits for: one it needs that is not ready.
    pub fn waits_for(&self, i: usize) -> Option<usize> {
        let e = &self.list[i];
        let waits = e.wanted && e.state == State::Down;
        e.needs
            .iter()
            .copied()
            .find(|n| waits && !self.list[*n].serves())
    }

    pub fn lookup(&self, i: usize) -> Lookup {
        // For each up to this one, whether it serves and will go on to, and whether it will at some time.
        // What it needs comes before it.
        let mut seen: Vec<(bool, bool)> = Vec::with_capacity(i + 1);
        for e in &self.list[..=i] {
            let stays = e.serves() && e.needs.iter().all(|n| seen[*n].0);
            let comes = e.wanted
                && !matches!(e.state, State::Failed(_))
                && e.needs.iter().all(|n| seen[*n].1);
            // its partner needs the same, so only the partner itself is looked at
            let partner = e.partner.map(|n| &self.list[n]);
            let stays =
                stays && partner.is_none_or(|b| (b.runs() || b.due) && b.wanted && !b.again);
            let comes = comes
                && partner.is_none_or(|b| {
                    b.wanted && !matches!(b.state, State::Failed(_) | State::Finished)
                });
            seen.push((stays, comes));
        }
        match (self.list[i].state, seen[i]) {
            (State::Up, (true, _)) => Lookup::Up,
            (State::Finished, (true, _)) | (_, (_, false)) => Lookup::Gone,
            _ => Lookup::Soon,
        }
    }

    /// Somebody wants it to run, and with it what it needs. One that was given up gets all its tries again.
    pub fn start(&mut self, i: usize) {
        let mut wanted = alloc::vec![false; self.list.len()];
        wanted[i] = true;
        // what a unit needs comes before it, and so does what its partner needs (it is the same), so every
        // one is marked before its turn; a partner that comes after it is marked before the walk starts
        let last = self.list[i].partner.map_or(i, |b| b.max(i));
        for n in (0..=last).rev() {
            if self.list[n].partner.is_some_and(|b| wanted[b]) {
                wanted[n] = true;
            }
            let asked = n == i || self.list[n].partner == Some(i);
            let there = self.both(n).all(|n| self.list[n].serves());
            let e = &mut self.list[n];
            if !wanted[n] || !asked && there {
                continue;
            }
            e.needs.iter().for_each(|need| wanted[*need] = true);
            e.wanted = true;
            if matches!(
                e.state,
                State::Failed(_) | State::Finished | State::Pausing(_)
            ) {
                e.state = State::Down;
                e.restarts = Restarts::default();
            }
        }
    }

    /// Somebody wants it not to run. What needs it stops before it does.
    pub fn stop(&mut self, i: usize) {
        for n in self.both(i) {
            let e = &mut self.list[n];
            e.wanted = false;
            e.again = false;
            e.due = false;
            if !e.runs() {
                e.state = State::Down;
            }
        }
    }

    /// The unit, and its partner if it has one.
    fn both(&self, i: usize) -> impl Iterator<Item = usize> + use<> {
        [Some(i), self.list[i].partner].into_iter().flatten()
    }

    /// Stops it, if it runs, and starts it.
    pub fn restart(&mut self, i: usize) {
        self.start(i);
        for n in self.both(i) {
            let e = &mut self.list[n];
            e.again = e.runs();
        }
    }

    /// Everything stops, what needs something before what it needs.
    pub fn stop_all(&mut self) {
        (0..self.list.len()).for_each(|i| self.stop(i));
    }

    /// Nothing runs any more.
    pub fn all_down(&self) -> bool {
        !self.list.iter().any(Entry::runs)
    }

    /// The unit says that it is ready. Only one that is starting can become ready.
    pub fn ready(&mut self, i: usize, now: u64) {
        let e = &mut self.list[i];
        if matches!(e.state, State::Starting(_)) {
            e.state = State::Up;
            e.restarts.ready(now);
        }
    }

    /// Its process has ended, with this status.
    pub fn ended(&mut self, i: usize, status: u64, now: u64) {
        let e = &mut self.list[i];
        if !e.runs() {
            return;
        }
        // whoever asked for a stop or another start gets that, however it ended
        if core::mem::take(&mut e.again) || !e.wanted {
            e.state = State::Down;
            return;
        }
        match e.state {
            State::Stopping { failed: false, .. } => e.state = State::Down,
            State::Stopping { .. } => self.failed(i, Some(status), now),
            _ if status == 0 && e.unit.restart != Restart::Always => e.state = State::Finished,
            _ => self.failed(i, Some(status), now),
        }
    }

    /// It could not be started.
    pub fn could_not_start(&mut self, i: usize, now: u64) {
        if matches!(self.list[i].state, State::Starting(_) | State::Up) {
            self.failed(i, None, now);
        }
    }

    /// It was not started and will not be, whatever is tried: it stays down until somebody starts it.
    pub fn refused(&mut self, i: usize) {
        if matches!(self.list[i].state, State::Starting(_) | State::Up) {
            self.not_begun(i, State::Failed(Failure::Once(None)));
        }
    }

    /// It could not be started now, through no fault of its own: the next try is at `until`, and this one
    /// does not count.
    pub fn postpone(&mut self, i: usize, until: u64) {
        if matches!(self.list[i].state, State::Starting(_) | State::Up) {
            self.not_begun(i, State::Pausing(until));
        }
    }

    fn not_begun(&mut self, i: usize, state: State) {
        // its partner is not started for a run that is over
        if let Some(b) = self.list[i].partner {
            self.list[b].due = false;
        }
        self.list[i].state = state;
    }

    /// Goes on from where `old` was, for every unit that is the same in both: what runs goes on, and what was
    /// stopped stays stopped. Whatever else `old` had must not run any more.
    pub fn go_on_from(&mut self, old: Manager) {
        for o in old.list {
            let same = |e: &&mut Entry| e.name == o.name && e.unit == o.unit;
            if let Some(e) = self.list.iter_mut().find(same) {
                e.state = o.state;
                e.wanted = o.wanted;
                e.again = o.again;
                e.due = o.due;
                e.restarts = o.restarts;
            }
        }
    }

    /// Whether it is to run, now or as soon as it can.
    pub fn wanted(&self, i: usize) -> bool {
        self.list[i].wanted
    }

    fn failed(&mut self, i: usize, status: Option<u64>, now: u64) {
        // its partner is not started for a run that is over
        if let Some(b) = self.list[i].partner {
            self.list[b].due = false;
        }
        let e = &mut self.list[i];
        e.state = if e.unit.restart == Restart::Never {
            State::Failed(Failure::Once(status))
        } else {
            match e.restarts.failed(now) {
                Some(pause) => State::Pausing(now.saturating_add(pause)),
                None => State::Failed(Failure::TooOften(status)),
            }
        };
    }

    /// The next thing to do, if there is one now. It counts as done from here on.
    pub fn next(&mut self, now: u64) -> Option<Action> {
        // work that was done is to be done again when what it was done for has gone and come back; what
        // needs that work finds out below, so this goes from the front
        for i in 0..self.list.len() {
            let e = &self.list[i];
            if e.state == State::Finished && !e.needs.iter().all(|n| self.list[*n].serves()) {
                self.list[i].state = State::Down;
            }
        }
        // stopping goes from the end, so that whatever needs a unit has been looked at before it
        for i in (0..self.list.len()).rev() {
            let e = &self.list[i];
            let served = e.needs.iter().all(|n| self.list[*n].serves());
            let in_use = self.list[i + 1..]
                .iter()
                .any(|d| d.needs.contains(&i) && d.runs());
            // alone: its partner has ended, or never started
            let alone = e
                .partner
                .is_some_and(|b| !self.list[b].runs() && !self.list[b].due);
            let leaves = !e.wanted || e.again || !served || alone;
            let (start_ms, stop_ms) = (e.unit.start_ms, e.unit.stop_ms);
            let e = &mut self.list[i];
            match e.state {
                State::Starting(_) | State::Up if leaves && !in_use => {
                    let killed = stop_ms == 0;
                    e.state = State::Stopping {
                        since: now,
                        killed,
                        failed: false,
                    };
                    return Some(if killed {
                        Action::Kill(i)
                    } else {
                        Action::Ask(i)
                    });
                }
                State::Starting(since) if now >= since.saturating_add(start_ms) => {
                    e.state = State::Stopping {
                        since: now,
                        killed: true,
                        failed: true,
                    };
                    return Some(Action::Kill(i));
                }
                State::Stopping {
                    since,
                    killed: false,
                    failed,
                } if now >= since.saturating_add(stop_ms) => {
                    e.state = State::Stopping {
                        since,
                        killed: true,
                        failed,
                    };
                    return Some(Action::Kill(i));
                }
                State::Pausing(until) if now >= until => e.state = State::Down,
                _ => {}
            }
        }
        // the second of a pair comes right after the first
        if let Some(i) = self.list.iter().position(|e| e.due) {
            return Some(self.begin(i, now));
        }
        for i in 0..self.list.len() {
            let ready = |e: &Entry| {
                e.state == State::Down && e.wanted && e.needs.iter().all(|n| self.list[*n].serves())
            };
            if self.both(i).all(|n| ready(&self.list[n])) {
                if let Some(b) = self.list[i].partner {
                    self.list[b].due = true;
                }
                return Some(self.begin(i, now));
            }
        }
        None
    }

    fn begin(&mut self, i: usize, now: u64) -> Action {
        let e = &mut self.list[i];
        e.due = false;
        e.again = false;
        e.state = State::Starting(now);
        if e.unit.ready == Ready::Started {
            self.ready(i, now);
        }
        Action::Start(i)
    }

    /// When [Manager::next] can have something to do although nothing happened until then.
    pub fn wake_at(&self) -> Option<u64> {
        self.list
            .iter()
            .filter_map(|e| match e.state {
                State::Starting(since) => Some(since.saturating_add(e.unit.start_ms)),
                State::Stopping {
                    since,
                    killed: false,
                    ..
                } => Some(since.saturating_add(e.unit.stop_ms)),
                State::Pausing(until) => Some(until),
                _ => None,
            })
            .min()
    }
}

/// Whether `from` needs `to`, directly or through others in the list.
fn reaches(units: &[(String, Unit)], from: &str, to: &str) -> bool {
    let mut seen: Vec<&str> = Vec::new();
    let mut open: Vec<&str> = alloc::vec![from];
    while let Some(name) = open.pop() {
        for need in units
            .iter()
            .filter(|(n, _)| n == name)
            .flat_map(|(_, u)| &u.needs)
        {
            if need == to {
                return true;
            }
            if !seen.contains(&need.as_str()) {
                seen.push(need);
                open.push(need);
            }
        }
    }
    false
}

/// Finds the pairs, and gives both of each what either needs. Whoever needs one of a pair needs both: it is
/// stopped before either of them, and a start of it starts both.
fn pair_up(
    units: &mut Vec<(String, Unit)>,
    bad: &mut Vec<(String, Problem)>,
) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut i = 0;
    while i < units.len() {
        let (name, unit) = &units[i];
        let Some(with) = unit.with.clone() else {
            i += 1;
            continue;
        };
        let name = name.clone();
        let taken = |n: &String| pairs.iter().any(|(a, b)| a == n || b == n);
        let other = units.iter().position(|(n, _)| *n == with);
        let fits = |b: usize| {
            let theirs = &units[b].1;
            // said by one of them or by both
            b != i
                && theirs.with.as_ref().is_none_or(|w| *w == name)
                && !unit.needs.contains(&with)
                && !theirs.needs.contains(&name)
        };
        let known = pairs.iter().any(|(a, b)| *a == with && *b == name);
        match other.filter(|b| known || fits(*b) && !taken(&with) && !taken(&name)) {
            Some(_) if known => {}
            Some(b) => {
                let mut needs = unit.needs.clone();
                for n in &units[b].1.needs {
                    if !needs.contains(n) {
                        needs.push(n.clone());
                    }
                }
                units[i].1.needs = needs.clone();
                units[b].1.needs = needs;
                pairs.push((name, with));
            }
            None => {
                units.remove(i);
                bad.push((name, Problem::With(with)));
                continue;
            }
        }
        i += 1;
    }
    for (a, b) in &pairs {
        for (name, unit) in units.iter_mut() {
            let (has_a, has_b) = (unit.needs.contains(a), unit.needs.contains(b));
            if has_a != has_b && name != a && name != b {
                unit.needs.push(if has_a { b.clone() } else { a.clone() });
            }
        }
    }
    pairs
}
