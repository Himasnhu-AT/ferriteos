//! Whose turn it is to talk to the file service.
//!
//! The processes that came from one another by fork share one session, which carries one request at a
//! time: the data of a request and of its answer are in one buffer. A thread asks for a turn, waits
//! until those before it are done, sends its requests and takes the answer to each.
//!
//! A thread can be killed at any point of that. What it had asked is answered all the same, and the
//! answer must not be taken for that to the next request. So [Turns] remembers that an answer is owed,
//! and whoever comes next waits for it first and drops it.
use alloc::collections::VecDeque;

/// What must happen when an answer comes that nobody wants any more.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Owed {
    /// Nothing.
    Answer,
    /// If it says that a file was opened, that file has to be closed: its number is in the answer and
    /// nobody else knows it.
    File,
}

/// What [Turns::enter] says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Entry {
    /// It is the caller's turn, until it calls [Turns::leave].
    Yours,
    /// It is not yet: the caller waits and asks again.
    Wait,
    /// The caller has the turn already. Going on would mix two requests up.
    Nested,
}

/// The threads that want a turn, by id, in the order in which they came.
#[derive(Default)]
pub struct Turns {
    holder: Option<u32>,
    /// The holder has been told so: a turn is handed on before the thread it goes to runs.
    begun: bool,
    waiting: VecDeque<u32>,
    owed: Option<Owed>,
}

impl Turns {
    pub const fn new() -> Turns {
        Turns {
            holder: None,
            begun: false,
            waiting: VecDeque::new(),
            owed: None,
        }
    }

    /// Asks for a turn, or looks again whether it has come.
    pub fn enter(&mut self, id: u32) -> Entry {
        match self.holder {
            Some(h) if h == id && self.begun => return Entry::Nested,
            Some(h) if h != id => {
                if !self.waiting.contains(&id) {
                    self.waiting.push_back(id);
                }
                return Entry::Wait;
            }
            // a turn is handed on by leave: if nobody has it, nobody waits
            _ => self.holder = Some(id),
        }
        self.begun = true;
        Entry::Yours
    }

    /// Ends the turn of `id`, or takes it out of the queue. Returns whose turn it is now, if that
    /// changed: that thread has to be woken.
    pub fn leave(&mut self, id: u32) -> Option<u32> {
        if self.holder != Some(id) {
            self.waiting.retain(|w| *w != id);
            return None;
        }
        self.holder = self.waiting.pop_front();
        self.begun = false;
        if self.waiting.is_empty() {
            // the queue of a busy moment is not kept
            self.waiting = VecDeque::new();
        }
        self.holder
    }

    /// The holder has sent a request.
    pub fn asked(&mut self, owed: Owed) {
        self.owed = Some(owed);
    }

    /// The holder has the answer.
    pub fn answered(&mut self) {
        self.owed = None;
    }

    /// What the service still has to answer. At the start of a turn that is the request of a thread
    /// that did not live to see the answer.
    pub fn owed(&self) -> Option<Owed> {
        self.owed
    }
}

#[cfg(test)]
mod tests {
    use super::Entry::*;
    use super::*;

    #[test]
    fn turns_come_in_order_and_are_handed_on() {
        let mut t = Turns::new();
        assert_eq!(t.enter(1), Yours);
        assert_eq!(t.enter(1), Nested, "a turn within a turn is a mistake");
        assert_eq!(t.enter(2), Wait);
        assert_eq!(t.enter(3), Wait);
        assert_eq!(t.enter(2), Wait, "asking again does not lose the place");
        assert_eq!(t.leave(1), Some(2));
        // the turn is 2's although 2 has not run yet: nobody can get in between
        assert_eq!(t.enter(1), Wait);
        assert_eq!(t.enter(2), Yours);
        assert_eq!(t.leave(2), Some(3));
        assert_eq!(t.leave(3), Some(1));
        assert_eq!(t.leave(1), None);
        assert_eq!(t.enter(4), Yours);
    }

    #[test]
    fn a_thread_that_gives_up_is_passed_over() {
        let mut t = Turns::new();
        assert_eq!(t.enter(1), Yours);
        for id in 2..5 {
            assert_eq!(t.enter(id), Wait);
        }
        // while it waits
        assert_eq!(t.leave(3), None);
        assert_eq!(t.leave(1), Some(2));
        // when the turn was handed to it just before
        assert_eq!(t.leave(2), Some(4));
        // and a stranger ends nobody's turn
        assert_eq!(t.leave(9), None);
        assert_eq!(t.enter(4), Yours);
        assert_eq!(t.leave(4), None);
    }

    #[test]
    fn an_answer_stays_owed_over_the_end_of_a_turn() {
        let mut t = Turns::new();
        assert_eq!(t.enter(1), Yours);
        assert_eq!(t.owed(), None);
        t.asked(Owed::Answer);
        t.answered();
        t.asked(Owed::File);
        assert_eq!(t.enter(2), Wait);
        assert_eq!(t.leave(1), Some(2));
        assert_eq!(t.owed(), Some(Owed::File));
        // it is taken once
        t.answered();
        assert_eq!(t.leave(2), None);
        assert_eq!(t.enter(3), Yours);
        assert_eq!(t.owed(), None);
    }

    /// Whatever threads do and whenever they die, one has the turn at a time, nobody is forgotten and
    /// no answer is taken for another.
    #[test]
    fn no_answer_is_taken_for_another() {
        let mut x = 1u64;
        let mut random = |n: u64| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (x >> 33) % n
        };
        let mut t = Turns::new();
        // the service answers in order: (number of the request)
        let mut answers: VecDeque<u32> = VecDeque::new();
        let mut asked = 0;
        // what each thread waits for: a turn, or the answer to this request
        let mut threads: Vec<(u32, Option<u32>)> = Vec::new();
        let mut next_id = 0;
        let mut done = 0;
        for _ in 0..200_000 {
            if threads.len() < 5 {
                next_id += 1;
                threads.push((next_id, None));
            }
            let i = random(threads.len() as u64) as usize;
            let (id, waits) = threads[i];
            if random(8) == 0 {
                t.leave(id);
                threads.remove(i);
                continue;
            }
            match waits {
                None if t.enter(id) == Yours => {
                    if t.owed().is_some() {
                        assert_eq!(answers.len(), 1);
                        answers.pop_front();
                        t.answered();
                    }
                    asked += 1;
                    answers.push_back(asked);
                    t.asked(Owed::Answer);
                    threads[i].1 = Some(asked);
                }
                None => assert!(t.holder.is_some_and(|h| threads.iter().any(|t| t.0 == h))),
                Some(request) => {
                    assert_eq!(t.enter(id), Nested, "the turn was lost");
                    assert_eq!(answers.pop_front(), Some(request));
                    assert!(answers.is_empty());
                    t.answered();
                    t.leave(id);
                    threads.remove(i);
                    done += 1;
                }
            }
        }
        assert!(done > 1000, "{done}");
    }
}
