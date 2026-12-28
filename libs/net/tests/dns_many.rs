//! Many name lookups at the same time: each gets its own answer, and no job can take all the places.
mod common;
use common::world::World;
use common::*;
use net::dns::{
    self, FIRST_QUERIES, JOB_QUERIES, MAX_QUERIES, Queries, RESERVED_QUERIES, UNCLAIMED_MS,
};
use net::rng::ChaCha20Rng;
use net::stack::Completion;
use net::{Error, Event, Owner};
use std::collections::{HashSet, VecDeque};

fn owner(process: u32, job: u32) -> Owner {
    Owner {
        process,
        job,
        user: None,
        system: false,
    }
}

const SYSTEM: Owner = Owner {
    process: 1,
    job: 1,
    user: None,
    system: true,
};

/// A configured stack whose DNS server says nothing by itself.
fn silent() -> World {
    let mut w = World::new();
    w.run(100);
    assert!(w.stack.configured());
    w.dns_answer = None;
    w
}

struct Query {
    id: u16,
    port: u16,
    to: ([u8; 4], u16),
    name: String,
}

/// The queries the stack has sent since frame `from`.
fn queries(w: &World, from: usize) -> Vec<Query> {
    let word = |f: &[u8], i: usize| u16::from_be_bytes([f[i], f[i + 1]]);
    w.sent[from..]
        .iter()
        .filter(|f| f[12..14] == [8, 0] && f[23] == 17 && word(f, 34) >= 49152)
        .map(|f| {
            let (mut name, mut i) = (Vec::new(), 54);
            while f[i] != 0 {
                let l = usize::from(f[i]);
                name.push(std::str::from_utf8(&f[i + 1..=i + l]).unwrap());
                i += l + 1;
            }
            Query {
                id: word(f, 42),
                port: word(f, 34),
                to: ([f[30], f[31], f[32], f[33]], word(f, 36)),
                name: name.join("."),
            }
        })
        .collect()
}

fn answer(w: &mut World, id: u16, port: u16, name: &str, addr: [u8; 4]) {
    let m = dns_response(id, 0x8180, name, &[(PTR_Q, 1, addr.to_vec())]);
    w.deliver(&udp_frame(US, GW_MAC, DNS, IP, 53, port, &m));
}

fn done(addr: [u8; 4]) -> Completion<Result<dns::Answer, Error>> {
    Completion::Done(Ok(dns::Answer { addr, ttl: 300 }))
}

#[test]
fn ten_programs_resolve_names_at_the_same_time() {
    let mut w = silent();
    let from = w.sent.len();
    let tickets: Vec<u64> = (0..10)
        .map(|p| {
            w.stack
                .resolve_for(w.now, &format!("n{p}.test"), owner(100 + p, 7))
                .unwrap()
        })
        .collect();
    w.run(50);
    let asked = queries(&w, from);
    assert_eq!(asked.len(), 10, "all of them are out before any answer");
    for (i, q) in asked.iter().enumerate() {
        assert_eq!(q.name, format!("n{i}.test"));
        assert_eq!(q.to, (DNS, 53));
        assert!(asked[..i].iter().all(|o| o.port != q.port));
    }
    assert!(asked.iter().any(|q| q.id != asked[0].id));
    // the answers come in another order
    for (i, q) in asked.iter().enumerate().rev() {
        assert_eq!(w.stack.take_dns(tickets[i]), Completion::Pending);
        answer(&mut w, q.id, q.port, &q.name, [10, 1, i as u8, 7]);
    }
    for (i, t) in tickets.iter().enumerate() {
        assert_eq!(w.stack.take_dns(*t), done([10, 1, i as u8, 7]));
        assert_eq!(w.stack.take_dns(*t), Completion::Gone);
    }
}

#[test]
fn an_answer_counts_only_for_the_query_it_belongs_to() {
    let mut w = silent();
    let from = w.sent.len();
    let a = w.stack.resolve(w.now, "a.test").unwrap();
    let b = w.stack.resolve(w.now, "b.test").unwrap();
    w.run(50);
    let q = queries(&w, from);
    // the answer to one, sent to the port of the other
    assert_ne!(q[0].id, q[1].id);
    answer(&mut w, q[0].id, q[1].port, "a.test", [6, 6, 6, 6]);
    assert_eq!(w.stack.take_dns(a), Completion::Pending);
    assert_eq!(w.stack.take_dns(b), Completion::Pending);
    // cancelling one leaves the other
    w.stack.cancel_resolve(w.now, a);
    assert_eq!(w.stack.take_dns(a), Completion::Gone);
    answer(&mut w, q[0].id, q[0].port, "a.test", [6, 6, 6, 6]);
    answer(&mut w, q[1].id, q[1].port, "b.test", [10, 0, 0, 2]);
    assert_eq!(w.stack.take_dns(a), Completion::Gone);
    assert_eq!(w.stack.take_dns(b), done([10, 0, 0, 2]));
}

#[test]
fn a_job_has_a_limit_and_the_last_places_are_for_system_processes() {
    let mut w = silent();
    let ask = |w: &mut World, who| w.stack.resolve_for(w.now, "x.test", who);
    let first = ask(&mut w, owner(10, 7)).unwrap();
    for p in 1..JOB_QUERIES as u32 {
        ask(&mut w, owner(10 + p, 7)).unwrap();
    }
    assert_eq!(ask(&mut w, owner(99, 7)), Err(Error::Busy));
    // the next job leaves some for jobs that have none, which get one each
    for _ in JOB_QUERIES..MAX_QUERIES - RESERVED_QUERIES - FIRST_QUERIES {
        ask(&mut w, owner(200, 8)).unwrap();
    }
    assert_eq!(ask(&mut w, owner(200, 8)), Err(Error::Busy));
    for job in 0..FIRST_QUERIES as u32 {
        ask(&mut w, owner(400 + job, 20 + job)).unwrap();
        assert_eq!(ask(&mut w, owner(500 + job, 20 + job)), Err(Error::Busy));
    }
    assert_eq!(ask(&mut w, owner(300, 9)), Err(Error::Busy));
    for _ in 0..RESERVED_QUERIES {
        ask(&mut w, SYSTEM).unwrap();
    }
    assert_eq!(ask(&mut w, SYSTEM), Err(Error::Busy));
    // a bad name is a bad name also when there is no room
    assert_eq!(
        w.stack.resolve_for(w.now, "a..b", SYSTEM),
        Err(Error::BadName)
    );
    // one place comes free: it goes to whoever may have it
    w.stack.cancel_resolve(w.now, first);
    assert_eq!(ask(&mut w, owner(300, 9)), Err(Error::Busy));
    ask(&mut w, SYSTEM).unwrap();
    // and when the queries have timed out and were collected, all are free
    w.run(8000);
    w.now += UNCLAIMED_MS;
    ask(&mut w, owner(300, 9)).unwrap();
}

#[test]
fn no_two_running_queries_have_the_same_port() {
    let mut q = Queries::new(&mut ChaCha20Rng::from_seed([7; 32]));
    let mut out = [0u8; 512];
    let mut running = VecDeque::new();
    let mut ports = [None; MAX_QUERIES];
    // each draws one of 16384 ports while 15 are in use: two would often be the same by chance
    for _ in 0..20_000 {
        if running.len() == JOB_QUERIES {
            q.cancel(0, running.pop_front().unwrap());
        }
        running.push_back(q.start(0, b"x.test", owner(1, 7)).unwrap());
        // only the new one has something to send; it has the place of the one that was cancelled
        let mut sent = (0..MAX_QUERIES).filter_map(|i| Some((i, q.poll(i, 0, &mut out)?.1)));
        let (i, port) = sent.next().unwrap();
        assert_eq!(sent.next(), None);
        ports[i] = Some(port);
        let distinct: HashSet<u16> = ports.iter().flatten().copied().collect();
        assert_eq!(distinct.len(), running.len());
    }
}

#[test]
fn an_answer_waits_for_its_owner_but_not_for_ever() {
    let mut w = silent();
    w.dns_answer = Some([10, 9, 9, 9]);
    let tickets: Vec<u64> = (0..JOB_QUERIES)
        .map(|_| w.stack.resolve(w.now, "x.test").unwrap())
        .collect();
    w.run(100);
    // answered, not collected: the places are still taken
    assert_eq!(w.stack.resolve(w.now, "y.test"), Err(Error::Busy));
    w.now += UNCLAIMED_MS - 200;
    assert_eq!(w.stack.resolve(w.now, "y.test"), Err(Error::Busy));
    assert_eq!(w.stack.take_dns(tickets[3]), done([10, 9, 9, 9]));
    let y = w.stack.resolve(w.now, "y.test").unwrap();
    w.now += 200;
    w.stack.resolve(w.now, "z.test").unwrap();
    assert_eq!(w.stack.take_dns(tickets[4]), Completion::Gone);
    assert_eq!(w.stack.take_dns(y), Completion::Pending);
}

#[test]
fn each_query_has_its_own_retries_and_timeout() {
    let mut w = silent();
    let from = w.sent.len();
    let early = w.stack.resolve(w.now, "early.test").unwrap();
    w.run(3000);
    let late = w.stack.resolve(w.now, "late.test").unwrap();
    w.run(4500);
    assert_eq!(
        w.stack.take_dns(early),
        Completion::Done(Err(Error::Timeout))
    );
    assert_eq!(w.stack.take_dns(late), Completion::Pending);
    w.run(3000);
    assert_eq!(
        w.stack.take_dns(late),
        Completion::Done(Err(Error::Timeout))
    );
    let count = |name| queries(&w, from).iter().filter(|q| q.name == name).count();
    assert_eq!(count("early.test"), usize::from(dns::MAX_SENDS));
    assert_eq!(count("late.test"), usize::from(dns::MAX_SENDS));
}

#[test]
fn losing_the_lease_ends_every_query() {
    let mut w = World::new();
    w.dhcp_lease_s = 20;
    w.run(100);
    w.dns_answer = None;
    w.dhcp_server = false;
    w.run(18_000);
    assert!(w.stack.configured());
    let tickets: Vec<u64> = (0..JOB_QUERIES)
        .map(|_| w.stack.resolve(w.now, "x.test").unwrap())
        .collect();
    w.run(3000);
    assert!(!w.stack.configured());
    // the kernel logs it; the many outcomes must not push it out of the event queue
    assert!(w.events.contains(&Event::LeaseLost));
    for t in tickets {
        assert_eq!(
            w.stack.take_dns(t),
            Completion::Done(Err(Error::NotConfigured))
        );
    }
}

#[test]
fn another_server_can_be_named_with_its_port() {
    let mut w = silent();
    w.stack.set_dns_server(Some((GW, 5300)));
    let from = w.sent.len();
    let t = w.stack.resolve(w.now, "x.test").unwrap();
    w.run(50);
    let q = queries(&w, from);
    assert_eq!(q[0].to, (GW, 5300));
    // the lease's server is not believed now, nor the right host from another port
    answer(&mut w, q[0].id, q[0].port, "x.test", [6, 6, 6, 6]);
    let m = dns_response(q[0].id, 0x8180, "x.test", &[(PTR_Q, 1, vec![10, 0, 0, 9])]);
    w.deliver(&udp_frame(US, GW_MAC, GW, IP, 53, q[0].port, &m));
    assert_eq!(w.stack.take_dns(t), Completion::Pending);
    w.deliver(&udp_frame(US, GW_MAC, GW, IP, 5300, q[0].port, &m));
    assert_eq!(w.stack.take_dns(t), done([10, 0, 0, 9]));
}
