//! Many connections at once, and who may have how many: the table, the limits per process and per
//! job, and the reserve for system processes.
mod tcp_common;
use net::Error;
use net::tcp::{Config, MAX_BACKLOG, MAX_SOCKETS, Owner, SockId, State, Tcp};
use tcp_common::*;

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

fn limited(per_process: usize, per_job: usize, system_reserve: usize) -> Config {
    Config {
        msl_ms: 500,
        per_process,
        per_job,
        per_user: usize::MAX,
        system_reserve,
        ..Config::default()
    }
}

fn engine(cfg: Config, sockets: usize, sd: u8) -> Tcp {
    Tcp::new(cfg, storage_of(sockets, 2048, 2048), seed(sd)).unwrap()
}

/// A client without limits and a server with `cfg`, both with tables of `sockets`.
fn duo(cfg: Config, sockets: usize) -> Duo {
    Duo::of(
        engine(limited(999, 999, 0), sockets, 1),
        engine(cfg, sockets, 2),
    )
}

fn listener(t: &mut Tcp, who: Owner, port: u16, backlog: usize) -> SockId {
    let l = t.open_for(who).unwrap();
    t.bind(l, [0; 4], port).unwrap();
    t.listen(l, backlog).unwrap();
    l
}

fn knock(d: &mut Duo, port: u16) -> SockId {
    let c = d.a.open().unwrap();
    d.a.connect(c, d.now, A_IP, (B_IP, port)).unwrap();
    c
}

#[test]
fn two_hundred_and_fifty_six_connections_carry_their_own_data_at_once() {
    const N: usize = 256;
    let mut d = duo(limited(MAX_SOCKETS, MAX_SOCKETS, 0), MAX_SOCKETS);
    let l = listener(&mut d.b, owner(5, 5), 80, MAX_BACKLOG);
    let mut pairs: Vec<(SockId, SockId)> = Vec::new();
    while pairs.len() < N {
        let batch: Vec<SockId> = (0..MAX_BACKLOG.min(N - pairs.len()))
            .map(|_| knock(&mut d, 80))
            .collect();
        d.run(30);
        for _ in &batch {
            let (s, (_, port)) = d.b.accept(l).unwrap();
            let c = *batch
                .iter()
                .find(|c| d.a.status(**c).unwrap().local.1 == port)
                .expect("the accepted connection is one of ours");
            pairs.push((c, s));
        }
    }
    let up = |t: &Tcp, id: SockId| t.status(id).unwrap().state == State::Established;
    assert!(pairs.iter().all(|(c, s)| up(&d.a, *c) && up(&d.b, *s)));
    // different data on every connection, both ways, all of it queued before any is read
    let data = |i: usize, back: bool| pattern(1500 + i, (i as u8) ^ if back { 0x55 } else { 0 });
    for (i, (c, s)) in pairs.iter().enumerate() {
        assert_eq!(d.a.send(*c, &data(i, false)), Ok(1500 + i));
        assert_eq!(d.b.send(*s, &data(i, true)), Ok(1500 + i));
    }
    d.run(200);
    let mut buf = [0u8; 4096];
    for (i, (c, s)) in pairs.iter().enumerate() {
        let n = d.b.recv(*s, &mut buf).unwrap();
        assert!(buf[..n] == data(i, false), "connection {i}, to the server");
        let n = d.a.recv(*c, &mut buf).unwrap();
        assert!(buf[..n] == data(i, true), "connection {i}, to the client");
    }
    assert!(pairs.iter().all(|(c, s)| up(&d.a, *c) && up(&d.b, *s)));
    assert_eq!(d.a.stats().rto_retx + d.b.stats().rto_retx, 0);
}

#[test]
fn loopback_keeps_up_with_a_table_full_of_connections() {
    let mut t = engine(limited(999, 999, 0), MAX_SOCKETS, 3);
    let l = listener(&mut t, SYSTEM, 80, MAX_BACKLOG);
    let (mut now, mut pairs) = (1000, Vec::new());
    while t.in_use() + 2 <= MAX_SOCKETS {
        let c = t.open().unwrap();
        t.connect(c, now, [127, 0, 0, 1], ([127, 0, 0, 1], 80))
            .unwrap();
        for _ in 0..3 {
            now += 1;
            t.poll(now, &mut |_, _, _| panic!("loopback stays inside"));
        }
        pairs.push((c, t.accept(l).unwrap().0));
    }
    assert_eq!(pairs.len(), (MAX_SOCKETS - 1) / 2);
    for (i, (c, s)) in pairs.iter().enumerate() {
        t.send(*c, &[i as u8; 700]).unwrap();
        t.send(*s, &[!(i as u8); 700]).unwrap();
    }
    for _ in 0..5 {
        now += 1;
        t.poll(now, &mut |_, _, _| panic!("loopback stays inside"));
    }
    let mut buf = [0u8; 1024];
    for (i, (c, s)) in pairs.iter().enumerate() {
        assert_eq!(t.recv(*s, &mut buf), Ok(700));
        assert!(buf[..700] == [i as u8; 700]);
        assert_eq!(t.recv(*c, &mut buf), Ok(700));
        assert!(buf[..700] == [!(i as u8); 700]);
    }
    assert_eq!(t.stats().lo_dropped, 0);
}

#[test]
fn a_user_is_limited_over_all_jobs_and_makes_room_only_among_its_own() {
    let cfg = Config {
        per_user: 4,
        ..limited(3, 3, 0)
    };
    let of = |job: u32, user| Owner {
        user,
        ..owner(job, job)
    };
    let (alice, bob) = (Some(1000), Some(1001));
    let mut d = duo(cfg, 16);
    let first: Vec<_> = (0..3)
        .map(|_| d.b.open_for(of(7, alice)).unwrap())
        .collect();
    d.b.open_for(of(8, alice)).unwrap();
    // neither job is at its limit but the first, and the user is
    assert_eq!(d.b.open_for(of(8, alice)), Err(Error::SocketQuota));
    assert_eq!(d.b.open_for(of(9, alice)), Err(Error::SocketQuota));
    assert!(!d.b.closing(of(9, alice)));
    // another user, and one without a limit, do not notice
    let l = listener(&mut d.b, of(10, bob), 80, 4);
    for job in 20..25 {
        d.b.open_for(of(job, None)).unwrap();
    }
    // a connection does not get around it by being accepted
    knock(&mut d, 80);
    d.run(30);
    assert_eq!(d.b.accept_for(l, of(8, alice)), Err(Error::SocketQuota));
    assert!(d.b.status(l).unwrap().acceptable, "it goes on waiting");
    // one of its own goes, in whichever job, and there is room for one
    d.b.close(first[0], d.now).unwrap();
    d.b.accept_for(l, of(8, alice)).unwrap();
    assert_eq!(d.b.open_for(of(8, alice)), Err(Error::SocketQuota));
}

#[test]
fn a_process_and_its_job_are_limited_and_others_are_not_affected() {
    let mut t = engine(limited(3, 5, 0), 16, 1);
    let mine: Vec<_> = (0..3).map(|_| t.open_for(owner(10, 7)).unwrap()).collect();
    assert_eq!(t.open_for(owner(10, 7)), Err(Error::SocketQuota));
    // another process of the job gets what is left for the job
    t.open_for(owner(11, 7)).unwrap();
    t.open_for(owner(11, 7)).unwrap();
    assert_eq!(t.open_for(owner(11, 7)), Err(Error::SocketQuota));
    assert_eq!(t.open_for(owner(12, 7)), Err(Error::SocketQuota));
    // a process of another job has its own
    t.open_for(owner(20, 8)).unwrap();
    // system processes have limits too
    for _ in 0..3 {
        t.open_for(SYSTEM).unwrap();
    }
    assert_eq!(t.open_for(SYSTEM), Err(Error::SocketQuota));
    // closing gives the place back
    t.close(mine[1], 0).unwrap();
    t.open_for(owner(10, 7)).unwrap();
    assert_eq!(t.open_for(owner(10, 7)), Err(Error::SocketQuota));
}

#[test]
fn the_last_sockets_are_for_system_processes() {
    let mut t = engine(limited(99, 99, 3), 8, 1);
    for p in 0..5 {
        t.open_for(owner(10 + p, 10 + p)).unwrap();
    }
    assert_eq!(t.open_for(owner(30, 30)), Err(Error::TooManySockets));
    for _ in 0..3 {
        t.open_for(SYSTEM).unwrap();
    }
    assert_eq!(t.open_for(SYSTEM), Err(Error::TooManySockets));
}

#[test]
fn a_connection_that_waits_to_be_accepted_is_charged_to_the_listener() {
    let mut d = duo(limited(3, 99, 0), 16);
    let l = listener(&mut d.b, owner(10, 7), 80, 8);
    for _ in 0..4 {
        knock(&mut d, 80);
    }
    d.run(50);
    // the listener and two connections; the others were not answered
    assert_eq!(d.b.in_use(), 3);
    assert!(d.b.stats().syn_dropped >= 2);
    assert_eq!(d.b.open_for(owner(10, 7)), Err(Error::SocketQuota));
    d.b.open_for(owner(11, 7)).unwrap();
    // the process itself can accept what it is charged for already
    d.b.accept_for(l, owner(10, 7)).unwrap();
    d.b.accept_for(l, owner(10, 7)).unwrap();
    assert_eq!(d.b.accept(l), Err(Error::WouldBlock));
}

#[test]
fn an_accepted_connection_is_charged_to_the_process_that_accepts() {
    let mut d = duo(limited(2, 3, 0), 16);
    let l = listener(&mut d.b, owner(10, 7), 80, 4);
    knock(&mut d, 80);
    d.run(50);
    // a worker of another job at its limit cannot take it, and it is not lost
    let held = d.b.open_for(owner(20, 8)).unwrap();
    d.b.open_for(owner(20, 8)).unwrap();
    assert_eq!(d.b.accept_for(l, owner(20, 8)), Err(Error::SocketQuota));
    d.b.close(held, d.now).unwrap();
    let (s, _) = d.b.accept_for(l, owner(20, 8)).unwrap();
    assert_eq!(d.b.status(s).unwrap().state, State::Established);
    assert_eq!(d.b.open_for(owner(20, 8)), Err(Error::SocketQuota));
    // and the listener's owner has its place back
    d.b.open_for(owner(10, 7)).unwrap();
}

#[test]
fn accepting_respects_the_limit_of_the_job_as_well() {
    let mut d = duo(limited(3, 3, 0), 16);
    let l = listener(&mut d.b, owner(10, 7), 80, 4);
    knock(&mut d, 80);
    knock(&mut d, 80);
    d.run(50);
    // job 7 is full with the listener and two connections; moving one within the job adds nothing
    assert_eq!(d.b.open_for(owner(11, 7)), Err(Error::SocketQuota));
    d.b.accept_for(l, owner(11, 7)).unwrap();
    // process 20 has one socket of its three, but its job has all it may have
    d.b.open_for(owner(20, 8)).unwrap();
    d.b.open_for(owner(21, 8)).unwrap();
    let held = d.b.open_for(owner(21, 8)).unwrap();
    assert_eq!(d.b.accept_for(l, owner(20, 8)), Err(Error::SocketQuota));
    assert!(d.b.status(l).unwrap().acceptable);
    d.b.close(held, d.now).unwrap();
    d.b.accept_for(l, owner(20, 8)).unwrap();
    // the connection left job 7 and fills job 8
    d.b.open_for(owner(11, 7)).unwrap();
    assert_eq!(d.b.open_for(owner(20, 8)), Err(Error::SocketQuota));
}

#[test]
fn accepting_from_a_system_process_does_not_get_around_the_reserve() {
    let mut d = duo(limited(99, 99, 3), 8);
    let l = listener(&mut d.b, SYSTEM, 80, 4);
    for _ in 0..3 {
        knock(&mut d, 80);
    }
    d.run(50);
    d.b.open_for(owner(30, 30)).unwrap();
    // three are free: the whole reserve, so the connection does not come out of it
    d.b.accept_for(l, owner(20, 8)).unwrap();
    let last = d.b.open_for(SYSTEM).unwrap();
    // two are free
    assert_eq!(d.b.accept_for(l, owner(20, 8)), Err(Error::TooManySockets));
    assert!(d.b.status(l).unwrap().acceptable, "it goes on waiting");
    let other_system = Owner {
        process: 2,
        job: 2,
        user: None,
        system: true,
    };
    d.b.accept_for(l, other_system).unwrap();
    assert_eq!(d.b.accept_for(l, owner(20, 8)), Err(Error::TooManySockets));
    d.b.close(last, d.now).unwrap();
    d.b.accept_for(l, owner(20, 8)).unwrap();
}

#[test]
fn accepting_from_a_system_process_makes_room_among_closed_connections() {
    let cfg = Config {
        msl_ms: 60_000,
        ..limited(99, 99, 3)
    };
    let mut d = duo(cfg, 8);
    let l = listener(&mut d.b, SYSTEM, 80, 4);
    let c = knock(&mut d, 80);
    d.run(50);
    let (old, _) = d.b.accept(l).unwrap();
    d.b.close(old, d.now).unwrap();
    d.run(30);
    d.a.close(c, d.now).unwrap();
    d.run(30);
    assert_eq!(d.b.status(old).unwrap().state, State::TimeWait);
    knock(&mut d, 80);
    d.run(50);
    for _ in 0..3 {
        d.b.open_for(SYSTEM).unwrap();
    }
    // two are free, and the connection in TIME-WAIT gives up its place
    let (s, _) = d.b.accept_for(l, owner(20, 8)).unwrap();
    assert_eq!(d.b.status(s).unwrap().state, State::Established);
    assert_eq!(d.b.status(old), Err(Error::BadSocket));
}

#[test]
fn a_job_is_closing_while_a_connection_it_closed_is_unfinished() {
    let mut d = duo(limited(99, 99, 0), 16);
    let l = listener(&mut d.a, SYSTEM, 80, 4);
    let me = owner(10, 7);
    let c = d.b.open_for(me).unwrap();
    d.b.connect(c, d.now, B_IP, (A_IP, 80)).unwrap();
    d.run(30);
    let (s, _) = d.a.accept(l).unwrap();
    // shut down but still held: it frees nothing, however long one waits
    d.b.shutdown_write(c).unwrap();
    d.run(30);
    assert!(!d.b.closing(me));
    d.b.close(c, d.now).unwrap();
    assert!(d.b.closing(me));
    assert!(d.b.closing(owner(11, 7)), "another process of the job");
    assert!(!d.b.closing(owner(20, 8)));
    d.a.close(s, d.now).unwrap();
    d.run(1500);
    assert!(!d.b.closing(me));
}

#[test]
fn a_closed_connection_counts_until_it_is_finished() {
    let mut d = duo(limited(2, 99, 0), 16);
    let l = listener(&mut d.a, SYSTEM, 80, 4);
    let _ = l;
    let me = owner(10, 7);
    let open_and_close = |d: &mut Duo| {
        let c = d.b.open_for(me)?;
        d.b.connect(c, d.now, B_IP, (A_IP, 80)).unwrap();
        d.run(30);
        assert_eq!(d.b.status(c).unwrap().state, State::Established);
        d.b.send(c, b"last words").unwrap();
        d.ba.cut = true; // what it still has to say never arrives
        d.b.close(c, d.now).unwrap();
        d.run(5);
        d.ba.cut = false;
        Ok::<_, Error>(())
    };
    open_and_close(&mut d).unwrap();
    open_and_close(&mut d).unwrap();
    assert_eq!(d.b.in_use(), 2);
    assert_eq!(open_and_close(&mut d), Err(Error::SocketQuota));
    d.b.open_for(owner(11, 7)).unwrap();
    // the segments are sent again, the peer has them, and the places are free
    d.run(1500);
    d.b.open_for(me).unwrap();
}

#[test]
fn at_the_limit_only_the_owners_own_closed_connections_make_room() {
    let cfg = Config {
        msl_ms: 60_000,
        ..limited(2, 99, 0)
    };
    let mut d = duo(cfg, 16);
    let l = listener(&mut d.a, SYSTEM, 80, 4);
    // two connections each for two processes, all closed at both ends and in TIME-WAIT
    let mut last = Vec::new();
    for who in [owner(10, 7), owner(20, 8), owner(10, 7), owner(20, 8)] {
        let c = d.b.open_for(who).unwrap();
        d.b.connect(c, d.now, B_IP, (A_IP, 80)).unwrap();
        d.run(30);
        let (s, _) = d.a.accept(l).unwrap();
        d.b.close(c, d.now).unwrap();
        d.run(30);
        d.a.close(s, d.now).unwrap();
        d.run(30);
        assert_eq!(d.b.status(c).unwrap().state, State::TimeWait);
        last.push(c);
    }
    d.b.open_for(owner(20, 8)).unwrap();
    assert_eq!(d.b.stats().time_wait_evicted, 1);
    assert_eq!(d.b.status(last[1]), Err(Error::BadSocket), "its oldest one");
    for kept in [0, 2, 3] {
        assert_eq!(d.b.status(last[kept]).unwrap().state, State::TimeWait);
    }
    // however often it connects and closes, it never holds more than its limit
    d.b.open_for(owner(20, 8)).unwrap();
    assert_eq!(d.b.open_for(owner(20, 8)), Err(Error::SocketQuota));
    assert_eq!(d.b.in_use(), 4);
}

#[test]
fn storage_can_be_used_again_and_nothing_of_the_old_engine_is_left() {
    let mut d = duo(limited(99, 99, 0), 8);
    let (c, s, _) = d.connect(80);
    d.b.send(s, b"secret of the first engine").unwrap();
    d.run(50);
    assert!(d.a.status(c).unwrap().readable > 0);
    let mut t = Tcp::new(limited(99, 99, 0), d.a.into_storage(), seed(9)).unwrap();
    assert_eq!(t.in_use(), 0);
    assert_eq!(t.status(c), Err(Error::BadSocket));
    for _ in 0..8 {
        let new = t.open().unwrap();
        assert_ne!(new, c);
        assert_eq!(t.status(new).unwrap().readable, 0);
        assert_eq!(t.recv(new, &mut [0; 64]), Err(Error::NotConnected));
    }
}
