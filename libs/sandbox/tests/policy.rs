use sandbox::*;

const SYS: Identity = Identity::KERNEL;
const LOAD: Load = Load {
    total: 10,
    max_total: 128,
    job_live: 1,
    job_max: MAX_JOB_PROCS,
    user_live: 1,
};

fn session(depth: u8) -> Identity {
    Identity {
        class: Class::Session,
        uid: 1000,
        depth,
    }
}

#[test]
fn system_programs_only_from_system() {
    for p in SYSTEM_PROGRAMS {
        let c = spawn_check(&SYS, p, &LOAD).unwrap();
        assert_eq!((c.class, c.depth), (Class::System, 0));
        for class in [Class::Session, Class::App, Class::Helper] {
            let parent = Identity {
                class,
                uid: 5,
                depth: 1,
            };
            assert_eq!(
                spawn_check(&parent, p, &LOAD),
                Err(Deny::SystemProgram),
                "{p} from {class:?}"
            );
        }
    }
}

#[test]
fn a_system_program_keeps_the_uid_of_the_process_that_starts_it() {
    for uid in [0, 50, 1000] {
        let parent = Identity { uid, ..SYS };
        for p in SYSTEM_PROGRAMS {
            assert_eq!(spawn_check(&parent, p, &LOAD).unwrap().uid, uid, "{p}");
        }
    }
}

#[test]
fn a_system_process_of_any_uid_starts_ordinary_programs_as_sessions_of_that_uid() {
    let parent = Identity { uid: 50, ..SYS };
    assert_eq!(
        spawn_check(&parent, "hello", &LOAD),
        Ok(Identity {
            class: Class::Session,
            uid: 50,
            depth: 1
        })
    );
}

#[test]
fn system_program_names_are_exact() {
    for p in [
        "Authd", "authd ", " authd", "authd\0", "./authd", "/authd", "", "auth", "vfsd2", "INIT",
    ] {
        assert!(!is_system_program(p), "{p:?}");
    }
    // a near-miss name is just an unprivileged program (and would not exist in the program table)
    assert!(spawn_check(&session(1), "authd2", &LOAD).is_ok());
}

#[test]
fn system_programs_are_denied_before_limits() {
    let full = Load {
        total: 128,
        max_total: 128,
        job_live: 99,
        job_max: MAX_JOB_PROCS,
        user_live: 99,
    };
    let deep = Identity {
        class: Class::Session,
        uid: 1,
        depth: 200,
    };
    assert_eq!(spawn_check(&deep, "login", &full), Err(Deny::SystemProgram));
}

#[test]
fn unprivileged_children_inherit_and_never_gain() {
    let c = spawn_check(&SYS, "hello", &LOAD).unwrap();
    assert_eq!(
        c,
        Identity {
            class: Class::Session,
            uid: 0,
            depth: 1
        }
    );
    let c = spawn_check(&session(1), "hello", &LOAD).unwrap();
    assert_eq!(
        c,
        Identity {
            class: Class::Session,
            uid: 1000,
            depth: 2
        }
    );
    for class in [Class::App, Class::Helper] {
        let p = Identity {
            class,
            uid: 7,
            depth: 1,
        };
        let c = spawn_check(&p, "hello", &LOAD).unwrap();
        assert_eq!((c.class, c.uid), (class, 7));
        assert!(c.class <= p.class);
    }
}

#[test]
fn depth_limit_boundaries() {
    assert!(spawn_check(&session(MAX_SPAWN_DEPTH - 1), "hello", &LOAD).is_ok());
    assert_eq!(
        spawn_check(&session(MAX_SPAWN_DEPTH), "hello", &LOAD),
        Err(Deny::Depth)
    );
    assert_eq!(
        spawn_check(&session(u8::MAX), "hello", &LOAD),
        Err(Deny::Depth)
    );
}

#[test]
fn job_limit_boundaries() {
    let at = |n| Load {
        job_live: n,
        ..LOAD
    };
    assert!(spawn_check(&session(1), "hello", &at(MAX_JOB_PROCS - 1)).is_ok());
    assert_eq!(
        spawn_check(&session(1), "hello", &at(MAX_JOB_PROCS)),
        Err(Deny::JobFull)
    );
    assert_eq!(
        spawn_check(&session(1), "hello", &at(usize::MAX)),
        Err(Deny::JobFull)
    );
    // a system parent starts a new job each time: the job count of its own job does not matter
    assert!(spawn_check(&SYS, "hello", &at(usize::MAX)).is_ok());
}

#[test]
fn a_job_that_gave_up_processes_is_held_to_what_it_kept() {
    let at = |n, max| Load {
        job_live: n,
        job_max: max,
        ..LOAD
    };
    assert!(spawn_check(&session(1), "hello", &at(2, 3)).is_ok());
    assert_eq!(
        spawn_check(&session(1), "hello", &at(3, 3)),
        Err(Deny::JobFull)
    );
    // a number over the limit for all jobs is no way past that one
    assert_eq!(
        spawn_check(&session(1), "hello", &at(MAX_JOB_PROCS, usize::MAX)),
        Err(Deny::JobFull)
    );
}

#[test]
fn user_limit_boundaries() {
    let at = |n| Load {
        user_live: n,
        ..LOAD
    };
    assert!(spawn_check(&session(1), "hello", &at(MAX_USER_PROCS - 1)).is_ok());
    for n in [MAX_USER_PROCS, usize::MAX] {
        assert_eq!(
            spawn_check(&session(1), "hello", &at(n)),
            Err(Deny::UserFull)
        );
        // whoever starts it: a user at the limit gets no further session either
        assert_eq!(
            spawn_check_as(&SYS, "sh", &at(n), 1000),
            Err(Deny::UserFull)
        );
        // neither root nor a service is held to it
        assert!(spawn_check_as(&SYS, "sh", &at(n), 0).is_ok());
        assert!(spawn_check(&SYS, "login", &at(n)).is_ok());
    }
}

// One user leaves room for another: the kernel has room for 128 unprivileged processes and 1024 threads in
// all. Checked when this is compiled.
const _: () = {
    assert!(MAX_USER_PROCS + MAX_JOB_PROCS <= 128);
    assert!(MAX_USER_THREADS >= MAX_JOB_THREADS);
    assert!(MAX_USER_THREADS + 256 <= 1024 - SYSTEM_RESERVE);
};

#[test]
fn a_job_a_user_and_all_have_so_many_terminals() {
    let of = |uid: u32, n: usize| {
        // as many jobs as it takes
        (0..n).map(move |i| (uid * 100 + (i / MAX_JOB_TERMINALS) as u32, uid))
    };
    let held: Vec<_> = of(1000, MAX_JOB_TERMINALS - 1).collect();
    assert_eq!(terminal_check(&held, 100_000, 1000), Ok(()));
    let held: Vec<_> = of(1000, MAX_JOB_TERMINALS).collect();
    assert_eq!(
        terminal_check(&held, 100_000, 1000),
        Err(NoTerminal::JobFull)
    );
    assert_eq!(terminal_check(&held, 100_001, 1000), Ok(()));
    // one user leaves room for another, with a full job
    let held: Vec<_> = of(1000, MAX_USER_TERMINALS).collect();
    assert_eq!(terminal_check(&held, 7, 1000), Err(NoTerminal::NoneLeft));
    assert_eq!(terminal_check(&held, 7, 1001), Ok(()));
    const { assert!(MAX_USER_TERMINALS + MAX_JOB_TERMINALS <= MAX_TERMINALS) };
    // root is held to what there is
    let held: Vec<_> = of(0, MAX_TERMINALS - 1).collect();
    assert_eq!(terminal_check(&held, 7, 0), Ok(()));
    let held: Vec<_> = of(0, MAX_TERMINALS).collect();
    assert_eq!(terminal_check(&held, 7, 0), Err(NoTerminal::NoneLeft));
}

#[test]
fn reserve_boundaries() {
    let at = |n| Load {
        total: n,
        max_total: 128,
        job_live: 1,
        job_max: MAX_JOB_PROCS,
        user_live: 1,
    };
    assert!(spawn_check(&session(1), "hello", &at(128 - SYSTEM_RESERVE - 1)).is_ok());
    assert_eq!(
        spawn_check(&session(1), "hello", &at(128 - SYSTEM_RESERVE)),
        Err(Deny::Reserve)
    );
    assert_eq!(spawn_check(&SYS, "hello", &at(128)), Err(Deny::Reserve));
    // system programs may use the reserve
    assert!(spawn_check(&SYS, "login", &at(128 - 1)).is_ok());
    // a limit smaller than the reserve refuses every unprivileged spawn instead of wrapping
    let tiny = Load {
        total: 0,
        max_total: 3,
        job_live: 0,
        job_max: MAX_JOB_PROCS,
        user_live: 1,
    };
    assert_eq!(spawn_check(&SYS, "hello", &tiny), Err(Deny::Reserve));
}

#[test]
fn class_numbers_round_trip() {
    for n in 0..4 {
        assert_eq!(Class::from_u64(n).unwrap().as_u64(), n);
    }
    assert_eq!(Class::from_u64(4), None);
    assert_eq!(Class::from_u64(u64::MAX), None);
    assert!(
        Class::System > Class::Session && Class::Session > Class::App && Class::App > Class::Helper
    );
}

#[test]
fn a_chain_of_spawns_terminates() {
    // property: following spawns from a system process, depth strictly grows and ends at the limit
    let mut p = SYS;
    let mut n = 0;
    while let Ok(c) = spawn_check(&p, "hello", &LOAD) {
        assert!(c.depth > p.depth);
        assert!(c.class <= Class::Session);
        p = c;
        n += 1;
        assert!(n <= MAX_SPAWN_DEPTH as usize);
    }
    assert_eq!(n, MAX_SPAWN_DEPTH as usize);
}

#[test]
fn only_a_system_process_can_choose_a_uid() {
    let c = spawn_check_as(&SYS, "sh", &LOAD, 1000).unwrap();
    assert_eq!((c.class, c.uid, c.depth), (Class::Session, 1000, 1));
    // uid 0 and service accounts are valid ids for a system process to ask for
    assert_eq!(spawn_check_as(&SYS, "sh", &LOAD, 0).unwrap().uid, 0);
    assert_eq!(spawn_check_as(&SYS, "sh", &LOAD, 50).unwrap().uid, 50);
    for class in [Class::Session, Class::App, Class::Helper] {
        let parent = Identity {
            class,
            uid: 0,
            depth: 1,
        };
        assert_eq!(
            spawn_check_as(&parent, "sh", &LOAD, 1000),
            Err(Deny::SetUid),
            "{class:?}"
        );
        // not even to the uid it already has
        assert_eq!(
            spawn_check_as(&parent, "sh", &LOAD, 0),
            Err(Deny::SetUid),
            "{class:?}"
        );
    }
}

#[test]
fn a_chosen_uid_is_checked_and_is_not_for_system_programs() {
    assert_eq!(spawn_check_as(&SYS, "sh", &LOAD, NO_UID), Err(Deny::BadUid));
    for p in SYSTEM_PROGRAMS {
        assert_eq!(
            spawn_check_as(&SYS, p, &LOAD, 1000),
            Err(Deny::SystemProgram),
            "{p}"
        );
    }
}

#[test]
fn the_chosen_uid_is_inherited_and_limits_still_apply() {
    let child = spawn_check_as(&SYS, "sh", &LOAD, 1000).unwrap();
    let grand = spawn_check(&child, "ls", &LOAD).unwrap();
    assert_eq!(
        (grand.class, grand.uid, grand.depth),
        (Class::Session, 1000, 2)
    );
    // reserve and depth rules apply to a spawn as a user too
    let full = Load {
        total: 128 - SYSTEM_RESERVE,
        ..LOAD
    };
    assert_eq!(spawn_check_as(&SYS, "sh", &full, 1000), Err(Deny::Reserve));
}

#[test]
fn a_utility_ends_only_its_own_users_unprivileged_siblings() {
    let id = |class, uid| Identity {
        class,
        uid,
        depth: 1,
    };
    let utility = session(2);
    for class in [Class::Session, Class::App, Class::Helper] {
        assert!(may_end_sibling(&utility, &id(class, 1000)));
        assert!(!may_end_sibling(&utility, &id(class, 1001)));
        assert!(!may_end_sibling(&utility, &id(class, 0)));
    }
    // a system service is out of reach, also for a utility that runs with its uid
    assert!(!may_end_sibling(&utility, &id(Class::System, 1000)));
    assert!(!may_end_sibling(&id(Class::Session, 0), &Identity::KERNEL));
}

#[test]
fn the_service_manager_starts_units_as_people_and_nothing_else() {
    assert!(
        SYSTEM_PROGRAMS.contains(&SERVICE_MANAGER) && !SYSTEM_PROGRAMS.contains(&UNIT_LAUNCHER)
    );
    for uid in [1000, 1001, 9999] {
        assert_eq!(manager_may_start(UNIT_LAUNCHER, Some(uid)), Ok(()));
        for program in ["sh", "login", SERVICE_MANAGER, "authd", "/bin/unitrun", ""] {
            assert_eq!(manager_may_start(program, Some(uid)), Err(Deny::Manager));
        }
    }
    for uid in [
        Some(0),
        Some(50),
        Some(52),
        Some(999),
        Some(10_000),
        Some(NO_UID),
        None,
    ] {
        assert_eq!(manager_may_start(UNIT_LAUNCHER, uid), Err(Deny::Manager));
    }
}
