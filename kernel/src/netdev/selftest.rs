//! Boot self-test of the network stack, the socket calls and the network programs.
use super::*;

/// Resolves a name (kernel self-test only): waits at most `cap_ms`.
fn resolve(name: &str, cap_ms: u64) -> Result<net::dns::Answer, Error> {
    let ticket = with_net(|g| match g {
        Some(n) => n.stack.resolve(uptime_ms(), name),
        None => Err(Error::NotConfigured),
    })?;
    let end = uptime_ms() + cap_ms;
    loop {
        let r = with_net(|g| {
            let n = g.as_mut()?;
            n.pump();
            Some(n.stack.take_dns(ticket))
        });
        if let Some(Completion::Done(r)) = r {
            return r;
        }
        if uptime_ms() >= end {
            with_net(|g| {
                if let Some(n) = g {
                    n.stack.cancel_resolve(uptime_ms(), ticket);
                }
            });
            return Err(Error::Timeout);
        }
        crate::irq::wait();
    }
}

/// Runs embedded programs and waits until `exits` more of them (counting the children they spawn)
/// have exited with status 0 and none faulted.
fn run_programs(progs: &[(&str, &[&str])], exits: u32, within_ms: u64) {
    run_programs_and(progs, exits, within_ms, || {});
}

/// The same; calls `meanwhile` once they are started.
fn run_programs_and(
    progs: &[(&str, &[&str])],
    exits: u32,
    within_ms: u64,
    meanwhile: impl FnOnce(),
) {
    let ok = crate::syscall::EXITS_OK.load(Ordering::Relaxed);
    let faults = crate::syscall::USER_FAULTS.load(Ordering::Relaxed);
    for (name, args) in progs {
        crate::proc::spawn_program_args(name, args).unwrap_or_else(|e| panic!("spawn {name}: {e}"));
    }
    meanwhile();
    let t0 = uptime_ms();
    while uptime_ms() < t0 + within_ms
        && crate::syscall::EXITS_OK.load(Ordering::Relaxed) < ok + exits
    {
        crate::irq::wait();
    }
    assert_eq!(
        crate::syscall::EXITS_OK.load(Ordering::Relaxed),
        ok + exits,
        "{} did not finish successfully within {within_ms} ms",
        progs[0].0
    );
    assert_eq!(
        crate::syscall::USER_FAULTS.load(Ordering::Relaxed),
        faults,
        "a network program faulted"
    );
}

/// TCP boot tests that need no NIC (loopback): the EL0 tools nc and netcheck (socket API, errors,
/// rights, the net_ok ratchet) and kill-safety of a process blocked in accept.
fn tcp_selftest() {
    // waiting for the network with interrupts masked, as a syscall does, still takes timer ticks
    let ticks = crate::irq::ticks();
    let waited: Result<(), i64> = sched::without_irq(|| {
        let start = uptime_ms();
        wait_net(None, |_| Ok((uptime_ms() >= start + 45).then_some(())))
    });
    assert_eq!(waited, Ok(()));
    assert!(
        crate::irq::ticks() > ticks,
        "a wait for the network held off the timer interrupt"
    );
    let enabled = with_net(|g| g.as_ref().is_some_and(|n| n.stack.tcp_enabled()));
    if !enabled {
        // fail closed: the socket calls must refuse with an explicit error, not fall back
        run_programs(&[("netcheck", &["disabled"])], 1, 5000);
        crate::println!(
            "selftest: tcp SKIPPED: no entropy source (attach -device virtio-rng-device); sockets refuse with ENOTSUP"
        );
        return;
    }
    // nc as server and client over loopback, both started from EL0
    run_programs(
        &[
            ("nc", &["-l", "7001"]),
            ("nc", &["127.0.0.1", "7001", "hello", "tcp"]),
        ],
        2,
        15_000,
    );
    // the socket API, its error codes, capability rights and the net_ok ratchet (four children)
    run_programs(&[("netcheck", &["all"])], 5, 30_000);
    // the earlier processes release their sockets as they are reaped, just after their exit status
    let t = uptime_ms();
    while uptime_ms() < t + 2000 && live_sockets() != 0 {
        crate::irq::wait();
    }
    assert_eq!(
        live_sockets(),
        0,
        "socket capabilities leaked by the earlier tests"
    );
    // kill safety: a process blocked in accept is killed; its listener must be closed and freed
    crate::proc::spawn_program_args("netcheck", &["block-accept"]).expect("spawn netcheck");
    let t0 = uptime_ms();
    while uptime_ms() < t0 + 5000 && live_sockets() == 0 {
        crate::irq::wait();
    }
    assert_eq!(live_sockets(), 1, "block-accept never created its listener");
    let (id, ..) = sched::snapshot()
        .into_iter()
        .find(|(_, n, ..)| n == "netcheck")
        .expect("netcheck is running");
    crate::irq::wait();
    assert!(sched::kill(id), "kill netcheck");
    crate::selftest::wait_gone(id);
    let t1 = uptime_ms();
    while uptime_ms() < t1 + 2000 && live_sockets() != 0 {
        crate::irq::wait();
    }
    assert_eq!(live_sockets(), 0, "socket capability leaked after kill");
    // the parent and its six programs
    run_programs(&[("netcheck", &["crowd"])], 7, 60_000);
    let t2 = uptime_ms();
    while uptime_ms() < t2 + 2000 && live_sockets() != 0 {
        crate::irq::wait();
    }
    assert_eq!(live_sockets(), 0, "socket capabilities leaked by the crowd");
    // the parent, a program with three forks and one with a single fork
    run_programs(&[("netcheck", &["shares"])], 7, 60_000);
    let t3 = uptime_ms();
    while uptime_ms() < t3 + 2000 && live_sockets() != 0 {
        crate::irq::wait();
    }
    assert_eq!(live_sockets(), 0, "socket capabilities leaked by the forks");
    let open = with_net(|g| g.as_ref().map_or(0, |n| n.in_use()));
    // connections of the earlier tests may still be in TIME-WAIT (4 s); a killed process must
    // leave nothing of its own: the listener was in Listen state, which frees at once
    crate::println!(
        "selftest: tcp OK (loopback nc, socket API, errors, rights, net_ok ratchet, kill-safe, 256 at once; {open} slot(s) still lingering)"
    );
    buffer_selftest();
}

impl Net {
    fn in_use(&self) -> usize {
        self.stack.tcp_in_use()
    }
}

/// The memory for I/O that all users share: a program that waits for a socket holds none of it, and one
/// with a long datagram waits until there is some.
fn buffer_selftest() {
    // one for a datagram, a listener and a connection
    run_programs_and(&[("netcheck", &["idle"])], 4, 30_000, || {
        let t = uptime_ms();
        while uptime_ms() < t + 10_000 && live_sockets() != 4 {
            crate::irq::wait();
        }
        assert_eq!(live_sockets(), 4, "netcheck idle did not open its sockets");
        // they take some while they fill the connection, which is over long before they stop waiting
        let start = uptime_ms();
        let mut last_used = start;
        while uptime_ms() < start + 3000 && uptime_ms() < last_used + 500 {
            if heap::io_in_use() != 0 {
                last_used = uptime_ms();
            }
            crate::irq::wait();
        }
        assert!(
            uptime_ms() >= last_used + 500,
            "programs that wait for a socket hold {} bytes of buffers",
            heap::io_in_use()
        );
    });
    let all = || heap::io_datagram(heap::IO_DATAGRAM_MAX, false).expect("nobody else has any");
    let held = all();
    run_programs(&[("netcheck", &["big", "none"])], 2, 30_000);
    drop(held);
    let held = all();
    run_programs_and(&[("netcheck", &["big", "late"])], 2, 30_000, || {
        let t = uptime_ms();
        while uptime_ms() < t + 500 {
            crate::irq::wait();
        }
        drop(held);
    });
    assert_eq!(heap::io_in_use(), 0, "a buffer's share was not given back");
    crate::println!(
        "selftest: net buffers OK (waiting programs hold none, long datagrams wait for theirs)"
    );
}

/// Boot self-test: the loopback TCP tests (no NIC needed), then, with a NIC, DHCP, ARP, ICMP echo,
/// a DNS query to the host's resolver (informational), the EL0 `ping` tool, and, from the servers of
/// the test script, many name lookups at the same time and an HTTP fetch. Prints SKIPPED, not OK, when
/// no NIC is attached; ktest accepts that only with KTEST_NO_NET=1.
pub fn selftest() {
    let have_nic = init(
        "selftest: virtio-net SKIPPED: no virtio-net device attached (use -device virtio-net-device)",
    );
    tcp_selftest();
    if !have_nic {
        crate::println!("selftest: net http SKIPPED: no NIC, no host to fetch from");
        return;
    }
    let t0 = uptime_ms();
    while uptime_ms() < t0 + 10_000 && info().is_err() {
        pump();
        crate::irq::wait();
    }
    let i = info().unwrap_or_else(|e| panic!("virtio-net: no DHCP lease after 10 s (errno {e})"));
    let gw = i.gateway.expect("DHCP lease without a gateway");
    crate::println!(
        "selftest: net DHCP OK (ip {} mask {} gateway {} dns {} mac {})",
        Ip(i.ip),
        Ip(i.mask),
        Ip(gw),
        i.dns
            .map_or_else(|| "none".into(), |d| alloc::format!("{}", Ip(d))),
        Mac(i.mac)
    );
    let rtt =
        ping(gw, 2000).unwrap_or_else(|e| panic!("virtio-net: ping {} failed (errno {e})", Ip(gw)));
    crate::println!(
        "selftest: net ICMP OK (kernel ping {} replied in {rtt} ms)",
        Ip(gw)
    );
    // a bad request must be refused, not sent
    assert_eq!(ping([0; 4], 100), Err(EINVAL));
    // DNS goes to the host's resolver through QEMU: the answer depends on the host, so it is reported, not asserted
    match resolve("example.com", 4000) {
        Ok(a) => crate::println!(
            "selftest: net DNS answered example.com = {} (ttl {} s)",
            Ip(a.addr),
            a.ttl
        ),
        Err(Error::NoEntropy) => crate::println!("selftest: net DNS disabled: no entropy source"),
        Err(e) => {
            crate::println!("selftest: net DNS no address for example.com: {e:?} (host resolver)")
        }
    }
    // the EL0 ping tool, through the syscalls
    run_programs(&[("ping", &[])], 1, 15_000);
    crate::println!("selftest: virtio-net OK (DHCP, ARP, ICMP echo from kernel and EL0)");
    udp_selftest();
    dns_selftest(gw);
    http_selftest(gw);
}

/// The port of a server that the test script started on the host and announces in the fw_cfg file
/// `file`; `None` without the file.
fn announced_port(file: &str) -> Option<u16> {
    let mut b = [0u8; 8];
    let n = crate::fwcfg::read_file(file, &mut b)?;
    let port = core::str::from_utf8(&b[..n])
        .ok()
        .and_then(|p| p.trim().parse::<u16>().ok())
        .filter(|p| *p != 0)
        .unwrap_or_else(|| panic!("fw_cfg {file} is not a port number"));
    Some(port)
}

/// A program exchanges datagrams with a server that the script runs on the host.
fn udp_selftest() {
    let Some(port) = announced_port("opt/ferrite/udp-port") else {
        crate::println!(
            "selftest: net udp SKIPPED: no host server announced (fw_cfg opt/ferrite/udp-port)"
        );
        return;
    };
    let port = alloc::format!("{port}");
    run_programs(&[("netcheck", &["udp-echo", &port])], 1, 60_000);
    crate::println!("selftest: net udp OK (datagrams through slirp)");
}

/// Ten programs look up a name each, all at the same time. They ask the script's own DNS server,
/// not the host's resolver: it answers nobody until it has all ten questions, so lookups that waited
/// for each other would time out. The script checks the addresses that `host` prints.
///
/// Then `netcheck lookups`: twenty processes of one job look up a name each, four more than a job may
/// have lookups. The server answers only when it has the questions of sixteen of them and that of
/// another job, and not at all if a seventeenth comes before that. So the four must have waited for a
/// place (EBUSY would fail the program), and all must have been charged to their job.
fn dns_selftest(gw: Ipv4) {
    let Some(port) = announced_port("opt/ferrite/dns-port") else {
        crate::println!(
            "selftest: net dns SKIPPED: no host server announced (fw_cfg opt/ferrite/dns-port)"
        );
        return;
    };
    let ask = |server| {
        with_net(|g| {
            if let Some(n) = g {
                n.stack.set_dns_server(server);
            }
        });
    };
    ask(Some((gw, port)));
    let names: Vec<_> = (0..10)
        .map(|i| alloc::format!("n{i}.ferrite.test"))
        .collect();
    let args: Vec<_> = names.iter().map(|n| [n.as_str()]).collect();
    let progs: Vec<(&str, &[&str])> = args.iter().map(|a| ("host", &a[..])).collect();
    run_programs(&progs, 10, 15_000);
    // it, the first process of the job and the twenty
    run_programs(&[("netcheck", &["lookups"])], 22, 30_000);
    ask(None);
    crate::println!(
        "selftest: net dns OK (10 programs resolved names at the same time; 20 lookups of one job shared its 16 places)"
    );
}

/// Fetches a file from a server the test script started on the host (reachable through slirp at the
/// gateway address). The script passes the port through fw_cfg; without it the test says SKIPPED.
fn http_selftest(gw: Ipv4) {
    let Some(port) = announced_port("opt/ferrite/http-port") else {
        crate::println!(
            "selftest: net http SKIPPED: no host server announced (fw_cfg opt/ferrite/http-port)"
        );
        return;
    };
    let url = alloc::format!("http://{}:{port}/blob.bin", Ip(gw));
    run_programs(&[("wget", &[url.as_str()])], 1, 60_000);
    crate::println!("selftest: net http OK (wget through slirp)");
    // the server answers with what it was asked; the script compares that
    let url = alloc::format!("http://{}:{port}/echo?q=1", Ip(gw));
    let get = ["-H", "X-Ferrite: a get", "-H", "Accept: text/plain", &url];
    run_programs(&[("curl", &get)], 1, 60_000);
    let post = [
        "-XPOST",
        "-H",
        "X-Ferrite: a post",
        "-H",
        "Accept:",
        "-d",
        "name=ferrite",
        "-d",
        "n=2",
        &url,
    ];
    run_programs(&[("curl", &post)], 1, 60_000);
    crate::println!("selftest: net curl OK (GET and POST with headers)");
    // a response that would command the terminal, shown by both tools and then as it is; a head; and a
    // file that does not exist, with -f
    let url = |path| alloc::format!("http://{}:{port}/{path}", Ip(gw));
    let (odd, raw) = (url("escapes"), url("escapes?raw"));
    run_programs(&[("curl", &["-i", &odd])], 1, 60_000);
    run_programs(&[("wget", &["-p", &odd])], 1, 60_000);
    run_programs(&[("curl", &["--raw", &raw])], 1, 60_000);
    run_programs(&[("curl", &["-I", &url("blob.bin")])], 1, 60_000);
    let missing = url("missing");
    let fails = ["exits", "22", "curl", "-f", "-i", &missing];
    run_programs(&[("netcheck", &fails)], 1, 60_000);
    crate::println!("selftest: net curl output OK (-i, -I, --raw, -f)");
    https_selftest(gw);
}

/// Fetches a file over TLS 1.3 from the host's test server (an Ed25519 certificate, authenticated
/// by its SHA-256 pin or as its own trust anchor; the script passes both and the port through fw_cfg).
/// The server is reached by IP, so the TLS host name comes from --sni. Without the fw_cfg entries the
/// test says SKIPPED; a wrong pin, a failed handshake or a wrong byte count fail the boot (the script
/// compares the byte count and CRC-32 that wget prints).
fn https_selftest(gw: Ipv4) {
    let mut port = [0u8; 8];
    let mut pin = [0u8; 64];
    let mut cert = [0u8; 1024];
    let (Some(np), Some(nh), Some(nc)) = (
        crate::fwcfg::read_file("opt/ferrite/https-port", &mut port),
        crate::fwcfg::read_file("opt/ferrite/https-pin", &mut pin),
        crate::fwcfg::read_file("opt/ferrite/https-cert", &mut cert),
    ) else {
        crate::println!(
            "selftest: net https SKIPPED: no host TLS server announced (fw_cfg opt/ferrite/https-port, https-pin, https-cert)"
        );
        return;
    };
    let port = core::str::from_utf8(&port[..np])
        .ok()
        .map(str::trim)
        .filter(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or_else(|| panic!("fw_cfg opt/ferrite/https-port is not a port number"));
    let pin = core::str::from_utf8(&pin[..nh])
        .ok()
        .map(str::trim)
        .filter(|p| p.len() == 64)
        .unwrap_or_else(|| panic!("fw_cfg opt/ferrite/https-pin is not 64 hex digits"));
    let cert = core::str::from_utf8(&cert[..nc])
        .unwrap_or_else(|_| panic!("fw_cfg opt/ferrite/https-cert is not hex digits"));
    let url = alloc::format!("https://{}:{port}/blob.bin", Ip(gw));
    run_programs(
        &[(
            "wget",
            &["--pin", pin, "--sni", "ferrite.test", url.as_str()],
        )],
        1,
        120_000,
    );
    crate::println!("selftest: net https OK (wget --pin, TLS 1.3 through slirp)");
    let url = alloc::format!("https://{}:{port}/echo", Ip(gw));
    let args = [
        "--pin",
        pin,
        "--sni",
        "ferrite.test",
        "-H",
        "X-Ferrite: a post over TLS",
        "-H",
        "Content-Type: application/json",
        "-d",
        "{\"n\": 3}",
        &url,
    ];
    run_programs(&[("curl", &args)], 1, 120_000);
    crate::println!("selftest: net curl https OK (POST with headers)");
    let ca = ["--ca-ed25519", cert, "--sni", "ferrite.test", &url];
    run_programs(&[("curl", &ca)], 1, 120_000);
    // another pin: the server is not the one that was meant
    let digit = if pin.starts_with('0') { "1" } else { "0" };
    let wrong = alloc::format!("{digit}{}", &pin[1..]);
    let fails = [
        "exits",
        "1",
        "curl",
        "--pin",
        &wrong,
        "--sni",
        "ferrite.test",
        &url,
    ];
    run_programs(&[("netcheck", &fails)], 1, 120_000);
    crate::println!("selftest: net curl trust OK (--ca-ed25519, and a wrong --pin refused)");
}
