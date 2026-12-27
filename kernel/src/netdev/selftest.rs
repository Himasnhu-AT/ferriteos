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
                    n.stack.cancel_resolve(ticket);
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
    let ok = crate::syscall::EXITS_OK.load(Ordering::Relaxed);
    let faults = crate::syscall::USER_FAULTS.load(Ordering::Relaxed);
    for (name, args) in progs {
        crate::proc::spawn_program_args(name, args).unwrap_or_else(|e| panic!("spawn {name}: {e}"));
    }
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
    // the socket API, its error codes, capability rights and the net_ok ratchet (two children)
    run_programs(&[("netcheck", &["all"])], 3, 30_000);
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
    let open = with_net(|g| g.as_ref().map_or(0, |n| n.in_use()));
    // connections of the earlier tests may still be in TIME-WAIT (4 s); a killed process must
    // leave nothing of its own: the listener was in Listen state, which frees at once
    crate::println!(
        "selftest: tcp OK (loopback nc, socket API, errors, rights, net_ok ratchet, kill-safe; {open} slot(s) still lingering)"
    );
}

impl Net {
    fn in_use(&self) -> usize {
        self.stack.tcp_in_use()
    }
}

/// Boot self-test: the loopback TCP tests (no NIC needed), then, with a NIC, DHCP, ARP, ICMP echo,
/// a DNS query (informational), the EL0 `ping` tool and an HTTP fetch from the host. Prints SKIPPED,
/// not OK, when no NIC is attached; ktest accepts that only with KTEST_NO_NET=1.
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
    http_selftest(gw);
    tls_server_selftest();
}

/// Serves one TLS connection to a client on the host, which the test script starts when it sees nc's
/// certificate on the console, and which reaches the port through slirp. The script announces the
/// client through fw_cfg, checks the certificate it got against that line, and compares what each side
/// received; without the entry the test says SKIPPED.
fn tls_server_selftest() {
    if crate::fwcfg::read_file("opt/ferrite/tls-client", &mut [0u8; 8]).is_none() {
        crate::println!(
            "selftest: net tls server SKIPPED: no client on the host announced (fw_cfg opt/ferrite/tls-client)"
        );
        return;
    }
    let args = ["--tls", "-l", "7443", "greetings", "from", "ferrite"];
    run_programs(&[("nc", &args)], 1, 60_000);
    crate::println!("selftest: net tls server OK (nc --tls, a client on the host through slirp)");
}

/// Fetches a file from a server the test script started on the host (reachable through slirp at the
/// gateway address). The script passes the port through fw_cfg; without it the test says SKIPPED.
fn http_selftest(gw: Ipv4) {
    let mut port = [0u8; 8];
    let Some(n) = crate::fwcfg::read_file("opt/ferrite/http-port", &mut port) else {
        crate::println!(
            "selftest: net http SKIPPED: no host server announced (fw_cfg opt/ferrite/http-port)"
        );
        return;
    };
    let port = core::str::from_utf8(&port[..n])
        .ok()
        .map(str::trim)
        .filter(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or_else(|| panic!("fw_cfg opt/ferrite/http-port is not a port number"));
    let url = alloc::format!("http://{}:{port}/blob.bin", Ip(gw));
    run_programs(&[("wget", &[url.as_str()])], 1, 60_000);
    crate::println!("selftest: net http OK (wget through slirp)");
    https_selftest(gw);
}

/// Fetches a file over TLS 1.3 from the host's test server, whose RSA certificate is signed by an
/// ECDSA test authority: once by the SHA-256 pin of the certificate and once by a chain to that
/// authority (the script passes port, pin and authority through fw_cfg). Then, with no flags, wget has
/// to refuse the server, because no root of the system's store knows the authority. The server is
/// reached by IP, so the TLS host name comes from --sni. Without the fw_cfg entries the test says
/// SKIPPED; a failed handshake, a wrong byte count or an accepted stranger fail the boot (the script
/// compares what wget prints).
fn https_selftest(gw: Ipv4) {
    let mut port = [0u8; 8];
    let mut pin = [0u8; 64];
    let mut ca = alloc::vec![0u8; 2048];
    let (Some(np), Some(nh), Some(nc)) = (
        crate::fwcfg::read_file("opt/ferrite/https-port", &mut port),
        crate::fwcfg::read_file("opt/ferrite/https-pin", &mut pin),
        crate::fwcfg::read_file("opt/ferrite/https-ca", &mut ca),
    ) else {
        crate::println!(
            "selftest: net https SKIPPED: no host TLS server announced (fw_cfg opt/ferrite/https-port, https-pin, https-ca)"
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
    let ca = core::str::from_utf8(&ca[..nc]).expect("fw_cfg opt/ferrite/https-ca is not text");
    let url = alloc::format!("https://{}:{port}/blob.bin", Ip(gw));
    for trust in [["--pin", pin], ["--ca", ca]] {
        let args = [trust[0], trust[1], "--sni", "ferrite.test", url.as_str()];
        run_programs(&[("wget", &args)], 1, 120_000);
    }
    let ok = crate::syscall::EXITS_OK.load(Ordering::Relaxed);
    let args = ["--sni", "ferrite.test", url.as_str()];
    let id = crate::proc::spawn_program_args("wget", &args).expect("spawn wget");
    let t0 = uptime_ms();
    while uptime_ms() < t0 + 60_000 && sched::snapshot().iter().any(|t| t.0 == id) {
        crate::irq::wait();
    }
    crate::selftest::wait_gone(id);
    assert_eq!(
        crate::syscall::EXITS_OK.load(Ordering::Relaxed),
        ok,
        "wget accepted a server that no root of the system vouches for"
    );
    crate::println!(
        "selftest: net https OK (wget --pin, --ca and a refused stranger, TLS 1.3 through slirp)"
    );
}
