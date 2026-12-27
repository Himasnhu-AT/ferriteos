//! Feeds arbitrary bytes to the TCP segment parser and, as segments, to a live engine with an open
//! listener and an established connection.
#![no_main]
use libfuzzer_sys::fuzz_target;
use net::tcp::{Config, LO_STORAGE, Sock, Storage, Tcp};

/// The one set of sockets and buffers of the process, between two inputs. Leaking a fresh set per input
/// exhausts memory within seconds and is a harness bug, not an engine one. A plain static, not a
/// thread_local: those are destroyed before LeakSanitizer scans at exit, and it would then report the
/// buffers as leaked.
static STORAGE: std::sync::Mutex<Option<Storage>> = std::sync::Mutex::new(None);

fn storage() -> Storage {
    fn leak(n: usize) -> &'static mut [u8] {
        Box::leak(vec![0u8; n].into_boxed_slice())
    }
    STORAGE.lock().unwrap().take().unwrap_or_else(|| {
        let socks: Vec<Sock> = (0..8).map(|_| Sock::new(leak(2048), leak(2048))).collect();
        Storage {
            socks: Box::leak(socks.into_boxed_slice()),
            lo: leak(LO_STORAGE),
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let (a, b) = ([10, 0, 0, 1], [10, 0, 0, 2]);
    let _ = net::tcp_wire::parse(data, a, b);
    let seed: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11));
    let mut t = Tcp::new(Config::default(), storage(), seed).unwrap();
    t.set_local_ip(b);
    if let Ok(l) = t.open() {
        let _ = t.bind(l, [0; 4], 80);
        let _ = t.listen(l, 2);
    }
    let mut out = |s: net::Ipv4, d: net::Ipv4, seg: &[u8]| {
        assert!(net::tcp_wire::parse(seg, s, d).is_ok());
        Ok(())
    };
    // the input is a sequence of segments: a length byte (low 7 bits; bit 7 asks for a repaired
    // checksum, otherwise nearly every input dies in the checksum test), then that many bytes
    let mut rest = data;
    let mut now = 0;
    while let [ctl, tail @ ..] = rest {
        let n = usize::from(ctl & 0x7f).min(tail.len());
        let mut seg = [0u8; 128];
        seg[..n].copy_from_slice(&tail[..n]);
        let seg = &mut seg[..n];
        if ctl & 0x80 != 0 && n >= 18 {
            seg[16..18].fill(0);
            let acc = net::checksum::pseudo_header(a, b, 6, n as u16);
            let c = net::checksum::finish(net::checksum::add(acc, seg));
            seg[16..18].copy_from_slice(&c.to_be_bytes());
        }
        let _ = t.rx_segment(now, a, b, seg, &mut out);
        rest = &tail[n..];
        now += 100;
        t.poll(now, &mut out);
    }
    *STORAGE.lock().unwrap() = Some(t.into_storage());
});
