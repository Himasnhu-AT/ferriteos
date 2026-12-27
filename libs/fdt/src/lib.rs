//! Minimal flattened device tree (DTB) reader. Bounds-checked, no unsafe, no allocation.
#![no_std]
#![forbid(unsafe_code)]

const MAGIC: u32 = 0xd00d_feed;
const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROP: u32 = 3;
const NOP: u32 = 4;
const END: u32 = 9;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    BadMagic,
    Truncated,
    Malformed,
}

#[derive(Clone, Copy)]
pub struct Fdt<'a> {
    data: &'a [u8],
    structs: usize,
    strings: usize,
    struct_len: usize,
    strings_len: usize,
}

fn be32(d: &[u8], off: usize) -> Result<u32, Error> {
    let b = d.get(off..off + 4).ok_or(Error::Truncated)?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// Reads a big-endian value of 4 or 8 bytes (device tree cells).
fn cells(b: &[u8]) -> u64 {
    b.iter().fold(0u64, |a, &x| (a << 8) | x as u64)
}

/// A property seen while walking the tree.
pub struct Prop<'a> {
    /// Names of the enclosing nodes, from the root down (root = "").
    pub path: [&'a str; 8],
    pub depth: usize,
    pub name: &'a str,
    pub value: &'a [u8],
}

impl<'a> Prop<'a> {
    pub fn node(&self) -> &'a str {
        self.path[self.depth.saturating_sub(1).min(7)]
    }
}

impl<'a> Fdt<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Fdt<'a>, Error> {
        if be32(data, 0)? != MAGIC {
            return Err(Error::BadMagic);
        }
        let total = (be32(data, 4)? as usize).min(data.len());
        let data = &data[..total];
        let (so, sto) = (be32(data, 8)? as usize, be32(data, 12)? as usize);
        let (stsz, ssz) = (be32(data, 32)? as usize, be32(data, 36)? as usize);
        if so.checked_add(ssz).is_none_or(|e| e > total)
            || sto.checked_add(stsz).is_none_or(|e| e > total)
        {
            return Err(Error::Truncated);
        }
        Ok(Fdt {
            data,
            structs: so,
            strings: sto,
            struct_len: ssz,
            strings_len: stsz,
        })
    }

    /// Total size recorded in the header.
    pub fn total_size(&self) -> usize {
        self.data.len()
    }

    fn cstr(&self, start: usize, limit: usize) -> Result<(&'a str, usize), Error> {
        let rest = self.data.get(start..limit).ok_or(Error::Truncated)?;
        let n = rest.iter().position(|&b| b == 0).ok_or(Error::Malformed)?;
        let s = core::str::from_utf8(&rest[..n]).map_err(|_| Error::Malformed)?;
        Ok((s, n + 1))
    }

    /// Calls f for every property in the tree, in order.
    pub fn walk(&self, mut f: impl FnMut(&Prop<'a>)) -> Result<(), Error> {
        let end = self.structs + self.struct_len;
        let mut off = self.structs;
        let mut path = [""; 8];
        let mut depth = 0usize;
        loop {
            let tag = be32(self.data, off)?;
            off += 4;
            if off > end {
                return Err(Error::Truncated);
            }
            match tag {
                BEGIN_NODE => {
                    let (name, n) = self.cstr(off, end)?;
                    off = (off + n + 3) & !3;
                    if depth < 8 {
                        path[depth] = name;
                    }
                    depth += 1;
                }
                END_NODE => {
                    depth = depth.checked_sub(1).ok_or(Error::Malformed)?;
                }
                PROP => {
                    let len = be32(self.data, off)? as usize;
                    let nameoff = be32(self.data, off + 4)? as usize;
                    off += 8;
                    let value = self
                        .data
                        .get(off..off.checked_add(len).ok_or(Error::Malformed)?)
                        .ok_or(Error::Truncated)?;
                    off = (off + len + 3) & !3;
                    if nameoff >= self.strings_len {
                        return Err(Error::Malformed);
                    }
                    let (name, _) =
                        self.cstr(self.strings + nameoff, self.strings + self.strings_len)?;
                    f(&Prop {
                        path,
                        depth,
                        name,
                        value,
                    });
                }
                NOP => {}
                END => return Ok(()),
                _ => return Err(Error::Malformed),
            }
        }
    }

    /// First "memory" node region as (base, size), assuming 2 address cells and 2 size cells
    /// (what QEMU virt uses) or 1+1.
    pub fn memory(&self) -> Option<(u64, u64)> {
        let mut out = None;
        let _ = self.walk(|p| {
            if out.is_none() && p.name == "reg" && p.node().starts_with("memory") {
                out = match p.value.len() {
                    16 => Some((cells(&p.value[..8]), cells(&p.value[8..16]))),
                    8 => Some((cells(&p.value[..4]), cells(&p.value[4..8]))),
                    _ => None,
                };
            }
        });
        out
    }

    /// Number of "cpu@N" nodes.
    pub fn cpu_count(&self) -> usize {
        let mut n = 0;
        let _ = self.walk(|p| {
            if p.name == "device_type" && p.value.starts_with(b"cpu\0") {
                n += 1;
            }
        });
        n
    }

    /// The `reg` values (MPIDR affinity fields) of the `/cpus/cpu@N` nodes, in tree order, written to
    /// `out`; returns how many there are. A `reg` that is not one or two cells, a duplicate and more
    /// CPUs than `out` can hold are errors (the caller decides what to do about the extra CPUs).
    pub fn cpu_ids(&self, out: &mut [u64]) -> Result<usize, CpuListError> {
        let mut n = 0usize;
        let mut err = None;
        self.walk(|p| {
            let is_cpu = p.depth == 3
                && p.path[1] == "cpus"
                && p.path[2].starts_with("cpu@")
                && p.name == "reg";
            if !is_cpu || err.is_some() {
                return;
            }
            if !matches!(p.value.len(), 4 | 8) {
                err = Some(CpuListError::BadReg);
                return;
            }
            let id = cells(p.value);
            if out[..n.min(out.len())].contains(&id) {
                err = Some(CpuListError::Duplicate(id));
                return;
            }
            if n < out.len() {
                out[n] = id;
            }
            n += 1;
        })
        .map_err(CpuListError::Tree)?;
        if let Some(e) = err {
            return Err(e);
        }
        if n > out.len() {
            return Err(CpuListError::TooMany(n));
        }
        Ok(n)
    }

    /// Value of a string property (e.g. /chosen bootargs or /model).
    pub fn string(&self, node_prefix: &str, name: &str) -> Option<&'a str> {
        let mut out = None;
        let _ = self.walk(|p| {
            if out.is_none() && p.name == name && p.node().starts_with(node_prefix) {
                out = core::str::from_utf8(p.value)
                    .ok()
                    .map(|s| s.trim_end_matches('\0'));
            }
        });
        out
    }
}

/// Why the CPU list could not be read.
#[derive(Debug, PartialEq, Eq)]
pub enum CpuListError {
    Tree(Error),
    /// A cpu node whose `reg` is not one or two cells.
    BadReg,
    Duplicate(u64),
    /// This many CPU nodes exist; more than the caller can hold.
    TooMany(usize),
}

/// Boot options the kernel understands, from the `ferrite.*` words of the /chosen bootargs string
/// (QEMU's `-append`). Words without the `ferrite.` prefix belong to someone else and are ignored;
/// a `ferrite.` word that is not known, or has a value other than `1`, is an error, so a mistyped
/// option can never silently do nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BootOptions {
    /// `ferrite.login-test=1`: run the scripted login scenario (it reads the console, which a
    /// test harness feeds).
    pub login_test: bool,
    /// `ferrite.login=1`: start the interactive login on the console after the self-tests.
    pub login: bool,
    /// `ferrite.power-test=off` or `=reset`: after the self-tests, ask the firmware to power the
    /// machine off or restart it, instead of finishing the headless boot (scripts/power-tests.sh).
    pub power_test: Option<PowerTest>,
    /// `ferrite.persist-check=1` (with `ferrite.login-test=1`): a second boot on a disk that an
    /// earlier boot wrote. Runs only the login scenario, against the files that boot left.
    pub persist_check: bool,
    /// `ferrite.blk-write-test=1`: let the virtio-blk self-test write to the disk. Only for a scratch
    /// disk; without it the self-test only reads.
    pub blk_write_test: bool,
    /// `ferrite.skip-selftests=1` (only with `ferrite.login=1`): a kernel with the self-tests goes on to
    /// the login without the long ones. For boots that look at what is on the disk, after one that ran them.
    pub skip_selftests: bool,
}

/// What `ferrite.power-test` asks the kernel to do at the end of a headless boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerTest {
    Off,
    Reset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionError<'a> {
    Unknown(&'a str),
    BadValue(&'a str),
    /// The same option twice.
    Duplicate(&'a str),
    /// `ferrite.login=1` and `ferrite.login-test=1` together: both would own the console, and
    /// a power test would end the machine under the interactive login. Also
    /// `ferrite.blk-write-test=1` with `ferrite.login=1` or `ferrite.persist-check=1`: those use a disk
    /// whose contents matter.
    Conflict,
    /// `ferrite.persist-check=1` without `ferrite.login-test=1`: there is nothing for it to check.
    NeedsLoginTest,
    /// `ferrite.skip-selftests=1` without `ferrite.login=1`: a boot that does nothing at all.
    NeedsLogin,
}

impl BootOptions {
    pub fn parse(bootargs: &str) -> Result<BootOptions, OptionError<'_>> {
        let mut o = BootOptions::default();
        let (mut seen_test, mut seen_login, mut seen_persist) = (false, false, false);
        let (mut seen_power, mut seen_blk_write, mut seen_skip) = (false, false, false);
        for word in bootargs.split(' ').filter(|w| !w.is_empty()) {
            let Some(opt) = word.strip_prefix("ferrite.") else {
                continue;
            };
            let (key, value) = opt.split_once('=').unwrap_or((opt, ""));
            if key == "power-test" {
                o.power_test = Some(match value {
                    "off" => PowerTest::Off,
                    "reset" => PowerTest::Reset,
                    _ => return Err(OptionError::BadValue(word)),
                });
                if core::mem::replace(&mut seen_power, true) {
                    return Err(OptionError::Duplicate(word));
                }
                continue;
            }
            let (slot, seen) = match key {
                "login-test" => (&mut o.login_test, &mut seen_test),
                "login" => (&mut o.login, &mut seen_login),
                "persist-check" => (&mut o.persist_check, &mut seen_persist),
                "blk-write-test" => (&mut o.blk_write_test, &mut seen_blk_write),
                "skip-selftests" => (&mut o.skip_selftests, &mut seen_skip),
                _ => return Err(OptionError::Unknown(word)),
            };
            if value != "1" {
                return Err(OptionError::BadValue(word));
            }
            if core::mem::replace(seen, true) {
                return Err(OptionError::Duplicate(word));
            }
            *slot = true;
        }
        if o.login && (o.login_test || o.power_test.is_some()) {
            return Err(OptionError::Conflict);
        }
        if o.blk_write_test && (o.login || o.persist_check) {
            return Err(OptionError::Conflict);
        }
        if o.persist_check && !o.login_test {
            return Err(OptionError::NeedsLoginTest);
        }
        if o.skip_selftests && !o.login {
            return Err(OptionError::NeedsLogin);
        }
        Ok(o)
    }

    /// The options of a kernel that has no self-tests in it. It does not know `ferrite.skip-selftests`.
    pub fn parse_product(bootargs: &str) -> Result<BootOptions, OptionError<'_>> {
        let skip = |w: &&str| w.split('=').next() == Some("ferrite.skip-selftests");
        match bootargs.split(' ').find(skip) {
            Some(word) => Err(OptionError::Unknown(word)),
            None => BootOptions::parse(bootargs),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn build() -> Vec<u8> {
        let strings = b"reg\0device_type\0model\0";
        let mut st: Vec<u8> = Vec::new();
        let node = |st: &mut Vec<u8>, name: &str| {
            st.extend(BEGIN_NODE.to_be_bytes());
            st.extend(name.as_bytes());
            st.push(0);
            while !st.len().is_multiple_of(4) {
                st.push(0);
            }
        };
        let prop = |st: &mut Vec<u8>, nameoff: u32, v: &[u8]| {
            st.extend(PROP.to_be_bytes());
            st.extend((v.len() as u32).to_be_bytes());
            st.extend(nameoff.to_be_bytes());
            st.extend(v);
            while !st.len().is_multiple_of(4) {
                st.push(0);
            }
        };
        node(&mut st, "");
        prop(&mut st, 16, b"test-board\0");
        node(&mut st, "memory@40000000");
        let mut reg = Vec::new();
        reg.extend(0x4000_0000u64.to_be_bytes());
        reg.extend(0x2000_0000u64.to_be_bytes());
        prop(&mut st, 0, &reg);
        st.extend(END_NODE.to_be_bytes());
        node(&mut st, "cpus");
        node(&mut st, "cpu@0");
        prop(&mut st, 4, b"cpu\0");
        prop(&mut st, 0, &0u32.to_be_bytes());
        st.extend(END_NODE.to_be_bytes());
        st.extend(END_NODE.to_be_bytes());
        st.extend(END_NODE.to_be_bytes());
        st.extend(END.to_be_bytes());
        let off_struct = 40u32;
        let off_str = off_struct + st.len() as u32;
        let total = off_str + strings.len() as u32;
        let mut h = Vec::new();
        for v in [
            MAGIC,
            total,
            off_struct,
            off_str,
            0,
            17,
            16,
            0,
            strings.len() as u32,
            st.len() as u32,
        ] {
            h.extend(v.to_be_bytes());
        }
        h.extend(&st);
        h.extend(strings);
        h
    }

    #[test]
    fn reads_memory_cpus_model() {
        let b = build();
        let f = Fdt::parse(&b).unwrap();
        assert_eq!(f.memory(), Some((0x4000_0000, 0x2000_0000)));
        assert_eq!(f.cpu_count(), 1);
        assert_eq!(f.string("", "model"), Some("test-board"));
    }

    #[test]
    fn lists_cpu_ids() {
        let b = build();
        let f = Fdt::parse(&b).unwrap();
        let mut ids = [9u64; 4];
        assert_eq!(f.cpu_ids(&mut ids), Ok(1));
        assert_eq!(ids[0], 0);
        assert_eq!(f.cpu_ids(&mut []), Err(CpuListError::TooMany(1)));
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(Fdt::parse(&[0; 64]).err(), Some(Error::BadMagic));
        assert_eq!(Fdt::parse(&[0xd0, 0x0d]).err(), Some(Error::Truncated));
        let mut b = build();
        b.truncate(60);
        assert!(Fdt::parse(&b).is_err());
        // corrupt tags must not panic
        let mut b = build();
        for i in 40..b.len() {
            let old = b[i];
            b[i] = 0xff;
            if let Ok(f) = Fdt::parse(&b) {
                let _ = f.memory();
                let _ = f.cpu_count();
            }
            b[i] = old;
        }
    }

    #[test]
    fn boot_options() {
        assert_eq!(BootOptions::parse(""), Ok(BootOptions::default()));
        assert_eq!(
            BootOptions::parse("console=ttyAMA0 quiet"),
            Ok(BootOptions::default())
        );
        let t = BootOptions::parse("quiet ferrite.login-test=1  x=y").unwrap();
        assert!(t.login_test && !t.login);
        let l = BootOptions::parse("ferrite.login=1").unwrap();
        assert!(l.login && !l.login_test);
    }

    #[test]
    fn persist_check_needs_the_login_test() {
        let o = BootOptions::parse("ferrite.login-test=1 ferrite.persist-check=1").unwrap();
        assert!(o.login_test && o.persist_check);
        assert_eq!(
            BootOptions::parse("ferrite.persist-check=1"),
            Err(OptionError::NeedsLoginTest)
        );
    }

    #[test]
    fn selftests_are_skipped_only_for_the_interactive_login() {
        assert!(
            !BootOptions::parse("ferrite.login=1")
                .unwrap()
                .skip_selftests
        );
        let o = BootOptions::parse("ferrite.login=1 ferrite.skip-selftests=1").unwrap();
        assert!(o.login && o.skip_selftests);
        for (alone, e) in [
            ("ferrite.skip-selftests=1", OptionError::NeedsLogin),
            (
                "ferrite.login-test=1 ferrite.skip-selftests=1",
                OptionError::NeedsLogin,
            ),
            (
                "ferrite.login=1 ferrite.skip-selftests=0",
                OptionError::BadValue("ferrite.skip-selftests=0"),
            ),
        ] {
            assert_eq!(BootOptions::parse(alone), Err(e));
        }
        // a product kernel does not know the option, whatever comes with it
        let word = "ferrite.skip-selftests=1";
        for args in [word, "ferrite.login=1 ferrite.skip-selftests=1 quiet"] {
            assert_eq!(
                BootOptions::parse_product(args),
                Err(OptionError::Unknown(word))
            );
        }
        for args in ["", "quiet ferrite.login=1", "ferrite.login=0", "ferrite.x"] {
            assert_eq!(BootOptions::parse_product(args), BootOptions::parse(args));
        }
    }

    #[test]
    fn blk_write_test_only_when_asked_for() {
        assert!(!BootOptions::parse("").unwrap().blk_write_test);
        let o = BootOptions::parse("ferrite.login-test=1").unwrap();
        assert!(!o.blk_write_test);
        let o = BootOptions::parse("ferrite.login-test=1 ferrite.blk-write-test=1").unwrap();
        assert!(o.blk_write_test && o.login_test);
        assert_eq!(
            BootOptions::parse("ferrite.blk-write-test=0"),
            Err(OptionError::BadValue("ferrite.blk-write-test=0"))
        );
        assert_eq!(
            BootOptions::parse("ferrite.blk-write-test=1 ferrite.blk-write-test=1"),
            Err(OptionError::Duplicate("ferrite.blk-write-test=1"))
        );
        // never on a disk whose contents matter: the interactive login's, or a persistence check's
        assert_eq!(
            BootOptions::parse("ferrite.login=1 ferrite.blk-write-test=1"),
            Err(OptionError::Conflict)
        );
        assert_eq!(
            BootOptions::parse(
                "ferrite.login-test=1 ferrite.persist-check=1 ferrite.blk-write-test=1"
            ),
            Err(OptionError::Conflict)
        );
    }

    #[test]
    fn boot_options_are_strict() {
        assert_eq!(
            BootOptions::parse("ferrite.logn=1"),
            Err(OptionError::Unknown("ferrite.logn=1"))
        );
        assert_eq!(
            BootOptions::parse("ferrite."),
            Err(OptionError::Unknown("ferrite."))
        );
        assert_eq!(
            BootOptions::parse("ferrite.login"),
            Err(OptionError::BadValue("ferrite.login"))
        );
        assert_eq!(
            BootOptions::parse("ferrite.login=0"),
            Err(OptionError::BadValue("ferrite.login=0"))
        );
        assert_eq!(
            BootOptions::parse("ferrite.login=1x"),
            Err(OptionError::BadValue("ferrite.login=1x"))
        );
        assert_eq!(
            BootOptions::parse("ferrite.login=1 ferrite.login=1"),
            Err(OptionError::Duplicate("ferrite.login=1"))
        );
        assert_eq!(
            BootOptions::parse("ferrite.login=1 ferrite.login-test=1"),
            Err(OptionError::Conflict)
        );
        assert_eq!(
            BootOptions::parse("ferrite.power-test=off")
                .unwrap()
                .power_test,
            Some(PowerTest::Off)
        );
        assert_eq!(
            BootOptions::parse("ferrite.power-test=reset")
                .unwrap()
                .power_test,
            Some(PowerTest::Reset)
        );
        for bad in [
            "ferrite.power-test",
            "ferrite.power-test=1",
            "ferrite.power-test=Off",
        ] {
            assert_eq!(BootOptions::parse(bad), Err(OptionError::BadValue(bad)));
        }
        assert_eq!(
            BootOptions::parse("ferrite.power-test=off ferrite.power-test=off"),
            Err(OptionError::Duplicate("ferrite.power-test=off"))
        );
        assert_eq!(
            BootOptions::parse("ferrite.login=1 ferrite.power-test=reset"),
            Err(OptionError::Conflict)
        );
        // a similarly named word that is not ours is not ours
        assert_eq!(
            BootOptions::parse("myferrite.login=7"),
            Ok(BootOptions::default())
        );
        assert_eq!(
            BootOptions::parse("FERRITE.login=7"),
            Ok(BootOptions::default())
        );
    }
}
