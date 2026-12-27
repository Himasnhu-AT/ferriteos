//! What is on the stack when a program starts: the argument count, the pointers to the arguments and
//! the environment, the auxiliary vector and the strings all of these point to.
use crate::PAGE;
use crate::errno::{E2BIG, Errno};
use alloc::vec::Vec;

/// Entries of the auxiliary vector.
pub mod at {
    pub const NULL: u64 = 0;
    /// Address, entry size and count of the program headers.
    pub const PHDR: u64 = 3;
    pub const PHENT: u64 = 4;
    pub const PHNUM: u64 = 5;
    pub const PAGESZ: u64 = 6;
    /// Where the interpreter was loaded; 0 without one.
    pub const BASE: u64 = 7;
    pub const FLAGS: u64 = 8;
    pub const ENTRY: u64 = 9;
    pub const UID: u64 = 11;
    pub const EUID: u64 = 12;
    pub const PLATFORM: u64 = 15;
    pub const HWCAP: u64 = 16;
    /// The unit of times(2), in ticks a second.
    pub const CLKTCK: u64 = 17;
    pub const SECURE: u64 = 23;
    /// Address of 16 random bytes.
    pub const RANDOM: u64 = 25;
    pub const HWCAP2: u64 = 26;
    /// Address of the name the program was started by.
    pub const EXECFN: u64 = 31;
}

/// CPU features told to programs (AT_HWCAP): floating point and SIMD, which every CPU this system
/// runs on has. A program does without the others, so none is claimed that was not looked for.
pub const HWCAP: u64 = 1 << 0 | 1 << 1;

/// A program that is about to start.
pub struct Start<'a> {
    /// The path it was started by.
    pub name: &'a [u8],
    /// The arguments, the program's own name first.
    pub args: &'a [&'a [u8]],
    /// The `NAME=value` entries.
    pub env: &'a [&'a [u8]],
    pub entry: u64,
    /// Address of the program headers in memory, if they are loaded.
    pub phdr: Option<u64>,
    pub phnum: u64,
    pub uid: u32,
    pub random: [u8; 16],
}

/// The bytes that go to [sp, top).
pub struct Stack {
    pub sp: u64,
    pub bytes: Vec<u8>,
}

/// Lays out the stack below `top` (a multiple of 16), using at most `room` bytes. The strings are
/// at the top, below them the table that starts at the stack pointer, which is a multiple of 16.
pub fn initial(top: u64, room: u64, p: &Start<'_>) -> Result<Stack, Errno> {
    assert!(
        top.is_multiple_of(16),
        "the top of the stack is not aligned"
    );
    const PLATFORM: &[u8] = b"aarch64";
    let mut strings: Vec<u8> = Vec::new();
    let mut put = |s: &[u8]| -> Result<u64, Errno> {
        let at = strings.len() as u64;
        strings.try_reserve(s.len() + 1).map_err(|_| E2BIG)?;
        strings.extend_from_slice(s);
        strings.push(0);
        Ok(at)
    };
    // offsets into `strings` first: where they start depends on how long they get
    let args = p.args.iter().map(|a| put(a));
    let args = args.collect::<Result<Vec<u64>, Errno>>()?;
    let env = p.env.iter().map(|e| put(e));
    let env = env.collect::<Result<Vec<u64>, Errno>>()?;
    let name = put(p.name)?;
    let platform = put(PLATFORM)?;
    let random = strings.len() as u64;
    strings.extend_from_slice(&p.random);

    let base = top.checked_sub(strings.len() as u64).ok_or(E2BIG)? & !15;
    let mut aux: Vec<(u64, u64)> = Vec::new();
    if let Some(phdr) = p.phdr {
        aux.extend([(at::PHDR, phdr), (at::PHENT, 56), (at::PHNUM, p.phnum)]);
    }
    aux.extend([
        (at::PAGESZ, PAGE),
        (at::BASE, 0),
        (at::FLAGS, 0),
        (at::ENTRY, p.entry),
        (at::UID, p.uid.into()),
        (at::EUID, p.uid.into()),
        (at::SECURE, 0),
        (at::HWCAP, HWCAP),
        (at::HWCAP2, 0),
        (at::CLKTCK, 100),
        (at::RANDOM, base + random),
        (at::PLATFORM, base + platform),
        (at::EXECFN, base + name),
        (at::NULL, 0),
    ]);
    // the count, two lists that each end with a null pointer, and the vector
    let words = 1 + args.len() + 1 + env.len() + 1 + 2 * aux.len();
    let sp = base.checked_sub(8 * words as u64).ok_or(E2BIG)? & !15;
    if top - sp > room {
        return Err(E2BIG);
    }
    let mut bytes = Vec::new();
    let size = (top - sp) as usize;
    bytes.try_reserve_exact(size).map_err(|_| E2BIG)?;
    let mut word = |w: u64| bytes.extend_from_slice(&w.to_le_bytes());
    word(args.len() as u64);
    args.iter().for_each(|a| word(base + a));
    word(0);
    env.iter().for_each(|e| word(base + e));
    word(0);
    for (tag, value) in aux {
        word(tag);
        word(value);
    }
    bytes.resize((base - sp) as usize, 0);
    bytes.extend_from_slice(&strings);
    bytes.resize(size, 0);
    Ok(Stack { sp, bytes })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOP: u64 = 0x7f_ffff_0000;

    fn start<'a>(args: &'a [&'a [u8]], env: &'a [&'a [u8]]) -> Start<'a> {
        Start {
            name: b"/bin/prog",
            args,
            env,
            entry: 0x40_0120,
            phdr: Some(0x40_0040),
            phnum: 4,
            uid: 1000,
            random: *b"0123456789abcdef",
        }
    }

    /// The arguments, the environment and the auxiliary vector.
    type Parts<'a> = (Vec<&'a [u8]>, Vec<&'a [u8]>, Vec<(u64, u64)>);

    /// Reads a stack the way a C library does.
    struct Reader<'a>(&'a Stack);

    impl<'a> Reader<'a> {
        fn word(&self, at: u64) -> u64 {
            let i = (at - self.0.sp) as usize;
            u64::from_le_bytes(self.0.bytes[i..i + 8].try_into().unwrap())
        }
        fn string(&self, at: u64) -> &'a [u8] {
            let s = &self.0.bytes[(at - self.0.sp) as usize..];
            &s[..s.iter().position(|b| *b == 0).unwrap()]
        }
        /// The strings of a list and the address after its null pointer.
        fn list(&self, mut at: u64) -> (Vec<&'a [u8]>, u64) {
            let mut out = Vec::new();
            while self.word(at) != 0 {
                out.push(self.string(self.word(at)));
                at += 8;
            }
            (out, at + 8)
        }
        fn all(&self) -> Parts<'a> {
            let (args, at) = self.list(self.0.sp + 8);
            assert_eq!(self.word(self.0.sp), args.len() as u64);
            let (env, mut at) = self.list(at);
            let mut aux = Vec::new();
            while self.word(at) != at::NULL {
                aux.push((self.word(at), self.word(at + 8)));
                at += 16;
            }
            (args, env, aux)
        }
    }

    #[test]
    fn a_program_finds_its_arguments_environment_and_vector() {
        let args: &[&[u8]] = &[b"prog", b"", b"two words"];
        let env: &[&[u8]] = &[b"HOME=/home/alice", b"EMPTY="];
        let s = initial(TOP, 1 << 20, &start(args, env)).unwrap();
        assert_eq!(s.sp + s.bytes.len() as u64, TOP);
        let r = Reader(&s);
        let (a, e, aux) = r.all();
        assert_eq!((a, e), (args.to_vec(), env.to_vec()));
        let get = |tag| aux.iter().find(|x| x.0 == tag).map(|x| x.1);
        assert_eq!(get(at::PHDR), Some(0x40_0040));
        assert_eq!((get(at::PHENT), get(at::PHNUM)), (Some(56), Some(4)));
        assert_eq!(get(at::PAGESZ), Some(4096));
        assert_eq!(get(at::ENTRY), Some(0x40_0120));
        assert_eq!((get(at::UID), get(at::EUID)), (Some(1000), Some(1000)));
        assert_eq!((get(at::SECURE), get(at::BASE)), (Some(0), Some(0)));
        assert_eq!(r.string(get(at::EXECFN).unwrap()), b"/bin/prog");
        assert_eq!(r.string(get(at::PLATFORM).unwrap()), b"aarch64");
        let random = (get(at::RANDOM).unwrap() - s.sp) as usize;
        assert_eq!(&s.bytes[random..random + 16], b"0123456789abcdef");
        // no entry twice
        let mut tags: Vec<u64> = aux.iter().map(|x| x.0).collect();
        tags.sort_unstable();
        tags.dedup();
        assert_eq!(tags.len(), aux.len());
    }

    #[test]
    fn the_stack_pointer_is_aligned_whatever_the_counts_and_lengths() {
        for n in 0..6 {
            for len in 0..17 {
                let text = [b'x'; 17];
                let args = alloc::vec![&text[..len]; n];
                for env in [&[][..], &[&b"A=b"[..]][..]] {
                    let s = initial(TOP, 1 << 20, &start(&args, env)).unwrap();
                    assert_eq!(s.sp % 16, 0, "{n} arguments of {len} bytes");
                    let (a, e, _) = Reader(&s).all();
                    assert_eq!((a, e), (args.clone(), env.to_vec()));
                }
            }
        }
    }

    #[test]
    fn headers_that_are_not_loaded_are_not_mentioned() {
        let mut p = start(&[], &[]);
        p.phdr = None;
        let s = initial(TOP, 1 << 20, &p).unwrap();
        let (_, _, aux) = Reader(&s).all();
        assert!(
            aux.iter()
                .all(|(tag, _)| !(at::PHDR..=at::PHNUM).contains(tag))
        );
    }

    #[test]
    fn what_does_not_fit_is_refused() {
        let long = alloc::vec![b'x'; 5000];
        let args: &[&[u8]] = &[&long];
        let p = start(args, &[]);
        let need = initial(TOP, 1 << 20, &p).unwrap().bytes.len() as u64;
        assert!(initial(TOP, need, &p).is_ok());
        assert_eq!(initial(TOP, need - 1, &p).err(), Some(E2BIG));
        // and a stack at the very bottom of memory does not wrap around
        assert_eq!(initial(4096, 1 << 20, &p).err(), Some(E2BIG));
        assert_eq!(initial(5120, 1 << 20, &p).err(), Some(E2BIG));
    }
}
