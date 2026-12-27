//! The heap (brk) and the arguments of mmap.
use crate::PAGE;
use crate::errno::*;

/// Protection bits of mmap and mprotect; the numbers are the ones Ferrite uses too.
pub const PROT_WRITE: u64 = 2;
pub const PROT_EXEC: u64 = 4;
const PROT_ALL: u64 = 7;

/// The heap of a process: what lies between where it started and the break.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Heap {
    start: u64,
    end: u64,
}

/// What a move of the break means for the pages of the heap: [from, to), page aligned.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Change {
    /// The new break is in the same page, or is where it was.
    None,
    Map {
        from: u64,
        to: u64,
    },
    Unmap {
        from: u64,
        to: u64,
    },
}

fn page_up(a: u64) -> Option<u64> {
    a.checked_next_multiple_of(PAGE)
}

impl Heap {
    /// An empty heap on the first page after a program that ends at `image_end`. None if there is no
    /// such page.
    pub fn after(image_end: u64) -> Option<Heap> {
        let start = page_up(image_end)?;
        Some(Heap { start, end: start })
    }

    /// The break: one past the last byte of the heap.
    pub fn end(&self) -> u64 {
        self.end
    }

    /// What has to happen for the break to be at `want`; None if it cannot be there (below the
    /// start, which is also how a program asks where it is, or beyond every address).
    pub fn change(&self, want: u64) -> Option<Change> {
        if want < self.start {
            return None;
        }
        // self.end was accepted here once
        let (old, new) = (page_up(self.end)?, page_up(want)?);
        Some(match new.cmp(&old) {
            core::cmp::Ordering::Equal => Change::None,
            core::cmp::Ordering::Greater => Change::Map { from: old, to: new },
            core::cmp::Ordering::Less => Change::Unmap { from: new, to: old },
        })
    }

    /// Moves the break, once the change was made.
    pub fn set(&mut self, want: u64) {
        self.end = want;
    }
}

/// Where a mapping may go.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place {
    /// Wherever there is room; at this address if that is free.
    Anywhere(Option<u64>),
    /// Here, in place of what is mapped there.
    Replace(u64),
    /// Here, if nothing is mapped there.
    Free(u64),
}

/// An mmap call whose arguments make sense.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Mapping {
    pub place: Place,
    pub pages: u64,
    pub prot: u8,
    pub shared: bool,
    /// Not backed by a file; the descriptor means nothing.
    pub anonymous: bool,
}

const MAP_SHARED: u64 = 1;
const MAP_PRIVATE: u64 = 2;
const MAP_TYPE: u64 = 0xf;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
/// Flags that ask for nothing a program could notice here: old markers with no meaning
/// (DENYWRITE, EXECUTABLE), hints about when pages are made (NORESERVE, POPULATE, NONBLOCK, STACK)
/// and LOCKED, since no page is ever swapped out.
const MAP_IGNORED: u64 = 0x800 | 0x1000 | 0x2000 | 0x4000 | 0x8000 | 0x1_0000 | 0x2_0000;

/// Memory is never writable and executable at once on this system, for any program.
fn check_prot(prot: u64) -> Result<u8, Errno> {
    if prot & PROT_WRITE != 0 && prot & PROT_EXEC != 0 {
        return Err(EACCES);
    }
    Ok((prot & PROT_ALL) as u8)
}

/// Checks the arguments of mmap against the addresses [lo, hi) a program may use.
pub fn mmap(
    (addr, len, prot, flags, offset): (u64, u64, u64, u64, u64),
    (lo, hi): (u64, u64),
) -> Result<Mapping, Errno> {
    if !offset.is_multiple_of(PAGE) || len == 0 {
        return Err(EINVAL);
    }
    let shared = match flags & MAP_TYPE {
        MAP_SHARED => true,
        MAP_PRIVATE => false,
        _ => return Err(EINVAL),
    };
    let known = MAP_TYPE | MAP_FIXED | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_IGNORED;
    if flags & !known != 0 {
        return Err(EINVAL);
    }
    let len = page_up(len).filter(|l| *l <= hi - lo).ok_or(ENOMEM)?;
    let place = if flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0 {
        if !addr.is_multiple_of(PAGE) {
            return Err(EINVAL);
        }
        if addr < lo {
            return Err(EPERM);
        }
        if addr > hi - len {
            return Err(ENOMEM);
        }
        if flags & MAP_FIXED_NOREPLACE != 0 {
            Place::Free(addr)
        } else {
            Place::Replace(addr)
        }
    } else {
        let hint = addr & !(PAGE - 1);
        Place::Anywhere((lo..=hi - len).contains(&hint).then_some(hint))
    };
    Ok(Mapping {
        place,
        pages: len / PAGE,
        prot: check_prot(prot)?,
        shared,
        anonymous: flags & MAP_ANONYMOUS != 0,
    })
}

/// The range of a munmap call as (address, pages), cut to the addresses [lo, hi) a program may use:
/// below them nothing is ever mapped. None: nothing to do.
pub fn munmap(addr: u64, len: u64, (lo, hi): (u64, u64)) -> Result<Option<(u64, u64)>, Errno> {
    let end = page_up(len)
        .filter(|l| *l != 0 && addr.is_multiple_of(PAGE))
        .and_then(|l| addr.checked_add(l))
        .filter(|e| *e <= hi)
        .ok_or(EINVAL)?;
    let from = addr.max(lo);
    Ok((from < end).then(|| (from, (end - from) / PAGE)))
}

/// The range and protection of an mprotect call as (address, pages, protection). None: nothing to do.
pub fn mprotect(
    addr: u64,
    len: u64,
    prot: u64,
    (lo, hi): (u64, u64),
) -> Result<Option<(u64, u64, u8)>, Errno> {
    if !addr.is_multiple_of(PAGE) || prot & !PROT_ALL != 0 {
        return Err(EINVAL);
    }
    let len = page_up(len).ok_or(ENOMEM)?;
    if len == 0 {
        return Ok(None);
    }
    let end = addr.checked_add(len).ok_or(ENOMEM)?;
    if addr < lo || end > hi {
        return Err(ENOMEM);
    }
    Ok(Some((addr, len / PAGE, check_prot(prot)?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const AREA: (u64, u64) = (0x10_0000, 1 << 39);
    const ANON: u64 = MAP_PRIVATE | MAP_ANONYMOUS;

    #[test]
    fn the_break_moves_by_bytes_and_the_pages_follow() {
        let mut h = Heap::after(0x41_2345).unwrap();
        assert_eq!(h.end(), 0x41_3000);
        assert_eq!(h.change(0), None); // the question where it is
        assert_eq!(h.change(0x41_2fff), None);
        assert_eq!(h.change(0x41_3000), Some(Change::None));
        let grow = Change::Map {
            from: 0x41_3000,
            to: 0x41_4000,
        };
        assert_eq!(h.change(0x41_3001), Some(grow));
        assert_eq!(h.change(0x41_4000), Some(grow));
        h.set(0x41_3001);
        // the rest of the page is there already
        assert_eq!(h.change(0x41_4000), Some(Change::None));
        assert_eq!(
            h.change(0x41_4001),
            Some(Change::Map {
                from: 0x41_4000,
                to: 0x41_5000
            })
        );
        h.set(0x41_9800);
        assert_eq!(h.change(0x41_9001), Some(Change::None));
        assert_eq!(
            h.change(0x41_3000),
            Some(Change::Unmap {
                from: 0x41_3000,
                to: 0x41_a000
            })
        );
        assert_eq!(h.change(u64::MAX), None);
        assert_eq!(
            h.change(u64::MAX - 4096),
            Some(Change::Map {
                from: 0x41_a000,
                to: u64::MAX - 4095
            })
        );
        assert_eq!(Heap::after(0x41_3000).unwrap().end(), 0x41_3000);
        assert_eq!(Heap::after(u64::MAX), None);
    }

    #[test]
    fn an_ordinary_mapping() {
        let m = mmap((0, 5000, 3, ANON, 0), AREA).unwrap();
        assert_eq!(
            m,
            Mapping {
                place: Place::Anywhere(None),
                pages: 2,
                prot: 3,
                shared: false,
                anonymous: true
            }
        );
        // what a C library adds for a thread's stack
        assert_eq!(mmap((0, 5000, 3, ANON | 0x2_4000, 0), AREA), Ok(m));
        assert!(mmap((0, 1, 3, MAP_SHARED, 0), AREA).unwrap().shared);
    }

    #[test]
    fn a_hint_is_rounded_and_dropped_if_no_program_can_have_it() {
        let hint = |a: u64| mmap((a, 4096, 3, ANON, 0), AREA).unwrap().place;
        assert_eq!(hint(0x50_0123), Place::Anywhere(Some(0x50_0000)));
        assert_eq!(hint(0x1000), Place::Anywhere(None));
        assert_eq!(hint(AREA.1 - 4096), Place::Anywhere(Some(AREA.1 - 4096)));
        assert_eq!(hint(AREA.1), Place::Anywhere(None));
        assert_eq!(hint(u64::MAX), Place::Anywhere(None));
    }

    #[test]
    fn a_fixed_address_is_taken_as_it_is_or_refused() {
        let at = |a: u64, extra: u64| mmap((a, 4096, 3, ANON | extra, 0), AREA).map(|m| m.place);
        assert_eq!(at(0x50_0000, MAP_FIXED), Ok(Place::Replace(0x50_0000)));
        let free = MAP_FIXED_NOREPLACE;
        assert_eq!(at(0x50_0000, free), Ok(Place::Free(0x50_0000)));
        // both together: nothing is replaced
        assert_eq!(at(0x50_0000, free | MAP_FIXED), Ok(Place::Free(0x50_0000)));
        assert_eq!(at(0x50_0001, MAP_FIXED), Err(EINVAL));
        assert_eq!(at(0, MAP_FIXED), Err(EPERM));
        assert_eq!(
            at(AREA.1 - 4096, MAP_FIXED),
            Ok(Place::Replace(AREA.1 - 4096))
        );
        assert_eq!(at(AREA.1, MAP_FIXED), Err(ENOMEM));
        assert_eq!(at(u64::MAX - 4095, MAP_FIXED), Err(ENOMEM));
    }

    #[test]
    fn bad_mappings_are_refused() {
        let err = |a| mmap(a, AREA).unwrap_err();
        assert_eq!(err((0, 0, 3, ANON, 0)), EINVAL);
        assert_eq!(err((0, 4096, 3, ANON, 1)), EINVAL);
        assert_eq!(err((0, 4096, 3, MAP_ANONYMOUS, 0)), EINVAL); // neither shared nor private
        assert_eq!(err((0, 4096, 3, MAP_ANONYMOUS | 3, 0)), EINVAL);
        assert_eq!(err((0, 4096, 3, ANON | 0x4_0000, 0)), EINVAL); // huge pages
        assert_eq!(err((0, 4096, 3, ANON | 0x100, 0)), EINVAL); // a stack that grows
        assert_eq!(err((0, 4096, 3, ANON | 1 << 40, 0)), EINVAL);
        assert_eq!(err((0, u64::MAX, 3, ANON, 0)), ENOMEM);
        assert_eq!(err((0, u64::MAX - 8191, 3, ANON, 0)), ENOMEM);
        assert_eq!(err((0, AREA.1, 3, ANON, 0)), ENOMEM);
        assert_eq!(err((0, 4096, 7, ANON, 0)), EACCES);
        assert_eq!(err((0, 4096, 6, ANON, 0)), EACCES);
        assert_eq!(mmap((0, 4096, 5, ANON, 0), AREA).unwrap().prot, 5);
    }

    #[test]
    fn unmapping_reaches_only_a_programs_own_addresses() {
        assert_eq!(munmap(0x50_0000, 1, AREA), Ok(Some((0x50_0000, 1))));
        assert_eq!(munmap(0x50_0000, 4097, AREA), Ok(Some((0x50_0000, 2))));
        // where nothing can be mapped there is nothing to do, and that is no error
        assert_eq!(munmap(0, 4096, AREA), Ok(None));
        assert_eq!(munmap(0, 0x10_1000, AREA), Ok(Some((0x10_0000, 1))));
        assert_eq!(munmap(0x50_0001, 4096, AREA), Err(EINVAL));
        assert_eq!(munmap(0x50_0000, 0, AREA), Err(EINVAL));
        assert_eq!(
            munmap(AREA.1 - 4096, 4096, AREA),
            Ok(Some((AREA.1 - 4096, 1)))
        );
        assert_eq!(munmap(AREA.1 - 4096, 4097, AREA), Err(EINVAL));
        assert_eq!(munmap(0x50_0000, u64::MAX, AREA), Err(EINVAL));
        assert_eq!(munmap(0x50_0000, u64::MAX - 0x50_0000, AREA), Err(EINVAL));
    }

    #[test]
    fn protecting() {
        assert_eq!(mprotect(0x50_0000, 1, 1, AREA), Ok(Some((0x50_0000, 1, 1))));
        assert_eq!(mprotect(0x50_0000, 0, 1, AREA), Ok(None));
        assert_eq!(mprotect(0x50_0001, 1, 1, AREA), Err(EINVAL));
        assert_eq!(mprotect(0x50_0000, 1, 8, AREA), Err(EINVAL));
        assert_eq!(mprotect(0x50_0000, 1, 6, AREA), Err(EACCES));
        assert_eq!(mprotect(0, 4096, 1, AREA), Err(ENOMEM));
        assert_eq!(mprotect(AREA.1, 4096, 1, AREA), Err(ENOMEM));
        assert_eq!(mprotect(0x50_0000, u64::MAX, 1, AREA), Err(ENOMEM));
        assert_eq!(
            mprotect(0x50_0000, u64::MAX - 0x50_0000, 1, AREA),
            Err(ENOMEM)
        );
    }
}
