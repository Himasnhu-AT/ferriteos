use kvm::*;

const RAM_BASE: u64 = 0x4000_0000;
const RAM_SIZE: u64 = 512 * 1024 * 1024;

fn arena() -> Arena {
    Arena {
        ram_base: RAM_BASE,
        ram_size: RAM_SIZE,
        slots: 128,
        slot_pages: 17,
    }
}

/// Mirrors the real image: text, rodata, data, bss, one guard page, 256 KiB boot stack.
fn layout() -> Layout {
    let k = RAM_BASE + 0x8_0000;
    Layout {
        ram_base: RAM_BASE,
        ram_size: RAM_SIZE,
        extra_ram: 0,
        text: (k, k + 0x10_0000),
        rodata: (k + 0x10_0000, k + 0x14_0000),
        kernel_end: k + 0x14_0000 + 0x8_0000 + 0x1000 + 0x4_0000,
        boot_guard: k + 0x14_0000 + 0x8_0000,
        arena: arena(),
    }
}

/// Table memory on the host: tables live in a Vec, "physical" addresses are fake but page aligned.
struct VecMem {
    tables: Vec<(Table, u64, Vec<u64>)>,
}

impl VecMem {
    fn new(fill: u64) -> Self {
        let mut tables = Vec::new();
        let mut pa = 0x4100_0000;
        let mut add = |t: Table| {
            tables.push((t, pa, vec![fill; ENTRIES]));
            pa += PAGE;
        };
        add(Table::L1);
        add(Table::L2);
        for i in 0..IMAGE_TABLES {
            add(Table::Image(i));
        }
        for k in 0..arena().l2_entries() as usize {
            add(Table::Arena(k));
        }
        add(Table::BootL1);
        for g in 2..8 {
            add(Table::Ram(g)); // tables for RAM that is mapped after boot (zeroed by the kernel)
        }
        VecMem { tables }
    }
    fn built() -> Self {
        let mut m = VecMem::new(0xdead_beef_dead_beef); // garbage: the builder must overwrite all
        build_kernel_map(&layout(), &mut m).unwrap();
        m
    }
    fn entry(&mut self, t: Table, idx: usize) -> &mut u64 {
        &mut self.tables.iter_mut().find(|e| e.0 == t).unwrap().2[idx]
    }
}

impl TableMem for VecMem {
    fn pa(&self, t: Table) -> u64 {
        self.tables.iter().find(|e| e.0 == t).unwrap().1
    }
    fn write(&mut self, t: Table, idx: usize, v: u64) {
        *self.entry(t, idx) = v;
    }
    fn read(&self, table_pa: u64, idx: usize) -> Option<u64> {
        self.tables
            .iter()
            .find(|e| e.1 == table_pa)
            .map(|e| e.2[idx])
    }
}

fn walk(m: &VecMem, va: u64) -> Result<Translation, Fault> {
    translate(m, m.pa(Table::L1), Half::High, va)
}

// ---- address conversion ----

#[test]
fn conversion_round_trips_and_edges() {
    assert_eq!(phys_to_virt(0), Ok(KBASE));
    assert_eq!(phys_to_virt(RAM_BASE), Ok(KBASE + RAM_BASE));
    assert_eq!(phys_to_virt(SPACE - 1), Ok(u64::MAX));
    assert_eq!(virt_to_phys(KBASE), Ok(0));
    assert_eq!(virt_to_phys(u64::MAX), Ok(SPACE - 1));
    for pa in [0, 1, 0x4008_0000, RAM_BASE + RAM_SIZE - 1, SPACE - 1] {
        assert_eq!(virt_to_phys(phys_to_virt(pa).unwrap()), Ok(pa));
    }
}

#[test]
fn conversion_rejects_out_of_range() {
    assert_eq!(phys_to_virt(SPACE), Err(AddrError::PhysOutOfRange(SPACE)));
    assert_eq!(
        phys_to_virt(u64::MAX),
        Err(AddrError::PhysOutOfRange(u64::MAX))
    );
    assert_eq!(
        virt_to_phys(KBASE - 1),
        Err(AddrError::NotKernelVirt(KBASE - 1))
    );
    // an identity (physical) address must never be accepted as a kernel virtual address
    assert_eq!(
        virt_to_phys(RAM_BASE),
        Err(AddrError::NotKernelVirt(RAM_BASE))
    );
    assert_eq!(virt_to_phys(0), Err(AddrError::NotKernelVirt(0)));
    // a user address (TTBR0 half)
    assert!(virt_to_phys(0x1_0000_0000).is_err());
}

// ---- descriptors ----

#[test]
fn leaf_encoding_is_exact() {
    // Text page: valid, page, attr 1, inner shareable, AF, read only, UXN only
    let d = leaf(3, 0x4008_0000, Perm::Text).unwrap();
    assert_eq!(
        d,
        0x4008_0000 | 1 | 2 | (1 << 2) | (3 << 8) | (1 << 10) | (1 << 7) | (1 << 54)
    );
    // 2 MiB block: bit 1 clear
    let b = leaf(2, 0x4020_0000, Perm::Data).unwrap();
    assert_eq!(b & 3, 1);
    // 1 GiB device block
    let g = leaf(1, 0, Perm::Device).unwrap();
    assert_eq!(g, 1 | (1 << 10) | (1 << 53) | (1 << 54));
}

#[test]
fn leaf_rejects_misaligned_and_bad_levels() {
    assert_eq!(
        leaf(3, 0x1001, Perm::Data),
        Err(DescError::Misaligned {
            pa: 0x1001,
            align: PAGE
        })
    );
    assert_eq!(
        leaf(2, 0x4010_0000, Perm::Data),
        Err(DescError::Misaligned {
            pa: 0x4010_0000,
            align: L2_SPAN
        })
    );
    assert_eq!(
        leaf(1, 0x4020_0000, Perm::Data),
        Err(DescError::Misaligned {
            pa: 0x4020_0000,
            align: L1_SPAN
        })
    );
    assert_eq!(leaf(0, 0, Perm::Data), Err(DescError::BadLevel(0)));
    assert_eq!(leaf(4, 0, Perm::Data), Err(DescError::BadLevel(4)));
    assert_eq!(
        leaf(3, SPACE, Perm::Data),
        Err(DescError::OutOfRange(SPACE))
    );
    assert_eq!(
        table(0x123),
        Err(DescError::Misaligned {
            pa: 0x123,
            align: PAGE
        })
    );
    assert_eq!(table(SPACE), Err(DescError::OutOfRange(SPACE)));
}

#[test]
fn decode_round_trips_every_perm_and_level() {
    for perm in [
        Perm::Device,
        Perm::Text,
        Perm::Rodata,
        Perm::Data,
        Perm::BootText,
    ] {
        for (level, pa) in [(1u8, L1_SPAN), (2, 7 * L2_SPAN), (3, 0x4008_3000)] {
            let raw = leaf(level, pa, perm).unwrap();
            match decode(level, raw) {
                Entry::Leaf(l) => {
                    assert_eq!(l.pa, pa);
                    assert_eq!(l.level, level);
                    assert!(!l.violates_wx(), "{perm:?} must satisfy W^X");
                    assert!(!l.el0_access && !l.el0_exec, "{perm:?} must be kernel only");
                    let want_ro = matches!(perm, Perm::Text | Perm::Rodata | Perm::BootText);
                    assert_eq!(l.read_only, want_ro);
                    let want_x = matches!(perm, Perm::Text | Perm::BootText);
                    assert_eq!(l.el1_exec, want_x);
                }
                e => panic!("{e:?}"),
            }
        }
    }
}

#[test]
fn decode_invalid_and_reserved_encodings() {
    assert_eq!(decode(1, 0), Entry::Invalid);
    assert_eq!(
        decode(3, 0b01),
        Entry::Invalid,
        "level-3 block encoding is reserved"
    );
    assert_eq!(decode(2, 0b10), Entry::Invalid, "valid bit clear");
    assert_eq!(
        decode(1, table(0x4100_0000).unwrap()),
        Entry::Table { pa: 0x4100_0000 }
    );
    // a level-3 table-looking descriptor is a page, never a table
    assert!(matches!(decode(3, 0x4100_0003), Entry::Leaf(_)));
    assert_eq!(decode(7, 3), Entry::Invalid);
}

#[test]
fn wx_predicate_catches_every_combination() {
    let base = |ro, el0, x1, x0| Leaf {
        level: 3,
        pa: 0,
        attr_index: 1,
        read_only: ro,
        el0_access: el0,
        el1_exec: x1,
        el0_exec: x0,
    };
    assert!(base(false, false, true, false).violates_wx(), "EL1 RWX");
    assert!(base(false, true, false, true).violates_wx(), "EL0 RWX");
    assert!(!base(true, false, true, false).violates_wx(), "RX");
    assert!(!base(false, false, false, false).violates_wx(), "RW NX");
    assert!(
        !base(true, true, true, true).violates_wx(),
        "read-only is never writable"
    );
    // writable by EL1 only, executable by EL0 only: EL0 cannot write it, EL1 cannot execute it
    assert!(!base(false, false, false, true).violates_wx());
}

// ---- layout ----

#[test]
fn real_layout_validates() {
    assert_eq!(layout().validate(), Ok(()));
}

#[test]
fn layout_rejects_each_broken_invariant() {
    let l = layout();
    let bad = |f: &dyn Fn(&mut Layout)| {
        let mut x = l;
        f(&mut x);
        x.validate()
    };
    assert_eq!(bad(&|x| x.ram_size = 0), Err(LayoutError::BadRam));
    assert_eq!(bad(&|x| x.ram_base += PAGE), Err(LayoutError::BadRam));
    assert_eq!(
        bad(&|x| x.ram_size = SPACE + L2_SPAN),
        Err(LayoutError::BadRam)
    );
    assert_eq!(bad(&|x| x.text.0 += 1), Err(LayoutError::BadSections));
    assert_eq!(
        bad(&|x| x.text = (x.text.1, x.text.0)),
        Err(LayoutError::BadSections)
    );
    assert_eq!(
        bad(&|x| x.rodata.0 = x.text.1 - PAGE),
        Err(LayoutError::BadSections),
        "overlap"
    );
    assert_eq!(
        bad(&|x| x.rodata.1 = x.rodata.0),
        Err(LayoutError::BadSections),
        "empty"
    );
    assert_eq!(
        bad(&|x| x.text.0 = RAM_BASE - PAGE),
        Err(LayoutError::BadSections)
    );
    assert_eq!(
        bad(&|x| x.kernel_end = RAM_BASE + IMAGE_WINDOW + PAGE),
        Err(LayoutError::ImageTooLarge)
    );
    assert_eq!(
        bad(&|x| x.boot_guard = x.rodata.1 - PAGE),
        Err(LayoutError::BadBootGuard)
    );
    assert_eq!(
        bad(&|x| x.boot_guard = x.kernel_end),
        Err(LayoutError::BadBootGuard)
    );
    assert_eq!(bad(&|x| x.boot_guard += 8), Err(LayoutError::BadBootGuard));
    assert_eq!(bad(&|x| x.arena.slots = 0), Err(LayoutError::BadArena));
    assert_eq!(
        bad(&|x| x.arena.slot_pages = 1),
        Err(LayoutError::BadArena),
        "no stack page"
    );
    assert_eq!(
        bad(&|x| x.arena.slots = 1 << 20),
        Err(LayoutError::BadArena),
        "larger than RAM"
    );
    assert_eq!(
        bad(&|x| x.arena.ram_size = L2_SPAN * 3),
        Err(LayoutError::BadArena)
    );
}

#[test]
fn image_exactly_filling_the_window_is_accepted() {
    let mut l = layout();
    l.kernel_end = RAM_BASE + IMAGE_WINDOW;
    assert_eq!(l.validate(), Ok(()));
}

#[test]
fn arena_geometry() {
    let a = arena();
    assert_eq!(a.l2_entries(), 5); // 128 * 17 pages = 8.5 MiB -> 5 regions of 2 MiB
    assert_eq!(a.base(), RAM_BASE + RAM_SIZE - 5 * L2_SPAN);
    assert_eq!(a.base() % L2_SPAN, 0);
    assert!(a.is_guard(a.base()));
    assert!(a.is_guard(a.base() + PAGE - 1));
    assert!(!a.is_guard(a.base() + PAGE));
    assert!(a.is_guard(a.base() + a.slot_bytes()));
    assert!(!a.is_guard(a.base() - 1));
    assert!(!a.is_guard(a.end()), "end of the last slot is outside");
    assert!(a.is_guard(a.end() - a.slot_bytes()));
    assert!(
        a.in_window(a.end()),
        "window is whole 2 MiB regions, wider than the slots"
    );
    assert!(!a.in_window(a.base() - 1));
    assert!(!a.in_window(RAM_BASE + RAM_SIZE));
}

// ---- builder + audit ----

#[test]
fn built_map_passes_the_audit() {
    let m = VecMem::built();
    let r = audit_kernel_map(&layout(), &m, m.pa(Table::L1)).unwrap();
    assert_eq!(r.guards_checked, 1 + 128, "boot guard + one per stack slot");
    assert_eq!(r.text_pages, 0x10_0000 / PAGE);
    assert_eq!(r.pages_checked, RAM_SIZE / PAGE - r.guards_checked);
}

/// A machine with 4 GiB of RAM: the boot map covers the first 512 MiB, the rest is added later.
fn big_layout(extra: u64) -> Layout {
    Layout {
        extra_ram: extra,
        ..layout()
    }
}

/// The built boot map, then the extra RAM on top of it, the way the kernel does it.
fn built_with_extra(extra: u64) -> VecMem {
    let mut m = VecMem::built();
    // the kernel's new tables start zeroed
    for (t, _, e) in m.tables.iter_mut() {
        if matches!(t, Table::Ram(_)) {
            e.fill(0);
        }
    }
    build_extra_ram(&big_layout(extra), &mut m).unwrap();
    m
}

const FOUR_GIB: u64 = 4 * L1_SPAN;

#[test]
fn four_gigabytes_of_ram_are_mapped_and_audited() {
    // 4 GiB from 1 GiB: 512 MiB at boot and 3.5 GiB extra, up to PA 5 GiB
    let extra = FOUR_GIB - RAM_SIZE;
    assert_eq!(big_layout(extra).validate(), Ok(()));
    assert_eq!(big_layout(extra).ram_end(), RAM_BASE + FOUR_GIB);
    assert_eq!(extra_ram_gigabytes(&big_layout(extra)), 2..5);
    let m = built_with_extra(extra);
    let r = audit_kernel_map(&big_layout(extra), &m, m.pa(Table::L1)).unwrap();
    // every page of the extra RAM is counted, none of it is a guard
    assert_eq!(r.guards_checked, 1 + 128);
    assert_eq!(r.pages_checked, FOUR_GIB / PAGE - r.guards_checked);
    // the first and the last byte of RAM, and the rest of the RAM gigabyte, translate linearly
    for pa in [
        RAM_BASE + RAM_SIZE,
        RAM_BASE + RAM_SIZE + L2_SPAN,
        2 * L1_SPAN,
        3 * L1_SPAN + 12345,
        RAM_BASE + FOUR_GIB - 1,
    ] {
        let t = walk(&m, KBASE + pa).unwrap_or_else(|f| panic!("{pa:#x}: {f:?}"));
        assert_eq!(t.pa, pa);
        assert!(t.leaf.attr_index == ATTR_NORMAL && !t.leaf.read_only && !t.leaf.el1_exec);
    }
    // not one byte more
    for pa in [
        RAM_BASE + FOUR_GIB,
        RAM_BASE + FOUR_GIB + L2_SPAN,
        SPACE - 1,
    ] {
        assert!(walk(&m, KBASE + pa).is_err(), "{pa:#x}");
    }
}

#[test]
fn extra_ram_that_ends_inside_a_gigabyte_or_fits_the_ram_gigabyte() {
    // 512 MiB boot + 256 MiB: all in the gigabyte that already has a table
    let m = built_with_extra(256 << 20);
    assert!(extra_ram_gigabytes(&big_layout(256 << 20)).is_empty());
    audit_kernel_map(&big_layout(256 << 20), &m, m.pa(Table::L1)).unwrap();
    assert!(walk(&m, KBASE + RAM_BASE + RAM_SIZE + (256 << 20) - 1).is_ok());
    assert!(walk(&m, KBASE + RAM_BASE + RAM_SIZE + (256 << 20)).is_err());
    // 2 MiB into the third gigabyte
    let extra = L1_SPAN - RAM_SIZE + L2_SPAN;
    assert_eq!(extra_ram_gigabytes(&big_layout(extra)), 2..3);
    let m = built_with_extra(extra);
    audit_kernel_map(&big_layout(extra), &m, m.pa(Table::L1)).unwrap();
    assert!(walk(&m, KBASE + 2 * L1_SPAN + L2_SPAN - 1).is_ok());
    assert!(walk(&m, KBASE + 2 * L1_SPAN + L2_SPAN).is_err());
    // no extra RAM: nothing to do
    assert!(extra_ram_gigabytes(&big_layout(0)).is_empty());
    let mut m = VecMem::built();
    assert_eq!(build_extra_ram(&big_layout(0), &mut m), Ok(0));
}

#[test]
fn extra_ram_is_checked() {
    let bad = |extra: u64| big_layout(extra).validate();
    assert_eq!(bad(PAGE), Err(LayoutError::BadExtraRam));
    assert_eq!(bad(L2_SPAN + PAGE), Err(LayoutError::BadExtraRam));
    assert_eq!(bad(SPACE), Err(LayoutError::BadExtraRam));
    assert_eq!(bad(L2_SPAN), Ok(()));
    // the audit catches a gap, a wrong permission and a mapping past the end in the extra RAM
    let extra = FOUR_GIB - RAM_SIZE;
    let mut m = built_with_extra(extra);
    *m.entry(Table::Ram(3), 7) = 0;
    assert!(matches!(
        audit_kernel_map(&big_layout(extra), &m, m.pa(Table::L1)),
        Err(AuditError::Fault { .. })
    ));
    let mut m = built_with_extra(extra);
    *m.entry(Table::Ram(2), 0) = leaf(2, 2 * L1_SPAN, Perm::Rodata).unwrap();
    assert!(matches!(
        audit_kernel_map(&big_layout(extra), &m, m.pa(Table::L1)),
        Err(AuditError::WrongPerm { .. })
    ));
    let mut m = built_with_extra(extra);
    *m.entry(Table::Ram(5), 0) = leaf(2, 5 * L1_SPAN, Perm::Data).unwrap();
    *m.entry(Table::L1, 5) = table(m.pa(Table::Ram(5))).unwrap();
    assert!(matches!(
        audit_kernel_map(&big_layout(extra), &m, m.pa(Table::L1)),
        Err(AuditError::Stray { .. })
    ));
}

#[test]
fn builder_does_not_depend_on_zeroed_tables() {
    let a = VecMem::built();
    let mut b = VecMem::new(0);
    build_kernel_map(&layout(), &mut b).unwrap();
    for (x, y) in a.tables.iter().zip(&b.tables) {
        // the boot map leaves the tables of later RAM alone
        if x.0 != Table::BootL1 && !matches!(x.0, Table::Ram(_)) {
            assert_eq!(x.2, y.2, "{:?}", x.0);
        }
    }
}

#[test]
fn text_rodata_data_permissions_by_translation() {
    let m = VecMem::built();
    let l = layout();
    let t = walk(&m, KBASE + l.text.0).unwrap();
    assert!(t.leaf.read_only && t.leaf.el1_exec);
    assert_eq!(t.pa, l.text.0);
    let last_text = walk(&m, KBASE + l.text.1 - 1).unwrap();
    assert!(last_text.leaf.el1_exec);
    let ro = walk(&m, KBASE + l.rodata.0).unwrap();
    assert!(ro.leaf.read_only && !ro.leaf.el1_exec);
    let first_data = walk(&m, KBASE + l.rodata.1).unwrap();
    assert!(!first_data.leaf.read_only && !first_data.leaf.el1_exec);
    // the page below the image (DTB) is plain data
    let dtb = walk(&m, KBASE + RAM_BASE).unwrap();
    assert!(!dtb.leaf.read_only && !dtb.leaf.el1_exec);
    // heap region: a 2 MiB block, data
    let heap = walk(&m, KBASE + RAM_BASE + 16 * L2_SPAN + 0x123).unwrap();
    assert_eq!(heap.leaf.level, 2);
    assert_eq!(heap.pa, RAM_BASE + 16 * L2_SPAN + 0x123);
    assert!(!heap.leaf.el1_exec);
}

#[test]
fn guard_pages_are_unmapped_and_neighbours_are_not() {
    let m = VecMem::built();
    let l = layout();
    assert_eq!(
        walk(&m, KBASE + l.boot_guard),
        Err(Fault::Invalid { level: 3 })
    );
    assert_eq!(
        walk(&m, KBASE + l.boot_guard + PAGE - 1),
        Err(Fault::Invalid { level: 3 })
    );
    assert!(walk(&m, KBASE + l.boot_guard - 1).is_ok());
    assert!(walk(&m, KBASE + l.boot_guard + PAGE).is_ok());
    let a = arena();
    for s in [0, 1, 63, 127] {
        let g = a.base() + s * a.slot_bytes();
        assert!(walk(&m, KBASE + g).is_err(), "guard of slot {s}");
        assert!(walk(&m, KBASE + g + PAGE).is_ok(), "bottom of slot {s}");
        assert!(
            walk(&m, KBASE + g + a.slot_bytes() - 1).is_ok(),
            "top of slot {s}"
        );
    }
}

#[test]
fn identity_and_low_addresses_do_not_translate_in_the_kernel_map() {
    let m = VecMem::built();
    for va in [0, RAM_BASE, RAM_BASE + 0x8_0000, 0x0900_0000] {
        assert_eq!(walk(&m, va), Err(Fault::OutOfRange(va)));
    }
    assert_eq!(walk(&m, KBASE - 1), Err(Fault::OutOfRange(KBASE - 1)));
}

#[test]
fn nothing_is_mapped_past_ram() {
    let m = VecMem::built();
    for pa in [
        RAM_BASE + RAM_SIZE,
        RAM_BASE + RAM_SIZE + L2_SPAN,
        SPACE - 1,
    ] {
        assert!(walk(&m, KBASE + pa).is_err(), "{pa:#x}");
    }
    assert!(
        walk(&m, KBASE + RAM_BASE + RAM_SIZE - 1).is_ok(),
        "last RAM byte"
    );
}

#[test]
fn devices_are_device_memory_never_executable() {
    let m = VecMem::built();
    for pa in [0x0800_0000, 0x0900_0000, 0x0a00_0000, 0x3fff_ffff] {
        let t = walk(&m, KBASE + pa).unwrap();
        assert_eq!(t.pa, pa);
        assert_eq!(t.leaf.attr_index, ATTR_DEVICE);
        assert!(!t.leaf.el1_exec && !t.leaf.read_only);
    }
}

#[test]
fn audit_detects_writable_text() {
    let mut m = VecMem::built();
    let l = layout();
    let idx = ((l.text.0 - RAM_BASE) / PAGE) as usize;
    let e = m.entry(Table::Image(0), idx);
    *e &= !(1 << 7); // clear AP[2]: now writable and executable
    let err = audit_kernel_map(&l, &m, m.pa(Table::L1)).unwrap_err();
    assert_eq!(
        err,
        AuditError::WriteExec {
            va: KBASE + l.text.0
        }
    );
}

#[test]
fn audit_detects_executable_data() {
    let mut m = VecMem::built();
    *m.entry(Table::L2, 40) &= !(1 << 53);
    assert!(matches!(
        audit_kernel_map(&layout(), &m, m.pa(Table::L1)),
        Err(AuditError::WriteExec { .. })
    ));
}

#[test]
fn audit_detects_mapped_guard() {
    let mut m = VecMem::built();
    let l = layout();
    let idx = ((l.boot_guard - RAM_BASE) / PAGE) as usize;
    let tbl = idx / ENTRIES;
    *m.entry(Table::Image(tbl), idx % ENTRIES) = leaf(3, l.boot_guard, Perm::Data).unwrap();
    assert_eq!(
        audit_kernel_map(&l, &m, m.pa(Table::L1)),
        Err(AuditError::GuardMapped { pa: l.boot_guard })
    );
    let mut m = VecMem::built();
    let g = arena().base() + 5 * arena().slot_bytes();
    let idx = (g - arena().base()) / PAGE;
    *m.entry(Table::Arena((idx / 512) as usize), (idx % 512) as usize) =
        leaf(3, g, Perm::Data).unwrap();
    assert_eq!(
        audit_kernel_map(&l, &m, m.pa(Table::L1)),
        Err(AuditError::GuardMapped { pa: g })
    );
}

#[test]
fn audit_detects_user_reachable_kernel_page() {
    let mut m = VecMem::built();
    *m.entry(Table::L2, 40) |= 1 << 6; // AP[1]
    assert!(matches!(
        audit_kernel_map(&layout(), &m, m.pa(Table::L1)),
        Err(AuditError::UserReachable { .. })
    ));
    let mut m = VecMem::built();
    *m.entry(Table::L2, 40) &= !(1 << 54); // UXN cleared on RW data -> also W^X
    assert!(audit_kernel_map(&layout(), &m, m.pa(Table::L1)).is_err());
}

#[test]
fn audit_detects_non_linear_and_wrong_permissions() {
    let mut m = VecMem::built();
    // remap block 40 to the physical block of 41: VA no longer equals KBASE + PA
    *m.entry(Table::L2, 40) = leaf(2, RAM_BASE + 41 * L2_SPAN, Perm::Data).unwrap();
    assert!(matches!(
        audit_kernel_map(&layout(), &m, m.pa(Table::L1)),
        Err(AuditError::NotLinear { .. })
    ));
    // rodata made writable: no W^X violation (not executable) but the layout demands read-only
    let mut m = VecMem::built();
    let l = layout();
    let idx = ((l.rodata.0 - RAM_BASE) / PAGE) as usize;
    *m.entry(Table::Image(idx / 512), idx % 512) &= !(1 << 7);
    assert_eq!(
        audit_kernel_map(&l, &m, m.pa(Table::L1)),
        Err(AuditError::WrongPerm {
            pa: l.rodata.0,
            want: Perm::Rodata
        })
    );
}

#[test]
fn audit_detects_stray_mapping_past_ram_and_unmapped_ram() {
    let mut m = VecMem::built();
    let past = (RAM_SIZE / L2_SPAN) as usize;
    *m.entry(Table::L2, past) = leaf(2, RAM_BASE + past as u64 * L2_SPAN, Perm::Data).unwrap();
    assert!(matches!(
        audit_kernel_map(&layout(), &m, m.pa(Table::L1)),
        Err(AuditError::Stray { .. })
    ));
    let mut m = VecMem::built();
    *m.entry(Table::L2, 100) = 0;
    assert!(matches!(
        audit_kernel_map(&layout(), &m, m.pa(Table::L1)),
        Err(AuditError::Fault {
            fault: Fault::Invalid { level: 2 },
            ..
        })
    ));
}

#[test]
fn audit_detects_corrupt_table_pointer() {
    let mut m = VecMem::built();
    *m.entry(Table::L1, 1) = table(0x7777_0000).unwrap();
    assert!(matches!(
        audit_kernel_map(&layout(), &m, m.pa(Table::L1)),
        Err(AuditError::Fault {
            fault: Fault::BadTable { pa: 0x7777_0000 },
            ..
        })
    ));
}

#[test]
fn builder_propagates_layout_errors() {
    let mut l = layout();
    l.boot_guard = 0;
    let mut m = VecMem::new(0);
    assert_eq!(
        build_kernel_map(&l, &mut m),
        Err(BuildError::Layout(LayoutError::BadBootGuard))
    );
    // RAM not in the second gigabyte is outside what the builder supports: explicit error
    let mut l = layout();
    l.ram_base = 2 * L1_SPAN;
    l.text = (l.ram_base + 0x8_0000, l.ram_base + 0x18_0000);
    l.rodata = (l.ram_base + 0x18_0000, l.ram_base + 0x1c_0000);
    l.kernel_end = l.ram_base + 0x30_0000;
    l.boot_guard = l.ram_base + 0x24_0000;
    l.arena.ram_base = l.ram_base;
    assert_eq!(
        build_kernel_map(&l, &mut m),
        Err(BuildError::Layout(LayoutError::BadRam))
    );
}

// ---- boot identity ----

#[test]
fn boot_identity_has_no_writable_ram_and_no_user_access() {
    let mut m = VecMem::new(0xffff_ffff_ffff_ffff);
    build_boot_identity(&layout(), &mut m).unwrap();
    let root = m.pa(Table::BootL1);
    assert_eq!(audit_boot_identity(&m, root), Ok(()));
    let ram = translate(&m, root, Half::Low, RAM_BASE + 0x8_0000).unwrap();
    assert_eq!(ram.pa, RAM_BASE + 0x8_0000);
    assert!(ram.leaf.read_only && ram.leaf.el1_exec && !ram.leaf.el0_exec);
    // user addresses (USER_BASE = 4 GiB) and everything past RAM's gigabyte are unmapped
    assert_eq!(
        translate(&m, root, Half::Low, 0x1_0000_0000),
        Err(Fault::Invalid { level: 1 })
    );
    assert_eq!(
        translate(&m, root, Half::Low, 2 * L1_SPAN),
        Err(Fault::Invalid { level: 1 })
    );
}

#[test]
fn boot_identity_audit_rejects_writable_ram_and_extra_entries() {
    let mut m = VecMem::new(0);
    build_boot_identity(&layout(), &mut m).unwrap();
    let root = m.pa(Table::BootL1);
    *m.entry(Table::BootL1, 1) = leaf(1, L1_SPAN, Perm::Data).unwrap();
    assert!(audit_boot_identity(&m, root).is_err());
    build_boot_identity(&layout(), &mut m).unwrap();
    *m.entry(Table::BootL1, 2) = leaf(1, 2 * L1_SPAN, Perm::Data).unwrap();
    assert_eq!(
        audit_boot_identity(&m, root),
        Err(AuditError::Stray { va: 2 * L1_SPAN })
    );
}

// ---- walker edge cases ----

#[test]
fn translate_range_edges() {
    let m = VecMem::built();
    let root = m.pa(Table::L1);
    assert_eq!(
        translate(&m, root, Half::Low, SPACE),
        Err(Fault::OutOfRange(SPACE))
    );
    assert_eq!(
        translate(&m, root, Half::High, u64::MAX).map(|t| t.pa),
        Err(Fault::Invalid { level: 1 })
    );
    assert_eq!(
        translate(&m, 0x1234_0000, Half::High, KBASE),
        Err(Fault::BadTable { pa: 0x1234_0000 })
    );
}
