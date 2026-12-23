//! The disk policy, and the [vfs::Backend] that keeps a tree on an ffs volume.
use crate::dir::Layout;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use ffs::{BLOCK_SIZE, BlockDevice, Error, IoError, Kind, Probe, Volume};
use vfs::{Backend, Changes, Errno, FsStats, Ino, Res, Vfs};

/// How a disk is opened.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Nothing is written: no formatting, no changes.
    pub read_only: bool,
    /// Blocks the page cache may hold.
    pub cache_blocks: usize,
    /// Bytes of contents the tree may hold and bytes of names and inodes it may hold. None takes
    /// both from the size of the volume.
    pub capacity: Option<(usize, usize)>,
    /// What contents are charged against capacities and quotas is rounded up to a multiple of
    /// this. The default is the block size, which is what they take.
    pub charge_unit: usize,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            read_only: false,
            cache_blocks: 1024,
            capacity: None,
            charge_unit: BLOCK_SIZE,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenError {
    /// The superblock slots are zero but another block is not: a disk that holds data or is
    /// damaged, not a new one. It is not formatted.
    NotBlank { block: u64 },
    /// The disk holds something that is not a volume, or a volume with both superblocks damaged.
    Unrecognised,
    /// The disk holds a volume in the old format.
    Version1,
    /// A read-only disk with no volume on it (blank, or half formatted): there is nothing to serve
    /// and nothing can be made.
    NothingToRead,
    /// Probing, formatting or mounting failed.
    Fs(Error),
    /// The inode or its contents do not describe a valid tree.
    Tree { ino: usize, why: &'static str },
    /// The stored list of protected paths is damaged.
    Protected(&'static str),
}

impl From<Error> for OpenError {
    fn from(e: Error) -> Self {
        OpenError::Fs(e)
    }
}
impl From<IoError> for OpenError {
    fn from(e: IoError) -> Self {
        OpenError::Fs(Error::Io(e))
    }
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::NotBlank { block } => write!(
                f,
                "the disk has no superblock but block {block} holds data; it was not formatted"
            ),
            OpenError::Unrecognised => write!(
                f,
                "the disk holds no filesystem this system recognises; it was not formatted"
            ),
            OpenError::Version1 => write!(
                f,
                "the disk holds a filesystem in the old format (ffs version 1), which this \
                 system does not read; it was not formatted or changed"
            ),
            OpenError::NothingToRead => write!(
                f,
                "the disk is read-only and holds no filesystem, so there is nothing to mount"
            ),
            OpenError::Fs(e) => write!(f, "the filesystem on the disk cannot be used: {e:?}"),
            OpenError::Tree { ino, why } => {
                write!(
                    f,
                    "the filesystem on the disk is inconsistent: inode {ino}: {why}"
                )
            }
            OpenError::Protected(why) => {
                write!(
                    f,
                    "the filesystem on the disk is inconsistent: protected paths: {why}"
                )
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The disk was blank and has been formatted now.
    Formatted,
    /// An existing volume was mounted.
    Mounted,
}

pub struct Opened {
    pub vfs: Vfs,
    pub origin: Origin,
}

/// Brings up the tree on `dev` as the policy in the crate docs says.
pub fn open<D: BlockDevice + 'static>(mut dev: D, options: Options) -> Result<Opened, OpenError> {
    let origin = match ffs::probe(&mut dev)? {
        Probe::Volume => Origin::Mounted,
        Probe::Blank | Probe::Interrupted if options.read_only => {
            return Err(OpenError::NothingToRead);
        }
        Probe::Blank | Probe::Interrupted => {
            ffs::format(&mut dev)?;
            Origin::Formatted
        }
        Probe::NotBlank { block } => return Err(OpenError::NotBlank { block }),
        Probe::Version1 => return Err(OpenError::Version1),
        Probe::Unknown => return Err(OpenError::Unrecognised),
    };
    let mut vol = Volume::mount(dev, options.read_only, options.cache_blocks)?;
    let (nodes, dirs) = load(&mut vol)?;
    let protected = decode_protected(&vol.read_meta()?).map_err(OpenError::Protected)?;
    let (capacity, metadata_capacity) = options
        .capacity
        .unwrap_or_else(|| capacity_of(vol.total_blocks(), vol.reserved_blocks()));
    let now = vol.clock();
    let store = Box::new(Store {
        vol,
        dirs,
        charge_unit: options.charge_unit.max(1),
    });
    let mut vfs = Vfs::restore_stored(nodes, protected, capacity, now, store).map_err(|e| {
        OpenError::Tree {
            ino: e.ino,
            why: e.why,
        }
    })?;
    vfs.metadata_capacity = metadata_capacity;
    Ok(Opened { vfs, origin })
}

/// Most bytes of names and inodes a tree may hold, however large its disk: they are kept in memory.
/// Room for about 60 000 files.
pub const MAX_METADATA: usize = 16 << 20;

/// Capacities of a volume: everything but the superblocks and the reserve for contents, and a
/// share of that, within what the file service's memory can hold, for names and inodes.
fn capacity_of(total: u64, reserve: u64) -> (usize, usize) {
    let bytes = total.saturating_sub(2 + reserve) * BLOCK_SIZE as u64;
    let bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
    (bytes, (bytes / 8).clamp(256 << 10, MAX_METADATA))
}

type Loaded = (Vec<Option<vfs::Node>>, BTreeMap<Ino, Layout>);

fn load<D: BlockDevice>(vol: &mut Volume<D>) -> Result<Loaded, OpenError> {
    let inodes = vol.inodes().to_vec();
    // the table is allocated in whole blocks: the free records at its end are not slots
    let used = inodes
        .iter()
        .rposition(|i| i.kind.is_some())
        .map_or(0, |last| last + 1);
    let mut nodes: Vec<Option<vfs::Node>> = Vec::new();
    nodes
        .try_reserve_exact(used)
        .map_err(|_| Error::OutOfMemory)?;
    let mut dirs = BTreeMap::new();
    let mut parents = Vec::new();
    for (ino, i) in inodes[..used].iter().enumerate() {
        let tree = |why| OpenError::Tree { ino, why };
        let Some(kind) = i.kind else {
            nodes.push(None);
            continue;
        };
        let kind = match kind {
            Kind::File => vfs::Kind::Stored(i.data.size),
            Kind::Symlink => {
                if i.data.size > BLOCK_SIZE as u64 {
                    return Err(tree("symbolic link target is too long"));
                }
                let mut target = alloc::vec![0; i.data.size as usize];
                vol.read(ino as u32, 0, &mut target)?;
                let target =
                    String::from_utf8(target).map_err(|_| tree("link target is not UTF-8"))?;
                vfs::Kind::Symlink(target)
            }
            Kind::Dir => {
                // a directory has no holes: one the volume could not hold is damage
                if i.data.size > (64 << 20).min(vol.total_blocks() * BLOCK_SIZE as u64) {
                    return Err(tree("directory is too large"));
                }
                let mut data = Vec::new();
                data.try_reserve_exact(i.data.size as usize)
                    .map_err(|_| Error::OutOfMemory)?;
                data.resize(i.data.size as usize, 0);
                vol.read(ino as u32, 0, &mut data)?;
                let (layout, entries) = Layout::parse(&data).map_err(tree)?;
                for &child in entries.values() {
                    if inodes.get(child).is_some_and(|c| c.kind == Some(Kind::Dir)) {
                        parents.push((child, ino));
                    }
                }
                dirs.insert(ino, layout);
                vfs::Kind::Dir { entries, parent: 0 }
            }
        };
        nodes.push(Some(vfs::Node {
            kind,
            mode: i.mode,
            uid: i.uid,
            gid: i.gid,
            mtime: i.mtime,
            ctime: i.ctime,
            nlink: i.nlink,
        }));
    }
    for (child, parent) in parents {
        if let Some(Some(vfs::Node {
            kind: vfs::Kind::Dir { parent: p, .. },
            ..
        })) = nodes.get_mut(child)
        {
            *p = parent;
        }
    }
    Ok((nodes, dirs))
}

fn encode_protected(paths: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in paths {
        out.extend_from_slice(&(p.len() as u16).to_le_bytes());
        out.extend_from_slice(p.as_bytes());
    }
    out
}

fn decode_protected(mut data: &[u8]) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::new();
    while let [a, b, rest @ ..] = data {
        let len = usize::from(u16::from_le_bytes([*a, *b]));
        let raw = rest.get(..len).ok_or("a path is cut short")?;
        let path = core::str::from_utf8(raw).map_err(|_| "a path is not UTF-8")?;
        if !path.starts_with('/') {
            return Err("a path is not absolute");
        }
        out.push(path.to_string());
        data = &rest[len..];
    }
    if !data.is_empty() {
        return Err("a path length is cut short");
    }
    Ok(out)
}

struct Store<D: BlockDevice> {
    vol: Volume<D>,
    dirs: BTreeMap<Ino, Layout>,
    charge_unit: usize,
}

fn errno(e: Error) -> Errno {
    match e {
        Error::NoSpace | Error::TooLarge => Errno::NoSpace,
        Error::ReadOnly => Errno::ReadOnly,
        _ => Errno::Io,
    }
}

fn number(ino: Ino) -> Res<u32> {
    u32::try_from(ino).map_err(|_| Errno::NoSpace)
}

impl<D: BlockDevice> Store<D> {
    fn write_down(&mut self, changes: &Changes<'_>) -> Result<(), String> {
        let fs = |what: &'static str| move |e: Error| format!("{what}: {e:?}");
        for &ino in changes.dirty {
            // a freed slot was dealt with when it was freed (Backend::remove)
            let Some(node) = changes.nodes.get(ino).and_then(Option::as_ref) else {
                continue;
            };
            let n = u32::try_from(ino).map_err(|_| "inode number does not fit".to_string())?;
            let kind = match &node.kind {
                vfs::Kind::Stored(_) => Kind::File,
                // its bytes would not reach the disk
                vfs::Kind::File(_) => return Err("a file is held in memory".to_string()),
                vfs::Kind::Dir { .. } => Kind::Dir,
                vfs::Kind::Symlink(_) => Kind::Symlink,
            };
            self.vol
                .set_inode(
                    n, kind, node.mode, node.uid, node.gid, node.nlink, node.mtime, node.ctime,
                )
                .map_err(fs("inode"))?;
            if let vfs::Kind::Symlink(target) = &node.kind
                && self.vol.size(n).map_err(fs("inode"))? == 0
            {
                if target.len() > BLOCK_SIZE {
                    return Err("symbolic link target is too long".to_string());
                }
                self.vol
                    .write_reserved(n, 0, target.as_bytes())
                    .map_err(fs("symbolic link"))?;
            }
        }
        for (&ino, names) in changes.names {
            let Some(vfs::Node {
                kind: vfs::Kind::Dir { entries, .. },
                ..
            }) = changes.nodes.get(ino).and_then(Option::as_ref)
            else {
                continue;
            };
            let n = u32::try_from(ino).map_err(|_| "inode number does not fit".to_string())?;
            let layout = self.dirs.entry(ino).or_default();
            let touched = layout.update(names, entries).map_err(String::from)?;
            if layout.size() < self.vol.size(n).map_err(fs("directory"))? {
                self.vol
                    .set_len(n, layout.size())
                    .map_err(fs("directory"))?;
            }
            for b in touched {
                let block = layout.encode(b, entries).map_err(String::from)?;
                self.vol
                    .write_reserved(n, u64::from(b) * BLOCK_SIZE as u64, &block)
                    .map_err(fs("directory"))?;
            }
        }
        if let Some(paths) = changes.protected {
            self.vol
                .write_meta(&encode_protected(paths))
                .map_err(fs("protected paths"))?;
        }
        self.vol.commit(changes.now).map_err(fs("commit"))
    }
}

impl<D: BlockDevice> Backend for Store<D> {
    fn charge_for(&self, len: usize) -> usize {
        len.div_ceil(self.charge_unit)
            .saturating_mul(self.charge_unit)
    }

    fn read_only(&self) -> bool {
        self.vol.read_only()
    }

    fn reserve(&mut self) -> Res<()> {
        self.vol.reserve_node().map_err(errno)
    }

    fn read(&mut self, ino: Ino, offset: u64, buf: &mut [u8]) -> Res<()> {
        self.vol.read(number(ino)?, offset, buf).map_err(errno)
    }

    fn write(&mut self, ino: Ino, offset: u64, data: &[u8]) -> Res<()> {
        self.vol.write(number(ino)?, offset, data).map_err(errno)
    }

    fn set_len(&mut self, ino: Ino, len: u64) -> Res<()> {
        self.vol.set_len(number(ino)?, len).map_err(errno)
    }

    fn replace(&mut self, ino: Ino, data: &[u8]) -> Res<()> {
        self.vol.replace(number(ino)?, data).map_err(errno)
    }

    fn transfer(&mut self, from: Ino, to: Ino) -> Res<()> {
        self.vol.transfer(number(from)?, number(to)?).map_err(errno)
    }

    fn remove(&mut self, ino: Ino) {
        self.dirs.remove(&ino);
        // on a read-only or failed volume there is nothing to do: nothing will be committed
        if let Ok(n) = u32::try_from(ino) {
            let _ = self.vol.remove(n);
        }
    }

    fn commit(&mut self, changes: &Changes<'_>) -> Result<(), String> {
        self.write_down(changes)
    }

    fn idle(&mut self) -> bool {
        self.vol.idle()
    }

    fn stats(&self) -> FsStats {
        let s = self.vol.stats();
        FsStats {
            block_size: BLOCK_SIZE as u64,
            total_blocks: self.vol.total_blocks(),
            free_blocks: self.vol.free_blocks(),
            cache_hits: s.cache_hits,
            device_reads: s.device_reads,
            device_writes: s.device_writes,
            generation: self.vol.generation(),
        }
    }
}
