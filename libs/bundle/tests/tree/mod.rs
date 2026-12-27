//! A file tree in memory for the loader to read, a good app to put in it, and a check of whatever
//! the loader accepts. Shared by the tests and the fuzz target (fuzz/fuzz_targets/bundle.rs).
#![allow(dead_code)] // each user takes what it needs
use bundle::{
    Bundle, Entry, Info, Kind, MAX_ASSET_BYTES, MAX_ASSET_DEPTH, MAX_ASSETS, Rules, Source,
};

pub const LO: u64 = 0x1_0000_0000;

pub fn rules() -> Rules {
    Rules {
        owner: 0,
        window: LO..LO + 0x0800_0000,
    }
}

pub const MANIFEST: &str = "manifest-version = 1
id = org.example.notes
version = 1.2.3
class = app
limit.memory-pages = 256
limit.threads = 4
limit.handles = 32
limit.shm-pages = 16
limit.cpu-permille = 200
limit.spawn-depth = 0
limit.ipc-per-sec = 200
cap = fs.private
cap = window
";

/// The smallest program the kernel would load, with `pages` pages of memory.
pub fn elf(pages: u64) -> Vec<u8> {
    let mut d = vec![0u8; 64 + 56];
    d[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    d[16] = 2; // ET_EXEC
    d[18] = 183; // aarch64
    d[24..32].copy_from_slice(&LO.to_le_bytes()); // entry
    d[32..40].copy_from_slice(&64u64.to_le_bytes()); // program headers
    d[54] = 56;
    d[56] = 1;
    let ph = &mut d[64..];
    ph[0] = 1; // PT_LOAD
    ph[4] = 5; // R + X
    ph[16..24].copy_from_slice(&LO.to_le_bytes());
    ph[32..40].copy_from_slice(&120u64.to_le_bytes()); // the whole file
    ph[40..48].copy_from_slice(&(pages * 4096).to_le_bytes());
    d
}

#[derive(Clone, Debug)]
pub struct Node {
    pub name: String,
    pub kind: Kind,
    pub owner: u32,
    pub mode: u16,
    pub data: Vec<u8>,
    /// The size that is told, if it is not that of `data`.
    pub says: Option<u64>,
    pub children: Vec<Node>,
}

pub fn file(name: &str, data: &[u8]) -> Node {
    Node {
        name: name.into(),
        kind: Kind::File,
        owner: 0,
        mode: 0o644,
        data: data.into(),
        says: None,
        children: Vec::new(),
    }
}

pub fn folder(name: &str, children: Vec<Node>) -> Node {
    Node {
        kind: Kind::Folder,
        mode: 0o755,
        children,
        ..file(name, b"")
    }
}

pub fn program(name: &str, data: &[u8]) -> Node {
    Node {
        mode: 0o755,
        ..file(name, data)
    }
}

/// A good app with this folder name and id.
pub fn app(name: &str, id: &str) -> Node {
    let text = MANIFEST.replace("org.example.notes", id);
    folder(
        name,
        vec![
            folder(
                "assets",
                vec![
                    file("palette", b"12"),
                    folder("sounds", vec![file("click.raw", b"345")]),
                ],
            ),
            folder("bin", vec![program("notes", &elf(4))]),
            file("manifest", text.as_bytes()),
        ],
    )
}

impl Node {
    pub fn child(&mut self, name: &str) -> &mut Node {
        (self.children.iter_mut())
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("no {name}"))
    }

    fn entry(&self) -> Entry {
        Entry {
            name: self.name.clone(),
            kind: self.kind,
            size: self.says.unwrap_or(self.data.len() as u64),
            owner: self.owner,
            mode: self.mode,
        }
    }
}

/// The folder "/apps". It panics when it is asked for something no careful loader asks for.
pub struct Tree {
    pub apps: Node,
    /// Paths that fail with an error.
    pub broken: Vec<String>,
    pub calls: usize,
}

impl Tree {
    pub fn new(apps: Vec<Node>) -> Tree {
        Tree {
            apps: folder("apps", apps),
            broken: Vec::new(),
            calls: 0,
        }
    }

    fn find(&mut self, path: &str) -> Result<Option<&Node>, &'static str> {
        self.calls += 1;
        if self.broken.iter().any(|b| b == path) {
            return Err("broken");
        }
        let rest = path
            .strip_prefix("/apps")
            .unwrap_or_else(|| panic!("{path:?} is outside"));
        let mut n = &self.apps;
        for part in rest.split('/').skip(1) {
            assert!(!matches!(part, "" | "." | ".."), "{path:?}");
            assert_eq!(n.kind, Kind::Folder, "{path:?} goes through a file or link");
            match n.children.iter().find(|c| c.name == part) {
                Some(c) => n = c,
                None => return Ok(None),
            }
        }
        Ok(Some(n))
    }
}

impl Source for Tree {
    type Error = &'static str;

    fn stat(&mut self, path: &str) -> Result<Option<Entry>, &'static str> {
        Ok(self.find(path)?.map(Node::entry))
    }

    fn list(&mut self, path: &str, max: usize) -> Result<Vec<Entry>, &'static str> {
        let n = self.find(path)?.unwrap_or_else(|| panic!("list {path:?}"));
        assert_eq!(n.kind, Kind::Folder, "list {path:?}");
        Ok(n.children.iter().take(max + 1).map(Node::entry).collect())
    }

    fn read(&mut self, path: &str, max: usize) -> Result<Vec<u8>, &'static str> {
        let n = self.find(path)?.unwrap_or_else(|| panic!("read {path:?}"));
        assert_eq!(n.kind, Kind::File, "read {path:?}");
        Ok(n.data.iter().take(max + 1).copied().collect())
    }
}

/// Checks an accepted app against the tree by other means than the loader's.
pub fn holds(tree: &Tree, info: &Info) {
    fn walk<'a>(n: &'a Node, depth: usize, at: &str, all: &mut Vec<(String, usize, &'a Node)>) {
        for c in &n.children {
            let path = format!("{at}/{}", c.name);
            walk(c, depth + 1, &path, all);
            all.push((path, depth, c));
        }
    }
    let same = |n: &&Node| n.name == format!("{}.app", info.name);
    let n = tree.apps.children.iter().find(same).expect("the folder");
    let mut all = Vec::new();
    walk(n, 0, "", &mut all);
    for (path, _, c) in &all {
        assert!(matches!(c.kind, Kind::File | Kind::Folder), "{path}");
        assert_eq!((c.owner, c.mode & 0o022), (0, 0), "{path}");
        let known = path == "/manifest"
            || path == "/bin"
            || path == "/assets"
            || *path == format!("/bin/{}", info.program)
            || path.starts_with("/assets/");
        assert!(known, "{path}");
    }
    assert_eq!((n.owner, n.mode & 0o022, n.kind), (0, 0, Kind::Folder));
    let below: Vec<_> = (all.iter())
        .filter(|(p, ..)| p.starts_with("/assets/"))
        .collect();
    assert!(below.len() <= MAX_ASSETS);
    assert!(below.iter().all(|(_, d, _)| *d <= MAX_ASSET_DEPTH));
    let mut files: Vec<(&str, u64)> = (below.iter())
        .filter(|(_, _, c)| c.kind == Kind::File)
        .map(|(p, _, c)| (&p["/assets/".len()..], c.entry().size))
        .collect();
    files.sort();
    assert!(files.iter().map(|f| f.1 as u128).sum::<u128>() <= MAX_ASSET_BYTES as u128);
    let told: Vec<(&str, u64)> = (info.assets.iter())
        .map(|a| (a.path.as_str(), a.size))
        .collect();
    assert_eq!(told, files);
    let text = all.iter().find(|(p, ..)| p == "/manifest").unwrap().2;
    assert_eq!(info.manifest.to_text().as_bytes(), text.data);
}

/// Like [holds], for an app that was loaded.
pub fn holds_loaded(tree: &Tree, b: &Bundle) {
    holds(tree, &b.info);
    let elf = elf::parse(&b.image, LO, LO + 0x0800_0000).expect("a program");
    assert!(elf.pages() <= b.info.manifest.limits().memory_pages as u64);
    assert_eq!(b.image.len() as u64, b.info.program_size);
}

/// Damages a tree of two good apps as `data` says, and lists and loads what is left.
pub fn drive(data: &[u8]) {
    let mut tree = Tree::new(vec![
        app("Notes.app", "org.example.notes"),
        app("Text Editor.app", "org.example.editor"),
    ]);
    for step in data.chunks(8).take(64) {
        let get = |i: usize| step.get(i).copied().unwrap_or(0);
        // the first bytes walk down to a node
        let mut n = &mut tree.apps;
        for i in 0..4 {
            if n.children.is_empty() || get(i) == 0 {
                break;
            }
            let k = (get(i) as usize - 1) % n.children.len();
            n = &mut n.children[k];
        }
        let (what, x, y) = (get(4), get(5), get(6));
        match what % 12 {
            0 => {}
            1 => n.mode = u16::from_le_bytes([x, y]) & 0o7777,
            2 => n.owner = x as u32,
            3 => n.kind = [Kind::File, Kind::Folder, Kind::Link, Kind::Special][x as usize % 4],
            4 => n.says = Some(u64::MAX >> (x % 64)),
            5 => n.data.truncate(x as usize * 8),
            6 if !n.data.is_empty() => {
                let at = u16::from_le_bytes([x, y]) as usize % n.data.len();
                n.data[at] = get(7);
            }
            7 => n
                .name
                .insert(x as usize % (n.name.len() + 1), (y % 128) as char),
            8 => {
                n.name.pop();
            }
            9 if n.children.len() < 300 => {
                for i in 0..=x {
                    let name = format!("{i}{}", (y % 128) as char);
                    n.children.push(file(&name, b"x"));
                }
            }
            10 if n.children.len() < 300 => {
                n.children.push(folder(&format!("f{x}"), Vec::new()));
            }
            11 if !n.children.is_empty() => {
                n.children.remove(x as usize % n.children.len());
            }
            _ => {}
        }
        // names in a folder differ, and only folders have something in them
        fn tidy(n: &mut Node) {
            if n.kind != Kind::Folder {
                n.children.clear();
            }
            n.children.sort_by(|a, b| a.name.cmp(&b.name));
            n.children.dedup_by(|a, b| a.name == b.name);
            // no file system has these
            n.children
                .retain(|c| !matches!(c.name.as_str(), "" | "." | ".."));
            n.children.iter_mut().for_each(tidy);
        }
        tidy(&mut tree.apps);
    }
    tree.apps.name = "apps".into();

    let listed = bundle::scan(&mut tree, "/apps", &rules());
    if let Ok(c) = &listed {
        // every folder is accounted for once
        assert_eq!(c.apps.len() + c.refused.len(), tree.apps.children.len());
        for a in &c.apps {
            holds(&tree, a);
            assert_eq!((tree.apps.owner, tree.apps.mode & 0o022), (0, 0));
        }
    }
    let names: Vec<String> = tree.apps.children.iter().map(|c| c.name.clone()).collect();
    for name in names {
        let name = name.strip_suffix(".app").unwrap_or(&name);
        if let Ok(b) = bundle::load(&mut tree, "/apps", name, &rules()) {
            holds_loaded(&tree, &b);
            match &listed {
                // what loads is listed, or refused only for its twin
                Ok(c) => assert!(
                    c.apps.contains(&b.info) || c.refused.iter().any(|e| e.path == b.info.path)
                ),
                // the folder is good, or nothing would load; it can only be too full
                Err(e) => assert_eq!(e.problem, bundle::Problem::TooMany),
            }
        }
    }
    assert!(tree.calls < 5000, "{} calls", tree.calls);
}
