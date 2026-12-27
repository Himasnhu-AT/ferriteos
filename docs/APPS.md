# Apps

An app is a folder whose name ends in `.app`. The format is defined, and checked, by `libs/bundle`; its module documentation has the exact rules and
this page explains them. Nothing starts such a folder yet: the launcher is the next step of [#83](https://github.com/Himasnhu-AT/ferriteos/issues/83).

```
/apps/Text Editor.app/        the name people see
├── manifest                  what the app may do
├── bin/text-editor           the program
└── assets/                   optional files that the program reads
    ├── palette
    └── sounds/click.raw
```

## The folder
- **Name.** 1 to 32 ASCII letters, digits, single spaces and `-`, beginning and ending with a letter or digit, then `.app`. ASCII only, so that two
  names that look the same are the same.
- **Contents.** `manifest`, `bin` and perhaps `assets`. Anything else, a hidden file included, makes the app invalid.
- **Files and folders only.** No links: an app never reaches outside its own folder.
- **Owner.** Everything in `/apps`, and `/apps` itself, belongs to the system user, and nobody else may write to any of it. A folder that some program
  could still change is not started, because what was checked would not have to be what runs.

## `manifest`
A small text in exactly one form ([SANDBOXING.md](SANDBOXING.md#62-manifest-install-record-grant), `libs/manifest`): the id, the version, seven limits
and one line for each thing the app may use. What is not listed is refused.

```
manifest-version = 1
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
```

The **id** names the app for the system: its private folder and its permissions belong to the id, not to the folder's name. Two apps with one id, or with
names that differ only in upper and lower case, are both refused.

## `bin`
Exactly one file, which its owner may execute. Its name (lower-case letters, digits and `-`, beginning with a letter, up to 32) is the one that `ps` shows.
It is a static ELF program for aarch64, at most 32 MiB, that fits the kernel's rules for programs (no segment both writable and executable, all of it in
the program window) and needs no more pages than `limit.memory-pages`. An app that needs a second program ships it as an app of its own, with class
`helper`, and lists it as `cap = spawn <id>`.

## `assets`
Up to 256 files and folders, 4 levels deep and 64 MiB in all. Names are printable ASCII, up to 64 bytes, and do not begin with a dot.

## When something is wrong
The loader names the file and the rule, for example `/apps/Notes.app/manifest: line 5: OutOfRange("limit.memory-pages")`. It repairs nothing and starts
nothing that has an error. One bad app does not keep the others from being listed.
