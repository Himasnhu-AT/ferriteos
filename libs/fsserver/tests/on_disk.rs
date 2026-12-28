// Not under Miri: interpreting a filesystem on top of each of these takes most of an hour per test,
// and the same tests run under Miri on the in-memory tree. The crates underneath forbid unsafe code.
#![cfg(not(miri))]
//! The tests of this crate again, with the files of the tree on an ffs volume (see
//! `common/disk.rs`): the same paths, permissions, confinement and quotas over the other backend.
#[path = "confined.rs"]
mod confined;
#[path = "control.rs"]
mod control;
#[path = "nodes.rs"]
mod nodes;
#[path = "owners.rs"]
mod owners;
#[path = "perms.rs"]
mod perms;
#[path = "readdir_cost.rs"]
mod readdir_cost;
#[path = "rename_depth.rs"]
mod rename_depth;
#[path = "replace.rs"]
mod replace;
#[path = "server.rs"]
mod server;
