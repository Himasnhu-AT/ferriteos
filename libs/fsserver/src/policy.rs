//! Who may bind which identities over a control channel (docs/SANDBOXING.md S8).
//!
//! The file service has one kind of control request that matters for safety: Bind, which decides
//! the identity (and, for BindConfined, the root directory) of a badge. A control channel is not
//! all-powerful: each holder gets a [BindPolicy] fixed when its channel is created, and every
//! Bind and Unbind arriving over it is checked against that policy, so the holder of a channel
//! meant for sandboxed applications cannot bind uid 0, and the login authority cannot bind an
//! application uid. Pure logic.

use fsproto::wire::{EPERM, MAX_GROUPS, NO_ID};

/// The first uid (and gid) of sandboxed applications. Everything below belongs to the system and
/// to people: root, services, login sessions.
pub const APP_ID_MIN: u32 = 10_000;

/// Whether a channel may bind unconfined identities.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Confine {
    /// Both Bind and BindConfined.
    Optional,
    /// Only BindConfined: every session bound over the channel lives beneath a root directory.
    Required,
}

/// The identities a control channel may bind: user id, primary group and every supplementary
/// group must all lie in `min..=max`, and the confinement rule must hold.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BindPolicy {
    min: u32,
    max: u32,
    confine: Confine,
}

impl BindPolicy {
    /// Any identity, confined or not: the root channel (badge 0), held by the login authority and
    /// the installer, which have the whole system's trust already.
    pub const UNRESTRICTED: BindPolicy = BindPolicy {
        min: 0,
        max: NO_ID - 1,
        confine: Confine::Optional,
    };
    /// System and people (uid, gid and groups below [APP_ID_MIN]), confined or not: authd.
    pub const SYSTEM: BindPolicy = BindPolicy {
        min: 0,
        max: APP_ID_MIN - 1,
        confine: Confine::Optional,
    };
    /// Applications only (ids from [APP_ID_MIN] up), always confined: appd.
    pub const APP: BindPolicy = BindPolicy {
        min: APP_ID_MIN,
        max: NO_ID - 1,
        confine: Confine::Required,
    };

    /// A custom policy; `min..=max` must be non-empty and below [NO_ID] (which is not an id).
    pub const fn new(min: u32, max: u32, confine: Confine) -> Option<BindPolicy> {
        if min > max || max == NO_ID {
            return None;
        }
        Some(BindPolicy { min, max, confine })
    }

    pub const fn min(&self) -> u32 {
        self.min
    }
    pub const fn max(&self) -> u32 {
        self.max
    }
    pub const fn confine(&self) -> Confine {
        self.confine
    }

    fn id_ok(&self, id: u32) -> bool {
        (self.min..=self.max).contains(&id)
    }

    /// Whether identity (uid, gid, groups) may be bound over this channel; `confined` says if the
    /// request is a BindConfined. EPERM when it may not.
    pub fn check_bind(
        &self,
        uid: u32,
        gid: u32,
        groups: &[u32],
        confined: bool,
    ) -> Result<(), i32> {
        if groups.len() > MAX_GROUPS {
            return Err(EPERM);
        }
        if self.confine == Confine::Required && !confined {
            return Err(EPERM);
        }
        if !self.id_ok(uid) || !self.id_ok(gid) || !groups.iter().all(|g| self.id_ok(*g)) {
            return Err(EPERM);
        }
        Ok(())
    }

    /// Whether a binding with this identity may be removed over this channel: the same rule as
    /// binding it, so a channel never touches identities it could not have created.
    pub fn check_unbind(
        &self,
        uid: u32,
        gid: u32,
        groups: &[u32],
        confined: bool,
    ) -> Result<(), i32> {
        self.check_bind(uid, gid, groups, confined)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrestricted_allows_every_id_but_the_no_id_marker() {
        let p = BindPolicy::UNRESTRICTED;
        assert!(p.check_bind(0, 0, &[], false).is_ok());
        assert!(p.check_bind(0, 0, &[1, 2], true).is_ok());
        assert!(p.check_bind(u32::MAX - 1, 5, &[], false).is_ok());
        assert_eq!(p.check_bind(NO_ID, 0, &[], false), Err(EPERM));
        assert_eq!(p.check_bind(0, 0, &[NO_ID], false), Err(EPERM));
    }

    #[test]
    fn system_binds_below_10000_only() {
        let p = BindPolicy::SYSTEM;
        assert!(p.check_bind(0, 0, &[], false).is_ok());
        assert!(p.check_bind(9_999, 9_999, &[9_999], true).is_ok());
        assert_eq!(p.check_bind(10_000, 0, &[], false), Err(EPERM));
        assert_eq!(p.check_bind(0, 10_000, &[], false), Err(EPERM));
        assert_eq!(p.check_bind(0, 0, &[1, 10_000], false), Err(EPERM));
        assert_eq!(p.check_bind(u32::MAX - 1, 0, &[], false), Err(EPERM));
    }

    #[test]
    fn app_binds_10000_and_up_and_only_confined() {
        let p = BindPolicy::APP;
        assert!(p.check_bind(10_000, 10_000, &[], true).is_ok());
        assert!(p.check_bind(54_321, 10_000, &[10_001], true).is_ok());
        // never unconfined
        assert_eq!(p.check_bind(10_000, 10_000, &[], false), Err(EPERM));
        // never a system user, group or supplementary group
        assert_eq!(p.check_bind(0, 0, &[], true), Err(EPERM));
        assert_eq!(p.check_bind(9_999, 10_000, &[], true), Err(EPERM));
        assert_eq!(p.check_bind(10_000, 0, &[], true), Err(EPERM));
        assert_eq!(p.check_bind(10_000, 10_000, &[10_000, 0], true), Err(EPERM));
        assert_eq!(p.check_bind(NO_ID, 10_000, &[], true), Err(EPERM));
    }

    #[test]
    fn unbind_follows_the_bind_rule_and_too_many_groups_are_refused() {
        assert_eq!(BindPolicy::APP.check_unbind(0, 0, &[], false), Err(EPERM));
        assert!(
            BindPolicy::APP
                .check_unbind(105, 10_000, &[], true)
                .is_err()
        );
        assert!(
            BindPolicy::APP
                .check_unbind(20_000, 10_000, &[], true)
                .is_ok()
        );
        assert_eq!(
            BindPolicy::SYSTEM.check_unbind(10_000, 0, &[], false),
            Err(EPERM)
        );
        assert_eq!(
            BindPolicy::UNRESTRICTED.check_bind(1, 1, &[0; MAX_GROUPS + 1], false),
            Err(EPERM)
        );
    }

    #[test]
    fn custom_policies_are_validated_and_the_ranges_never_overlap() {
        assert!(BindPolicy::new(5, 4, Confine::Optional).is_none());
        assert!(BindPolicy::new(0, NO_ID, Confine::Optional).is_none());
        let p = BindPolicy::new(100, 200, Confine::Optional).unwrap();
        assert_eq!(
            (p.min(), p.max(), p.confine()),
            (100, 200, Confine::Optional)
        );
        assert!(p.check_bind(100, 200, &[150], false).is_ok());
        assert!(p.check_bind(99, 100, &[], false).is_err());
        assert!(p.check_bind(100, 201, &[], false).is_err());
        // system and app ranges partition the id space
        for id in [0, 1, 9_999, 10_000, 10_001, u32::MAX - 1] {
            let s = BindPolicy::SYSTEM.check_bind(id, id, &[], false).is_ok();
            let a = BindPolicy::APP.check_bind(id, id, &[], true).is_ok();
            assert!(s != a, "{id}");
        }
    }
}
