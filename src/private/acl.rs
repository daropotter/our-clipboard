//! The rules over the owner and the access list of a Windows file. No Win32 types,
//! so they are tested on every system; `windows.rs` reads what they judge.

/// Whom a SID names, as far as the rules tell them apart. A SID that is both the
/// user of this process and one of the others is the `User`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Principal {
    User,
    System,
    Administrators,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Entry {
    /// Allows the principal something. What it allows does not matter.
    Allow(Principal),
    /// Only narrows access.
    Deny,
    /// Object, callback and unknown forms, which may also grant access.
    Unknown,
}

#[derive(Debug)]
pub(super) struct Access {
    pub owner: Principal,
    /// Nothing is inherited from above.
    pub protected: bool,
    /// None if there is no list, which grants everyone everything.
    pub entries: Option<Vec<Entry>>,
}

impl Access {
    fn allows_only(&self, allowed: &[Principal]) -> bool {
        self.entries.as_ref().is_some_and(|entries| {
            entries.iter().all(|entry| match entry {
                Entry::Allow(principal) => allowed.contains(principal),
                Entry::Deny => true,
                Entry::Unknown => false,
            })
        })
    }

    /// The rule for the program's own files: they belong to the user, inherit
    /// nothing and allow nobody else.
    ///
    /// A `sidecar` was created without a descriptor of ours inside a checked
    /// directory, so its DACL is inherited rather than protected, and an elevated
    /// process leaves Administrators as its owner. Its entries must still all be
    /// the user's.
    pub(super) fn is_owner_only(&self, sidecar: bool) -> bool {
        let owned =
            self.owner == Principal::User || (sidecar && self.owner == Principal::Administrators);
        owned && (sidecar || self.protected) && self.allows_only(&[Principal::User])
    }

    /// The rule for a token file, which the user wrote with some other program.
    ///
    /// An ordinary file in a home directory inherits entries for SYSTEM and
    /// Administrators, who can reach any file anyway. Everybody else is refused
    /// whatever the entry allows, as any group or other mode bit is on Unix.
    ///
    /// Administrators may also be the owner: Windows makes the group, not the user,
    /// the owner of what an elevated process creates. The rights of an owner, to
    /// read and change the access list, give the group nothing that it lacks.
    pub(super) fn keeps_token_private(&self) -> bool {
        use Principal::{Administrators, System, User};
        matches!(self.owner, User | Administrators)
            && self.allows_only(&[User, System, Administrators])
    }
}

#[cfg(test)]
mod tests {
    use super::{Entry::*, Principal::*, *};

    fn access(owner: Principal, protected: bool, entries: &[Entry]) -> Access {
        Access {
            owner,
            protected,
            entries: Some(entries.to_vec()),
        }
    }
    const ORDINARY: [Entry; 3] = [Allow(System), Allow(Administrators), Allow(User)];

    #[test]
    fn token_file_of_the_user_or_administrators_is_accepted() {
        for owner in [User, Administrators] {
            // Inherited or not.
            for protected in [false, true] {
                assert!(access(owner, protected, &ORDINARY).keeps_token_private());
                assert!(access(owner, protected, &[Allow(User)]).keeps_token_private());
                assert!(access(owner, protected, &[Deny, Allow(User)]).keeps_token_private());
            }
        }
        for owner in [System, Other] {
            assert!(!access(owner, true, &ORDINARY).keeps_token_private());
            assert!(!access(owner, true, &[Allow(User)]).keeps_token_private());
        }
    }

    #[test]
    fn token_file_open_to_anybody_else_is_refused() {
        for extra in [Allow(Other), Unknown] {
            // Wherever the entry is, and also behind a denial.
            for at in 0..=ORDINARY.len() {
                let mut entries = ORDINARY.to_vec();
                entries.insert(at, extra);
                assert!(!access(User, true, &entries).keeps_token_private());
            }
            assert!(!access(User, true, &[Deny, extra]).keeps_token_private());
        }
    }

    #[test]
    fn a_missing_list_is_refused_and_an_empty_one_grants_nothing() {
        for owner in [User, Administrators] {
            let missing = Access {
                owner,
                protected: true,
                entries: None,
            };
            assert!(!missing.keeps_token_private());
            assert!(!missing.is_owner_only(false) && !missing.is_owner_only(true));
        }
        assert!(access(User, true, &[]).keeps_token_private());
        assert!(access(User, true, &[]).is_owner_only(false));
    }

    #[test]
    fn own_files_allow_the_user_alone() {
        let own = [Deny, Allow(User)];
        assert!(access(User, true, &own).is_owner_only(false));
        assert!(!access(User, false, &own).is_owner_only(false));
        assert!(!access(Administrators, true, &own).is_owner_only(false));
        // A journal inherits, and may belong to Administrators.
        assert!(access(User, false, &own).is_owner_only(true));
        assert!(access(Administrators, false, &own).is_owner_only(true));
        for owner in [System, Other] {
            assert!(!access(owner, true, &own).is_owner_only(false));
            assert!(!access(owner, true, &own).is_owner_only(true));
        }
        for extra in [Allow(System), Allow(Administrators), Allow(Other), Unknown] {
            for sidecar in [false, true] {
                assert!(!access(User, true, &[Allow(User), extra]).is_owner_only(sidecar));
            }
        }
    }
}
