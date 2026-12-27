//! `group create`, `group show` and `group cancel-join`: the group of one identity profile.
//!
//! No network, clipboard or peer approval is involved, and no private key is shown. Names and
//! labels come from other devices, so they are always printed quoted and with invisible or
//! direction-changing characters escaped.
use super::{
    chain::Status,
    change,
    pending::{LocalGroup, PendingJoin},
    store::{MembershipStore, StoreError},
    *,
};
use crate::{
    identity,
    pairing::limits::{Limiter, Policy, SystemClock},
};
use std::{collections::HashSet, fmt::Write, path::Path};
#[cfg(test)]
mod tests;

const HELP: &str = "EXPERIMENTAL: the group of trusted devices which this profile belongs to.

Usage: our-clipboard group create --name NAME [--label LABEL] [--profile PROFILE]
       our-clipboard group show [--profile PROFILE]
       our-clipboard group cancel-join [--profile PROFILE]

create       Found a group with this device as its only member. One group per profile.
show         Print the group, its members and any conflict or pending join. Changes no membership.
cancel-join  Forget a join which was approved here but never completed.

NAME is the group's name and LABEL this device's name in the member list. Other members see
both. Add devices with 'our-clipboard pair --help'. Requires an existing system-store identity.
The experimental 'our-clipboard client run --group' synchronizes the clipboards of a group; approved
peers keep working without one. While it runs, these commands find the
membership in use.";

struct Options {
    name: Option<String>,
    label: Option<String>,
    profile: String,
}
fn options(args: &[String]) -> Result<Options, &'static str> {
    let mut options = Options {
        name: None,
        label: None,
        profile: "default".into(),
    };
    let mut seen = HashSet::new();
    for pair in args.chunks(2) {
        let [name, value] = pair else {
            return Err("Missing or repeated group option.");
        };
        if !seen.insert(name.as_str()) {
            return Err("Missing or repeated group option.");
        }
        match name.as_str() {
            "--name" => options.name = Some(value.clone()),
            "--label" => options.label = Some(value.clone()),
            "--profile" => options.profile = value.clone(),
            _ => return Err("Unknown group option."),
        }
    }
    Ok(options)
}

/// One line per member: full key fingerprint, label, rights and marks.
pub(crate) fn member_lines(members: &[Member], own: &[u8; 32], new: Option<&[u8; 32]>) -> String {
    let mut text = format!("Members: {}", members.len());
    for member in members {
        let fingerprint = DeviceId::from_public_key(&member.key).fingerprint();
        let rights = match (member.rights.may_add, member.rights.may_remove) {
            (true, true) => "manages members",
            (false, false) => "does not manage members",
            (true, false) => "may add members",
            (false, true) => "may remove members",
        };
        let label = &member.label;
        write!(text, "\n  {fingerprint} {label:?}, {rights}").expect("String write cannot fail");
        if member.key == *own {
            text.push_str(" (this device)");
        }
        if new == Some(&member.key) {
            text.push_str(" (NEW)");
        }
    }
    text
}
fn hex(id: RevisionId) -> String {
    id.0.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// What `group show` prints.
pub(crate) fn describe(local: &LocalGroup, own: &[u8; 32]) -> Result<String, StoreError> {
    let store = match local {
        LocalGroup::None => return Ok("This profile has no group.".into()),
        LocalGroup::Pending(pending) => {
            return Ok(format!(
                "Join: PENDING. This device is NOT a member yet.\nGroup: {:?}\nGroup fingerprint: {}\nApproved change: {}\nApproved with: {}\nApproved result, not in force here:\n{}\nPair with the same device again to finish the join, or discard it with 'group cancel-join'.",
                pending.body().name,
                pending.group().fingerprint(),
                hex(pending.id()),
                DeviceId::from_public_key(&pending.approver()).fingerprint(),
                member_lines(&pending.body().members, own, Some(own)),
            ));
        }
        LocalGroup::Member(store) => store,
    };
    let head = store.head()?;
    let chain = store.chain()?;
    let body = chain.revision(head).ok_or(StoreError::InvalidState)?;
    let state = match chain.status() {
        Status::Conflict { heads, .. } => format!(
            "CONFLICT between {} versions of the member list; this is the one this device follows",
            heads.len()
        ),
        _ => "no conflict, no pending join".into(),
    };
    let trusted = store.trusted_members()?;
    let mut text = format!(
        "Group: {:?}\nGroup fingerprint: {}\nHead: {} (change {})\nState: {state}\n{}",
        body.name,
        store.group().fingerprint(),
        hex(head),
        body.height,
        member_lines(&body.members, own, None),
    );
    let out = body.members.iter().filter(|m| !trusted.contains(&m.key));
    for (index, member) in out.enumerate() {
        if index == 0 {
            text.push_str(
                "\nREMOVED in another version of the list, so not trusted here and sent no text:",
            );
        }
        let fingerprint = DeviceId::from_public_key(&member.key).fingerprint();
        write!(text, "\n  {fingerprint}").expect("String write cannot fail");
    }
    Ok(text)
}

fn create(
    profile: &Path,
    identity: &DeviceIdentity,
    name: &str,
    label: &str,
) -> Result<String, &'static str> {
    let own = identity.public_key();
    match LocalGroup::open(profile, own).map_err(|e| e.message())? {
        LocalGroup::None => {}
        LocalGroup::Pending(_) => {
            return Err("A join is pending in this profile; see 'group show'.");
        }
        LocalGroup::Member(_) => return Err("This profile already has a group."),
    }
    let genesis = change::found(identity, name, label).map_err(|e| e.message())?;
    let group = genesis.body().group_id().map_err(|e| e.message())?;
    let store =
        MembershipStore::initialize(profile, own, group, &[genesis]).map_err(|e| e.message())?;
    let text = describe(&LocalGroup::Member(store), &own).map_err(|e| e.message())?;
    Ok(format!("Group created.\n{text}"))
}

const STILL_LISTED: &str = "If the other device had already stored the join, its member list still names this device, and joining that group again is refused until a member removes it. Removing members is not available yet.";

fn cancel_join(profile: &Path, own: [u8; 32]) -> Result<String, &'static str> {
    let damaged = match LocalGroup::open(profile, own) {
        Ok(LocalGroup::Member(_)) => {
            return Err("This profile already has a group; no join is pending.");
        }
        Ok(_) => false,
        // The damage may be in the pending join, which nothing else can remove.
        Err(StoreError::InvalidState | StoreError::UnsupportedVersion) => true,
        Err(error) => return Err(error.message()),
    };
    if !PendingJoin::discard(profile).map_err(|e| e.message())? {
        return Err("No join is pending in this profile.");
    }
    if damaged {
        return Ok(format!(
            "Unusable data of a pending join discarded; see 'group show'.\n{STILL_LISTED}"
        ));
    }
    Ok(format!(
        "Pending join discarded. This device is not a member.\n{STILL_LISTED}"
    ))
}

pub fn run(args: &[String]) -> Result<String, &'static str> {
    let (action, rest) = match args {
        [arg] if arg == "--help" || arg == "-h" => return Ok(HELP.into()),
        [action, rest @ ..] => (action.as_str(), rest),
        [] => return Err("Use group create, show or cancel-join; see group --help."),
    };
    let options = options(rest)?;
    if action != "create" && (options.name.is_some() || options.label.is_some()) {
        return Err("Only group create takes --name and --label.");
    }
    if !["create", "show", "cancel-join"].contains(&action) {
        return Err("Use group create, show or cancel-join; see group --help.");
    }
    if action == "create" && options.name.is_none() {
        return Err("group create requires --name.");
    }
    let identity = identity::open_existing(&options.profile).map_err(|e| e.message())?;
    let profile = identity::profile_directory(&options.profile).map_err(|e| e.message())?;
    let own = identity.public_key();
    if action == "show" {
        let local = LocalGroup::open(&profile, own).map_err(|e| e.message())?;
        return describe(&local, &own).map_err(|e| e.message());
    }
    // Held by a running `pair`, which could otherwise be in the middle of a join.
    let _pairing =
        Limiter::open(&profile, Policy::DEFAULT, SystemClock).map_err(|e| e.message())?;
    if action == "create" {
        let label = options.label.unwrap_or_default();
        create(
            &profile,
            &identity,
            &options.name.unwrap_or_default(),
            &label,
        )
    } else {
        cancel_join(&profile, own)
    }
}
