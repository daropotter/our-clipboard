//! `group create`, `show`, `remove`, `leave`, `notify` and `cancel-join`: the group of one identity profile.
//!
//! No clipboard or peer approval is involved, and no private key is shown. Only telling the others that this
//! device has left uses the network. Names and
//! labels come from other devices, so they are always printed quoted and with invisible or
//! direction-changing characters escaped.
use super::{
    chain::Status,
    change::{self, ChangeError},
    farewell::{self, Farewell, Goodbye, Met, Relay},
    pending::{LocalGroup, PendingJoin},
    store::{MembershipStore, StoreError},
    *,
};
use crate::{
    identity,
    pairing::{
        cli::own_terminal,
        limits::{Limiter, Policy, SystemClock},
    },
    transport::outbound::{self, AccessToken},
};
use std::{
    collections::{BTreeSet, HashSet},
    fmt::Write,
    io::{self, IsTerminal},
    path::Path,
};
#[cfg(test)]
mod tests;

const HELP: &str = "EXPERIMENTAL: the group of trusted devices which this profile belongs to.

Usage: our-clipboard group create --name NAME [--label LABEL] [--profile PROFILE]
       our-clipboard group show [--profile PROFILE]
       our-clipboard group remove DEVICE [--profile PROFILE]
       our-clipboard group leave [--relay URL [--relay-ca FILE]] [--profile PROFILE]
       our-clipboard group notify --relay URL [--relay-ca FILE] [--profile PROFILE]
       our-clipboard group cancel-join [--profile PROFILE]

create       Found a group with this device as its only member. One group per profile.
show         Print the group, its members and any conflict or pending join. Changes no membership.
remove       Take a device out of the member list, which needs the right to manage members. Works
             offline. Shows the exact resulting list and asks before anything changes.
leave        Take this device out of its group, also offline, after a question. With --relay, tell
             the other members whose clients are running, for up to two minutes.
notify       Tell those which have not said yet that they know. Fails as long as there are any. Only
             for the last group which this device left.
cancel-join  Forget a join which was approved here but never completed.

NAME is the group's name and LABEL this device's name in the member list. Other members see
both. DEVICE is a fingerprint or a label, as 'group show' prints it. --relay needs
OUR_CLIPBOARD_RELAY_TOKEN. Add devices with 'our-clipboard pair --help'. Requires an existing
system-store identity.
The experimental 'our-clipboard client run --group' synchronizes the clipboards of a group; approved
peers keep working without one. While it runs, these commands find the membership in use:
stop it first with 'our-clipboard client stop'.";
const USAGE: &str =
    "Use group create, show, remove, leave, notify or cancel-join; see group --help.";
const IN_USE: &str = "Another process uses this group: a client, 'pair' or 'peer upgrade'. End it and try again; 'our-clipboard client stop' ends the client.";

const WRONG_RELAY: &str =
    "The relay must be wss://HOST/our-clipboard/v1 without user credentials, query or fragment.";

struct Options {
    name: Option<String>,
    label: Option<String>,
    relay: Option<String>,
    relay_ca: Option<String>,
    profile: String,
}
/// Opens the group for a command which a running client would keep waiting.
fn open_group(profile: &Path, own: [u8; 32]) -> Result<LocalGroup, &'static str> {
    LocalGroup::open(profile, own).map_err(|error| match error {
        StoreError::Busy => IN_USE,
        error => error.message(),
    })
}
fn options(args: &[String]) -> Result<Options, &'static str> {
    let mut options = Options {
        name: None,
        label: None,
        relay: None,
        relay_ca: None,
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
            "--relay" => options.relay = Some(value.clone()),
            "--relay-ca" => options.relay_ca = Some(value.clone()),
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
    let state = if trusted.contains(own) {
        state
    } else {
        format!(
            "NOT A MEMBER any more: this device was removed. 'group leave' deletes this list, and then it can be paired again. {state}"
        )
    };
    let mut text = format!(
        "Group: {:?}\nGroup fingerprint: {}\nHead: {} (change {})\nState: {state}\n{}",
        body.name,
        store.group().fingerprint(),
        hex(head),
        body.height,
        member_lines(&body.members, own, None),
    );
    let left: Vec<_> = store.departed()?;
    let others: Vec<Member> = (body.members.iter())
        .filter(|member| left.iter().all(|notice| notice.device != member.key))
        .cloned()
        .collect();
    text.push_str(&removed_elsewhere(&others, &trusted));
    if !left.is_empty() {
        let ends = &store.revoked()?.left;
        let is_last_known = |notice: &&LeaveNotice| {
            let last = ends.get(&notice.admitted_at);
            last.is_some_and(Option::is_some)
        };
        let is_clear = left.iter().all(is_last_known);
        write!(text, "\n{}", departures(left)).expect("String write cannot fail");
        if !is_clear {
            write!(text, "\n{STILL_COUNTS}").expect("String write cannot fail");
        }
    }
    text.push_str(&undecided(store, &body.members, own)?);
    Ok(text)
}
/// Whose changes keep this device where it is. Several of them can be by one person with several devices.
fn undecided(
    store: &MembershipStore,
    members: &[Member],
    own: &[u8; 32],
) -> Result<String, StoreError> {
    let by = store.undecided_by()?;
    let mut text = String::new();
    for (index, key) in by.iter().enumerate() {
        if index == 0 {
            text.push_str(
                "\nSTOPPED here: more than one change of this list is known, and nobody chooses between them. Signed by:",
            );
        }
        let fingerprint = DeviceId::from_public_key(key).fingerprint();
        write!(text, "\n  {fingerprint}").expect("String write cannot fail");
        if let Some(member) = members.iter().find(|member| member.key == *key) {
            write!(text, " {:?}", member.label).expect("String write cannot fail");
        }
        if key == own {
            text.push_str(" (this device)");
        }
    }
    Ok(text)
}
/// Only if one of them has named a last change which is not known here: see [`super::chain::Revoked::left`]. If it is, nothing
/// that the device has signed later counts.
const STILL_COUNTS: &str = "Until then a change of the list which its key signs can still count. If that computer was lost or given away, take it out now with 'group remove'.";
/// Who has left, and that the next change says so in the list.
pub(crate) fn departures<'a>(notices: impl IntoIterator<Item = &'a LeaveNotice>) -> String {
    let mut text = "LEFT the group; the next change takes it out of the list as well:".to_owned();
    for notice in notices {
        let fingerprint = DeviceId::from_public_key(&notice.device).fingerprint();
        write!(text, "\n  {fingerprint}").expect("String write cannot fail");
    }
    text
}
/// Who is out although this list names it.
fn removed_elsewhere(members: &[Member], trusted: &BTreeSet<[u8; 32]>) -> String {
    let mut text = String::new();
    let out = members.iter().filter(|m| !trusted.contains(&m.key));
    for (index, member) in out.enumerate() {
        if index == 0 {
            text.push_str(
                "\nREMOVED in another version of the list, so not trusted here and sent no text:",
            );
        }
        let fingerprint = DeviceId::from_public_key(&member.key).fingerprint();
        write!(text, "\n  {fingerprint}").expect("String write cannot fail");
    }
    text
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

/// The member which the user means. A label counts only if one member has it, since each device chooses its
/// own; it never hides the device whose fingerprint it repeats.
fn find_member(members: &[Member], device: &str) -> Result<[u8; 32], &'static str> {
    let named = |member: &&Member| DeviceId::from_public_key(&member.key).fingerprint() == device;
    if let Some(member) = members.iter().find(named) {
        return Ok(member.key);
    }
    let labelled = members.iter().filter(|member| member.label == device);
    let labelled: BTreeSet<_> = labelled.map(|member| member.key).collect();
    let mut labelled = labelled.into_iter();
    match (labelled.next(), labelled.next()) {
        (Some(key), None) => Ok(key),
        (None, _) => Err("No member has this fingerprint or label; see 'group show'."),
        _ => Err("Several members have this label; use the fingerprint which 'group show' prints."),
    }
}

/// What a removal does, after its exact result.
const REMOVAL: &str = "The removed device gets no more text from this device, and from every other member as soon as that one has heard of the change. What it has received already stays there. It should return only by a new pairing: let all devices meet soon, look at 'group show' on each of them, and remove it again where it is still trusted.";

const NOT_KNOWN_YET: &str = "\nThat device has let this one in. If this device has met the other members since then, that does not matter. Otherwise they may not know it yet: they then do not hear of the removal, and go on trusting the removed device. In that case answer no, and let the removed device meet the others first. Only if it cannot, remove it on one of them INSTEAD of here. If 'group show' there does not list this device, this one still trusts the removed device and stays cut off. Then stop its client, use 'group leave' on this device, and pair it again with that member.";
const NEW_HERE: &str = "\nNEW: not trusted here now, but at once or when this device goes on to this list. Others have added:";
/// Only if the removed one is not trusted here yet. Otherwise such a device does not come in.
const BY_THE_REMOVED: &str = ", let in by the removed device: remove this one as well";

/// The removal counts here, but it is in no version of the list which all others could follow.
const STOPPED: &str = "The device is out here, although the list above still names it: other changes of the same list are known, so this device cannot go on to the new one. If they were signed by another device of the same owner, remove that one as well, on this same computer: removed on another one, the list does not go on. If that has happened already, see 'Removing a device' in docs/PAIRING.md. If none of this is the case, the group has split, and only a new group ends that.";
/// The same if the followed list does not name it.
const STOPPED_BEFORE_IT: &str = "The member list above does not name the device. It is taken out in another version of the list, to which this device cannot go on yet: other changes of the same list are known, and 'group show' says who has signed them. See 'A removal which does not count yet' in docs/PAIRING.md.";
const REMOVED_ALREADY: &str = "That device was removed already, so it is out here; see 'group show'. The list still names it, because other changes of the same list are known.";

fn remove(
    profile: &Path,
    identity: &DeviceIdentity,
    device: &str,
    confirm: impl FnOnce(&str, &str) -> bool,
) -> Result<String, &'static str> {
    let own = identity.public_key();
    let mut store = match open_group(profile, own)? {
        LocalGroup::Member(store) => store,
        LocalGroup::None => return Err("This profile has no group."),
        LocalGroup::Pending(_) => {
            return Err("A join is pending in this profile; see 'group show'.");
        }
    };
    let (target, revisions, shown) = {
        let chain = store.chain().map_err(|e| e.message())?;
        let list = |at: Result<RevisionId, StoreError>| {
            let body = at.map(|at| chain.revision(at)).map_err(|e| e.message())?;
            body.ok_or(StoreError::InvalidState.message())
        };
        let latest = list(store.own_tip(&own))?;
        let followed = list(store.head())?;
        let trusted = store.trusted_members().map_err(|e| e.message())?;
        let removable = store.removable_members().map_err(|e| e.message())?;
        // The latest own version can have other members than the list which is followed. It can also have lost
        // some which are still trusted, or this device, or have them with another label. All count, so that a
        // label names nobody if two of them have it.
        let mut members = latest.members.clone();
        if !members.iter().any(|member| member.key == own) {
            members.clear();
        }
        for member in &followed.members {
            if removable.contains(&member.key) && !members.contains(member) {
                members.push(member.clone());
            }
        }
        let target = find_member(&members, device).map_err(|error| {
            let repeated = members.iter().any(|member| member.label == device);
            match find_member(&followed.members, device) {
                Ok(key) if !repeated && !trusted.contains(&key) => REMOVED_ALREADY,
                _ => error,
            }
        })?;
        let fingerprint = DeviceId::from_public_key(&target).fingerprint();
        let removal = change::removal(&store, identity, target).map_err(|error| match error {
            ChangeError::LetInBy(member) => {
                let is_here = removable.contains(&member);
                let member = DeviceId::from_public_key(&member).fingerprint();
                // The command ends with it.
                if !is_here {
                    return &*format!("{fingerprint} is not trusted here. It is only in another version of the list, where {member} has let it in, and {member} is out here already. So there is nothing to remove on this device. If 'group show' on another member lists {fingerprint}, remove it there. Nothing was changed.").leak();
                }
                &*format!("{fingerprint} is not trusted here. It is only in another version of the list, where {member} has let it in, and where it has changed the list as well. That takes effect only if this device goes on to that version. If you do not trust {member} either, remove that one: then both are left behind. Otherwise wait: once 'group show' lists it as a member here, it can be removed like any other. Nothing was changed.").leak()
            }
            error => error.message(),
        })?;
        // It can have members which the followed list does not have yet.
        let parent = list(Ok(removal.parent))?;
        let (body, before) =
            (removal.revisions.split_last()).ok_or(StoreError::InvalidState.message())?;
        let body = body.body();
        let label = |members: &[Member], key: &[u8; 32]| {
            let member = members.iter().find(|member| member.key == *key);
            member.map(|member| member.label.clone())
        };
        let label_here = label(&parent.members, &target).unwrap_or_default();
        let label_shown = label(&followed.members, &target).filter(|label| *label != label_here);
        let also = label_shown.map(|label| format!(", {label:?} in 'group show'"));
        // They can be in neither of the two lists.
        let known = store.revisions().map_err(|e| e.message())?;
        let label_anywhere = |key: &[u8; 32]| {
            let mut lists = known.iter().map(|known| &known.body().members[..]);
            label(&body.members, key).or_else(|| lists.find_map(|list| label(list, key)))
        };
        let mut new = String::new();
        for key in &removal.new {
            if new.is_empty() {
                new.push_str(NEW_HERE);
            }
            let fingerprint = DeviceId::from_public_key(key).fingerprint();
            let label = label_anywhere(key).unwrap_or_default();
            write!(new, "\n  {fingerprint} {label:?}").expect("String write cannot fail");
            let by_target = store.has_let_in(&target, removal.parent, key);
            if by_target.map_err(|e| e.message())? {
                new.push_str(BY_THE_REMOVED);
            }
        }
        let mut shown = format!(
            "Remove {fingerprint} {label_here:?}{}\n\nGroup {:?} after this change (it had {} members before):\n{}\n{}{}{new}\n{REMOVAL}",
            also.unwrap_or_default(),
            body.name,
            parent.members.len(),
            store.group().fingerprint(),
            member_lines(&body.members, &own, None),
            removed_elsewhere(&body.members, &removal.trusted),
        );
        let left = before.iter();
        let mut left = left
            .flat_map(|revision| &revision.body().leave_notices)
            .peekable();
        if left.peek().is_some() {
            shown.push_str(&format!("\n{}", departures(left)));
        }
        // Only the one which has let this device in could have told the others about it.
        let followed = store.head().map_err(|e| e.message())?;
        let admission = chain.admission(followed, &own);
        let let_in_by = admission.and_then(|admission| chain.approver(admission));
        if body.members.len() > 1 && let_in_by.is_some_and(|(by, _)| by == target) {
            shown.push_str(NOT_KNOWN_YET);
        }
        (target, removal.revisions, shown)
    };
    if !confirm(&shown, "Remove the device, with EXACTLY this result?") {
        return Err("Nothing was changed.");
    }
    let last = revisions.last().ok_or(StoreError::InvalidState.message())?;
    let new = last.body().id().map_err(|e| e.message())?;
    let is_empty = last.body().members.len() == 1;
    store.append(&revisions).map_err(|e| e.message())?;
    let head = store.head().map_err(|e| e.message())?;
    let followed = head == new;
    let is_listed = {
        let chain = store.chain().map_err(|e| e.message())?;
        let list = chain.revision(head);
        list.is_some_and(|list| list.members.iter().any(|member| member.key == target))
    };
    // The list which is followed can have members which the new one does not have.
    let trusted = store.trusted_members().map_err(|e| e.message())?;
    let is_last = is_empty && trusted.iter().all(|key| *key == own);
    let text = describe(&LocalGroup::Member(store), &own).map_err(|e| e.message())?;
    let mut done = format!("Device removed.\n{text}\n");
    if !followed {
        done += if is_listed {
            STOPPED
        } else {
            STOPPED_BEFORE_IT
        };
        done.push('\n');
    }
    done += if is_last {
        "This device is the only member now. Its client can run with the group again once another device was added."
    } else {
        "The other members which know this device learn of it when this device next runs 'our-clipboard client run --group' together with them. Until then they still trust the removed device."
    };
    Ok(done)
}

/// What leaving means, after who stays.
const LEAVING: &str = "This device stops sharing with them at once, and can return only by a new pairing. If it has changed the member list and met nobody since, that change is lost.";

fn leave(
    profile: &Path,
    identity: &DeviceIdentity,
    confirm: impl FnOnce(&str, &str) -> bool,
) -> Result<Option<Goodbye>, &'static str> {
    let own = identity.public_key();
    let store = match open_group(profile, own)? {
        LocalGroup::Member(store) => store,
        LocalGroup::None => return Err("This profile has no group."),
        LocalGroup::Pending(_) => {
            return Err("This device is not a member yet; use 'group cancel-join'.");
        }
    };
    let shown = {
        let head = store.head().map_err(|e| e.message())?;
        let chain = store.chain().map_err(|e| e.message())?;
        let body = chain.revision(head);
        let body = body.ok_or(StoreError::InvalidState.message())?;
        let trusted = store.trusted_members().map_err(|e| e.message())?;
        let stay: Vec<Member> = (body.members.iter())
            .filter(|member| member.key != own && trusted.contains(&member.key))
            .cloned()
            .collect();
        let mut shown = format!(
            "Leave group {:?}\n{}\n\nWithout this device:\n{}\n{LEAVING}",
            body.name,
            store.group().fingerprint(),
            member_lines(&stay, &own, None),
        );
        let manages = |member: &Member| member.rights.may_add && member.rights.may_remove;
        let was_one = (body.members.iter()).any(|member| member.key == own && manages(member));
        if !trusted.contains(&own) {
            shown.push_str("\nThis device was removed already. This only deletes its member list.");
        } else if was_one && !stay.is_empty() && !stay.iter().any(manages) {
            shown.push_str(
                "\nWARNING: this is the last device which manages members. Nobody can add or remove a device afterwards.",
            );
        }
        let waiting = Farewell::waiting(profile, own, store.group()).map_err(|e| e.message())?;
        if !waiting.is_empty() {
            shown.push_str(DROPS_NOTICE);
            for key in &waiting {
                let fingerprint = DeviceId::from_public_key(key).fingerprint();
                write!(shown, "\n  {fingerprint}").expect("String write cannot fail");
            }
        }
        shown
    };
    if !confirm(&shown, "Leave this group?") {
        return Err("Nothing was changed.");
    }
    let farewell = farewell::leave(profile, store, identity).map_err(|e| e.message())?;
    Ok(farewell.goodbye)
}

const DROPS_NOTICE: &str = "\nWARNING: this device had left another group before, and leaving this one drops its notice for that. Tell the others first with 'our-clipboard group notify --relay URL'. These have not said that they know:";

/// It can also be said when an earlier run has told somebody, or when the ones which are left will never answer.
const NOTIFY_LATER: &str = "Not every member has said that it knows that this device has left. One which does not know it still lists this device and looks for it. Tell it with 'our-clipboard group notify --relay URL' while its client is running, or let a member which manages members use 'group remove'. One which has removed this device already, or has left the group itself, may never say so. Nothing more is needed for that one.";

const NOTIFY_REST: &str = "Not every member has said that it knows. Those which were told pass it on when they meet the others. 'our-clipboard group notify --relay URL' tells the rest while their clients are running, and is needed only if they do not meet.";

/// Before the message about the relay.
const RELAY_TROUBLE: &str = "The members were not looked for to the end, because the relay could not be used. The notice is kept. Repeat 'our-clipboard group notify --relay URL' once this is solved:";

const NOBODY_LEFT: &str = "Nobody is left to tell for the group which this device left last.";

/// What `notify` has to do. None once every member has said that it knows, which is what whoever repeats the
/// command waits for.
fn still_to_tell(profile: &Path, own: [u8; 32]) -> Result<Option<Goodbye>, &'static str> {
    // It may have joined that group again, or have been interrupted while it was leaving.
    match LocalGroup::open(profile, own) {
        Ok(_) | Err(StoreError::Busy) => (),
        Err(error) => return Err(error.message()),
    }
    let farewell = Farewell::load(profile, own).map_err(|e| e.message())?;
    Ok(farewell.and_then(|farewell| farewell.goodbye))
}

/// Tells the others, and keeps each answer at once, also if this process is ended while it looks for the rest.
pub(crate) fn tell(
    profile: &Path,
    identity: DeviceIdentity,
    goodbye: &Goodbye,
    relay: &Relay<'_>,
    cancelled: impl FnMut() -> bool,
) -> Result<(String, Option<&'static str>), &'static str> {
    let own = identity.public_key();
    let settled = |peer| {
        // What fails here is tried again at the end, which also reports it.
        let _ = Farewell::heard(profile, own, &goodbye.notice, &[peer]);
    };
    let met = goodbye.tell(&std::sync::Arc::new(identity), relay, cancelled, settled);
    told(profile, own, &goodbye.notice, &met)
}

/// Who knows now, in words, and what is left to do, if anything.
fn told(
    profile: &Path,
    own: [u8; 32],
    notice: &LeaveNotice,
    met: &Met,
) -> Result<(String, Option<&'static str>), &'static str> {
    let done = [&met.told[..], &met.removed].concat();
    let rest = Farewell::heard(profile, own, notice, &done).map_err(|e| e.message())?;
    let line = |key: &[u8; 32]| {
        let why = if met.older.contains(key) {
            "  (has an earlier version, which cannot be told; use 'group remove' on a member)"
        } else if met.later.contains(key) {
            "  (says that this device was paired again since)"
        } else if met.removed.contains(key) {
            "  (has removed this device already)"
        } else {
            ""
        };
        format!("\n  {}{why}", DeviceId::from_public_key(key).fingerprint())
    };
    let list = |title: &str, keys: &[[u8; 32]]| match keys {
        [] => String::new(),
        keys => format!("{title}{}\n", keys.iter().map(line).collect::<String>()),
    };
    let shown = list("Told:", &met.told)
        + &list("Need not be told:", &met.removed)
        + &list("Not told:", &rest);
    Ok(match (&rest[..], &met.told[..]) {
        ([], []) => (shown + NOBODY_LEFT, None),
        ([], _) => (
            format!("{shown}The next change of their member list takes this device out."),
            None,
        ),
        _ if met.trouble.is_some() => (
            format!("{shown}{RELAY_TROUBLE}\n"),
            met.trouble.map(|error| error.message()),
        ),
        (_, []) => (shown, Some(NOTIFY_LATER)),
        _ => (shown, Some(NOTIFY_REST)),
    })
}

const STILL_LISTED: &str = "If the other device had already stored the join, its member list still names this device, and joining that group again is refused until a member removes it with 'group remove'.";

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
    run_in(
        args,
        io::stdin().is_terminal() && io::stdout().is_terminal(),
    )
}
/// `terminal` tells whether somebody can be asked.
fn run_in(args: &[String], terminal: bool) -> Result<String, &'static str> {
    let (action, device, rest) = match args {
        [arg] if arg == "--help" || arg == "-h" => return Ok(HELP.into()),
        [action, device, rest @ ..] if action == "remove" && !device.starts_with("--") => {
            ("remove", device.as_str(), rest)
        }
        [action, ..] if action == "remove" => {
            return Err("Use group remove DEVICE; see group --help.");
        }
        [action, rest @ ..] => (action.as_str(), "", rest),
        [] => return Err(USAGE),
    };
    let options = options(rest)?;
    if action != "create" && (options.name.is_some() || options.label.is_some()) {
        return Err("Only group create takes --name and --label.");
    }
    if !["create", "show", "remove", "leave", "notify", "cancel-join"].contains(&action) {
        return Err(USAGE);
    }
    let tells = ["leave", "notify"].contains(&action);
    if (options.relay.is_some() || options.relay_ca.is_some()) && !tells {
        return Err("Only group leave and notify take --relay and --relay-ca.");
    }
    if options.relay.is_none() && (action == "notify" || options.relay_ca.is_some()) {
        return Err("This command requires --relay.");
    }
    if action == "create" && options.name.is_none() {
        return Err("group create requires --name.");
    }
    if ["remove", "leave"].contains(&action) && !terminal {
        return Err("This asks for confirmation, which requires a terminal.");
    }
    // Before anything changes, so that a wrong setting does not show only afterwards.
    if let Some(url) = &options.relay {
        outbound::validate_relay_address(url).map_err(|_| WRONG_RELAY)?;
    }
    let relay = match &options.relay {
        Some(url) => Some(Relay {
            url,
            token: AccessToken::from_env().map_err(|e| e.message())?,
            outer: outbound::relay_roots(options.relay_ca.as_deref().map(Path::new))
                .map_err(|e| e.message())?,
        }),
        None => None,
    };
    let identity = identity::open_existing(&options.profile).map_err(|e| e.message())?;
    let profile = identity::profile_directory(&options.profile).map_err(|e| e.message())?;
    let own = identity.public_key();
    if action == "show" {
        let local = open_group(&profile, own)?;
        return describe(&local, &own).map_err(|e| e.message());
    }
    // Held by a running `pair`, which could otherwise be in the middle of a join.
    let _pairing =
        Limiter::open(&profile, Policy::DEFAULT, SystemClock).map_err(|e| e.message())?;
    if action == "remove" {
        let mut terminal = own_terminal();
        return remove(&profile, &identity, device, |shown, question| {
            terminal.confirm(shown, question)
        });
    }
    if tells {
        let mut asked = terminal.then(own_terminal);
        let (goodbye, before) = if action == "leave" {
            let asked = asked.as_mut().ok_or(USAGE)?;
            let confirm = |shown: &str, question: &str| asked.confirm(shown, question);
            (
                leave(&profile, &identity, confirm)?,
                "This device has left the group.",
            )
        } else {
            let Some(goodbye) = still_to_tell(&profile, own)? else {
                return Ok(NOBODY_LEFT.to_owned());
            };
            (Some(goodbye), "This device has left that group before.")
        };
        let (after, left) = match (goodbye, relay) {
            (None, _) => (String::new(), None),
            (Some(_), None) => (String::new(), Some(NOTIFY_LATER)),
            (Some(goodbye), Some(relay)) => {
                if let Some(terminal) = &mut asked {
                    terminal.note(
                        "Looking for the other members, for up to two minutes. Type cancel to stop.",
                    );
                }
                let cancelled = || asked.as_mut().is_some_and(|terminal| terminal.cancelled());
                tell(&profile, identity, &goodbye, &relay, cancelled)?
            }
        };
        let shown = format!("{before}\n{after}");
        return match left {
            // To leave has worked. To tell the others was all there was to do here.
            Some(left) if action == "notify" => {
                println!("{}", shown.trim_end());
                Err(left)
            }
            left => Ok(format!("{shown}{}", left.unwrap_or_default())
                .trim_end()
                .to_owned()),
        };
    }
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
