# Groups and pairing (experimental)

A **group** is a signed list of devices which trust each other. `group create` founds one.
`pair start` and `pair join` add a computer to it with a six-digit code. Both computers
only connect out to your [relay](RELAY-HOSTING.md).

Two computers with an [approved pair](PEER-TRUST.md) can
[become a group without a code](#from-an-approved-pair-to-a-group).

The two to five devices of a group can synchronize their clipboards with the experimental
[`client run --group`](CLIENT.md#group-session-experimental). Joining a group saves no peer
approval and changes none, and [approved pairs](PEER-TRUST.md) work without a group. The protocol
has not been reviewed by anyone outside the project.

## Use

Each computer needs an identity (`our-clipboard identity init`), the address of the
same relay, and its access token in `OUR_CLIPBOARD_RELAY_TOKEN`. Pairing does not
transfer these.

```sh
# Once, on the first computer
our-clipboard group create --name Home --label Desk
# Either computer: shows a connection number such as AB1D-0Z34
our-clipboard pair start --relay wss://HOST/our-clipboard/v1
# The other one, within 110 seconds
our-clipboard pair join AB1D-0Z34 --label Laptop --relay wss://HOST/our-clipboard/v1
# Afterwards, on both
our-clipboard group show
```

One computer must have a group and the other one none; which of them runs `start` does not matter.
`--label` is this device's name in the member list. In `pair`, only the computer which joins takes
it. The computer with the group takes `--manage-members no` to add a device that may not add
or remove members. `--relay-ca FILE` adds a private relay CA, and `--profile PROFILE` selects another
identity profile. A profile has at most one group.

1. Both computers show the fingerprint of the other one, not yet verified, and the group in
   question. Compare the fingerprint with `our-clipboard identity show` if you can, and answer
   `yes` or `no`. A `no` ends the request.
2. The computer which ran `start` shows a six-digit code. Type it on the other one. If another
   person sits there, tell them the code in person or by phone.
3. Both computers show the **exact member list** after the change, with full key fingerprints. Answer
   `yes` on both, or `no` to change nothing.
4. Both computers report the result. `group show` prints the same head and members on both.

Type `cancel` at any time. Ctrl+C also stops, but the other computer then only sees a
lost connection.

The **connection number** is public. It only lets the two computers find each other,
and gives no trust to whoever knows it. The **code** is the secret. It appears once, on
the terminal of the computer which ran `start`; the commands refuse to run when their input or output is
not a terminal. The terminal itself may keep it in its scrollback, where it is
worthless after the session.

A member list is sent only after the right code, together with the group's history, which also names
devices that have been removed. Before that the other computer sees the group's name and
fingerprint and one device label.

## What joining means

- **A group has at most five devices.** `pair` refuses a sixth one.
- The computer which added the device tells the other members when it next runs
  [`client run --group`](CLIENT.md#group-session-experimental) at the same time as they do. They
  accept the new device without a question, and connect to it. Until then they refuse it.
  **If the new computer replaces the old one, first let the old one meet the others, then remove it.** Otherwise they
  never hear of the removal, and go on trusting the old one.
- **Add devices on one computer at a time**, on one whose member list is up to date: run its group
  client together with the others first. If two members add devices without knowing of each other's
  change, the group splits. Members on different sides then share no text
  (`membership_conflict`), and there is no command to repair that yet.
- **A removal counts on the other side of such a split as well**, if the device which has signed it is
  trusted there when the removal arrives. It then stays in force, also when that device is removed
  later: whoever was removed comes back only by a new pairing. There is
  [one gap](#a-removal-which-does-not-count-yet). What a device signs after it was
  removed has no effect where that is known: nobody follows a change of the list which it has approved.
  `group show` names the members which are out for this reason. See [who trusts whom after a split](#who-trusts-whom-after-a-split).
- `group show` prints what **this** computer has stored. It does not ask the other one.
- Unless a device was added with `--manage-members no`, it will be able to add and remove members
  itself, and the others will accept that without being asked.
- Rights cannot be changed. A device can [leave](#leaving-a-group), and a member can [remove it](#removing-a-device).
- After 928 changes a group takes no more devices. What is left of the 1,024 which a list can have is for
  removing every other member. All members have to follow the same
  rule, so one which runs an older build and adds a device after that is on its own.
- Two groups cannot be merged; a device has to [leave](#leaving-a-group) its group before it joins another one.

## From an approved pair to a group

Two computers which have [approved each other](PEER-TRUST.md) need no code: both users have already
compared the full key fingerprints.

```sh
# On one of the two computers, unless it has a group already
our-clipboard group create --name Home --label Desk
# On both, within 110 seconds; NAME is each computer's own approval of the other one
our-clipboard peer upgrade --name NAME --relay wss://HOST/our-clipboard/v1
```

Both show the exact member list, and both users approve it, as in step 3 above. `--label` and
`--manage-members` work as for `pair`. Afterwards run `client run --group` on both.

- Each computer connects only to the exact key it has approved. If only one of them has approved the
  other, they never meet, and nothing changes.
- The result is always a group of these two devices. It is refused if the group has another
  second member, if both computers have a group, or if neither has one.
- An interrupted upgrade is an [interrupted join](#if-a-join-is-interrupted): run `peer upgrade`
  again on both. Until then the new device joins nothing else.
- The approvals are only read. They stay as they are, and `--peer-name` sessions keep working. A
  profile runs either those or a group session at one time.
- New copies in the group never count as older than the pair's last ones: see
  [group sessions](CLIENT.md#group-session-experimental).
- The signed member list says that no code was involved. Whoever joins this way is as trustworthy as
  the fingerprint comparison was when the pair was approved.

## Removing a device

```sh
# On a member which may manage members, with its client stopped
our-clipboard client stop
our-clipboard group remove DEVICE
our-clipboard client run --group ...
```

`DEVICE` is the full fingerprint from `group show`, or a label if only one member has it. If this computer has
changed the list but cannot go on to its own version, the members of that version count as well, which
`group show` does not list. The fingerprint always works. The command shows the exact member list which
results and who is new, and asks. It takes out nobody else. It needs no connection and nobody else's approval.
So it also works for a computer which is lost or switched off.

- **From this moment this computer has no connection to the removed device.** It sends it no text, applies
  none from it, and passes on neither its texts nor its receipts.
- **The other members do the same as soon as they have heard of it**, which happens when they next connect to
  a member which knows it. Until then they trust the removed device. A running client ends its
  links to it at once, also while a long text is on its way.
- **A member which does not know this computer yet hears of none of its removals**, also if the removed device has let
  this one in through another device. It refuses this one, and goes on trusting the removed one. The command warns if the
  removed device has let this one in itself. If this computer has met the others since then, answer yes. Otherwise answer
  no, and let the old one meet the others first. Only if it cannot:
  1. Remove it on one of them **instead of here**. Two removals of the same device split the group.
  2. Look at `group show` there. If it lists this computer, all is well once the members have met.
  3. If not, this computer still trusts the removed device and stays cut off. Stop its client, use
     [`group leave`](#leaving-a-group) on it, and pair it again with that member.
- **What was sent before cannot be recalled.** That includes a text which was already handed to a connection, and
  everything the device has stored: its key, the member list and its history.
- **A removed device which was away learns it when it comes back**, from any running member, within a minute or
  two. If several were removed, the members look for one after another, which takes longer. Its client then says
  `membership_refused` and why. The member shows it only the change which removes it and the one before, with the
  lists of that moment, and nothing about later changes or the session. If the device had missed even more
  changes, it cannot check the way there; it then says so at each start, and its own list stays as it is.
  A group of which only one device is left has no client which could tell it.
- If the device was paired again and the member had not heard of that, it is the member which learns it.
- The device returns only by a new pairing, apart from [one gap](#a-removal-which-does-not-count-yet). Any member
  which is still trusted and may add devices can do that. **So look through `group show` after removing a lost or
  hostile device, and also remove every other device of the same owner.** Otherwise that one can bring it back.
- If two members change the list without knowing of each other's change, the group splits, as when two members
  [add devices](#what-joining-means). A removal still counts on both sides. That also happens if two members remove
  the same device before their computers have met. **So remove it on one computer**, and let the others meet that one.
- **A hostile device which may manage members can take out others wherever it is still trusted**, and so can the keys
  which it has let in. Another member can also pass on such a removal without knowing of it. So remove such a device
  soon, and let every other computer meet the one on which you did it.
- No device can remove itself: it [leaves](#leaving-a-group). One which may not manage members can remove nobody.
- **No member can prevent its removal by changing the list as well.** If more than one change of the same list is
  known, nobody chooses between them, and this device stays at that list. The removal counts nevertheless,
  here and on every member which hears of it, unless that one
  [refuses the message](#who-trusts-whom-after-a-split). `group remove` then says that the list still names the device, and
  `group show` who has signed the other changes. If that was another device of the same owner, remove that
  one as well, **on this same computer**: then the list goes on. If the changes are by members which you trust, the
  group has split.
- **Others can have changed the own version of the list since.** A key which the removed device has let in there could
  take out this computer or other members as soon as this one goes on. So the command first tries what the removal
  would come to. If somebody else would be lost, it starts from an earlier version, and leaves the later changes
  behind. It does the same if the removed device was trusted here and would leave a device which it has let in. A member
  which had already followed those changes is then on the other side of a split, which only a new group ends.
- **A device which others have let in only in the own version of the list is not trusted here yet.** The command marks
  it as `NEW` when it would come in. It can be taken out only there, and a device which it has let in stays in that
  version. The command says so at the `NEW` line of that one: remove it as well. If a device cannot be removed there
  without losing somebody, the command names the member which has let it in. If you do not trust that one either,
  remove it: then both are left behind.
- **If another member has removed the second one**, the list does not go on, since two changes by members
  follow it now. Both devices are out, the others still share text, and further devices can be removed.
- **Once a device knows of two versions of the list, it can add nobody**, also after a removal has settled which
  one it follows. If the group needs another device after that, or a removed one again, it has to be a new
  group: each member uses [`group leave`](#leaving-a-group), and then one of them creates it.

## Leaving a group

```sh
our-clipboard client stop
# Without --relay it only leaves, also offline
our-clipboard group leave --relay wss://HOST/our-clipboard/v1
# Later, as long as a member has not said that it knows
our-clipboard group notify --relay wss://HOST/our-clipboard/v1
```

The command shows who stays, and asks. **From the answer on, this device is no member any more**, whether
the others know it or not. It needs no right and nobody else's approval. An interrupted leave is finished by
the next command or client which looks at the group. The device can then found a group or join one, with
the same identity. It can also come back to this one, by a new pairing.

- **The others hear it from a notice**, which only the leaving device can sign. It is for this
  membership alone: if the device joins again, the old notice has no effect on that.
- `--relay` looks for all other members whose clients are running, until each has said that it knows, for up to
  two minutes. The command then names who was told and who was not. A member which knows ends its
  links to this device, and tells the others when it is connected to them.
- `group notify` looks for those which are left. It ends with an error (exit code 2) until the last one has said
  that it knows, and with success from then on. A member which has heard it from another one says so as
  well, when it next looks for this device. If the members meet each other, nothing depends on this command.
- **A member which has removed this device already need not be told.** The command says so when it meets that
  member, and does not look for it again. The others stay on the list, since they may not know of the
  removal yet. So does a member which has only removed the device from another version of the list, and does not know
  that it was paired again: it could still trust the new pairing later.
- Two devices which leave at the same time cannot tell each other anything, and neither counts as told. A member
  which has left the group, or is never switched on again, never says that it knows, so `group notify` goes
  on ending with an error. Nothing more is needed for a member which has left.
- If the relay refuses the access token or its certificate is not trusted, the command ends at once and says
  so. If the relay cannot be reached, it says that after the two minutes.
- **The member list stays as it is until somebody changes it.** The next `pair` or `group remove`
  takes the device out as well, with its notice. Until then `group show` names it as having left.
- **Use `group remove` on a member if the computer was lost or is given away**, also if it has left. The notice names
  the last member list which the device knew. If it had changed the list shortly before and the members do not know
  that change, they cannot tell which of its changes came before it left. What its key signs can then still count,
  until the device is out of the list. `group show` says so only then.
- **Such a notice can also split the group.** If only some members know the last change which the device had made,
  and its notice names an older one, the members which hear the notice first do not accept that change. They
  share nothing with those which already follow it, also after the device is removed. Only a new group ends that.
- Until they are told, the others list this device and look for it. They can also use `group remove`. A
  device which nobody was told about can join the same group again only after that.
- If the last member leaves which may manage members, nobody can add or remove devices any more. The
  last one is warned of it.
- A member with an [older version](CLIENT.md#versions-in-a-group) cannot be told, and members which know it share
  nothing with that one until the device is taken out of the list. It accepts that change as any other.
- A device which was removed uses `group leave` to delete its old member list, before it is paired again.

| Stays on this computer | What for |
| --- | --- |
| Its identity, peer approvals and their counters | They do not belong to the group |
| The directory of the group in `state/` | Counters without any text or name. A later copy in the same group must not count as an old one |
| `membership/farewell` | The notice and the keys of the members which have not said that they know, until there are none or the device leaves another group. The question of `group leave` warns of that |
| `membership/membership.lock` and the pairing counts | As without a group |

The member list and its history are deleted. Texts were never on disk.

## If a group cannot go on

Every command says so in two cases, and changes nothing. The data is not damaged. `group leave` does not work with
such a list either.

- **An earlier version has removed a device without room to keep the removal.** It could do that if it knew too many
  versions of the list. This version keeps every removal which is in force. It cannot go on without that one: the
  device would be trusted again.
- **An earlier version accepted a change which is not allowed any more.** An update can add a rule for changes of the
  list: no device is added after 928 changes, a join carries no leave notice, and a removal at most one. Normal use
  never broke these rules, but a member with a modified program could. The change cannot be left out either: a device
  which was removed after it could be trusted again.

The group shares nothing any more on this computer, and it needs a new one:

1. Stop the client. Delete two things in the [profile directory](CLIENT.md): the directory
   `membership` and the file `membership.state`. **Keep everything else**, above all the identity.
2. Do the same on the other computers of the group. None of them is told. One which still runs an earlier
   version goes on trusting the others.
3. Create a new group, and pair the devices again, without one which was removed.

## If a join is interrupted

The computer with the group decides: the new device is a member from the moment that computer
has stored the change. The new device stores its approval before it signs, and keeps the join
**pending** until it has the finished change.

| Interrupted | Computer with the group | New device | What to do |
| --- | --- | --- | --- |
| Before the new device's `yes` | Unchanged | No group | Pair again |
| After it, before the other `yes` was stored | Unchanged | Pending | Pair the same two again: the pending join is discarded. Then pair with a new code |
| After it was stored | New member list | Pending | Pair the same two again: the join is finished, without a code |
| At the very end | New member list | Same list | Nothing |

`group show` on the new device says `Join: PENDING` and that it is not a member. While a join is
pending, the device pairs with no other one. It accepts only the exact list you approved, from the
device whose key was confirmed with the code or by an approval, together with later changes by members. If one of the
two says that it did **not** see a confirmation, look at `group show` on the other one.

`group cancel-join` forgets a pending join. Prefer pairing the two again: if the other computer had
stored the join, its list keeps naming this device. It
does not take this one again, and the place in the group stays occupied, until a member
[removes it](#removing-a-device).

## Who trusts whom after a split

A device keeps to its own side of a split, but a removal on the other side can still take away its trust.
It stores each removal together with whether it has applied it, because the order cannot be told later. The table is about
devices of the list which this device follows, and [the next section](#a-removal-which-does-not-count-yet) about all others:

| This device learns | The removed device |
| --- | --- |
| of the removal, and later that the one who signed it was removed | stays out, also if that one is paired again |
| of both in one step | is out |
| of both in one step, from a member which had heard of the removal too late | stays a member here as well |
| of the removal after it knew that the one who signed it was removed | stays a member here |
| of the removal after the removed device was removed here as well and paired again | stays a member; the removal meant its earlier membership |
| of the removal after the removed device has let itself in again, with another key of its own | is out |
| of the removal only after the one who signed it was removed and paired again | stays a member here; the removal was signed in a membership which had ended |

- **Nobody can use up the room for a removal.** Any member which may manage members can sign as many
  versions of the list as it likes. A computer keeps up to 64 such changes for each member, and beside
  them the removals which that member has made, with all changes on which they build. Changes by a
  device which is not in the followed list count for the member which has let it in. What does not fit
  is dropped, as if it had never been shown. It takes nothing from the other members of that list. For each
  device of that list which is out, one removal stays in any case, and a second one if the first one builds on a change by
  that device. If a computer sees that somebody could come back all the same because a removal finds no room any more, it
  refuses the whole message and stores nothing of it (`membership_conflict`). It does not see
  [one rare case](#a-removal-which-does-not-count-yet). Only a modified program can make a list of more than five devices.
  Then a removal which another member has made very many changes away from the common list (over 850 with
  6 devices, over 160 with 32) is not accepted. The same removal made on this computer always is. All changes
  which are kept take at most 176 MiB.
- **A refused message can hold the removal of the very member which has filled the rooms.** This computer then goes on trusting
  that member, and the message comes again at each meeting. Look at `group show` on the other computer, the one whose
  message is refused, and remove there whoever is named under `STOPPED here`. **Do not repeat the removal on this computer**:
  it works here, but then the group has split.
  The word of a device which has left can be the reason for a refused message as well: it names the last change of that
  device, and there is no room left for that one. Then too it helps to remove, on the other computer, the member which has
  filled the rooms.
- **A member with a modified program can still split the group with removals.** If it signs those of several devices, with
  more than 1,024 changes altogether, not all of them fit. A computer keeps those which it has accepted, and refuses the
  others, with all other new removals signed by the same device for which there is no room. Computers which have heard of
  them in another order then trust different devices, and share nothing with each other (`membership_conflict`).
- **While the removal is on another branch, a new pairing needs an independent approver**: a member
  which does not owe its membership, directly or through other pairings, to the membership that was
  removed. A removal in the device's own history acts only through that list. But if another member has removed
  the same device as well, on another version, that second removal still needs an independent approver. If the
  founder was removed twice, there is none, since every member owes its membership to it: only a new group
  brings that device back.
- **A change by a removed device is not followed** where its removal is known. It is kept as another version
  and reported as a conflict, because nobody can tell whether it was made before the removal. If another
  way on is left, the device takes that one. An honest change which the removed device had made just
  before stays behind in the same way, with everything that builds on it: whoever had followed it before
  hearing of the removal is on the other side of a split then.
- **A device which the removed one had added in time stays a member**, also if it is only another key of the
  same owner. It cannot override the removal while that is on another branch, but it is a member like any other: once the
  removal is in the list, it can pair the removed one again if it has the right to add devices. **Whoever removes
  a lost or hostile device has to look through `group show` and also remove every other device of the same
  owner. Otherwise that one can bring it back.**
- **Two devices with the same member list can therefore trust different devices**, if one had heard of a
  removal in time and the other one had not. Nobody can tell afterwards which of the two is right. They
  then share nothing with each other (`membership_conflict`), because the one would pass on the text of the
  other to the device in question. Each goes on with the members which agree with it.
- A member list which was stored by an earlier version of this application is converted when it is first
  opened. The removals which are in force at that moment stay so. The earlier version then
  refuses to open it. There is one
  exception: see [If a group cannot go on](#if-a-group-cannot-go-on).

### A removal which does not count yet

A computer which knows two ways on from its list stays before them. If it then hears of the removal of a device which
is only in another version of the list, it keeps that removal, but the removal does not count yet. **It can lose its effect**
before the computer goes on to that version:

- if a member with a modified program has signed more than about 60 changes, because the removal may then be dropped,
- or if the device which has signed the removal is removed itself in the version which counts first.

The computer can then trust the removed device again when it goes on, and give it text. All known ways to bring this
about need a modified program with a key which was a member with the right to change the list. A removal in the list which
a computer follows is not affected. Nor is one of a device which that list names, with one exception.

**The exception is a removal which ends only a later membership of such a device**, one which the followed list has not
reached: the device was removed, paired again, and removed again. If the computer knows the first removal as well, the
device is out for that reason, and the second one can be dropped for lack of room without being noticed. When
the computer goes on to the new pairing, it trusts the device until it next meets a member which knows the second removal.
The only known way needs a list of six devices, made with a modified program, two keys of the thief, and a new
pairing of the device before it was lost.

**A device which has left the followed list can come back in a similar way.** The list says that it is out, but a removal
by another member on another branch can then be dropped for lack of room. That one would also have ruled out a new
pairing by a key which the device had let in. So remove every other device of the same owner as well.

**The notice of a device which has left can be lost like such a removal**, if only another version of the list names
that device, and the member which has let it in there has signed more than about 60 other changes. When the computer
goes on to that version, **it trusts the device**, until it meets a member which still knows the notice. If that member
has signed over 1,000 removals instead, the computer can forget the last change which the notice names. The device then
stays out, but what its key signs can count, also a new device which it lets in, until the device is out of the list.
Both need a modified program. So use `group remove` for such a device on a computer whose list names it, also if
`group show` says that it has left.

**Let all computers meet soon after a removal, and then look at `group show` on each of them.** Where the device is still
trusted, remove it again. If the computers do not agree any more after that, only a new group helps.

## Limits

| Step | Limit |
| --- | --- |
| Meeting through the relay | 110 s; then start again with a new number |
| Answer to the first message | 10 s |
| Both users accept the other device | 60 s |
| Code | 120 s from the moment it is shown, and 3 tries |
| Every other answer between the devices | 10 s |
| Connection up to the right code | 220 s |
| Sending the group's history | 60 s |
| Both users approve the member list | 5 min |

- The third wrong code ends the session and the code.
- A session which ends without success after at least one wrong or unanswered try has
  failed, also when it was cancelled. The next one can start after 60 s.
- After three failed sessions with the same device, that device has to wait 60 minutes.
- Refusing, cancelling or losing the connection before any code was tried costs nothing.
- Success, or 24 hours without a failure, clears the count.

Both computers keep these counts on disk, so a restart does not reset them. An attempt
is stored before the computer reveals whether the code was right.

## What is checked

The computers exchange no code. They run CPace, a password-authenticated key exchange,
inside a TLS 1.3 connection between their device keys. Each proves to the other that it
used the same code **and** saw the same device keys in the same roles, protocol
version, request, TLS connection and group change. A code confirmed for one change is worthless
for any other: another group, member list, set of rights, device or label. Someone between the
computers, including the relay, has different values on each side, so passing on the right code
does not help them. They can guess at most three codes per session against each computer, and can
always block or delay pairing.

If you read both the number and the code to an attacker, the attacker can take part as
the other device. Compare the fingerprints to exclude this.

The member list is a chain of signed changes. Each names its predecessor and carries the full
list. A join is signed by both devices, over the exact list and the values of this pairing. Each
computer computes that list itself and refuses any other, and checks the whole chain on every start.
