# Foreground client

`client run` keeps one approved pair, or experimentally the devices of a
[group](#group-session-experimental), connected until you interrupt it. It uses
the same session, age, quiet-period, Idle/Pause and receipt rules as the relay
pilot, with [approved-pair](OUTBOUND-PILOT.md#approved-pair-sessions-without-offers)
authentication: no offers, room, side or duration. It only connects out and
never listens on the network; it has a [local control endpoint](#status-and-control)
for its own user: a Unix socket on Linux and macOS, a named pipe on Windows. It is experimental and runs on Linux (X11, or [Wayland](WAYLAND-PILOT.md)
with data-control or on GNOME with this project's Shell extension), macOS and, with the limits of [Windows](#windows), Windows.

## Prepare

On both computers, once:

1. `our-clipboard identity init --profile workstation`
2. Approve the other computer's key, as described in
   [local peer approvals](PEER-TRUST.md).

## Run

Set `OUR_CLIPBOARD_RELAY_TOKEN` through your secret channel, or
[save the relay once](#saved-relay-and-consent). The token is never accepted as
an argument. Then use a [launch file](PILOT-CONFIG.md) with `"approved_pair": true`:

```json
{
  "version": 1,
  "relay": "wss://relay.example/our-clipboard/v1",
  "approved_pair": true,
  "identity_profile": "workstation",
  "peer_name": "mac",
  "max_drift_ppm": 1000,
  "clock_granularity_ms": 1,
  "pause_file": "pause"
}
```

```sh
our-clipboard client run --config client.json --replace-clipboard
```

`--replace-clipboard` is required on every start unless
[remembered](#saved-relay-and-consent). A launch file with `seconds`
is refused; `reconnect` is implied. The same settings can be typed instead:
`client run --replace-clipboard --relay URL --identity-profile PROFILE
--peer-name NAME --max-drift-ppm N --clock-granularity-ms N`, with the pilot's
optional `--ttl-ms`, `--relay-ca`, `--idle-file`, `--pause-file`,
`--logind-idle`, `--macos-session-idle`, `--windows-session-idle` and
`--status-json`. `pilot preflight`, `pilot pause` and `pilot controls` work with
the same launch file.

## Windows

`client run` requires `--windows-session-idle` (launch file:
`"windows_session_idle": true`) and refuses to start without it, except as a [member without a
clipboard](#a-member-without-a-clipboard). See the
[session gate](WINDOWS-PILOT.md#session-gate): it has not been seen reacting to a
real lock, and the client has not run on desktop Windows. `client relay` and
`client consent` work; a token file has [its own rule](WINDOWS-PILOT.md#token-file).
A clipboard which another program holds open can still end the client.

## Saved relay and consent

Two separate, explicit commands, per identity profile. Neither is ever done by
`client run`, and either can be used without the other.

```sh
our-clipboard client relay set --profile workstation \
  --relay wss://relay.example/our-clipboard/v1 [--relay-ca CA.pem]
our-clipboard client relay show --profile workstation
our-clipboard client relay forget --profile workstation

our-clipboard client consent grant --profile workstation
our-clipboard client consent show --profile workstation
our-clipboard client consent revoke --profile workstation
```

`relay set` asks for the token without echo. It also reads it from standard
input when that is not a terminal (a pipe or any redirected descriptor), or from
`--token-file FILE`, which must be yours and closed to group and others (on
Windows see [token file](WINDOWS-PILOT.md#token-file)).
`consent grant` works only in a terminal and needs `yes` typed.

| What | Where | Removed by |
| --- | --- | --- |
| Relay token | System credential store (Secret Service, Keychain or Credential Manager), service `org.daropotter.our-clipboard`, account `relay-token-v1:PROFILE` | `relay forget` |
| Relay address and CA path | `relay.json` in the profile directory, mode 0600 | `relay forget` |
| Clipboard consent | `clipboard-consent` in the profile directory, mode 0600, signed by the device key | `consent revoke` |

The profile directory is beside `device.pub`: under `OUR_CLIPBOARD_CONFIG_DIR`,
or the platform's configuration directory. With these saved, `client run` needs
no token variable and no `--replace-clipboard`; a launch file may leave out
`relay`, and typed settings may leave out `--relay`.

What you give wins: `--relay` or the file's `relay`, `--relay-ca`,
`--replace-clipboard` and `OUR_CLIPBOARD_RELAY_TOKEN` override what is saved.
The stored token is bound to the saved address and the device key and is not
sent to any other address. The saved CA applies to the saved address only.

Failures stop the command with exit code 2; nothing falls back to a file:

- The credential store is missing or locked, or the build lacks `os-keyring`.
  A desktop may first ask you to unlock it. `relay forget` then removes nothing.
- The stored token is for another address or identity, or is invalid: run
  `relay set` again.
- The consent record is altered or belongs to another profile or device key.
  Copying it elsewhere grants nothing.

A token which the relay refuses shows as `relay_access_denied` with the usual
slow retry and a hint to run `relay set` again. A running client keeps the token
and consent it started with: restart it after `relay set`, and stop it to apply
`revoke` or `forget`.

## Group session (experimental)

Instead of an approved pair, `client run` can connect the two to five devices of a
[group](PAIRING.md). No peer approval is needed or read. Pair the computers
first, then replace `"approved_pair"` and `"peer_name"` in the launch file with
`"group": true` on each, or type `--group` instead of `--peer-name NAME`:

```sh
our-clipboard client run --group --replace-clipboard \
  --relay wss://relay.example/our-clipboard/v1 --identity-profile workstation \
  --max-drift-ppm 1000 --clock-granularity-ms 1
```

- Each device keeps one connection to each other member, in a relay room of that
  pair and group. Text goes directly from the device where it was copied to every
  connected member. A member which has no connection to that device can get it
  [through another one](#copies-through-another-member).
- Only the key of a current member can connect. The stored member list is read
  again for every connection.
- On each connection the two devices compare their membership first. The one
  which is behind receives the missing signed changes, checks them and stores
  them. Only then can any text pass.
- If a running session gets a newer membership this way, it continues. A buffered
  event and an unconfirmed copy are dropped; copy the text again. All connections
  are made again, so the other members learn of it too. A device added by one
  member connects to all of them without a question; a removed one loses its
  connections. Once the newer membership is stored, no text is applied or sent under
  the old one, even while those connections are still being closed.
- **A removal on another side of a [split](PAIRING.md#who-trusts-whom-after-a-split) is passed on too**,
  although the member list stays the same. A member which hears of it ends its links to the removed
  device, keeps its session and its own copies, and makes the other connections again to pass it on.
  This needs [`our-clipboard-group/3`](#versions-in-a-group) on both ends of a connection.
- If the two memberships exclude each other, or one device is not a member, no
  text passes between these two. The status is `membership_conflict` or
  `membership_refused`, and the client says why. There is no command to resolve a
  conflict yet.
- A member is trusted. One which runs modified software can still disturb the group:
  it can add more devices than are supported, after which every session refuses to
  run. There is no command to undo that yet. What it can do with the logical clock is
  [limited](#the-logical-clock-and-the-date).
- Over its whole life a group has room for the clock state of 64 devices. A later one
  is refused by this device while the others go on.
- An absent, refused or faulty member does not stop the others. It is retried on its
  own, with the delays below. [Records of single links](PILOT-STATUS.md#links-of-a-group)
  show which connections work.
- Each member confirms a copy for itself. One which connects while the copy is still
  valid gets it too, if this run has met its session before.
- A member also says when it holds a copy back while Idle, skips it or fails to apply it. After
  that the text is sent to it again only if this can help. The
  [status](PILOT-STATUS.md#what-became-of-a-copy) counts the answers. See also
  [older versions](#versions-in-a-group).
- If several members copy at the same time, all of them end with the same text: the
  one which is latest in the common order.
- If two members cannot reach each other and no third one can pass on their copies, neither knows how
  far the order has moved through the other's copies. A copy of one can then lose on a third device against an
  older copy of the other. The third device notices this and from then on
  [tells the member the order](#how-a-member-learns-the-order), at most once a second and
  over the connection which it has. Copies made after that win.
- One group session at a time can use a profile, and no approved-pair or
  signed-offer session beside it. `group` and `pair` report the membership as in
  use while it runs.
- If this device had an [approved pair](PEER-TRUST.md) with a member before, the
  group's logical clock continues from the pair's, so new copies never count as older
  than the pair's last ones. The approval and the pair's own counters are only
  read. If those counters are lost or damaged, the group session does not start:
  repair or [reset](PEER-TRUST.md#admission-state-of-a-named-peer) them first.
- A group has no TTL of its own. The limit is 30 seconds, and `--ttl-ms` makes it
  shorter on this device.
- Five devices use 20 relay connections in 10 rooms; a [relay](RELAY-HOSTING.md) has 32
  connections. Each running member uses one more, about two thirds of the time, while it looks for a
  [removed device](PAIRING.md#removing-a-device) which was not told yet, or for one which has
  [left](PAIRING.md#leaving-a-group) and may not know that this member has heard of it: the last eight of
  each, in turn. `pilot` and `pilot preflight` do not support groups.

### Versions in a group

Two members use the newest version of the group protocol which both of them know. Each connection
has its own, so older and newer versions can be mixed, and the devices can be updated one by one.

| This connection | What passes |
| --- | --- |
| Both ends know `our-clipboard-group/2` | A receipt says applied, buffered, skipped or failed. A buffered or finally skipped text is not sent again. [Long copies](#long-copies) pass in pieces if both ends also know that, which they tell each other. |
| Both ends know `our-clipboard-group/3` | The same. Each connection also begins with the removals from other sides of a split which are in force on the two devices, and with the notices of members which have left. |
| One end knows only `our-clipboard-group/1` | Exactly what it was before: only applied text is confirmed, and an unconfirmed one is sent again every half second until its TTL ends. An older member which is Idle counts as `unconfirmed`. |

A member which does not know `our-clipboard-group/3` cannot be told of a removal from another side of a
split, or that a member has left. It would go on passing text to the removed device. So a device which knows of such a thing
shares nothing with it, and says `membership_conflict`, until the older member is updated or the device is
removed from the list which both have.
It cannot say either that it knows of such a removal itself. While it stands at the same member list, this
device goes on passing its text to the device which only the older member counts as removed, as
earlier versions do among themselves. Update all members, or remove the device from the common list.

The names of the versions are part of the TLS handshake, which the device keys sign. A relay can
read them, but if it changes them, there is no connection. An approved pair and the upgrade of a
pair to a group are unchanged.

### Copies through another member

Each member keeps the one text of another member which is the latest one there, exactly as its source
has signed it, and offers it to the members which it is connected to. An offer says which copy it is and
how long, and nothing of the text. Only who needs the text asks for it, and one member at a time. So a
copy also reaches

- two members which have lost their connection to each other, through a third one or a chain of them,
- a member which returns after the source has left.

Whoever receives it checks the signature of the source, the membership, the order and the age, as for
every other copy. **Nobody else can say how old a text is**: that is judged only by signed clock replies
which the source itself has given to the receiver. So a copy comes this way only if

- receiver and source were connected within the last five minutes, both in their present run and with
  the present membership. A member which has never met the source gets nothing of it through others;
- the connection of both with each other, and each connection on the way, is `our-clipboard-group/2`;
- the TTL is long enough. Once the connection to the source is gone, the receiver allows for a
  computer which was suspended meanwhile, and is certain of the age only from two to three seconds after
  the copy was made until two to three seconds before its TTL ends. With `--ttl-ms` below about 6000
  nothing passes this way. The same holds for what was copied in the first three seconds
  after the quiet period of the receiver. A member in between which has such a copy already keeps it, tells
  nobody about it, and passes it on if the connection to the source is back in time;
- if it has more than 65,314 bytes: the members on the way know [pieces](#long-copies), and there is enough
  time, since each of them has to have all of it before it passes on any of it.

While the source is connected as well, it has a second to send the copy itself before somebody else is
asked. A member which was asked and does not send the text within three seconds is not waited for
any longer if another one offers it. Of copies above 4096 bytes which fit in one message, one is passed on over a connection and the next one
only after a clock reply, five seconds later at most, so that they never cost the connection.

**A member in between can be Idle**, for example because its screen is locked, also since its client was
started. It neither opens nor reads nor writes its clipboard for that, and starts no copy of its own. It
checks a copy, keeps it in memory for its own clipboard as before, and passes it on until its TTL ends, with the
answers of others. The source is told `buffered` by that member, and `applied` by whoever has applied
the copy. Pause, the end of the client and a computer which sleeps stop that. If you copy something on such a
member and lock it within 0.3 seconds, your copy never leaves, and that member does not pass on the one before it
any more. Builds from before this rule stop passing on copies while they are Idle.

The answers of the receiver come back in the same way: to the source itself if it is connected, and
otherwise to every connected member, each of which passes them on. They are signed by the receiver, so
nobody can say for somebody else that a text was applied; whoever is in between can only keep them back.
A member remembers the last four answers of each other member to each source, for two TTLs. They contain
no text. Of one member about the copies of one other one it passes on 16 at once and then 4 each second, and
as many again of those which come through others;
what is beyond that is dropped, and the copy can stay `unconfirmed`. Members and sources take turns on a
connection. So nobody can keep back, by sending many, what a member brings itself. An answer which comes
through another member can still be lost if somebody sends many older ones of the same member just before.

The text is held in memory only, at most one for the whole device in addition to the others. That copy is
overwritten when its TTL ends, something newer is copied, or the membership changes. One which was
already handed to a connection is overwritten when it was sent, or when that connection ends. As for
every other copy, that is not so for what the decoder, the encryption or the clipboard of the system
have used: that memory is only released. What is passed on counts for the
[limits](#limits-for-each-member) of its source, and not for whoever passes it on.

What a malicious member can do in between is to keep a copy back, or to delay it where others have it as
well: by three seconds. A [long one](#long-copies) which comes through an honest member takes at most about twice as
long and three seconds more if one other member sends something wrong instead, and three times as long and six
seconds more with two such members. It cannot change it, make it younger, or send it twice. A malicious
source can sign two different texts as the same copy and send them to different members. Each of
those keeps the one it got first, and nothing tells the user. They are the same again with the next copy which
anybody makes, however long that takes. No connection between others is closed for it.

### A member without a clipboard

A computer which is always on, like a small server, can pass on copies without taking part in them:

```sh
our-clipboard client run --group --no-clipboard \
  --relay wss://relay.example/our-clipboard/v1 --identity-profile workstation \
  --max-drift-ppm 1000 --clock-granularity-ms 1
```

In a launch file that is `"no_clipboard": true` beside `"group": true`; `client run --config FILE --no-clipboard`
does the same for one run. It works like a [member in between](#copies-through-another-member) which is Idle for
its whole life:

- **It never opens the clipboard**, not even to look for changes, and it never sends anything which is copied
  there. It needs no display and no desktop session. So `--replace-clipboard` is not needed, and refused.
- It is a full member all the same: pair it like every other one. It **can read each text which it passes on**, and
  holds the latest one in memory until its TTL ends. The device key is in the system credential store (which has to
  be there and unlocked, on Linux a Secret Service), or in the explicit key file of a profile bound with
  `identity init --key-file`. Without a desktop you have to provide one of those.
- It tells each source `skipped`, because there is no clipboard. That is final: the source does not send the text
  to it again, and does not wait for it either. It never counts as `applied`. An
  [older version](#versions-in-a-group) of a source hears nothing, and sends the text every half second until its
  TTL ends.
- Its state is `ready` as soon as one connection is. It has no Idle: the screen lock and the session gates only keep a
  client away from the clipboard, and here there is none. `--idle-file`, `--logind-idle`,
  `--macos-session-idle`, `--windows-session-idle` and `--experimental-wayland` are refused with it, and on
  [Windows](#windows) this is the only way to run a client without the gate. Pause works as ever.
- An approved pair has nobody to pass anything on to, so `--no-clipboard` is only for groups.
- What was said about copies through others still holds: two members which cannot reach each other must have been
  connected with each other within the last five minutes. This member cannot replace that.

A member which runs with it on Windows or macOS was tested only by the tests of the session, with
connections in memory and over a loopback relay. On Linux CI also runs the client without a display.

### Long copies

A copy of more than 65,314 bytes passes in pieces of at most 64 KiB if both ends of the connection are of a
build which knows them, whether it comes from its source or from another member. The source also only
offers it then, and sends it to who asks. Everything else on the connection, like clock replies and
answers, goes between the pieces, so that a copy of 10 MB does not cost the connection. An older member
still gets each copy of the source in one message, and nothing long through others.

- **Only as much is on its way as arrives soon.** The receiver gives room for more, and measures how long
  that takes. So there is as much on its way as the connection holds and a fifth of a second more, between 4
  KiB and 4 MB, and a clock reply behind it usually comes in time. If one does not, no piece is sent until the
  next one has. That can happen at the start on a connection with less than about 1.2 Mbit/s, where the first 128
  KiB take that long, and with a round trip of more than half a second. A connection is used almost completely,
  but with such a round trip it takes some seconds until that is so. If something else uses the connection or
  its round trip becomes longer, that slows a copy down but does not stop it. If the connection itself becomes
  much slower, what is already on its way takes accordingly longer once.
- **Nothing counts before all of it is here.** Then the receiver checks that it is what was offered, and the
  signature, membership, order and age as for every copy. If it is not what was offered, the connection
  to who has sent the last piece is closed.
- **One member at a time sends it**, the source first. If the source stops for three seconds, is too slow to be in
  time or its connection is lost, another one which has the copy goes on where it has stopped. While there is nobody
  else, the receiver goes on waiting.
- **They take turns of three seconds** if several of them have the copy, also with a source which had stopped: it is
  asked again as soon as each of the others had one turn. Nobody can tell before the end whether what one of them
  sends is right. Each compares a hash of what is there already with its own copy and goes on after the longest part
  which is the same, so it is answerable for the whole, and no member loses what has arrived from it because of
  another one. What is wrong in the end costs only its sender the connection. On slow connections with a round trip
  of about 600 ms and more, most of each turn passes until the connection is used well. Then a copy can take several
  times as long as the turns alone would explain, and can miss its TTL.
- **Nobody sends it more than twice** on one connection, however often it is asked for a part of it.
- **It stops at the next piece** when the copy expires, something newer is copied or the membership changes. What
  is there of a text which is not needed any more is overwritten in memory.
- **You can lock the screen after copying.** Once a long copy has been offered to somebody, which is about 0.3
  seconds after it was made, it still reaches the other members until its TTL ends, like a short one which was
  sent before. Nothing newer which is copied there leaves the device while it is Idle.
  [Pause](#status-and-control) and the end of the client stop everything at once. A receiver which becomes Idle
  goes on and keeps the text for later, and one in between goes on passing it on.
- **It has to come within the TTL**, which starts when the text is copied. With 30 seconds, 10 MB need about
  3 Mbit/s for each receiver, and twice as much if they go through another member. A source sends to all
  members at once, so its upload is divided among them. A copy which cannot come in time any more is not
  fetched. When it has expired, a source which has offered it to the receiver itself is told `skipped`. One which has lost
  its connection to the receiver before that hears nothing, and the copy stays `unconfirmed`.

A device holds at most one unfinished text for each connection. An offer is not signed by the source, so with
one for the whole device a single member could keep out the texts of all others: it would only have to
promise something newer and send it slowly. A member which offers something else gives up only its own.

What this can take in memory at worst, in a group of five and with 10 MB each: 40 MB for unfinished texts, 40
MB for parts whose member sends something else now, until who was told of them has answered, 40
MB for texts which wait for the [limits](#limits-for-each-member), 10 MB for a text buffered in Idle, 10 MB for
the one which is passed on, 10 MB for the latest own copy, and for a moment three more copies while a text is
checked. Usually there is one text on its way and one which is passed on. An older member can in addition
have two messages of 10 MB on its connection.

The relay sees neither offers nor text. It can notice that a connection carries about as many
bytes as another one did shortly before.

### How a member learns the order

Every connection starts with the logical clock of both devices, and every copy carries that of its
source. A member which cannot reach the source of the latest copies hears of neither. The device
which finds one of its copies too old for that reason, or a new connection already outdated, tells
it the clock as well. The connection stays open, however often another member raises the clock.

What it sends is a signed event of the ordinary format which claims to have been created when the
computer was started, with a TTL of one millisecond. Its text is only `-`. All versions which know
groups refuse such an event by its age, so it is never applied, and take over its clock, which has
always been the rule for a copy which comes too late. It states only the clock of the copy which
wins on that device, which is all that the next copy needs. An approved pair never sends it.

Builds from before this rule treat the event like any late copy. They can write a line about a
skipped event. A copy which they hold because it is too young to be judged is replaced by it, and
applied only when it is sent again. With `our-clipboard-group/2` they also answer it with a
receipt; after many of them such a build may no longer report that it lost a buffered copy, so
that this copy stays counted as `buffered`.

### Limits for each member

A device does only so much for the copies of one member, whatever that member sends:

| Copies of one member | Taken at once | After that |
| --- | --- | --- |
| all | 5 | 2 each second, or 4 in each TTL of this device if that is shorter than 2 seconds |
| of more than 1,000,000 bytes which go to the clipboard, in addition (groups only) | 2 | 1 every 15 seconds, or every half of this device's TTL if that is shorter. 1 every 5 seconds if the member has an [older version](#versions-in-a-group) |

The second limit does not hold for what a member in Idle keeps for later. But that one, and a member
[without a clipboard](#a-member-without-a-clipboard), passes on to others only as many of these as the table
says, counted apart; one which has to wait is offered to them when its turn comes.

What is beyond that is not refused. The newest copy of the member waits, at most one, and is
judged when the limit allows it: its age, its place in the order and the membership are checked
then, and waiting does not make its TTL longer. An older copy which it replaces is not applied; its
source is told `skipped`, as for every copy which came after another one.

- Whoever copies by hand does not notice this. A device sends a copy about 0.3 seconds after it was
  made and only if nothing newer was copied meanwhile. When a program goes on copying faster than the
  limit, the last copy arrives half a second late at most, and with a short TTL a quarter of it.
- The third large copy within 30 seconds can arrive up to 15 seconds late. If it comes in
  [pieces](#long-copies), it is not fetched before its turn, and stays `unconfirmed` until then. Otherwise its
  source is told `buffered` meanwhile and does not send it again. A member with an older version cannot be told, and
  sends all of it again and again for up to 5 seconds. On a slow connection that leaves no room for
  clock replies; if it lasts for 20 seconds, with the transfers before it, the connection is made again.
  If the source has a much shorter TTL than this device, its copies can expire here while they
  wait, so use the same TTL on all devices.
- If the connection ends while a copy waits, that copy is dropped. Its source sends it again on the next
  connection, unless it has become Idle.
- An approved pair has only the first limit. Its peer could not be told that a large text waits,
  and would send it twice a second.
- The limits are kept while the client runs. Connecting again or restarting the other device does not
  renew them.
- If a member goes on for more than ten seconds, the client writes
  [`incoming_copies_limited`](PILOT-STATUS.md#events).

A member which floods a device this way can still put a text on its clipboard as often as the table
says, and keep its own text ahead of what others copy. That ends with its removal.

### The logical clock and the date

Copies are ordered by a logical clock: a counter which goes up with every copy and which each
device raises to the highest value it hears from another one. So that nobody can push it out of
reach of the others, a device takes over no value above a ceiling which all of them compute alike
from the date:

```text
ceiling = (milliseconds since 1970 + 600,000) × 65,536
```

- The date only says whether a **counter** is plausible. The **age** of a text and its TTL are never
  judged from it, only from clocks which run since the computer was started and from signed clock
  replies. A wrong date makes no text live longer.
- The ceiling rises by 65,536 each millisecond, and the counter by one for each own or received
  copy, each of which is first written to disk. Clocks which were only heard of on a running
  connection are written five times at once and then twice a second at most, for all members together,
  and before the next copy made here. So the counter cannot keep up with the ceiling.
- Ordinary counters stay small. Even a computer whose date is back at 1970 allows 39 billion
  copies. **As long as no member raises the clock on purpose, a wrong date has no effect here.**
- A value up to ten minutes above the ceiling is not taken over yet, but the connection stays; the
  value is accepted when its time comes. Anything beyond is refused (`peer_rejected`), and
  [`peer_clock_beyond_date`](PILOT-STATUS.md#events) names the reason.
- A device whose own clock is found more than those ten minutes above its ceiling lowers it, makes
  all connections again, and learns from them how far the others are. Text copied before a
  connection is back is not sent on it
  (`own_clock_lowered`). Nothing has to be repaired by hand. A connection which
  was refused is tried again at least every five minutes.

Once a malicious member has raised the clock of a group to the ceiling, this is what a wrong date
does. "The others" have the right date:

| Date of this computer | Late | Early |
| --- | --- | --- |
| 1 minute | It takes over a raised clock up to one minute later. Until then text of the others waits, and is lost if its TTL ends first; text copied here can lose against an older one and is then not applied there. A new connection becomes ready only after that time, and text copied here before is not sent on it. | The same happens on the other computers in their connection with this one. |
| 1 day or 10 years | It refuses the others and says so. Once the date is right it accepts them. | It can be raised beyond what the others accept. They then refuse it and say so, and it shows `own_clock_far_ahead`. Once the date is right it lowers its clock and is accepted. |

A device refuses a clock which it is told on a running connection like one which a new connection
starts with: it closes the connection, and the next one is refused.

In each case only the connections of the computer with the wrong date are affected; the others go
on with each other.

A malicious member can raise the clocks to the ceiling, but no further, however often it tries. All
devices with the same time accept that, so one valid copy made to one device only no longer
separates it from another one. What remains: as long as such a member stays connected and keeps
raising one device to the very ceiling, text from that device reaches another one late by the
difference between their dates, and not at all if that is longer than the TTL; for that time text
of the other one can lose as well. A member which raises one device several times a second can
also keep its own text ahead of what others copy, and so on the clipboard of that device, within
its [limits](#limits-for-each-member). The
connections of the device stay, unless its disk is so slow that a single write takes a large part of
the second which a clock reply may take. All this ends with its removal. Computers which set their time over
the network differ by far less.

The same ceiling holds for an approved pair. There a value beyond it ends the session like other
invalid data; the client retries a connection which was refused for it.

Versions before this rule refuse a clock more than 2^32 ahead of their own, and accept steps up to
that. They work with this version as long as nobody raises the clock. After that they refuse a
device which was raised by more; no text passes between the two until the older one is updated.
Nothing which they send is refused here unless it is beyond the ceiling.

The protocol has not been reviewed by anyone outside the project.

## While it runs

- Start the two computers in any order, any time apart. A waiting client stays
  in the relay room for 110 seconds per attempt.
- A lost transport continues the same session; copies keep their original TTL. If a computer was suspended
  after the copy, the clock which counts through that may be wrong for a moment. How much was not
  measured; a text could then be applied that much after its TTL, by assumption at most a second.
- A restarted peer is accepted as a new session. Nothing copied before that is
  sent to it.
- [`client pause`](#status-and-control) ends the session and keeps the client running.
- Creating the Pause marker ends the client (exit code 0). Ctrl+C or a signal
  also ends it, without a final status record.
- Every start is a new session with a new quiet period. Nothing buffered is
  restored.
- On Linux, macOS and Windows one client at a time can use an identity profile. A second one is
  refused with exit code 2, also for another approved peer of the same profile.
- One client or named-peer pilot at a time can use a pair's
  [admission state](PEER-TRUST.md#admission-state-of-a-named-peer).

## Status and control

```sh
our-clipboard client status --profile workstation [--json]
our-clipboard client pause  --profile workstation [--json]
our-clipboard client resume --profile workstation [--json]
our-clipboard client stop   --profile workstation [--json]
```

`--profile` is the identity profile which the client runs with, `default` if left out.
This works on Linux, macOS and Windows.

**Pause ends the session.** All connections close and text which was not delivered or applied is
dropped. The client keeps running without a session: it neither connects nor touches the
clipboard. `resume` starts a new session, as a restart would, with a new quiet period. Nothing
which was copied before or during the pause, here or elsewhere, is sent or applied later.

- **Pause is not Idle.** Idle keeps the session, applies the newest text which is still
  valid afterwards and, in a group, goes on [passing on](#copies-through-another-member) what others copy.
- **The Pause marker is unchanged:** it ends the client itself, also a paused one. `client pause`
  neither creates nor removes a marker, and `resume` does not start a session while one exists.
- A pause is not remembered. A client which is started again is not paused.
- `resume` reads the saved consent, the credential store and the membership again. If the
  session cannot start, the client ends as after a failed start.
- While the client is paused, `group` and `pair` can use the profile.
- If the client was waiting for a peer when it was paused, the relay can turn it away for up to two
  minutes after `resume`, as after a [restart](#limits).
- `resume` without a pause and a second `pause` change nothing. A `stop` cannot be taken back.

The client accepts a command at once and the session follows, normally within a fraction of a
second. The commands wait up to 15 seconds for that: `pause` until no session is left, `resume`
until the client connects, `stop` until the client has ended. A client which is busy with
something else, for example while the credential store asks you to unlock it, takes longer. The
command then fails with exit code 2, but stays accepted.

The answer has the values of the [status records](PILOT-STATUS.md): the state of the client,
in a group the state of each link, and the delay which was announced for the next attempt.
`requested` is what was asked for last: `run`, `pause` or `stop`.
`"pending":true` means that it was accepted but is not done, so the state is still that of the
session before. `last_error` is the latest failure state of this run and stays after the client has recovered.
It never holds clipboard text or anything about it, names, keys, addresses or credentials.

### Reasons

`reasons` says why something does not work, with the names of the [events](PILOT-STATUS.md#events).
In a group each link has its own list. The list beside `state` is for the client as a whole, which
includes the connection of an approved pair. Without `--json` each reason is a sentence which says
what to do.

| Reason | Listed until |
| --- | --- |
| `clock_round_trip_too_long` | the connection is ready or lost |
| `ttl_too_short_for_link` | the connection is lost, also if it has become faster meanwhile |
| `peer_clock_beyond_date`, `own_clock_far_ahead` | a connection becomes ready |
| `own_clock_lowered` | a connection becomes ready |
| `clipboard_unavailable` ([GNOME](WAYLAND-PILOT.md#gnome) only) | the Shell extension answers again |

`pause` and `resume` clear all of them. Without a reason the field is left out.

```json
{"last_error":"backoff","requested":"run","running":true,"state":"ready","version":1}
{"running":false,"version":1}
```

| Exit code | Meaning |
| --- | --- |
| 0 | The client answered, or has done what was asked. `stop` then prints `"running":false` |
| 3 | No client runs with this profile |
| 2 | Anything else, with a message on stderr and nothing on stdout |

### Control endpoint

On Linux and macOS the client owns the Unix domain socket `control.sock` in the profile
directory. On Windows it owns a named pipe in the local pipe namespace, named after a SHA-256
digest of the canonical profile directory path. `control.lock` in the profile directory is held
while it runs. Each connection takes one request and gives one answer, both one line of JSON:

```json
{"version":1,"request":"status"}
{"version":1,"result":"ok","status":{"state":"ready","requested":"run"}}
{"version":1,"result":"refused","reason":"unknown_request"}
```

The requests are `status`, `pause`, `resume` and `stop`. The answer to a command only says that
it was accepted; `status` tells when it is done. The other reasons are `invalid_request`,
`unsupported_version` and `stopping`. A request has at most 256
bytes with its newline, an answer 4096. Connections are served one after another, and each has
500 ms in all, so a silent or slow caller is cut off. The session runs on another thread and
never waits for a caller.

What it protects against:

- **Other local users:** on Unix the directory (0700) and the socket (0600) belong to you, and
  the client asks the kernel who connected. On Windows the pipe has a protected descriptor that
  allows only you, rejects remote clients, and both ends check the other process runs as you.
  Another user, root or administrator included where the platform allows it, gets no answer.
- **Your own programs are trusted.** Malware running as you can already read the clipboard.
- **Stale endpoint:** a Unix socket left by a killed client is replaced only under the lock, if it
  is yours and nobody serves it. A Windows named pipe disappears with the process; a pipe which
  somebody else created stops the client from starting and is never taken over.
- **Symlinks:** on Unix a link, or anything else which is not your socket, is refused at that path
  and neither followed nor removed. So is a linked profile directory, or one open to others. On
  Windows the profile directory must be a real private directory of yours, not a reparse point.
- **Imitation:** the command checks that you own the other end before it sends anything. On
  Windows it opens the pipe with identification-level impersonation protection and checks the
  server process token.

If the lock is held but the endpoint cannot be reached, for example because the client is
suspended or the Unix socket was deleted, the command fails with exit code 2 instead of saying
that no client runs. On Windows a caller waits up to five seconds while the single pipe instance
serves another caller.

A Unix socket path can have only about 100 bytes. With a longer one the client prints `CONTROL:`
and runs without a socket. Windows named pipes have no such path limit.

## Start at login

```sh
our-clipboard client autostart enable --config client.json
our-clipboard client autostart status  [--profile workstation]
our-clipboard client autostart disable [--profile workstation]
```

`enable` lets the system start `client run --config FILE` whenever you log in. It is for your user only,
needs no administrator, starts nothing at once, and prints exactly what it writes and where. There is one
entry for each identity profile; running it again replaces that. It works on Linux with systemd, on macOS and on Windows.

Nobody can type or confirm anything at login. So `enable` first checks what the client would need, and
refuses with the reason before it writes anything:

- the relay address and token are [saved](#saved-relay-and-consent) (`client relay set`). A token in
  `OUR_CLIPBOARD_RELAY_TOKEN` does not count;
- the consent is remembered (`client consent grant`), and valid for this device;
- the launch file has the session gate of the system, `"logind_idle": true` on Linux and
  `"macos_session_idle": true` on macOS, so that the client is Idle while the screen is locked. `client run` itself does
  not ask for that there. On Windows it is `"windows_session_idle": true`, as always;
- the peer is approved, or the profile is in a group with another device. A client or a pairing which uses the group
  has to end first;
- the clipboard of this session can be used;
- the program and the launch file are not in a temporary directory. A program in a build directory of Cargo
  only gives a warning;
- `OUR_CLIPBOARD_CONFIG_DIR` is not set, because it would not be at login.

A [member without a clipboard](#a-member-without-a-clipboard) needs neither consent nor gate; its launch file
has to say `"no_clipboard": true`.

The paths are written as they are now. If the program or the launch file moves, the client does not start any more:
`status` says so, and `enable` from the new place repairs it. Everything else is read at each start, so changes of
the launch file, `relay set`, `consent revoke` and so on need no new `enable`. Only after a change of `identity_profile` or
`no_clipboard` run `enable` again, because they decide what is started and when; for another profile `disable` the old one
first. A launch file which has lost the session gate is refused at the next start. `status` checks the launch file and the
consent record, but does not open the credential store.

`disable` removes what `enable` has written, and leaves a running client alone; `client stop` ends that. Neither
replaces or removes a file which this program did not write, or which was changed since: they name it and fail.

The client reads the relay token from the system credential store, also when the identity is in a
[key file](PEER-TRUST.md). So a computer without such a store cannot use the start at login.

If the device is no member of its group any more:

- **Removed while the client runs**: it goes on, shares nothing, and says so in its log and as `membership_refused`. Each later
  start ends with exit code 2 and the reason. That is an error and no crash, so it stays off until the next login.
  A device which had missed other changes as well cannot store its removal. It starts each time, and
  a running member tells it again: `membership_refused`.
- **It has left**: `group leave` needs the client stopped. A later start ends in the same way, with "This profile has no
  group membership."
- `disable` ends these starts. After a new pairing they work again.
- `group remove` and `group leave` need `client stop` first. After that the client stays off until the next login or a start by
  hand. A removal reaches the others only while the client runs.

### Linux

`enable` writes the unit `our-clipboard-client-PROFILE.service` for the systemd user manager, mode 0600, under
`~/.config/systemd/user`, and the link in `graphical-session.target.wants` there which `systemctl --user enable` would
create. The unit holds two paths and no secret.

| Event | What happens |
| --- | --- |
| Login to the desktop | The client starts once the desktop has set up its session, so with its display. |
| The clipboard is not there yet | The start [waits](#waiting-for-the-desktop) for it. |
| Lock | The client becomes Idle and goes on, as with every [session gate](OUTBOUND-PILOT.md#optional-linuxx11-session-observation). |
| Suspend | It goes on afterwards, as described [above](#while-it-runs). |
| Logout | The client ends with the desktop session. |
| `client stop`, a Pause marker | It ends with exit code 0 and stays off until the next login, or `systemctl --user start UNIT`. |
| An error, like a wrong launch file or a locked credential store | It ends with exit code 2 and stays off likewise. |
| A crash (signal or panic) | It is started again after a minute, at most three times in ten minutes. That is a new client, so a `client pause` has ended; the Pause marker file and `client stop` last. |

What the client writes goes to the journal, which limits its own size: `journalctl --user -u UNIT`. It holds no clipboard
text and no token. `client status` asks a running client.

- In the minute after a crash `client stop` finds no client and does not prevent the start; `systemctl --user stop UNIT` and
  `client autostart disable` do.
- systemd counts every start, not only those after a crash: the fifth within ten minutes is refused, also at a login. The
  count normally ends with your last logout.
- While a client runs, `disable` leaves the unit file there without its link, because systemd needs it to end the client
  with the session. The file starts nothing at login. `disable` says so; run it again later to remove the file.
- The desktop has to use `graphical-session.target`, as GNOME and KDE Plasma do. Others, for example Xfce or a
  plain Sway, may not. There `enable` refuses, and so it does outside a desktop session.
- On GNOME `enable` needs the [Shell extension](WAYLAND-PILOT.md#gnome), and so does each start.
- A unit does not belong to a login session itself, so the gate takes the session of the display server. If the X server
  runs outside the login session, as some display managers start it, the client stays Idle. `client status` then shows
  `idle` although the screen is not locked.
- A client **without a clipboard** starts with the user manager (`default.target`) instead and needs no desktop. That is
  the first login of the user, or the start of the computer if an administrator allows it with
  `loginctl enable-linger USER`. The Secret Service has to be there and unlocked by then; otherwise the client
  ends with an error, and stays off. This program does not provide that.

#### Waiting for the desktop

`client run` refuses to start without a usable clipboard. On GNOME that is also so before the Shell has turned on its
extensions, and while the screen is locked. At login nobody tries again, so the unit runs `client autostart start`, which
waits and then becomes `client run`. It asks every two seconds whether a clipboard can be used, reads none, and writes
one line with the reason to the journal. Meanwhile `client status` finds no client.

- After two minutes the client starts anyway and says what is wrong. That is then an error, as above.
- **Time with a locked screen does not count.** So a client which crashes in the evening is back after the unlock.
- GNOME has to answer three times in a row, as a precaution: the Shell can be busy early in its start. That takes four
  seconds.
- With data-control (Sway, KDE Plasma) it goes on as soon as the compositor answers. On X11 it does not wait: `graphical-session.target`
  comes after the X server.
- `systemctl --user stop UNIT`, a Pause marker and the logout end the wait.
- If the screen is locked in the moment between the wait and the start, the client is still refused, and stays off until
  the next login or `systemctl --user start UNIT`. The same happens after
  `client resume` on a locked screen.

CI runs `tests/linux/run-autostart.sh`: real systemd, logind, user manager and Secret Service in a container, with
an X server in a real login session as the desktop. It checks the refusals, a start by login alone, copies both
ways over a real relay process, Idle by the lock hint, and each row of the table except suspend. It also runs with
real headless GNOME Shells 46 and 50, started before the Shell and behind its lock screen, but without systemd. **It was not
tried on a real desktop**: neither GNOME nor Plasma, no real lock screen, no suspend, and no
Secret Service which is unlocked by the login.

### macOS

`enable` writes the launch agent `~/Library/LaunchAgents/org.daropotter.our-clipboard.client.PROFILE.plist`, mode 0600. It
holds two paths and the name of the profile, and no secret. launchd reads it at the next login to the desktop. `enable` and
`disable` do not talk to launchd.

launchd can neither limit how much a program writes nor how often it is started again. So the agent runs `client autostart
run`, which stays beside `client run` and does both:

- What the client writes goes to `autostart.log` in the profile directory, with the time in UTC. At 256 KiB that becomes
  `autostart.log.old`, which replaces the one before. Both are mode 0600 and hold no clipboard text and no token.
- After `client stop`, a Pause marker or an error the client stays off until the next login. After a crash it is started
  again after a minute, at most three times in ten minutes, and not at all once `disable` has removed the agent.
  In that minute `client stop` finds no client and does not prevent the start; `disable` does.
- The client after a crash is a new one, so a `client pause` has ended. The Pause marker file and `client stop` last.

Lock and suspend are as on [Linux](#linux), with the [gate of macOS](OUTBOUND-PILOT.md#optional-macos-callerconsole-observation).
At logout launchd ends both processes, by its documentation. macOS can tell you about the new login item, and lets you
turn it off in System Settings; `status` does not see that. If the program is replaced by another build, macOS may ask again whether it
may use the Keychain item, and the client waits for the answer.

**It has never been started by launchd.** The tests check the file with `plutil`, and what it starts with synthetic clients. The
login itself, the logout, the clipboard and the Keychain in a program without a terminal were not tried.

### Windows

`enable` writes the value `our-clipboard client PROFILE` under `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run`,
which Windows starts when you log in, without more rights. It holds two paths and the name of the profile, and no secret. It is
recognised by its exact form, so `disable` also removes one of this form with other paths.

As on [macOS](#macos) it starts `client autostart run`, with the same log in the profile directory, the same limits and
the same rules for another start. An exception of Windows counts as a crash; the end by the Task Manager or by
`Stop-Process` of PowerShell does not.

- **A console window can show for a moment** at login. The program closes it at once, and `client run` gets none.
- The client has no window, so `client status`, `pause`, `resume` and `stop` are the way to reach it. After `client stop`
  it stays off until the next login. If you end only `client autostart run` in the Task Manager, `client run` may go on,
  and `client stop` ends that too.
- Windows allows 260 characters for the whole command. Longer ones are refused, and so are paths with `%` and paths which
  are not on a drive of this computer.
- Windows can start it a while after the login, and lets you turn it off in the Task Manager; `status` does not see that.
- When you lock the screen the client becomes Idle and goes on, as far as the [session
  gate](WINDOWS-PILOT.md#session-gate) notices. At logout Windows ends it.

**It has never been started by a login.** The tests on a hosted Windows Server write, read and remove the value in a key of their
own, and run such a command with a launch file which is refused. The login, the window, lock, logout and an ordinary
account were not tried.

## Retries

| Cause | Status | First delay | Longest delay |
| --- | --- | --- | --- |
| Relay unreachable, connection lost, relay capacity | `backoff` | 250 ms | 15 s |
| Relay TLS or access credential refused | `relay_access_denied` | 30 s | 5 min |
| The other end does not authenticate as the approved peer, or sends invalid protocol data | `peer_rejected` | 30 s | 5 min |
| The group memberships conflict, or one was refused (`--group` only) | `membership_conflict`, `membership_refused` | 30 s | 5 min |
| Nobody else arrived during one wait | `waiting_for_peer` | 250 ms | 250 ms |

Delays double after each failure, and up to a quarter is taken off at random.
A successful connection resets them. The constants are in
`src/client/backoff.rs`. If connections to a group member keep ending before text can
pass, the next ones also wait longer, from 250 ms up to 4 s.

A clipboard, local state or protocol failure inside an established session
still ends the client with `failed` and exit code 2; nothing restarts it, also not after a
[start at login](#start-at-login).

## Limits

- A wrong approval gives the two computers different rooms, so they never meet:
  both report `waiting_for_peer`. Compare the two fingerprints which each client
  prints at start.
- `peer_rejected` needs something to reach the pair's room. The side which is
  the TLS client may see only a closed connection and report `backoff`.
- Text passes only if a clock probe returns within one second. It crosses the relay twice, so
  the latencies of both computers to the relay may add up to half a second. On a slower
  link both stay `synchronizing` and report
  [`clock_round_trip_too_long`](PILOT-STATUS.md#events). Slow links below that
  [shorten the usable TTL](PILOT.md#what-a-slow-link-costs) by up to 1.1 seconds, and need a TTL of more
  than the round trip plus 0.35 seconds.
- A process stopped while waiting leaves its relay entry for up to two minutes.
  The next process is turned away until then, or until the peer has met and
  dropped that entry; both keep retrying.
- After sleep or a network change, a waiting attempt can take up to 110 seconds
  to notice that its connection is dead.
- A Pause marker is not noticed during a TCP connect (at most 5 seconds per
  relay address).
- Saved consent and the stored token are protected only against other users:
  any program running as you can use an unlocked credential store.
- Saving the token in the macOS Keychain has been tested only with an in-memory
  store, not with a real Keychain.

CI runs `tests/identity/client_scenario.py` in a private container: a peer
arriving 30 s later, a client killed while waiting, relay restarts, a changed
access token, a restarted peer, a wrong approval, an unapproved key and a wrong
token, with no `listen` system call except for the control socket. It then saves relay settings and consent,
runs from them alone, and checks refusals after removal and with a missing or
locked credential service, and that no argument, environment, log or file holds
the token. The same script pairs two devices with a code and runs a group session
between them: copies both ways, Idle, a relay restart, a restarted member and
Pause, on X11 and with one member on Sway. Then two more devices join, each added
by the newest member while the others keep running and learn of it by themselves.
Every device's copy reaches all others, an Idle member first says that it holds a copy back, gets
it only once and confirms it later than the rest, and a member on another branch of the history is refused while the others
go on. It drives `status`, `pause`,
`resume` and `stop` between two clients of different Unix users and checks that each user, and
root, is refused by the other's client even when the file modes let it connect. It also turns the approved pair into a group, first interrupted and then
completed, and checks that the group's clock continues, that copies work both ways,
and that approvals and pair counters stay as they were. Five running members,
removal and copies made at the same moment are tested only over a loopback relay.
