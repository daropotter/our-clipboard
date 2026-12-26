# Structured relay pilot status

Add `--status-json` to a relay pilot invocation, or set `"status_json": true`
in a [launch file](PILOT-CONFIG.md). The default is false. This enables a
version 1 JSON Lines stream on stdout; human diagnostics and fingerprint prompts
remain on stderr. It adds no listener, status file, enrollment or clipboard consent.
SSH/stdio mode rejects this option because its stdout is a binary protocol pipe.
The pilot remains experimental on Linux, X11 or [Wayland](WAYLAND-PILOT.md), and macOS.

For example, enable `status_json` in a launch file, then run:

```sh
our-clipboard pilot --config /path/to/x11.json --replace-clipboard | consumer
```

Keep stdin available for fingerprint confirmation unless explicitly selecting a
previously approved peer. Do not merge stderr into this stream. `config-check`
and `preflight` retain their existing human-readable output even when the launch
file enables runtime status. No runtime stream is started by those read-only commands.

Each line is exactly one of these records:

```json
{"version":1,"state":"ready"}
{"version":1,"event":"peer_application_confirmed"}
```

The [foreground client](CLIENT.md) writes the same stream, can also be
[asked for its status](CLIENT.md#status-and-control), and may add
`retry_in_ms` to a state record: the delay before its next attempt. With `--group`
it also writes [records of single links](#links-of-a-group).

State changes are deduplicated. The states are:

- `starting`: options/platform checks passed and runtime setup is beginning.
- `waiting_for_peer_offer`: a fresh own public offer was saved; the peer offer
  and any required independent confirmation are still pending. Never emitted by
  an approved-pair session.
- `connecting`: peer-offer verification/confirmation completed, or a saved
  approval was loaded for an approved-pair session; relay/TLS setup
  is pending. This does not certify a live peer session.
- `synchronizing`: the authenticated link exists, but new-session quiet time,
  clock calibration or the peer's ready frame is still pending. If it lasts longer than the
  quiet time, look for `clock_round_trip_too_long` on both devices.
- `waiting_for_peer` (client only): inside the relay room; the approved peer has
  not arrived.
- `backoff` (client only): the relay or transport failed; `retry_in_ms` follows.
- `relay_access_denied` (client only): the relay's TLS or the access credential
  was refused; `retry_in_ms` follows.
- `peer_rejected` (client only): the other end did not authenticate as the
  approved peer or sent invalid protocol data, or its logical clock is beyond what this computer's
  date and time allow (`peer_clock_beyond_date`); `retry_in_ms` follows.
- `membership_conflict` (client with `--group` only): this device and a member hold group
  memberships which exclude each other. No text is shared; `retry_in_ms` follows.
- `membership_refused` (client with `--group` only): one of the two devices is not a
  member, or did not accept the other one's membership state. No text is shared;
  `retry_in_ms` follows.
- `disconnected`: transport loss was detected. With reconnect enabled the same
  live session may retry; original TTL keeps running. Local copies may still be
  observed. No application confirmation is inferred from this state.
- `idle`: the authenticated link exists and local clipboard access is paused by
  the configured marker/system monitor. This does not certify calibration or peer
  readiness. Disconnection takes precedence over Idle in this stream.
- `ready`: the authenticated transport, clock calibration and both ready frames
  have passed, the local native clipboard session exists, and local Idle is off. A member
  [without a clipboard](CLIENT.md#a-member-without-a-clipboard) says it without the last two.
  It is a local snapshot, not a delivery receipt or guarantee of continued reachability.
- `paused`: a Pause marker ended/prevented the session. This is terminal; pending
  text is discarded and a new run needs fresh offers unless it uses an approved pair.
  After `client pause` it is not terminal: the client keeps running, and `starting`
  follows once it is resumed. If it is stopped instead, `ended` follows.
- `ended`: the run ended normally (duration or disconnect without reconnect).
- `failed`: runtime setup/session failed. Read the content-free diagnostic on stderr.

An initially present Pause marker produces only `paused`, before credentials,
trust, network or clipboard access. Invalid arguments/platform rejection and
failures before stdout isolation may exit without JSON records. Successful normal
runs end in `ended` or `paused`; runtime errors attempt to emit `failed` and exit 2.
Abrupt termination or a broken output stream may leave no terminal record.

### Links of a group

A group session has one link to each other member. A record tells how one of them is:

```json
{"version":1,"link":2,"link_state":"membership_conflict","retry_in_ms":30000}
```

`link` counts from 1 in the order in which this run met the members in its member list; it is
not an identity and means nothing to another run or device. `link_state` takes one of the values
above from `connecting` to `ready`, or `ended` when the device is no longer a member. The number of
an ended link is not used again.

`state` stays the state of the client as a whole. It is `ready` as soon as one member can receive
text, whatever the others do. While no member is connected it shows the state of one link: first
what needs a person (`relay_access_denied`, `membership_conflict`, `membership_refused`,
`peer_rejected`), then `waiting_for_peer`, then the rest.

### Events

Events are independent of readiness transitions. The client also keeps those which say why
something does not work, for [`client status`](CLIENT.md#reasons):

- `local_copy_selected`: a new local copy was observed, not proof of sending.
- `local_copy_too_large`: a new local copy was above the 10,000,000 byte limit and was not sent or
  changed. It carries no text. Written at most once a minute, also when more too-large copies are
  made, so a UI or system notification is not flooded. The session keeps running; a normal copy
  afterwards is selected and sent as usual.
- `local_applied`: a peer event was successfully applied to the local clipboard,
  including a still-valid pending event after Idle. Already-applied duplicates
  do not emit this event again.
- `peer_buffered_idle`: the peer's event was admitted to the local Idle buffer;
  it has not been applied and no application ACK is implied.
- `peer_application_confirmed`: the selected peer's authenticated application
  receipt completed the tracker for the latest outstanding local event. A group writes one
  record for each member which applied it, for example
  `{"version":1,"event":"peer_application_confirmed","applied":1,"expected":2}`: `applied` members of
  the `expected` ones to which the text was sent. A member which was away is not expected; it
  is once it returns in time to get the text, or once its receipt comes
  [through another member](CLIENT.md#copies-through-another-member). One which has said that it works
  [without a clipboard](CLIENT.md#a-member-without-a-clipboard) is not expected any more.
- `delivery_progress` (client with `--group` only): a member said something new about one of the
  latest copies made here, see [below](#what-became-of-a-copy).
- `local_event_expired`: the outstanding local event reached its original TTL
  without a confirmed peer application. In a group, at least one expected member did not
  confirm, or no member was there, or only members which work
  [without a clipboard](CLIENT.md#a-member-without-a-clipboard). A member which restarted is not
  expected any more, but a confirmation from before is enough if nobody else is expected. This does not
  prove it was never applied.
- `peer_session_replaced`: the approved peer of an approved-pair session, or a group member,
  reconnected with a new application session, normally after a restart. The old
  session is retired and any unconfirmed local copy is discarded without a
  `local_event_expired` record; other members of a group still get it. Readiness is checked again.
- `membership_updated` (client with `--group` only): a running session moved to
  a newer membership state of its group. An unconfirmed local copy and a buffered
  peer event are discarded without a record. Readiness is checked again.
- `clock_round_trip_too_long`: three clock replies in a row took longer than
  [one second](PILOT.md#what-a-slow-link-costs), and there is no usable earlier sample, so no
  text can pass on this connection. Probing goes on, and the state changes to `ready` if the link becomes fast
  enough. Written at most once until a sample is accepted or the connection is
  replaced. A group adds the number of the link:
  `{"version":1,"link":2,"event":"clock_round_trip_too_long"}`.
- `ttl_too_short_for_link`: the link is ready, but at its measured round trip a text from the peer
  is too old on arrival to be told from an expired one, so this device
  [applies none](PILOT.md#what-a-slow-link-costs). Use a longer TTL on both computers. Written
  at most once per connection, with the number of the link in a group. It does not
  change the state, and text passes again if the link becomes faster.

- `peer_clock_beyond_date`: the logical clock of the other device is above
  [what this computer's date and time allow](CLIENT.md#the-logical-clock-and-the-date), so its text
  is not accepted. Check the date and time on both computers. Up to ten minutes above, the connection
  stays and the text is accepted once the time has come; beyond, the state is `peer_rejected`.
  Written once per connection, or once for several refused ones in a row, with the number of the
  link in a group.
- `own_clock_far_ahead`: the other device closed the connection before text could pass, and this
  device's logical clock is far ahead of its own. It may have refused it for that. Check the
  date and time on both computers, and use the same version on both. Written once until a
  connection becomes ready, with the number of the link in a group.
- `own_clock_lowered`: this device's logical clock was beyond what its own date and time allow, so
  the date is wrong now or was wrong before. The clock was lowered and all connections are made
  again. An unconfirmed local copy and a buffered peer event are discarded without a record.
- `incoming_copies_limited`: for more than ten seconds a member has sent more copies than this device
  [takes from one member](CLIENT.md#limits-for-each-member). Only the latest ones are used. A broken
  or malicious device can be the reason, or a program there which copies all the time. Written once
  until there was no such copy for a minute. The record does not say which member it is. It is not
  among the reasons of `client status`: everything still works, and no connection ends it.
- `clipboard_unavailable`: only on [GNOME](WAYLAND-PILOT.md#gnome). The Shell extension does not answer,
  because the screen is locked or it was turned off. The state is `idle` until
  `clipboard_available` follows; the session goes on.
- `clipboard_available`: only on GNOME, after `clipboard_unavailable`. The extension answers again.
  What the clipboard holds now is not sent; a text which arrived meanwhile is applied if its TTL has
  not passed. The state can stay `idle` for another reason, such as an Idle marker.

### What became of a copy

In a group a member also says when it did not apply a copy. Each time one says something new, the
client writes how many of all other members said what so far:

```json
{"version":1,"event":"delivery_progress","applied":1,"buffered":1,"skipped":0,"failed":0,"unconfirmed":1,"later_copies":0}
```

- `applied`: written to the clipboard there.
- `buffered`: held in memory of an Idle device, or of one which was just sent several
  [large texts](CLIENT.md#limits-for-each-member). It is **not applied**; it will be if Idle ends, or
  its turn comes, in time and nothing newer is copied.
- `skipped`: it will not be applied, for example because it expired, something newer was copied or that
  member works [without a clipboard](CLIENT.md#a-member-without-a-clipboard).
  stderr says why. If the age could not be judged, it is sent again and can still be applied.
- `failed`: applying it went wrong at that device. It is sent again until its TTL ends.
- `unconfirmed`: nothing was heard, also from a member which is away or has
  [an older version](CLIENT.md#versions-in-a-group), or to which a [long copy](CLIENT.md#long-copies) is still
  on its way. A member which got the copy
  [through another one](CLIENT.md#copies-through-another-member) answers in the same way back. If that
  way is gone, it stays `unconfirmed` although it may hold the text.
- `later_copies`: how many copies were made here after this one; 0 is the latest one. Members have
  one more TTL after the first to say what became of a copy, also of one which was replaced.

The five counts add up to the number of other members. Each member counts once, with its
latest answer: a copy can be buffered, fail and be buffered again. Once it is applied, or skipped for
good, only `applied` can still replace that. A member which restarts, or whose connection is closed
for invalid data, stays counted with what it said before; a copy which it only held in memory is
then gone, although it still counts as `buffered`. These are the words of the members about
themselves: a signature proves who said it, not that it is true. Nothing is stored; a restart or a change of the membership ends all of it. An
approved pair does not write this record.

The schema carries no text, text length/hash, event/device/session IDs, names,
paths, URLs, fingerprints, credentials or backend error strings. It is operational
metadata: observation/application timing remains visible. It is not a history,
audit log, persistent snapshot or heartbeat, and it never says which member
confirmed a text.
Multiple local copies can replace an outstanding event, and ordinary admission
rejections/maintenance drops need not emit a record. Consumers must tolerate future
versions/event names and use process exit/liveness independently; the last `ready`
record cannot prove a crashed process is still ready.

Drain stdout promptly. Writes are synchronous like human diagnostics; a stalled
consumer can stall the pilot. Output errors stop the run rather than silently
continuing with a misleading monitoring stream. Clipboard libraries' incidental
stdout is isolated from the stream using the existing preserved-output mechanism.

CI exercises opt-in streams with real private WSS, native X11 clipboard writes,
signed application ACKs, Idle, Pause and reconnect; native builds validate the
serializer/options on macOS and Windows. Physical X11↔macOS validation remains
separate. For the limited Windows pilot, see [WINDOWS-PILOT.md](WINDOWS-PILOT.md).
