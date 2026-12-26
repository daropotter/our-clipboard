# X11 ↔ macOS with outbound connections only

Neither computer needs SSH, port forwarding or a listening socket. Both run
locally and connect to a manually chosen **WSS relay on HTTPS port 443**. Inside
WSS, an independent pinned mutual TLS 1.3 session encrypts the application data
end to end. The relay cannot read clipboard text or issue a valid peer identity.

This is a supervised two-computer pilot. A separate reachable relay is required;
this repository does not provision hosting or silently choose a public provider.

A Linux endpoint can also run in a [Wayland session](WAYLAND-PILOT.md) whose
compositor offers data-control, or on GNOME through this project's Shell extension. Its
tested scope is narrower than general compositor support.

## Relay operator

The authorized [stage deployment](../deploy/stage/README.md) is available at
`wss://clipboard.stage.daropotter.com/our-clipboard/v1`; obtain its transport
credential through an authorized secret channel.

For an unprivileged container on a separate Linux server, use
[the relay hosting recipe](RELAY-HOSTING.md). No hosting is deployed automatically.

Run the relay on a separate server that is allowed to listen, never on either
restricted workstation. Build the same revision without graphical dependencies:

```sh
cargo build --locked --no-default-features
./target/debug/our-clipboard relay --listen 0.0.0.0:443 \
  --tls-cert /secure/fullchain.pem --tls-key /secure/privkey.pem
```

Use a TLS certificate valid for the relay hostname and a private key with private
Unix permissions. The service needs permission to bind 443, or an explicitly
configured 443 ingress to its unprivileged TLS port. WSS must reach the path
`/our-clipboard/v1`. TLS/HTTP forwarding must preserve WebSocket upgrades and the
Authorization header. No deployment or firewall change is performed automatically.

Inject `OUR_CLIPBOARD_RELAY_TOKEN` into the server and both clients using your
secret-management mechanism. It must be 32–256 ASCII letters/digits/underscores/
hyphens. It grants relay transport access only, not clipboard group membership.
Do not place it in URLs, command arguments, chat, source control or logs.

The experimental server limits active sockets (32), waiting rooms (16), messages
(64 KiB), buffers, join waiting (two minutes) and paired lifetime (one hour).
Credential rotation, fair per-user quotas and hardened public hosting are not yet
implemented. Direct WSS is supported; HTTP CONNECT proxy configuration is not.

## Prepare the computers

Build the same revision with clipboard support on X11 and macOS:

```sh
cargo build --locked
./target/debug/our-clipboard doctor --clipboard
```

First check each computer can reach the chosen relay, without clipboard access:

```sh
./target/debug/our-clipboard relay-check --relay wss://RELAY_HOST/our-clipboard/v1
```

Set `OUR_CLIPBOARD_RELAY_TOKEN` before the check; add `--relay-ca` for a private
CA. Success verifies only outer WSS/TLS/access, not peer trust or text delivery.

Use logged-in, unlocked desktop sessions and grant native macOS clipboard access
if requested. Set the relay access credential through the environment on each.
Use a new working directory or fresh offer filenames for every run.

Choose one shared public routing ID, a nonzero 64-character hexadecimal value.
For example, generate one with `openssl rand -hex 32` and copy the result to both
commands below as `ROUTE_HEX`. This ID is routing metadata, **not a password or
proof of peer trust**. Replace `RELAY_HOST` with the operator's selected hostname.

On X11:

```sh
./target/debug/our-clipboard pilot --replace-clipboard \
  --relay wss://RELAY_HOST/our-clipboard/v1 --room ROUTE_HEX --side a \
  --offer ./x11.offer --peer-offer ./mac-for-x11.offer \
  --max-drift-ppm 1000 --clock-granularity-ms 1 --seconds 300
```

On macOS, run locally in Terminal:

```sh
./target/debug/our-clipboard pilot --replace-clipboard \
  --relay wss://RELAY_HOST/our-clipboard/v1 --room ROUTE_HEX --side b \
  --offer ./mac.offer --peer-offer ./x11-for-mac.offer \
  --max-drift-ppm 1000 --clock-granularity-ms 1 --seconds 300
```

Sides `a` and `b` select TLS/routing roles; **both initiate outbound TCP**. Neither
runs a TLS listening service. For a private relay CA, explicitly add
`--relay-ca /path/to/public-ca.pem` on both computers; hostname verification stays
active. There is no insecure certificate-bypass flag or SSH fallback.

For repeated signed runs with an explicitly approved peer, use the optional
[local launch settings](PILOT-CONFIG.md). Secrets stay in the environment and
clipboard consent remains an explicit flag on every invocation.

## Confirm identities independently

Each process creates a public `.offer` file and displays its **OWN** fingerprint.
Private session keys stay in memory and are never exported.

1. Transfer `x11.offer` to the Mac as `x11-for-mac.offer`, and `mac.offer` to X11 as
   `mac-for-x11.offer`, through your chosen file-transfer channel. No inbound SSH
   is needed. Publish the destination file only after copying completes, for
   example by copying to a temporary name then renaming it to the expected name.
2. Compare each received fingerprint with the other computer's **OWN** fingerprint
   through an independent trusted channel. A file/key supplied by the relay alone
   is not sufficient authorization.
3. Enter the full `sha256:...` fingerprint from the other computer at the local
   prompt. Do this on both machines. `yes`, an empty response and mismatches fail
   before network pairing or clipboard access.

Offers may wait five minutes for arrival. After confirmations, both clients
should join the same relay room within two minutes. Old offers cannot be reused
with a restarted process: start fresh processes and exchange new offers.
This is manual test enrollment, not the final pairing-code protocol.

## Optional stable device identity (signed offers)

The default pilot still uses ephemeral identities. To give each computer a stable
public fingerprint, explicitly initialize a local profile on **each** machine:

```sh
our-clipboard identity init --profile workstation
our-clipboard identity show --profile workstation
```

Add `--identity-profile workstation` to both relay pilot commands above. Profile
names are local and can differ between machines. This requires the default
`os-keyring` feature; the identity is in the platform credential service (which
must be available/unlocked), or in the explicit owner-only key file of a profile
bound with `identity init --key-file` (see [peer trust](PEER-TRUST.md)). The
pilot only opens an existing identity: it never creates a replacement key, repairs
a missing public pin, exports private keys or falls back to an ephemeral identity.
Use `identity init` explicitly for initial creation/recovery under the existing
identity-store rules. No key or peer credential belongs in a public repository.

In this mode the `.offer` file contains public data signed by the persistent
Ed25519 device key. The domain-separated, versioned signature binds that key to
the fresh TLS certificate, fresh application session, exact relay room and side.
The peer validates the whole signature/context before the confirmation prompt,
then requires the initial authenticated application hello to match that signed
public key **and** session. Unsigned legacy offers, a wrong room/role, modified
fields and mixed modes are rejected, with no downgrade fallback.

Exchange the fresh files as before, but compare/enter the full
`ed25519-sha256-v1:...` **device fingerprint** on both computers. It must match the
other computer's `identity show` output. It stays the same across process restarts;
the public offer, application session and TLS key deliberately change. Comparing
only a self-signed file does not establish trust: use an independent trusted
channel, and investigate a changed device fingerprint before continuing.

Fresh offers are required on every run. Independent fingerprint confirmation
remains the default. To explicitly save prior approval and select it with
`--peer-name NAME`, follow the [local peer-trust guide](PEER-TRUST.md). Missing,
corrupt or changed trust stops instead of prompting to replace it. Confirmation
alone does not save peer trust, create group membership, grant invitation rights
or implement the final six-digit pairing-code protocol. Initial new-session
quiet periods and original-TTL/Idle/Pause/ACK rules are unchanged. `--reconnect`
can be combined with signed offers; it resumes only the same live session, not a
process that restarted. Pause/restart still requires fresh processes and offers.
With `--peer-name`, sequence, Lamport clock and replay watermarks
[persist across restarts](PEER-TRUST.md#admission-state-of-a-named-peer); buffered
text never does.

Only the OS credential service stores the private device key, unless the profile
is explicitly bound to an owner-only key file with `identity init --key-file`
(see [peer trust](PEER-TRUST.md)); a bound profile never falls back to the
credential service for its identity. TLS private keys remain in memory. The relay
still sees opaque inner TLS; no signer key is sent to it. On Linux the pilot may
use local Secret Service Unix IPC before confirmation for credentials kept in the
credential service; it does not open TCP/WSS to the relay before confirmation,
nor start a listener.

CI uses a private Secret Service bus/collection inside a network-isolated
container, fresh Xvfb clipboards and a private WSS relay. Two successive process
pairs reload the same initialized profiles; signed ACK/Idle/TTL tests and relay
restart recovery pass. Tampering/context/format tests and explicit downgrade/
failed-confirmation cases verify rejection before any transport connection.
These tests do not touch the host keyring or stage service. Real Mac Keychain and
cross-machine signed-offer pilot validation remain manual in addition to native
identity-store CI on macOS/Windows.

## Approved-pair sessions without offers

Once both computers have [approved each other](PEER-TRUST.md), later runs need no
offer exchange. Replace `--room`, `--side`, `--offer` and `--peer-offer` with
`--approved-pair` on **both** computers:

```sh
./target/debug/our-clipboard pilot --replace-clipboard --approved-pair \
  --relay wss://RELAY_HOST/our-clipboard/v1 \
  --identity-profile workstation --peer-name mac \
  --max-drift-ppm 1000 --clock-granularity-ms 1 --seconds 300
```

Start both within two minutes. Mixing the flag with any offer option is an error.
There is no prompt, first-contact trust or fallback to offers; any failure ends
the run. The offer-based modes are unchanged.

- **Authentication.** The inner session is TLS 1.3 only. Each side presents its
  device key as an RFC 7250 raw public key and must sign the handshake with it.
  Each side accepts only the exact key in its saved approval, and only Ed25519.
  Raw keys have no name, chain or expiry: an approval is valid until its local
  record is removed. Both sides also require the ALPN value
  `our-clipboard-pair/1`. There is no session resumption, so every reconnect
  proves both keys again.
- **Key handling.** The device key signs in memory through the already loaded
  identity. It is not copied, exported or written to disk.
- **Room and side.** The room is
  `SHA-256("our-clipboard/approved-pair-room/v1" || 0x00 || low key || high key)`
  over the two raw 32-byte public keys in byte order. The device with the lower
  key takes side `a`, the TLS client. Both still only dial out.

The relay needs no update and still cannot read traffic. Device keys are encrypted
in the handshake, so a passive relay does not see them. As in any TLS session the
server identifies itself first: someone who actively joins the room as side `a`
learns side `b`'s public key, but gets no session.

The room contains no names, but it is not secret and **never changes for a pair**:
the relay can link all runs of the same pair, where fresh rooms only showed one
run. Anyone with the relay credential and both public keys can compute the room
and occupy it. That can block or disconnect the pair, not impersonate a device.

A process stopped while it was waiting for its peer or reconnecting leaves a dead
entry at the relay for up to two minutes. Until then a new run of the same pair
can fail with `Relay capacity is exhausted` or `Outbound relay transport failed`;
run it again. The first connection is not retried automatically. A refused peer
can also be reported as a transport failure if it hangs up first.

Both computers must run the same revision.

### A restarted peer

With an approved pair and `--reconnect`, the side that keeps running accepts its
peer's restart: the approved device key with a **new** session ID. Offer-based
modes still reject that, because an offer binds one session, and a different
device key is always rejected. Without `--reconnect` the running side ends on
disconnect as before.

On replacement the running side, which keeps its own session and quiet boundary:

- retires the old session: its buffered event is dropped and never applied, its
  late or repeated messages are refused, and it cannot become current again;
- discards its own unconfirmed copy, **even one still within its TTL**. Nothing
  copied before the replacement is sent to the restarted peer, which in any case
  refuses text created before its new session's quiet period ended;
- keeps its Lamport clock and the retired session's Lamport watermark, restarts
  the replay sequence, and calibrates the clock again before anything else.

The restarted side behaves like any new session: nothing buffered is restored and
it starts with its own quiet period. It may announce a different TTL. A copy made
on the running side during that quiet period is not applied there, and does not
hold back a later copy made on the restarted side.

The first connection is still not retried. The running side waits at the relay
for about ten seconds per attempt, and an abandoned attempt stays there for up to
two minutes. If the restarted side comes back later than the first attempt, its
first run can fail; run it again.

## Optional reconnect within the same running session

Add `--reconnect` to **both** relay pilot commands to recover from transport loss.
First pairing still requires fresh offers and independent fingerprint confirmation,
or an [approved pair](#approved-pair-sessions-without-offers);
this flag does not retry failed initial enrollment or authorize a different peer.
SSH/stdio pilots reject the option. Default relay behavior still ends on disconnect.

While the process stays alive, reconnect retains its original TLS identity,
signing key/session, durable counters/order state, native observer and latest
bounded pending envelopes. New local copies observed while Active but offline
remain eligible only within their **original signed TTL**. Expired text is dropped;
resuming never re-signs or publishes the current clipboard merely because a
connection returned. Idle still suppresses local observation and application.
Manual Pause ends the session and releases pending text, including during setup.

Every replacement transport validates the configured WSS hostname/CA/access
credential and the same independently pinned inner peer certificate or device key. Its public
signing key **and** application session must exactly match the established peer,
except for [a restarted peer](#a-restarted-peer) of an approved pair.
Then fresh signed clock calibration and readiness are exchanged. This reconnect
uses the existing application session/quiet-period boundary; it does not create
a new session, reset Lamport/sequence/replay state or renew the TTL. A changed
certificate or key, a restarted peer of an offer-based pilot, a changed TTL within
one session, malformed protocol or observed authentication rejection stops the
pilot rather than silently enrolling/retrying it.

Every connection starts, inside the pinned inner TLS, with a versioned hello:
magic and version, capability flags (none defined yet), session TTL, application
public key, session and the sender's Lamport clock. Unknown versions or flags and
malformed input end the connection. Each side raises its own clock to the peer's
value, never lowers it (for a named peer it starts from the stored clock and the
raised value is saved). A value beyond
[what the computer's date allows](CLIENT.md#the-logical-clock-and-the-date) is refused. The hello is not wire compatible with revisions before
it was introduced: update both computers.

A local copy takes its place in the order, a Lamport value, when it is made. If it
is dropped before it was ever sent, because it expired, Idle began, a newer copy
replaced it or the peer restarted, it gives that place up: it no longer outranks
the peer's next copy. The clock itself does not go back. An event
which the receiver refuses by age still raises the receiver's clock, so its next
copy is ordered after that event. Copies made on both sides at nearly the same
time are concurrent: the same one of them wins on both computers. This changes no
message format, but both computers need it for the guarantee in both directions.

Clock estimates are not assumed fresh after reconnect. Native writes/pending
retries wait for refreshed readiness; maintenance during disconnection retains
original expiry and may conservatively discard candidates when clock bounds
become uncertain. The receiver rechecks full signed freshness/order before any
application and produces an application ACK only for a successful write/duplicate.

The event loop stays responsive to Idle/Pause during an attempt. At most one
attempt runs, with a nominal 10-second setup budget capped by the remaining pilot
lifetime. Retryable transport/capacity failures use jittered delays from about
250 ms up to four seconds. All offline time counts toward `--seconds`. OS DNS
resolution and already executing native calls cannot be cancelled by these
budgets; cancelled resolution cannot initiate a new connection if it later returns.
Already queued/in-flight frames cannot be recalled, and partial frames from an
old transport are discarded, never spliced into a new one.

A silent connection also becomes unusable when no signed clock sample has been
validated for 21 seconds (the 20-second calibration lifetime plus probe timeout).
The reconnect owner closes that transport; there is no unsafe age fallback.
`DISCONNECTED`, `RECONNECTING` and `RECONNECTED` report transport/session progress.
`RECONNECTED` confirms refreshed session readiness, not clipboard delivery; look
for the receiver-signed application confirmation separately.

This still uses one explicitly configured relay. It does not discover services,
switch providers, restore a crashed process or persist text. Relay waiting-room,
capacity and session-lifetime limits remain in effect; recovery is not an
availability guarantee. A new process or a manual Pause still requires the usual
new-session quiet period and, except for an approved pair, fresh offers.

CI restarts an isolated real WSS relay between native copies, verifies fresh
offline delivery, expired-text rejection, new copies of identical text after
recovery, delivery of the other side's copy after one side's copies expired offline, no echo, unchanged application session and responsive Pause while the
peer is absent. In an approved pair, one side is also killed and started again:
the other keeps running, sends neither an expired nor a still-valid older copy,
and fresh copies then arrive both ways. A separate case changes the relay credential and requires a
terminal authentication error. A long-outage case buffers an Idle event with a
30-second TTL, disconnects for 22 seconds, verifies stale calibration discards the
candidate without ending the session, then delivers a new copy after reconnect.
These fault tests never target the stage service.

## Optional macOS caller/console observation

On macOS relay pilots, append `--macos-session-idle`. First inspect the current
state without pairing, network access or clipboard data access:

```sh
./target/debug/our-clipboard doctor --session
```

It reports only Active/Idle, or exits with Unknown when the native schema cannot
be verified. It never logs a session dictionary, username, UID or clipboard text.
This observer is macOS-only; other systems reject the pilot flag before offers
or transport setup. Existing behavior is unchanged unless you opt in.

A worker reads the **calling process's** Core Graphics session dictionary before
and after an IOKit root-property lookup. The UID must match the effective UID,
the two session snapshots must agree, login must be complete and the caller must
be on console. The required numeric `kCGSSessionAuditIDKey` must match the calling
process's kernel audit session ID, read with `task_info(TASK_AUDIT_TOKEN)` and
libbsm before and after the observation. Missing/default IDs, lookup failures or
mismatches stay Unknown. The UID/audit-session binding is pinned for that pilot;
a different binding stays Unknown rather than silently rebinding. The numeric
console-set field is an additional pinned check when present, but its absence
is accepted: macOS 27.2 was observed to omit it. Wrong-typed console-set data or
a change in its presence/value still fails closed. Stop/restart pilots across
logout or WindowServer replacement; audit binding does not certify lock state.

The IOKit `IOConsoleLocked` property must exist with exact CFBoolean type. Only
an explicit false can permit Active. A present positive session lock hint also
forces Idle; its absence is **not** an unlock signal. Missing/wrong-typed required
fields, null dictionaries, native failures and inconsistent snapshots become
Unknown/Idle. This covers locked startup without trusting an unlock notification
that occurred before the process started. No event-only unlock fallback exists.

Like the Linux gate, observations run separately from clipboard work, about every
75 ms; samples older than 300 ms become Unknown. The suspend-aware boot timestamp
is taken before native I/O, so a blocked or suspended read cannot renew an old
Active result. Framework calls have no cancellation deadline; a stalled worker
leaves the event loop responsive and its cache expires. Manual Idle combines by
OR, Pause takes priority, and resuming retains original TTL/observer rebaseline.

**Experimental schema:** the framework functions are public, but the registry
lock key and supplemental session lock hint are not a supported public lock-state
contract. They are described in Apple's open-source kernel. A macOS change may
leave the gate Unknown, and polling/native operations have latency; this is not
an OS-enforced privacy barrier. No settings, lock commands, inhibitors,
permissions or listeners are installed. Continue supervised operation and stop
pilots before locking real desktops until your OS/lock/suspend behavior has been
verified with synthetic text. Physical Mac lock/unlock/sleep validation remains
manual; CI validates framework linking, strict native types, initial-state policy
and conservative clock/binding transitions without locking the runner.

For the first physical check, keep all clipboard pilots stopped and run only
this local diagnostic loop in Terminal:

```sh
while true; do
  ./target/debug/our-clipboard doctor --session
  sleep 1
done
```

Manually lock/unlock or switch users, then inspect the state lines after returning.
A locked/off-console session must never report Active. Stop with Ctrl+C. Unknown
means this adapter cannot verify that environment; it is not a successful unlock.
The loop needs no clipboard permissions or relay credential. Only after that
check should a separately supervised synthetic-text pilot test exercise the gate.

Sources for the implemented distinction:

- Apple's [task audit-token implementation](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/task.c)
  supplies the caller's token; the SDK's `bsm/libbsm.h` declares the
  `audit_token_to_asid` accessor. No audit identifiers are logged.
- [CGSessionCopyCurrentDictionary](https://developer.apple.com/documentation/coregraphics/cgsessioncopycurrentdictionary())
  and [standard session properties](https://developer.apple.com/documentation/coregraphics/window-server-session-properties).
- Apple's [IOKitKeysPrivate.h](https://github.com/apple-oss-distributions/xnu/blob/main/iokit/IOKit/IOKitKeysPrivate.h)
  identifies the registry schema; [IOService.cpp](https://github.com/apple-oss-distributions/xnu/blob/main/iokit/Kernel/IOService.cpp)
  publishes the console lock state, including system-sleep transitions. These
  implementation details are not treated as a compatibility guarantee.

## Optional Linux/X11 session observation

On Linux relay pilots, X11 or [Wayland](WAYLAND-PILOT.md), append `--logind-idle` to observe the session containing
this process through the system D-Bus `org.freedesktop.login1` service. It is
opt-in and unsupported on macOS/Windows; there is no silent fallback there.
Windows has its own `--windows-session-idle`; see [the Windows
pilot](WINDOWS-PILOT.md#session-gate).
No listener, root access, lock command, inhibitor or change to the desktop is
installed. Without the flag, the existing supervised behavior stays unchanged.

Before pairing, run `our-clipboard doctor --session` locally to inspect the same
Linux monitor without relay credentials or clipboard data access. It prints
only Active/Idle, or exits with status 2 and Unknown. Active requires the same
fresh-observation confirmation as the pilot. The diagnostic waits up to one
second for a usable cached observation, then fails closed; this is a scheduling
budget, not a real-time OS deadline. It may open a local X11 or Wayland connection
solely for the caller/display binding described below; there is no fallback from
Wayland to XWayland. This is a point-in-time observation, not a
running-pilot acknowledgement, readiness check or physical lock certification.
The private login1 fixtures (X11, Sway, KWin) check foreign/missing user metadata,
remote and greeter sessions, sessions of another type, and that a missing
compositor is never replaced by a reachable X11 server. These synthetic cases do
not validate a real locker.

A worker first resolves `GetSessionByPID` with the actual pilot PID. Some desktop
terminals run under the user manager and have no direct logind session. In that
case the worker opens the selected local X11 connection, obtains its server PID
from kernel Unix-socket peer credentials, and resolves that PID instead. TCP X11
cannot use this fallback. The returned session's `User` UID must match the pilot's
effective UID; no environment-supplied session ID or guessed user Display is used.
In a Wayland session the compositor's socket takes the place of the X11 connection,
and its peer must be the same user. A compositor can itself run outside any session:
Plasma starts KWin from the user manager. Then, and only when login1 answers
`NoSessionForPID`, the session is taken if exactly one local `Type=wayland`,
`Class=user` session of this user exists on a seat. None, several or an unreadable
one leave the state Unknown.
The display connection only establishes/verifies the binding and checks liveness;
it never requests clipboard data. The unique login1 owner/session path are pinned
and properties are read without caching. Only a local `Type=x11` (`wayland` in a Wayland session), `Class=user`, `Active=true`,
`LockedHint=false`, `Remote=false` session with manager `PreparingForSleep=false`
can enable clipboard work. Missing/wrong-typed properties, unavailable login1,
failed queries and an unsupported session remain Idle. No graphical clipboard backend is
initialized until an eligible state and the protocol's existing quiet period
and peer readiness permit it.

The event loop never waits on D-Bus. Worker method calls time out at 200 ms and
poll about every 75 ms; samples older than 300 ms become Unknown/Idle. Freshness
uses the native suspend-aware boot clock, timestamped **before** each query, so
an old pre-suspend observation cannot acquire a new timestamp on return. These
are scheduling bounds, not a real-time OS guarantee. A blocked worker cannot
silently leave an indefinitely Active cache. Entering/re-entering Active requires
at least two consecutive fresh Active observations spanning at least 75 ms;
confirmation is discarded after Idle, Unknown, missing/late data, a stale interval
or clock regression. Idle/Unknown still take effect immediately when observed.

These property reads are not an atomic lock snapshot. Consecutive confirmation holds
back one isolated false Active observation after Idle/Unknown; on its own it neither
rejects false observations that repeat nor protects a session that is already
Active. Each observation therefore reads the session before and after the manager and
requires both to agree on Active, so a single change between two ineligible states
(for example, sleeping to locked) cannot be combined into Active, even inside one
reply. Two or more changes within one observation can still be missed, and an
unbroken run of such observations would be reported as Active. A state change after
the last read stays unseen until the next observation or the 300 ms cache expiry.
CI replays exact read sequences for these cases against a scripted login1 service.
A single Active pulse between non-active observations cannot resume clipboard
work. This adds a conservative confirmation delay, not atomicity across separate
D-Bus property queries or a guarantee about the physical lock state.

Status lines distinguish `System session: Active`, `Idle` and `Unknown`. Unknown
always gates the clipboard. A manual `--idle-file` marker combines with this gate
using OR: removing the marker cannot override a locked/unknown system session.
Manual Pause still ends the session immediately when the event loop observes it.
The existing observer rebaseline, original TTL and signed application ACK rules
apply unchanged to system-driven Idle transitions.

The monitor deliberately does not rebind to another service owner/session during
a pilot. A login1 restart, bus loss or failed initial setup requires a fresh
pilot; it does not grant automatic clipboard access. Ordinary property-query
failures on the same live owner can recover after fresh Active confirmation.

**Deployment limitation:** `LockedHint` is cooperative desktop state, not an
OS-enforced security barrier. Not every X11 or Wayland locker updates it
([swaylock does not](WAYLAND-PILOT.md#session-gate)). Querying
state also has polling latency and cannot cancel an already running native call
or queued network frame. Verify your actual desktop/locker updates the hint and
active/sleep state before relying on this experimental gate. CI exercises a
private login1 service and real native clipboards, not a physical desktop lock.
Continue supervised testing; macOS observation has its own experimental adapter above, and the
manual Idle marker is a test/control mechanism rather than an automatic hook.

## Explicit local Idle control

Relay pilots optionally accept `--idle-file /absolute/path/to/paused`. This explicitly injects
Idle state for supervised testing; it is not the manual Pause action and does not
detect OS locking automatically. Its parent directory must
already exist and stay accessible; use a private directory owned by your user and
a different marker on each machine. The pilot checks existence without reading
file contents. Any existing entry (including a dangling symlink) pauses; metadata
errors or a missing parent stop the pilot before further clipboard work. Windows
answers "access denied" for a file which is being deleted, so there that answer
counts as an existing entry, for this marker and for the Pause marker.

For example, create a private directory before launching:

```sh
mkdir -p "$HOME/.config/our-clipboard"
chmod 700 "$HOME/.config/our-clipboard"
```

Append `--idle-file "$HOME/.config/our-clipboard/paused"` to the local pilot
command. From another local terminal, pause it:

```sh
touch "$HOME/.config/our-clipboard/paused"
```

Wait for the local `[a] IDLE` or `[b] IDLE` status before treating the pause as
acknowledged. While paused, the event loop does not read new local clipboard
text, schedule local event publications or invoke clipboard writes. Already
queued/in-flight network frames and native operations cannot be recalled. The
existing native handles remain alive to preserve clipboard ownership; the gate
is not an OS-level barrier or a cancellation mechanism for blocked native calls.

Clock probes and authenticated inbound admission continue. Only the latest
eligible remote envelope is kept in bounded memory, with its original signed
TTL. Buffered Idle is not an application ACK. Expired/uncertain candidates are
dropped even while paused. Entering Idle discards local pending publication; it
is never replayed automatically after resuming.

To resume, remove only the marker you created:

```sh
unlink "$HOME/.config/our-clipboard/paused"
```

Wait for `ACTIVE` (and `READY` if the pilot started paused). Native notifications
are rebaselined without reading text or releasing ownership, so local copies
made during Idle do not become new publications. A fresh remote candidate can
then apply once and receive its signed application ACK; expired candidates stay
discarded. New local copies after resume are observable normally. Neither
resuming nor pausing restarts the authenticated session or renews TTL.

Manual **Pause** has different semantics: add `--pause-file /absolute/path/to/pause`.
Creating that marker ends the authenticated session and discards its pending text;
there is no in-place resume or buffer replay. Remove the marker and start fresh
pilot processes with new offers/fingerprints and a new quiet period. Ctrl+C also
ends the session. Pause takes priority if both markers exist. These local marker
paths are available only in relay mode and are never sent to the peer.

Physical Mac lock/suspend and X11 locker certification are still pending. Both
optional platform observers and their limits are described above. Continue
to stop the pilot before locking a real desktop; this gate provides explicit
control and the integration point for future platform signals.

## Copy after both READY messages

Wait for `[a] READY` and `[b] READY`. The default 30-second TTL requires about
30 seconds of new-session quiet time after the authenticated connection is ready.
Only then do observers start; startup contents, including copied fingerprints,
are not published.

Copy new multiline Unicode text on X11 and paste on the Mac, then copy different
text on the Mac and paste on X11. A normal new copy of identical text is another
event. `Applied peer event.` and `Peer confirmed application.` distinguish an
actual write from an unconfirmed send. Retries retain original signed bytes and
TTL, with bounded latest-event buffers. No text is logged or saved as history.

Clock bounds in the examples remain explicit test assumptions, not certification
of typical hardware: 1000 ppm relative drift, 1 ms granularity, RTT ≤1 s,
signed samples every five seconds (250 ms after a rejected one while uncalibrated)
with a 20-second lifetime. See
[the clock-assumption explanation](PILOT.md) for validation limits. Unsafe age
assessment fails closed rather than using UTC or renewing TTL.

Stop with Ctrl+C or wait for the five-minute duration. Stop before locking either
desktop during this smoke test. The optional `--macos-session-idle` and
`--logind-idle` observers described above are implemented, but their physical
lock/suspend behavior still needs separate validation on your actual desktops. Native backend operations
can still block between duration checks. Automatic discovery, production membership and persistent device enrollment are
outside this pilot; relay-only reconnect is opt-in as described above.

CI tests paused startup, Idle buffering/expiry/resume and observer rebaseline,
as well as real WSS on port 443, inner pinned TLS, independent confirmations, two
Xvfb clipboards, signed ACKs, no echo and startup isolation in a private
network-disabled container. `strace` asserts no endpoint `listen()` call and no
connection before a rejected fingerprint confirmation. macOS builds and native
adapter tests run separately; a physical X11↔Mac pair remains a manual validation.


## Watching session state across lock and sleep

`doctor --session` answers once and each run starts a new process, so it cannot
show whether one observer keeps its binding, expires its cache and recovers
after suspend. The watch command keeps a single monitor, the same object with the
same binding, polling, cache age and confirmation rules as the pilot:

```sh
./target/debug/our-clipboard doctor --session --watch --duration 600
```

macOS, Linux/X11 and Windows (see
[the Windows pilot](WINDOWS-PILOT.md)). `--duration` is required (1–3600 seconds); the command
exits 0 when it elapses. It never reads or writes the clipboard, opens a network
connection or uses the credential store. It prints no session data, names, paths
or audit identifiers. An unsupported or unavailable session fails with the same
error as `doctor --session` and prints no lines.

One line is printed per transition: seconds since start (including time asleep),
UTC wall clock, then the event.

```text
+0.025s 2026-12-22T10:00:00.025Z state Active
+41.300s 2026-12-22T10:00:41.300Z state Idle
+75.900s 2026-12-22T10:01:15.900Z gap gap_ms=22010 suspended_ms=21800
+75.900s 2026-12-22T10:01:15.900Z state Unknown reason=stale
+76.050s 2026-12-22T10:01:16.050Z state Idle
+600.000s 2026-12-22T10:10:00.000Z ended
```

- `state` is `Active`, `Idle` or `Unknown`. Only Unknown has a `reason`:
  `binding_lost` (the pinned login1 owner/session or audit session is gone),
  `query_failed`, `unverified` (incomplete, foreign or inconsistent data),
  `source_unavailable`, `starting`, `stale` (cache expired) or `confirming`
  (Linux and Windows: Active is waiting for a second sample; Windows also holds
  it back for two seconds after sleep). A lost binding
  is never replaced; restart the command to bind again.
- `gap` means the watch itself did not run for more than one second:
  `suspended_ms` is the part the machine spent asleep (0 is a stall or a stopped
  process). The current state is printed again after every gap.
- `ended` marks a complete run. Without it the run was interrupted.

`--json` prints the same transitions as JSON Lines with `"version":1`,
`elapsed_ms` and `time`, plus either `"state"` (`active`, `idle`, `unknown`,
with `"reason"` only for unknown) or `"event"` (`gap` with `gap_ms` and
`suspended_ms`, or `ended`). This is a separate stream from the
[pilot status](PILOT-STATUS.md); consumers must tolerate new values and fields.

Limits: the properties are queried one after another and are not an atomic lock
snapshot. Changes shorter than the sampling interval can be missed. A gap is
inconclusive: nothing is known about the state during it. Unknown is conservative
gating (the pilot stays Idle), not proof that the screen is locked. A clean run
certifies only that run on that machine and locker.

### Physical test

Keep clipboard pilots stopped. On each computer (macOS, then Linux/X11), from an
unlocked local desktop, run the command above with `--duration 600`. Note the
wall-clock time of each action you take.

1. Expect `state Active`.
2. Lock the screen, wait 10 s, unlock. Repeat once. Expect `Idle` (or `Unknown`)
   while locked and `Active` only after each unlock.
3. Lock, put the computer to sleep for at least 30 s, wake it, and stay at the
   lock screen for about 20 s before unlocking. Expect a `gap` line, then
   `Unknown`/`Idle` for the whole locked period and `Active` after unlocking.
4. Let it finish and check for `ended` and exit status 0.

Failure: any `state Active` timestamped while the screen was physically locked
(including just after wake), no return to `Active` after unlocking, a missing
`gap` after real sleep, or `binding_lost` without a logout or session switch.
Send back only the printed lines, with OS version, desktop/locker, tested commit
and your action times.

## Supervised X11 ↔ macOS smoke-test record

Run this check locally on both unlocked desktops using the outbound commands
above; neither workstation needs SSH access or an inbound listening port. Use
synthetic, non-sensitive text only. Keep both terminals visible and stop both
pilots before locking or suspending either computer.

Record the tested commit, OS versions, X11 desktop/locker and whether each
optional observer was enabled. Do not attach offers, credentials, clipboard
contents or raw credential-service diagnostics to a public report. If using
`--status-json`, drain stdout continuously; see [status semantics](PILOT-STATUS.md).

1. Wait for both READY messages. Confirm that preexisting clipboard contents
   were not transferred.
2. Copy a new multiline Unicode sample on X11 and paste on macOS. Require
   `Applied peer event.` on the receiver and `Peer confirmed application.` on
   the sender. Repeat in the opposite direction. A send alone is not delivery.
3. Copy the same sample again as a new copy action. Confirm a new application
   receipt and no continuing echo between the desktops.
4. With an explicit `--idle-file` configured, create the receiver's marker and
   wait for its IDLE acknowledgement. Copy on the active peer. The receiver
   must not apply or acknowledge application while Idle. Remove only your own
   marker before the original TTL expires; an eligible latest event may apply
   once. Repeat with a new event held past its TTL; it must not apply on resume.
5. With `--pause-file` configured, create that marker (or use
   [the Pause command](PILOT-CONFIG.md#local-pause-requests-and-marker-inspection)).
   Wait for the local terminal status/process exit. A marker snapshot alone is
   not acknowledgement. Restart only with fresh offers and a new quiet period.

Record pass/fail for each direction and each control separately. This smoke test
establishes supervised delivery and manual control behavior for that pair. It
does not certify physical screen locking, suspend/resume, automatic reconnect,
background operation or other desktops. Keep physical lock/suspend testing as a
separate validation task; neither READY nor `doctor --session` proves it.
