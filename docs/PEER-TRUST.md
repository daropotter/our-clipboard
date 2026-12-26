# Explicit local peer approvals

`peer trust` saves one independently approved device key under a local name.
`peer show` authenticates and displays that approval in a later process. These
commands need the `os-keyring` feature (enabled by default), but no graphical
session, relay credential, network connection or clipboard access. The experimental
`peer upgrade` is different: it connects through the relay.

Initialize the local identity explicitly if it does not exist:

```sh
our-clipboard identity init --profile workstation
```

Obtain a **signed** public offer from the other computer using the relay pilot's
`--identity-profile` mode. Use the exact room and the offer issuer's side from
that exchange. On X11, for example, approving the Mac's side-b offer:

```sh
our-clipboard peer trust --profile workstation --name mac \
  --offer mac-for-x11.offer --room YOUR_64_HEX_ROOM --side b
our-clipboard peer show --profile workstation --name mac
```

The command verifies the offer's signature, room and role, displays the local
and remote public device fingerprints, and asks for the remote full
`ed25519-sha256-v1:...` fingerprint. Compare it with the other computer's
`identity show` output over an independent trusted channel before entering it.
`yes`, EOF, truncated/mismatched fingerprints and unsigned/invalid offers do not
save trust. Approve the opposite direction separately on the other computer.
A signed file alone is not authorization, liveness or proof of current reachability.
An older signed offer can identify the stable key for this offline command;
it cannot be used to restore its old application or TLS session.

The selected profile must already exist in the OS credential store or be bound
explicitly to an owner-only key file (below). Missing, locked or corrupt identity
storage fails without creating a replacement key or recovering public metadata.
Profile names and peer names use 1–64 ASCII letters, digits, hyphens or
underscores. Names are exact local labels, not remote claims.

On a server without a usable OS credential service, an identity profile can be
bound explicitly to one owner-only key file:

```sh
our-clipboard identity init --profile server --key-file /path/to/server.key
our-clipboard identity show --profile server
```

The key file must be a regular file of this user, closed to group and others
(mode 0600 created on Unix; an owner-only access list on Windows) and not a
symlink or other reparse point. A valid existing file is used without
overwriting it; a missing file is created atomically and exclusively, and a
corrupt or unsafe file is refused. The key file stays outside the profile's
metadata directory; the profile stores its bound path in
`PROFILE/identity.key-file`. Later commands using that profile read only that
file and never fall back to the OS credential store, and `identity init` without
`--key-file` refuses a profile bound to a key file. The file holds the device
secret, so protect it and any backup as you would a private key; only the
fingerprint is ever printed. The relay token and remembered consent are separate
and still use the OS credential store; a headless member passes the relay token
in `OUR_CLIPBOARD_RELAY_TOKEN` and does not need clipboard consent with
`client run --no-clipboard`.

For a launch file, `pilot preflight --file FILE` can check the existing local
identity and selected approval without publishing offers, contacting a relay or
accessing the clipboard. For a credential-store profile it may access/unlock the
OS credential service; it does not create missing metadata or certify current
peer reachability/delivery.

## Storage and failure behavior

The same configuration root as `identity init/show` is used, including an explicit
`OUR_CLIPBOARD_CONFIG_DIR` override. Each approval is public metadata at
`PROFILE/peers/NAME.pin`: a versioned canonical owner key, peer key and exact name,
signed by the local device identity under a separate domain. Private keys stay
in the OS credential service, or in the explicit key file of a bound profile.
Peer relationships remain local metadata; the command never sends them to a
relay or another device.

The existing per-profile lock serializes identity and peer metadata operations.
The current local public identity pin must match the loaded owner key. Reads are
bounded and reject non-regular records, wrong owner/name, altered signatures,
truncation and trailing bytes. On Unix the profile/peer directories must be
private (0700); symlink peer directories/files are rejected. On Windows they need
an [owner-only access list](WINDOWS-PILOT.md#private-files).
New files are created atomically without clobbering any existing name, with file
sync and Unix directory sync before success. These are local filesystem checks,
not hardware power-loss certification or network-filesystem support.

A missing name is an error. A corrupt record, an existing name or a changed key
is never repaired, replaced or automatically trusted. Repeating `peer trust` for
the same name fails even for the same key; inspect it with `peer show` instead.
An approval is immutable in this prototype. There is no replace/remove/rotate or
distributed revocation protocol. Protect local metadata/backups against deletion,
rollback and same-account/administrator compromise; signatures do not supply
anti-rollback state. Restoring an old valid approval does not prove it is current.

These approvals authorize only an explicitly selected local experimental peer
relationship. They are not group membership, invitation/removal rights, a group
manifest, relay access credentials or the final six-digit-code enrollment flow.
The experimental [`pair` commands](PAIRING.md) neither read nor write them.
[`peer upgrade`](PAIRING.md#from-an-approved-pair-to-a-group) reads one, to make a group of the two
devices after both users have approved its member list. It changes no approval.
Pilots use these records only when explicitly given a name; no automatic peer
search, enrollment or replacement is performed.

## Select an approval in the relay pilot

After approving both directions, add `--peer-name mac` to the X11 pilot command
alongside `--identity-profile workstation`. Select the corresponding local name
and profile on the Mac. Both endpoints still run signed-offer mode; the names
are local and are never sent to the peer or relay. Explicit `--replace-clipboard`
consent is still required. Without `--peer-name`, the existing interactive
fingerprint confirmation remains mandatory, even if an approval happens to exist.

The selected pin is loaded/authenticated before the pilot publishes its own offer.
A missing/corrupt pin, wrong local owner, locked store or invalid name stops before
creating an offer or using transport/clipboard. After receiving a fresh signed
offer with the right room/role, its full public key must match the pin. A changed
key stops before transport with no interactive override or implicit replacement.
`SAVED PEER VERIFIED` reports this local key match; it is not clipboard delivery.

A valid match skips the interactive fingerprint prompt. A named peer also keeps
[admission state](#admission-state-of-a-named-peer) across restarts. This reuses prior explicit
local approval, not trust based on first contact. Fresh offer exchange, exact
signed application hello, TLS authentication, session quiet period, startup-copy
suppression and original-TTL/signed-ACK rules still apply. Restart/Pause does not
restore an old session or buffered text; only the counters and watermarks described
below persist. `--reconnect` remains limited to the same live session, except that
an approved-pair pilot also accepts
[its restarted peer](OUTBOUND-PILOT.md#a-restarted-peer) as a new session.
Pin selection is a startup snapshot, not live revocation handling.
The existing relay needs no update. Physical X11↔macOS pin-selected pilot tests
remain manual; native store tests and the isolated Linux path are CI coverage.

## Sessions from approvals alone

With `--approved-pair` the saved approvals replace the offer exchange: the two
approved device keys authenticate the inner TLS session directly, and room and
side follow from them. See
[approved-pair sessions](OUTBOUND-PILOT.md#approved-pair-sessions-without-offers).
Both directions must be approved; one missing, corrupt or different approval
prevents the session. Only the first approval still needs a signed offer. A
missing or corrupt approval stops before any relay connection. A peer without the
approved private key is refused during the TLS handshake, before any application
data or clipboard access. Removing an approval affects later runs only.

## Admission state of a named peer

A signed pilot run with `--peer-name` keeps its replay protection and ordering
across restarts. Runs without a peer name, SSH/stdio and unsigned pilots keep it
in a temporary directory which is deleted at exit.

Stored: the own publication sequence and Lamport clock, the peer's session and
sequence/Lamport watermarks, and the order and envelope hash of the selected
copy, together with the two public device identifiers and the latest application
session ID. No clipboard text, private key, credential or TTL is stored. A
restarted pilot is a new session with a new quiet period: nothing buffered is
replayed.

The scope is the pair of device keys, which is what an approval binds; the local
peer name is not part of it, so a second name for the same key shares the same
counters. `peer show` prints the pair's `Admission state ID`:

- `PROFILE/state/ID/admission.sqlite3` (and its lock file): the SQLite database.
- `PROFILE/peers/ID.state`: a record, beside the approval, that it was created.

The first authenticated session creates both. On Unix the directories are 0700
and the files 0600. One pilot at a time may use a pair's state. The database has
room for 64 replay sources, a fixed format value.

The pilot stops before publishing an offer, and changes nothing, if the record
exists without the database, if the state belongs to another device pair, or if
it is corrupt, unsupported, not private or in use (`Admission state unusable`).
A database without its record, as after an interrupted first run, is used as it
is and recorded again.

To reset deliberately, stop the pilot and delete **both** `PROFILE/state/ID` and
`PROFILE/peers/ID.state`. Only this computer needs the reset. Its sequence starts
again, which is accepted because every run is a new session, and the peer's
watermark in the authenticated hello raises its Lamport clock above everything it
sent before. A lost database is deliberately not repaired this way on its own, so
that loss or tampering is noticed. Restoring an older copy of the state is not
detected. An approved peer cannot use up the pair's clock: a value beyond
[what this computer's date allows](CLIENT.md#the-logical-clock-and-the-date) is
refused and not stored, and a stored one which turns out to be beyond it, because
the date was wrong, is lowered without a reset.

CI tests authenticated reload, byte tampering, wrong owner/name, immutable names,
missing/corrupt records, locks, path validation, symlinks and exposed directories.
The native identity-store test also runs trust/show in separate processes with
real disposable Secret Service/Keychain/Credential Manager entries. Host stores
are not used by the private Linux container fixture.

The private WSS fixture first confirms both device fingerprints and runs explicit
`peer trust` on both sides, then starts new processes with fresh offers/room and
selected pins. Closed stdin proves there is no fallback prompt. Native writes,
ACKs, reconnect, original-TTL expiry and Pause remain tested. Missing/corrupt pins,
a pin belonging to another local owner and a valid offer from an unapproved key
are rejected without TCP/WSS, clipboard initialization or listener creation;
existing approval bytes remain unchanged. Three more process pairs then run from
the approvals alone, the second after restarting both sides and through relay
outages; a further pair restarts one side while the other keeps running. A third device which approved one side never meets it, and a process
without the approved key is refused in the pair's own room, in both TLS roles.
