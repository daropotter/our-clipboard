# Disposable credential-service fixtures

Run these scripts only in the isolated test containers/private D-Bus sessions.
They initialize ephemeral OS-store credentials; never use a personal store.

On a Linux native-store test or signed-pilot fixture failure, `credential_probe.py`
reports only fixed metadata fields: whether the private fixture scope is valid,
service presence, default-collection lock state, whether the service owner
changed while probing (`owner_changed`), and how the current owner relates to the
one recorded after unlock (`unlock_owner`: `same`, `replaced`, `missing`,
`unknown` or `not_checked`). Missing/failed information stays unknown, not
unlocked. `replaced` or `missing` means the unlocked daemon is gone; it does not
say why.
The report does not identify items or include values, fingerprints, account names,
owner IDs, paths, passwords or raw backend errors.

Both scripts wait, for a bounded time, until the unlocked daemon owns the Secret
Service name (`credential_probe.py --record-owner`) and stop if it does not. The
unique owner name is kept in a mode-0600 file in the fixture's temporary runtime
directory and is never printed.

After the signed pilots, `run-relay.sh` also kills that private daemon on purpose.
Opening an identity must then exit 2, with the profile, peer pin and keyring
files unchanged, and the probe must report the replacement. This reproduces what
follows the abort, not the race that causes it.

The probe requires the private-fixture marker and Unix-only session-bus addresses.
It checks name ownership on the bus daemon first, then targets only the existing
unique owner. It cannot activate a missing/replacement credential service. It
reads only alias/lock metadata, never credentials, and never unlocks or retries
an operation. Each D-Bus call has a 2-second timeout and its subprocess a 3-second
bound; only responses up to 4 KiB are accepted. Metadata is a best-effort snapshot,
not a diagnosis of the original failure. The original exception/exit code remains.
The helper and `gdbus` are included in fixture images only.

Pure probe tests need no bus or credentials:

```sh
python3 -m unittest discover -s tests/identity -p 'test_credential_probe.py' -v
```

## Pairing fixture

`run-pairing.py` runs on the host and plays both users of `pair start` and `pair join`.
Each command runs in a client container (`pairing_client.py`) with its own credential
store and terminal; both containers share only the network of the packaged relay. It
covers wrong and right codes, refusal, a killed process, delays and the lockout after
restarts, and an expired number, and takes about four minutes because the delays are real. It never
prints a code. Client containers use no log driver, because their output carries the
terminal contents to the script.

```sh
python3 tests/identity/run-pairing.py
```

It needs the images of the `relay-container` CI job and `target/debug/our-clipboard` for
Linux. `OUR_CLIPBOARD_TEST_CLI`, `OUR_CLIPBOARD_TEST_RELAY_IMAGE` and
`OUR_CLIPBOARD_TEST_CLIENT_IMAGE` select others.

## Client and group fixture

`client_scenario.py` runs inside the signed-pilot container through `run-relay.sh`, with
`OUR_CLIPBOARD_TEST_SCENARIO=client` for everything or `group` for the group session alone.
It runs up to four clients, each with its own display. The part about removing and leaving at the end runs only
without Wayland, whose job is about the clipboard adapters. The upgrade of an approved pair to a
group runs only with `client`. With `group`, `OUR_CLIPBOARD_TEST_WAYLAND=1` and the non-root
`tester` user, one of the members uses a private headless Sway, or GNOME with `OUR_CLIPBOARD_TEST_COMPOSITOR=gnome`.
`OUR_CLIPBOARD_TEST_SCENARIO=gnome` connects two GNOME sessions instead, each with its own
buses, credential store and lock screen; see `tests/linux/gnome_session.py`. A failure names its step; the
script never prints a pairing code.

## The `gnome-keyring-daemon` registration race

An intermittent unavailable/locked-store failure seen in CI was traced to a
client-registration race in `gnome-keyring-daemon`: it can abort in
`OpenSession`, and D-Bus then activates a locked replacement (upstream
gnome-keyring issues 190, 196, 206 and 211). The CI incident left no signal or
core, so the match is inferred. The Linux store therefore completes a `ReadAlias`
round trip on each connection before `OpenSession`. The daemon bug remains: other
applications can still crash it, and opening an identity then fails closed.
Nothing here justifies automatic CI retries.

`linux_store.rs` (part of the `identity_store` test, run by `linux-identity` and
`device-signed-pilot`) checks the call order against a fake service on a second
private bus, and checks that items keep the layout `keyring` 4 wrote.

Two checks are manual. Build Linux binaries, then run them in the signed fixture
image (`our-clipboard-signed-relay-tests`) with `--network none`:

```sh
# Identities created by an older build open with a newer one, and the reverse.
docker run --rm --network none -v OLD_CLI:/old:ro -v NEW_CLI:/new:ro \
  -v "$PWD/tests/identity/compat.sh:/compat.sh:ro" \
  our-clipboard-signed-relay-tests bash /compat.sh /old /new
# Stress the race: 1500 pairs of concurrent clients on one unlocked daemon.
docker run --rm --network none -v CLI:/pilot:ro \
  -v "$PWD/tests/identity/stress.py:/stress.py:ro" \
  our-clipboard-signed-relay-tests python3 /stress.py /pilot 1500
```

A single stress run is too short to show the absence of a crash that occurred
about once in 4,000 clients before the fix; repeat it at least a dozen times and
compare against a build without the fix.
