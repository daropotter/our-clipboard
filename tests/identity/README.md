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

An intermittent unavailable/locked-store failure seen in CI has been traced to a
client-registration race in `gnome-keyring-daemon`: it can abort in
`OpenSession`, and D-Bus then activates a locked replacement (upstream
gnome-keyring issues 190, 196, 206 and 211). The CI incident left no signal or
core, so the match is inferred. This diagnostic does not fix that failure or
justify automatic CI retries.
