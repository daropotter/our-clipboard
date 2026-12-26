#!/bin/bash
set -euo pipefail
if [ "${OUR_CLIPBOARD_PRIVATE_KEYRING_BUS:-}" != 1 ]; then
    export OUR_CLIPBOARD_PRIVATE_KEYRING_BUS=1
    export XDG_RUNTIME_DIR="$(mktemp -d)"
    export OUR_CLIPBOARD_CONFIG_DIR="$(mktemp -d)"
    exec dbus-run-session -- bash "$0" "$@"
fi
# Only the test container's private Secret Service collection is unlocked.
python3 - <<'PY'
import secrets
import subprocess
result = subprocess.run(
    ['gnome-keyring-daemon', '--unlock', '--components=secrets'],
    input=secrets.token_urlsafe(32).encode() + b'\n',
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10,
)
if result.returncode:
    raise SystemExit('Could not initialize the disposable credential service')
PY
# The unlock command can return before the daemon owns its name. Remember that
# owner, so a later daemon death is reported as such and not only as "locked".
export OUR_CLIPBOARD_KEYRING_OWNER_FILE="$XDG_RUNTIME_DIR/keyring-owner"
python3 /credential_probe.py --record-owner
if [[ "${OUR_CLIPBOARD_TEST_SCENARIO:-}" =~ ^(client|group|gnome)$ ]]; then
    exec python3 /client_scenario.py "$1" "$2"
fi
export OUR_CLIPBOARD_TEST_SIGNED_OFFERS=1
OUR_CLIPBOARD_TEST_ENROLL_PEERS=1 python3 /run-relay-pilot.py "$1" "$2"
counters="$XDG_RUNTIME_DIR/admission-counters.json"
python3 /peer_pin_scenario.py no-state "$counters"
# A second pair of processes reloads the same profiles, uses fresh public offers,
# then survives actual relay outages in the same live session.
# Named peers keep admission state: the third pair restarts both sides and must
# keep counting while still delivering fresh copies and replaying nothing.
for step in first restart; do
    OUR_CLIPBOARD_TEST_LAUNCH_CONFIG=1 OUR_CLIPBOARD_TEST_NAMED_PEERS=1 OUR_CLIPBOARD_TEST_RECONNECT=1 python3 /run-relay-pilot.py "$1" "$2"
    python3 /peer_pin_scenario.py "$step" "$counters"
done
# Only one side loses its state deliberately; the peer's hello watermark lets
# the pair continue without rejecting or misordering events.
python3 /peer_pin_scenario.py reset a
OUR_CLIPBOARD_TEST_NAMED_PEERS=1 python3 /run-relay-pilot.py "$1" "$2"
python3 /peer_pin_scenario.py after-reset "$counters"
# Two further process pairs start from the saved approvals alone: no offers, room
# or side. The second one restarts both sides and also survives relay outages.
OUR_CLIPBOARD_TEST_APPROVED_PAIR=1 OUR_CLIPBOARD_TEST_NAMED_PEERS=1 python3 /run-relay-pilot.py "$1" "$2"
python3 /peer_pin_scenario.py approved-pair "$counters"
OUR_CLIPBOARD_TEST_APPROVED_PAIR=1 OUR_CLIPBOARD_TEST_LAUNCH_CONFIG=1 OUR_CLIPBOARD_TEST_NAMED_PEERS=1 OUR_CLIPBOARD_TEST_RECONNECT=1 python3 /run-relay-pilot.py "$1" "$2"
python3 /peer_pin_scenario.py approved-pair-restart "$counters"
# One side crashes and restarts while the other keeps running: the survivor
# accepts the new session and neither sends nor replays anything older.
OUR_CLIPBOARD_TEST_APPROVED_PAIR=1 OUR_CLIPBOARD_TEST_NAMED_PEERS=1 OUR_CLIPBOARD_TEST_RECONNECT=restart python3 /run-relay-pilot.py "$1" "$2"
python3 /peer_pin_scenario.py approved-pair-peer-restart "$counters"
# Kill the unlocked daemon on purpose: opening an identity must then fail closed,
# without replacing a key or changing saved trust, and the probe must say why.
python3 - "$1" <<'PY'
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

sys.path.insert(0, '/')
from credential_probe import BUS, BUS_PATH, SERVICE, _call, snapshot

binary = sys.argv[1]
config = Path(os.environ['OUR_CLIPBOARD_CONFIG_DIR'])
keyrings = Path(os.environ.get('XDG_DATA_HOME') or Path.home() / '.local/share') / 'keyrings'

def cli(*args):
    return subprocess.run([binary, *args], capture_output=True, timeout=30)

def files(root):
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob('*') if p.is_file()}

before = snapshot()
assert before['unlock_owner'] == 'same' and before['collection'] == 'unlocked', 'No healthy baseline'
assert cli('identity', 'show', '--profile', 'pilot-a').returncode == 0, 'No healthy identity baseline'
saved, stored = files(config), files(keyrings)
assert {'pilot-a/device.pub', 'pilot-a/peers/remote.pin'} <= saved.keys() and stored, 'Nothing to protect'

# The snapshot above proved the current owner is the recorded private daemon.
owner = Path(os.environ['OUR_CLIPBOARD_KEYRING_OWNER_FILE']).read_text()
reply = _call(BUS, BUS_PATH, BUS + '.GetConnectionUnixProcessID', owner)
pid = re.fullmatch(r'\(uint32 ([0-9]+),\)', (reply or '').strip())
assert pid and int(pid[1]) > 1, 'Fixture daemon process unknown'
os.kill(int(pid[1]), signal.SIGTRAP)  # The signal of the observed daemon abort.
deadline = time.monotonic() + 10
while snapshot()['unlock_owner'] != 'missing':
    assert time.monotonic() < deadline, 'Fixture daemon did not release its name'
    time.sleep(0.05)

lost = cli('identity', 'show', '--profile', 'pilot-a')
assert lost.returncode == 2 and not lost.stdout, 'Identity opened after daemon loss'
assert b'System credential store unavailable or locked' in lost.stderr, 'Unexpected identity failure'
report = snapshot()
assert report['unlock_owner'] == 'replaced' and report['collection'] == 'locked', 'Daemon loss not reported'
assert files(config) == saved, 'Saved profile or peer trust changed'
assert files(keyrings) == stored, 'Stored key material changed'
print('Forced daemon loss passed: identity open failed closed, profile, peer pin and keyring unchanged: '
      + json.dumps(report, sort_keys=True))
PY
