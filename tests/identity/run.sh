#!/bin/bash
set -euo pipefail
if [ "${OUR_CLIPBOARD_PRIVATE_KEYRING_BUS:-}" != 1 ]; then
    export OUR_CLIPBOARD_PRIVATE_KEYRING_BUS=1
    export XDG_RUNTIME_DIR="$(mktemp -d)"
    exec dbus-run-session -- bash "$0" "$@"
fi
# Only a disposable encrypted test collection is unlocked. No password goes to logs.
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
if "$1" --ignored --test-threads=1; then
    exit 0
else
    identity_test_status=$?
fi
python3 /credential_probe.py || true
exit "$identity_test_status"
