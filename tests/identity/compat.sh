#!/bin/bash
# Manual cross-build check: identities created by an older build open unchanged
# with a newer one, and the reverse. Usage: compat.sh OLD_CLI NEW_CLI
set -euo pipefail
if [ "${OUR_CLIPBOARD_PRIVATE_KEYRING_BUS:-}" != 1 ]; then
    export OUR_CLIPBOARD_PRIVATE_KEYRING_BUS=1
    export XDG_RUNTIME_DIR="$(mktemp -d)"
    exec dbus-run-session -- bash "$0" "$@"
fi
python3 - "$1" "$2" <<'PY'
import re
import secrets
import subprocess
import sys
import tempfile
import time

old, new = sys.argv[1:]
SERVICE = 'org.daropotter.our-clipboard'
subprocess.run(['gnome-keyring-daemon', '--unlock', '--components=secrets'],
               input=secrets.token_urlsafe(32).encode() + b'\n',
               capture_output=True, timeout=10, check=True)
time.sleep(1)

def run(*args):
    return subprocess.run(args, capture_output=True, text=True, timeout=30, check=True).stdout

def call(path, method, *args):
    return run('gdbus', 'call', '--session', '--dest', 'org.freedesktop.secrets',
               '--object-path', path, '--method', method, *args)

def item(profile):
    """Path, label and attributes of the single item of a profile."""
    wanted = f"{{'service': '{SERVICE}', 'username': 'client-v1:{profile}'}}"
    found = call('/org/freedesktop/secrets', 'org.freedesktop.Secret.Service.SearchItems', wanted)
    paths = re.findall(r"'(/org/freedesktop/secrets/collection/[^']+)'", found)
    assert len(paths) == 1, 'Expected exactly one unlocked item'
    values = [call(paths[0], 'org.freedesktop.DBus.Properties.Get',
                   'org.freedesktop.Secret.Item', name) for name in ('Label', 'Attributes')]
    # Attribute order is not significant. The daemon itself adds `xdg:schema`
    # to some items (seen with identical builds on both sides), so skip it.
    attributes = dict(re.findall(r"'([^']*)': '([^']*)'", values[1]))
    attributes.pop('xdg:schema', None)
    return paths[0], values[0], sorted(attributes.items())

created = {}
for writer, reader, profile in ((old, new, 'from-old'), (new, old, 'from-new')):
    with tempfile.TemporaryDirectory() as config:
        environment = ['env', f'OUR_CLIPBOARD_CONFIG_DIR={config}']
        chosen = ['--profile', profile]
        first = run(*environment, writer, 'identity', 'init', *chosen)
        before = item(profile)
        for action in ('show', 'init'):
            assert run(*environment, reader, 'identity', action, *chosen) == first
        assert item(profile) == before, 'Stored item changed'
        created[profile] = (before[1].replace(profile, 'P'),
                            [(k, v.replace(profile, 'P')) for k, v in before[2]],
                            before[0].rsplit('/', 1)[0])
assert created['from-old'] == created['from-new'], f'Layouts differ: {created}'
print('Compatibility passed: old to new and new to old, same identity and item layout.')
PY
