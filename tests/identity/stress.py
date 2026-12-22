"""Manual stress loop for the gnome-keyring client-registration race; not run in CI.

One unlocked private daemon, two identities, then ROUNDS pairs of concurrent
`identity show` processes (each process is one new Secret Service client). Stops
at the first daemon death or unavailable store. Prints one JSON line with counts.
Exit status: 0 no failure, 3 daemon death or unavailable store.
"""

import ctypes
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time


def main(binary, rounds):
    # As a subreaper this process sees how the daemon ended.
    ctypes.CDLL(None).prctl(36, 1, 0, 0, 0)
    subprocess.run(['gnome-keyring-daemon', '--unlock', '--components=secrets'],
                   input=secrets.token_urlsafe(32).encode() + b'\n',
                   capture_output=True, timeout=10, check=True)
    daemons = [int(p.name) for p in Path('/proc').glob('[0-9]*')
               if (p / 'cmdline').read_bytes().split(b'\0')[0].endswith(b'gnome-keyring-daemon')]
    assert len(daemons) == 1, 'Expected exactly one fixture daemon'

    def daemon_end():
        pid, status = os.waitpid(daemons[0], os.WNOHANG)
        if pid == 0:
            return None
        if os.WIFSIGNALED(status):
            return f'signal {os.WTERMSIG(status)}'
        return f'exit {os.WEXITSTATUS(status)}'

    def client(action, profile):
        return subprocess.Popen([binary, 'identity', action, '--profile', profile],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    time.sleep(1)  # Let the daemon take its bus name.
    profiles = ('stress-a', 'stress-b')
    for profile in profiles:
        assert client('init', profile).wait(30) == 0, 'Could not initialize'

    clients = 0
    started = time.monotonic()
    for _ in range(rounds):
        processes = [client('show', profile) for profile in profiles]
        clients += len(processes)
        errors = [p.communicate(timeout=30)[1] for p in processes]
        failed = sum(p.returncode != 0 for p in processes)
        ended = daemon_end()
        if failed or ended:
            time.sleep(0.3)
            print(json.dumps({'clients': clients, 'failed': failed,
                              'unavailable': sum(b'unavailable' in e for e in errors),
                              'daemon': ended or daemon_end()}), flush=True)
            return 3
    print(json.dumps({'clients': clients, 'failed': 0, 'daemon': None,
                      'seconds': round(time.monotonic() - started)}))
    return 0


if __name__ == '__main__':
    if os.environ.get('OUR_CLIPBOARD_PRIVATE_KEYRING_BUS') != '1':
        os.environ['OUR_CLIPBOARD_PRIVATE_KEYRING_BUS'] = '1'
        os.environ['XDG_RUNTIME_DIR'] = tempfile.mkdtemp()
        os.environ['OUR_CLIPBOARD_CONFIG_DIR'] = tempfile.mkdtemp()
        os.execvp('dbus-run-session',
                  ['dbus-run-session', '--', sys.executable, __file__, *sys.argv[1:]])
    sys.exit(main(sys.argv[1], int(sys.argv[2])))
