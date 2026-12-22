"""Metadata probe for the disposable credential fixture, never secrets.

Only reads bus and collection metadata. `--record-owner` additionally writes the
initial owner's unique bus name to a private fixture file.
"""
import json
import os
import re
import stat
import subprocess
import sys
import time

BUS = "org.freedesktop.DBus"
BUS_PATH = "/org/freedesktop/DBus"
SERVICE = "org.freedesktop.secrets"
ROOT = "/org/freedesktop/secrets"
UNIQUE = r":[0-9]+\.[0-9]+"
OWNER_FILE = "OUR_CLIPBOARD_KEYRING_OWNER_FILE"


def _call(destination, path, method, *args):
    try:
        result = subprocess.run(
            ["gdbus", "call", "--session", "--dest", destination, "--object-path", path,
             "--method", method, "--timeout", "2", *args],
            capture_output=True, text=True, timeout=3,
        )
        return result.stdout if result.returncode == 0 and len(result.stdout) <= 4096 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def _match(pattern, text):
    return re.fullmatch(pattern, text.strip()) if isinstance(text, str) else None


def _private():
    address = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
    return (os.environ.get("OUR_CLIPBOARD_PRIVATE_KEYRING_BUS") == "1" and bool(address)
            and all(part.startswith("unix:") for part in address.split(";")))


def _has_owner(call):
    present = _match(r"\((true|false),\)", call(BUS, BUS_PATH, BUS + ".NameHasOwner", SERVICE))
    return None if present is None else present[1] == "true"


def _owner(call):
    owner = _match(r"\('(" + UNIQUE + r")',\)", call(BUS, BUS_PATH, BUS + ".GetNameOwner", SERVICE))
    return None if owner is None else owner[1]


def record_owner(call=_call, wait=5.0, clock=time.monotonic, sleep=time.sleep):
    """Wait for the just-unlocked service to own its name and remember that owner.

    Returns False, without a usable record, on any doubt. An existing file is never
    overwritten, so a later replacement cannot become the recorded original.
    """
    path = os.environ.get(OWNER_FILE, "")
    if not _private() or not path:
        return False
    deadline = clock() + wait
    while True:
        owner = _owner(call) if _has_owner(call) else None
        if owner is not None:
            break
        if clock() >= deadline:
            return False
        sleep(0.05)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as file:
            file.write(owner)
    except OSError:
        return False
    return True


def _recorded_owner():
    path = os.environ.get(OWNER_FILE, "")
    if not path:
        return None
    try:
        # Never block on, or follow a link to, something other than our own record.
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb") as file:
            if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
                return None
            owner = file.read(65).decode("ascii")
    except (OSError, UnicodeError):
        return None
    return owner if len(owner) <= 64 and re.fullmatch(UNIQUE, owner) else None


def snapshot(call=_call):
    private = _private()
    unchecked = "unknown" if private else "not_checked"
    result = {"private_fixture": private, "service": unchecked,
              "collection": "not_checked", "owner_changed": None, "unlock_owner": unchecked}
    if not private:
        return result
    recorded = _recorded_owner()

    def compare(owner):
        if recorded is not None:
            result["unlock_owner"] = "same" if owner == recorded else "replaced"

    try:
        present = _has_owner(call)
        if present is None:
            return result
        if not present:
            result["service"] = "absent"
            if recorded is not None:
                result["unlock_owner"] = "missing"
            return result
        result["service"] = "present"
        owner = _owner(call)
        if owner is None:
            result["service"] = "unknown"
            return result
        compare(owner)
        # Unique destinations cannot activate a replacement well-known service.
        result["collection"] = "unknown"
        alias = _match(r"\(objectpath '(/[A-Za-z0-9_/]*)',\)",
                       call(owner, ROOT, "org.freedesktop.Secret.Service.ReadAlias", "default"))
        if alias is not None:
            if alias[1] == "/":
                result["collection"] = "missing"
            elif alias[1].startswith(ROOT + "/collection/"):
                locked = _match(r"\(<(true|false)>,\)",
                                call(owner, alias[1], "org.freedesktop.DBus.Properties.Get",
                                     "org.freedesktop.Secret.Collection", "Locked"))
                if locked is not None:
                    result["collection"] = "locked" if locked[1] == "true" else "unlocked"
        current = _owner(call)
        if current is not None:
            result["owner_changed"] = current != owner
            compare(current)
    except Exception:
        # Diagnostics must not mask the original test failure or print backend data.
        pass
    return result


if __name__ == "__main__":
    if sys.argv[1:] == ["--record-owner"]:
        if not record_owner():
            raise SystemExit("Disposable credential service owner could not be recorded")
        raise SystemExit(0)
    print(json.dumps(snapshot(), sort_keys=True))
