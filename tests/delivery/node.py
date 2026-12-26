#!/usr/bin/env python3
"""One computer of the delivery fixture: its own credential store, X11 clipboard and client.

Driven by fixture.py: one JSON request per line on stdin, one JSON answer per line on stdout.
Every request returns at once; the waiting is done by the caller. Clipboard text is taken in and
compared here, and never written to an answer.
"""
import json
import os
from pathlib import Path
import pty
import re
import secrets
import select
import subprocess
import sys
import tempfile
import time

if os.environ.get("OUR_CLIPBOARD_PRIVATE_KEYRING_BUS") != "1":
    os.environ.update(OUR_CLIPBOARD_PRIVATE_KEYRING_BUS="1",
                      XDG_RUNTIME_DIR=tempfile.mkdtemp(), OUR_CLIPBOARD_CONFIG_DIR=tempfile.mkdtemp())
    os.execvp("dbus-run-session", ["dbus-run-session", "--", "python3", *sys.argv])
os.environ.update(DISPLAY=":99", XDG_SESSION_TYPE="x11")
runtime = Path(os.environ["XDG_RUNTIME_DIR"])
os.environ["OUR_CLIPBOARD_KEYRING_OWNER_FILE"] = str(runtime / "keyring-owner")
quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "timeout": 30, "check": True}
subprocess.run(["gnome-keyring-daemon", "--unlock", "--components=secrets"],
               input=secrets.token_urlsafe(32).encode() + b"\n", **quiet)
subprocess.run(["python3", "/credential_probe.py", "--record-owner"], **quiet)
devnull = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
xvfb = subprocess.Popen(["Xvfb", ":99", "-screen", "0", "640x480x24", "-nolisten", "tcp"], **devnull)
BINARY = "/pilot"
client, pairing = None, None
log_path, status_path = runtime / "client.log", runtime / "client.jsonl"


def set_clipboard(text):
    """xclip stays in the background and serves the selection, like an application which copied."""
    subprocess.run(["xclip", "-selection", "clipboard", "-i"], input=text.encode(), stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=20, check=True)


def clipboard_is(text):
    result = subprocess.run(["xclip", "-selection", "clipboard", "-o"], stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=20)
    return result.returncode == 0 and result.stdout == text.encode()


def long_text(token, size):
    """Synthetic text of so many bytes. The token is in each line, so it is not in the output of a client
    which prints any part of the text."""
    line = f"{token} {{:08}}\n"
    count = size // len(line.format(0)) + 1
    return "".join(line.format(n) for n in range(count))[:size]


def command(args):
    result = subprocess.run([BINARY, *args], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    return {"exit": result.returncode, "screen": result.stdout, "notes": result.stderr}


class Pairing:
    """`pair ...` in its own terminal, with standard error apart from it."""

    def __init__(self, args):
        self.terminal, follower = pty.openpty()
        self.screen = b""
        self.notes = runtime / "pair.log"
        with open(self.notes, "wb") as notes:
            self.process = subprocess.Popen([BINARY, "pair", *args], stdin=follower, stdout=follower, stderr=notes,
                                            start_new_session=True)
        os.close(follower)

    def read(self):
        while select.select([self.terminal], [], [], 0)[0]:
            try:
                data = os.read(self.terminal, 4096)
            except OSError:  # the command has ended
                break
            if not data:
                break
            self.screen += data
        return {"screen": self.screen.decode(errors="replace"), "notes": self.notes.read_text(),
                "exit": self.process.poll()}


def handle(request):
    global client, pairing
    operation = request.pop("do")
    if operation == "command":
        return command(request["args"])
    if operation == "pair":
        pairing = Pairing(request["args"])
        return {}
    if operation == "pair_read":
        return pairing.read()
    if operation == "pair_type":
        os.write(pairing.terminal, request["text"].encode() + b"\n")
        return {}
    if operation == "ca":
        # The relay's public certificate, for `pair` and `client run`.
        for directory in (Path("/tmp"), runtime):
            (directory / "relay.pem").write_text(request["ca"])
        return {}
    if operation == "start":
        assert client is None or client.poll() is not None, "a client already runs"
        settings = runtime / "client.json"
        settings.write_text(json.dumps(dict(request["settings"], relay_ca="relay.pem")))
        settings.chmod(0o600)
        clipboard, env = "--replace-clipboard", dict(os.environ)
        if request.get("without_clipboard"):
            # A Wayland session without a compositor, where every other client refuses to start.
            clipboard, env["XDG_SESSION_TYPE"] = "--no-clipboard", "wayland"
            del env["DISPLAY"]
        with open(log_path, "wb") as log, open(status_path, "wb") as status:
            client = subprocess.Popen([BINARY, "client", "run", "--config", str(settings), clipboard],
                                      stdin=subprocess.DEVNULL, stdout=status, stderr=log, env=env)
        return {}
    if operation == "client":
        read = lambda path: path.read_text() if path.exists() else ""
        lines = read(status_path).splitlines(True)
        return {"exit": None if client is None else client.poll(), "log": read(log_path),
                "records": [json.loads(line) for line in lines if line.endswith("\n")]}
    if operation == "marker":
        path = runtime / {"idle": "idle", "pause": "pause"}[request["name"]]
        path.touch() if request["present"] else path.unlink(missing_ok=True)
        return {}
    if operation == "copy":
        set_clipboard(request["text"])
        return {}
    if operation in ("copy_long", "holds_long"):
        text = long_text(request["token"], request["size"])
        if operation == "copy_long":
            set_clipboard(text)
            return {}
        return {"holds": clipboard_is(text)}
    if operation == "holds":
        return {"holds": clipboard_is(request["text"])}
    raise AssertionError("unknown request")


until = time.monotonic() + 15
while True:  # the display is up once a text can be set and read back
    try:
        set_clipboard("delivery fixture startup")
        if clipboard_is("delivery fixture startup"):
            break
    except subprocess.SubprocessError:
        pass
    assert time.monotonic() < until, "no display"
    time.sleep(0.05)
print(json.dumps({"ready": True}), flush=True)
for line in sys.stdin:
    try:
        answer = handle(json.loads(line))
    except (AssertionError, OSError, subprocess.SubprocessError) as error:
        # Exception texts of subprocess carry arguments, never input.
        answer = {"error": f"{type(error).__name__}: {error}"}
    print(json.dumps(answer), flush=True)
