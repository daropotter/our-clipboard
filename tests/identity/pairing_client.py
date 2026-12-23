#!/usr/bin/env python3
"""One computer and its user in the pairing fixture; driven by run-pairing.py.

Reads one JSON request per line and answers each with one JSON line. Runs only in a
disposable container with its own credential store. The replies contain what the
terminal showed, so the container must run without a log driver.
"""
import json
import os
from pathlib import Path
import pty
import secrets
import signal
import subprocess
import sys
import tempfile
import termios
import threading
import time

BINARY = "/pilot"
SYNC = "fsync,fdatasync"
if os.environ.get("OUR_CLIPBOARD_PRIVATE_KEYRING_BUS") != "1":
    os.environ.update(OUR_CLIPBOARD_PRIVATE_KEYRING_BUS="1",
                      XDG_RUNTIME_DIR=tempfile.mkdtemp(), OUR_CLIPBOARD_CONFIG_DIR=tempfile.mkdtemp())
    os.execvp("dbus-run-session", ["dbus-run-session", "--", "python3", *sys.argv])
runtime = Path(os.environ["XDG_RUNTIME_DIR"])
os.environ["OUR_CLIPBOARD_KEYRING_OWNER_FILE"] = str(runtime / "keyring-owner")
quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "timeout": 30, "check": True}
subprocess.run(["gnome-keyring-daemon", "--unlock", "--components=secrets"],
               input=secrets.token_urlsafe(32).encode() + b"\n", **quiet)
subprocess.run(["python3", "/credential_probe.py", "--record-owner"], **quiet)


class Command:
    """`pair ...` in its own terminal, with standard error apart from it.

    `die_at_sync` kills it at that call. This tests the end of the process and the order of the
    calls, not a power failure: the kernel still writes what the process had written.
    """

    def __init__(self, number, args, die_at_sync):
        self.trace = runtime / f"{number}.trace"
        self.streams = {"screen": b"", "notes": b""}
        self.terminal, terminal = pty.openpty()
        # Without echo the screen contains only what the program writes.
        settings = termios.tcgetattr(terminal)
        settings[3] &= ~termios.ECHO
        termios.tcsetattr(terminal, termios.TCSANOW, settings)
        # Every durable step ends in one of these calls, all made by the main thread.
        crash = [] if die_at_sync is None else ["-e", f"inject={SYNC}:signal=SIGKILL:when={die_at_sync}"]
        self.process = subprocess.Popen(
            ["strace", "-f", "-qq", "-e", f"trace=listen,connect,{SYNC}", *crash, "-o", str(self.trace),
             BINARY, "pair", *args],
            stdin=terminal, stdout=terminal, stderr=subprocess.PIPE)
        os.close(terminal)
        self.readers = [threading.Thread(target=self.read, args=pair, daemon=True)
                        for pair in (("screen", self.terminal), ("notes", self.process.stderr.fileno()))]
        for reader in self.readers:
            reader.start()

    def read(self, stream, descriptor):
        while True:
            try:
                data = os.read(descriptor, 4096)
            except OSError:  # The terminal's other end is gone.
                return
            if not data:
                return
            self.streams[stream] += data

    def report(self):
        return {name: data.decode() for name, data in self.streams.items()}

    def wait_for(self, stream, text, times, timeout):
        until = time.monotonic() + timeout
        while self.streams[stream].decode().count(text) < times:
            if time.monotonic() > until:
                return self.report() | {"error": f"{text!r} did not appear"}
            time.sleep(0.02)
        return self.report()

    def finish(self, timeout):
        try:
            self.process.wait(timeout)
        except subprocess.TimeoutExpired:
            return {"error": "still running"}
        for reader in self.readers:
            reader.join(5)
        trace = self.trace.read_text()
        return self.report() | {"exit": self.process.returncode, "listened": "listen(" in trace,
                                "connected": "AF_INET" in trace}

    def syncs(self):
        """How many of these calls have been made so far."""
        return {"syncs": sum(" fsync(" in line or " fdatasync(" in line
                             for line in self.trace.read_text().splitlines())}

    def kill(self):
        """SIGKILL for the program itself: killing strace would only detach from it."""
        for stat in Path("/proc").glob("[0-9]*/stat"):
            try:
                parent = int(stat.read_text().rsplit(")", 1)[1].split()[1])
            except (OSError, IndexError):
                continue
            if parent == self.process.pid:
                os.kill(int(stat.parent.name), signal.SIGKILL)
                return {}
        return {"error": "not running"}


commands = []


def handle(request):
    operation = request.pop("do")
    if operation == "identity":
        result = subprocess.run([BINARY, "identity", "init", "--profile", request["profile"]],
                                capture_output=True, text=True, timeout=30)
        return {"exit": result.returncode, "screen": result.stdout}
    if operation == "group":
        result = subprocess.run([BINARY, "group", *request["args"]], capture_output=True, text=True, timeout=30)
        return {"exit": result.returncode, "screen": result.stdout, "notes": result.stderr}
    if operation == "files":
        profile = Path(os.environ["OUR_CLIPBOARD_CONFIG_DIR"]) / request["profile"]
        return {"files": sorted(str(p.relative_to(profile)) for p in profile.rglob("*") if p.is_file())}
    if operation == "run":
        commands.append(Command(len(commands), request["args"], request.get("die_at_sync")))
        return {"command": len(commands) - 1}
    if operation == "scan":
        texts = [text.encode() for text in request["texts"]]
        paths = [p for root in (runtime, Path(os.environ["OUR_CLIPBOARD_CONFIG_DIR"]))
                 for p in root.rglob("*") if p.is_file()]
        content = [p.read_bytes() for p in paths]
        return {"files": len(paths), "found": sum(text in data for text in texts for data in content)}
    command = commands[request.pop("command")]
    if operation == "type":
        os.write(command.terminal, request["text"].encode() + b"\n")
        return {}
    return {"wait_for": command.wait_for, "finish": command.finish, "kill": command.kill,
            "syncs": command.syncs}[operation](**request)


print(json.dumps({"ready": True}), flush=True)
for line in sys.stdin:
    print(json.dumps(handle(json.loads(line))), flush=True)
