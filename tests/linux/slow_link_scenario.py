#!/usr/bin/env python3
"""Two pilots over a real WSS relay on a slow link, in a disposable container with NET_ADMIN.

`slow_link_scenario.py PILOT HELPER DELAY_MS ready|refused|short-ttl`: netem delays every loopback packet by
DELAY_MS. A clock probe crosses the loopback four times (device, relay, device and back), so its
round trip is a little more than four delays. X11 uses Unix sockets and is not delayed.
"""
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

binary, helper = sys.argv[1:3]
delay_ms, expected = int(sys.argv[3]), sys.argv[4]
assert expected in ("ready", "refused", "short-ttl")
PORT = 443
TTL_MS = 1000 if expected == "short-ttl" else 3000
DISPLAYS = {"a": ":91", "b": ":92"}
children, handles = [], []
current_step = "setup"
started = time.monotonic()


def step(name):
    """Fixed names only, never observed data."""
    global current_step
    current_step = name


def spawn(args, *, env=None, log=None, out=None, stdin=subprocess.DEVNULL):
    streams = []
    for path in (out, log):
        streams.append(open(path, "wb") if path else subprocess.DEVNULL)
        if path:
            handles.append(streams[-1])
    child = subprocess.Popen(args, env=env, stdin=stdin, stdout=streams[0], stderr=streams[1])
    children.append(child)
    return child


def wait_for(check, name, seconds=10):
    step(name)
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.05)
    raise AssertionError(name + ": timed out; clipboard content omitted")


def clipboard(side, mode):
    env = {"DISPLAY": DISPLAYS[side], "XDG_SESSION_TYPE": "x11"}
    return [helper, "--replace-clipboard", mode], env


def inspect(side, mode):
    args, env = clipboard(side, mode)
    return subprocess.run(args, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          timeout=5).returncode == 0


def seed(side, mode):
    args, env = clipboard(side, mode)
    spawn(args, env=env)


def listening():
    with socket.socket() as probe:
        probe.settimeout(5)
        return probe.connect_ex(("127.0.0.1", PORT)) == 0


def finish(pilots):
    step("pause")
    for side, pilot in pilots.items():
        (root / f"{side}.pause").touch()
        assert pilot.wait(timeout=5) == 0, "Pause failed"
    print(f"Slow link passed: {delay_ms} ms per direction, {expected}.")


def main(root):
    for display in DISPLAYS.values():
        spawn(["Xvfb", display, "-screen", "0", "640x480x24", "-nolisten", "tcp"])
    wait_for(lambda: all(inspect(side, "check-display") for side in DISPLAYS), "displays")
    cert, key = root / "relay.pem", root / "relay.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1",
                    "-keyout", str(key), "-out", str(cert), "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost", "-addext", "basicConstraints=critical,CA:FALSE",
                    "-addext", "keyUsage=critical,digitalSignature", "-addext", "extendedKeyUsage=serverAuth"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    key.chmod(0o600)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(root), "XDG_SESSION_TYPE": "x11",
           "OUR_CLIPBOARD_RELAY_TOKEN": secrets.token_hex(32)}
    spawn([binary, "relay", "--listen", f"127.0.0.1:{PORT}", "--tls-cert", str(cert),
           "--tls-key", str(key)], env=env, log=root / "relay.log")
    wait_for(listening, "relay")
    step("netem")
    subprocess.run(["tc", "qdisc", "add", "dev", "lo", "root", "netem", "delay", f"{delay_ms}ms"], check=True)

    seed("a", "seed-request")
    seed("b", "seed-response")
    wait_for(lambda: inspect("a", "inspect-request") and inspect("b", "inspect-response"), "startup-clipboards")
    room = secrets.token_hex(32)
    pilots = {}
    for side, peer in (("a", "b"), ("b", "a")):
        pilots[side] = spawn(
            [binary, "pilot", "--replace-clipboard", "--status-json",
             "--relay", f"wss://localhost:{PORT}/our-clipboard/v1", "--relay-ca", str(cert),
             "--room", room, "--side", side, "--offer", str(root / f"{side}.offer"),
             "--peer-offer", str(root / f"{peer}-for-{side}.offer"), "--seconds", "90",
             "--ttl-ms", str(TTL_MS), "--idle-file", str(root / f"{side}.idle"),
             "--pause-file", str(root / f"{side}.pause"),
             "--max-drift-ppm", "1000", "--clock-granularity-ms", "1"],
            env=dict(env, DISPLAY=DISPLAYS[side]), stdin=subprocess.PIPE,
            log=root / f"{side}.log", out=root / f"{side}.jsonl")

    def offer(side):
        path = root / f"{side}.offer"
        data = path.read_bytes() if path.exists() else b""
        return data if len(data) >= 10 and len(data) == 9 + int.from_bytes(data[5:9], "big") else None

    wait_for(lambda: offer("a") and offer("b"), "offers")
    for side, peer in (("a", "b"), ("b", "a")):
        shutil.copyfile(root / f"{peer}.offer", root / "offer.tmp")
        (root / "offer.tmp").replace(root / f"{peer}-for-{side}.offer")
        fingerprint = "sha256:" + hashlib.sha256(offer(peer)).hexdigest()
        pilots[side].stdin.write((fingerprint + "\n").encode())
        pilots[side].stdin.close()

    def log(side):
        return (root / f"{side}.log").read_text()

    def records(side):
        # The pilot may be in the middle of its latest line.
        lines = (root / f"{side}.jsonl").read_text().splitlines(True)
        return [json.loads(line) for line in lines if line.endswith("\n")]

    def states(side):
        return [r["state"] for r in records(side) if "state" in r]

    def events(side, name):
        return sum(r.get("event") == name for r in records(side))

    def running():
        assert all(p.poll() is None for p in pilots.values()), "A pilot ended"
        return True

    wait_for(lambda: all("synchronizing" in states(side) for side in pilots), "connected", 30)
    connected = time.monotonic()
    if expected == "refused":
        step("never-ready")
        while time.monotonic() - connected < TTL_MS / 1000 + 12:
            running()
            assert not any("ready" in states(side) for side in pilots), "Accepted a round trip over the limit"
            time.sleep(0.2)
        seed("a", "seed-request")
        time.sleep(3)
        assert inspect("b", "inspect-response"), "Text passed without a clock sample"
        for side in pilots:
            assert states(side)[-1] == "synchronizing", "Unexpected waiting state"
            print(f"{side} while it waits: {json.dumps(records(side)[-2:])}; stderr: {log(side).splitlines()[-1]}")
            assert events(side, "clock_round_trip_too_long") == 1, "The reason was not reported once"
            assert "CLOCK: " in log(side), "No diagnostic"
    else:
        wait_for(lambda: running() and all(states(side)[-1] == "ready" for side in pilots), "both-ready",
                 TTL_MS / 1000 + 12)
        ready_after = time.monotonic() - connected
        assert inspect("a", "inspect-request") and inspect("b", "inspect-response"), "Startup contents propagated"
        if expected == "short-ttl":
            wait_for(lambda: all(events(side, "ttl_too_short_for_link") for side in pilots), "short-ttl-reported")
            seed("a", "seed-request")
            wait_for(lambda: events("a", "local_event_expired") == 1, "expired-at-source", 6)
            time.sleep(1)
            assert inspect("b", "inspect-response"), "Text of uncertain age was applied"
            assert all(events(side, "ttl_too_short_for_link") == 1 for side in pilots), "Reported again"
            return finish(pilots)
        seed("a", "seed-request")
        wait_for(lambda: inspect("b", "inspect-request"), "copy-a-to-b", 5)
        wait_for(lambda: events("a", "peer_application_confirmed") == 1, "receipt-a", 5)
        seed("b", "seed-response")
        wait_for(lambda: inspect("a", "inspect-response"), "copy-b-to-a", 5)
        wait_for(lambda: events("b", "peer_application_confirmed") == 1, "receipt-b", 5)
        # A copy which B holds past its TTL while Idle is never applied.
        (root / "b.idle").touch()
        wait_for(lambda: states("b")[-1] == "idle", "idle")
        seed("a", "seed-request")
        wait_for(lambda: events("b", "peer_buffered_idle") >= 1, "buffered-while-idle", 5)
        wait_for(lambda: events("a", "local_event_expired") == 1, "expired-at-source", 6)
        time.sleep(0.5)
        (root / "b.idle").unlink()
        wait_for(lambda: states("b")[-1] == "ready", "active")
        time.sleep(1)
        assert inspect("b", "inspect-response"), "An expired copy was applied"
        # The session still works.
        seed("a", "seed-request")
        wait_for(lambda: inspect("b", "inspect-request"), "copy-after-expiry", 5)
        assert events("b", "local_applied") == 2, "Unexpected number of applications"
        assert not any(events(side, "ttl_too_short_for_link") for side in pilots), "False alarm"
        print(f"Ready {ready_after:.1f} s after connecting (quiet period {TTL_MS / 1000:.0f} s).")
    finish(pilots)


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    try:
        main(root)
    except Exception as error:
        print(f"Slow link failure: step {current_step} after {time.monotonic() - started:.1f} s: "
              f"{type(error).__name__}: {error}", file=sys.stderr)
        for name in ("a", "b"):
            for suffix in ("log", "jsonl"):
                path = root / f"{name}.{suffix}"
                if path.exists():
                    print(f"{path.name}:\n{path.read_text()}", file=sys.stderr)
        raise SystemExit(1)
    finally:
        for child in reversed(children):
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        for handle in handles:
            handle.close()
