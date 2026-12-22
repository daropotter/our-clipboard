#!/usr/bin/env python3
"""`client run` end to end: private keyring, real WSS relay and two X11 clipboards.

Every process, key, approval and clipboard belongs to this disposable container.
"""
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, "/")
from peer_pin_scenario import rendezvous

binary, helper = sys.argv[1:3]
PORT = 443
TTL_MS = 15000
DISPLAYS = {"a": ":91", "b": ":92"}
children, handles = [], []
current_step = "setup"
root = None


def step(name):
    """Fixed names only, never observed data."""
    global current_step
    current_step = name
    print("client scenario: " + name, flush=True)


def wait_for(check, what, seconds=15):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.05)
    raise AssertionError(f"{current_step}: timed out waiting for {what}")


def spawn(args, *, env=None, log=None, out=None, stdin=subprocess.DEVNULL):
    streams = []
    for path in (out, log):
        if path:
            streams.append(open(path, "wb"))
            handles.append(streams[-1])
        else:
            streams.append(subprocess.DEVNULL)
    child = subprocess.Popen(args, env=env, stdin=stdin, stdout=streams[0], stderr=streams[1])
    children.append(child)
    return child


def display_env(display, base):
    env = dict(base, DISPLAY=display, XDG_SESSION_TYPE="x11")
    env.pop("WAYLAND_DISPLAY", None)
    env.pop("WAYLAND_SOCKET", None)
    return env


def clipboard(side, mode):
    return [helper, "--replace-clipboard", mode], display_env(DISPLAYS[side], os.environ)


def inspect(side, mode):
    args, env = clipboard(side, mode)
    return subprocess.run(args, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          timeout=5).returncode == 0


def seed(side, mode):
    args, env = clipboard(side, mode)
    spawn(args, env=env)


class Client:
    """One `client run` under strace; `name` keeps its files apart."""
    def __init__(self, name, side, env, *, peer="remote"):
        self.name, self.side = name, side
        settings = root / f"{name}.json"
        settings.write_text(json.dumps({
            "version": 1, "relay": f"wss://127.0.0.1:{PORT}/our-clipboard/v1", "relay_ca": "relay.pem",
            "approved_pair": True, "identity_profile": "pilot-" + side, "peer_name": peer,
            "max_drift_ppm": 1000, "clock_granularity_ms": 1, "ttl_ms": TTL_MS,
            "pause_file": f"{name}.pause", "status_json": True,
        }))
        settings.chmod(0o600)
        self.trace = root / f"{name}.trace"
        self.log_path = root / f"{name}.log"
        self.status_path = root / f"{name}.jsonl"
        self.process = spawn(["strace", "-f", "-qq", "-e", "trace=listen,connect", "-o", str(self.trace),
                              binary, "client", "run", "--config", str(settings), "--replace-clipboard"],
                             env=display_env(DISPLAYS[side], env), log=self.log_path, out=self.status_path)

    def log(self, label):
        return self.log_path.read_text().count(label) if self.log_path.exists() else 0

    def records(self):
        text = self.status_path.read_text() if self.status_path.exists() else ""
        return [json.loads(line) for line in text.splitlines(True) if line.endswith("\n")]

    def states(self):
        return [r["state"] for r in self.records() if "state" in r]

    def state(self):
        states = self.states()
        return states[-1] if states else None

    def wait_state(self, state, seconds=15, *, times=1):
        def check():
            assert self.process.poll() is None, f"{current_step}: {self.name} exited"
            return self.states().count(state) >= times
        wait_for(check, f"{self.name} state {state} x{times}", seconds)

    def wait_log(self, label, times=1, seconds=15):
        wait_for(lambda: self.log(label) >= times, f"{self.name} log '{label}' x{times}", seconds)

    def relay_connections(self):
        lines = self.trace.read_text().splitlines()
        return sum("connect(" in line and f"htons({PORT})" in line for line in lines)

    def checked(self):
        """Never a listener, and only content-free records."""
        assert "listen(" not in self.trace.read_text(), f"{current_step}: {self.name} tried to listen"
        for record in self.records():
            assert record["version"] == 1, f"{current_step}: unexpected version"
            assert set(record) in ({"version", "state"}, {"version", "state", "retry_in_ms"},
                                   {"version", "event"}), f"{current_step}: unexpected fields"
        for text in ("Synthetic Our Clipboard", "Synthetic reply"):
            assert not self.log(text) and text not in self.status_path.read_text(), f"{current_step}: text logged"

    def kill(self):
        """SIGKILL the client itself: killing strace would only detach from it."""
        tracer = self.process.pid
        found = [int(stat.parent.name) for stat in Path("/proc").glob("[0-9]*/stat")
                 if stat.read_text().rsplit(")", 1)[1].split()[1] == str(tracer)]
        assert len(found) == 1, f"{current_step}: traced client not found"
        os.kill(found[0], signal.SIGKILL)
        self.process.wait(timeout=5)
        self.checked()

    def pause(self):
        (root / f"{self.name}.pause").touch()
        try:
            code = self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            raise AssertionError(f"{current_step}: {self.name} ignored Pause")
        assert code == 0, f"{current_step}: {self.name} exit {code}"
        assert self.state() == "paused", f"{current_step}: {self.name} did not report Pause"
        self.checked()


class Relay:
    def __init__(self, env, token):
        self.env, self.token, self.process = env, token, None

    def start(self, token=None):
        self.process = spawn([binary, "relay", "--listen", f"127.0.0.1:{PORT}", "--tls-cert", str(root / "relay.pem"),
                              "--tls-key", str(root / "relay.key")],
                             env=dict(self.env, OUR_CLIPBOARD_RELAY_TOKEN=token or self.token), log=root / "relay.log")
        def listening():
            assert self.process.poll() is None, f"{current_step}: relay exited"
            try:
                with socket.create_connection(("127.0.0.1", PORT), timeout=0.1):
                    return True
            except OSError:
                return False
        wait_for(listening, "relay listening")

    def stop(self):
        self.process.terminate()
        self.process.wait(timeout=5)


def approve(env):
    """Initialize disposable identities and approve them from real signed offers."""
    room = secrets.token_hex(32)
    fingerprints = {}
    for who in ("a", "b", "other"):
        result = subprocess.run([binary, "identity", "init", "--profile", "pilot-" + who],
                                env=env, capture_output=True, timeout=10)
        assert result.returncode == 0, "identity initialization failed"
        fingerprints[who] = result.stdout.decode().splitlines()[0].split(": ", 1)[1]
    # `other` issues its offer as side b, so that side a can approve it.
    for who, side in (("a", "a"), ("b", "b"), ("other", "b")):
        offer = root / f"{who}.offer"
        maker = spawn([binary, "pilot", "--replace-clipboard", "--relay", f"wss://127.0.0.1:{PORT}/our-clipboard/v1",
                       "--room", room, "--side", side, "--identity-profile", "pilot-" + who, "--offer", str(offer),
                       "--peer-offer", str(root / "never.offer"), "--max-drift-ppm", "1000",
                       "--clock-granularity-ms", "1"], env=display_env(":91", env))
        wait_for(lambda: offer.exists() and len(offer.read_bytes()) > 154
                 and len(offer.read_bytes()) == 154 + int.from_bytes(offer.read_bytes()[86:90], "big"), "signed offer")
        maker.kill()
        maker.wait()
    for own, name, peer, side in (("a", "remote", "b", "b"), ("b", "remote", "a", "a"), ("a", "wrong", "other", "b")):
        result = subprocess.run([binary, "peer", "trust", "--profile", "pilot-" + own, "--name", name, "--offer",
                                 str(root / f"{peer}.offer"), "--room", room, "--side", side], env=env,
                                input=(fingerprints[peer] + "\n").encode(), capture_output=True, timeout=10)
        assert result.returncode == 0, "peer approval failed"


def copies_both_ways(a, b):
    applied = {c: c.log("Applied peer event.") for c in (a, b)}
    seed("a", "seed-request")
    wait_for(lambda: inspect("b", "inspect-request"), "copy from a to b", 8)
    b.wait_log("Applied peer event.", applied[b] + 1)
    seed("b", "seed-response")
    wait_for(lambda: inspect("a", "inspect-response"), "copy from b to a", 8)
    a.wait_log("Applied peer event.", applied[a] + 1)


def scenario(env, relay):
    step("start-with-a-killed-waiter")
    seed("a", "seed-request")
    seed("b", "seed-response")
    wait_for(lambda: inspect("a", "inspect-request") and inspect("b", "inspect-response"), "startup clipboards")
    stopped = Client("a-stopped", "a", env)
    stopped.wait_state("waiting_for_peer")
    stopped.kill()
    # Its room entry stays at the relay; the next process must get past it.
    a = Client("a", "a", env)
    a.wait_state("backoff")
    time.sleep(30)
    assert a.process.poll() is None, f"{current_step}: first client gave up"
    assert "synchronizing" not in a.states(), f"{current_step}: connected without a peer"

    step("peer-arrives-30s-later")
    b = Client("b", "b", env)
    a.wait_state("ready", 60)
    b.wait_state("ready", 60)
    assert inspect("a", "inspect-request") and inspect("b", "inspect-response"), "startup contents propagated"
    copies_both_ways(a, b)

    step("relay-restart-copy-within-ttl")
    relay.stop()
    a.wait_state("disconnected")
    b.wait_state("disconnected")
    selected = a.log("New local copy selected.")
    seed("a", "seed-request")
    a.wait_log("New local copy selected.", selected + 1)
    relay.start()
    wait_for(lambda: inspect("b", "inspect-request"), "offline copy after relay restart", TTL_MS / 1000)
    a.wait_log("RECONNECTED:")
    b.wait_log("RECONNECTED:")

    step("relay-restart-copy-past-ttl")
    relay.stop()
    a.wait_log("DISCONNECTED:", 2)
    b.wait_log("DISCONNECTED:", 2)
    expired = a.log("Latest local event expired")
    seed("a", "seed-response")
    a.wait_log("Latest local event expired", expired + 1, TTL_MS / 1000 + 10)
    relay.start()
    a.wait_log("RECONNECTED:", 2, 40)
    b.wait_log("RECONNECTED:", 2, 40)
    time.sleep(1)
    assert inspect("b", "inspect-request"), "expired text was delivered with a new lifetime"
    for client in (a, b):
        assert client.log("Authenticated pilot connected.") == 1, f"{current_step}: session was recreated"
        assert client.log("PEER SESSION REPLACED:") == 0, f"{current_step}: peer session changed"
    copies_both_ways(a, b)

    step("relay-token-changes-under-a-live-session")
    relay.stop()
    a.wait_log("DISCONNECTED:", 3)
    b.wait_log("DISCONNECTED:", 3)
    relay.start(secrets.token_hex(32))
    a.wait_state("relay_access_denied", 30)
    b.wait_state("relay_access_denied", 30)
    before = a.relay_connections()
    time.sleep(10)
    assert a.relay_connections() == before, f"{current_step}: refused credential retried within 10 s"
    relay.stop()
    relay.start()
    a.wait_log("RECONNECTED:", 3, 90)
    b.wait_log("RECONNECTED:", 3, 90)
    assert a.log("Authenticated pilot connected.") == 1, f"{current_step}: session was recreated"

    step("peer-process-restart")
    b.kill()
    a.wait_log("DISCONNECTED:", 4)
    seed("b", "seed-response")
    selected = a.log("New local copy selected.")
    seed("a", "seed-request")
    a.wait_log("New local copy selected.", selected + 1)
    b = Client("b-restarted", "b", env)
    a.wait_log("PEER SESSION REPLACED:", 1, 60)
    a.wait_log("RECONNECTED:", 4, 60)
    b.wait_state("ready", 60)
    time.sleep(1)
    assert inspect("b", "inspect-response"), "pre-restart text reached the restarted peer"
    assert b.log("Applied") == 0 and b.log("Peer event") == 0, f"{current_step}: backlog was sent"
    copies_both_ways(a, b)
    assert a.log("Authenticated pilot connected.") == 1, f"{current_step}: survivor recreated its session"

    step("pause-both")
    a.pause()
    b.pause()

    step("wrong-pin")
    relay.stop()
    relay.start()
    seed("a", "seed-request")
    seed("b", "seed-response")
    wait_for(lambda: inspect("a", "inspect-request") and inspect("b", "inspect-response"), "reseeded clipboards")
    wrong = Client("a-wrong-pin", "a", env, peer="wrong")
    right = Client("b-right-pin", "b", env)
    wrong.wait_state("waiting_for_peer")
    right.wait_state("waiting_for_peer")
    time.sleep(TTL_MS / 1000 + 3)
    for client in (wrong, right):
        assert client.state() == "waiting_for_peer", f"{current_step}: {client.name} left the waiting state"
        assert not client.log("SAVED PEER VERIFIED"), f"{current_step}: wrong pin connected"
    wrong.pause()
    right.pause()
    assert inspect("a", "inspect-request") and inspect("b", "inspect-response"), "wrong pin changed a clipboard"

    step("unapproved-key-in-the-pair-room")
    relay.stop()
    relay.start()
    config = Path(env["OUR_CLIPBOARD_CONFIG_DIR"])
    # The victim is the TLS server: as TLS client it could see only the hang-up.
    victim = "a" if rendezvous(config, "pilot-a", "pilot-b")[1] == "b" else "b"
    other = "b" if victim == "a" else "a"
    room, side = rendezvous(config, "pilot-" + other, "pilot-" + victim)
    client = Client("victim", victim, env)
    client.wait_state("waiting_for_peer")
    decoy = root / "decoy.offer"
    pilot = [binary, "pilot", "--replace-clipboard", "--relay", f"wss://127.0.0.1:{PORT}/our-clipboard/v1",
             "--relay-ca", str(root / "relay.pem"), "--max-drift-ppm", "1000", "--clock-granularity-ms", "1",
             "--side", side]
    maker = spawn([*pilot, "--room", "1" * 64, "--offer", str(decoy), "--peer-offer", str(root / "never.offer")],
                  env=display_env(":91", env))
    wait_for(lambda: decoy.exists() and len(decoy.read_bytes()) > 9
             and len(decoy.read_bytes()) == 9 + int.from_bytes(decoy.read_bytes()[5:9], "big"), "decoy offer")
    maker.kill()
    maker.wait()
    intruder = spawn([*pilot, "--room", room, "--offer", str(root / "intruder.offer"), "--peer-offer", str(decoy)],
                     env=display_env(":91", env), stdin=subprocess.PIPE)
    intruder.stdin.write(("sha256:" + hashlib.sha256(decoy.read_bytes()).hexdigest() + "\n").encode())
    intruder.stdin.close()
    client.wait_state("peer_rejected")
    assert intruder.wait(timeout=10) == 2, "intruder was accepted"
    assert not client.log("SAVED PEER VERIFIED"), "unapproved key got a session"
    record = [r for r in client.records() if r.get("state") == "peer_rejected"][0]
    assert 22500 <= record["retry_in_ms"] <= 30000, "refused peer retried quickly"
    client.pause()

    step("wrong-token-from-the-start")
    started = time.monotonic()
    client = Client("a-wrong-token", "a", dict(env, OUR_CLIPBOARD_RELAY_TOKEN=secrets.token_hex(32)))
    client.wait_state("relay_access_denied")
    time.sleep(75 - (time.monotonic() - started))
    attempts = client.relay_connections()
    refused = client.states().count("relay_access_denied")
    delays = [r["retry_in_ms"] for r in client.records() if r.get("state") == "relay_access_denied"]
    # Delays of 22.5-30 s, then 45-60 s: two or three attempts in 75 s.
    assert 2 <= attempts <= 3 and refused in (attempts, attempts - 1), f"{attempts} attempts, {refused} refusals"
    assert 22500 <= delays[0] <= 30000 and 45000 <= delays[1] <= 60000, "unexpected backoff"
    client.pause()


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    try:
        assert os.environ.get("OUR_CLIPBOARD_PRIVATE_KEYRING_BUS") == "1", "private keyring required"
        for side, display in DISPLAYS.items():
            spawn(["Xvfb", display, "-screen", "0", "1280x720x24", "-nolisten", "tcp"])
            wait_for(lambda: inspect(side, "check-display"), "display ready")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1",
                        "-keyout", str(root / "relay.key"), "-out", str(root / "relay.pem"), "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=IP:127.0.0.1", "-addext", "basicConstraints=critical,CA:FALSE",
                        "-addext", "keyUsage=critical,digitalSignature", "-addext", "extendedKeyUsage=serverAuth"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        (root / "relay.key").chmod(0o600)
        token = secrets.token_hex(32)
        env = dict(os.environ, OUR_CLIPBOARD_RELAY_TOKEN=token)
        relay = Relay(env, token)
        relay.start()
        step("approve-peers")
        approve(env)
        scenario(env, relay)
        print("Client scenario passed: late peer, killed waiter, relay restart with original TTL, token change, "
              "peer restart, wrong pin, unapproved key, wrong token backoff and no listen syscall.")
    except Exception:
        # Statuses and diagnostics are content-free.
        print("client scenario failed at step: " + current_step, file=sys.stderr)
        for path in sorted([*root.glob("*.log"), *root.glob("*.jsonl")]):
            print(f"--- {path.name}\n{path.read_text()[-4000:]}", file=sys.stderr)
        raise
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
