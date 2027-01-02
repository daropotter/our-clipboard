#!/usr/bin/env python3
"""`client run` end to end: private keyring, real WSS relay and one X11 clipboard per device.

Every process, key, approval and clipboard belongs to this disposable container.
With OUR_CLIPBOARD_TEST_SCENARIO=group only the group part runs. OUR_CLIPBOARD_TEST_WAYLAND=1
then gives side a the native clipboard of a private headless Sway instead of X11, or of GNOME
with OUR_CLIPBOARD_TEST_COMPOSITOR=gnome. With OUR_CLIPBOARD_TEST_SCENARIO=gnome only two GNOME
sessions with a lock screen meet, each on its own buses.
"""
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import select
import secrets
import shutil
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, "/")
from peer_pin_scenario import rendezvous

binary, helper = sys.argv[1:3]
PORT = 443
TTL_MS = 15000
DISPLAYS = {"a": ":91", "b": ":92", "c": ":93", "d": ":94"}
GROUP_ONLY = os.environ.get("OUR_CLIPBOARD_TEST_SCENARIO") == "group"
WAYLAND = os.environ.get("OUR_CLIPBOARD_TEST_WAYLAND") == "1"
COMPOSITOR = os.environ.get("OUR_CLIPBOARD_TEST_COMPOSITOR", "sway")
GNOME_ONLY = os.environ.get("OUR_CLIPBOARD_TEST_SCENARIO") == "gnome"
native_env = {}  # Of the displays which are no X11 servers.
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


def run_as(user):
    """Arguments for `subprocess` to run something as another user, or as this one."""
    return dict(user=user, group=user, extra_groups=[]) if user else {}


def spawn(args, *, env=None, log=None, out=None, stdin=subprocess.DEVNULL, user=None):
    streams = []
    for path in (out, log):
        if path:
            streams.append(open(path, "wb"))
            handles.append(streams[-1])
        else:
            streams.append(subprocess.DEVNULL)
    child = subprocess.Popen(args, env=env, stdin=stdin, stdout=streams[0], stderr=streams[1],
                             **run_as(user))
    children.append(child)
    return child


def display_env(display, base):
    env = dict(base, DISPLAY=display, XDG_SESSION_TYPE="x11")
    env.pop("WAYLAND_DISPLAY", None)
    env.pop("WAYLAND_SOCKET", None)
    env.update(native_env.get(display, {}))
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


def relay_url():
    return f"wss://127.0.0.1:{PORT}/our-clipboard/v1"


def launch_file(name, side, *, peer="remote", saved=False, group=None, prefix="pilot", owner=None, more=()):
    """`group`: the prefix of the profiles of the group members, as `prefix` for a pair. `more`: other settings."""
    settings = root / f"{name}.json"
    data = {
        "version": 1, "approved_pair": True, "identity_profile": f"{prefix}-{side}", "peer_name": peer,
        "max_drift_ppm": 1000, "clock_granularity_ms": 1, "ttl_ms": TTL_MS,
        "pause_file": f"{name}.pause", "status_json": True,
    }
    if group:
        for field in ("approved_pair", "peer_name"):
            del data[field]
        data.update(group=True, identity_profile=f"{group}-{side}", idle_file=f"{name}.idle")
    data.update(more)
    if not saved:
        data.update(relay=relay_url(), relay_ca="relay.pem")
    settings.write_text(json.dumps(data))
    settings.chmod(0o600)
    if owner:
        shutil.chown(settings, owner)
    return settings


class Client:
    """One `client run` under strace; `name` keeps its files apart."""
    def __init__(self, name, side, env, *, peer="remote", saved=False, group=None, prefix="pilot", user=None, more=(),
                 command=("run",)):
        """`saved`: no relay in the launch file and no consent flag. `user`: who runs it, if not this one. `command`: one
        which becomes `client run`, and takes no consent flag either."""
        self.name, self.side = name, side
        settings = launch_file(name, side, peer=peer, saved=saved, group=group, prefix=prefix, owner=user, more=more)
        self.profile = Path(env["OUR_CLIPBOARD_CONFIG_DIR"]) / json.loads(settings.read_text())["identity_profile"]
        self.trace = root / f"{name}.trace"
        self.trace.touch()
        if user:
            shutil.chown(self.trace, user)
        self.log_path = root / f"{name}.log"
        self.status_path = root / f"{name}.jsonl"
        consent = [] if saved or command != ("run",) else ["--replace-clipboard"]
        self.process = spawn(["strace", "-f", "-qq", "-e", "trace=listen,connect,bind", "-o", str(self.trace),
                              binary, "client", *command, "--config", str(settings), *consent],
                             env=display_env(DISPLAYS[side], env), log=self.log_path, out=self.status_path, user=user)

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

    def links(self):
        """The last state of each link to another member of the group."""
        return {r["link"]: r["link_state"] for r in self.records() if "link_state" in r}

    def wait_links(self, seconds=60, **expected):
        """Exactly so many links are in these states; an ended one never counts."""
        def check():
            assert self.process.poll() is None, f"{current_step}: {self.name} exited"
            states = [state for state in self.links().values() if state != "ended"]
            return all(states.count(state) == count for state, count in expected.items())
        wait_for(check, f"{self.name} links {expected}", seconds)

    def confirmations(self):
        return [(r["applied"], r["expected"]) for r in self.records() if "expected" in r]

    def deliveries(self):
        """Applied, buffered and unconfirmed members, each time one said something new."""
        return [(r["applied"], r["buffered"], r["unconfirmed"]) for r in self.records()
                if r.get("event") == "delivery_progress"]

    def relay_connections(self):
        lines = self.trace.read_text().splitlines()
        return sum("connect(" in line and f"htons({PORT})" in line for line in lines)

    def checked(self):
        """No listener but the control socket of the profile, and only content-free records."""
        calls = self.trace.read_text().splitlines()
        listening = [line for line in calls if "listen(" in line]
        # The resolver of libc binds netlink sockets, which cannot listen.
        bound = [line for line in calls if "bind(" in line and "AF_NETLINK" not in line]
        address = f'sa_family=AF_UNIX, sun_path="{self.profile}/control.sock"'
        assert all(address in line for line in bound), f"{current_step}: {self.name} bound another address"
        assert len(listening) == len(bound) == 1, f"{current_step}: {self.name} tried to listen"
        for record in self.records():
            assert record["version"] == 1, f"{current_step}: unexpected version"
            # A group says of which link that is. Both can happen on a busy computer, see docs/PILOT-STATUS.md.
            # The others of this form tell of a wrong clock, which none of these devices has.
            slow = ("clock_round_trip_too_long", "ttl_too_short_for_link")
            if record.get("event") in slow and set(record) == {"version", "link", "event"}:
                continue
            assert set(record) in ({"version", "state"}, {"version", "state", "retry_in_ms"},
                                   {"version", "event"}, {"version", "link", "link_state"},
                                   {"version", "link", "link_state", "retry_in_ms"},
                                   {"version", "event", "applied", "expected"},
                                   {"version", "event", "applied", "buffered", "skipped", "failed",
                                    "unconfirmed", "later_copies"}), f"{current_step}: unexpected fields"
        for text in ("Synthetic Our Clipboard", "Synthetic reply"):
            assert not self.log(text) and text not in self.status_path.read_text(), f"{current_step}: text logged"

    def kill(self):
        """SIGKILL the client itself: killing strace would only detach from it."""
        tracer = self.process.pid
        found = [int(entry.parent.name) for entry in Path("/proc").glob("[0-9]*/stat")
                 if entry.read_text().rsplit(")", 1)[1].split()[1] == str(tracer)]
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


def initialize(profile, env, **user):
    """A disposable identity; returns its fingerprint."""
    result = subprocess.run([binary, "identity", "init", "--profile", profile], env=env, capture_output=True,
                            timeout=10, **user)
    assert result.returncode == 0, "identity initialization failed"
    return result.stdout.decode().splitlines()[0].split(": ", 1)[1]


def issue(profile, offer, room, side, env, user=None, display=":91"):
    """A real signed offer, from a pilot which is stopped as soon as it has saved it."""
    maker = spawn([binary, "pilot", "--replace-clipboard", "--relay", relay_url(), "--room", room, "--side", side,
                   "--identity-profile", profile, "--offer", str(offer), "--peer-offer", str(root / "never.offer"),
                   "--max-drift-ppm", "1000", "--clock-granularity-ms", "1"], env=display_env(display, env), user=user)
    wait_for(lambda: offer.exists() and len(offer.read_bytes()) > 154
             and len(offer.read_bytes()) == 154 + int.from_bytes(offer.read_bytes()[86:90], "big"), "signed offer")
    maker.kill()
    maker.wait()


def trust(profile, name, offer, fingerprint, room, side, env, **user):
    result = subprocess.run([binary, "peer", "trust", "--profile", profile, "--name", name, "--offer", str(offer),
                             "--room", room, "--side", side], env=env, input=(fingerprint + "\n").encode(),
                            capture_output=True, timeout=10, **user)
    assert result.returncode == 0, "peer approval failed"


def approve(env):
    """Initialize disposable identities and approve them from real signed offers."""
    room = secrets.token_hex(32)
    fingerprints = {who: initialize("pilot-" + who, env) for who in ("a", "b", "other")}
    # `other` issues its offer as side b, so that side a can approve it.
    for who, side in (("a", "a"), ("b", "b"), ("other", "b")):
        issue("pilot-" + who, root / f"{who}.offer", room, side, env)
    for own, name, peer, side in (("a", "remote", "b", "b"), ("b", "remote", "a", "a"), ("a", "wrong", "other", "b")):
        trust("pilot-" + own, name, root / f"{peer}.offer", fingerprints[peer], room, side, env)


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


class Terminal:
    """One command and its user. The screen of `pair` may show the code, so it is never reported."""
    def __init__(self, name, args, env):
        self.log_path = root / f"{name}.log"
        self.leader, follower = pty.openpty()
        self.shown = ""
        with open(self.log_path, "wb") as log:
            self.process = subprocess.Popen([binary, *args], env=env, stdin=follower, stdout=follower,
                                            stderr=log, start_new_session=True)
        children.append(self.process)
        os.close(follower)

    def read(self):
        while select.select([self.leader], [], [], 0)[0]:
            try:
                self.shown += os.read(self.leader, 4096).decode(errors="replace")
            except OSError:  # the command has ended
                return

    def screen(self, pattern, what):
        def check():
            self.read()
            return re.search(pattern, self.shown)
        wait_for(check, what, 20)
        return re.search(pattern, self.shown)[1]

    def answer(self, question, text, times=1):
        wait_for(lambda: self.log_path.read_text().count(question) >= times, f"question '{question}' x{times}", 20)
        os.write(self.leader, text.encode() + b"\n")

    def finish(self, code=0):
        def ended():
            self.read()
            return self.process.poll() is not None
        wait_for(ended, "end of the command", 20)
        assert self.process.returncode == code, f"{current_step}: command exit {self.process.returncode}"
        os.close(self.leader)


def group_scenario(env):
    """Two members of one group and then more, with no peer approval on any side."""
    config = Path(env["OUR_CLIPBOARD_CONFIG_DIR"])

    def cli(*args, code=0):
        result = subprocess.run([binary, *args], env=env, capture_output=True, text=True, timeout=30)
        assert result.returncode == code, f"{current_step}: {' '.join(args[:2])} exit {result.returncode}: {result.stderr}"
        return result.stdout + result.stderr

    def refused(name, side):
        settings = str(launch_file(name, side, group="group"))
        result = subprocess.run([binary, "client", "run", "--config", settings, "--replace-clipboard"],
                                env=display_env(DISPLAYS[side], env), capture_output=True, text=True, timeout=30)
        assert result.returncode == 2, f"{current_step}: exit {result.returncode}"
        return result.stderr

    def head(side):
        return re.search(r"Head: ([0-9a-f]{64})", cli("group", "show", "--profile", "group-" + side))[1]

    def pair(member, joiner, label):
        """Neither profile may be in use. No other member is asked anything."""
        at_relay = ["--relay", relay_url(), "--relay-ca", str(root / "relay.pem")]
        start = Terminal("pair-start-" + joiner, ["pair", "start", *at_relay, "--profile", "group-" + member], env)
        number = start.screen(r"Connection number: (\w{4}-\w{4})\r?\n", "connection number")
        join = Terminal("pair-join-" + joiner, ["pair", "join", number, *at_relay, "--profile", "group-" + joiner,
                                                "--label", label], env)
        for user in (start, join):
            user.answer("yes or no", "yes")
        join.answer("Type the six-digit code", start.screen(r"Pairing code: (\d{6})\r?\n", "pairing code"))
        for user in (start, join):
            user.answer("yes or no", "yes", times=2)
        for user in (start, join):
            user.finish()
        agreed = head(member)
        assert head(joiner) == agreed, "members disagree after pairing"
        return agreed

    step("group-needs-a-second-member")
    fingerprints = {side: initialize("group-" + side, env) for side in "abcdef"}
    assert "no group" in refused("b-no-group", "b").lower()
    cli("group", "create", "--name", "Home", "--label", "desk", "--profile", "group-a")
    assert "no other device yet" in refused("a-alone", "a")

    step("group-pairing")
    agreed = pair("a", "b", "laptop")

    step("group-start")
    seed("a", "seed-request")
    seed("b", "seed-response")
    wait_for(lambda: inspect("a", "inspect-request") and inspect("b", "inspect-response"), "startup clipboards")
    a = Client("group-a", "a", env, group="group")
    b = Client("group-b", "b", env, group="group")
    for client in (a, b):
        client.wait_state("ready", 60)
        assert client.log("GROUP MEMBER VERIFIED:") == 1, f"{current_step}: {client.name} met no member"
        assert client.log("SAVED PEER VERIFIED") == 0, f"{current_step}: {client.name} used an approval"
    assert not [p for side in "ab" for p in (config / f"group-{side}").rglob("*.pin")], "a peer approval exists"
    assert inspect("a", "inspect-request") and inspect("b", "inspect-response"), "startup contents propagated"

    step("group-copies-both-ways")
    copies_both_ways(a, b)

    step("group-profile-has-one-session")
    assert "already uses this profile" in refused("a-second", "a")

    step("group-idle")
    marker = root / "group-b.idle"
    marker.touch()
    b.wait_log("IDLE:")
    applied = b.log("Applied peer event.")
    seed("a", "seed-request")
    b.wait_log("Peer event buffered while Idle")
    assert inspect("b", "inspect-response"), "Idle event wrote the clipboard"
    assert b.log("Applied peer event.") == applied, f"{current_step}: applied while Idle"
    marker.unlink()
    wait_for(lambda: inspect("b", "inspect-request"), "buffered copy after Idle", TTL_MS / 1000)
    b.wait_log("Applied pending peer event.")

    step("group-relay-restart")
    relay.stop()
    a.wait_log("DISCONNECTED:")
    b.wait_log("DISCONNECTED:")
    selected = b.log("New local copy selected.")
    seed("b", "seed-response")
    b.wait_log("New local copy selected.", selected + 1)
    relay.start()
    wait_for(lambda: inspect("a", "inspect-response"), "offline copy after relay restart", TTL_MS / 1000)
    a.wait_log("RECONNECTED:")
    b.wait_log("RECONNECTED:")
    for client in (a, b):
        assert client.log("Authenticated pilot connected.") == 1, f"{current_step}: session was recreated"
        assert client.log("PEER SESSION REPLACED:") == 0, f"{current_step}: peer session changed"
    copies_both_ways(a, b)

    step("group-peer-restart")
    b.kill()
    a.wait_log("DISCONNECTED:", 2)
    seed("b", "seed-response")
    selected = a.log("New local copy selected.")
    seed("a", "seed-request")
    a.wait_log("New local copy selected.", selected + 1)
    b = Client("group-b-restarted", "b", env, group="group")
    a.wait_log("PEER SESSION REPLACED:", 1, 60)
    a.wait_log("RECONNECTED:", 2, 60)
    b.wait_state("ready", 60)
    time.sleep(1)
    assert inspect("b", "inspect-response"), "pre-restart text reached the restarted member"
    assert b.log("Applied") == 0 and b.log("Peer event") == 0, f"{current_step}: backlog was sent"
    copies_both_ways(a, b)
    assert a.log("Authenticated pilot connected.") == 1, f"{current_step}: survivor recreated its session"

    step("group-pause")
    b.pause()
    for client in (a, b):
        assert client.log("GROUP MEMBERSHIP") == 0, f"{current_step}: equal heads were not accepted as such"
    assert head("b") == agreed, "synchronizing changed the membership"

    def reaches(source, others, mode):
        """One new copy, and the receipts which its device then counts."""
        before = len(source.confirmations())
        seed(source.side, "seed-" + mode)
        for other in others:
            wait_for(lambda: inspect(other.side, "inspect-" + mode), f"copy of {source.side} at {other.side}", 8)
        count = len(others)
        wait_for(lambda: (count, count) in source.confirmations()[before:], f"{count} receipts", 8)
        assert source.confirmations()[before:] == [(n, count) for n in range(1, count + 1)], \
            f"{current_step}: {source.confirmations()[before:]}"

    step("group-third-member")
    # a runs all the time. It learns of c from b, which added it.
    agreed = pair("b", "c", "tablet")
    b = Client("group-b-of-three", "b", env, group="group")
    c = Client("group-c-of-three", "c", env, group="group")
    for client in (a, b, c):
        client.wait_links(ready=2)
    reaches(a, (b, c), "response")
    reaches(b, (a, c), "request")
    reaches(c, (a, b), "response")

    step("group-member-added-by-another")
    # Two running members learn of d from c. Nobody can answer for them: they have no input.
    c.pause()
    agreed = pair("c", "d", "mini")
    c = Client("group-c-of-four", "c", env, group="group")
    d = Client("group-d", "d", env, group="group")
    everyone = (a, b, c, d)
    for client in everyone:
        client.wait_links(ready=3)
    for number, client in enumerate(everyone):
        reaches(client, [other for other in everyone if other is not client], ("request", "response")[number % 2])
    for client, learned in ((a, 2), (b, 1)):
        assert client.log("Authenticated pilot connected.") == 1, f"{current_step}: session was recreated"
        updates = sum(r.get("event") == "membership_updated" for r in client.records())
        assert updates == learned, f"{current_step}: {updates} membership changes at {client.name}"

    step("group-partial-receipts")
    marker = root / "group-d.idle"
    marker.touch()
    d.wait_log("IDLE:")
    before = len(a.confirmations())
    seed("a", "seed-request")
    d.wait_log("Peer event buffered while Idle")
    wait_for(lambda: (2, 3) in a.confirmations()[before:], "receipts of two members", 8)
    wait_for(lambda: (2, 1, 0) in a.deliveries(), "the receipt of the paused member", 8)
    time.sleep(0.5)
    # What was sent before a knew is there by now.
    sent = d.log("Peer event buffered while Idle")
    time.sleep(1)
    assert a.confirmations()[before:] == [(1, 3), (2, 3)], f"{current_step}: a paused member confirmed"
    assert a.deliveries()[-1] == (2, 1, 0), f"{current_step}: the paused member did not say so"
    assert d.log("Peer event buffered while Idle") == sent, f"{current_step}: the text was repeated"
    assert inspect("d", "inspect-response"), "Idle event wrote the clipboard"
    marker.unlink()
    wait_for(lambda: a.confirmations()[before:] == [(1, 3), (2, 3), (3, 3)], "the last receipt", TTL_MS / 1000)
    assert inspect("d", "inspect-request"), "buffered copy was confirmed but not applied"
    assert a.deliveries()[-1] == (3, 0, 0), f"{current_step}: not everybody applied the copy"

    step("group-one-refused-link")
    # c and d each add a device without knowing of the other's, which splits the history. a and b
    # meet c first and stay with it; from then on d has no link, and all others go on.
    c.pause()
    d.pause()
    split = pair("d", "e", "fifth")
    agreed = pair("c", "f", "other fifth")
    assert split != agreed
    c = Client("group-c-of-five", "c", env, group="group")
    for client in (a, b, c):
        client.wait_links(ready=2)
    # The text which the ended client had applied went away with it.
    seed("d", "seed-request")
    wait_for(lambda: inspect("d", "inspect-request"), "own text of the refused member")
    d = Client("group-d-apart", "d", env, group="group")
    for client in (a, b, c):
        client.wait_links(ready=2, membership_conflict=1)
    d.wait_state("membership_conflict", 60)
    seed("a", "seed-response")
    wait_for(lambda: inspect("b", "inspect-response"), "first copy beside a refused link", 8)
    wait_for(lambda: inspect("c", "inspect-response"), "first copy beside a refused link", 8)
    reaches(b, (a, c), "request")
    reaches(c, (a, b), "response")
    assert d.log("Applied") == 0 and inspect("d", "inspect-request"), "text passed a refused link"
    assert not {"synchronizing", "ready"} & set(d.states()), f"{current_step}: d got a session"
    for client in (a, b, c):
        assert client.state() == "ready", f"{current_step}: {client.name} is {client.state()}"

    step("group-end")
    for client in (a, b, c, d):
        client.pause()
    assert head("a") == head("b") == head("c") == agreed and head("d") == split, "unexpected membership"
    if WAYLAND:
        assert "X11-unix" not in a.trace.read_text(), "the Wayland member connected to X11"
        print(f"Group scenario passed between {COMPOSITOR} and X11, without the removals.")
        return

    def show(side):
        return cli("group", "show", "--profile", "group-" + side)

    def confirmed(name, *args):
        """A command which asks once, with no client running and no relay needed."""
        command = Terminal(name, ["group", *args], env)
        command.answer("yes or no", "yes")
        command.finish()

    def remove(member, device):
        confirmed("remove-" + device, "remove", fingerprints[device], "--profile", "group-" + member)

    step("group-removal-on-another-branch")
    # d takes out c on its side of the split, while everybody is away. a and b learn it from d.
    remove("d", "c")
    a = Client("group-a-after", "a", env, group="group")
    b = Client("group-b-after", "b", env, group="group")
    d = Client("group-d-after", "d", env, group="group")
    for client in (a, b):
        client.wait_links(ready=1, membership_conflict=1)
    for client in (a, b, d):
        client.pause()
    assert head("a") == head("b") == agreed, "a removal elsewhere changed the list"
    for side in "ab":
        assert "REMOVED in another version" in show(side), f"{current_step}: {side} did not take the removal"

    step("group-removal-outlasts-its-signer")
    # Then a takes out d, which has signed that removal. c stays out.
    remove("a", "d")
    a = Client("group-a-without-d", "a", env, group="group")
    b = Client("group-b-without-d", "b", env, group="group")
    for client in (a, b):
        client.wait_links(ready=1)
    # Both come back. They learn why nobody meets them. The members look for one at a time, for a minute each.
    gone = [Client(f"group-{side}-back", side, env, group="group") for side in "cd"]
    for client in gone:
        client.wait_state("membership_refused", 240)
    reaches(a, (b,), "request")
    reaches(b, (a,), "response")
    for client in gone:
        assert client.log("Applied") == client.log("Peer event") == 0, f"{current_step}: text at a removed device"
        assert not {"synchronizing", "ready"} & set(client.states()), f"{current_step}: a removed device got a session"
    for client in (a, b, *gone):
        client.pause()
    assert head("a") == head("b") != agreed, "members disagree after a removal"
    for side in "ab":
        assert "REMOVED in another version" in show(side), f"{current_step}: {side} forgot the removal"
    # Both had met the other side of the split, so they could check it, and say why they are refused.
    for client, side in zip(gone, "cd"):
        assert "NOT A MEMBER" in show(side), f"{current_step}: {side} did not store its removal"
        assert client.log("This device is not a member of the group."), f"{current_step}: {side} gives no reason"
    # Whatever starts it again, for example a login, gets an error and no crash.
    for side in "cd":
        assert "a member has removed it" in refused(side + "-was-removed", side), f"{current_step}: {side} may start"
    remove("a", "c")
    assert "REMOVED" not in show("a"), f"{current_step}: c is still listed"

    step("group-another-one")
    # Nobody can be added to a group with a split. Its devices leave it, also c, which was removed.
    for side in "abc":
        confirmed("leave-first-" + side, "leave", "--profile", "group-" + side)
        assert "no group" in show(side).lower(), f"{current_step}: {side} still has a group"
    cli("group", "create", "--name", "Home again", "--label", "desk", "--profile", "group-a")
    pair("a", "b", "laptop")

    step("group-leave-offline")
    a = Client("group-a-stays", "a", env, group="group")
    farewell = config / "group-b" / "membership" / "farewell"
    confirmed("leave-b", "leave", "--profile", "group-b")
    assert "no group" in refused("b-has-left", "b").lower()
    old_notice = farewell.read_bytes()
    at_relay = ["--relay", relay_url(), "--relay-ca", str(root / "relay.pem"), "--profile", "group-b"]

    def notify(expected):
        result = subprocess.run([binary, "group", "notify", *at_relay], env=env, capture_output=True, text=True,
                                timeout=180)
        assert result.returncode == expected, f"{current_step}: notify exit {result.returncode}: {result.stderr}"
        return result.stdout

    assert notify(0).split("Told:")[1].split()[0] == fingerprints["a"], f"{current_step}: a was not told"
    assert not farewell.exists(), "a delivered notice was kept"
    assert "Nobody is left to tell" in notify(0), f"{current_step}: somebody was still to be told"
    a.wait_log("The other device has left the group.")
    a.wait_state("membership_refused")
    a.pause()
    assert "LEFT the group" in show("a"), f"{current_step}: a does not know it"

    step("group-join-again")
    # The pairing takes b out with its notice, and adds it. The same identity, a new membership.
    pair("a", "b", "laptop again")
    assert "LEFT the group" not in show("a"), f"{current_step}: b still counts as gone"
    a = Client("group-a-again", "a", env, group="group")
    # The old notice comes once more, from a profile without the new membership.
    present = config / "group-b.present"
    shutil.copytree(config / "group-b", present, copy_function=shutil.copy2)
    confirmed("leave-b-again", "leave", "--profile", "group-b")
    farewell.write_bytes(old_notice)
    # a has got it, and says that it is about the earlier membership.
    assert "paired again since" in notify(2), f"{current_step}: the old notice did not arrive"
    assert farewell.read_bytes() == old_notice, "a notice which nobody has taken was given up"
    shutil.rmtree(config / "group-b")
    present.rename(config / "group-b")
    b = Client("group-b-again", "b", env, group="group")
    for client in (a, b):
        client.wait_links(60, ready=1)
    copies_both_ways(a, b)
    a.pause()
    b.pause()
    assert head("a") == head("b") and "LEFT the group" not in show("a"), "an old notice had an effect"

    step("group-removed-device-returns")
    # Its only way back is a new pairing, after it has given up the old list.
    pair("a", "c", "tablet")
    remove("a", "c")
    confirmed("leave-c", "leave", "--profile", "group-c")
    pair("a", "c", "tablet again")
    a = Client("group-a-with-c", "a", env, group="group")
    c = Client("group-c-with-a", "c", env, group="group")
    b = Client("group-b-with-c", "b", env, group="group")
    for client in (a, b, c):
        client.wait_links(60, ready=2)
    reaches(a, (b, c), "request")
    reaches(c, (a, b), "response")
    for client in (a, b, c):
        client.pause()
    for side in "abc":
        assert "REMOVED" not in show(side), f"{current_step}: {side} still counts c as removed"
    print("Group scenario passed: pairing, copies both ways, Idle, relay restart, member restart, Pause, "
          "a third and a fourth member without a question to the running ones, receipts of each, a refused link, "
          "removals on two branches, leaving and joining again.")


def upgrade_scenario(env):
    """The approved pair becomes a group: one order of copies, and untouched approvals."""
    config = Path(env["OUR_CLIPBOARD_CONFIG_DIR"])
    sides = ("a", "b")
    list_question = "Approve EXACTLY this member list?"

    def cli(*args):
        result = subprocess.run([binary, *args], env=env, capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, f"{current_step}: {' '.join(args[:2])} exit {result.returncode}: {result.stderr}"
        return result.stdout

    def trust():
        """The approvals, and the records of which counters belong to them."""
        files = [path for side in sides for path in (config / f"pilot-{side}/peers").iterdir()]
        assert sum(path.suffix == ".pin" for path in files) == 3, "unexpected approvals"
        return {path: path.read_bytes() for path in files}

    def databases(side):
        return set((config / f"pilot-{side}/state").glob("*/admission.sqlite3"))

    def counters(path):
        connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
        try:
            row = connection.execute("SELECT sequence, clock FROM local").fetchone()
        finally:
            connection.close()
        return tuple(int.from_bytes(number, "big") for number in row)

    def show(side):
        return cli("group", "show", "--profile", "pilot-" + side)

    def upgrade(name, side, *options):
        return Terminal(name, ["peer", "upgrade", "--name", "remote", "--profile", "pilot-" + side, "--relay",
                               relay_url(), "--relay-ca", str(root / "relay.pem"), *options], env)

    approvals = trust()
    pair = {side: databases(side).pop() for side in sides}
    before = {side: counters(pair[side]) for side in sides}
    assert all(clock > 0 for _, clock in before.values()), "the pair has copied nothing"

    step("upgrade-interrupted")
    cli("group", "create", "--name", "Home", "--label", "desk", "--profile", "pilot-a")
    founded = show("a")
    a, b = upgrade("upgrade-a-lost", "a"), upgrade("upgrade-b-lost", "b", "--label", "laptop")
    for user in (a, b):
        wait_for(lambda: list_question in user.log_path.read_text(), "the member list", 30)
    b.process.kill()
    b.finish(-signal.SIGKILL)
    a.finish(2)
    assert show("a") == founded and "Head:" not in show("b"), "an interrupted upgrade changed a group"

    step("upgrade")
    a, b = upgrade("upgrade-a", "a"), upgrade("upgrade-b", "b", "--label", "laptop")
    for user in (a, b):
        user.answer(list_question, "yes")
    for user in (a, b):
        user.finish()
        assert "code" not in user.shown.lower(), "an upgrade needs no code"
    heads = [re.search(r"Head: ([0-9a-f]{64})", show(side))[1] for side in sides]
    assert heads[0] == heads[1], "members disagree after the upgrade"
    assert trust() == approvals, "the upgrade changed an approval"
    assert {side: counters(pair[side]) for side in sides} == before, "the upgrade changed the pair's counters"

    step("upgrade-group-continues-the-clock")
    seed("a", "seed-response")
    seed("b", "seed-request")
    wait_for(lambda: inspect("a", "inspect-response") and inspect("b", "inspect-request"), "startup clipboards")
    a, b = (Client("upgraded-" + side, side, env, group="pilot") for side in sides)
    for client in (a, b):
        client.wait_state("ready", 60)
        assert client.log("GROUP MEMBER VERIFIED:") == 1, f"{current_step}: {client.name} met no member"
        assert client.log("SAVED PEER VERIFIED") == 0, f"{current_step}: {client.name} used an approval"
    group = {side: (databases(side) - {pair[side]}).pop() for side in sides}
    started = {side: counters(group[side]) for side in sides}
    # Meeting has raised both members to the higher of their clocks, and nothing was copied yet.
    latest = max(clock for _, clock in before.values())
    assert set(started.values()) == {(0, latest)}, f"group starts at {started}, the pair stopped at {before}"
    copies_both_ways(a, b)
    for client in (a, b):
        client.pause()
    for side in sides:
        sequence, clock = counters(group[side])
        assert sequence >= 1 and clock > latest, "copies order before the pair's"
        assert counters(pair[side]) == before[side], "the group changed the pair's counters"
    assert trust().items() >= approvals.items(), "the group changed an approval"

    step("upgrade-pair-still-works")
    a, b = (Client("pair-again-" + side, side, env) for side in sides)
    for client in (a, b):
        client.wait_state("ready", 60)
        assert client.log("SAVED PEER VERIFIED") == 1, f"{current_step}: {client.name} used no approval"
    for client in (a, b):
        client.pause()
    assert trust().items() >= approvals.items(), "the pair changed an approval"
    print("Upgrade scenario passed: interruption, one group without a code, continued clock, copies both ways, "
          "unchanged approvals and a pair which still works.")


def gnome_scenario(env):
    """Two approved clients, each in a GNOME session of its own. What a lock does here is done by GNOME."""
    from gnome_session import GnomeSession
    step("gnome-sessions")
    sessions, envs = {}, {}
    for side in "ab":
        session = sessions[side] = GnomeSession(root / f"gnome-{side}", spawn, os.environ)
        # An X11 server stays reachable, which nothing here may use.
        native_env[DISPLAYS[side]] = dict(session.env, DISPLAY=DISPLAYS["c"])
        envs[side] = display_env(DISPLAYS[side], env)
        subprocess.run(["gnome-keyring-daemon", "--unlock", "--components=secrets"], env=envs[side], check=True,
                       timeout=10, input=secrets.token_urlsafe(32).encode() + b"\n", capture_output=True)
        wait_for(lambda: inspect(side, "check-display"), "the clipboard of a session")

    step("gnome-extension-is-needed")
    sessions["a"].enable(False)
    config = str(launch_file("a-refused", "a"))

    def stored():
        places = Path(envs["a"]["OUR_CLIPBOARD_CONFIG_DIR"]), Path(envs["a"]["HOME"], ".local/share/keyrings")
        return {path: path.read_bytes() if path.is_file() else None for place in places for path in place.rglob("*")}
    before = stored()
    assert before, "no credential store"
    # Neither an identity nor a token is there yet, and nobody has asked for one.
    no_token = {key: value for key, value in envs["a"].items() if key != "OUR_CLIPBOARD_RELAY_TOKEN"}
    refused = subprocess.run(["strace", "-f", "-qq", "-e", "trace=connect", "-o", str(root / "refused.trace"),
                              binary, "client", "run", "--config", config, "--replace-clipboard"],
                             env=no_token, capture_output=True, text=True, timeout=20)
    assert refused.returncode == 2 and "Shell extension does not answer" in refused.stderr, refused.stderr
    trace = (root / "refused.trace").read_text()
    assert not refused.stdout and "AF_INET" not in trace, "it went on"
    assert "X11-unix" not in trace, "it tried X11 instead"
    assert stored() == before, "it changed an identity, an approval or a credential"
    sessions["a"].enable()

    room = secrets.token_hex(32)
    fingerprints = {side: initialize("pilot-" + side, envs[side]) for side in "ab"}
    for side in "ab":
        issue("pilot-" + side, root / f"{side}.offer", room, side, envs[side], display=DISPLAYS[side])
    for side, peer in ("ab", "ba"):
        trust("pilot-" + side, "remote", root / f"{peer}.offer", fingerprints[peer], room, peer, envs[side])

    def reasons(client):
        result = subprocess.run([binary, "client", "status", "--profile", "pilot-" + client.side, "--json"],
                                env=envs[client.side], capture_output=True, text=True, timeout=10, check=True)
        return json.loads(result.stdout).get("reasons", [])

    def events(client, name):
        return sum(record.get("event") == name for record in client.records())

    def goes_away(client, action):
        """The clipboard of this client goes away while a copy of the other one is still valid."""
        other = b if client is a else a
        idle, away = client.states().count("idle"), events(client, "clipboard_unavailable")
        buffered, applied = client.log("Peer event buffered while Idle"), client.log("Applied p")
        action()
        # Either can come first where login1 is asked, too.
        client.wait_state("idle", times=idle + 1)
        wait_for(lambda: events(client, "clipboard_unavailable") > away, "the reason")
        assert events(client, "clipboard_unavailable") == away + 1, f"{current_step}: the reason was repeated"
        assert reasons(client) == ["clipboard_unavailable"], f"{current_step}: {reasons(client)}"
        seed(other.side, "seed-request")
        client.wait_log("Peer event buffered while Idle", buffered + 1)
        time.sleep(1)
        assert client.log("Applied p") == applied, f"{current_step}: applied without a clipboard"

    def comes_back(client, action):
        """The same session applies what is still valid, and both directions work."""
        other = b if client is a else a
        back = events(client, "clipboard_available")
        action()
        wait_for(lambda: inspect(client.side, "inspect-request"), "the copy which waited", TTL_MS / 1000)
        assert events(client, "clipboard_available") == back + 1 and reasons(client) == [], f"{current_step}: still away"
        copies_both_ways(*sorted((client, other), key=lambda c: c.side))
        assert client.process.poll() is None and client.log("Authenticated pilot connected.") == 1, \
            f"{current_step}: the session did not go on"

    step("gnome-startup-contents-stay")
    seed("a", "seed-request")
    seed("b", "seed-response")
    wait_for(lambda: inspect("a", "inspect-request") and inspect("b", "inspect-response"), "startup clipboards")
    # Neither asks login1. What they know of a lock is that their extension is gone.
    a = Client("a", "a", envs["a"])
    b = Client("b", "b", envs["b"], more={"idle_file": "b.idle"})
    for client in (a, b):
        client.wait_state("ready", 60)
        client.wait_log("Clipboard changes come from GNOME Shell owner-change counter.")
    time.sleep(1)
    assert inspect("a", "inspect-request") and inspect("b", "inspect-response"), "startup contents propagated"
    assert not a.log("New local copy selected.") + b.log("New local copy selected."), "startup contents were read"

    step("gnome-copies-both-ways")
    copies_both_ways(a, b)
    seed("b", "seed-response")  # The same text again is a new copy.
    a.wait_log("Applied peer event.", 2)
    b.wait_log("Peer confirmed application.", 2)
    a.wait_log("Peer confirmed application.")
    time.sleep(1)
    assert (a.log("New local copy selected."), b.log("New local copy selected.")) == (1, 2), "an echo was published"
    assert (a.log("Applied peer event."), b.log("Applied peer event.")) == (2, 1), "a copy was applied twice"

    step("gnome-copying-program-ends")
    program = spawn([sys.executable, "/gnome_session.py", "own", "Synthetic text of a program"],
                    env=envs["a"], log=root / "own.log")
    b.wait_log("Applied peer event.", 2)
    program.kill()
    program.wait()
    time.sleep(1.5)
    assert a.log("New local copy selected.") == 2 and b.log("Applied peer event.") == 2, "its text was sent again"

    step("gnome-idle-and-ttl")
    copies_both_ways(a, b)
    (root / "b.idle").touch()
    b.wait_log("IDLE:")
    selected = b.log("New local copy selected.")
    seed("a", "seed-request")
    b.wait_log("Peer event buffered while Idle")
    assert inspect("b", "inspect-response"), "Idle event wrote the clipboard"
    a.wait_log("Latest local event expired", 1, TTL_MS / 1000 + 10)
    seed("b", "seed-response")  # Made while Idle, so it is not sent afterwards either.
    time.sleep(1)
    (root / "b.idle").unlink()
    b.wait_log("ACTIVE:")
    time.sleep(1.5)
    assert inspect("b", "inspect-response"), "expired text was applied"
    assert b.log("New local copy selected.") == selected, "a copy made while Idle was sent"
    copies_both_ways(a, b)

    step("gnome-lock")
    # GNOME empties the clipboard, turns the extension off, and only then tells login1.
    goes_away(a, sessions["a"].lock)
    comes_back(a, sessions["a"].unlock)

    step("gnome-extension-turned-off")
    goes_away(a, lambda: sessions["a"].enable(False))
    comes_back(a, sessions["a"].enable)

    step("gnome-client-restart")
    b.kill()
    a.wait_log("DISCONNECTED:")
    seed("b", "seed-response")
    selected = a.log("New local copy selected.")
    seed("a", "seed-request")
    a.wait_log("New local copy selected.", selected + 1)
    b = Client("b-restarted", "b", envs["b"], more={"logind_idle": True})
    b.wait_state("ready", 60)
    time.sleep(1)
    assert inspect("b", "inspect-response") and b.log("Applied") == 0, "pre-restart text reached the restarted client"
    copies_both_ways(a, b)

    step("gnome-lock-with-session-gate")
    # This client asks login1 as well, so both have to agree that it can go on.
    active = b.log("System session: Active")
    goes_away(b, sessions["b"].lock)
    b.wait_log("System session: Idle")
    comes_back(b, sessions["b"].unlock)
    b.wait_log("System session: Active", active + 1)

    step("gnome-desktop-ends")
    # Unlike an extension, a desktop does not come back.
    sessions["b"].shell.kill()
    assert b.process.wait(timeout=15) == 2, "the client outlived its desktop"
    assert b.state() == "failed" and b.log("GNOME Shell or the session bus is gone"), "no reason was given"
    b.checked()

    Saved(envs["b"]).terminal("client", "consent", "grant", "--profile", "pilot-b", prompt="Type yes", answer="yes\n")

    def waiting(name):
        """The client as the unit of `client autostart` starts it."""
        client = Client(name, "b", envs["b"], command=("autostart", "start"), more={"logind_idle": True})
        client.wait_log("WAITING for the clipboard")
        return client

    def starts(client):
        client.wait_state("ready", 90)
        copies_both_ways(a, client)

    step("gnome-start-at-login")
    # The client is started before the Shell is there, and the Shell answers before it is ready.
    b = waiting("b-login")
    time.sleep(3)
    sessions["b"].start_shell()
    starts(b)

    step("gnome-start-while-locked")
    # As after a crash. An ordinary client is refused.
    b.kill()
    sessions["b"].lock()
    b = waiting("b-locked")
    refused = subprocess.run([binary, "client", "run", "--config", str(root / "b-locked.json"), "--replace-clipboard"],
                             env=envs["b"], capture_output=True, text=True, timeout=20)
    assert refused.returncode == 2 and "Shell extension does not answer" in refused.stderr, refused.stderr
    time.sleep(8)
    assert b.process.poll() is None and not b.records(), "it did not wait for the unlock"
    sessions["b"].unlock()
    starts(b)
    b.pause()
    a.pause()
    for client in (a, b):
        assert "X11-unix" not in client.trace.read_text(), "a GNOME client connected to X11"
    print("GNOME scenario passed: refusal without the extension, startup isolation, copies both ways, no echo, no second "
          "copy when a program ends, Idle and TTL, GNOME's own lock on both sides, the extension turned off and on, "
          "restart and end of the desktop, a start before the Shell and while the screen is locked.")


class Saved:
    """The saved-state commands; every output is kept to search it for tokens."""
    def __init__(self, env):
        self.env = {k: v for k, v in env.items() if k != "OUR_CLIPBOARD_RELAY_TOKEN"}
        self.outputs = []

    def run(self, *args, code=0, data=None, env=None):
        result = subprocess.run([binary, *args], env=env or self.env, input=data,
                                stdin=subprocess.DEVNULL if data is None else None,
                                capture_output=True, timeout=30)
        output = result.stdout.decode() + result.stderr.decode()
        self.outputs.append(output)
        assert result.returncode == code, f"{current_step}: {' '.join(args[:3])} exit {result.returncode}: {output}"
        return output

    def terminal(self, *args, prompt, answer, code=0):
        """Run with a real terminal; returns everything the terminal showed."""
        leader, follower = pty.openpty()
        child = subprocess.Popen([binary, *args], env=self.env, stdin=follower, stdout=follower,
                                 stderr=follower, start_new_session=True)
        children.append(child)
        os.close(follower)
        shown, answered, end = b"", False, time.monotonic() + 30
        while time.monotonic() < end:
            if select.select([leader], [], [], 0.05)[0]:
                try:
                    chunk = os.read(leader, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                shown += chunk
            if not answered and prompt.encode() in shown:
                os.write(leader, answer.encode())
                answered = True
            if child.poll() is not None and not select.select([leader], [], [], 0)[0]:
                break
        assert child.wait(timeout=5) == code, f"{current_step}: exit {child.returncode}: {shown!r}"
        os.close(leader)
        self.outputs.append(shown.decode(errors="replace"))
        return self.outputs[-1]


def assert_token_nowhere(tokens, saved, clients, env):
    """Arguments, environments, outputs, logs and every file the client writes."""
    texts = list(saved.outputs)
    for process in Path("/proc").glob("[0-9]*"):
        try:
            texts.append(process.joinpath("cmdline").read_bytes().decode(errors="replace"))
            if process.joinpath("exe").resolve() == Path(binary).resolve():
                command = process.joinpath("cmdline").read_bytes().split(b"\0")
                if b"relay" not in command[1:2]:  # the relay server needs its own token
                    texts.append(process.joinpath("environ").read_bytes().decode(errors="replace"))
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            pass
    for client in clients:
        texts += [client.log_path.read_text(), client.status_path.read_text()]
    for path in Path(env["OUR_CLIPBOARD_CONFIG_DIR"]).rglob("*"):
        if path.is_file():
            texts.append(path.read_bytes().decode(errors="replace"))
    for token in tokens:
        assert not any(token in text for text in texts), f"{current_step}: relay token exposed"


def second_user(name):
    """The session of another Unix user: its own files, message bus and credential store."""
    home = root / name
    home.mkdir(mode=0o700)
    shutil.chown(home, name, name)
    user = run_as(name)
    env = {"PATH": os.environ["PATH"], "HOME": str(home), "XDG_RUNTIME_DIR": str(home),
           "DBUS_SESSION_BUS_ADDRESS": f"unix:path={home}/bus", "OUR_CLIPBOARD_CONFIG_DIR": str(home / "config"),
           "OUR_CLIPBOARD_KEYRING_OWNER_FILE": str(home / "keyring-owner"), "LANG": "C.UTF-8",
           "OUR_CLIPBOARD_PRIVATE_KEYRING_BUS": "1"}
    spawn(["dbus-daemon", "--session", "--nofork", "--address=" + env["DBUS_SESSION_BUS_ADDRESS"]], env=env, user=name)
    wait_for((home / "bus").is_socket, "message bus of the second user")
    subprocess.run(["gnome-keyring-daemon", "--unlock", "--components=secrets"], env=env, check=True, timeout=10,
                   input=secrets.token_urlsafe(32).encode() + b"\n", capture_output=True, **user)
    subprocess.run([sys.executable, "/credential_probe.py", "--record-owner"], env=env, check=True, timeout=30, **user)
    return env, user


def control_scenario(env):
    """`client status`, pause, resume and stop. Side a belongs to root, side b to another user."""
    step("control-two-users")
    root.chmod(0o711)  # The second user may enter, and each file has its own mode.
    env_b, tester = second_user("tester")
    env_b["OUR_CLIPBOARD_RELAY_TOKEN"] = env["OUR_CLIPBOARD_RELAY_TOKEN"]
    room = secrets.token_hex(32)
    sides = {"a": (env, {}, root), "b": (env_b, tester, root / "tester")}
    fingerprints, offers = {}, {}
    for side, (own_env, user, directory) in sides.items():
        fingerprints[side] = initialize("control-" + side, own_env, **user)
        offers[side] = directory / f"control-{side}.offer"
        issue("control-" + side, offers[side], room, side, own_env, user.get("user"))
    for side, peer in (("a", "b"), ("b", "a")):
        own_env, user, directory = sides[side]
        offer = directory / "peer.offer"
        offer.write_bytes(offers[peer].read_bytes())
        offer.chmod(0o644)
        trust("control-" + side, "remote", offer, fingerprints[peer], room, peer, own_env, **user)

    def control(side, action, code=0, *, config=None, by=None):
        """By default the owner of the client asks it."""
        own_env, _, _ = sides[side]
        asker_env, user, _ = sides[by or side]
        asker_env = dict(asker_env, OUR_CLIPBOARD_CONFIG_DIR=own_env["OUR_CLIPBOARD_CONFIG_DIR"])
        result = subprocess.run([binary, "client", action, "--profile", "control-" + side, "--json"], env=asker_env,
                                capture_output=True, text=True, timeout=30, cwd="/", **user)
        assert result.returncode == code, f"{current_step}: {action} exit {result.returncode}: {result.stderr}"
        return json.loads(result.stdout) if result.stdout else result.stderr

    def address(side):
        return str(Path(sides[side][0]["OUR_CLIPBOARD_CONFIG_DIR"]) / f"control-{side}" / "control.sock")

    def raw(side, by, request):
        """The bytes which any answer would have, sent and received without the command's own checks."""
        code = ("import socket, sys; s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect(sys.argv[1])\n"
                "try: s.sendall(sys.argv[2].encode() + b'\\n'); print(s.recv(4096))\n"
                "except (BrokenPipeError, ConnectionResetError): print(b'')")
        line = json.dumps({"version": 1, "request": request})
        result = subprocess.run([sys.executable, "-c", code, address(side), line], capture_output=True, text=True,
                                timeout=20, cwd="/", **sides[by][1])
        return result.returncode, result.stdout.strip(), result.stderr

    assert control("a", "status", 3) == {"version": 1, "running": False}
    a = Client("control-a", "a", env, prefix="control")
    b = Client("control-b", "b", env_b, prefix="control", user="tester")
    for client in (a, b):
        client.wait_state("ready", 60)
        status = control(client.side, "status")
        assert status["state"] == "ready" and status["running"] and status["requested"] == "run", status
    owners = {side: os.stat(address(side)) for side in sides}
    assert owners["a"].st_uid == 0 != owners["b"].st_uid, "not two users"
    assert all(stat.S_IMODE(found.st_mode) == 0o600 for found in owners.values()), "open socket"
    copies_both_ways(a, b)

    step("control-other-user-is-refused")
    assert "does not belong to you" in control("a", "stop", 2, by="b")
    code, _, error = raw("a", "b", "stop")
    assert code != 0 and "PermissionError" in error, f"{current_step}: the directory did not keep the user out"
    # With every door open only the credentials of the connection are left to refuse it.
    socket_path = Path(address("a"))
    doors = [socket_path, socket_path.parent, socket_path.parent.parent]
    modes = [stat.S_IMODE(door.stat().st_mode) for door in doors]
    for door in doors:
        door.chmod(0o777)
    for request in ("status", "pause", "stop"):
        assert raw("a", "b", request)[:2] == (0, "b''"), f"{current_step}: another user got an answer"
    for door, mode in zip(doors, modes):
        door.chmod(mode)
    # Not even root, whom no mode keeps out.
    for request in ("status", "pause", "stop"):
        assert raw("b", "a", request)[:2] == (0, "b''"), f"{current_step}: root got an answer"
    assert "does not belong to you" in control("b", "stop", 2, by="a")
    code, answer, _ = raw("a", "a", "status")
    assert code == 0 and '"state":"ready"' in answer, "the same request of the owner fails"
    for client in (a, b):
        assert control(client.side, "status")["requested"] == "run", f"{current_step}: a command was obeyed"

    step("control-silent-callers")
    silent = [socket.socket(socket.AF_UNIX) for _ in range(8)]
    for caller in silent:
        caller.connect(address("a"))
    copies_both_ways(a, b)
    for caller in silent:
        caller.settimeout(10)
        assert caller.recv(1) == b"", "a silent caller got an answer"
        caller.close()

    step("control-pause")
    assert control("b", "pause")["state"] == "paused"
    assert b.process.poll() is None and b.state() == "paused", "pause ended the client"
    a.wait_state("waiting_for_peer")
    settings = str(launch_file("control-second", "b", prefix="control", owner="tester"))
    second = subprocess.run([binary, "client", "run", "--config", settings, "--replace-clipboard"], capture_output=True,
                            env=display_env(DISPLAYS["b"], env_b), text=True, timeout=30, cwd="/", **tester)
    assert second.returncode == 2 and "already uses this profile" in second.stderr, "a second client started"
    connections = b.relay_connections()
    seed("b", "seed-response")
    wait_for(lambda: inspect("b", "inspect-response"), "copy while paused")
    selected = a.log("New local copy selected.")
    seed("a", "seed-request")
    a.wait_log("New local copy selected.", selected + 1)
    time.sleep(3)
    assert b.relay_connections() == connections, "a paused client connected"

    step("control-resume")
    applied = b.log("Applied")
    assert control("b", "resume")["requested"] == "run"
    a.wait_log("PEER SESSION REPLACED:", 1, 60)
    b.wait_state("ready", 60, times=2)
    time.sleep(1)
    assert inspect("b", "inspect-response") and inspect("a", "inspect-request"), "a copy made during the pause passed"
    assert b.log("Applied") == applied, f"{current_step}: backlog was applied"
    copies_both_ways(a, b)

    step("control-stop")
    assert control("a", "stop") == {"version": 1, "running": False}
    assert a.process.wait(timeout=5) == 0 and a.state() == "ended", "stop did not end the client normally"
    assert not Path(address("a")).exists(), "the socket was left behind"
    a.checked()
    for action in ("status", "stop"):
        assert control("a", action, 3) == {"version": 1, "running": False}
    # The marker keeps its meaning, also for a paused client.
    control("b", "pause")
    b.pause()


def keyring_lock():
    """Lock the private default collection; nothing here can unlock it again."""
    def call(method, *args):
        return subprocess.run(["gdbus", "call", "--session", "--dest", "org.freedesktop.secrets",
                               "--object-path", "/org/freedesktop/secrets", "--method",
                               "org.freedesktop.Secret.Service." + method, *args],
                              capture_output=True, text=True, timeout=10, check=True).stdout
    collection = call("ReadAlias", "default").split("'")[1]
    assert collection in call("Lock", f"['{collection}']"), "collection not locked"


def saved_settings(env, relay, token):
    saved = Saved(env)
    config = Path(env["OUR_CLIPBOARD_CONFIG_DIR"])
    wrong_token = secrets.token_hex(32)
    profile = ["--profile", "pilot-a"]
    set_a = ["client", "relay", "set", *profile, "--relay", relay_url(), "--relay-ca", str(root / "relay.pem")]

    step("save-relay-and-consent")
    assert "Relay token: not stored" in saved.run("client", "relay", "show", *profile)
    saved.run("client", "relay", "set", *profile, "--relay", relay_url(), "--token", token, code=2)
    saved.run(*set_a, data=b"short\n", code=2)
    assert not (config / "pilot-a" / "relay.json").exists(), "invalid token was saved"
    # Side a types the token at a terminal, side b uses an owner-only file.
    shown = saved.terminal(*set_a, prompt="Relay token (not shown):", answer=token + "\n")
    assert "stored in the system credential store" in shown, shown
    token_file = root / "token"
    token_file.write_text(token + "\n")
    token_file.chmod(0o644)
    set_b = ["client", "relay", "set", "--profile", "pilot-b", "--relay", relay_url(),
             "--relay-ca", str(root / "relay.pem"), "--token-file", str(token_file)]
    saved.run(*set_b, code=2)
    token_file.chmod(0o600)
    saved.run(*set_b)
    token_file.unlink()
    for side in "ab":
        shown = saved.run("client", "relay", "show", "--profile", "pilot-" + side)
        assert relay_url() in shown and "Relay token: stored in the system credential store" in shown, shown
    for side in "ab":
        grant = ["client", "consent", "grant", "--profile", "pilot-" + side]
        saved.run(*grant, data=b"yes\n", code=2)
        saved.terminal(*grant, prompt="Type yes", answer="no\n", code=2)
        assert "not remembered" in saved.run("client", "consent", "show", "--profile", "pilot-" + side)
        config_alone = ["client", "run", "--config", str(launch_file("refused", side, saved=True))]
        assert "consent" in saved.run(*config_alone, code=2)
        saved.terminal(*grant, prompt="Type yes", answer="yes\n")
        assert "consent: remembered" in saved.run("client", "consent", "show", "--profile", "pilot-" + side)

    step("run-from-saved-state")
    relay.stop()
    relay.start()
    seed("a", "seed-request")
    seed("b", "seed-response")
    wait_for(lambda: inspect("a", "inspect-request") and inspect("b", "inspect-response"), "reseeded clipboards")
    a = Client("a-saved", "a", saved.env, saved=True)
    b = Client("b-saved", "b", saved.env, saved=True)
    a.wait_state("ready", 60)
    b.wait_state("ready", 60)
    copies_both_ways(a, b)
    for client in (a, b):
        assert client.log("Relay token: read from the credential store.") == 1
        assert client.log("using the consent remembered") == 1
    assert_token_nowhere([token], saved, [a, b], env)
    a.pause()
    b.pause()
    for name in ("a-saved", "b-saved"):
        (root / f"{name}.pause").unlink()

    step("stored-token-is-bound-to-its-address")
    other = ["client", "run", "--identity-profile", "pilot-a", "--peer-name", "remote", "--max-drift-ppm", "1000",
             "--clock-granularity-ms", "1", "--relay", "wss://localhost:443/our-clipboard/v1"]
    assert "another relay address" in saved.run(*other, code=2)

    step("wrong-stored-token")
    saved.run(*set_a, data=wrong_token.encode())
    client = Client("a-wrong-stored", "a", saved.env, saved=True)
    client.wait_state("relay_access_denied")
    client.wait_log("run `our-clipboard client relay set`")
    client.pause()
    # The environment still overrides the store.
    client = Client("a-override", "a", dict(saved.env, OUR_CLIPBOARD_RELAY_TOKEN=token), saved=True)
    client.wait_state("waiting_for_peer")
    assert client.log("Relay token: read from the credential store.") == 0
    client.pause()

    step("revoked-and-copied-consent")
    record = (config / "pilot-b" / "clipboard-consent").read_bytes()
    saved.run("client", "consent", "revoke", "--profile", "pilot-b")
    config_alone = ["client", "run", "--config", str(launch_file("refused", "b", saved=True))]
    assert "consent" in saved.run(*config_alone, code=2)
    target = config / "pilot-b" / "clipboard-consent"
    target.write_bytes((config / "pilot-a" / "clipboard-consent").read_bytes())
    target.chmod(0o600)
    assert "invalid for this device" in saved.run("client", "consent", "show", "--profile", "pilot-b")
    assert "consent is not valid" in saved.run(*config_alone, code=2)
    target.write_bytes(record)
    assert "consent: remembered" in saved.run("client", "consent", "show", "--profile", "pilot-b")

    step("forget")
    saved.run("client", "relay", "forget", *profile)
    shown = saved.run("client", "relay", "show", *profile)
    assert "Relay address: not saved" in shown and "Relay token: not stored" in shown, shown
    assert not (config / "pilot-a" / "relay.json").exists()
    config_alone = ["client", "run", "--config", str(launch_file("refused", "a", saved=True))]
    assert 'no "relay"' in saved.run(*config_alone, code=2)
    with_relay = ["client", "run", "--config", str(launch_file("refused", "a"))]
    assert "OUR_CLIPBOARD_RELAY_TOKEN" in saved.run(*with_relay, code=2)
    saved.run("client", "relay", "forget", *profile)

    step("missing-credential-service")
    before = sorted(p.relative_to(config) for p in config.rglob("*"))
    no_bus = dict(saved.env, DBUS_SESSION_BUS_ADDRESS="unix:path=" + str(root / "no-bus"))
    run_b = ["client", "run", "--config", str(launch_file("refused", "b", saved=True))]
    for args in (["client", "relay", "show", "--profile", "pilot-b"], run_b,
                 ["client", "relay", "forget", "--profile", "pilot-b"]):
        assert "unavailable or locked" in saved.run(*args, env=no_bus, code=2)
    saved.run(*set_a, data=token.encode(), env=no_bus, code=2)
    assert sorted(p.relative_to(config) for p in config.rglob("*") if p.name != "refused") == before

    step("locked-collection")
    keyring_lock()
    for args in (["client", "relay", "show", "--profile", "pilot-b"], run_b,
                 ["client", "relay", "forget", "--profile", "pilot-b"]):
        assert "unavailable or locked" in saved.run(*args, code=2)
    assert (config / "pilot-b" / "relay.json").exists(), "a failed removal dropped the address"
    assert sorted(p.relative_to(config) for p in config.rglob("*") if p.name != "refused") == before
    assert_token_nowhere([token, wrong_token], saved, [client], env)


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    try:
        assert os.environ.get("OUR_CLIPBOARD_PRIVATE_KEYRING_BUS") == "1", "private keyring required"
        for side, display in DISPLAYS.items():
            if GNOME_ONLY and side != "c":
                continue
            if WAYLAND and side == "a":
                runtime = root / "wayland-runtime"
                runtime.mkdir(mode=0o700)
                native = dict(os.environ, XDG_RUNTIME_DIR=str(runtime), XDG_SESSION_TYPE="wayland", WLR_BACKENDS="headless",
                              WLR_LIBINPUT_NO_DEVICES="1", WLR_RENDERER="pixman")
                for variable in ("DISPLAY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET"):
                    native.pop(variable, None)
                command = ["sway", "--unsupported-gpu", "--config", "/dev/null"]
                if COMPOSITOR == "gnome":
                    import gnome_session
                    native = gnome_session.shell_environment(os.environ, runtime)
                    native["DBUS_SYSTEM_BUS_ADDRESS"] = native["DBUS_SESSION_BUS_ADDRESS"]
                    gnome_session.install(native)
                    command = gnome_session.shell_command()
                spawn(command, env=native, log=root / "compositor.log")
                sockets = lambda: [p.name for p in runtime.glob("wayland-*") if p.is_socket()]
                wait_for(sockets, "compositor socket")
                if COMPOSITOR == "gnome":
                    wait_for(lambda: gnome_session.started(root / "compositor.log"), "the Shell", 20)
                # The other side's X11 display stays reachable: falling back to it must not happen.
                native_env[display] = dict(XDG_RUNTIME_DIR=str(runtime), XDG_SESSION_TYPE="wayland",
                                           WAYLAND_DISPLAY=sockets()[0], DISPLAY=DISPLAYS["b"])
            else:
                spawn(["Xvfb", display, "-screen", "0", "1280x720x24", "-nolisten", "tcp"])
            wait_for(lambda: inspect(side, "check-display"), "display ready", 20)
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
        if GNOME_ONLY:
            gnome_scenario(env)
            raise SystemExit(0)
        if not GROUP_ONLY:
            step("approve-peers")
            approve(env)
            scenario(env, relay)
            upgrade_scenario(env)
        group_scenario(env)
        if GROUP_ONLY:
            raise SystemExit(0)
        control_scenario(env)
        saved_settings(env, relay, token)
        print("Client scenario passed: late peer, killed waiter, relay restart with original TTL, token change, "
              "peer restart, wrong pin, unapproved key, wrong token backoff, status, pause, resume and stop, another "
              "user refused, saved relay token and consent, "
              "their removal, missing and locked credential service and no listen syscall but for the control socket.")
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
