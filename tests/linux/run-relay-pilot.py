#!/usr/bin/env python3
"""Real WSS + inner mutual TLS + native clipboards; no host ports/credentials/SSH."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

binary, helper = sys.argv[1:3]
logind_fixture = sys.argv[3] if len(sys.argv) > 3 else None
reconnect_mode = os.environ.get("OUR_CLIPBOARD_TEST_RECONNECT", "")
launch_config = os.environ.get("OUR_CLIPBOARD_TEST_LAUNCH_CONFIG") == "1"
named_peers = os.environ.get("OUR_CLIPBOARD_TEST_NAMED_PEERS") == "1"
enroll_peers = os.environ.get("OUR_CLIPBOARD_TEST_ENROLL_PEERS") == "1"
# Both approved device keys authenticate inner TLS; no offer files exist at all.
approved_pair = os.environ.get("OUR_CLIPBOARD_TEST_APPROVED_PAIR") == "1"
signed_offers = os.environ.get("OUR_CLIPBOARD_TEST_SIGNED_OFFERS") == "1"
compositor = os.environ.get("OUR_CLIPBOARD_TEST_COMPOSITOR", "sway")
wayland_mode = os.environ.get("OUR_CLIPBOARD_TEST_WAYLAND") == "1"
external = os.environ.get("OUR_CLIPBOARD_EXTERNAL_RELAY") == "1"
if launch_config and not named_peers:
    raise SystemExit("Launch fixture requires explicitly approved named peers")
if (named_peers or enroll_peers) and not signed_offers:
    raise SystemExit("Named peer fixture requires signed offers")
if approved_pair and not named_peers:
    raise SystemExit("Approved-pair fixture requires explicitly approved named peers")
if signed_offers and external:
    raise SystemExit("Signed-offer fixtures require a private disposable keyring and relay")
if wayland_mode and (external or os.geteuid() == 0):
    raise SystemExit("Wayland fixture requires a disposable non-root container without an external relay")
if compositor not in {"sway", "kwin", "gnome"} or (compositor != "sway" and not wayland_mode):
    raise SystemExit("Unsupported compositor fixture configuration")
backend_env = {}
if compositor == "gnome":
    # No protocol, but the extension of this project. Both are the user's choice there.
    import gnome_session
    backend, observer = "GNOME Shell adapter", "GNOME Shell owner-change counter"
else:
    backend = "Wayland data-control"
    observer = "Wayland " + os.environ.get("OUR_CLIPBOARD_TEST_PROTOCOL", "")
# A copy must reach its receiver and be committed there within this time. The sender uses
# about 300 ms of it, so 1000 ms left 700 ms for the disk, which a CI runner once exceeded.
ttl_ms = 30000 if reconnect_mode == "stale" else 3000
# An external relay runs in another container, where its process cannot be held. Its clients
# therefore connect through a forwarder of this fixture, which can.
external_port = 8443
relay_port = 8444 if external else 8443 if wayland_mode else 443
FORWARDER = """
import asyncio, sys
async def copy(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
        writer.write_eof()
    except OSError:
        writer.close()
async def forward(reader, writer):
    try:
        far_reader, far_writer = await asyncio.open_connection("127.0.0.1", int(sys.argv[2]))
        await asyncio.gather(copy(reader, far_writer), copy(far_reader, writer))
        far_writer.close()
    finally:
        writer.close()
async def main():
    server = await asyncio.start_server(forward, "127.0.0.1", int(sys.argv[1]))
    await server.serve_forever()
asyncio.run(main())
"""
children = []
handles = []

def spawn(args, *, env=None, log=None, stdin=None, json_log=None):
    out = subprocess.DEVNULL
    if log:
        out = open(log, "wb")
        handles.append(out)
    structured = subprocess.DEVNULL
    if json_log:
        structured = open(json_log, "wb")
        handles.append(structured)
    child = subprocess.Popen(args, env=env, stdin=stdin, stdout=structured, stderr=out)
    children.append(child)
    return child

fixture_started = time.monotonic()
steps = []  # [fixed step name, start, end or None while unfinished]
named_processes = {}

def step(name):
    """Name the next part of the scenario; call sites pass literals, never observed data."""
    now = time.monotonic()
    if steps and steps[-1][2] is None:
        steps[-1][2] = now
    steps.append([name, now, None])

def wait_for(check, seconds=10, name=None):
    if name:
        step(name)
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.05)
    raise AssertionError("Timed out; clipboard content and credentials omitted")

def report_failure(error):
    """Step names, durations and process exit codes only: no content, keys or addresses."""
    now = time.monotonic()
    current = steps[-1] if steps else ["fixture-setup", fixture_started, None]
    ended = {name: "running" if (code := process.poll()) is None else f"exit-{code}" if code >= 0 else f"signal-{-code}"
             for name, process in named_processes.items()}
    print("Pilot fixture failure: " + json.dumps({
        "step": current[0], "step_ms": round((now - current[1]) * 1000),
        "elapsed_ms": round((now - fixture_started) * 1000), "error": type(error).__name__,
        "processes": ended,
        "previous_steps_ms": [[name, round((end - start) * 1000)] for name, start, end in steps[:-1][-8:]],
    }), file=sys.stderr, flush=True)

def display_environment(display, base=None):
    env = dict(os.environ if base is None else base)
    env.pop("WAYLAND_DISPLAY", None)
    env.pop("WAYLAND_SOCKET", None)
    env.update(backend_env.get(display, {"DISPLAY": display, "XDG_SESSION_TYPE": "x11"}))
    return env

def inspect(display, mode):
    return subprocess.run([helper, "--replace-clipboard", mode], env=display_environment(display),
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5).returncode == 0

def seed(display, mode):
    return spawn([helper, "--replace-clipboard", mode], env=display_environment(display))

def status(path):
    return path.read_text() if path.exists() else ""

def offer_ready(path):
    if not path.exists():
        return False
    b = path.read_bytes()
    if signed_offers:
        return len(b) >= 164 and b[:5] == b"OCDO\x01" and len(b) == 154 + int.from_bytes(b[86:90], "big")
    return len(b) >= 10 and len(b) == 9 + int.from_bytes(b[5:9], "big")

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    try:
        display_workers = {}
        for display in (":91", ":92"):
            if wayland_mode and display == ":91":
                runtime = root / "wayland-runtime"
                runtime.mkdir(mode=0o700)
                native = dict(os.environ, XDG_RUNTIME_DIR=str(runtime), XDG_SESSION_TYPE="wayland")
                native.pop("DISPLAY", None)
                native.pop("WAYLAND_DISPLAY", None)
                native.pop("WAYLAND_SOCKET", None)
                if compositor == "kwin":
                    native.update(QT_QPA_PLATFORM="offscreen", QT_QUICK_BACKEND="software",
                                  LIBGL_ALWAYS_SOFTWARE="1", KWIN_COMPOSE="Q", LANG="C.UTF-8")
                    command = ["dbus-run-session", "--", "kwin_wayland", "--virtual", "--no-lockscreen",
                               "--no-global-shortcuts", "--socket", "wayland-pilot"]
                    version_command = ["kwin_wayland", "--version"]
                elif compositor == "gnome":
                    native = gnome_session.shell_environment(os.environ, runtime)
                    # On the same session bus as the keyring. Nothing here needs a system bus.
                    native["DBUS_SYSTEM_BUS_ADDRESS"] = native["DBUS_SESSION_BUS_ADDRESS"]
                    gnome_session.install(native)
                    command = gnome_session.shell_command()
                    version_command = ["gnome-shell", "--version"]
                else:
                    native.update(WLR_BACKENDS="headless", WLR_LIBINPUT_NO_DEVICES="1", WLR_RENDERER="pixman")
                    command = ["sway", "--unsupported-gpu", "--config", "/dev/null"]
                    version_command = ["sway", "--version"]
                version = subprocess.run(version_command, env=native, capture_output=True, timeout=5, check=True)
                print("Native compositor fixture: " + version.stdout.decode().strip(), flush=True)
                display_workers[display] = spawn(command, env=native, log=root / "compositor.log")
                named_processes["compositor"] = display_workers[display]
                wait_for(lambda: any(p.is_socket() for p in runtime.glob("wayland-*")), name="compositor-socket")
                if compositor == "gnome":
                    wait_for(lambda: gnome_session.started(root / "compositor.log"), 20, name="compositor-started")
                wayland_socket = next(p.name for p in runtime.glob("wayland-*") if p.is_socket())
                # A valid X11 display deliberately remains reachable: fallback must not use it.
                backend_env[display] = {k: native[k] for k in ("XDG_RUNTIME_DIR", "XDG_SESSION_TYPE")}
                backend_env[display].update(WAYLAND_DISPLAY=wayland_socket, DISPLAY=":92")
            else:
                display_workers[display] = spawn(["Xvfb", display, "-screen", "0", "1280x720x24", "-nolisten", "tcp"])
                named_processes["xvfb-" + display[1:]] = display_workers[display]
            wait_for(lambda: inspect(display, "check-display"), 20, name="display-ready")
        if wayland_mode:
            step("wayland-backend-selection")
            doctor = subprocess.run([binary, "doctor", "--clipboard"], env=display_environment(":91"), capture_output=True, timeout=5)
            assert doctor.returncode == 0 and backend.encode() in doctor.stdout, "Fixture did not select native Wayland"
            probe = subprocess.run([binary, "watch-probe", "--observe-clipboard", "1"], env=display_environment(":91"), capture_output=True, timeout=5)
            assert probe.stdout.decode().startswith(f"Watching: {observer}."), "Compositor uses another clipboard interface"
            print("Clipboard interface: " + observer, flush=True)
            missing_env = display_environment(":91")
            missing_env["WAYLAND_DISPLAY"] = "missing-wayland-socket"
            refused = subprocess.run([helper, "--replace-clipboard", "check-data-control"],
                                     env=missing_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            assert refused.returncode == 2, "Unavailable Wayland backend fell back to reachable X11"
        step("relay-certificate")
        cert, key = root / "relay.pem", root / "relay.key"
        if external:
            cert = Path("/tls/fullchain.pem")
        else:
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1",
                            "-keyout", str(key), "-out", str(cert), "-subj", "/CN=localhost",
                            "-addext", "subjectAltName=DNS:localhost", "-addext", "basicConstraints=critical,CA:FALSE",
                            "-addext", "keyUsage=critical,digitalSignature", "-addext", "extendedKeyUsage=serverAuth"], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            key.chmod(0o600)
        token = os.environ["OUR_CLIPBOARD_RELAY_TOKEN"] if external else secrets.token_hex(32)
        env = dict(os.environ, OUR_CLIPBOARD_RELAY_TOKEN=token, XDG_SESSION_TYPE="x11")
        env.pop("WAYLAND_DISPLAY", None)
        env.pop("WAYLAND_SOCKET", None)
        def accepts(port):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    return True
            except OSError:
                return False
        server = None
        if external:
            wait_for(lambda: accepts(external_port), name="external-relay-listening")
            forwarder = spawn([sys.executable, "-c", FORWARDER, str(relay_port), str(external_port)],
                              log=root / "forwarder.log")
            named_processes["forwarder"] = forwarder
        else:
            server = spawn([binary, "relay", "--listen", f"127.0.0.1:{relay_port}", "--tls-cert", str(cert),
                            "--tls-key", str(key)], env=env, log=root / "relay.log")
            named_processes["relay"] = server
        def listening():
            if server is not None and server.poll() is not None:
                raise AssertionError("Relay exited")
            return accepts(relay_port)
        wait_for(listening, name="relay-listening")
        def relay_connected():
            """Whether a client has an established connection to the relay."""
            rows = [line.split() for table in ("tcp", "tcp6")
                    for line in Path("/proc/net/" + table).read_text().splitlines()[1:]]
            return any(int(row[2].rsplit(":", 1)[1], 16) == relay_port and row[3] == "01" for row in rows)
        def stop_relay():
            assert server is not None and not external, "Fault injection must stay private"
            server.terminate()
            server.wait(timeout=3)
        def restart_relay(wrong_token=False):
            global server
            assert not external, "Fault injection must stay private"
            server_env = dict(env)
            if wrong_token:
                server_env["OUR_CLIPBOARD_RELAY_TOKEN"] = secrets.token_hex(32)
            server = spawn([binary, "relay", "--listen", f"127.0.0.1:{relay_port}", "--tls-cert", str(cert),
                            "--tls-key", str(key)], env=server_env, log=root / "relay.log")
            named_processes["relay"] = server
            wait_for(listening, name="relay-relistening")
        check_env = dict(env)
        for variable in ("DISPLAY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET", "XDG_SESSION_TYPE"):
            check_env.pop(variable, None)
        step("relay-preflight")
        check_args = ["strace", "-f", "-qq", "-e", "trace=listen", "-o", str(root / "check.trace"),
                      binary, "relay-check", "--relay", f"wss://localhost:{relay_port}/our-clipboard/v1",
                      "--relay-ca", str(cert)]
        check = subprocess.run(check_args, env=check_env, capture_output=True, timeout=20)
        assert check.returncode == 0 and b"check passed" in check.stdout, "WSS preflight failed"
        assert "listen(" not in (root / "check.trace").read_text(), "Preflight tried to listen"
        rejected = subprocess.run(check_args, env=dict(check_env, OUR_CLIPBOARD_RELAY_TOKEN=secrets.token_hex(32)),
                                  capture_output=True, timeout=20)
        assert rejected.returncode != 0 and not rejected.stdout, "Preflight accepted wrong transport credential"
        seed(":91", "seed-request")
        seed(":92", "seed-response")
        wait_for(lambda: inspect(":91", "inspect-request") and inspect(":92", "inspect-response"), name="seed-startup-clipboards")
        system_env = {}
        system_workers = {}
        def system_state(side, state):
            path = root / f"{side}.system"
            temp = root / f"{side}.system.tmp"
            temp.write_text(state)
            temp.replace(path)
        def start_system(side):
            ready = root / f"{side}.system-ready"
            if ready.exists():
                ready.unlink()
            system_workers[side] = spawn([logind_fixture, str(root / f"{side}.system"), str(ready)],
                                         env=system_env[side])
            wait_for(ready.exists)
        def enter_idle(side):
            before = status(root / f"{side}.log").count("IDLE:")
            if logind_fixture:
                system_state(side, "locked")
            else:
                (root / f"{side}.idle").touch()
            wait_for(lambda: status(root / f"{side}.log").count("IDLE:") > before, name="enter-idle")
        def leave_idle(side):
            before = status(root / f"{side}.log").count("ACTIVE:")
            if logind_fixture:
                system_state(side, "active")
            else:
                (root / f"{side}.idle").unlink()
            wait_for(lambda: status(root / f"{side}.log").count("ACTIVE:") > before, name="leave-idle")
        def display_pid(display):
            """The process owning the display; a compositor may be started through a wrapper."""
            native = backend_env.get(display)
            if native is None:
                return display_workers[display].pid
            with socket.socket(socket.AF_UNIX) as stream:
                stream.connect(str(Path(native["XDG_RUNTIME_DIR"]) / native["WAYLAND_DISPLAY"]))
                return struct.unpack("3i", stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]
        if logind_fixture:
            step("logind-diagnostics")
            desktop, foreign_desktop = ("Wayland", "x11") if wayland_mode else ("X11", "wayland")
            def session_environment():
                probe_env = display_environment(":91", system_env["a"])
                probe_env.pop("OUR_CLIPBOARD_RELAY_TOKEN", None)
                return probe_env
            for side in ("a", "b"):
                bus_path = root / f"{side}.bus"
                address = "unix:path=" + str(bus_path)
                spawn(["dbus-daemon", "--session", "--nofork", "--address=" + address])
                wait_for(bus_path.exists)
                system_env[side] = dict(env, DBUS_SYSTEM_BUS_ADDRESS=address)
                system_state(side, "locked" if side == "a" else "active")
                (root / f"{side}.pid").write_text(str(display_pid(":91" if side == "a" else ":92")))
                (root / f"{side}.type").write_text("wayland" if wayland_mode and side == "a" else "x11")
                start_system(side)
            # Exercise the public diagnostic against the same private login1/display
            # binding as the pilot, without relay credentials or clipboard writes.
            for state, expected in [("active", "Active"), ("locked", "Idle"),
                                    ("inactive", "Idle"), ("sleep", "Idle"),
                                    ("unknown", "Unknown"), ("foreign-user", "Unknown"),
                                    ("missing-user", "Unknown"), ("remote", "Idle"),
                                    (foreign_desktop, "Idle"), ("tty", "Idle"), ("greeter", "Idle")]:
                system_state("a", state)
                probe_env = session_environment()
                probe = subprocess.run(
                    ["strace", "-f", "-e", "trace=network", "-o", str(root / "session.trace"),
                     binary, "doctor", "--session"],
                    env=probe_env, capture_output=True, timeout=5)
                if expected == "Unknown":
                    assert probe.returncode == 2 and not probe.stdout, f"Session diagnostic accepted {state}"
                    assert b"Unknown" in probe.stderr, f"Missing Unknown diagnostic for {state}"
                else:
                    assert probe.returncode == 0 and not probe.stderr, f"Session diagnostic failed for {state}"
                    assert probe.stdout.decode().strip() == (
                        f"Linux/{desktop} session state: {expected}. No clipboard data accessed."), f"Wrong session state for {state}"
                trace = (root / "session.trace").read_text()
                assert "listen(" not in trace, "Session diagnostic tried to listen"
                assert "AF_INET" not in trace, "Session diagnostic tried Internet transport"
                assert not wayland_mode or "X11-unix" not in trace, "Wayland session diagnostic connected to X11"
                assert inspect(":91", "inspect-request"), "Session diagnostic changed clipboard"
            # Reachable X11 and an otherwise Active login1 session must not
            # override either native Wayland environment selection signal, and in a
            # Wayland session neither may stand in for a missing compositor.
            system_state("a", "active")
            for selection in ({"XDG_SESSION_TYPE": "wayland"},
                              {"XDG_SESSION_TYPE": "x11", "WAYLAND_DISPLAY": "wayland-private"}):
                probe_env = session_environment()
                probe_env.pop("WAYLAND_DISPLAY", None)
                probe_env["XDG_RUNTIME_DIR"] = str(root)  # Without any compositor.
                probe_env.update(selection)
                probe = subprocess.run(
                    ["strace", "-f", "-e", "trace=network", "-o", str(root / "session.trace"),
                     binary, "doctor", "--session"],
                    env=probe_env, capture_output=True, timeout=5)
                assert probe.returncode == 2 and not probe.stdout
                assert b"Unknown" in probe.stderr and b"Wayland" in probe.stderr
                trace = (root / "session.trace").read_text()
                assert "X11-unix" not in trace and "listen(" not in trace, "Wayland diagnostic fell back to X11"
                assert inspect(":91", "inspect-request"), "Rejected diagnostic changed clipboard"
            print(f"Session diagnostic passed ({desktop}): caller binding, incomplete metadata, unsupported sessions and no fallback")
            if wayland_mode:
                # Plasma runs KWin as a user service, outside any session. Only a single
                # local Wayland session of the user may then stand in for it.
                step("compositor-without-session")
                bound = (root / "a.pid").read_text()
                (root / "a.pid").write_text("1")
                def session_probe():
                    probe = subprocess.run([binary, "doctor", "--session"], env=session_environment(),
                                           capture_output=True, timeout=5)
                    output = (probe.stdout + probe.stderr).decode()
                    return next(state for state in ("Unknown", "Active", "Idle") if state in output)
                other = root / "a.other"
                for own, second, expected in [
                    ("active", None, "Active"), ("locked", None, "Idle"),
                    # Not the session of a compositor, so there is still no choice.
                    ("active", "tty", "Active"), ("active", "remote", "Active"),
                    ("active", "closing", "Active"), ("locked", "tty", "Idle"),
                    # Two candidates, or one which cannot be judged.
                    ("active", "active", "Unknown"), ("active", "locked", "Unknown"),
                    ("active", "inactive", "Unknown"), ("tty", "tty", "Unknown"),
                ]:
                    system_state("a", own)
                    if second is None:
                        other.unlink(missing_ok=True)
                    else:
                        other.write_text(second)
                    observed = session_probe()
                    assert observed == expected, f"Compositor without a session, {own}/{second}: {observed}"
                    assert inspect(":91", "inspect-request"), "Session lookup changed clipboard"
                other.unlink()
                (root / "a.pid").write_text(bound)
                system_state("a", "active")
                print("Compositor without a session passed: one local Wayland session accepted, several or none refused")
            # One long-lived observer: transitions, then loss of the pinned owner
            # without rebinding to its replacement.
            watch_env = session_environment()
            def watch_lines(path):
                # Drop the elapsed and wall-clock columns, which vary per run.
                return [line.split(" ", 2)[2] for line in status(path).splitlines()]
            system_state("a", "active")
            watch_log = root / "watch.log"
            watch = spawn(["strace", "-f", "-qq", "-e", "trace=network", "-o", str(root / "watch.trace"),
                           binary, "doctor", "--session", "--watch", "--duration", "8"],
                          env=watch_env, json_log=watch_log, log=root / "watch.err")
            expected_lines = ["state Active"]
            wait_for(lambda: watch_lines(watch_log) == expected_lines, 3)
            for state, line in [("locked", "state Idle"), ("active", "state Active")]:
                system_state("a", state)
                expected_lines.append(line)
                wait_for(lambda: watch_lines(watch_log) == expected_lines, 3)
            system_workers["a"].terminate()
            system_workers["a"].wait(timeout=3)
            expected_lines.append("state Unknown reason=binding_lost")
            wait_for(lambda: watch_lines(watch_log) == expected_lines, 3)
            start_system("a")
            assert watch.wait(timeout=12) == 0, "Session watch did not end normally"
            expected_lines.append("ended")
            assert watch_lines(watch_log) == expected_lines, "Unexpected session watch transitions"
            assert not status(root / "watch.err"), "Session watch wrote diagnostics"
            trace = (root / "watch.trace").read_text()
            assert "listen(" not in trace and "AF_INET" not in trace, "Session watch used network transport"
            structured = subprocess.run([binary, "doctor", "--session", "--watch", "--duration", "1", "--json"],
                                        env=watch_env, capture_output=True, timeout=5)
            records = [json.loads(line) for line in structured.stdout.splitlines()]
            assert structured.returncode == 0 and not structured.stderr, "Structured session watch failed"
            assert [set(r) for r in records] == [{"version", "state", "elapsed_ms", "time"},
                                                 {"version", "event", "elapsed_ms", "time"}], "Unexpected watch fields"
            assert records[0]["state"] == "active" and records[1]["event"] == "ended"
            assert inspect(":91", "inspect-request"), "Session watch changed clipboard"
            print("Session watch passed: Active/Idle/Active transitions, pinned owner loss without rebinding, bounded exit")
            # Scripted login1 reads: the service, not timing, decides which read of an
            # observation sees which session state. No run may report Active unless
            # the scripted session really was usable.
            READS = ("session", "manager", "session")  # One observation in src/logind.rs.
            def observation(*states):
                states = states if len(states) > 1 else states * len(READS)
                return [{"read": read, **(state if isinstance(state, dict) else {"state": state})}
                        for read, state in zip(READS, states)]
            locked, active = observation("locked"), observation("active")
            # A change between two unusable states lands between the reads...
            sleep_to_locked = observation("sleep", "locked", "locked")
            # ...or inside one reply: Active from the old state, LockedHint from the new.
            locked_to_inactive = observation({"state": "inactive", "mix": {"Active": "locked"}}, "inactive", "inactive")
            slow = {"state": "active", "delay_ms": 120}
            scenarios = [
                # (name, calls before the repeated tail, tail, exact transitions)
                ("one change in every observation", locked, sleep_to_locked, ["Idle"]),
                ("one change in every observation after Active", active * 8, sleep_to_locked, ["Active", "Idle"]),
                ("one change inside every session reply", locked, locked_to_inactive, ["Idle"]),
                # The interleaving which matches the log of CI job 123204597051.
                ("sleep to unknown", observation("sleep") * 8 + observation("sleep", "unknown", "unknown"),
                 observation("unknown"), ["Idle", "Unknown reason=unverified"]),
                # Two changes inside one observation look Active; confirmation holds it back.
                ("isolated double change", locked * 8 + observation("sleep", "locked", "sleep"), locked, ["Idle"]),
                ("read error after a usable session reply",
                 active * 8 + observation("active", {"state": "active", "fail": "error"}, "active")[:2], active,
                 ["Active", "Unknown reason=query_failed", "Active"]),
                # The cached Active expires before the 200 ms method timeout is reported.
                ("reply after the method timeout",
                 active * 8 + observation(slow, {"state": "locked", "delay_ms": 300}, "locked")[:2], locked,
                 ["Active", "Unknown reason=stale", "Unknown reason=query_failed", "Idle"]),
                ("complete but older than the cache age", active * 8, observation(slow), ["Active", "Unknown reason=stale"]),
                ("owner replaced inside an observation",
                 active * 8 + observation("active", {"state": "active", "fail": "exit"}, "active")[:2], active,
                 ["Active", "Unknown reason=binding_lost"]),
            ]
            script = root / "script.json"
            (root / "script.pid").write_text((root / "a.pid").read_text())
            (root / "script.type").write_text((root / "a.type").read_text())
            system_state("a", "active")
            for number, (name, prefix, tail, expected) in enumerate(scenarios):
                system_workers["a"].terminate()
                system_workers["a"].wait(timeout=3)
                script.write_text(json.dumps({"calls": prefix + tail, "repeat_from": len(prefix)}))
                ready = root / f"script-{number}.ready"
                system_workers["a"] = spawn([logind_fixture, "--script", str(script), str(ready)], env=system_env["a"])
                wait_for(ready.exists)
                replaced = prefix[-1].get("fail") == "exit"
                log = root / f"script-{number}.log"
                watch = spawn([binary, "doctor", "--session", "--watch", "--duration", "3"], env=watch_env, json_log=log)
                if replaced:
                    assert system_workers["a"].wait(timeout=5) == 0, f"Scripted login1 failed: {name}"
                    start_system("a")
                assert watch.wait(timeout=8) == 0, f"Scripted session watch failed: {name}"
                lines = watch_lines(log)
                assert lines == [f"state {line}" for line in expected] + ["ended"], f"{name}: {lines}"
                served = [int(line) for line in (root / "script.served").read_text().split()]
                if replaced:
                    assert served == list(range(len(prefix))), f"Replacement login1 was queried: {name}"
                else:
                    assert system_workers["a"].poll() is None, f"Scripted login1 failed: {name}"
                    assert served.count(len(prefix)) >= 2, f"Script did not reach its tail: {name}"
            system_workers["a"].terminate()
            system_workers["a"].wait(timeout=3)
            start_system("a")
            assert inspect(":91", "inspect-request"), "Scripted session watch changed clipboard"
            print(f"Scripted login1 passed: {len(scenarios)} exact read sequences, no Active without a usable session")
            system_state("a", "locked")
        step("start-pilots")
        room = secrets.token_hex(32)  # Public routing ID, not a credential.
        def pause_client(side):
            # Control commands need only syntactically valid local settings, not
            # a credential, enrolled identity, active relay or clipboard backend.
            control = root / f"{side}.control.json"
            control.write_text(json.dumps({
                "version": 1, "relay": f"wss://localhost:{relay_port}/our-clipboard/v1",
                "room": room, "side": side, "identity_profile": "not-initialized",
                "peer_name": "not-approved", "offer": f"{side}.offer",
                "peer_offer": "control-unused.offer", "pause_file": f"{side}.pause",
                "idle_file": f"{side}.idle", "max_drift_ppm": 1000, "clock_granularity_ms": 1,
            }))
            control.chmod(0o600)
            control_env = dict(check_env)
            control_env.pop("OUR_CLIPBOARD_RELAY_TOKEN", None)
            trace = root / f"{side}.control.trace"
            requested = subprocess.run(["strace", "-f", "-qq", "-e", "trace=connect,listen", "-o", str(trace),
                                        binary, "pilot", "pause", "--file", str(control)],
                                       env=control_env, capture_output=True, timeout=5)
            assert requested.returncode == 0 and b"not acknowledgement" in requested.stdout, "Pause request failed"
            assert "connect(" not in trace.read_text() and "listen(" not in trace.read_text(), "Pause command used transport/credential IPC"
            observed = subprocess.run([binary, "pilot", "controls", "--file", str(control)],
                                      env=control_env, capture_output=True, timeout=5)
            assert observed.returncode == 0 and b"Local Pause marker: present" in observed.stdout, "Pause marker not observable"

        clients, launches = {}, {}
        device_fingerprints = {}
        if signed_offers:
            assert os.environ.get("OUR_CLIPBOARD_PRIVATE_KEYRING_BUS") == "1", "Private keyring required"
            for side in ("a", "b"):
                result = subprocess.run([binary, "identity", "init", "--profile", "pilot-" + side],
                                        env=env, capture_output=True, timeout=10)
                assert result.returncode == 0, "Disposable identity initialization failed"
                device_fingerprints[side] = result.stdout.decode().splitlines()[0].split(": ", 1)[1]
        (root / "a.idle").touch()  # Start without initializing a native observer.
        for side, display, peer in (("a", ":91", "b"), ("b", ":92", "a")):
            args = ["strace", "-f", "-qq", "-e", "trace=listen,connect" if wayland_mode else "trace=listen", "-o", str(root / f"{side}.trace"),
                    binary, "pilot", "--replace-clipboard", "--status-json", "--relay", f"wss://localhost:{relay_port}/our-clipboard/v1",
                    "--relay-ca", str(cert), "--room", room, "--side", side,
                    "--offer", str(root / f"{side}.offer"), "--peer-offer", str(root / f"{peer}-for-{side}.offer"),
                    "--seconds", "90" if reconnect_mode == "stale" else "45" if reconnect_mode else "20", "--ttl-ms", str(ttl_ms), "--idle-file", str(root / f"{side}.idle"), "--pause-file", str(root / f"{side}.pause"), "--max-drift-ppm", "1000",
                    "--clock-granularity-ms", "1"]
            if approved_pair:
                for option in ("--room", "--side", "--offer", "--peer-offer"):
                    at = args.index(option)
                    del args[at:at + 2]
                args.append("--approved-pair")
            if signed_offers:
                args.extend(["--identity-profile", "pilot-" + side])
            if named_peers:
                args.extend(["--peer-name", "remote"])
            if reconnect_mode:
                args.append("--reconnect")
            if logind_fixture:
                args.append("--logind-idle")
            if launch_config:
                settings = {
                    "version": 1, "relay": f"wss://localhost:{relay_port}/our-clipboard/v1",
                    "room": room, "side": side, "identity_profile": "pilot-" + side, "peer_name": "remote",
                    "offer": f"{side}.offer", "peer_offer": f"{peer}-for-{side}.offer", "relay_ca": "relay.pem",
                    "idle_file": f"{side}.idle", "pause_file": f"{side}.pause", "seconds": 45,
                    "ttl_ms": ttl_ms, "max_drift_ppm": 1000, "clock_granularity_ms": 1,
                    "reconnect": bool(reconnect_mode), "status_json": True,
                    # Deprecated, without effect: existing launch files keep working.
                    "experimental_wayland": wayland_mode and side == "a",
                }
                if approved_pair:
                    for field in ("room", "side", "offer", "peer_offer"):
                        del settings[field]
                    settings["approved_pair"] = True
                launch = root / f"{side}.json"
                launch.write_text(json.dumps(settings))
                launch.chmod(0o600)
                checked = subprocess.run([binary, "pilot", "config-check", "--file", str(launch)],
                                         env=env, capture_output=True, timeout=5)
                assert checked.returncode == 0 and b"No credentials" in checked.stdout, "Launch static validation failed"
                from preflight_scenario import check as check_local_preflight
                check_local_preflight(root, binary, display_environment(display, env), settings, side, device_fingerprints)
                # The fixture cwd is /tmp, not the configuration's temporary directory.
                args = args[:args.index("pilot") + 1] + ["--config", str(launch), "--replace-clipboard"]
            launches[side] = (args, display_environment(display, system_env.get(side, env)))
            clients[side] = spawn(args, env=launches[side][1], stdin=subprocess.PIPE,
                                  log=root / f"{side}.log", json_log=root / f"{side}.jsonl")
            named_processes["pilot-" + side] = clients[side]
        def kill_client(side):
            """Crash one pilot and keep what its first process wrote."""
            tracer = clients[side].pid
            # SIGKILL the pilot itself: killing strace would only detach from it.
            pilots = [int(stat.parent.name) for stat in Path("/proc").glob("[0-9]*/stat")
                      if stat.read_text().rsplit(")", 1)[1].split()[1] == str(tracer)]
            assert len(pilots) == 1, "Traced pilot not found"
            os.kill(pilots[0], signal.SIGKILL)
            clients[side].wait(timeout=5)
            assert "listen(" not in (root / f"{side}.trace").read_text(), "Endpoint tried to listen"
            for suffix in ("log", "jsonl"):
                (root / f"{side}.{suffix}").rename(root / f"{side}-first.{suffix}")
        def start_client(side):
            args, client_env = launches[side]
            clients[side] = spawn(args, env=client_env, stdin=subprocess.DEVNULL,
                                  log=root / f"{side}.log", json_log=root / f"{side}.jsonl")
            named_processes["pilot-" + side] = clients[side]
        if wayland_mode:
            step("missing-compositor-refused")
            denied_env = display_environment(":91", env)
            denied_env["WAYLAND_DISPLAY"] = "missing-wayland-socket"  # DISPLAY still names a reachable X11 server.
            denied = subprocess.run([binary, "pilot", "--replace-clipboard", "--relay", f"wss://localhost:{relay_port}/our-clipboard/v1",
                                     "--room", room, "--side", "a", "--offer", str(root / "denied.offer"),
                                     "--peer-offer", str(root / "missing.offer"), "--max-drift-ppm", "1000", "--clock-granularity-ms", "1"],
                                    env=denied_env, capture_output=True, timeout=5)
            assert denied.returncode == 2 and b"compositor not reachable" in denied.stderr, "Missing compositor was not refused"
            assert not (root / "denied.offer").exists(), "Rejected Wayland request published an offer"
        if approved_pair:
            for client in clients.values():
                client.stdin.close()  # Neither a prompt nor any exchanged file.
        else:
            wait_for(lambda: offer_ready(root / "a.offer") and offer_ready(root / "b.offer"), name="exchange-offers")
        for side, peer in () if approved_pair else (("a", "b"), ("b", "a")):
            data = (root / f"{peer}.offer").read_bytes()
            temp = root / f"{peer}-for-{side}.tmp"
            shutil.copyfile(root / f"{peer}.offer", temp)
            temp.replace(root / f"{peer}-for-{side}.offer")
            if signed_offers:
                fingerprint = "ed25519-sha256-v1:" + hashlib.sha256(b"our-clipboard/device-id/v1\0" + data[5:37]).hexdigest()
                assert fingerprint == device_fingerprints[peer], "Pilot did not reload its initialized device key"
            else:
                fingerprint = "sha256:" + hashlib.sha256(data).hexdigest()
            if not named_peers:
                clients[side].stdin.write((fingerprint + "\n").encode())
                clients[side].stdin.flush()
            # EOF in named mode proves it never falls back to an interactive prompt.
            clients[side].stdin.close()
        wait_for(lambda: "IDLE:" in status(root / "a.log") and "READY:" in status(root / "b.log"),
                 40 if reconnect_mode == "stale" else 10, name="idle-startup")
        assert "READY:" not in status(root / "a.log"), "Paused startup initialized the observer"
        (root / "a.idle").unlink()
        if logind_fixture:
            time.sleep(0.2)
            assert "READY:" not in status(root / "a.log"), "Manual marker bypassed locked system session"
            leave_idle("a")
        wait_for(lambda: all("READY:" in status(root / f"{s}.log") for s in ("a", "b")), name="both-ready")
        assert inspect(":91", "inspect-request") and inspect(":92", "inspect-response"), "Startup contents propagated"
        seed(":91", "seed-request")  # Same text, new local copy.
        wait_for(lambda: inspect(":92", "inspect-request"), 5, name="first-copy-a-to-b")
        wait_for(lambda: "Peer confirmed application." in status(root / "a.log"), 5, name="first-receipt-a")
        seed(":92", "seed-response")
        wait_for(lambda: inspect(":91", "inspect-response"), 5, name="first-copy-b-to-a")
        wait_for(lambda: "Peer confirmed application." in status(root / "b.log"), 5, name="first-receipt-b")
        if reconnect_mode:
            from reconnect_scenario import run
            expected_apps, expected_pending, expected_exit = run(
                root, clients, mode=reconnect_mode, stop_relay=stop_relay, restart_relay=restart_relay,
                seed=seed, inspect=inspect, status=status, wait_for=wait_for, step=step, pause=pause_client,
                kill_client=kill_client, start_client=start_client, relay_connected=relay_connected)
        else:
            expected_apps, expected_pending, expected_exit = 3, 1, 0
            idle_receiver, active_sender = ("a", "b") if wayland_mode else ("b", "a")
            idle_display, source_display = (":91", ":92") if wayland_mode else (":92", ":91")
            # While paused, local copies are not read/published and remote values are
            # buffered without writes/ACKs. Expiry keeps its original signed TTL.
            enter_idle(idle_receiver)
            local_before = status(root / f"{idle_receiver}.log").count("New local copy selected.")
            seed(idle_display, "seed-request")
            time.sleep(0.2)
            assert inspect(source_display, "inspect-response"), "Idle local copy was published"
            seed(source_display, "seed-response")
            wait_for(lambda: "Peer event buffered while Idle" in status(root / f"{idle_receiver}.log"), name="idle-event-buffered")
            assert inspect(idle_display, "inspect-request"), "Idle remote event wrote clipboard"
            time.sleep(ttl_ms / 1000 + 0.4)
            leave_idle(idle_receiver)
            wait_for(lambda: "ACTIVE:" in status(root / f"{idle_receiver}.log"), name="idle-resumed")
            time.sleep(0.4)
            assert inspect(idle_display, "inspect-request"), "Expired Idle event was applied"
            assert inspect(source_display, "inspect-response"), "Paused copy was replayed on resume"
            assert status(root / f"{idle_receiver}.log").count("New local copy selected.") == local_before, "Observer replayed an Idle change"
            # A new copy after resuming is observable, even with the same payload.
            seed(idle_display, "seed-response")
            wait_for(lambda: status(root / f"{idle_receiver}.log").count("Peer confirmed application.") == 2, name="new-copy-after-idle")
            # A fresh pending value is applied once after resume, without TTL renewal.
            enter_idle(idle_receiver)
            buffered_before = status(root / f"{idle_receiver}.log").count("Peer event buffered while Idle")
            seed(source_display, "seed-request")
            wait_for(lambda: status(root / f"{idle_receiver}.log").count("Peer event buffered while Idle") > buffered_before, name="fresh-idle-event-buffered")
            assert inspect(idle_display, "inspect-response"), "Idle buffer wrote before resume"
            # The sender repeats an unconfirmed copy every 500 ms. A repeat right after the resume
            # can be applied instead of the buffered copy, so hold the relay until that is applied.
            # Both pilots keep running: a stopped one would lose its login1 state and go Idle.
            held = forwarder if external else server
            held.send_signal(signal.SIGSTOP)
            try:
                time.sleep(0.1)  # A repeat which already left the relay still arrives while Idle.
                leave_idle(idle_receiver)
                wait_for(lambda: inspect(idle_display, "inspect-request"), name="fresh-idle-event-applied")
            finally:
                held.send_signal(signal.SIGCONT)
            wait_for(lambda: status(root / f"{active_sender}.log").count("Peer confirmed application.") == 2, name="fresh-idle-event-receipt")
            # Manual Pause ends the authenticated session; unlike Idle it cannot resume.
            enter_idle("a")
            seed(":92", "seed-response")
            wait_for(lambda: "Peer event buffered while Idle" in status(root / "a.log"), name="idle-event-before-pause")
            assert inspect(":91", "inspect-request"), "Idle value applied before manual Pause"
            if logind_fixture:
                for state in ("inactive", "sleep", "unknown"):
                    system_state("a", state)
                    time.sleep(0.2)
                    expected = "Unknown" if state == "unknown" else "Idle"
                    wait_for(lambda: f"System session: {expected}" in status(root / "a.log"), name="system-idle-state")
                    assert inspect(":91", "inspect-request"), "System Idle wrote native clipboard"
                # A replacement well-known service must not unlock the pinned monitor.
                system_workers["a"].terminate()
                system_workers["a"].wait(timeout=3)
                system_state("a", "active")
                start_system("a")
                active_before = status(root / "a.log").count("ACTIVE:")
                time.sleep(0.5)
                assert status(root / "a.log").count("ACTIVE:") == active_before, "Replacement login1 unlocked session"
                assert inspect(":91", "inspect-request"), "Unknown system state wrote clipboard"
            pause_client("a")
            wait_for(lambda: "PAUSED: session ended" in status(root / "a.log"), name="manual-pause")
        step("pilots-exit")
        for side, process in clients.items():
            assert process.wait(timeout=35) == expected_exit, "Pilot exited unsuccessfully"
            assert "listen(" not in (root / f"{side}.trace").read_text(), "Endpoint tried to listen"
        if wayland_mode:
            assert "X11-unix" not in (root / "a.trace").read_text(), "Wayland pilot connected to X11"
            assert f"Clipboard changes come from {observer}." in status(root / "a.log"), "No native clipboard session"
            assert ("DEPRECATED: --experimental-wayland" in status(root / "a.log")) == launch_config, "Wrong deprecation notice"
            print(f"Wayland/X11 pilot passed with {backend}, a reachable unused X11 display and no XWayland fallback")
        step("untrusted-peer-rejected")
        bad_args = ["strace", "-f", "-qq", "-e", "trace=listen,connect", "-o", str(root / "bad.trace"),
                     binary, "pilot", "--replace-clipboard", "--relay", f"wss://localhost:{relay_port}/our-clipboard/v1",
                     "--relay-ca", str(cert), "--room", room, "--side", "a", "--offer", str(root / "bad.offer"),
                     "--peer-offer", str(root / "b.offer"), "--seconds", "12", "--ttl-ms", "1000",
                     "--max-drift-ppm", "1000", "--clock-granularity-ms", "1"]
        if signed_offers:
            bad_args.extend(["--identity-profile", "pilot-a"])
        if approved_pair:
            assert not list(root.glob("*.offer")), "Approved pair created an offer"
            from peer_pin_scenario import reject_unapproved_pair
            # The derived room never changes, and the reconnect scenario leaves a
            # dead waiter in it, which the relay would keep for two minutes.
            stop_relay()
            restart_relay()
            seed(":91", "seed-request")
            wait_for(lambda: inspect(":91", "inspect-request"), name="approved-pair-reseed")
            step("unapproved-pair-rejected")
            reject_unapproved_pair(root, binary, env, relay_port, cert, spawn, status, wait_for)
            assert inspect(":91", "inspect-request"), "Rejected pair changed the clipboard"
        else:
            bad = spawn(bad_args, env=dict(env, DISPLAY=":91"), stdin=subprocess.PIPE, log=root / "bad.log")
            bad.stdin.write(b"yes\n")
            bad.stdin.close()
            assert bad.wait(timeout=5) == 2, "Unverified fingerprint was accepted"
            assert "Peer fingerprint confirmation failed" in status(root / "bad.log"), "Expected trust rejection diagnostic"
            connections = [line for line in (root / "bad.trace").read_text().splitlines() if "connect(" in line]
            # Signing reloads Secret Service over local Unix IPC before the prompt.
            # No Internet/TCP connection may precede fingerprint confirmation.
            assert not connections or (signed_offers and all("AF_UNIX" in line for line in connections)), "Transport connected before fingerprint confirmation"
            assert "listen(" not in (root / "bad.trace").read_text(), "Rejected endpoint tried to listen"
        if signed_offers and not approved_pair:
            # A signed-mode pilot must reject an otherwise valid legacy offer,
            # even if stdin would confirm it. Never silently downgrade trust.
            legacy = root / "legacy.offer"
            legacy.write_bytes((root / "b.offer").read_bytes()[90:-64])
            downgrade_args = bad_args.copy()
            for option, value in (("--offer", root / "downgrade.offer"),
                                  ("--peer-offer", legacy), ("-o", root / "downgrade.trace")):
                downgrade_args[downgrade_args.index(option) + 1] = str(value)
            downgrade = spawn(downgrade_args, env=dict(env, DISPLAY=":91"),
                              stdin=subprocess.DEVNULL, log=root / "downgrade.log")
            assert downgrade.wait(timeout=5) == 2, "Unsigned offer accepted in signed mode"
            assert "no legacy fallback" in status(root / "downgrade.log"), "Missing downgrade diagnostic"
            trace = (root / "downgrade.trace").read_text()
            assert all("AF_UNIX" in line for line in trace.splitlines() if "connect(" in line), "Downgrade reached relay"
            assert "listen(" not in trace, "Downgrade rejection opened a listener"
        if enroll_peers:
            step("enroll-peers")
            from peer_pin_scenario import enroll
            enroll(root, binary, env, room, device_fingerprints)
        if launch_config:
            print("Launch configuration passed: relative paths, separate consent and selected peer, real WSS reconnect")
        if named_peers:
            for side in clients:
                assert "SAVED PEER VERIFIED:" in status(root / f"{side}.log"), "No explicit pin verification"
                assert "then type that full fingerprint" not in status(root / f"{side}.log"), "Named peer prompted"
            if not approved_pair:
                step("changed-trust-rejected")
                from peer_pin_scenario import reject_changed_or_unusable_trust
                reject_changed_or_unusable_trust(root, binary, env, room, bad_args,
                                                spawn, status, wait_for, offer_ready)
        step("structured-status")
        # Completed subprocess streams must contain JSON only, with fixed content-free fields.
        for side in clients:
            records = [json.loads(line) for line in (root / f"{side}.jsonl").read_text().splitlines()]
            assert records and records[0] == {"version": 1, "state": "starting"}, "Missing structured start"
            for record in records:
                assert record["version"] == 1 and set(record) in ({"version", "state"}, {"version", "event"}), "Unexpected status fields"
                if "state" in record:
                    assert record["state"] in {"starting", "waiting_for_peer_offer", "connecting", "synchronizing", "disconnected", "idle", "ready", "paused", "ended", "failed"}, "Unexpected state"
                else:
                    assert record["event"] in {"local_copy_selected", "local_applied", "peer_buffered_idle", "peer_application_confirmed", "local_event_expired", "peer_session_replaced"}, "Unexpected event"
            states = [r["state"] for r in records if "state" in r]
            assert "ready" in states, "No structured readiness"
            assert ("waiting_for_peer_offer" in states) != approved_pair, "Unexpected offer exchange state"
            if side == "a":
                assert states.index("idle") < states.index("ready"), "Idle startup claimed readiness"
            expected_end = "failed" if expected_exit else "paused" if "PAUSED:" in status(root / f"{side}.log") else "ended"
            assert states[-1] == expected_end, "Incorrect terminal status"
            confirmed = sum(r.get("event") == "peer_application_confirmed" for r in records)
            assert confirmed == status(root / f"{side}.log").count("Peer confirmed application."), "Structured ACK differs from verified receipt"
            replaced = sum(r.get("event") == "peer_session_replaced" for r in records)
            assert replaced == int(reconnect_mode == "restart" and side == "a"), "Unexpected session replacement"
            # A restarted pilot is a new process which never saw the outage.
            if reconnect_mode and not (reconnect_mode == "restart" and side == "b"):
                assert "disconnected" in states, "No structured outage state"
                if not expected_exit:
                    disconnected = states.index("disconnected")
                    assert "synchronizing" in states[disconnected + 1:] and "ready" in states[disconnected + 1:], "Reconnect skipped readiness checks"
        print("Structured status passed: JSON-only output, readiness/Idle/reconnect/terminal states and verified application receipts")
        step("application-counts")
        logs = status(root / "a.log") + status(root / "b.log")
        direct, pending = logs.count("Applied peer event."), logs.count("Applied pending peer event.")
        counts = f"{direct} direct and {pending} buffered applications, expected {expected_apps} and {expected_pending}"
        assert direct + pending == expected_apps + expected_pending, "Unexpected repeated application/echo: " + counts
        assert pending == expected_pending, "A repetition was applied instead of the buffered value: " + counts
        if wayland_mode and logind_fixture:
            # Last, because it ends the compositor: the session was found through it.
            system_state("a", "active")
            lost_log = root / "compositor-lost.log"
            watch = spawn([binary, "doctor", "--session", "--watch", "--duration", "10"],
                          env=session_environment(), json_log=lost_log)
            wait_for(lambda: watch_lines(lost_log) == ["state Active"], 5, name="compositor-bound")
            os.kill(display_pid(":91"), signal.SIGKILL)
            wait_for(lambda: watch_lines(lost_log) == ["state Active", "state Unknown reason=binding_lost"], 5,
                     name="compositor-lost")
            watch.terminate()
            print("Compositor loss passed: Active ends although login1 still reports it")
        if signed_offers:
            for side in ("a", "b"):
                result = subprocess.run([binary, "identity", "show", "--profile", "pilot-" + side],
                                        env=env, capture_output=True, timeout=10)
                assert result.returncode == 0 and device_fingerprints[side] in result.stdout.decode(), "Device identity changed"
            if not approved_pair:
                print("System-store signed offers passed: stable device key, bound session/room/role, fresh TLS and confirmations")
        if approved_pair:
            print("Approved pair passed: device-key inner TLS, derived room/side, no offers, unapproved key and X.509 peer refused")
        if reconnect_mode:
            print("Reconnect fault injection passed: " + reconnect_mode)
        print("Outbound WSS pilot passed: Idle startup/pause/resume/TTL, real HTTPS, pinned peer TLS, independent confirmations, startup isolation, bidirectional writes/ACKs and no client listen syscall.")
    except Exception as error:
        report_failure(error)
        if signed_offers:
            try:
                from credential_probe import snapshot
                print("Private credential fixture metadata: " + json.dumps(snapshot(), sort_keys=True), file=sys.stderr)
            except Exception:
                print("Private credential fixture metadata: probe unavailable", file=sys.stderr)
        # Application statuses contain only public fingerprints and static operation names.
        for name in ("a.log", "b.log", "pair-victim-a.log", "pair-victim-b.log", "relay.log", "forwarder.log", "compositor.log"):
            if (root / name).exists():
                print(status(root / name), file=sys.stderr)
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
