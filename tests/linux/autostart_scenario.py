#!/usr/bin/env python3
"""`client autostart` with a real systemd user manager, logind, Secret Service and relay.

Runs as root in a disposable container. The user `tester` logs in to a synthetic desktop: a login session
with an X server and graphical-session.target. Nothing but that target starts the client.
"""
import json
import os
from pathlib import Path
import pty
import pwd
import secrets
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time

binary, helper = sys.argv[1:3]
USER, HOME = "tester", Path("/home/tester")
UNITS = HOME / ".config/systemd/user"
CONFIG = HOME / ".config/our-clipboard"
UNIT = "our-clipboard-client-pilot-a.service"
URL = "wss://127.0.0.1:443/our-clipboard/v1"
# What a path can hold, but for what systemd refuses in the path of a program.
PROGRAM = HOME / "apps $HOME 100% %h & <x> ;#/our-clipboard"
LAUNCH = HOME / "settings \"q\" 'a' \\n ${HOME} 100% %h/żółć.json"
token = secrets.token_hex(32)
current_step = "setup"
children = []


def step(name):
    global current_step
    current_step = name
    print("autostart scenario: " + name, flush=True)


def wait_for(check, what, seconds=20):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.1)
    raise AssertionError(f"{current_step}: timed out waiting for {what}")


def user_env(**extra):
    uid = pwd.getpwnam(USER).pw_uid
    return dict({"HOME": str(HOME), "USER": USER, "LANG": "C.UTF-8", "PATH": "/usr/bin:/bin",
                 "XDG_RUNTIME_DIR": f"/run/user/{uid}",
                 "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{uid}/bus"}, **extra)


def as_user(*args, data=None, **extra):
    return subprocess.run(args, env=user_env(**extra), user=USER, group=USER, extra_groups=[], cwd=HOME, input=data,
                          stdin=subprocess.DEVNULL if data is None else None, capture_output=True, timeout=60)


# Where `enable` is run. This X server is there without a login, too.
DESKTOP = {"DISPLAY": ":92", "XDG_SESSION_TYPE": "x11"}


def cli(*args, code=0, data=None, program=PROGRAM, **extra):
    result = as_user(str(program), *args, data=data, **extra)
    output = result.stdout.decode() + result.stderr.decode()
    assert token not in output, f"{current_step}: token shown"
    assert result.returncode == code, f"{current_step}: {' '.join(args[:3])} exit {result.returncode}: {output}"
    return output


def systemctl(*args):
    return as_user("systemctl", "--user", *args)


def unit(unit=UNIT):
    """Without the start limit, which only counts how often this scenario logs in."""
    names = ("ActiveState", "SubState", "Result", "NRestarts", "MainPID", "ExecMainPID", "ExecMainStatus")
    shown = systemctl("show", unit, "--property=" + ",".join(names)).stdout.decode()
    return dict(line.split("=", 1) for line in shown.splitlines())


def confirm(*commands, question="Type yes", **extra):
    """Run commands side by side, each in a terminal of its own, and answer the one question of each."""
    running = []
    for command in commands:
        leader, follower = pty.openpty()
        child = subprocess.Popen([str(PROGRAM), *command], env=user_env(**extra), user=USER, group=USER, extra_groups=[],
                                 stdin=follower, stdout=follower, stderr=follower, start_new_session=True)
        children.append(child)
        os.close(follower)
        running.append((child, leader, bytearray()))
    def read(leader, shown):
        try:
            shown += os.read(leader, 4096)
        except OSError:
            return False
        return True
    for child, leader, shown in running:
        while question.encode() not in shown:
            assert select.select([leader], [], [], 40)[0] and read(leader, shown), f"{current_step}: {shown.decode()}"
        os.write(leader, b"yes\n")
    for child, leader, shown in running:
        while read(leader, shown):
            pass
        assert child.wait(timeout=20) == 0, f"{current_step}: {shown.decode()}"
        os.close(leader)


def spawn(args, log, **options):
    child = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=open(log, "wb"), **options)
    children.append(child)
    return child


def login():
    systemctl("reset-failed")
    subprocess.run(["systemd-run", "--quiet", "--collect", "--unit=desktop", f"--uid={USER}", "--property=PAMName=login",
                    "--property=KillMode=mixed", "--setenv=DISPLAY=:91", "--setenv=XDG_SESSION_TYPE=x11",
                    "/bin/bash", "/usr/local/bin/desktop.sh"], check=True, timeout=20)
    wait_for(lambda: systemctl("is-active", "graphical-session.target").returncode == 0, "desktop session")


def logout():
    subprocess.run(["systemctl", "stop", "desktop"], check=True, timeout=30)
    wait_for(lambda: systemctl("is-active", "graphical-session.target").returncode != 0, "end of the desktop session")


def status(profile="pilot-a"):
    result = as_user(str(PROGRAM), "client", "status", "--profile", profile, "--json")
    return json.loads(result.stdout) if result.returncode in (0, 3) else {}


def wait_state(state, seconds=60):
    wait_for(lambda: status().get("state") == state, f"client state {state}", seconds)


def clipboard(display, mode):
    return as_user(helper, "--replace-clipboard", mode, DISPLAY=display, XDG_SESSION_TYPE="x11").returncode == 0


def seed(display, mode):
    spawn([helper, "--replace-clipboard", mode], "/dev/null", user=USER, group=USER, extra_groups=[],
          env=user_env(DISPLAY=display, XDG_SESSION_TYPE="x11"))


def journal():
    result = as_user("journalctl", "--user", "-u", UNIT, "--no-pager", "-o", "cat")
    assert result.returncode == 0, f"{current_step}: the user cannot read the journal"
    return result.stdout.decode()


def launch(path, side, **changes):
    data = {"version": 1, "approved_pair": True, "identity_profile": f"pilot-{side}", "peer_name": "remote",
            "max_drift_ppm": 1000, "clock_granularity_ms": 1, "ttl_ms": 5000, "logind_idle": True,
            "pause_file": f"{path.name}.pause", **changes}
    data = {key: value for key, value in data.items() if value is not None}
    path.write_text(json.dumps(data))
    path.chmod(0o600)
    shutil.chown(path, USER, USER)
    return str(path)


def nothing_written():
    return not list(UNITS.rglob("our-clipboard*")) if UNITS.exists() else True


def own_directory(path):
    path.mkdir(mode=0o700, exist_ok=True)
    shutil.chown(path, USER, USER)


def prepare():
    booted = ["systemctl", "is-active", "--quiet", "multi-user.target", "systemd-logind.service"]
    wait_for(lambda: subprocess.run(booted, stderr=subprocess.DEVNULL).returncode == 0, "boot", 60)
    # Lingering keeps the user manager, so that only the end of the session can stop a client.
    subprocess.run(["loginctl", "enable-linger", USER], check=True)
    wait_for(lambda: systemctl("is-active", "default.target").returncode == 0, "user manager", 60)
    for path in (PROGRAM.parent, LAUNCH.parent):
        own_directory(path)
    shutil.copy(binary, PROGRAM)
    PROGRAM.chmod(0o755)
    password = HOME / "keyring-password"
    password.write_text(secrets.token_urlsafe(32))
    password.chmod(0o600)
    shutil.chown(password, USER, USER)
    assert systemctl("start", "test-keyring").returncode == 0, "private Secret Service"
    pem, key = HOME / "relay.pem", Path("/root/relay.key")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1", "-keyout", str(key),
                    "-out", str(pem), "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1", "-addext",
                    "basicConstraints=critical,CA:FALSE", "-addext", "keyUsage=critical,digitalSignature", "-addext",
                    "extendedKeyUsage=serverAuth"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    key.chmod(0o600)
    pem.chmod(0o644)
    spawn([binary, "relay", "--listen", "127.0.0.1:443", "--tls-cert", str(pem), "--tls-key", str(key)],
          "/root/relay.log", env={"OUR_CLIPBOARD_RELAY_TOKEN": token})
    def listening():
        try:
            socket.create_connection(("127.0.0.1", 443), timeout=0.2).close()
            return True
        except OSError:
            return False
    wait_for(listening, "relay")
    # The second device has a display of its own, outside any session.
    spawn(["Xvfb", ":92", "-screen", "0", "1280x720x24", "-nolisten", "tcp"], "/dev/null", user=USER, group=USER,
          extra_groups=[], env=user_env())
    wait_for(lambda: clipboard(":92", "check-display"), "second display")
    approve()
    for side in "ab":
        cli("client", "relay", "set", "--profile", f"pilot-{side}", "--relay", URL, "--relay-ca", str(pem),
            data=token.encode())


def approve():
    room, fingerprints = secrets.token_hex(32), {}
    offers = {side: HOME / f"{side}.offer" for side in "ab"}
    for side, offer in offers.items():
        shown = cli("identity", "init", "--profile", f"pilot-{side}")
        fingerprints[side] = shown.splitlines()[0].split(": ", 1)[1]
        maker = spawn([str(PROGRAM), "pilot", "--replace-clipboard", "--relay", URL, "--room", room, "--side", side,
                       "--identity-profile", f"pilot-{side}", "--offer", str(offer), "--peer-offer",
                       str(HOME / "never.offer"), "--max-drift-ppm", "1000", "--clock-granularity-ms", "1",
                       "--relay-ca", str(HOME / "relay.pem")], "/root/offer.log", user=USER, group=USER, extra_groups=[],
                      env=user_env(DISPLAY=":92", XDG_SESSION_TYPE="x11", OUR_CLIPBOARD_RELAY_TOKEN=token))
        wait_for(lambda: offer.exists() and len(offer.read_bytes()) > 154, "signed offer")
        time.sleep(0.2)
        maker.kill()
        maker.wait()
    for own, peer in ("ab", "ba"):
        cli("peer", "trust", "--profile", f"pilot-{own}", "--name", "remote", "--offer", str(offers[peer]), "--room", room,
            "--side", peer, data=(fingerprints[peer] + "\n").encode())


def refusals():
    step("refusals-write-nothing")
    root = subprocess.run([binary, "client", "autostart", "enable", "--config", str(LAUNCH)], capture_output=True)
    assert root.returncode == 2 and b"administrator" in root.stderr, root.stderr.decode()
    def refused(reason, *, path=LAUNCH, program=PROGRAM, side="a", env={}, **changes):
        launch(path, side, **changes)
        output = cli("client", "autostart", "enable", "--config", str(path), code=2, program=program,
                     **{**DESKTOP, **env})
        assert reason in output, f"{current_step}: {output}"
        assert nothing_written(), f"{current_step}: something was written"
    refused("client consent grant")
    confirm(["client", "consent", "grant", "--profile", "pilot-a"])
    refused("logind_idle", logind_idle=None)
    refused("temporary directory", path=Path("/tmp/client.json"))
    Path("/tmp/client.json").unlink()
    shutil.copy(binary, "/tmp/our-clipboard")
    refused("temporary directory", program="/tmp/our-clipboard")
    Path("/tmp/our-clipboard").unlink()
    refused("OUR_CLIPBOARD_CONFIG_DIR", env={"OUR_CLIPBOARD_CONFIG_DIR": str(CONFIG)})
    refused("graphical-session.target")
    login()
    refused("X server", env={"DISPLAY": ":93"})
    refused("Peer trust is missing", peer_name="nobody")
    # A manager which looks for units elsewhere does not start them.
    launch(LAUNCH, "a")
    shutil.copytree(CONFIG, HOME / "other/our-clipboard", copy_function=shutil.copy2)
    subprocess.run(["chown", "-R", f"{USER}:{USER}", str(HOME / "other")], check=True)
    output = cli("client", "autostart", "enable", "--config", str(LAUNCH), code=2, **DESKTOP,
                 XDG_CONFIG_HOME=str(HOME / "other"))
    assert "did not take the unit" in output, output
    assert not list((HOME / "other").rglob("*.service")), f"{current_step}: unit left behind"
    # The token of this shell is not there at login.
    saved = CONFIG / "pilot-a/relay.json"
    address = saved.read_bytes()
    cli("client", "relay", "forget", "--profile", "pilot-a")
    here = {"OUR_CLIPBOARD_RELAY_TOKEN": token}
    # A path in a launch file starts from the directory of that file.
    authority = os.path.relpath(HOME / "relay.pem", LAUNCH.parent)
    refused("client relay set", relay=URL, relay_ca=authority, env=here)
    saved.write_bytes(address)
    saved.chmod(0o600)
    shutil.chown(saved, USER, USER)
    refused("client relay set", env=here)
    cli("client", "relay", "set", "--profile", "pilot-a", "--relay", URL, "--relay-ca", str(HOME / "relay.pem"),
        data=token.encode())


def disable_while_it_runs():
    """The client of this session ends with it, and none starts in the next one."""
    process = unit()["MainPID"]
    said = cli("client", "autostart", "disable", "--profile", "pilot-a")
    assert "Starts at login: no" in cli("client", "autostart", "status", "--profile", "pilot-a")
    time.sleep(1)
    assert unit()["MainPID"] == process and Path("/proc", process).exists(), unit()
    logout()
    login()
    time.sleep(3)
    assert not Path("/proc", process).exists(), f"{current_step}: the client outlived its session"
    ended = unit()
    assert (ended["SubState"], ended["MainPID"]) == ("dead", "0") and status()["running"] is False, ended
    # What systemd needed for that is still there, and goes now.
    assert "One runs now" in said and (UNITS / UNIT).exists(), said
    assert "One runs now" not in cli("client", "autostart", "disable", "--profile", "pilot-a")
    assert nothing_written(), f"{current_step}: something was left"
    cli("client", "autostart", "enable", "--config", str(LAUNCH), **DESKTOP)


def scenario():
    step("enable-starts-nothing-now")
    launch(LAUNCH, "a")
    output = cli("client", "autostart", "enable", "--config", str(LAUNCH), **DESKTOP)
    file = UNITS / UNIT
    text = file.read_text()
    assert text in output and str(file) in output, f"{current_step}: not all was shown"
    assert token not in text and stat.S_IMODE(file.stat().st_mode) == 0o600
    checked = as_user("systemd-analyze", "--user", "verify", str(file))
    assert checked.returncode == 0 and not checked.stdout + checked.stderr, checked.stderr.decode()
    assert status() == {"running": False, "version": 1} and unit()["ActiveState"] == "inactive"
    shown = cli("client", "autostart", "status", "--profile", "pilot-a")
    for line in ("Starts at login: yes", f"Program: {PROGRAM}\n", f"Launch file: {LAUNCH}\n"):
        assert line in shown, shown
    assert "could not start" not in shown, shown
    logout()

    # Without a peer, a client does not notice by itself that its display is gone.
    step("disabled-while-waiting-for-the-peer")
    login()
    wait_state("waiting_for_peer")
    disable_while_it_runs()
    logout()

    step("login-starts-the-client")
    settings = launch(HOME / "peer.json", "b", logind_idle=None)
    peer = spawn([str(PROGRAM), "client", "run", "--replace-clipboard", "--config", settings], "/root/peer.log", user=USER,
                 group=USER, extra_groups=[], env=user_env(DISPLAY=":92", XDG_SESSION_TYPE="x11"))
    login()
    wait_state("ready")
    assert unit()["ActiveState"] == "active"
    seed(":91", "seed-request")
    wait_for(lambda: clipboard(":92", "inspect-request"), "copy from the started client")
    seed(":92", "seed-response")
    wait_for(lambda: clipboard(":91", "inspect-response"), "copy to the started client")

    step("lock-means-idle")
    sessions = json.loads(subprocess.run(["loginctl", "list-sessions", "-o", "json"], capture_output=True, check=True).stdout)
    session = next(s["session"] for s in sessions if s["user"] == USER and s.get("class", "user") == "user")
    path = "/org/freedesktop/login1/session/" + "".join(c if c.isalnum() and (i or not c.isdigit()) else f"_{ord(c):02x}"
                                                       for i, c in enumerate(session))
    def lock(locked):
        result = as_user("busctl", "call", "org.freedesktop.login1", path, "org.freedesktop.login1.Session",
                         "SetLockedHint", "b", str(locked).lower())
        assert result.returncode == 0, result.stderr.decode()
    lock(True)
    wait_state("idle")
    lock(False)
    wait_state("ready")

    step("journal")
    wait_for(lambda: "Applied peer event." in journal(), "the output of the client")
    log = journal()
    assert "Relay token: read from the credential store." in log, log
    assert token not in log and "Synthetic" not in log, f"{current_step}: secret or text logged"

    step("stop-is-not-restarted")
    cli("client", "stop", "--profile", "pilot-a")
    wait_for(lambda: unit()["ActiveState"] != "active", "end of the unit")
    time.sleep(1)
    after = unit()
    assert (after["SubState"], after["Result"], after["NRestarts"]) == ("dead", "success", "0"), after

    step("start-while-locked")
    lock(True)
    assert systemctl("start", UNIT).returncode == 0
    wait_state("idle")
    lock(False)
    wait_state("ready")

    step("logout-stops-the-client")
    logout()
    login()
    wait_state("ready")
    logout()
    assert unit()["SubState"] == "dead" and status()["running"] is False, unit()

    step("crash-is-restarted-slowly")
    login()
    wait_state("ready")
    os.kill(int(unit()["MainPID"]), signal.SIGABRT)
    wait_for(lambda: unit()["SubState"] == "auto-restart", "planned restart")
    crashed = time.monotonic()
    wait_for(lambda: unit()["SubState"] == "running", "restart", 80)
    assert time.monotonic() - crashed > 50, f"{current_step}: restarted at once"
    assert unit()["NRestarts"] == "1", unit()
    wait_state("ready")

    step("a-late-desktop-is-waited-for")
    logout()
    # A compositor which does not answer, as at a login which is not finished.
    systemctl("set-environment", "WAYLAND_DISPLAY=wayland-late")
    login()
    wait_for(lambda: "WAITING for the clipboard" in journal(), "the reason of the wait")
    logout()
    ended = unit()
    assert (ended["SubState"], ended["Result"], ended["NRestarts"]) == ("dead", "success", "0"), ended
    login()
    wait_for(lambda: journal().count("WAITING for the clipboard") == 2, "the reason of the wait")
    marker = LAUNCH.with_name(LAUNCH.name + ".pause")
    marker.touch()
    wait_for(lambda: unit()["SubState"] == "dead", "end of the wait by the marker", 10)
    assert unit()["Result"] == "success", unit()
    marker.unlink()
    logout()
    login()
    waiting = time.monotonic()
    wait_for(lambda: journal().count("WAITING for the clipboard") == 3, "the reason of the wait")
    process = unit()["MainPID"]
    refused = cli("client", "run", "--config", str(LAUNCH), code=2, WAYLAND_DISPLAY="wayland-late",
                  XDG_SESSION_TYPE="wayland")
    assert "WAITING" not in refused, f"{current_step}: an ordinary client waited"
    # What waiting cannot mend is refused at once.
    settings = launch(HOME / "seconds.json", "a", seconds=100)
    refused = cli("client", "autostart", "start", "--config", settings, code=2, WAYLAND_DISPLAY="wayland-late",
                  XDG_SESSION_TYPE="wayland")
    assert "no duration" in refused and "WAITING" not in refused, refused
    systemctl("unset-environment", "WAYLAND_DISPLAY")
    launch(LAUNCH, "a", logind_idle=None)
    time.sleep(100)
    assert status()["running"] is False and unit()["MainPID"] == process, unit()
    # Then the same process looks at the launch file again. It is an error, no crash.
    wait_for(lambda: unit()["SubState"] == "failed", "the end of the wait", 40)
    assert time.monotonic() - waiting > 115, f"{current_step}: gave up early"
    assert (unit()["ExecMainPID"], unit()["ExecMainStatus"], unit()["NRestarts"]) == (process, "2", "0"), unit()
    assert "not waiting any longer" in journal(), journal()
    wait_for(lambda: journal().count("has to stay Idle while the screen is locked") == 1, "the lost gate")
    launch(LAUNCH, "a")
    logout()
    systemctl("set-environment", "WAYLAND_DISPLAY=wayland-late")
    login()
    wait_for(lambda: journal().count("WAITING for the clipboard") == 4, "the reason of the wait")
    systemctl("unset-environment", "WAYLAND_DISPLAY")
    disable_while_it_runs()
    logout()
    login()
    wait_state("ready")

    step("pause-marker-is-not-restarted")
    marker.touch()
    wait_for(lambda: unit()["SubState"] == "dead", "end by the marker")
    assert unit()["Result"] == "success", unit()
    assert "Pause marker exists" in cli("client", "autostart", "status", "--profile", "pilot-a")
    marker.unlink()
    logout()

    step("configuration-error-is-not-restarted")
    moved = LAUNCH.with_name("moved.json")
    LAUNCH.rename(moved)
    login()
    wait_for(lambda: unit()["SubState"] == "failed", "failed start")
    assert (unit()["ExecMainStatus"], unit()["NRestarts"]) == ("2", "0"), unit()
    wait_for(lambda: "Launch file unavailable." in journal(), "the reason in the journal")
    assert "could not start: Launch file unavailable." in cli("client", "autostart", "status", "--profile", "pilot-a")
    moved.rename(LAUNCH)
    logout()
    # `client run` itself does not ask for the gate here.
    launch(LAUNCH, "a", logind_idle=None)
    login()
    wait_for(lambda: unit()["SubState"] == "failed", "a start without the gate")
    assert (unit()["ExecMainStatus"], unit()["NRestarts"]) == ("2", "0"), unit()
    wait_for(lambda: journal().count("has to stay Idle while the screen is locked") == 2, "the reason in the journal")
    launch(LAUNCH, "a")
    logout()

    step("moved-program-is-not-restarted")
    away = PROGRAM.with_name("away")
    PROGRAM.rename(away)
    login()
    wait_for(lambda: unit()["SubState"] == "failed", "failed start")
    assert unit()["NRestarts"] == "0", unit()
    assert "MISSING" in cli("client", "autostart", "status", "--profile", "pilot-a", program=away)
    away.rename(PROGRAM)

    step("disable-removes-only-its-own")
    other = UNITS / "other.service"
    other.write_text("[Service]\nExecStart=/bin/true\n")
    text = file.read_text()
    file.write_text(text.replace("RestartSec=60", "RestartSec=61"))
    assert "did not write" in cli("client", "autostart", "disable", "--profile", "pilot-a", code=2)
    assert "did not write" in cli("client", "autostart", "enable", "--config", str(LAUNCH), code=2, **DESKTOP)
    file.write_text(text)
    cli("client", "autostart", "disable", "--profile", "pilot-a")
    assert nothing_written() and other.exists(), f"{current_step}: wrong files removed"
    assert "Starts at login: no\n" in cli("client", "autostart", "status", "--profile", "pilot-a")
    logout()
    login()
    time.sleep(2)
    assert status()["running"] is False, f"{current_step}: still started"
    logout()
    return peer


def without_a_desktop(peer):
    step("member-without-a-clipboard-needs-no-desktop")
    profile = "pilot-a"
    settings = launch(HOME / "server.json", "a", approved_pair=None, peer_name=None, logind_idle=None, group=True,
                      no_clipboard=True)
    enable = ["client", "autostart", "enable", "--config", settings]
    assert "no group membership" in cli(*enable, code=2)
    cli("group", "create", "--name", "test", "--profile", profile)
    assert "no other device yet" in cli(*enable, code=2)
    assert nothing_written()
    # The approved pair becomes a group. No client may run with it meanwhile.
    peer.terminate()
    peer.wait(timeout=10)
    confirm(*(["peer", "upgrade", "--name", "remote", "--profile", f"pilot-{side}", "--relay", URL, "--relay-ca",
               str(HOME / "relay.pem"), *label] for side, label in (("a", []), ("b", ["--label", "laptop"]))),
            question="Approve EXACTLY this member list?", OUR_CLIPBOARD_RELAY_TOKEN=token)
    cli(*enable)
    # A Secret Service which is unlocked before the client starts is up to who runs the server.
    early = UNITS / "test-keyring.service.d"
    early.mkdir()
    (early / "early.conf").write_text(f"[Unit]\nBefore=our-clipboard-client-{profile}.service\n")
    wants = UNITS / "default.target.wants"
    (wants / "test-keyring.service").symlink_to("/etc/systemd/user/test-keyring.service")
    uid = pwd.getpwnam(USER).pw_uid
    subprocess.run(["systemctl", "restart", f"user@{uid}.service"], check=True, timeout=60)
    wait_for(lambda: status(profile).get("state") == "waiting_for_peer", "client without a desktop")
    assert systemctl("is-active", "graphical-session.target").returncode != 0
    cli("client", "stop", "--profile", profile)
    wait_for(lambda: unit()["ActiveState"] != "active", "end of the unit")
    cli("client", "autostart", "disable", "--profile", profile)
    assert nothing_written()


try:
    step("prepare")
    prepare()
    refusals()
    without_a_desktop(scenario())
    print("Autostart scenario passed.")
except BaseException:
    # Statuses and diagnostics are content-free.
    print("autostart scenario failed at step: " + current_step, file=sys.stderr)
    for log in ("/root/relay.log", "/root/offer.log", "/root/peer.log"):
        if Path(log).exists():
            print(f"--- {log}\n{Path(log).read_text()[-2000:]}", file=sys.stderr)
    print("--- journal", subprocess.run(["journalctl", "--no-pager", "-n", "80"], capture_output=True).stdout.decode(),
          unit(), file=sys.stderr)
    raise
finally:
    for child in children:
        child.kill()
