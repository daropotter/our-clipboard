#!/usr/bin/env python3
"""Pair two outbound-only containers through the packaged relay; never publish a host port.

This process plays both users: it reads the connection number and the code from one
terminal and types them in the other. It never prints a code.
"""
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time

root = Path(__file__).resolve().parents[2]
binary = os.environ.get("OUR_CLIPBOARD_TEST_CLI", str(root / "target/debug/our-clipboard"))
relay_image = os.environ.get("OUR_CLIPBOARD_TEST_RELAY_IMAGE", "our-clipboard-relay")
client_image = os.environ.get("OUR_CLIPBOARD_TEST_CLIENT_IMAGE", "our-clipboard-signed-relay-tests")
name = "our-clipboard-pairing-test-" + secrets.token_hex(8)
token = secrets.token_hex(32)
env = dict(os.environ, OUR_CLIPBOARD_RELAY_TOKEN=token)
RELAY = ["--relay", "wss://localhost:8443/our-clipboard/v1", "--relay-ca", "/tls/fullchain.pem"]
codes = []


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], env=env, check=True, **kwargs)


class Computer:
    def __init__(self, suffix):
        self.name = f"{name}-{suffix}"
        self.process = subprocess.Popen(
            ["docker", "run", "--rm", "-i", "--name", self.name, "--log-driver", "none",
             "--network", "container:" + name, "-e", "OUR_CLIPBOARD_RELAY_TOKEN",
             "-v", name + ":/tls:ro", "-v", binary + ":/pilot:ro",
             "-v", str(root / "tests/identity/pairing_client.py") + ":/pairing_client.py:ro",
             client_image, "python3", "/pairing_client.py"],
            env=env, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        assert self.answer() == {"ready": True}
        self.fingerprint = self.identity("main")

    def answer(self):
        line = self.process.stdout.readline()
        assert line, "Client container ended"
        return json.loads(line)

    def ask(self, **request):
        self.process.stdin.write(json.dumps(request) + "\n")
        self.process.stdin.flush()
        answer = self.answer()
        # Notes never contain a code; the screen may, so it is not reported.
        assert "error" not in answer, f"{request['do']}: {answer['error']}; notes: {answer.get('notes')}"
        return answer

    def identity(self, profile):
        answer = self.ask(do="identity", profile=profile)
        assert answer["exit"] == 0, "No fixture identity"
        return re.search(r"ed25519-sha256-v1:[0-9a-f]{64}", answer["screen"])[0]

    def pair(self, *args, profile="main"):
        return Pairing(self, self.ask(do="run", args=[*args, *RELAY, "--profile", profile])["command"])


class Pairing:
    """One running `pair` command."""

    def __init__(self, computer, command):
        self.computer, self.command = computer, command

    def ask(self, do, **request):
        return self.computer.ask(do=do, command=self.command, **request)

    def notes(self, text, times=1, timeout=20):
        return self.ask("wait_for", stream="notes", text=text, times=times, timeout=timeout)["notes"]

    def screen(self, pattern, timeout=20):
        text = self.ask("wait_for", stream="screen", text="\n", times=1, timeout=timeout)["screen"]
        until = time.monotonic() + timeout
        while not (found := re.search(pattern, text)):
            assert time.monotonic() < until, "Expected screen output is missing"
            time.sleep(0.05)
            text = self.ask("wait_for", stream="screen", text="", times=0, timeout=0)["screen"]
        return found[1]

    def type(self, text):
        self.ask("type", text=text)

    def finish(self, status, timeout=20):
        result = self.ask("finish", timeout=timeout)
        assert result["exit"] == status, f"Exit {result['exit']}; notes: {result['notes']}"
        assert not result["listened"], "Client created a listener"
        # Six digits inside a fingerprint are a coincidence.
        notes = re.sub(r"ed25519-sha256-v1:[0-9a-f]{64}", "", result["notes"])
        assert not any(code in notes for code in codes), "Code outside the screen"
        assert token not in result["notes"] + result["screen"], "Relay token was printed"
        return result


def meet():
    shown = a.pair("start")
    number = shown.screen(r"Connection number: (\w{4}-\w{4})\r?\n")
    return shown, b.pair("join", number.lower())


def with_code():
    """Both users approve the right partner; the code is on the first screen."""
    shown, typed = meet()
    for pairing, partner in (shown, b), (typed, a):
        notes = pairing.notes("yes or no")
        assert f"Other device, NOT VERIFIED: {partner.fingerprint}" in notes
        pairing.type("yes")
    code = shown.screen(r"Pairing code: (\d{6})\r?\n")
    codes.append(code)
    return shown, typed, code


def try_code(typed, code, attempt):
    typed.notes("Type the six-digit code", times=attempt)
    typed.type(code)


def wrong(code, attempt):
    return f"{(int(code) + attempt) % 1_000_000:06}"


def fail_three_times():
    shown, typed, code = with_code()
    for attempt in 1, 2, 3:
        guess = wrong(code, attempt)
        codes.append(guess)
        try_code(typed, guess, attempt)
    results = shown.finish(2), typed.finish(2)
    assert [r["screen"].count(code) for r in results] == [1, 0], "Code not shown exactly once"
    for result in results:
        assert "Three wrong codes" in result["notes"]
    return [retry(result) for result in results]


def retry(result):
    return int(re.search(r"Retry after (\d+) s\.", result["notes"])[1])


def refused_after_restart(maximum):
    """New processes know the delay before they contact anybody."""
    for pairing in a.pair("start"), b.pair("join", "0000-0000"):
        result = pairing.finish(2)
        assert 0 < retry(result) <= maximum and not result["connected"]
        assert "Connection number" not in result["screen"]


try:
    docker("volume", "create", name, stdout=subprocess.DEVNULL)
    # Test-only certificate/key, generated inside an isolated container and volume.
    docker("run", "--rm", "--network", "none", "-v", name + ":/tls", client_image, "sh", "-ec",
           'openssl req -x509 -newkey ed25519 -nodes -days 1 '
           '-keyout /tls/privkey.pem -out /tls/fullchain.pem -subj /CN=localhost '
           '-addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE '
           '-addext keyUsage=critical,digitalSignature -addext extendedKeyUsage=serverAuth '
           '>/dev/null 2>&1; chmod 600 /tls/privkey.pem; chmod 755 /tls; chown -R 65532:65532 /tls')
    docker("run", "-d", "--name", name, "--network", "none", "--read-only",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
           "--pids-limit", "64", "--memory", "128m", "--cpus", "1",
           "-e", "OUR_CLIPBOARD_RELAY_TOKEN", "-v", name + ":/tls:ro",
           relay_image, stdout=subprocess.DEVNULL)
    a, b = Computer("a"), Computer("b")

    # A number nobody uses expires while the other checks run.
    a.identity("waiting")
    unused = a.pair("start", profile="waiting")
    old_number = unused.screen(r"Connection number: (\w{4}-\w{4})\r?\n")

    shown, typed, code = with_code()
    for attempt, guess in enumerate((wrong(code, 1), wrong(code, 2), code), 1):
        try_code(typed, guess, attempt)
    for pairing, partner, times in (shown, b, 1), (typed, a, 0):
        result = pairing.finish(0)
        assert "Tries left: 2." in result["notes"] and "Tries left: 1." in result["notes"]
        assert f"Verified peer device: {partner.fingerprint}" in result["screen"]
        assert "Nothing was saved" in result["screen"]
        assert result["screen"].count(code) == times, "Code not shown exactly once"
    print("Passed: wrong, wrong, right code; both devices name the right peer.", flush=True)

    # The success above left no delay, and refusing costs none either.
    shown, typed = meet()
    typed.notes("yes or no")
    typed.type("no")
    assert "refused" in typed.finish(2)["notes"]
    assert "The other device refused" in shown.finish(2)["notes"]

    assert all(50 < seconds <= 60 for seconds in fail_three_times())
    refused_after_restart(60)
    time.sleep(61)
    # A killed process keeps its failed attempt.
    shown, typed, code = with_code()
    codes.append(wrong(code, 1))
    try_code(typed, wrong(code, 1), 1)
    typed.notes("Tries left: 2.")
    typed.ask("kill")
    assert "Retry after" in shown.finish(2)["notes"]
    refused_after_restart(60)
    time.sleep(61)
    assert all(3590 < seconds <= 3600 for seconds in fail_three_times())
    refused_after_restart(60)
    # After the short delay for everybody, the longer one still applies to this partner.
    time.sleep(61)
    for pairing in meet():
        result = pairing.finish(2)
        assert 3400 < retry(result) < 3600 and "yes or no" not in result["notes"]
    print("Passed: three wrong codes, a killed process, and a lockout which survives restarts.", flush=True)

    result = unused.finish(2)
    assert "timed out" in result["notes"] and "Connected" not in result["notes"]
    late = b.pair("join", old_number)
    time.sleep(5)
    late.type("cancel")
    result = late.finish(2)
    assert "cancelled" in result["notes"] and "Connected" not in result["notes"]
    print("Passed: an expired number leads nowhere, and waiting can be cancelled.", flush=True)

    logs = docker("logs", name, capture_output=True, text=True)
    assert not any(text in logs.stdout + logs.stderr for text in [*codes, token])
    for computer in a, b:
        answer = computer.ask(do="scan", texts=codes)
        assert answer["files"] > 5 and answer["found"] == 0, "Code found in a file"
    print("Pairing passed: two outbound-only containers, no listen(), no code in notes, logs or files.")
finally:
    for container in name + "-a", name + "-b", name:
        subprocess.run(["docker", "rm", "-f", container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["docker", "volume", "rm", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
