#!/usr/bin/env python3
"""Pair two outbound-only containers through the packaged relay; never publish a host port.

This process plays both users: it reads the connection number and the code from one
terminal and types them in the other. It never prints a code. One computer has a group, the
other one joins it, and either one is killed at every step which writes to disk.
"""
from collections import Counter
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
IDS = r"(ed25519-sha256-v1:|ocgroup-sha256-v1:|Head: |Approved change: )[0-9a-f]{64}"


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

    def group(self, *args, profile="main", status=0):
        answer = self.ask(do="group", args=[*args, "--profile", profile])
        assert answer["exit"] == status, f"group {args}: exit {answer['exit']}; notes: {answer['notes']}"
        return answer["screen"] + answer["notes"]

    def files(self, profile):
        return self.ask(do="files", profile=profile)["files"]

    def identity(self, profile):
        answer = self.ask(do="identity", profile=profile)
        assert answer["exit"] == 0, "No fixture identity"
        return re.search(r"ed25519-sha256-v1:[0-9a-f]{64}", answer["screen"])[0]

    def pair(self, *args, profile="main", die_at_sync=None):
        request = {"args": [*args, *RELAY, "--profile", profile], "die_at_sync": die_at_sync}
        return Pairing(self, self.ask(do="run", **request)["command"])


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
        """`None` for a process which was made to die."""
        result = self.ask("finish", timeout=timeout)
        if status is not None:
            assert result["exit"] == status, f"Exit {result['exit']}; notes: {result['notes']}"
        assert not result["listened"], "Client created a listener"
        # Public identifiers are printed; six digits inside one are a coincidence.
        for stream in "notes", "screen":
            result[stream + "_text"] = re.sub(IDS, "", result[stream])
            assert not re.search(r"[0-9a-f]{32}", result[stream + "_text"]), "Unknown key material"
        assert not any(code in result["notes_text"] for code in codes), "Code outside the screen"
        assert token not in result["notes"] + result["screen"], "Relay token was printed"
        return result


def meet(shows=None, types=None, die=(None, None)):
    """`shows` and `types` are pairs of a computer and its profile."""
    (at_shown, shown_profile), (at_typed, typed_profile) = shows or (a, "main"), types or (b, "main")
    shown = at_shown.pair("start", profile=shown_profile, die_at_sync=die[0])
    number = shown.screen(r"Connection number: (\w{4}-\w{4})\r?\n")
    typed = at_typed.pair("join", number.lower(), profile=typed_profile, die_at_sync=die[1])
    return shown, typed


def with_code(*args, **kwargs):
    """Both users approve the right partner; the code is on the first screen."""
    shown, typed = meet(*args, **kwargs)
    keys = [re.search(r"This device: +(ed25519-sha256-v1:[0-9a-f]{64})", p.notes("yes or no"))[1]
            for p in (shown, typed)]
    for pairing, partner in (shown, keys[1]), (typed, keys[0]):
        notes = pairing.notes("yes or no")
        assert f"Other device, NOT VERIFIED: {partner}" in notes
        assert "Members" not in notes, "A stranger learned the member list"
        pairing.type("yes")
    code = shown.screen(r"Pairing code: (\d{6})\r?\n")
    codes.append(code)
    return shown, typed, code


def exact_list(pairing):
    """What the user is asked to approve in the end."""
    notes = pairing.notes("yes or no", times=2)
    assert "Approve EXACTLY this member list?" in notes
    return members(notes[notes.rindex("Members: "):].split("\nThe new device")[0].split("\nThis device joins")[0])


def members(text):
    found = re.findall(r'(ed25519-sha256-v1:[0-9a-f]{64}) ("[^"\n]*"), ([a-z ]+)', text)
    assert f"Members: {len(found)}" in text
    return [(key, label, rights.strip()) for key, label, rights in found]


def head(text):
    return re.search(r"Head: ([0-9a-f]{64})", text)[1]


def new_pair(name, *options):
    """Fresh identities; the computer `a` founds a group."""
    for computer in a, b:
        computer.identity(name)
    a.group("create", "--name", "Home " + name, "--label", "desk", profile=name)
    return (a, name), (b, name)


def no_trace(profile):
    """`b` keeps nothing of a group or a join."""
    traces = "pending-join", "membership.sqlite3", "membership.state"
    return not any(f.endswith(traces) for f in b.files(profile))


def settled(name):
    """After any interruption: one state on both computers, if needed after one more connection."""
    at_a, at_b = a.group("show", profile=name), b.group("show", profile=name)
    has_b = len(members(at_a)) == 2
    if "Join: PENDING" in at_b:
        assert "Head: " not in at_b and "NOT a member" in at_b
        shown, typed = meet((a, name), (b, name))
        results = [pairing.finish(0 if has_b else 2) for pairing in (shown, typed)]
        if not has_b:
            assert "Pairing ended. Nothing changed on this device." in results[0]["notes"]
            assert "member" not in results[0]["notes"], "The member was told the other device's result"
        for result in results:
            assert "yes or no" not in result["notes"] and "Pairing code" not in result["screen"]
        at_a, at_b = a.group("show", profile=name), b.group("show", profile=name)
        outcome = "finished" if has_b else "discarded"
    else:
        outcome = "same head" if has_b else "nothing"
        assert has_b or "no group" in at_b
    if has_b:
        assert at_a.replace(" (this device)", "") == at_b.replace(" (this device)", "")
    else:
        assert len(members(at_a)) == 1 and "no group" in at_b
        assert no_trace(name), "Half a membership"
    return outcome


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
    assert [r["screen_text"].count(code) for r in results] == [1, 0], "Code not shown exactly once"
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

    a.group("create", "--name", "Main")
    # A number nobody uses expires while the other checks run.
    b.identity("waiting")
    unused = b.pair("start", profile="waiting")
    old_number = unused.screen(r"Connection number: (\w{4}-\w{4})\r?\n")

    shown, typed, code = with_code(*new_pair("first"))
    for attempt, guess in enumerate((wrong(code, 1), wrong(code, 2), code), 1):
        try_code(typed, guess, attempt)
    lists = [exact_list(pairing) for pairing in (shown, typed)]
    assert lists[0] == lists[1] and sorted(label for _, label, _ in lists[0]) == ['""', '"desk"']
    for pairing in shown, typed:
        pairing.type("yes")
    for pairing, times in (shown, 1), (typed, 0):
        result = pairing.finish(0)
        assert "Tries left: 2." in result["notes"] and "Tries left: 1." in result["notes"]
        assert members(result["screen"]) == lists[0]
        assert result["screen_text"].count(code) == times, "Code not shown exactly once"
    at_a, at_b = (computer.group("show", profile="first") for computer in (a, b))
    assert head(at_a) == head(at_b) and members(at_a) == members(at_b) == lists[0]
    assert settled("first") == "same head"
    # Both have the group now.
    for pairing in meet((a, "first"), (b, "first")):
        assert "in the same group already" in pairing.finish(2)["notes"]
    print("Passed: wrong, wrong, right code; both approved one list and show the same head.", flush=True)

    # One computer adds more devices up to the limit; the sixth one is refused.
    for count, profile in enumerate(("third", "fourth", "fifth"), 3):
        b.identity(profile)
        shown, typed, code = with_code((a, "first"), (b, profile))
        try_code(typed, code, 1)
        lists = [exact_list(pairing) for pairing in (shown, typed)]
        assert lists[0] == lists[1] and len(lists[0]) == count
        for pairing in shown, typed:
            pairing.type("yes")
        for pairing in shown, typed:
            pairing.finish(0)
        at_a, at_b = a.group("show", profile="first"), b.group("show", profile=profile)
        assert head(at_a) == head(at_b) and members(at_a) == members(at_b) == lists[0]
    b.identity("sixth")
    member, joiner = meet((a, "first"), (b, "sixth"))
    assert "at most five" in member.finish(2)["notes"]
    joiner.finish(2)
    assert members(a.group("show", profile="first")) == lists[0]
    print("Passed: a group of five devices, and a sixth one is refused.", flush=True)

    # The member can also be the one who types, and need not share its right. Its new member may
    # then neither add anybody nor end up in a second group.
    a.identity("typing"), b.identity("typing")
    a.group("create", "--name", "Typing", profile="typing")
    shown = b.pair("start", "--label", "Laptop \u0105", profile="typing")
    number = shown.screen(r"Connection number: (\w{4}-\w{4})\r?\n")
    typed = a.pair("join", number, "--manage-members", "no", profile="typing")
    for pairing in shown, typed:
        pairing.notes("yes or no")
        pairing.type("yes")
    code = shown.screen(r"Pairing code: (\d{6})\r?\n")
    codes.append(code)
    try_code(typed, code, 1)
    for pairing in shown, typed:
        assert ('"Laptop \u0105"', "does not manage members") in [m[1:] for m in exact_list(pairing)]
        pairing.type("yes")
    for pairing in shown, typed:
        pairing.finish(0)
    assert settled("typing") == "same head"
    result = b.pair("start", profile="typing").finish(2)
    assert "may not manage members" in result["notes"] and not result["connected"]
    assert "already has a group" in b.group("create", "--name", "Other", profile="typing", status=2)
    print("Passed: the other direction, and a member without the right adds nobody.", flush=True)

    # Before both users have approved, or if one of them does not, nothing is left.
    for number, (who, answer) in enumerate(((0, "no"), (1, "no"), (0, "cancel"), (1, None)), 1):
        profile = f"no{number}"
        shown, typed, code = with_code(*new_pair(profile))
        try_code(typed, code, 1)
        pairings = shown, typed
        for pairing in pairings:
            exact_list(pairing)
        if answer:
            # The other user approves first; the one who joins has then signed already.
            pairings[1 - who].type("yes")
            time.sleep(1)
            pairings[who].type(answer)
            for pairing in pairings:
                assert "Nothing changed" in pairing.finish(2)["notes"]
        else:
            pairings[who].ask("kill")
            pairings[1 - who].finish(2)
        assert settled(profile) == "nothing"

    # The member dies while the join is approved on the other computer only.
    shown, typed, code = with_code(*new_pair("open"))
    try_code(typed, code, 1)
    exact_list(shown), exact_list(typed)
    typed.type("yes")
    time.sleep(1)
    shown.ask("kill")
    assert "PENDING" in typed.finish(2)["notes"]
    assert "A join is pending" in b.group("create", "--name", "Other", profile="open", status=2)
    # Meanwhile the device joins nobody else.
    for pairing in meet((a, "main"), (b, "open")):
        pairing.finish(2)
    assert "Join: PENDING" in b.group("show", profile="open")
    assert settled("open") == "discarded"

    # Each computer dies at each call which writes the change to disk.
    outcomes = []
    for victim in 0, 1:
        last = None
        for number in range(100):
            profile = f"die{victim}-{number}"
            die = None if last is None else first + number
            if last is not None and die > last:
                break
            dying = (die, None) if victim == 0 else (None, die)
            shown, typed, code = with_code(*new_pair(profile), die=dying)
            try_code(typed, code, 1)
            pairings = shown, typed
            for pairing in pairings:
                exact_list(pairing)
            before = pairings[victim].ask("syncs")["syncs"]
            for pairing in pairings:
                pairing.type("yes")
            if last is None:
                # The first run shows which calls belong to the change.
                for pairing in pairings:
                    pairing.finish(0)
                first, last = before, pairings[victim].ask("syncs")["syncs"]
                assert last > first
                assert settled(profile) == "same head"
                continue
            assert before < die, "The calls before the change differ between two runs"
            assert pairings[victim].finish(None)["exit"] != 0, "Survived its death"
            survivor = pairings[1 - victim].finish(None)
            outcome = settled(profile)
            stored = outcome in ("finished", "same head")
            assert survivor["exit"] == (0 if victim and stored else 2), survivor["notes"]
            outcomes.append((victim, outcome))
    for victim, expected in (0, {"discarded", "finished"}), (1, {"nothing", "discarded", "finished", "same head"}):
        seen = {outcome for who, outcome in outcomes if who == victim}
        # Each outcome needs its own calls. Without the file sync of a pending join there is no
        # "nothing" for the new device, and without its directory sync no "discarded".
        assert seen == expected, (victim, seen)
    counts = sorted((("member", "new device")[who], outcome, n) for (who, outcome), n in Counter(outcomes).items())
    print(f"Passed: {len(outcomes)} deaths while writing, each followed by one state on both: {counts}", flush=True)

    # Refusing costs no delay.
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
    # None of these sessions left a trace of membership.
    assert len(members(a.group("show"))) == 1 and "no group" in b.group("show")
    assert no_trace("main")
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
