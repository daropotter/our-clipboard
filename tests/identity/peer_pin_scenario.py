"""Explicit enroll/reject cases for the private keyring/WSS fixture only."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import time

def enroll(root, binary, env, room, fingerprints):
    assert os.environ.get("OUR_CLIPBOARD_PRIVATE_KEYRING_BUS") == "1"
    for side, peer in (("a", "b"), ("b", "a")):
        result = subprocess.run([binary, "peer", "trust", "--profile", "pilot-" + side,
                                 "--name", "remote", "--offer", str(root / f"{peer}.offer"),
                                 "--room", room, "--side", peer], env=env,
                                input=(fingerprints[peer] + "\n").encode(), capture_output=True, timeout=10)
        assert result.returncode == 0, "Explicit offline peer approval failed"
        shown = subprocess.run([binary, "peer", "show", "--profile", "pilot-" + side,
                                "--name", "remote"], env=env, capture_output=True, timeout=10)
        assert shown.returncode == 0 and fingerprints[peer].encode() in shown.stdout, "Peer approval reload failed"
    # A third device approves side a, which never approves it back.
    for command in (["identity", "init", "--profile", "pilot-other"],
                    ["peer", "trust", "--profile", "pilot-other", "--name", "target",
                     "--offer", str(root / "a.offer"), "--room", room, "--side", "a"]):
        result = subprocess.run([binary, *command], env=env, input=(fingerprints["a"] + "\n").encode(),
                                capture_output=True, timeout=10)
        assert result.returncode == 0, "Third device setup failed"

def rendezvous(config, own, peer):
    """The documented derivation, independent of the implementation."""
    keys = [(config / f"{profile}/device.pub").read_bytes()[5:] for profile in (own, peer)]
    room = hashlib.sha256(b"our-clipboard/approved-pair-room/v1\0" + b"".join(sorted(keys))).hexdigest()
    return room, "a" if keys[0] < keys[1] else "b"

def reject_unapproved_pair(root, binary, env, port, cert, spawn, status, wait_for):
    """Approved-pair mode has no fallback: only the pinned device key gets a session."""
    assert os.environ.get("OUR_CLIPBOARD_PRIVATE_KEYRING_BUS") == "1"
    config = Path(env["OUR_CLIPBOARD_CONFIG_DIR"])
    env = dict(env, DISPLAY=":91")
    common = ["--replace-clipboard", "--relay", f"wss://localhost:{port}/our-clipboard/v1", "--relay-ca", str(cert),
              "--seconds", "12", "--ttl-ms", "1000", "--max-drift-ppm", "1000", "--clock-granularity-ms", "1"]
    def pilot(case, *args, trace=True, stdin=subprocess.DEVNULL):
        prefix = ["strace", "-f", "-qq", "-e", "trace=listen,connect", "-o", str(root / f"{case}.trace")]
        return spawn([*(prefix if trace else []), binary, "pilot", *common, *args], env=env, stdin=stdin,
                     log=root / f"{case}.log")
    def pair(case, profile, name, **options):
        return pilot(case, "--approved-pair", "--identity-profile", profile, "--peer-name", name, **options)
    def connections(case):
        lines = (root / f"{case}.trace").read_text().splitlines()
        assert not any("listen(" in line for line in lines), "Approved pair created a listener"
        assert not any("X11-unix" in line for line in lines), "Unauthenticated pair reached the clipboard"
        return [line for line in lines if "connect(" in line and "AF_UNIX" not in line]
    def refused_before_transport(case, name, diagnostic):
        assert pair(case, "pilot-a", name).wait(timeout=5) == 2, "Unusable approval was accepted"
        assert diagnostic in status(root / f"{case}.log"), "Expected precise peer trust rejection"
        assert not connections(case), "Trust failure reached the relay"
    refused_before_transport("pair-missing", "absent", "Peer trust is missing")
    pin = config / "pilot-a/peers/remote.pin"
    original = pin.read_bytes()
    pin.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
    try:
        refused_before_transport("pair-corrupt", "remote", "Peer trust record is invalid")
    finally:
        pin.write_bytes(original)
    decoy, unused = root / "decoy.offer", root / "decoy-peer.offer"
    maker = pilot("decoy", "--room", "1" * 64, "--side", "a", "--offer", str(decoy), "--peer-offer", str(unused), trace=False)
    unsigned = lambda b: len(b) > 9 and len(b) == 9 + int.from_bytes(b[5:9], "big")
    wait_for(lambda: decoy.exists() and unsigned(decoy.read_bytes()), name="decoy-offer")
    unused.write_bytes(b"invalid")
    assert maker.wait(timeout=5) == 2, "Decoy helper did not stop before transport"
    # The third device derives a room of its own, so it never meets side a.
    stranger = pair("pair-stranger", "pilot-other", "target", trace=False)
    wait_for(lambda: "Approved pair selected" in status(root / "pair-stranger.log"), name="stranger-pair-selected")
    # Whoever knows both public keys and the relay credential can join the room.
    # Without the approved private key it gets no session, in either TLS role.
    for own, peer in (("a", "b"), ("b", "a")):
        case = "pair-victim-" + own
        victim = pair(case, "pilot-" + own, "remote")
        wait_for(lambda: "Approved pair selected" in status(root / f"{case}.log"), name="victim-pair-" + own)
        time.sleep(2)
        assert victim.poll() is None and stranger.poll() is None, "Pair did not keep waiting for its own peer"
        room, side = rendezvous(config, "pilot-" + peer, "pilot-" + own)
        assert room != rendezvous(config, "pilot-other", "pilot-a")[0]
        intruder = pilot("pair-intruder-" + own, "--room", room, "--side", side,
                         "--offer", str(root / f"intruder-{own}.offer"), "--peer-offer", str(decoy),
                         trace=False, stdin=subprocess.PIPE)
        intruder.stdin.write(("sha256:" + hashlib.sha256(decoy.read_bytes()).hexdigest() + "\n").encode())
        intruder.stdin.close()
        assert victim.wait(timeout=10) == 2 and intruder.wait(timeout=10) == 2, "Unapproved peer was accepted"
        log = status(root / f"{case}.log")
        assert "SAVED PEER VERIFIED" not in log and "Authenticated pilot" not in log, "Refused peer got a session"
        # As TLS client the victim may see the intruder hang up before its alert.
        refusal = "Peer end-to-end TLS setup failed" in log
        assert refusal or (side == "b" and "Outbound relay transport failed" in log), "Peer refusal not reported"
        assert connections(case), "The refused pair never reached the relay"
    stranger.terminate()
    assert pin.read_bytes() == original, "Refusal changed the approval"

def reject_changed_or_unusable_trust(root, binary, env, room, bad_args, spawn, status, wait_for, offer_ready):
    assert os.environ.get("OUR_CLIPBOARD_PRIVATE_KEYRING_BUS") == "1"
    config = Path(env["OUR_CLIPBOARD_CONFIG_DIR"])
    pin = config / "pilot-a/peers/remote.pin"
    original = pin.read_bytes()
    def reject(case, diagnostic, *, name="remote", peer_offer=None, profile="pilot-a", before_offer=True):
        args = bad_args.copy()
        own = root / f"{case}.offer"
        trace = root / f"{case}.trace"
        log = root / f"{case}.log"
        for option, value in (("--offer", own), ("-o", trace), ("--identity-profile", profile)):
            args[args.index(option) + 1] = str(value)
        if peer_offer:
            args[args.index("--peer-offer") + 1] = str(peer_offer)
        args.extend(["--peer-name", name])
        log.unlink(missing_ok=True)
        process = spawn(args, env=dict(env, DISPLAY=":91"), stdin=subprocess.DEVNULL, log=log)
        assert process.wait(timeout=5) == 2, "Unusable named peer was accepted"
        assert diagnostic in status(log), "Expected precise peer trust rejection"
        if before_offer:
            assert not own.exists(), "Unusable trust created an offer"
        lines = trace.read_text().splitlines()
        assert all("AF_UNIX" in line and "X11-unix" not in line for line in lines if "connect(" in line), "Trust failure reached transport or clipboard"
        assert not any("listen(" in line for line in lines), "Trust failure created listener"
    reject("missing-pin", "Peer trust is missing", name="absent")
    damaged = bytearray(original)
    damaged[-1] ^= 1
    pin.write_bytes(damaged)
    try:
        reject("corrupt-pin", "Peer trust record is invalid")
        assert pin.read_bytes() == damaged, "Corrupt trust was repaired"
    finally:
        pin.write_bytes(original)
    initialized = subprocess.run([binary, "identity", "init", "--profile", "pilot-other"],
                                 env=env, capture_output=True, timeout=10)
    assert initialized.returncode == 0, "Disposable alternate identity failed"
    other_args = bad_args.copy()
    other_offer = root / "other-device.offer"
    for option, value in (("--offer", other_offer), ("--peer-offer", root / "never-arrives.offer"),
                          ("--identity-profile", "pilot-other"), ("--side", "b"), ("-o", root / "other.trace")):
        other_args[other_args.index(option) + 1] = str(value)
    other = spawn(other_args, env=dict(env, DISPLAY=":91"), stdin=subprocess.DEVNULL, log=root / "other.log")
    try:
        wait_for(lambda: offer_ready(other_offer), name="other-peer-offer")
        # The signature/room/side are valid; only the approved stable key differs.
        reject("changed-key", "Saved peer key differs", peer_offer=other_offer, before_offer=False)
        assert pin.read_bytes() == original, "Changed peer replaced approval"
        foreign = config / "pilot-other/peers"
        foreign.mkdir(mode=0o700, exist_ok=True)
        (foreign / "remote.pin").write_bytes(original)
        reject("foreign-owner", "does not belong to the current local device", profile="pilot-other")
    finally:
        # Complete the waiting file input with a deliberately invalid offer.
        # Signalling strace alone need not terminate its traced child.
        (root / "never-arrives.offer").write_bytes(b"invalid")
        assert other.wait(timeout=3) == 2, "Alternate-offer helper did not stop before transport"
    assert pin.read_bytes() == original
    reject_lost_or_foreign_state(config, reject)

def database(config, side):
    found = list((config / f"pilot-{side}/state").glob("*/admission.sqlite3"))
    assert len(found) == 1, "Expected exactly one admission database"
    return found[0]

def reject_lost_or_foreign_state(config, reject):
    """One side alone loses or swaps its state: it stops before publishing an offer."""
    path = database(config, "a")
    original = path.read_bytes()
    assert path.stat().st_mode & 0o777 == 0o600 and path.parent.stat().st_mode & 0o777 == 0o700, "Exposed state"
    moved = config / "pilot-a/state-moved"
    (config / "pilot-a/state").rename(moved)
    try:
        reject("lost-state", "Admission state unusable: missing")
        assert not (config / "pilot-a/state").exists(), "Lost state was recreated"
    finally:
        moved.rename(config / "pilot-a/state")
    try:
        path.write_bytes(database(config, "b").read_bytes())
        reject("foreign-state", "Admission state unusable: it belongs to another device pair")
        path.write_bytes(b"not a database")
        reject("corrupt-state", "Admission state unusable: corrupt")
        assert path.read_bytes() == b"not a database", "Corrupt state was repaired"
    finally:
        path.write_bytes(original)

def counters(config, side):
    path = database(config, side)
    connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    try:
        sequence, clock, session = connection.execute(
            "SELECT sequence, clock, receiver_session FROM local").fetchone()
        sources = connection.execute("SELECT sequence, lamport FROM sources").fetchall()
    finally:
        connection.close()
    assert len(sources) == 1, "Expected one peer watermark"
    number = lambda blob: int.from_bytes(blob, "big")
    return {"sequence": number(sequence), "clock": number(clock), "session": session.hex(),
            "peer_sequence": number(sources[0][0]), "peer_lamport": number(sources[0][1])}

def main(action, saved):
    """Steps between successive process pairs of the private fixture."""
    assert os.environ.get("OUR_CLIPBOARD_PRIVATE_KEYRING_BUS") == "1"
    config = Path(os.environ["OUR_CLIPBOARD_CONFIG_DIR"])
    saved = Path(saved)
    if action == "no-state":
        assert not list(config.glob("*/state")), "Unnamed signed run kept durable state"
        return
    now = {side: counters(config, side) for side in ("a", "b")}
    for side in ("a", "b"):
        data = database(config, side).read_bytes()
        for text in (b"Synthetic Our Clipboard", b"Synthetic reply"):
            assert text not in data, "Clipboard text reached durable state"
    if action != "first":
        before = json.loads(saved.read_text())
        # After a deliberate reset of side a only its own sequence restarts.
        increasing = {"a": ["clock"], "b": ["sequence", "clock", "peer_lamport"]} if action == "after-reset" else {
            side: ["sequence", "clock", "peer_sequence", "peer_lamport"] for side in ("a", "b")}
        for side, names in increasing.items():
            assert now[side]["session"] != before[side]["session"], "Restart kept the application session"
            for name in names:
                assert now[side][name] > before[side][name], f"{side} {name} did not increase across restart"
        if action == "after-reset":
            assert now["a"]["sequence"] < before["a"]["sequence"], "Reset side kept its old sequence"
    saved.write_text(json.dumps(now))
    print(f"Admission state after {action}: " + json.dumps(
        {side: {k: v for k, v in values.items() if k != "session"} for side, values in now.items()}, sort_keys=True))

def reset(side):
    """The documented deliberate reset: database directory and creation record."""
    profile = Path(os.environ["OUR_CLIPBOARD_CONFIG_DIR"]) / f"pilot-{side}"
    shutil.rmtree(profile / "state")
    for record in (profile / "peers").glob("*.state"):
        record.unlink()

if __name__ == "__main__":
    if sys.argv[1] == "reset":
        reset(sys.argv[2])
    else:
        main(*sys.argv[1:])
