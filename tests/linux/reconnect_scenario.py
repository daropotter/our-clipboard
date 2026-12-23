"""Fault injection for the private WSS/native fixture; never targets external services."""
import time

def run(root, clients, *, mode, stop_relay, restart_relay, seed, inspect, status, wait_for, step, pause,
        kill_client, start_client, relay_connected):
    def count(side, label):
        return status(root / f"{side}.log").count(label)
    def disconnected(number):
        wait_for(lambda: all(count(s, "DISCONNECTED:") >= number for s in clients), 5, name=f"outage-{number}-noticed")
    def resumed(number):
        wait_for(lambda: all(count(s, "RECONNECTED:") >= number for s in clients), 10, name=f"reconnect-{number}")
    if mode == "restart":
        # Only B crashes and starts again; A keeps its process and session.
        kill_client("b")
        wait_for(lambda: count("a", "DISCONNECTED:") >= 1, 5, name="restart-outage-noticed")
        wait_for(lambda: count("a", "RECONNECTING:") >= 1, 5, name="restart-survivor-waiting")
        # One copy expires while B is away, a second is still valid when B returns.
        # A starts waiting at the relay for ten seconds: B must return within them.
        for expired in (True, False):
            before = count("a", "New local copy selected.")
            seed(":91", "seed-request")
            wait_for(lambda: count("a", "New local copy selected.") > before, name="restart-offline-copy")
            if expired:
                wait_for(lambda: count("a", "Latest local event expired") >= 1, 5, name="restart-offline-copy-expired")
        start_client("b")
        wait_for(lambda: count("a", "PEER SESSION REPLACED:") == 1, 10, name="restart-session-replaced")
        resumed_a = lambda: count("a", "RECONNECTED:") >= 1 and "READY:" in status(root / "b.log")
        wait_for(resumed_a, 10, name="restart-both-ready")
        time.sleep(0.5)
        assert inspect(":92", "inspect-response"), "Pre-restart text reached the restarted peer"
        assert not count("b", "Applied peer event.") and not count("b", "Peer event"), "Backlog was resent"
        # Fresh copies, both ways, without any restart of A.
        seed(":92", "seed-response")
        wait_for(lambda: inspect(":91", "inspect-response"), 5, name="restart-fresh-from-b")
        wait_for(lambda: count("b", "Peer confirmed application.") == 1, name="restart-receipt-b")
        seed(":91", "seed-request")
        wait_for(lambda: inspect(":92", "inspect-request"), 5, name="restart-fresh-from-a")
        wait_for(lambda: count("a", "Peer confirmed application.") == 2, name="restart-receipt-a")
        assert count("a", "Authenticated pilot connected.") == 1, "Survivor recreated its session"
        step("restart-pause")
        for side, process in clients.items():
            pause(side)
            assert process.wait(timeout=2) == 0
        return 3, 0, 0
    if mode == "auth":
        stop_relay()
        disconnected(1)
        restart_relay(wrong_token=True)
        step("rotated-credential-rejected")
        for side, process in clients.items():
            assert process.wait(timeout=10) == 2, "Reconnect accepted rotated transport credential"
            assert "(Authentication)" in status(root / f"{side}.log"), "Auth error was silently retried"
        return 2, 0, 2
    if mode == "stale":
        # A peer event buffered while Idle outlives its signed clock estimate,
        # but has a 30-second TTL. Losing calibration drops it conservatively;
        # the same live application session must still reconnect.
        idle_before = {s: count(s, "IDLE:") for s in clients}
        (root / "b.idle").touch()
        wait_for(lambda: count("b", "IDLE:") > idle_before["b"], name="stale-b-idle")
        seed(":91", "seed-request")
        wait_for(lambda: count("b", "Peer event buffered while Idle") >= 1, name="stale-event-buffered")
        # Remove the source retry copy using ordinary Idle semantics, isolating
        # maintenance of the receiver's buffered event through the long outage.
        (root / "a.idle").touch()
        wait_for(lambda: count("a", "IDLE:") > idle_before["a"], name="stale-a-idle")
        stop_relay()
        disconnected(1)
        step("stale-outage")
        time.sleep(22)
        assert all(p.poll() is None for p in clients.values()), "Stale calibration ended the session"
        assert inspect(":92", "inspect-response"), "Idle clipboard changed during outage"
        restart_relay()
        resumed(1)
        active_before = {s: count(s, "ACTIVE:") for s in clients}
        for side in clients:
            (root / f"{side}.idle").unlink()
        wait_for(lambda: all(count(s, "ACTIVE:") > active_before[s] for s in clients), name="stale-both-active")
        time.sleep(0.3)
        assert inspect(":92", "inspect-response"), "Uncertain-age candidate survived stale calibration"
        seed(":91", "seed-request")  # A new eligible event in the same session.
        wait_for(lambda: inspect(":92", "inspect-request"), 5, name="copy-after-stale-outage")
        wait_for(lambda: count("a", "Peer confirmed application.") == 2, name="receipt-after-stale-outage")
        assert all(count(s, "Authenticated pilot connected.") == 1 for s in clients)
        step("stale-pause")
        for side, process in clients.items():
            pause(side)
            assert process.wait(timeout=2) == 0
        return 3, 0, 0
    # Local copies selected while offline keep their original creation time/TTL.
    stop_relay()
    disconnected(1)
    before = count("a", "New local copy selected.")
    seed(":91", "seed-request")
    wait_for(lambda: count("a", "New local copy selected.") > before, name="offline-copy-selected")
    restart_relay()
    resumed(1)
    wait_for(lambda: inspect(":92", "inspect-request"), 5, name="offline-copy-delivered")
    wait_for(lambda: count("a", "Peer confirmed application.") == 2, name="offline-copy-receipt")
    assert count("a", "Authenticated pilot connected.") == 1, "Reconnect recreated application session"
    # An older offline copy must not acquire a new TTL when transport returns.
    stop_relay()
    disconnected(2)
    before = count("a", "New local copy selected.")
    seed(":91", "seed-response")
    wait_for(lambda: count("a", "New local copy selected.") > before, name="expiring-copy-selected")
    wait_for(lambda: count("a", "Latest local event expired") >= 1, 5, name="offline-copy-expired")
    restart_relay()
    resumed(2)
    time.sleep(0.3)
    assert inspect(":92", "inspect-request"), "Expired offline text was replayed"
    # New copy of identical text after reconnect is a new eligible event.
    seed(":91", "seed-response")
    wait_for(lambda: inspect(":92", "inspect-response"), 5, name="new-copy-after-expiry")
    wait_for(lambda: count("a", "Peer confirmed application.") == 3, name="new-copy-receipt")
    # A selects three copies while nothing reaches B, and they expire. They must
    # not outrank B's next copy, which A would then skip as older.
    stop_relay()
    disconnected(3)
    expired = count("a", "Latest local event expired")
    for mode_name in ("seed-request", "seed-response", "seed-request"):
        before = count("a", "New local copy selected.")
        seed(":91", mode_name)
        wait_for(lambda: count("a", "New local copy selected.") > before, name="lamport-copy-selected")
    wait_for(lambda: count("a", "Latest local event expired") > expired, 5, name="lamport-copies-expired")
    restart_relay()
    resumed(3)
    time.sleep(0.3)
    assert inspect(":91", "inspect-request"), "Resuming changed A's clipboard"
    seed(":92", "seed-response")
    wait_for(lambda: inspect(":91", "inspect-response"), 5, name="peer-copy-after-lamport-gap")
    wait_for(lambda: count("b", "Peer confirmed application.") == 2, name="peer-copy-receipt")
    # Pause must remain responsive while reconnect attempts are outstanding.
    stop_relay()
    disconnected(4)
    step("offline-pause")
    pause("b")
    assert clients["b"].wait(timeout=2) == 0, "Offline Pause was blocked"
    restart_relay()
    # The attempt which meets the new relay may have begun before it, and then no other one
    # follows for ten seconds. Its connection shows that A waits there for its absent peer.
    wait_for(relay_connected, 5, name="reconnect-attempt-pending")
    time.sleep(0.2)  # Past the relay's admission.
    assert relay_connected(), "The attempt did not stay pending"
    step("pause-during-reconnect")
    started = time.monotonic()
    pause("a")
    assert clients["a"].wait(timeout=2) == 0, "Pause waited for network setup"
    assert time.monotonic() - started < 2, "Pause was blocked by reconnect"
    for side in clients:
        assert "PAUSED: session ended" in status(root / f"{side}.log")
    return 5, 0, 0
