#!/usr/bin/env python3
"""Three group members, one pair cut and restored. The third one passes on the copies of the two.

Needs Docker on the host; see fixture.py for the variables. Everything else runs in containers
of a private internal network, and no host clipboard, keychain, profile or port is used.
"""
import time

from fixture import Fixture, wait_for


def main(fixture):
    a, b, c = (fixture[name] for name in "abc")

    fixture.step("group-of-three")
    fixture.form_group()
    before = {name: fixture.text("startup-" + name) for name in "abc"}
    for name, text in before.items():
        fixture.copy(name, text)
    fixture.start()
    assert all(fixture.holds(name, text) for name, text in before.items()), "startup contents propagated"

    fixture.step("all-linked-copy-reaches-both")
    baseline = fixture.text("baseline")
    fixture.copy("a", baseline)
    fixture.wait_holds("b", baseline)
    fixture.wait_holds("c", baseline)
    wait_for(lambda: (2, 2) in a.confirmations(), "two receipts at a", 15)

    fixture.step("cut-a-c")
    fixture.cut("a", "c")
    fixture.wait_links_ready(but=[("a", "c")])

    fixture.step("cut-other-links-still-carry-text")
    from_b = fixture.text("from-b")
    fixture.copy("b", from_b)
    fixture.wait_holds("a", from_b)
    fixture.wait_holds("c", from_b)

    # b is linked to both and passes on the copy as a has signed it. c judges its age by the clock of a,
    # which it knows from before the cut.
    fixture.step("forwarding-c-gets-copy-of-a-through-b")
    receipts, expired, applied = len(a.confirmations()), a.events("local_event_expired"), c.events("local_applied")
    # Without its connection c is certain about the age of what a has copied only if that was made some
    # seconds after its own quiet period.
    time.sleep(3)
    from_a = fixture.text("while-cut")
    copied = time.monotonic()
    fixture.copy("a", from_a)
    fixture.wait_holds("b", from_a)
    fixture.wait_holds("c", from_a)
    fixture.step("forwarding-a-gets-copy-of-c-through-b")
    from_c = fixture.text("while-cut-from-c")
    fixture.copy("c", from_c)
    fixture.wait_holds("b", from_c)
    fixture.wait_holds("a", from_c)
    # Longer than the whole TTL, counted from before the copies.
    while time.monotonic() - copied < fixture.ttl_ms / 1000 + 5:
        assert all(fixture.holds(name, from_c) for name in "abc"), "a copy came back or was lost"
        assert a.link_states()["c"] != "ready", "the cut did not hold"
        time.sleep(0.25)
    assert c.events("local_applied") == applied + 1, "c applied the copy twice"
    assert a.link_states()["b"] == "ready" and c.link_states()["b"] == "ready", "another link broke"
    # c was not sent the copy by a, and is counted since its receipt came through b.
    assert a.confirmations()[receipts:] == [(1, 1), (2, 2)], f"receipts at a: {a.confirmations()[receipts:]}"
    assert a.events("local_event_expired") == expired, "a reported the copy as expired"
    refused = fixture.refused("a", "b", "c")
    assert refused["a"] > 0 and refused["c"] > 0 and refused["b"] == 0, f"cut joins: {refused}"

    fixture.step("restore-a-c")
    fixture.restore("a", "c")
    fixture.wait_links_ready()
    time.sleep(2)
    assert all(fixture.holds(name, from_c) for name in "abc"), "the restore changed something"

    fixture.step("restored-copy-reaches-both")
    receipts = len(a.confirmations())
    after = fixture.text("after-restore")
    fixture.copy("a", after)
    fixture.wait_holds("b", after)
    fixture.wait_holds("c", after)
    wait_for(lambda: (2, 2) in a.confirmations()[receipts:], "two receipts at a", 15)

    fixture.step("content-free-output")
    fixture.check_content_free()
    for node in (a, b, c):
        node.stop()


if __name__ == "__main__":
    started = time.monotonic()
    with Fixture("abc") as fixture:
        main(fixture)
    print(f"Delivery partition scenario passed in {time.monotonic() - started:.0f} s.")
