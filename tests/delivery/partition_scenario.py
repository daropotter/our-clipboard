#!/usr/bin/env python3
"""Three group members, one pair cut and restored. Pins what happens today, without forwarding.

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

    # PINNED CURRENT BEHAVIOUR: no member passes text on, so c misses a copy of a although b is
    # linked to both. Forwarding (increment 5.6) must flip this step: c then has to get it.
    fixture.step("pinned-no-forwarding-c-misses-copy-of-a")
    receipts, expired = len(a.confirmations()), a.events("local_event_expired")
    missed = fixture.text("while-cut")
    copied = time.monotonic()
    fixture.copy("a", missed)
    fixture.wait_holds("b", missed)
    # Longer than the whole TTL, counted from before the copy.
    while time.monotonic() - copied < fixture.ttl_ms / 1000 + 2:
        assert fixture.holds("c", from_b), "c changed although its link to a is cut"
        assert a.link_states()["c"] != "ready", "the cut did not hold"
        time.sleep(0.25)
    assert fixture.holds("b", missed), "b lost the copy"
    assert a.link_states()["b"] == "ready" and c.link_states()["b"] == "ready", "another link broke"
    # a counts only the members it could send to, so it reports the copy as delivered to all.
    assert a.confirmations()[receipts:] == [(1, 1)], f"receipts at a: {a.confirmations()[receipts:]}"
    assert a.events("local_event_expired") == expired, "a reported the copy as expired"
    refused = fixture.refused("a", "b", "c")
    assert refused["a"] > 0 and refused["c"] > 0 and refused["b"] == 0, f"cut joins: {refused}"

    fixture.step("restore-a-c")
    fixture.restore("a", "c")
    fixture.wait_links_ready()
    time.sleep(2)
    assert fixture.holds("c", from_b), "an expired copy reached c after the restore"
    assert fixture.holds("b", missed), "the restore changed b"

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
