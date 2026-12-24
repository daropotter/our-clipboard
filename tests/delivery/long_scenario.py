#!/usr/bin/env python3
"""Texts of 10 MB over slow connections: they arrive in time without costing a connection, another member
goes on if the one which sends stops in the middle, and one which comes too late is not applied.

Needs Docker on the host; see fixture.py for the variables. Everything else runs in containers of a private
internal network, and no host clipboard, keychain, profile or port is used. What nodes send is limited by
netem in their own network namespaces.
"""
import time

from fixture import Fixture, wait_for

LONGEST = 10_000_000
TTL_MS = 30_000


def link_records(fixture, *names):
    """How often any link of these nodes has changed its state."""
    return sum("link_state" in record for name in names for record in fixture[name].records())


def main(fixture):
    a, b, c, d = (fixture[name] for name in "abcd")

    fixture.step("group-of-four")
    fixture.form_group()
    fixture.start()
    # Without its connection a receiver is certain about the age of a text only if that was made some
    # seconds after its own quiet period.
    time.sleep(3)

    fixture.step("10-mb-to-three-members-with-30-mbit-per-second")
    # Each of the three connections gets 10 Mbit/s. The text takes eight seconds, and a clock reply behind
    # all of it would be far too late.
    fixture.throttle("a", 30)
    before = link_records(fixture, *"abcd")
    text = fixture.long_text("10-mb", LONGEST)
    started = time.monotonic()
    fixture.copy_long("a", text)
    for name in "bcd":
        wait_for(lambda: fixture[name].events("local_applied") == 1, f"the long text at {name}", TTL_MS / 1000)
        print(f"  applied at {name} after {time.monotonic() - started:.1f} s", flush=True)
    wait_for(lambda: (3, 3) in a.confirmations(), "three receipts at a", 10)
    assert all(fixture.holds_long(name, text) for name in "bcd"), "not the same text"
    assert link_records(fixture, *"abcd") == before, "a link was not ready all the time"

    fixture.step("4-mbit-per-second-to-one-member")
    for name in "bd":
        fixture[name].stop()
    fixture.throttle("a", 4)
    text = fixture.long_text("slow", LONGEST)
    started = time.monotonic()
    before = [r for r in c.records() if r.get("link_state") == "ready"]
    fixture.copy_long("a", text)
    wait_for(lambda: c.events("local_applied") == 2, "the slow text at c", TTL_MS / 1000)
    print(f"  applied at c after {time.monotonic() - started:.1f} s", flush=True)
    assert fixture.holds_long("c", text)
    assert before == [r for r in c.records() if r.get("link_state") == "ready"], "the link was made again"
    fixture.unthrottle("a")
    fixture.start("b", "d")
    fixture.wait_links_ready()
    time.sleep(3)

    fixture.step("only-b-and-d-are-linked-to-c")
    fixture.cut("a", "c")
    fixture.wait_links_ready(but=[("a", "c")])

    fixture.step("the-member-which-sends-it-stops-in-the-middle")
    for name in "bd":
        fixture.throttle(name, 10)
    text = fixture.long_text("two-suppliers", LONGEST)
    sent = {name: fixture.sent_bytes(name) for name in "bd"}
    applied = c.events("local_applied")
    started = time.monotonic()
    fixture.copy_long("a", text)

    def supplier():
        return next((name for name in "bd" if fixture.sent_bytes(name) - sent[name] > 3_000_000), None)
    wait_for(supplier, "a third of the text", 20)
    first = supplier()
    other = "d" if first == "b" else "b"
    assert fixture.sent_bytes(other) - sent[other] < 1_000_000, "both of them have sent the text"
    fixture.freeze(first)
    print(f"  {first} stops after {time.monotonic() - started:.1f} s", flush=True)
    wait_for(lambda: c.events("local_applied") == applied + 1, "the text from the other one", TTL_MS / 1000)
    print(f"  applied at c after {time.monotonic() - started:.1f} s", flush=True)
    assert fixture.holds_long("c", text)
    assert c.running()["log"].count("Asking this member for the rest of a long text.") == 1
    # The rest, and not all of it again.
    assert fixture.sent_bytes(other) - sent[other] < LONGEST, "the part which was there was sent again"
    fixture.thaw(first)
    fixture.wait_links_ready(but=[("a", "c")])

    fixture.step("a-text-which-comes-too-late-is-not-applied")
    for name in "bd":
        fixture.throttle(name, 2)
    late = fixture.long_text("late", LONGEST)
    applied = c.events("local_applied")
    copied = time.monotonic()
    fixture.copy_long("a", late)
    for name in "bd":
        wait_for(lambda: fixture.holds_long(name, late), f"the long text at {name}", TTL_MS / 1000)
    while time.monotonic() - copied < TTL_MS / 1000 + 5:
        assert c.events("local_applied") == applied, "c applied a text which was not there in time"
        assert c.link_states()["b"] == "ready" and c.link_states()["d"] == "ready", "a link broke"
        time.sleep(0.5)
    assert fixture.holds_long("c", text), "the text before it is gone"
    for name in "bd":
        fixture.unthrottle(name)
    short = fixture.text("after-it")
    fixture.copy("a", short)
    for name in "bcd":
        fixture.wait_holds(name, short)

    fixture.step("content-free-output")
    fixture.check_content_free()
    for node in (a, b, c, d):
        node.stop()


if __name__ == "__main__":
    started = time.monotonic()
    with Fixture("abcd", ttl_ms=TTL_MS) as fixture:
        main(fixture)
    print(f"Delivery scenario of long texts passed in {time.monotonic() - started:.0f} s.")
