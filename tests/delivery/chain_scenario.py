#!/usr/bin/env python3
"""Four group members in a chain: every copy and every receipt has to pass through the ones in between.

Needs Docker on the host; see fixture.py for the variables. Everything else runs in containers
of a private internal network, and no host clipboard, keychain, profile or port is used.
"""
import time

from fixture import Fixture, wait_for


def deliveries(node):
    """Applied, buffered and unconfirmed, for each answer which the node has heard."""
    return [(r["applied"], r["buffered"], r["unconfirmed"]) for r in node.records() if "unconfirmed" in r]


def go_idle(node):
    node.idle(True)
    wait_for(lambda: [r["state"] for r in node.records() if "state" in r][-1] == "idle", f"{node.name} Idle", 10)


def main(fixture):
    a, b, c, d = (fixture[name] for name in "abcd")

    fixture.step("group-of-four")
    fixture.form_group()
    fixture.start()
    # Without its connection a receiver is certain about the age of a text only if that was made some
    # seconds after its own quiet period.
    time.sleep(3)

    fixture.step("only-neighbours-are-linked")
    cuts = [("a", "c"), ("a", "d"), ("b", "d")]
    for pair in cuts:
        fixture.cut(*pair)
    fixture.wait_links_ready(but=cuts)

    fixture.step("copy-reaches-the-other-end-and-its-receipts-come-back")
    for source in "ad":
        text = fixture.text("from-" + source)
        fixture.copy(source, text)
        for name in "abcd":
            fixture.wait_holds(name, text)
        wait_for(lambda: deliveries(fixture[source])[-1:] == [(3, 0, 0)], f"three receipts at {source}", 10)
        assert fixture[source].confirmations()[-1] == (3, 3)
    assert [node.events("local_applied") for node in (a, b, c, d)] == [1, 2, 2, 1], "a copy was applied twice"

    fixture.step("idle-end-of-the-chain-buffers-and-says-so")
    go_idle(d)
    before, text = text, fixture.text("while-d-idle")
    fixture.copy("a", text)
    fixture.wait_holds("c", text)
    wait_for(lambda: deliveries(a)[-1:] == [(2, 1, 0)], "the buffered receipt at a", 10)
    assert fixture.holds("d", before), "an Idle member changed its clipboard"
    d.idle(False)
    fixture.wait_holds("d", text)
    wait_for(lambda: deliveries(a)[-1:] == [(3, 0, 0)], "the last receipt at a", 10)

    fixture.step("idle-member-in-between-passes-on-without-its-clipboard")
    go_idle(b)
    held = text
    for source, other in ("ad", "da"):
        applied = b.events("local_applied")
        text = fixture.text(f"from-{source}-while-b-idle")
        fixture.copy(source, text)
        for name in ("c", other):
            fixture.wait_holds(name, text)
        wait_for(lambda: deliveries(fixture[source])[-1:] == [(2, 1, 0)], f"what all have said at {source}", 10)
        assert fixture.holds("b", held), "an Idle member changed its clipboard"
        assert b.events("local_applied") == applied, "an Idle member applied a copy"
    b.idle(False)
    fixture.wait_holds("b", text)
    wait_for(lambda: deliveries(d)[-1:] == [(3, 0, 0)], "the last receipt at d", 10)

    fixture.step("copy-goes-on-after-its-source-has-left")
    text = fixture.text("last-word")
    fixture.copy("a", text)
    fixture.wait_holds("b", text)
    a.stop()
    for name in "cd":
        fixture.wait_holds(name, text)
    answer = fixture.text("answer")
    fixture.copy("d", answer)
    for name in "bc":
        fixture.wait_holds(name, answer)

    fixture.step("member-in-between-without-a-clipboard")
    c.stop()
    fixture.start("c", without_clipboard=True)
    fixture.wait_links_ready("bcd", but=cuts)
    time.sleep(3)
    held = fixture.text("copied-at-c")
    fixture.copy("c", held)
    for source, other in ("bd", "db"):
        text = fixture.text(f"from-{source}-through-c")
        fixture.copy(source, text)
        fixture.wait_holds(other, text)
        # c says that it has no clipboard, and a is away.
        wait_for(lambda: deliveries(fixture[source])[-1:] == [(1, 0, 1)], f"what all have said at {source}", 10)
        assert [r["skipped"] for r in fixture[source].records() if "skipped" in r][-1] == 1
        assert not fixture.holds(source, held) and fixture.holds("c", held), "the clipboard of c was used"
    states = [r["state"] for r in c.records() if "state" in r]
    assert states[-1] == "ready" and "idle" not in states, "c does not say that it works"
    assert c.events("local_copy_selected") == c.events("local_applied") == 0

    fixture.step("content-free-output")
    fixture.check_content_free()
    for node in (b, c, d):
        node.stop()


if __name__ == "__main__":
    started = time.monotonic()
    with Fixture("abcd") as fixture:
        main(fixture)
    print(f"Delivery chain scenario passed in {time.monotonic() - started:.0f} s.")
