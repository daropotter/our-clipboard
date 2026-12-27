#!/usr/bin/env python3
"""A client with nothing to do sleeps: how often the threads of real clients wake up.

Counted are the context switches of all threads of `client run`, as Linux gives them for each thread.
A slow or busy machine makes the sleeps longer, so it does not raise the numbers. Each limit is about
twice what is measured, and far below what a loop which polls every few milliseconds takes.

Needs Docker on the host; see fixture.py for the variables. Everything else runs in containers of a
private internal network, and no host clipboard, keychain, profile or port is used.
"""
import json
import time

from fixture import Fixture, wait_for

SECONDS = 20
# Switches and share of one processor of the client, per thread.
PROBE = r"""
import glob, json, os
for process in glob.glob('/proc/[0-9]*'):
    try:
        if open(process + '/cmdline', 'rb').read().split(b'\0')[:3] != [b'/pilot', b'client', b'run']:
            continue
    except OSError:
        continue
    threads = {}
    for task in glob.glob(process + '/task/*'):
        status = dict(line.split(':', 1) for line in open(task + '/status').read().splitlines())
        times = open(task + '/stat').read().rsplit(')', 1)[1].split()
        threads[task.rsplit('/', 1)[1]] = [
            int(status['voluntary_ctxt_switches']) + int(status['nonvoluntary_ctxt_switches']),
            (int(times[11]) + int(times[12])) / os.sysconf('SC_CLK_TCK')]
    print(json.dumps(threads))
"""


def sample(fixture, names):
    return {name: (time.monotonic(), json.loads(fixture.root(name, "python3", "-c", PROBE))) for name in names}


def measure(fixture, case, names, limit):
    before = sample(fixture, names)
    time.sleep(SECONDS)
    after = sample(fixture, names)
    over = []
    for name in names:
        (started, old), (ended, new) = before[name], after[name]
        switches, processor = (sum(new[t][i] - old.get(t, [0, 0])[i] for t in new) / (ended - started) for i in (0, 1))
        print(f"  {case}, {name}: {switches:.0f} context switches/s, {100 * processor:.2f} % of one processor,"
              f" {len(new)} threads", flush=True)
        if switches > limit:
            over.append(f"{name} {switches:.0f}/s")
    assert not over, f"{case}: {', '.join(over)} with a limit of {limit}/s"


def main(names):
    links = len(names) - 1
    with Fixture(names) as fixture:
        fixture.step(f"group-of-{len(names)}")
        fixture.form_group()
        fixture.start()
        time.sleep(3)
        fixture.step(f"{links}-idle-links")
        # One link is the goal of fewer than 50; each further link has its reader and clock samples.
        measure(fixture, f"{links} idle links", names, 50 if links == 1 else 80)
        # What sleeps has to wake: a copy still arrives at once.
        text = fixture.text("after-the-pause")
        started = time.monotonic()
        fixture.copy("a", text)
        for name in names[1:]:
            fixture.wait_holds(name, text, 10)
        print(f"  copied to {links} after {time.monotonic() - started:.2f} s", flush=True)
        if links > 1:
            return
        fixture.step("idle-marker")
        fixture["b"].idle(True)
        time.sleep(3)
        measure(fixture, "one side Idle", names, 50)
        # A text which waits for the end of Idle keeps the loop at work only until its TTL has passed.
        fixture.copy("a", fixture.text("for-the-idle-one"))
        time.sleep(fixture.ttl_ms / 1000 + 3)
        measure(fixture, "after a copy which was never applied", names, 50)
        fixture["b"].idle(False)
        fixture.wait_links_ready()
        fixture.step("the-other-one-is-away")
        fixture["b"].stop()
        wait_for(lambda: fixture["a"].link_states()["b"] != "ready", "the end of the link", 30)
        # Attempts follow each other until a waits in the relay room.
        fixture.copy("a", fixture.text("for-nobody"))
        time.sleep(fixture.ttl_ms / 1000 + 3)
        measure(fixture, "waiting for the other one", ["a"], 50)
        fixture.step("content-free-output")
        fixture.check_content_free()


if __name__ == "__main__":
    started = time.monotonic()
    main("ab")
    main("abcd")
    print(f"Idle wakeup scenario passed in {time.monotonic() - started:.0f} s.")
