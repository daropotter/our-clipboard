"""Group members in their own containers, one relay between them, and cuts of single pairs.

Runs on the host and needs only Docker: a private internal network without a published port, one
container per node (see node.py) and one for the relay (see relay.py). A scenario is written as

    with Fixture("abc") as fixture:
        fixture.form_group()          # the first node founds it and adds the others
        fixture.start()               # `client run --group` everywhere, until every link is ready
        fixture.cut("a", "c")         # only this pair; both links must be ready before
        fixture.copy("a", text)
        fixture.wait_holds("b", text)
        fixture.restore("a", "c")
        fixture.wait_links_ready()

Other shapes come from the same calls: more names (up to five), several cuts (a chain A-E cuts
all pairs which are not neighbours), `node.idle(True)` for an Idle member and `node.stop()` for
one which leaves. `fixture.throttle("a", mbit=10)` limits what a node sends, in its own network
namespace, and `fixture.freeze("a")` stops one without a word. Messages carry step and node names only, never clipboard text.

OUR_CLIPBOARD_TEST_CLI is the Linux binary, OUR_CLIPBOARD_TEST_IMAGE the image built from
tests/delivery/Dockerfile, OUR_CLIPBOARD_TEST_PREFIX the prefix of containers and networks.
OUR_CLIPBOARD_TEST_CLI_A and so on give a single node another binary, for a group of several versions.
"""
from itertools import combinations
import json
import os
from pathlib import Path
import re
import secrets
import select
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
BINARY = os.environ.get("OUR_CLIPBOARD_TEST_CLI", str(ROOT / "target/debug/our-clipboard"))
IMAGE = os.environ.get("OUR_CLIPBOARD_TEST_IMAGE", "our-clipboard-delivery-tests")
PREFIX = os.environ.get("OUR_CLIPBOARD_TEST_PREFIX", "our-clipboard-delivery")
RELAY_URL = "wss://relay:8443/our-clipboard/v1"
# A record of the status stream has exactly one of these sets of fields.
RECORDS = [{"version", "state"}, {"version", "state", "retry_in_ms"}, {"version", "event"},
           {"version", "link", "link_state"}, {"version", "link", "link_state", "retry_in_ms"},
           {"version", "event", "applied", "expected"}, {"version", "link", "event"},
           {"version", "event", "applied", "buffered", "skipped", "failed", "unconfirmed", "later_copies"}]


class Container:
    """A script in a container which answers one JSON line for each JSON line."""

    def __init__(self, fixture, name, alias, script, mounts=()):
        self.name = name
        self.container = f"{fixture.run_name}-{name}"
        fixture.containers.append(self.container)
        binary = os.environ.get("OUR_CLIPBOARD_TEST_CLI_" + name.upper(), BINARY)
        volumes = [(binary, "/pilot"), (ROOT / "tests/delivery" / script, "/" + script), *mounts]
        args = ["docker", "run", "--rm", "-i", "--init", "--name", self.container, "--log-driver", "none",
                "--network", fixture.network, "--network-alias", alias, "--cap-add", "NET_ADMIN", "-e", "OUR_CLIPBOARD_RELAY_TOKEN"]
        for source, target in volumes:
            args += ["-v", f"{source}:{target}:ro"]
        self.process = subprocess.Popen([*args, IMAGE, "python3", "/" + script], env=fixture.env,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.pending = b""

    def answer(self, seconds=60):
        end = time.monotonic() + seconds
        while b"\n" not in self.pending:
            left = max(0, end - time.monotonic())
            assert select.select([self.process.stdout], [], [], left)[0], f"{self.name} does not answer"
            data = os.read(self.process.stdout.fileno(), 65536)
            assert data, f"{self.name} ended"
            self.pending += data
        line, self.pending = self.pending.split(b"\n", 1)
        answer = json.loads(line)
        assert "error" not in answer, f"{self.name}: {answer['error']}"
        return answer

    def ask(self, **request):
        self.process.stdin.write(json.dumps(request).encode() + b"\n")
        self.process.stdin.flush()
        return self.answer()


class Node(Container):
    def __init__(self, fixture, name):
        probe = (ROOT / "tests/identity/credential_probe.py", "/credential_probe.py")
        super().__init__(fixture, name, name, "node.py", [probe])
        self.fingerprint = None

    def command(self, *args):
        result = self.ask(do="command", args=list(args))
        assert result["exit"] == 0, f"{self.name}: {' '.join(args[:2])} failed: {result['notes']}"
        return result["screen"]

    def client(self):
        return self.ask(do="client")

    def records(self):
        return self.client()["records"]

    def running(self):
        client = self.client()
        assert client["exit"] is None, f"{self.name}: the client ended with {client['exit']}"
        return client

    def link_states(self):
        """Last state of the link to each other member, by node name.

        Status records number the links; stderr says which device a number is.
        """
        client = self.running()
        numbers = {int(n): key for n, key in
                   re.findall(r"\[link (\d+)\] Group member to meet: (\S+)", client["log"])}
        states = {r["link"]: r["link_state"] for r in client["records"] if "link_state" in r}
        names = {key: name for name, key in self.peers.items()}
        return {names[key]: states.get(number) for number, key in numbers.items()}

    def confirmations(self):
        return [(r["applied"], r["expected"]) for r in self.records() if "expected" in r]

    def events(self, name):
        return sum(r.get("event") == name for r in self.records())

    def idle(self, present):
        self.ask(do="marker", name="idle", present=present)

    def stop(self):
        """The Pause marker ends the client."""
        self.ask(do="marker", name="pause", present=True)
        wait_for(lambda: self.client()["exit"] is not None, f"{self.name} to end", 20)
        assert self.client()["exit"] == 0, f"{self.name}: unclean end"


def wait_for(check, what, seconds):
    end = time.monotonic() + seconds
    while not check():
        assert time.monotonic() < end, f"timed out waiting for {what}"
        time.sleep(0.1)


class Fixture:
    def __init__(self, names, ttl_ms=10000):
        assert 2 <= len(names) <= 5, "a group has two to five devices"
        self.names, self.ttl_ms = list(names), ttl_ms
        self.run_name = f"{PREFIX}-{secrets.token_hex(4)}"
        self.network = self.run_name + "-net"
        self.env = dict(os.environ, OUR_CLIPBOARD_RELAY_TOKEN=secrets.token_hex(32))
        self.containers, self.nodes, self.texts = [], {}, []
        self.current = "setup"

    def __enter__(self):
        try:
            self.docker("network", "create", "--internal", self.network)
            self.relay = Container(self, "relay", "relay", "relay.py")
            self.ca = self.relay.answer()["ca"]
            for name in self.names:
                self.nodes[name] = Node(self, name)
            for node in self.nodes.values():
                assert node.answer() == {"ready": True}
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, kind, error, traceback):
        try:
            if kind is not None:
                self.report()
        finally:
            self.close()

    def __getitem__(self, name):
        return self.nodes[name]

    def docker(self, *args):
        subprocess.run(["docker", *args], check=True, stdout=subprocess.DEVNULL, timeout=60)

    def close(self):
        quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "timeout": 60}
        if self.containers:
            subprocess.run(["docker", "rm", "-f", *self.containers], **quiet)
        subprocess.run(["docker", "network", "rm", self.network], **quiet)

    def report(self):
        """Status records and diagnostics, both without content; synthetic text is dropped anyway."""
        print(f"Delivery fixture failed at step {self.current}", file=sys.stderr)
        for name, node in self.nodes.items():
            try:
                client = node.client()
                lines = [line for line in client["log"].splitlines() if not any(t in line for t in self.texts)]
                print(f"--- {name}: exit {client['exit']}\n" + "\n".join(lines[-60:]) + "\n"
                      + "\n".join(json.dumps(r) for r in client["records"][-60:]), file=sys.stderr)
            except Exception as error:
                print(f"--- {name}: no report ({type(error).__name__})", file=sys.stderr)

    def step(self, name):
        """Fixed names only, never observed data."""
        self.current = name
        print("delivery scenario: " + name, flush=True)

    def pair(self, member, joiner, label):
        """The two dialogues of `pair start` and `pair join`, answered as both users."""
        at_relay = ["--relay", RELAY_URL, "--relay-ca", "/tmp/relay.pem", "--profile", "main"]

        def seen(node, stream, pattern, times=1):
            found = []

            def check():
                result = node.ask(do="pair_read")
                found[:] = re.findall(pattern, result[stream])
                assert len(found) >= times or result["exit"] is None, f"{node.name}: pairing ended early"
                return len(found) >= times
            wait_for(check, f"{node.name} pairing", 30)
            return found[-1]

        def typed(node, text):
            node.ask(do="pair_type", text=text)

        member.ask(do="pair", args=["start", *at_relay])
        number = seen(member, "screen", r"Connection number: (\w{4}-\w{4})\r?\n")
        joiner.ask(do="pair", args=["join", number, *at_relay, "--label", label])
        for node in (member, joiner):
            seen(node, "notes", "yes or no")
            typed(node, "yes")
        code = seen(member, "screen", r"Pairing code: (\d{6})\r?\n")
        seen(joiner, "notes", "Type the six-digit code")
        typed(joiner, code)
        for node in (member, joiner):
            seen(node, "notes", "yes or no", times=2)
            typed(node, "yes")
        for node in (member, joiner):
            done = []
            wait_for(lambda: done.append(node.ask(do="pair_read")["exit"]) or done[-1] is not None,
                     f"{node.name} to finish pairing", 30)
            assert done[-1] == 0, f"{node.name}: pairing failed"

    def form_group(self):
        """The first node founds the group and adds every other one. The others learn of each
        other from it when the clients connect."""
        first = self.nodes[self.names[0]]
        for node in self.nodes.values():
            screen = node.command("identity", "init", "--profile", "main")
            node.fingerprint = re.search(r"ed25519-sha256-v1:[0-9a-f]{64}", screen)[0]
            node.ask(do="ca", ca=self.ca)
        for node in self.nodes.values():
            node.peers = {o.name: o.fingerprint for o in self.nodes.values() if o is not node}
        first.command("group", "create", "--name", "Home", "--label", "node-" + first.name, "--profile", "main")
        for name in self.names[1:]:
            self.pair(first, self.nodes[name], "node-" + name)

    def start(self, *names, without_clipboard=False):
        """Start the clients and, once every pair of them is linked, return. Without a clipboard they run
        with --no-clipboard, know of no X display and have no Wayland compositor."""
        for name in names or self.names:
            settings = {"version": 1, "group": True, "identity_profile": "main", "relay": RELAY_URL,
                        "max_drift_ppm": 1000, "clock_granularity_ms": 1, "ttl_ms": self.ttl_ms,
                        "pause_file": "pause", "idle_file": "idle", "status_json": True}
            if without_clipboard:
                del settings["idle_file"]
            self.nodes[name].ask(do="marker", name="pause", present=False)
            self.nodes[name].ask(do="start", settings=settings, without_clipboard=without_clipboard)
        self.wait_links_ready(names or self.names)

    def wait_links_ready(self, names=None, but=()):
        """Every pair among `names` is ready at both ends, except the pairs in `but`."""
        names = names or self.names
        wanted = [pair for pair in combinations(names, 2) if set(pair) not in [set(p) for p in but]]

        def check():
            states = {name: self.nodes[name].link_states() for name in names}
            return all(states[x].get(y) == "ready" and states[y].get(x) == "ready" for x, y in wanted)
        wait_for(check, f"ready links {wanted}", 90)

    def cut(self, x, y):
        """Separate x and y only. The relay learns their room from their joins, so they must have met."""
        assert self.nodes[x].link_states().get(y) == "ready", f"cut {x}-{y}: not linked"
        assert self.nodes[y].link_states().get(x) == "ready", f"cut {y}-{x}: not linked"
        closed = self.relay.ask(do="cut", pair=[x, y])["closed"]
        assert closed == 2, f"cut {x}-{y}: {closed} connections closed, not the two of one link"
        wait_for(lambda: self.nodes[x].link_states()[y] != "ready" and self.nodes[y].link_states()[x] != "ready",
                 f"{x}-{y} to disconnect", 30)

    def restore(self, x, y):
        self.relay.ask(do="restore", pair=[x, y])

    def refused(self, *names):
        """How many joins of each node the cuts have turned away."""
        return self.relay.ask(do="stats", names=list(names))["refused"]

    def text(self, label):
        """A synthetic clipboard text which no other one equals."""
        self.texts.append(f"delivery fixture text {label} {secrets.token_hex(16)}")
        return self.texts[-1]

    def copy(self, name, text):
        self.nodes[name].ask(do="copy", text=text)

    def holds(self, name, text):
        return self.nodes[name].ask(do="holds", text=text)["holds"]

    def wait_holds(self, name, text, seconds=None):
        wait_for(lambda: self.holds(name, text), f"the copy at {name}", seconds or self.ttl_ms / 1000)

    def root(self, name, *command):
        """A command as root in the container of a node, for its network. Its processes do not have that right."""
        result = subprocess.run(["docker", "exec", "-u", "0", self.nodes[name].container, *command], check=True,
                                capture_output=True, text=True, timeout=30)
        return result.stdout

    def throttle(self, name, mbit, delay_ms=20):
        """All which this node sends leaves at this rate, after a queue as long as that of a bad router."""
        self.root(name, "tc", "qdisc", "replace", "dev", "eth0", "root", "netem",
                  "rate", f"{mbit}mbit", "delay", f"{delay_ms}ms")

    def unthrottle(self, name):
        self.root(name, "tc", "qdisc", "del", "dev", "eth0", "root")

    def sent_bytes(self, name):
        return int(self.root(name, "cat", "/sys/class/net/eth0/statistics/tx_bytes"))

    def freeze(self, name):
        """As if the computer slept: its connections stay open and nothing comes over them."""
        self.docker("pause", self.nodes[name].container)

    def thaw(self, name):
        self.docker("unpause", self.nodes[name].container)

    def long_text(self, label, size):
        """What `copy_long` and `holds_long` make a text of this size from."""
        return {"token": self.text(label), "size": size}

    def copy_long(self, name, text):
        self.nodes[name].ask(do="copy_long", **text)

    def holds_long(self, name, text):
        return self.nodes[name].ask(do="holds_long", **text)["holds"]

    def check_content_free(self):
        for name, node in self.nodes.items():
            client = node.client()
            for record in client["records"]:
                assert record["version"] == 1 and set(record) in RECORDS, f"{name}: unexpected record"
            said = client["log"] + json.dumps(client["records"])
            assert not any(text in said for text in self.texts), f"{name}: clipboard text in the output"
