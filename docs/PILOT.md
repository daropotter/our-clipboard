# Interactive X11 ↔ macOS pilot

The `pilot` command synchronizes **new** local text copies in both directions
between a Linux X11 desktop and a macOS desktop (or two X11 desktops). It is an opt-in, supervised test
mode, not the production client or persistent pairing flow. It uses your existing
trusted SSH connection for encryption and peer authentication, then signs events,
calibrates boot clocks and verifies receiver-signed application receipts.

## Prepare both machines

1. Build the same revision on Linux and macOS with stable Rust:

   ```sh
   cargo build --locked
   ./target/debug/our-clipboard doctor --clipboard
   ```

2. Use an X11 session on Linux and a logged-in, unlocked desktop on macOS. On the
   Mac, enable Remote Login for the intended account and grant any clipboard
   access requested by macOS. Run the Mac endpoint as that desktop user.
3. Establish SSH key authentication and verify the Mac's host key through your
   usual trusted process. The pilot requires an existing `known_hosts` entry:

   ```sh
   ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes USER@MAC true
   ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes USER@MAC \
     /Users/USER/our-clipboard/target/debug/our-clipboard doctor --clipboard
   ```

   Replace the account, hostname/SSH alias and absolute binary path. A missing
   host-key pin or password-only login fails; the pilot never auto-accepts a key.
   No server program needs to listen on an additional network port.

## Start from the X11 machine

```sh
./target/debug/our-clipboard pilot --replace-clipboard \
  --ssh USER@MAC \
  --remote-program /Users/USER/our-clipboard/target/debug/our-clipboard \
  --max-drift-ppm 1000 --clock-granularity-ms 1 \
  --seconds 300
```

The initiator explicitly launches the remote endpoint with clipboard replacement
consent too. Both machines must use the same revision. Paths are shell-quoted and
SSH runs without a PTY or password prompts. The local command owns its process
output while running; protocol bytes use a dedicated pipe and statuses go to
stderr, without clipboard text or private key material.

The clock bounds above are **explicit test assumptions**, not validated universal
Linux/macOS guarantees. The pilot requires RTT ≤1 s, refreshes signed samples
every five seconds and stops rather than falling back to UTC if safe age
assessment fails. While a side has no usable calibration (first contact, after a
reconnect or peer replacement, or after the 20-second lifetime ran out) a rejected
sample is instead followed by a new probe after 250 ms, judged by the same bounds;
an unanswered probe is still repeated after one second. A link that never passes
therefore stays unusable, says so once per connection (`CLOCK:`, and
[`clock_round_trip_too_long`](PILOT-STATUS.md#events)), and carries at most four
probes a second from each side. A small bounded delay before sending keeps messages
away from clock uncertainty boundaries; it does not renew TTL.

### What a slow link costs

Through a relay the round trip is twice the sum of both devices' latencies to it.
A sample does not say how that time is divided between the two directions, so the
age of a text is only known to lie in a range of this width at most:

`W = RTT + 8·g + 2·⌈H·d / (1 − d)⌉`

RTT is the measured round trip of the sample used, never the limit; `g` is the granularity,
`d` the drift bound, and `H` the age of the sample plus its RTT plus the time between
the sample and the copy. Text is applied only if the whole range lies between
zero and the TTL. A slower sample therefore never lets expired text through; it takes
up to `W` from the usable TTL, both ends together:

| RTT of the sample | `W` at most (1000 ppm, 1 ms) | Usable of 30 s |
| --- | --- | --- |
| 10 ms | 0.10 s | 29.9 s |
| 100 ms | 0.19 s | 29.8 s |
| 1 s, the limit | 1.09 s | 28.9 s |

- **At the old end** text is dropped up to `W` before its TTL.
- **The shortest useful TTL** is longer than `W`, because a text is sent only after the holdback
  below (0.3 s with these values) and also needs time on its way. On arrival its greatest possible
  age is about `RTT + holdback + 4·g + drift`, however the delay divides between the
  directions. So the TTL has to exceed **RTT + 0.35 s**: 1.35 s at the limit, and more
  for repeats and large texts. With `--ttl-ms 1000` nothing passes on a steady link above about
  0.65 to 0.7 s, although it is `READY`. The device then prints `TTL:` and writes
  [`ttl_too_short_for_link`](PILOT-STATUS.md#events). Use several seconds.
- **At the young end** text which arrives much faster than the sample did is held in memory and
  judged again every 250 ms, for less than `W`. Only the latest one is held,
  and it is discarded with the connection or at its TTL.
- Of several samples the narrowest is used while it is less than 20 seconds old, so one slow
  reply does not widen a good calibration.
- `READY` follows the quiet period by up to `W`.

Each side applies its own limit, and the connection does not carry it. A version with
the former limit of 100 ms never becomes ready on a slower link, and so neither does its peer:
both stay `synchronizing` and nothing is lost or applied wrongly. Update both.

The example's 1000 ppm means a 0.1% bound on relative clock-rate difference;
1 ms is an assumed clock-read granularity bound. These are supervised-test
parameters, not certified values for typical hardware. Validating deployment
bounds requires comparing both counters to an independent elapsed-time reference
across normal operation and suspend/resume, accounting for both devices' rate
errors and quantization with margin. Native counter units and successful RTT
samples alone do not establish those worst-case bounds.

The send holdback uses a **40-second drift horizon**: two 20-second calibration
lifetimes for elapsed sample age and source-timestamp distance. It is independent
of the one-second maximum measured RTT; the base delay and granularity margin are
additional. Clock-policy errors should be reported with content-free statuses;
changing the assumptions is a new test policy, not proof that the clocks improved.

Wait for **both `[local] READY` and `[remote] READY`**. With the default 30-second
TTL, readiness includes approximately 30 seconds of new-session quiet time. The
native observers start afterward; preexisting clipboard contents are not sent.

## Check the behavior

- Copy new multiline Unicode text on X11 and paste it into a Mac application.
- Copy different text on the Mac and paste it on X11.
- Copy the same text again normally; it is a new event, not a content-hash duplicate.
- Watch `Applied peer event.` and `Peer confirmed application.` statuses. An ACK
  means the expected receiver reported a completed write, not continued ownership.
- Confirm that one copy does not start repeated back-and-forth publications.

Only the latest outbound event is retained for bounded retries, for its original
TTL. The latest failed inbound write may retry too. New local copies are recorded
before publication so lower-order delayed remote events do not replace them.
The command stops after five minutes by default; Ctrl+C ends it sooner. Duration
is configurable up to one hour. Stop before locking either desktop: automatic OS
lock/Idle detection is not connected to this pilot yet.

Every run uses fresh in-memory session/signing keys and temporary metadata.
Disconnect/restart discards text buffers and starts a new quiet period. There is
no reconnect/resume, discovery, persistent group enrollment, multi-hop routing,
production clock policy or background service. A permission/backend/clock/transport
failure ends the session with a content-free error. An absent receipt remains
unconfirmed; it is not interpreted as proof the peer is offline.

## What has been tested

CI builds/tests the code on macOS, Windows and Linux and separately exercises the
native macOS clipboard adapter. The pilot's full interactive CLI path is tested
with **real SSH**, fresh pinned test host keys and two independent Xvfb clipboards
in a private network-disabled container. It checks startup isolation, a new copy
of identical text, bidirectional writes, signed ACKs and absence of echo.

A real X11-to-Mac desktop session is a manual test with your machines; the above
coverage does not claim that cross-machine combination has already been certified.
The pilot currently supports Linux X11/macOS endpoints; Wayland and Windows SSH
endpoints are outside this pilot. Native backend operations can still block on
an unresponsive owner; the duration limit is checked between operations.
