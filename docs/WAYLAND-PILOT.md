# Experimental native Wayland relay pilot

Linux clients may explicitly opt into a supervised native **data-control** WSS
pilot. The default X11/macOS path remains unchanged. This is not general Wayland
or GNOME pilot support; physical Wayland↔macOS testing remains separate.

Use the same revision on both computers and follow the
[outbound pilot](OUTBOUND-PILOT.md) for a manually chosen relay, credential
injection, fresh public-offer exchange and independent fingerprint confirmation.
Alternatively use an initialized identity and [explicit saved peer approval](PEER-TRUST.md).
Neither workstation needs SSH or a listening socket; the existing relay needs no change.

On the native Wayland endpoint, append `--experimental-wayland` to the direct
relay invocation. In a launch file, set `"experimental_wayland": true`; the
[X11/macOS launch-file guide](PILOT-CONFIG.md) and
[Wayland example](examples/pilot-wayland.json) otherwise use the same format.
The flag is local: an X11/macOS peer uses its usual invocation without it.

```sh
our-clipboard pilot config-check --file /path/to/run/wayland.json
our-clipboard pilot preflight --file /path/to/run/wayland.json
our-clipboard pilot --config /path/to/run/wayland.json --replace-clipboard
```

Run from the actual logged-in Wayland user's environment, with its legitimate
`XDG_RUNTIME_DIR` and `WAYLAND_DISPLAY` (or Wayland session declaration). Never
point at another user's runtime directory or enable XWayland to bypass missing
access. The client requires clipboard read/write data-control **and** native
selection-change observation. At session initialization it uses data-control-only
constructors, including when rebaselining after Idle. Missing socket/protocol/seat
access fails rather than selecting an X11 or GNOME adapter, even if `DISPLAY`
points to a reachable X11 server. So do several seats, whose clipboards are
separate, and `WAYLAND_SOCKET`, which passes only one connection. No clipboard
contents are logged.

On Linux, Wayland session selection without the explicit option is rejected before
credential access or offer publication. The option is relay-only, requires a
native Wayland context, and is rejected on other operating systems. Static
`config-check` validates the schema/options only. Preflight additionally checks
session-environment selection, but still does not initialize a native backend or
certify protocol/permission availability. An existing Pause marker retains its
priority over environment/backend/credential access.

The GNOME Shell extension and
GNOME clipboard adapter tests elsewhere in the repository do not imply GNOME
pilot support; this mode never falls back to that adapter.

Wait for both READY statuses (or the local `ready` records on both
[status streams](PILOT-STATUS.md)) before copying new text. Existing startup
isolation/quiet period, local origin markers, signed events/ACKs, original TTL,
Idle buffering, Pause and authenticated reconnect rules apply unchanged. The
[Pause command](PILOT-CONFIG.md#local-pause-requests-and-marker-inspection) works
without connecting to the compositor or the relay. Restart requires fresh offers
and a new quiet period; a local control request is not process acknowledgement.

## Session gate

`--logind-idle` / `logind_idle` works as [on X11](OUTBOUND-PILOT.md): the clipboard is
touched only while login1 positively reports this Wayland session as active, local,
unlocked and awake. Everything else is Idle or Unknown and leaves it alone.
Check it with `our-clipboard doctor --session` before relying on it.

The gate can only see a lock which the desktop reports to login1 (`LockedHint`):

- **KDE Plasma:** its screen locker reports it.
- **Sway:** `swaylock` does **not**, and neither does `swayidle`. The gate then stays
  Active behind the lock screen. Report it yourself around the locker, for example
  `busctl call org.freedesktop.login1 /org/freedesktop/login1/session/auto org.freedesktop.login1.Session SetLockedHint b true`
  before `swaylock` and `b false` once it exits successfully, or use an `idle_file` marker.
  Suspend and switching to another session are seen without this.

A session started from a text console can have the type `tty` and then stays Idle;
`loginctl show-session` shows the type.

These statements about Plasma and Sway come from their source code. CI uses a private
synthetic login1 service with the real compositors, not a real lock screen.

## Validation scope

CI runs four disposable compositor fixtures and checks which protocol each one uses:

| Compositor | From | Offers | Used |
| --- | --- | --- | --- |
| Sway 1.9 / wlroots 0.17 | Ubuntu 24.04 | wlr | `wlr-data-control-unstable-v1` |
| Sway 1.11 / wlroots 0.19 | Ubuntu 26.04 | ext and wlr | `ext-data-control-v1` |
| KWin 6.3 | Debian 13 (trixie) | wlr | `wlr-data-control-unstable-v1` |
| KWin 6.6 | Ubuntu 26.04 | ext | `ext-data-control-v1` |

Each exchanges
text with an independent Xvfb clipboard through a private WSS relay. KWin uses
a virtual output and its own D-Bus session; this is not a Plasma lock-screen test.
The same client opt-in and launch-file format apply to both compositors.
It exercises both directions, multiline Unicode, same-text new copies, startup
isolation, origin-marker echo suppression, Idle/Pause, signed application ACKs,
original-TTL expiry and reconnect. A second pair of processes reloads OS-store
identity and saved peer approval from a private Secret Service using launch files.
A reachable X11 server remains in the Wayland client's environment; syscall traces
assert that client never connects to X11 or listens. Missing Wayland access is
also checked with reachable X11 to prove there is no fallback.

Native adapter tests on other compositors remain separate. GNOME pilot
integration, physical Wayland↔macOS runs, system lock/suspend certification and
background operation are not verified by this fixture. Other data-control
compositors may work but are not certified here. A compositor can deny or revoke
access; do not treat a successful static preflight as clipboard readiness.
