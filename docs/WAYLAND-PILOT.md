# Relay pilot in a Wayland session

The relay pilot and `client run` work in a Linux Wayland session whose compositor lets
a background client use the clipboard. GNOME does so only through [an extension](#gnome)
which you install. No option is needed: the session selects its clipboard. This is still a
supervised pilot, tested with headless compositors rather than real desktops.

| Compositor | Protocol | Status |
| --- | --- | --- |
| Sway 1.11 | `ext-data-control-v1` | Tested in CI |
| Sway 1.9 | `wlr-data-control-unstable-v1` | Tested in CI |
| KDE Plasma, KWin 6.6 | `ext-data-control-v1` | Tested in CI, KWin only |
| KDE Plasma, KWin 6.3 | `wlr-data-control-unstable-v1` | Tested in CI, KWin only |
| Others offering either protocol | `ext` preferred, else `wlr` | Should work, not tested |
| GNOME Shell 46 and 50 | none; this project's Shell extension | Tested in CI, needs [installation](#gnome) |
| Other GNOME versions | none | The Shell does not load the extension, so refused |

`our-clipboard watch-probe --observe-clipboard 1` prints the protocol in use.

Follow the [outbound pilot](OUTBOUND-PILOT.md) as on X11, with the same
[launch files](PILOT-CONFIG.md) ([example](examples/pilot-wayland.json)). The peer can
run any supported system.

Run it from the logged-in user's own environment, with its `XDG_RUNTIME_DIR` and
`WAYLAND_DISPLAY`. Never point it at another user's runtime directory.

## GNOME

GNOME gives background programs no access to the clipboard. Install and enable the
[Shell extension](../gnome/README.md) of this project by hand, once. That is the consent for
GNOME, together with the usual `--replace-clipboard`, so there is no further option. No command
of this program installs or enables the extension.

- **While the screen is locked** GNOME turns extensions off. The client is then Idle, with or
  without `--logind-idle`, cannot read or write the clipboard, and goes on by itself after the
  unlock. Text which arrived meanwhile is applied if its TTL has not passed.
- GNOME empties the clipboard when it locks the screen. What was there before is not restored.
- **If you turn the extension off**, the client is Idle too until you turn it on again. `client status` and
  the [status records](PILOT-STATUS.md#events) say `clipboard_unavailable`. The same happens for a
  moment when you turn off another extension which was enabled before this one. A copy which you make
  just then is not sent.
- A client which starts, or gets `client resume`, while the screen is locked is refused.
- When GNOME Shell itself ends, the client ends.
- When a program which copied something ends, GNOME takes over its text. This is not sent as a new
  copy.
- Use the extension from the same release as the program. After an update copy it again, then log out
  and back in. One with another version of the interface is refused.

## What is refused

A pilot, a client and `pilot preflight` ask the compositor what it offers before they
read credentials or publish an offer. They stop if

- the compositor cannot be reached or offers neither protocol, except on GNOME with the running
  extension of this release;
- there are several seats: each has a clipboard of its own. A second seat which
  appears later ends the session. GNOME has only one seat, so this is not checked there;
- `WAYLAND_SOCKET` is set: it passes a single connection, and each read needs one.

XWayland never replaces the missing access, even if `DISPLAY` names a reachable X11
server. The SSH pilot does not support Wayland. `pilot config-check` only
checks the file, and a Pause marker is honoured before any of this.

`--experimental-wayland` and `"experimental_wayland": true` were needed before. Linux
still accepts them, without any effect but a notice; remove them.

## Limits

- The text offered by this client disappears when it exits, as on X11.
- A transfer has a fixed deadline of two seconds. A program which asks for a received
  text and then does not read it can delay others which paste that text.
- A compositor which stops responding stops the client's loop until it recovers.
- Copying between Wayland and XWayland applications is the compositor's work and is
  not tested here.

## Session gate

`--logind-idle` / `logind_idle` works as [on X11](OUTBOUND-PILOT.md): the clipboard is
touched only while login1 positively reports this Wayland session as active, local,
unlocked and awake. Everything else is Idle or Unknown and leaves it alone.
Check it with `our-clipboard doctor --session` before relying on it.

The gate can only see a lock which the desktop reports to login1 (`LockedHint`):

- **KDE Plasma:** its screen locker reports it.
- **GNOME:** its lock screen reports it, a moment after it has turned the extension off.
- **Sway:** `swaylock` does **not**, and neither does `swayidle`. The gate then stays
  Active behind the lock screen. Report it yourself around the locker, for example
  `busctl call org.freedesktop.login1 /org/freedesktop/login1/session/auto org.freedesktop.login1.Session SetLockedHint b true`
  before `swaylock` and `b false` once it exits successfully, or use an `idle_file` marker.
  Suspend and switching to another session are seen without this.

A session started from a text console can have the type `tty` and then stays Idle;
`loginctl show-session` shows the type.

These statements about Plasma and Sway come from their source code. CI uses a private
synthetic login1 service with the real compositors, not a real lock screen. On GNOME it
uses the Shell's own lock screen, but a synthetic login1 and GDM, and unlocks without a
password.

## Validation scope

CI runs disposable compositor fixtures and checks which protocol each one uses:

| Compositor | From | Offers | Used |
| --- | --- | --- | --- |
| Sway 1.9 / wlroots 0.17 | Ubuntu 24.04 | wlr | `wlr-data-control-unstable-v1` |
| Sway 1.11 / wlroots 0.19 | Ubuntu 26.04 | ext and wlr | `ext-data-control-v1` |
| KWin 6.3 | Debian 13 (trixie) | wlr | `wlr-data-control-unstable-v1` |
| KWin 6.6 | Ubuntu 26.04 | ext | `ext-data-control-v1` |
| GNOME Shell 46 | Ubuntu 24.04 | none | the extension |
| GNOME Shell 50 | Ubuntu 26.04 | none | the extension |

Each exchanges text with an independent Xvfb clipboard through a private WSS relay. KWin uses
a virtual output and its own D-Bus session; this is not a Plasma lock-screen test.
It exercises both directions, multiline Unicode, same-text new copies, startup
isolation, origin-marker echo suppression, Idle/Pause, signed application ACKs,
original-TTL expiry and reconnect. A second pair of processes reloads OS-store
identity and saved peer approval from a private Secret Service using launch files.
A reachable X11 server remains in the Wayland client's environment; syscall traces
assert that client never connects to X11 or listens. Missing Wayland access is
also checked with reachable X11 to prove there is no fallback.

For GNOME a second fixture connects two clients, each in a headless GNOME session of its own.
It adds the refusal without the extension, the lock screen on either side, the extension
turned off and on during the session, a program which ends after it copied, and the end of
the Shell.

Not verified: a real login session of GNOME (with GDM, its password prompt, other extensions
and real programs which copy), Zorin OS, suspend and resume on any desktop, physical
Wayland↔macOS runs, system lock certification and background operation. Other data-control
compositors may work but are not certified here. A compositor can deny or revoke
access; do not treat a successful preflight as clipboard readiness.
