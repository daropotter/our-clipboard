# GNOME Wayland adapter

GNOME Shell offers background programs no clipboard protocol. This extension exposes
clipboard operations to the client through a versioned local interface on the logged-in
user's session D-Bus. It opens no network port.
The ordinary native Wayland data-control backend remains the first choice; the
extension is used only when the compositor offers none and the extension's
Wayland socket matches the requested session. It is used by `doctor`, the probes, and the
[relay pilot and `client run`](../docs/WAYLAND-PILOT.md#gnome).

Supported are GNOME Shell 46 (Ubuntu 24.04) and 50 (Ubuntu 26.04), the versions with which CI
runs it. The Shell does not load it in any other version.

## Manual installation

Copy `our-clipboard@daropotter` into
`~/.local/share/gnome-shell/extensions/our-clipboard@daropotter`, log out and back
in, then enable **Our Clipboard Adapter** in Extensions or run:

```sh
gnome-extensions enable our-clipboard@daropotter
our-clipboard doctor --clipboard
```

Do the same after an update of the program which changes the extension. The client refuses one with
another version of the interface.

Installation and enabling are explicit. The application does not install or enable
extensions automatically. Disable it with:

```sh
gnome-extensions disable our-clipboard@daropotter
```

Enabling the adapter allows applications with access to that user's session bus
to read/write the clipboard through this interface. Local origin markers prevent
loops; they are not authentication or group-membership proofs. Sandboxing,
permissions UI, packaging and a final local-access policy need review before a
production release.

## Behavior and coverage

- Text/size validation applies on both sides. Text and markers are not logged.
- GNOME's selection owner-change signal maintains a revision counter; clients
  sample only this metadata, not clipboard text.
- Applied text is associated with its native selection-source object. A normal
  copy with a new owner clears the marker even if its text is identical.
- When a program which copied ends, Mutter takes over its text as a new owner. The
  extension does not count that as a copy, because an old text would get a new age.
- Applied text replaces only the copy which the client has seen. If there is a newer one,
  nothing is written, and the client reads that first.
- GNOME disables the extension while the screen is locked, because its metadata does not ask
  for the `unlock-dialog` mode. The interface then does not exist.
- A new extension generation invalidates existing client adapters. A pilot or client is
  Idle until the extension answers again and then takes what the clipboard holds as its new baseline.
- D-Bus method calls have a two-second client timeout. The extension reads at most
  one byte over the 10,000,000-byte limit into GNOME Shell and answers after 1.5
  seconds if the clipboard owner stalls. After changing the extension, log out and
  back in: an older copy still reads the complete selection first.

CI runs the actual extension in headless GNOME Shell 46 and 50, with a virtual monitor,
software rendering, no XWayland, private buses and no host clipboard/network access. The
private "system" bus is a test stand-in. The relay fixtures also use GNOME's own lock screen,
but login1 and GDM are synthetic and it is unlocked without a password. This is not a full
login session and does not verify suspend, desktop integration, other extensions or Zorin OS.
Those require additional environments before release.
