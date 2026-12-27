# Supported versions and architectures

Status: reviewed 2026-12-26. This is the version matrix for releases, separate from
the experimental implementation status in the [README](../README.md) and the
platform guides. Update it at each release and when a vendor lifecycle changes.

The policy is the one in the working requirements: the minimum is a sensible
version still under the vendor's **full active support**, not security-only
updates or an extended-support programme. A CI runner image does not by itself
define a supported product version. Where a vendor does not clearly separate full
and security-only support, the interpretation is written down below instead of
being assumed silently.

## Matrix

| System | Version | Architecture | Clipboard path | Automated evidence | Status and gaps |
| --- | --- | --- | --- | --- | --- |
| Windows 11 Home/Pro | 25H2 | x64 | Win32 clipboard; session gate via Terminal Services | `test (windows-2025)`, `native-clipboard (windows-2025)`, `windows-two-pilots` | Hosted Server 2025 runner only; no desktop Windows 11 lock, sleep, RDP or physical applications yet |
| Windows 11 Home/Pro | 26H2 | x64 | same | same jobs | same gaps as 25H2 |
| Windows 11 Home/Pro | 26H1 | Arm64 (new devices only) | same | none for Arm64 | Microsoft ships 26H1 only on select new devices; it is not a broad x64 target. Arm64 support follows after physical tests (owner decision Q17) |
| macOS | 27 Golden Gate | arm64 (Apple silicon only) | NSPasteboard changeCount | local `cargo test` on macOS 27.3.1 arm64; CI `macos-15` runner for the repository | Native pasteboard, lock/sleep and permissions still need physical confirmation |
| macOS | 26 Tahoe | arm64; Intel pending | same | CI `macos-15` runner only | no Tahoe-specific or Intel run yet |
| macOS | 15 Sequoia | arm64; Intel pending | same | CI `macos-15` runner | in the last three major versions receiving Apple security releases as of this review; full-vs-security interpretation is noted below |
| Ubuntu LTS | 24.04 | x86_64 | X11, Wayland data-control, GNOME Shell 46 extension | Linux CI containers: `linux-clipboard` (Sway 1.9 wlr), `wayland-relay-pilot` (sway), `gnome-clipboard` (GNOME 46), `logind-idle`; KWin 6.3 wlr evidence is from Debian 13 (trixie) | X11 reference on Ubuntu 24.04; GNOME/Sway are headless containers, not a full desktop session |
| Ubuntu LTS | 26.04 | x86_64 | X11, Wayland data-control, GNOME Shell 50 extension | Linux CI containers: `linux-clipboard` and `wayland-relay-pilot` (Sway 1.11 / ext-data-control), `kwin-clipboard` (ext) and `wayland-relay-pilot` (kwin ext) (KWin 6.6 / ext), `gnome-clipboard` (GNOME 50), `logind-idle` | same limits; other distributions are not separately certified |
| Other X11 desktops | current desktops on the reference distributions | x86_64 | X11 backend (window-manager independent) | `linux-clipboard` on Xvfb; X11 pilot containers | GNOME/X11 reference; other window managers should work but are not tested individually |
| Other Wayland compositors | current | x86_64 | data-control if advertised (`ext` preferred, then `wlr`) | only Sway and KWin versions above | detection is implemented; no promise for other compositors |
| Other GNOME versions | not 46 or 50 | — | extension is not loaded | — | refused; the extension metadata lists `46` and `50` only |

## Interpretation and open points

- **Windows 26H1** is a scoped release for new devices with select new silicon
  (Arm64), not a broad feature update for existing x64 PCs; broad x64 support is
  25H2 and 26H2. This refines the wording of owner decision Q17, which named
  25H2, 26H1 and 26H2 together. Arm64 remains after physical tests.
- **macOS** has no published full-vs-security-only tier like enterprise Linux
  distributions. For this matrix, the last three major versions that still
  receive Apple security releases are treated as the supported range; macOS 14
  Sonoma is outside it. The current development machine is macOS 27 on arm64.
  Whether Intel Macs on macOS 26/15 are a supported architecture is left open
  until tested; CI uses the repository's `macos-15` runner.
- **Linux** support means the two Ubuntu LTS reference releases and the upstream
  desktop versions listed above. KWin 6.3 wlr evidence comes from the Debian 13
  (trixie) container, not Ubuntu 24.04; Ubuntu 24.04 uses Sway 1.9. Zorin OS,
  Hyprland, other distributions and Linux arm64 are not certified yet. Linux
  containers run headless compositors and are not a substitute for a physical
  desktop test.
- **Owned versions and lifecycle**: Ubuntu 24.04 standard support runs to May
  2029 and 26.04 to May 2031. Microsoft Lifecycle lists these Home/Pro end
  dates in Pacific Time: 25H2 at 06:59:59 PT on 13 October 2027, 26H2 at
  06:59:59 PT on 10 October 2028, and 26H1 at 06:59:59 PT on 15 March 2028.
  Apple's release dates are listed on its security releases page; the matrix is
  reviewed at each release.

## Sources read on 2026-12-26

- Microsoft Lifecycle, Windows 11 Home and Pro:
  <https://learn.microsoft.com/en-us/lifecycle/products/windows-11-home-and-pro>
- Microsoft Tech Community, "What to know about Windows 11, version 26H1"
  (scoped release for new devices): <https://techcommunity.microsoft.com/blog/windows-itpro-blog/what-to-know-about-windows-11-version-26h1/4491941>
- Apple security releases: <https://support.apple.com/en-us/100100>
- Apple, macOS 27 Golden Gate compatible computers:
  <https://support.apple.com/en-us/127255>
- Ubuntu release cycle: <https://ubuntu.com/about/release-cycle>
- Repository evidence: `docs/WAYLAND-PILOT.md`, `docs/WINDOWS-PILOT.md`,
  `gnome/our-clipboard@daropotter/metadata.json`, `.github/workflows/ci.yml`.
