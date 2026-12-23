# Windows pilot

The relay pilot starts on Windows in a limited, experimental form. It has not
run on desktop Windows, and no exchange between two real Windows clipboards has
been tested.

**The pilot does not detect screen lock or session changes on Windows.** It keeps
reading and replacing the clipboard of its session while the computer is locked.
Use it only while you watch it, and end it (`--pause-file`, or stop the process)
before leaving the computer. A console warning at start says the same.

## What works

`our-clipboard pilot --replace-clipboard --relay ...` with fresh unsigned public
offers, exactly as in [the outbound pilot](OUTBOUND-PILOT.md): `--room`, `--side`,
`--offer`, `--peer-offer`, and the fingerprint typed on both computers. Also
`--relay-ca`, `--reconnect`, `--status-json` (stdout carries status records
only), `--idle-file`, `--pause-file`, `--seconds` and `--ttl-ms`.

The clipboard adapter is used by the same session code as on the other systems.
A clipboard that another program holds open can still end the session.

## What is refused

| Request | Reason |
| --- | --- |
| `--identity-profile`, `--peer-name`, `--approved-pair` | The profile directory, peer approvals and admission counters rely on Unix owner and mode checks. No Windows ACL check exists yet. |
| `pilot --config` | A launch file always selects an identity profile, and its ownership is not verified on Windows. |
| `--ssh`, `--stdio` | SSH mode supports Linux and macOS only. |
| `client run` | Needs an identity profile and a saved approval. |
| `--logind-idle`, `--macos-session-idle` | Other systems' session gates. There is no Windows gate and no substitute. |

The commands that never start a pilot keep working: `pilot config-check`
validates a launch file's schema, `pilot pause` and `pilot controls` handle
markers, and `pilot preflight` reads the local identity and peer approval. A
passed preflight does not mean the Windows pilot can run that configuration, and
its output says so. The `relay` command does not check the permissions of its TLS
key on Windows: restrict access to that file yourself.

## What CI checks

The `test (windows-2025)` job runs `tests/pilot_relay.rs`: a relay process and two
pilot processes on loopback exchange offers, confirm fingerprints, connect,
calibrate both clocks, report status and exit. Both hold an Idle marker from the
start, so **neither opens a clipboard**. `tests/cli.rs` checks the refusals.

## Still open

| Step | Content |
| --- | --- |
| W3 | Two pilots with two real clipboards, in two window stations. |
| W4, W5 | Lock-state observer and an opt-in session gate. |
| W6 | Bounded retry when another program holds the clipboard. |
| W8 | ACL checks, then identity profiles, saved peers and launch files. |
| Physical testing | Lock, sleep, user switching, RDP and real applications on Windows 11 x64. |

## Hosted runner facts as of 2026-12-22, commit 656824a

These are observations of one GitHub-hosted `windows-2025` runner image. They
are **not** guarantees about later images or about desktop Windows. The probe is
`tests/windows_session.rs`; its current output is in the log of the
`native-clipboard (windows-2025)` job.

The test process and its session:

| Fact | Observed |
| --- | --- |
| Window station | interactive |
| Thread desktop, input desktop | `Default`, opened |
| Session ID | non-zero |
| `WTSClientProtocolType` | console |
| `WTSSessionInfoEx` query | succeeds, for the process's own session |
| Connect state, `SessionFlags` | active, unlocked |
| Two reads 100 ms apart | identical |

A second window station, created by the test:

- Creating the station and its desktop works, and a process can be started in it
  (`STARTUPINFOW.lpDesktop`). It is non-interactive.
- Each station has its own clipboard. Neither side read the other's synthetic
  text, and neither side's change listener reported the other's write.
- The project's clipboard adapter, change listener and session adapter (own-write
  suppression) work in the second station.
- A listener registered **before** the process switched to the new station and
  back did not report a later write in its own station. A listener registered
  after the switch did. A launcher should not switch the station of a process
  that already listens.

Not established: whether the runner session can be locked, what the flags report
while locked, and anything about unlock, sleep, user switching, RDP or desktop
Windows applications. Both stations belong to one session, so they are expected
to share its lock state.
