# Windows pilot

There is no Windows relay pilot yet. This page records what the CI runner
provides, for the work that will add one.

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
