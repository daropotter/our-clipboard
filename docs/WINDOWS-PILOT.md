# Windows pilot

The relay pilot starts on Windows in a limited, experimental form. It has not
run on desktop Windows. Two pilots with real Windows clipboards have exchanged
text only on a hosted Windows Server runner, [in two window
stations](#two-pilots-with-two-clipboards), not between two computers.

**Without `--windows-session-idle` the pilot does not detect screen lock or
session changes on Windows.** It keeps reading and replacing the clipboard of its
session while the computer is locked. A console warning at start says so.

## Session gate

`--windows-session-idle` (launch file: `"windows_session_idle": true`) is opt-in,
like the gates of the other systems. It keeps the pilot Idle unless the
[observer](#lock-state-observer) reports `Active`; `Unknown` counts as Idle. While
Idle the clipboard is neither initialized nor read or written, incoming text is
buffered only until its original TTL ends, and a copy which was not sent yet is
dropped. The session and its connection stay. After `Active` returns, only text
copied from then on is sent. It prints `System session: ...` lines with the state
only.

The gate has not been seen reacting to a real lock. Use the pilot only while you
watch it, and end it (`--pause-file`, or stop the process) before leaving the
computer.

## Lock-state observer

`our-clipboard doctor --session` and `doctor --session --watch --duration SECONDS
[--json]` ([usage](OUTBOUND-PILOT.md#watching-session-state-across-lock-and-sleep))
report the state of the caller's own Windows session. The session gate uses the
same observer. It reads Terminal Services session information and never the
clipboard; it prints no user, domain, station or session identifiers.

| Observation | Result |
| --- | --- |
| A query fails or returns too little data | `Unknown` (`query_failed`) |
| Session 0, a session other than the process's own, two reads that differ, or a lock flag that is neither locked nor unlocked | `Unknown` (`unverified`) |
| A verified session other than the first one seen | `Unknown` (`binding_lost`) |
| Locked; any connect state but active (including disconnected); any protocol but console (including RDP) | `Idle` |
| Active, unlocked, console, in two samples at least 75 ms apart | `Active` |

A sample expires after 300 ms. After sleep or hibernation `Active` is withheld
for two seconds, in case Windows reports "unlocked" before it applies the lock;
both that assumption and the length are untested. The observer needs the Remote
Desktop Services service. Only the unlocked console case has been seen on a real
system (the hosted runner). Locked, unlock, sleep, user switching, RDP and every
behaviour of desktop Windows are untested.

## What works

[`client run`, `client relay` and `client consent`](CLIENT.md#windows) work too,
`client run` only with the session gate, or [without a clipboard](CLIENT.md#a-member-without-a-clipboard).
[`client status`, `pause`, `resume` and `stop`](CLIENT.md#status-and-control) reach the running
client through its local named pipe; other users are refused by its access list and process-token
checks.
`client autostart` starts it [at login](CLIENT.md#windows-1).

`our-clipboard pilot --replace-clipboard --relay ...` as in [the outbound
pilot](OUTBOUND-PILOT.md): fresh unsigned or device-signed offers, saved peers,
`--approved-pair` and `pilot --config` launch files. Also `--relay-ca`,
`--reconnect`, `--status-json` (stdout carries status records only),
`--windows-session-idle`, `--idle-file`, `--pause-file`, `--seconds` and `--ttl-ms`.

The clipboard adapter is used by the same session code as on the other systems.

## A clipboard held by another program

Windows lets one program at a time open the clipboard. While another one has it
open (`OpenClipboard` fails with `ERROR_ACCESS_DENIED`; no other error is treated
this way):

- A local copy is read on a later poll, as whatever the clipboard holds then.
- A received text is not written. The session tries again every 250 ms while the
  text is still within its TTL, and never writes over a local copy that it has
  noticed and not yet read.
- After five seconds of uninterrupted contention the session stops.

Each attempt waits only briefly, so pause and Idle are still handled. Any other
failure to read or write the clipboard or its origin marker stops the session.
The peer offer file is likewise waited for, at most five seconds, while another
program keeps it to itself (a sharing or lock violation).

## Private files

Where Unix uses modes 0600 and 0700, Windows uses an access control list. It
applies to the identity profile directory and everything in it (pins, peer
approvals, admission counters, membership, pairing limits, relay settings), to
launch files and to the TLS key of `relay`.

What the program creates is owned by the current user, inherits nothing and has
one entry: full access for that user. Before it uses a file it checks, on an open
handle, that the owner is the current user, that inheritance is disabled, that no
entry allows anybody else and that it is not a symlink, junction or other reparse
point. Anything else is refused and never repaired. The one exception is the
journal that SQLite creates beside a database: it inherits from its checked
directory, so it must only allow the current user, and Administrators may own it.

SYSTEM and Administrators get no entry. A user's own process does not need one,
and administrators of the computer can reach any file anyway by taking ownership
or through backup privileges, as root can on Unix. Like Unix modes, this protects
against other ordinary users, not against administrators, against other programs
of the same user, or against someone who holds the disk. The directories above the
profile are not checked, and file systems without access control lists are
refused.

A launch file or TLS key that you write yourself must be protected first:

```powershell
icacls FILE /setowner "$(whoami)"
icacls FILE /reset
icacls FILE /inheritance:r /grant:r "$(whoami):F"
```

`/reset` drops entries set on the file itself, which the last command would keep.
Run them again if an editor replaced the file.

A profile directory created by an earlier build only inherited its access and is
now refused. Remove it, run `identity init` again (the key stays in Credential
Manager, so the fingerprint does not change) and approve the peers again.

## Token file

`client relay set --token-file FILE` reads a file which you wrote with another
program, so its rule is wider than the one for [private files](#private-files).
The file is opened once and checked on that handle:

- It is a regular file: not a directory, a device, a pipe, or a symlink or other
  reparse point. Links in the directories above it are followed, as on Unix.
- Its owner is the current user or Administrators. Windows makes the group the
  owner of what an elevated program creates, and an owner can do nothing that
  administrators cannot do anyway.
- Only the current user, SYSTEM and Administrators have entries which allow
  anything, even if it is less than reading. Inherited entries count, entries which
  deny do not. An entry of an unknown or conditional kind is refused, and so is a
  file without an access list.

An ordinary file in your home directory normally passes; one in a shared
directory normally does not. The `icacls` commands above make any file of yours
pass. The token must be plain ASCII text, with at most one line end. Windows
PowerShell 5.1 writes UTF-16 with `>`, which is refused as an invalid token; use
`Set-Content -Encoding ascii`. Delete the file afterwards.

Without a file the token is typed without echo, which needs a real console:
Windows Terminal, PowerShell or `cmd`. Terminals which only imitate one, such as
the Git Bash window (mintty), are refused; there use a pipe, a token file or
`winpty`. The console gets its mode back when the entry ends or is cancelled, also
with Ctrl+C and Ctrl+Break. Only a program which is terminated by force, for
example in Task Manager, leaves echo off.

## What is refused

| Request | Reason |
| --- | --- |
| `--ssh`, `--stdio` | SSH mode supports Linux and macOS only. |
| `client run` without `--windows-session-idle` | A client which keeps running needs the [session gate](#session-gate). One with `--no-clipboard` has nothing to protect with it, and refuses it. |
| `--logind-idle`, `--macos-session-idle` | Other systems' session gates; use `--windows-session-idle`. |

## What CI checks

The `test (windows-2025)` job runs the access checks in temporary directories
(`src/private/windows_tests.rs`): what the program creates passes; inherited
access, any other principal, another owner, links and junctions are refused. The
[token file](#token-file) rule is checked in the same way, except that its refusal of
other owners is only tested on given data. The hidden prompt runs on a console
without a window which the test creates: an entry, a cancelled one and a
generated Ctrl+Break all leave the console mode as it was. The job also runs `tests/pilot_relay.rs`: a relay process and two pilot processes on
loopback exchange offers, confirm fingerprints, connect, calibrate both clocks,
report status and exit. The `native-identity (windows-2025)` job does the same
with two identity profiles in Credential Manager, saved peers and launch files.
All of these pilots hold an Idle marker from the start, so **none opens a
clipboard**. The `native-clipboard (windows-2025)` job runs a real pilot with
`--windows-session-idle` until it opens the runner clipboard, and a session loop
with the real gate and clipboard which exchanges text with a test clipboard in
both directions. Tests with injected observations check on every system that
`Idle` and `Unknown` never open the clipboard, and buffering, expiry and resume.
The same job has a helper really hold the runner clipboard open, for 0.5 s around
a local copy and a received write, and for longer than the limit. The
`native-identity (windows-2025)` job also runs two `client run` processes
with the gate and Idle markers, one of them with a saved relay and token, and
checks the refusal without the gate; and it saves, shows and forgets a relay with
a token file and with a pipe.
The hosted runner is always unlocked, so **no lock or unlock has been observed**.
`tests/cli.rs` checks the refusals and the session diagnostics. The same job runs the named-pipe
control endpoint tests in temporary private directories: status, commands, malformed and slow
callers, a pipe created by somebody else, and a busy or missing client. Other-user refusal and a
real desktop session are not tested by them.

### Two pilots with two clipboards

The `windows-two-pilots` job (`tests/windows_two_pilots.rs`) runs two pilot
processes and a relay process on loopback. Each pilot has a real clipboard of its
own: side a in the window station of the job, side b in a second one which the
test creates. Both use `--windows-session-idle` and device identities in
Credential Manager.

With fresh signed offers it checks that text already on the clipboards is not
sent, and one copy in each direction with its receipt. With `--approved-pair`
and `--reconnect` it checks an Idle start; copies in both directions and the same
text copied again; that nothing is read or written while Idle; a buffered text
which expires and one applied after resume; delivery and expiry across a relay
restart; a killed and restarted peer which gets no earlier text; and Pause, with
a buffered text and while the relay is away. Exact counts of selected, applied
and confirmed copies rule out echo and replay.

The session gate reports `Active` in the second window station as well: it reads
the Terminal Services session, which both stations share, and knows nothing about
the station or desktop of the process. Idle in this job therefore comes from
`--idle-file` markers. Nothing here involves Explorer or other applications.

The observer's policy tests run on every system. The `native-clipboard
(windows-2025)` job also checks that the native reader reports the runner session
as unlocked, on the console and `Active`.

The hosted runner is elevated. Behaviour under an ordinary account on desktop
Windows, with redirected or network profile directories, or with security software
that rewrites access lists, is untested.

## Still open

| Step | Content |
| --- | --- |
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
