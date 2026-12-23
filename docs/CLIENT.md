# Foreground client

`client run` keeps one approved pair connected until you interrupt it. It uses
the same session, age, quiet-period, Idle/Pause and receipt rules as the relay
pilot, with [approved-pair](OUTBOUND-PILOT.md#approved-pair-sessions-without-offers)
authentication: no offers, room, side or duration. It only connects out and
never listens. It is experimental, needs Linux (X11, or native Wayland by
opt-in) or macOS, and is refused on Windows.

## Prepare

On both computers, once:

1. `our-clipboard identity init --profile workstation`
2. Approve the other computer's key, as described in
   [local peer approvals](PEER-TRUST.md).

## Run

Set `OUR_CLIPBOARD_RELAY_TOKEN` through your secret channel, or
[save the relay once](#saved-relay-and-consent). The token is never accepted as
an argument. Then use a [launch file](PILOT-CONFIG.md) with `"approved_pair": true`:

```json
{
  "version": 1,
  "relay": "wss://relay.example/our-clipboard/v1",
  "approved_pair": true,
  "identity_profile": "workstation",
  "peer_name": "mac",
  "max_drift_ppm": 1000,
  "clock_granularity_ms": 1,
  "pause_file": "pause"
}
```

```sh
our-clipboard client run --config client.json --replace-clipboard
```

`--replace-clipboard` is required on every start unless
[remembered](#saved-relay-and-consent). A launch file with `seconds`
is refused; `reconnect` is implied. The same settings can be typed instead:
`client run --replace-clipboard --relay URL --identity-profile PROFILE
--peer-name NAME --max-drift-ppm N --clock-granularity-ms N`, with the pilot's
optional `--ttl-ms`, `--relay-ca`, `--idle-file`, `--pause-file`,
`--logind-idle`, `--macos-session-idle`, `--experimental-wayland` and
`--status-json`. `pilot preflight`, `pilot pause` and `pilot controls` work with
the same launch file.

## Saved relay and consent

Two separate, explicit commands, per identity profile. Neither is ever done by
`client run`, and either can be used without the other.

```sh
our-clipboard client relay set --profile workstation \
  --relay wss://relay.example/our-clipboard/v1 [--relay-ca CA.pem]
our-clipboard client relay show --profile workstation
our-clipboard client relay forget --profile workstation

our-clipboard client consent grant --profile workstation
our-clipboard client consent show --profile workstation
our-clipboard client consent revoke --profile workstation
```

`relay set` asks for the token without echo. It also reads it from standard
input when that is not a terminal (a pipe or any redirected descriptor), or from
`--token-file FILE`, which must be yours and closed to group and others.
`consent grant` works only in a terminal and needs `yes` typed.

| What | Where | Removed by |
| --- | --- | --- |
| Relay token | System credential store (Secret Service or Keychain), service `org.daropotter.our-clipboard`, account `relay-token-v1:PROFILE` | `relay forget` |
| Relay address and CA path | `relay.json` in the profile directory, mode 0600 | `relay forget` |
| Clipboard consent | `clipboard-consent` in the profile directory, mode 0600, signed by the device key | `consent revoke` |

The profile directory is beside `device.pub`: under `OUR_CLIPBOARD_CONFIG_DIR`,
or the platform's configuration directory. With these saved, `client run` needs
no token variable and no `--replace-clipboard`; a launch file may leave out
`relay`, and typed settings may leave out `--relay`.

What you give wins: `--relay` or the file's `relay`, `--relay-ca`,
`--replace-clipboard` and `OUR_CLIPBOARD_RELAY_TOKEN` override what is saved.
The stored token is bound to the saved address and the device key and is not
sent to any other address. The saved CA applies to the saved address only.

Failures stop the command with exit code 2; nothing falls back to a file:

- The credential store is missing or locked, or the build lacks `os-keyring`.
  A desktop may first ask you to unlock it. `relay forget` then removes nothing.
- The stored token is for another address or identity, or is invalid: run
  `relay set` again.
- The consent record is altered or belongs to another profile or device key.
  Copying it elsewhere grants nothing.

A token which the relay refuses shows as `relay_access_denied` with the usual
slow retry and a hint to run `relay set` again. A running client keeps the token
and consent it started with: restart it after `relay set`, and stop it to apply
`revoke` or `forget`.

## While it runs

- Start the two computers in any order, any time apart. A waiting client stays
  in the relay room for 110 seconds per attempt.
- A lost transport continues the same session; copies keep their original TTL.
- A restarted peer is accepted as a new session. Nothing copied before that is
  sent to it.
- Creating the Pause marker ends the client (exit code 0). Ctrl+C or a signal
  also ends it, without a final status record.
- Every start is a new session with a new quiet period. Nothing buffered is
  restored.
- One client or named-peer pilot at a time can use a pair's
  [admission state](PEER-TRUST.md#admission-state-of-a-named-peer).

## Retries

| Cause | Status | First delay | Longest delay |
| --- | --- | --- | --- |
| Relay unreachable, connection lost, relay capacity | `backoff` | 250 ms | 15 s |
| Relay TLS or access credential refused | `relay_access_denied` | 30 s | 5 min |
| The other end does not authenticate as the approved peer, or sends invalid protocol data | `peer_rejected` | 30 s | 5 min |
| Nobody else arrived during one wait | `waiting_for_peer` | 250 ms | 250 ms |

Delays double after each failure, and up to a quarter is taken off at random.
A successful connection resets them. The constants are in
`src/client/backoff.rs`.

A clipboard, local state or protocol failure inside an established session
still ends the client with `failed` and exit code 2; nothing restarts it.

## Limits

- A wrong approval gives the two computers different rooms, so they never meet:
  both report `waiting_for_peer`. Compare the two fingerprints which each client
  prints at start.
- `peer_rejected` needs something to reach the pair's room. The side which is
  the TLS client may see only a closed connection and report `backoff`.
- A process stopped while waiting leaves its relay entry for up to two minutes.
  The next process is turned away until then, or until the peer has met and
  dropped that entry; both keep retrying.
- After sleep or a network change, a waiting attempt can take up to 110 seconds
  to notice that its connection is dead.
- A Pause marker is not noticed during a TCP connect (at most 5 seconds per
  relay address).
- There is no control socket and nothing starts at login.
- Saved consent and the stored token are protected only against other users:
  any program running as you can use an unlocked credential store.
- Saving the token in the macOS Keychain has been tested only with an in-memory
  store, not with a real Keychain.

CI runs `tests/identity/client_scenario.py` in a private container: a peer
arriving 30 s later, a client killed while waiting, relay restarts, a changed
access token, a restarted peer, a wrong approval, an unapproved key and a wrong
token, with no `listen` system call. It then saves relay settings and consent,
runs from them alone, and checks refusals after removal and with a missing or
locked credential service, and that no argument, environment, log or file holds
the token.
