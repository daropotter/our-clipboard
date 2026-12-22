# Pairing with a six-digit code (experimental)

`pair start` and `pair join` check that two computers belong together: that the
person who reads a code on one of them can type it on the other. Both computers
only connect out to your [relay](RELAY-HOSTING.md).

**This is the first half of pairing.** Success prints the fingerprint of the
confirmed device and stops. It saves no approval, creates or changes no group and
starts no synchronization. To synchronize today, use [local approvals](PEER-TRUST.md).
The protocol has not been reviewed by anyone outside the project.

## Use

Each computer needs an identity (`our-clipboard identity init`), the address of the
same relay, and its access token in `OUR_CLIPBOARD_RELAY_TOKEN`. Pairing does not
transfer these. Either computer can start.

```sh
# First computer: shows a connection number such as AB1D-0Z34
our-clipboard pair start --relay wss://HOST/our-clipboard/v1
# Second computer, within 110 seconds
our-clipboard pair join AB1D-0Z34 --relay wss://HOST/our-clipboard/v1
```

`--relay-ca FILE` adds a private relay CA, and `--profile PROFILE` selects another
identity profile.

1. Both computers show the fingerprint of the other one, not yet verified. Compare it
   with `our-clipboard identity show` if you can, and answer `yes` or `no`. A `no` ends the request.
2. The first computer shows a six-digit code. Type it on the second one. If another
   person sits there, tell them the code in person or by phone.
3. Both computers report the result.

Type `cancel` at any time. Ctrl+C also stops, but the other computer then only sees a
lost connection.

The **connection number** is public. It only lets the two computers find each other,
and gives no trust to whoever knows it. The **code** is the secret. It appears once, on
the terminal of the first computer; the commands refuse to run when their input or output is
not a terminal. The terminal itself may keep it in its scrollback, where it is
worthless after the session.

## Limits

| Step | Limit |
| --- | --- |
| Meeting through the relay | 110 s; then start again with a new number |
| Answer to the first message | 10 s |
| Both users accept the other device | 60 s |
| Code | 120 s from the moment it is shown, and 3 tries |
| Every other answer between the devices | 10 s |
| Whole connection after the meeting | 220 s |

- The third wrong code ends the session and the code.
- A session which ends without success after at least one wrong or unanswered try has
  failed, also when it was cancelled. The next one can start after 60 s.
- After three failed sessions with the same device, that device has to wait 60 minutes.
- Refusing, cancelling or losing the connection before any code was tried costs nothing.
- Success, or 24 hours without a failure, clears the count.

Both computers keep these counts on disk, so a restart does not reset them. An attempt
is stored before the computer reveals whether the code was right.

## What is checked

The computers exchange no code. They run CPace, a password-authenticated key exchange,
inside a TLS 1.3 connection between their device keys. Each proves to the other that it
used the same code **and** saw the same device keys in the same roles, protocol
version, request and TLS connection. Someone between the computers, including the relay, has
different values on each side, so passing on the right code does not help them. They can guess at most
three codes per session against each computer, and can always block or delay pairing.

If you read both the number and the code to an attacker, the attacker can take part as
the other device. Compare the fingerprints to exclude this.
