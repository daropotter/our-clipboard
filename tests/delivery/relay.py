#!/usr/bin/env python3
"""The relay container of the delivery fixture: the real relay behind a proxy which can cut one pair.

All members of a group use one relay address and each pair meets in its own room, so a network
rule cannot separate one pair. The proxy ends the outer TLS with the fixture's certificate, as the
relay itself would, reads only the room of the relay join, and then copies bytes. It sees no more
than the relay: the inner TLS between two members passes through it.

Rooms are not told to it. It remembers which containers joined a room; a cut of x and y applies to
every room which both of them have joined. Such a join is not passed on to the relay, so the relay
keeps no waiting entry which would be in the way after the restore.

Driven by fixture.py: one JSON request per line on stdin, one JSON answer per line on stdout.
"""
import asyncio
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile

LISTEN, UPSTREAM = 8443, 9443
# Masked binary WebSocket frame of 38 bytes: "OCRJ", version, 32 bytes of room, side.
JOIN_FRAME, JOIN_LENGTH = 2 + 4 + 38, 38

rooms = {}  # room -> addresses which have ever joined it
live = {}  # connection -> (room, address)
cuts = set()  # frozenset of two addresses
refused = {}  # address -> joins which were not passed on


def severed(room):
    return any(cut <= rooms[room] for cut in cuts)


def join_room(frame):
    assert frame[0] == 0x82 and frame[1] == 0x80 | JOIN_LENGTH, "not a relay join"
    mask, payload = frame[2:6], frame[6:]
    join = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
    assert join[:5] == b"OCRJ\x01", "not a relay join"
    return join[5:37]


async def pump(reader, writer):
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()


async def serve(upstream_tls, reader, writer):
    address = writer.get_extra_info("peername")[0]
    connection = None
    writers = [writer]
    try:
        request = await reader.readuntil(b"\r\n\r\n")
        up_reader, up_writer = await asyncio.open_connection("127.0.0.1", UPSTREAM, ssl=upstream_tls,
                                                             server_hostname="localhost")
        writers.append(up_writer)
        up_writer.write(request)
        down = asyncio.create_task(pump(up_reader, writer))
        # The client sends its join only after the relay has answered the upgrade.
        frame = await reader.readexactly(JOIN_FRAME)
        room = join_room(frame)
        rooms.setdefault(room, set()).add(address)
        if severed(room):
            refused[address] = refused.get(address, 0) + 1
            down.cancel()
            return
        connection = object()
        live[connection] = (room, writers)
        up_writer.write(frame)
        up = asyncio.create_task(pump(reader, up_writer))
        await asyncio.wait({up, down}, return_when=asyncio.FIRST_COMPLETED)
        up.cancel()
        down.cancel()
        await asyncio.gather(up, down, return_exceptions=True)
    except (OSError, asyncio.IncompleteReadError, AssertionError):
        pass  # A preflight or an ended connection; neither carries a join.
    finally:
        live.pop(connection, None)
        for end in writers:
            end.transport.abort()


def handle(request):
    operation = request["do"]
    if operation == "stats":
        return {"refused": {name: refused.get(socket.gethostbyname(name), 0) for name in request["names"]}}
    pair = frozenset(socket.gethostbyname(name) for name in request["pair"])
    assert len(pair) == 2, "a cut needs two nodes"
    if operation == "restore":
        cuts.discard(pair)
        return {}
    assert operation == "cut", "unknown request"
    cuts.add(pair)
    closed = 0
    for room, writers in list(live.values()):
        if severed(room):
            closed += 1
            for end in writers:
                end.transport.abort()
    return {"closed": closed}


async def main(directory):
    cert, key = directory / "relay.pem", directory / "relay.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1",
                    "-keyout", str(key), "-out", str(cert), "-subj", "/CN=relay",
                    "-addext", "subjectAltName=DNS:relay,DNS:localhost",
                    "-addext", "basicConstraints=critical,CA:FALSE",
                    "-addext", "keyUsage=critical,digitalSignature", "-addext", "extendedKeyUsage=serverAuth"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    key.chmod(0o600)
    relay = subprocess.Popen(["/pilot", "relay", "--listen", f"127.0.0.1:{UPSTREAM}", "--tls-cert", str(cert),
                              "--tls-key", str(key)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
    try:
        for _ in range(200):
            assert relay.poll() is None, "relay exited"
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", UPSTREAM)) == 0:
                    break
            await asyncio.sleep(0.05)
        else:
            raise AssertionError("relay is not listening")
        outer = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        outer.load_cert_chain(cert, key)
        upstream_tls = ssl.create_default_context(cafile=str(cert))
        server = await asyncio.start_server(lambda r, w: serve(upstream_tls, r, w), "0.0.0.0", LISTEN, ssl=outer)
        loop = asyncio.get_running_loop()
        async with server:
            print(json.dumps({"ca": cert.read_text()}), flush=True)
            while line := await loop.run_in_executor(None, sys.stdin.readline):
                try:
                    answer = handle(json.loads(line))
                except (AssertionError, OSError, KeyError) as error:
                    answer = {"error": f"{type(error).__name__}: {error}"}
                print(json.dumps(answer), flush=True)
    finally:
        relay.kill()
        relay.wait()


with tempfile.TemporaryDirectory() as directory:
    asyncio.run(main(Path(directory)))
