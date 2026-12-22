#!/usr/bin/env python3
"""Print the path of one integration-test executable as reported by Cargo.

Usage: test-binary.py TEST_NAME [CARGO_ARGS...]

Cargo's artifact directory layout is not a stable interface, so the path is
taken from `cargo test --no-run --message-format=json` instead of searching
`target/`. Pass the same feature flags that built the other artifacts of the
job, otherwise Cargo rebuilds them with a different feature set.
"""

import json
import subprocess
import sys


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    name, extra = sys.argv[1], sys.argv[2:]
    command = [
        "cargo", "test", "--locked", "--no-run", "--test", name,
        "--message-format=json", *extra,
    ]
    result = subprocess.run(command, stdout=subprocess.PIPE, text=True)
    if result.returncode != 0:
        return result.returncode
    executables = set()
    for line in result.stdout.splitlines():
        if not line.startswith("{"):
            continue
        message = json.loads(line)
        if message.get("reason") != "compiler-artifact":
            continue
        target = message.get("target", {})
        if target.get("name") != name or target.get("kind") != ["test"]:
            continue
        if message.get("executable"):
            executables.add(message["executable"])
    if len(executables) != 1:
        print(
            f"expected exactly one executable for test {name!r}, "
            f"found {len(executables)}",
            file=sys.stderr,
        )
        return 1
    print(executables.pop())
    return 0


if __name__ == "__main__":
    sys.exit(main())
