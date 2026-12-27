#!/bin/bash
# `client autostart` under a real systemd user manager. The container has no network. It may mount, because
# systemd needs its own control groups, but it gets nothing of the host except the two binaries.
set -euo pipefail
cd "$(dirname "$0")/../.."
image=our-clipboard-autostart-tests
binaries=${1:-$PWD/target/debug}
docker build -t "$image" -f tests/linux/Dockerfile.systemd .
container=$(docker run --detach --network none --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
    --security-opt seccomp=unconfined --cgroupns private --tmpfs /run --tmpfs /run/lock \
    -v "$binaries/our-clipboard:/pilot:ro" \
    -v "$binaries/examples/synthetic-clipboard-sync:/helper:ro" \
    -v "$PWD/tests/linux/autostart_scenario.py:/autostart_scenario.py:ro" \
    "$image")
trap 'docker rm --force --volumes "$container" > /dev/null' EXIT
docker exec "$container" python3 /autostart_scenario.py /pilot /helper
