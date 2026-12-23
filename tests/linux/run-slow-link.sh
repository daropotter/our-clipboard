#!/bin/bash
# Each argument is "DELAY_MS ready|refused|short-ttl"; see slow_link_scenario.py. NET_ADMIN applies only to
# the container's own network namespace, which has no other interface than its loopback.
set -euo pipefail
cd "$(dirname "$0")/../.."
image=our-clipboard-slow-link-tests
docker build -t "$image" -f tests/linux/Dockerfile.slow-link .
for link in "$@"; do
    read -r delay expected <<< "$link"
    docker run --rm --network none --cap-add NET_ADMIN \
        -v "$PWD/target/debug/our-clipboard:/pilot:ro" \
        -v "$PWD/target/debug/examples/synthetic-clipboard-sync:/helper:ro" \
        -v "$PWD/tests/linux/slow_link_scenario.py:/slow_link_scenario.py:ro" \
        "$image" python3 /slow_link_scenario.py /pilot /helper "$delay" "$expected"
done
