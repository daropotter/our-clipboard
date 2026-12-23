#!/bin/bash
set -euo pipefail
binary=$1
env -u WAYLAND_DISPLAY -u XDG_SESSION_TYPE xvfb-run -a "$binary" --ignored --test-threads=1
export XDG_RUNTIME_DIR="$(mktemp -d)"
export WLR_BACKENDS=headless WLR_LIBINPUT_NO_DEVICES=1 WLR_RENDERER=pixman
unset DISPLAY
export XDG_SESSION_TYPE=wayland
sway --unsupported-gpu --config /dev/null >"$XDG_RUNTIME_DIR/sway.log" 2>&1 &
compositor_pid=$!
trap 'kill "$compositor_pid" 2>/dev/null || true' EXIT
socket=''
for attempt in {1..50}; do
    socket=$(find "$XDG_RUNTIME_DIR" -maxdepth 1 -name 'wayland-*' -type s -print -quit)
    if [ -n "$socket" ]; then break; fi
    sleep 0.1
done
if [ -z "$socket" ]; then cat "$XDG_RUNTIME_DIR/sway.log"; exit 1; fi
export WAYLAND_DISPLAY="$(basename "$socket")"
cli=$OUR_CLIPBOARD_TEST_CLI
probe=$("$cli" watch-probe --observe-clipboard 1)
if ! grep -q "^Watching: Wayland $OUR_CLIPBOARD_TEST_PROTOCOL\." <<<"$probe"; then
    echo "Expected $OUR_CLIPBOARD_TEST_PROTOCOL: $probe"
    exit 1
fi
echo "Protocol: $OUR_CLIPBOARD_TEST_PROTOCOL"
"$binary" --ignored --test-threads=1
# A second seat has a clipboard of its own. Appearing while a session runs or being
# there from the start, it must end clipboard access rather than mix the two.
seats="$XDG_RUNTIME_DIR/seats.log"
"$cli" watch-probe --observe-clipboard 20 >"$seats" 2>&1 &
observer=$!
for attempt in {1..50}; do
    if grep -q '^Watching: ' "$seats"; then break; fi
    sleep 0.1
done
SWAYSOCK=$(find "$XDG_RUNTIME_DIR" -maxdepth 1 -name 'sway-ipc.*' -type s -print -quit) \
    swaymsg 'seat second fallback false' >/dev/null
for run in running new; do
    result=0
    if [ "$run" = running ]; then
        wait "$observer" || result=$?
    else
        "$cli" watch-probe --observe-clipboard 1 >"$seats" 2>&1 || result=$?
    fi
    if [ "$result" -eq 0 ] || ! grep -q 'Several Wayland seats' "$seats"; then
        echo "A second seat was accepted ($run observer)"
        exit 1
    fi
done
echo "Second seat refused"
