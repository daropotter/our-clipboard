#!/bin/bash
# Unlock the disposable collection, and be ready only once the daemon answers.
set -euo pipefail
gnome-keyring-daemon --foreground --unlock --components=secrets < ~/keyring-password &
until gdbus call --session --dest org.freedesktop.secrets --object-path /org/freedesktop/secrets/aliases/default \
    --method org.freedesktop.DBus.Properties.Get org.freedesktop.Secret.Collection Locked 2>/dev/null | grep -q false; do
    kill -0 %1
    sleep 0.1
done
systemd-notify --ready
wait
