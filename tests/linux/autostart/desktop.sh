#!/bin/bash
# The part of a desktop session which matters here: a display inside a login session, whose environment
# the user manager gets before graphical-session.target starts, and which ends together with that target.
set -euo pipefail
Xvfb "$DISPLAY" -screen 0 1280x720x24 -nolisten tcp 2> /dev/null &
until [ -S "/tmp/.X11-unix/X${DISPLAY#:}" ]; do sleep 0.05; done
systemctl --user import-environment DISPLAY XDG_SESSION_TYPE
systemctl --user start test-desktop.target
trap 'systemctl --user stop test-desktop.target graphical-session.target; systemctl --user unset-environment DISPLAY XDG_SESSION_TYPE; kill %1; exit 0' TERM
wait %1
