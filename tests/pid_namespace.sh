#!/bin/sh
# Python becomes PID 1 and reaps only descendants inside the new namespace.
set -eu
exec unshare --user --map-root-user --pid --fork --mount-proc \
    env STUDIO_PID_FIXTURE=1 "$@"
