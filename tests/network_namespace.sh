#!/bin/sh
set -eu
if [ "${1:-}" != "--isolated" ]; then
    exec unshare --user --map-root-user --net --mount --propagation private sh "$0" --isolated \
        "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/mnt)" "$@"
fi
test "$(readlink /proc/self/ns/net)" != "$2"
test "$(readlink /proc/self/ns/mnt)" != "$3"
shift 3
export STUDIO_NETWORK_TXN_TEST=1
mount -t tmpfs -o size=8m tmpfs /run
readlink /proc/self/ns/net >/run/ers-network-test-namespace
if test -f /usr/bin/journalctl; then
    mount --bind "$(dirname "$0")/guest_journal.sh" /usr/bin/journalctl
    export STUDIO_JOURNAL_FIXTURE=1
fi
ip link set lo up
exec "$@"
