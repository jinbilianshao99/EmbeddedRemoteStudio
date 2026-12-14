#!/bin/sh
# Only for the disposable power_loss.py guest.
set -eu
test -f /state/fixture-mtu
read -r original </state/fixture-mtu
case "$1" in
snapshot)
    printf '{"ok":true,"snapshot":{"saved_mtu":%s}}\n' "$original"
    exit 0 ;;
apply) key=new_mtu ;;
restore) key=saved_mtu ;;
*) exit 1 ;;
esac
value=$(/bin/busybox sed -n 's/.*"'"$key"'":\([0-9]*\).*/\1/p')
case "$value" in 65536|1700) ;; *) exit 1 ;; esac
echo "$value" >/state/fixture-mtu.next
/bin/busybox mv /state/fixture-mtu.next /state/fixture-mtu
/bin/busybox sync
/bin/busybox ip link set lo mtu "$value"
read -r actual </sys/class/net/lo/mtu
test "$value" = "$actual"
echo '{"ok":true,"verified":true}'
