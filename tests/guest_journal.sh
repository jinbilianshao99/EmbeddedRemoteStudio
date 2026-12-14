#!/bin/sh
# Mounted only inside the disposable mount namespace.
set -eu
test "$*" = "--no-pager --quiet -n 128 -f -o json --output-fields=MESSAGE,PRIORITY,SYSLOG_IDENTIFIER"
printf '%s\n' 'invalid' '{"MESSAGE":[97,98]}' '{"MESSAGE":"fixture hidden","PRIORITY":"7"}'
printf '%s\n' '{"MESSAGE":"fixture token=secret","PRIORITY":"2"}'
exec sleep 30
