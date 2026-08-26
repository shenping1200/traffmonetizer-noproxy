#!/bin/sh
# TraffMonetizer back4app container boot script — NO PROXY edition.
#
# Order of operations:
#   1. Print runtime markers so they show up in Back4app's log stream.
#   2. Start the diagnostic HTTP server in the background (health probe +
#      /diag + /tcp-test + /socks-test + /cli-target endpoints).
#   3. exec the TraffMonetizer client as PID 1 so its lifecycle owns the
#      container -- cli exit => container restart.
#
# No gost, no /etc/hosts override, no TM_PROXY. cli uses Back4app's egress.

set -eu

echo "[TM_DIAG] === back4app-tm boot (no-proxy) ===" >&2

: "${TM_TOKEN:?TM_TOKEN must be set in the container environment}"

echo "[TM_DIAG] TM_TOKEN length=${#TM_TOKEN}" >&2

# diag HTTP server (unbuffered so [TM_DIAG_*] markers reach Back4app's
# log stream immediately).
echo "[TM_DIAG] starting diag_server (unbuffered)" >&2
python3 -u /diag_server.py 2>&1 | tee -a /tmp/diag.log &

# cli as PID 1
echo "[TM_DIAG] starting cli (PID 1)" >&2
exec /usr/local/bin/cli start accept --token "${TM_TOKEN}"
