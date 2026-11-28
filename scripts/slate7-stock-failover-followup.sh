#!/bin/sh
# Use the existing capture and probe runner with a longer stock fallback window.
set -eu

script_dir=$(cd "$(dirname "$0")" && pwd)
exec python3 "$script_dir/slate7-leak-test.py" "$@" \
    --stock-outage failover --outage-seconds 180
