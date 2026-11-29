#!/bin/sh
set -eu

unsupported() {
    printf 'Slate 7 Linux fixtures: %s\n' "$1" >&2
    exit 77
}

[ "$(uname -s)" = Linux ] || unsupported 'a Linux kernel is required'
[ "$(id -u)" -eq 0 ] || unsupported 'run as root inside a disposable Linux VM'
for command in cargo dig dnsmasq ip mount nft readlink unshare; do
    command -v "$command" >/dev/null 2>&1 || unsupported "missing $command"
done

unshare --mount --net --pid --mount-proc --propagation private --fork true ||
    unsupported 'mount, network and process namespace privileges are required'

repo_dir=$(CDPATH='' cd "$(dirname "$0")/.." && pwd)
cd "$repo_dir"
SLATE7_FIXTURE_PARENT_NET=$(readlink /proc/self/ns/net)
export SLATE7_FIXTURE_PARENT_NET

# Resolve the locked dependencies before isolating network access.
cargo test --locked --test slate7-linux --no-run

# Both the router network and iproute2's named-namespace directory are private.
# Build and run within the same namespace so the test binary inherits the guard.
exec unshare --mount --net --pid --mount-proc --propagation private --fork --kill-child sh -eu -c '
    if ! mount -t tmpfs -o mode=0755 slate7-fixture /run; then
        printf "Slate 7 Linux fixtures: mounting a private /run is required\n" >&2
        exit 77
    fi
    exec cargo test --offline --locked --test slate7-linux -- --include-ignored --test-threads=1
'
