#!/bin/sh
# Run over SSH on a lab Slate. Observe loopback packets through a disposable timed set.
set -eu

case ${1:-} in
    '') reload=0 ;;
    --reload-firewall) reload=1 ;;
    *) printf 'Usage: sh -s -- [--reload-firewall]\n' >&2; exit 2 ;;
esac

id=$(cut -c 1-8 /proc/sys/kernel/random/uuid)
table=slate7_lease_$id
service=slate7_lease_$id
port=$((48000 + $$ % 10000))
hex_port=$(printf '%04X' "$port")
set -- /proc/net/tcp
if [ -r /proc/net/tcp6 ]; then set -- "$@" /proc/net/tcp6; fi
if awk -v port="$hex_port" '$2 ~ (":" port "$") { used=1 } END { exit !used }' "$@"; then
    printf 'Loopback test port %s is in use; retry to pick another port\n' "$port" >&2
    exit 1
fi

rules=$(cat <<EOF
table inet $table {
    set lease { type inet_service; flags timeout; }
    counter leased { }
    counter expired { }
    chain output {
        type filter hook output priority -10; policy accept;
        oifname "lo" ip daddr 127.0.0.1 tcp dport @lease counter name leased return
        oifname "lo" ip daddr 127.0.0.1 tcp dport $port counter name expired
    }
}
EOF
)
printf '%s\n' "$rules" | nft --check -f -

cleanup() {
    result=$?
    if [ "$registered" = 1 ]; then
        ubus call service delete "{\"name\":\"$service\"}" || result=1
    fi
    if nft list table inet "$table" >/dev/null 2>&1; then
        nft delete table inet "$table" || result=1
    fi
    exit "$result"
}
registered=0
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
printf '%s\n' "$rules" | nft -f -

if [ "$reload" = 1 ]; then
    /etc/init.d/firewall reload
    nft list table inet "$table" >/dev/null
    printf 'Disposable table survived firewall reload\n'
fi

pid() {
    ubus call service list "{\"name\":\"$service\"}" |
        jsonfilter -e "@['$service'].instances.test.pid"
}
packets() {
    nft -j list counter inet "$table" "$1" | jsonfilter -e '@.nftables[*].counter.packets'
}
probe() {
    curl -q -4 -s --noproxy '*' --max-time 0.25 -o /dev/null "http://127.0.0.1:$port/" || true
}
uptime_seconds() {
    cut -d ' ' -f 1 /proc/uptime
}

sleep_command=$(command -v sleep)
registered=1
ubus call service set "{\"name\":\"$service\",\"instances\":{\"test\":{\"command\":[\"$sleep_command\",\"20\"],\"respawn\":[\"3600\",\"1\",\"1\"]}}}"
old_pid=$(pid)
case "$old_pid" in ''|*[!0-9]*) printf 'Disposable procd instance has no PID\n' >&2; exit 1 ;; esac

start=$(uptime_seconds)
printf 'add element inet %s lease { %s timeout 5s }\n' "$table" "$port" | nft -f -
probe
initial=$(packets leased)
[ "$initial" -gt 0 ] || { printf 'Lease positive control saw no packets\n' >&2; exit 1; }
ubus call service signal "{\"name\":\"$service\",\"instance\":\"test\",\"signal\":9}"

first_expired=''
sample=0
while [ "$sample" -lt 32 ]; do
    probe
    leased=$(packets leased)
    expired=$(packets expired)
    now=$(uptime_seconds)
    if [ "$expired" -gt 0 ] && [ -z "$first_expired" ]; then
        first_expired=$now
        live_at_expiry=$leased
    fi
    sample=$((sample + 1))
    sleep 0.25
done

new_pid=$(pid)
case "$new_pid" in ''|*[!0-9]*) printf 'procd did not respawn the disposable instance\n' >&2; exit 1 ;; esac
[ "$new_pid" != "$old_pid" ] || { printf 'Disposable instance was not restarted\n' >&2; exit 1; }
[ -n "$first_expired" ] && [ "$leased" -eq "$live_at_expiry" ] && [ "$expired" -gt 1 ] || {
    printf 'Could not verify expiry with continuing loopback traffic\n' >&2; exit 1;
}
printf 'procd respawned PID %s as %s. Leased packets=%s, expired packets=%s\n' "$old_pid" "$new_pid" "$leased" "$expired"
awk -v start="$start" -v finish="$first_expired" 'BEGIN {
    elapsed=finish-start;
    printf "First expired packet observed %.2fs after arming a 5s lease\n", elapsed;
    exit !(elapsed >= 4.75 && elapsed <= 6.25);
}'
