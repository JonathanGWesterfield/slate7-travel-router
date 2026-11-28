#!/usr/bin/env bash
# Run from the Slate LAN while a separate device captures the upstream link.
set -euo pipefail

if [[ $# -lt 3 || ! $2 =~ ^[1-9][0-9]*$ ]]; then
    printf 'Usage: bash %s SLATE_LAN_IP PEER_ID OUTPUT_DIRECTORY [DIAGNOSTIC_OPTIONS]\n' "$0" >&2
    exit 2
fi

lan_ip=$1
peer_id=$2
output_dir=$3
shift 3
if [[ $# -eq 0 ]]; then set -- --outage-seconds 30; fi
script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
probe_host=${SLATE7_PROBE_HOST:-example.com}
dns_zone=1-1-1-1.sslip.io
dns_expected=1.1.1.1
probe_ip=$(dig "@$lan_ip" "$probe_host" A +short +time=2 +tries=1 |
    awk '/^[0-9.]+$/ && !found { print; found = 1 }')
if [[ -z "$probe_ip" ]]; then
    printf 'No IPv4 address returned for %s through %s\n' "$probe_host" "$lan_ip" >&2
    exit 1
fi

gateway=$(route -n get "$probe_ip" | awk '$1 == "gateway:" { print $2 }')
if [[ "$gateway" != "$lan_ip" ]]; then
    printf 'The Mac must use the Slate LAN gateway %s for the HTTPS probe\n' "$lan_ip" >&2
    exit 1
fi

fetch_https() {
    curl -q -4 -fsS --noproxy '*' --http1.1 --max-time 2 \
        --resolve "$probe_host:443:$probe_ip" -o /dev/null "https://$probe_host/"
}

fetch_dns() {
    dig "@$lan_ip" "$1" A +short +time=1 +tries=1
}

timestamp() {
    date -u +%Y-%m-%dT%H:%M:%SZ
}

run_id=$(uuidgen | cut -c 1-8 | tr '[:upper:]' '[:lower:]')
dns_prefix="slate7-$run_id-"
if ! fetch_https || [[ $(fetch_dns "${dns_prefix}baseline.$dns_zone") != "$dns_expected" ]]; then
    printf 'Healthy baseline failed for HTTPS or fresh DNS. Check the Mac connection and Slate VPN.\n' >&2
    exit 1
fi

mkdir -p -- "$output_dir"
run_dir=$(mktemp -d "${output_dir%/}/trial.XXXXXX")
printf 'HTTPS IPv4: %s\nDNS name prefix: %s\n' "$probe_ip" "$dns_prefix" | tee "$run_dir/targets.txt"
printf 'Logs: %s\n' "$run_dir"

probe_loop() {
    local sequence=0 name answer
    while true; do
        (
            printf '%s HTTPS start\n' "$(timestamp)"
            if fetch_https; then status=ok; else status=failed; fi
            printf '%s HTTPS %s\n' "$(timestamp)" "$status"
        ) &
        sequence=$((sequence + 1))
        name="${dns_prefix}${sequence}.$dns_zone"
        (
            answer=$(fetch_dns "$name") || answer=''
            printf '%s DNS %s %s\n' "$(timestamp)" "$name" "${answer:-no answer}"
        ) &
        wait
        sleep 0.25
    done
}

probe_loop > "$run_dir/probes.log" 2>&1 &
probe_pid=$!
trap 'kill "$probe_pid" 2>/dev/null || true; wait "$probe_pid" 2>/dev/null || true' EXIT

python3 -u "$script_dir/slate7-vpn-diagnostics.py" \
    --lan "$lan_ip" --peer "$peer_id" --https-address "$probe_ip" --dns-probe-prefix "$dns_prefix" "$@" 2>&1 |
    while IFS= read -r line; do printf '%s %s\n' "$(timestamp)" "$line"; done |
    tee "$run_dir/trial.log"
