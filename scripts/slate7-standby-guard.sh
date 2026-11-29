#!/bin/sh
# Runs on the Slate. Serialize test writes and restore the snapshot on lease expiry.
set -eu
cd "${0%/*}"
run_dir=$(pwd)
claim=/tmp/slate7-standby-active

uptime_seconds() {
    read -r seconds rest < /proc/uptime
    printf '%s\n' "${seconds%.*}"
}

rpc() {
    curl -q -fsS --noproxy '*' --max-time 5 -H 'glinet: 1' \
        -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1/rpc
}

read_rules() {
    response=$(printf '%s' '{"jsonrpc":"2.0","id":1,"method":"call","params":["","vpn-client","get_tunnel",{}]}' | rpc) || return 1
    printf '%s' "$response" | jq -ecS --argjson fixed_id "${1-null}" '
        .result | select(.tunnels and .default_tunnels) |
        {tunnels: [.tunnels[] | {tunnel_id, enabled, killswitch, from, to,
            via: (.via | {type, configs})}], default_tunnels: [.default_tunnels[] |
            {enabled, via: .via.via}]} as $policy |
        if $fixed_id == null then $policy else
            {policy: $policy, interface: ([.tunnels[] |
                select(.tunnel_id == $fixed_id and .enabled == true) | .via.via] |
                select(length == 1) | .[0])}
        end'
}

owns_claim() {
    [ -r "$claim/owner" ] && [ "$(cat "$claim/owner")" = "$run_dir" ]
}

release_claim() {
    if owns_claim; then
        rm "$claim/owner"
        rmdir "$claim"
    fi
}

active() {
    owns_claim && [ -f ready ] && kill -0 "$(cat watch.pid)" 2>/dev/null &&
        [ ! -f rollback ] && [ ! -f restored ] &&
        [ "$1" -lt "$(cat deadline)" ] && [ "$1" -lt "$(cat lease)" ]
}

renew_lease() {
    printf '%s\n' "$(($1 + 35))" > lease.new
    mv lease.new lease
}

restore_fixed() (
    expected=$1
    if [ -e /var/lock/wg-selector-fixed.pending ] && [ -x ./wg-selector ]; then
        timeout -s KILL 12 ./wg-selector vpn-fixed --reconcile --json || :
    fi
    exec 8>>/var/lock/wg-selector.lock
    flock -w 5 8 || exit 1
    if [ -e /var/lock/wg-selector-fixed.pending ]; then
        printf '%s\n' 'Stock switch is still uncertain. Retaining the rollback snapshot and refusing another write.' >&2
        exit 1
    fi
    current=$(read_rules) || exit 1
    id=$(jq -er '.tunnel' fixed.json) || exit 1
    peer=$(jq -er '.peer' fixed.json) || exit 1
    alternate=$(jq -er '.alternate' fixed.json) || exit 1
    group=$(jq -er '.group' fixed.json) || exit 1
    # shellcheck disable=SC2016 # $id is a jq argument.
    layout='.tunnels |= map(if .tunnel_id == $id then del(.via.configs[0].id_list) else . end)'
    [ "$(printf '%s' "$current" | jq -ecS --argjson id "$id" "$layout")" = \
      "$(printf '%s' "$expected" | jq -ecS --argjson id "$id" "$layout")" ] || {
        printf '%s\n' 'Unrelated Dashboard policy changed during the fixed run; preserving the snapshot' >&2
        exit 1
    }
    if [ "$current" != "$expected" ] && [ ! -e fixed-restore-attempt ]; then
        printf '%s' "$current" | jq -e --argjson id "$id" --argjson a "$peer" --argjson b "$alternate" '
            .tunnels[] | select(.tunnel_id == $id) |
            .via.configs[0].id_list | . == [$a] or . == [$b]' >/dev/null || exit 1
        # Record intent once. The router can still apply a request after curl
        # times out, so subsequent watchdog attempts only check readback.
        : > fixed-restore-attempt
        rpc < restore-fixed.json >/dev/null || true
    fi
    order=$(jq -r --argjson id "$id" --arg group "$group" '
        .tunnels[] | select(.tunnel_id == $id) |
        .via.configs[0].id_list[] | $group + "_" + tostring' baseline.json) || exit 1
    key=$(uci -q get "wireguard.peer_$peer.public_key") || exit 1
    endpoint=$(uci -q get "wireguard.peer_$peer.end_point") || exit 1
    until_time=$(( $(uptime_seconds) + 24 ))
    while [ "$(uptime_seconds)" -lt "$until_time" ]; do
        snapshot=$(read_rules "$id") || snapshot=''
        policy=$(printf '%s' "$snapshot" | jq -ecS .policy) || policy=''
        device=$(printf '%s' "$snapshot" | jq -er .interface) || device=''
        case "$device" in
            wgclient*) case "${device#wgclient}" in *[!0-9]*) device='' ;; esac ;;
            *) device='' ;;
        esac
        if [ "$policy" = "$expected" ] && [ -n "$device" ] &&
           [ "$(cat "/etc/vpn_profiles.d/profile$id")" = "$order" ] &&
           [ "$(wg show "$device" endpoints 2>/dev/null)" = "$(printf '%s\t%s' "$key" "$endpoint")" ]; then
            exit 0
        fi
        sleep 1
    done
    exit 1
)

restore() {
    [ ! -f restored ] || return 0
    owns_claim || return 1
    : > rollback
    if [ -f last-write ]; then
        settle=$((12 - $(uptime_seconds) + $(cat last-write)))
        if [ "$settle" -gt 0 ]; then sleep "$settle"; fi
    fi
    if [ -f runtime-dirty ]; then
        sh ./standby-runtime.sh restore || return 1
    fi
    baseline=$(cat baseline.json)
    current=$(read_rules) || return 1
    if [ -f fixed.json ]; then
        restore_fixed "$baseline" || return 1
        current=$(read_rules) || return 1
    else
    # Restore only fields this lab can write on the two owned rules.
    for payload in restore-[0-9]*.json; do
        id=$(jq -er '.params[3].tunnel_id' "$payload") || return 1
        projection=".tunnels[] | select(.tunnel_id == \$id) | {enabled, from, via}"
        wanted=$(printf '%s' "$baseline" | jq -ecS --argjson id "$id" "$projection") || return 1
        actual=$(printf '%s' "$current" | jq -ecS --argjson id "$id" "$projection") || return 1
        if [ "$actual" != "$wanted" ]; then
            reply=$(rpc < "$payload") || return 1
            printf '%s' "$reply" | jq -e --argjson id "$id" '.result.tunnel_id == $id' >/dev/null || return 1
            # Allow the firmware's asynchronous VPN service restart to settle before another write.
            sleep 12
            current=$(read_rules) || return 1
        fi
    done
    fi
    [ "$current" = "$baseline" ] || return 1
    rm -f runtime-original.conf runtime-candidate.conf runtime-wg-error.log
    : > restored
    release_claim
    printf '%s\n' 'Original VPN rules and kill switches verified'
}

case "$1" in
    arm)
        command -v flock >/dev/null
        [ "$(read_rules)" = "$(cat baseline.json)" ] || { printf '%s\n' 'Dashboard changed before arming' >&2; exit 1; }
        mkdir "$claim" || { printf '%s\n' 'A standby lab already owns the Slate' >&2; exit 1; }
        printf '%s\n' "$run_dir" > "$claim/owner"
        now=$(uptime_seconds)
        printf '%s\n' "$((now + 360))" > deadline
        printf '%s\n' "$((now + 35))" > lease
        (trap '' HUP; exec sh ./guard.sh watch) </dev/null >watch.log 2>&1 &
        for _ in 1 2 3 4 5; do
            [ ! -f ready ] || { printf '%s\n' 'Router rollback armed'; exit 0; }
            sleep 1
        done
        release_claim
        exit 1
        ;;
    watch)
        printf '%s\n' "$$" > watch.pid
        : > ready
        while active "$(uptime_seconds)"; do sleep 2; done
        for attempt in 1 2 3; do
            printf 'Rollback attempt %s\n' "$attempt"
            if sh ./guard.sh restore; then exit 0; fi
            sleep 4
        done
        printf '%s\n' 'Rollback did not verify after three attempts' >&2
        : > rollback-failed
        exit 1
        ;;
    heartbeat|write|runtime|selector|restore)
        exec 9>rpc.lock
        # A heartbeat can arrive while the bounded selector command holds the lock.
        case "$1" in
            heartbeat) flock -w 45 9 ;;
            *) flock -w 12 9 ;;
        esac
        case "$1" in
            heartbeat)
                now=$(uptime_seconds)
                active "$now"
                renew_lease "$now"
                ;;
            write)
                now=$(uptime_seconds)
                active "$now"
                printf '%s\n' "$now" > last-write
                rpc
                ;;
            runtime)
                active "$(uptime_seconds)"
                shift
                sh ./standby-runtime.sh "$@"
                ;;
            selector)
                now=$(uptime_seconds)
                active "$now"
                shift
                case "$1" in
                    standby)
                        [ "$#" = 5 ] && [ "$2" = rotate ] && [ "$3" = --peer ] && [ "$5" = --json ] || exit 2
                        case "$4" in ''|*[!0-9]*) exit 2 ;; esac
                        # Arm recovery before invoking the build under test.
                        [ -s runtime-original.conf ] && [ -s runtime-device ] || exit 1
                        : > runtime-dirty
                        renew_lease "$now"
                        ;;
                    vpn-fixed)
                        [ "$#" = 5 ] && [ "$3" = --probe-ip ] && [ "$5" = --json ] || exit 2
                        case "$2" in ''|*[!0-9]*) exit 2 ;; esac
                        [ -s fixed.json ] && [ -s restore-fixed.json ] || exit 1
                        # This path can poll for 35 seconds while holding the
                        # guard lock. Reserve time for the command and cleanup.
                        printf '%s\n' "$now" > last-write
                        printf '%s\n' "$((now + 55))" > lease.new
                        mv lease.new lease
                        timeout -s KILL 42 ./wg-selector "$@"
                        exit "$?"
                        ;;
                    --version|status) ;;
                    *) exit 2 ;;
                esac
                timeout -s KILL 25 ./wg-selector "$@"
                ;;
            restore) restore ;;
        esac
        ;;
    *) exit 2 ;;
esac
