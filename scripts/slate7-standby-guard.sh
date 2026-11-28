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
    printf '%s' "$response" | jq -ecS '
        .result | select(.tunnels and .default_tunnels) |
        {tunnels: [.tunnels[] | {tunnel_id, enabled, killswitch, from, to,
            via: (.via | {type, configs})}], default_tunnels: [.default_tunnels[] |
            {enabled, via: .via.via}]}'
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
    # Restore only fields this lab can write on the two owned rules.
    for payload in restore-*.json; do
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
            heartbeat) flock -w 28 9 ;;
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
