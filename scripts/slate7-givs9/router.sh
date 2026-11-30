#!/bin/sh
# Runs on the Slate. The watchdog restores Repeater after preflight.
set -eu
cd "${0%/*}"
umask 077
claim=/tmp/slate7-givs9-mini-active
run_dir=$(pwd)

owns_claim() {
    [ -r "$claim/owner" ] && [ "$(cat "$claim/owner")" = "$run_dir" ]
}

release_claim() {
    owns_claim || return 1
    rm "$claim/owner"
    rmdir "$claim"
}

uptime_seconds() {
    read -r seconds rest </proc/uptime
    echo "${seconds%.*}"
}
vpn_state() {
    printf '%s' '{"jsonrpc":"2.0","id":1,"method":"call","params":["","vpn-client","get_tunnel",{}]}' |
        curl -q -fsS --noproxy '*' --max-time 5 -H 'glinet: 1' -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1/rpc |
        jq -ecS '.result | select(.tunnels and .default_tunnels) |
        {tunnels: [.tunnels[] | {tunnel_id,enabled,killswitch,from,to, configs: .via.configs}],
         defaults: [.default_tunnels[] | {enabled, via: .via.via}]}'
}
lan_ok() {
    [ "$(ubus -t 4 call network.interface.lan status | jsonfilter -e '@.up')" = true ] &&
    [ -n "$(lan_address)" ]
}
lan_address() {
    ip -4 -o addr show dev br-lan | awk '$3 == "inet" { split($4, address, "/"); print address[1]; exit }'
}
primary_gateway() {
    ip -4 route show table main default | awk '$2 == "via" && $4 == "dev" && $5 == "eth0" { print $3; exit }'
}
repeater_ok() {
    ubus -t 4 call network.interface.wwan status |
        jq -e '.up == true and .l3_device == "sta1"' >/dev/null &&
    ip -4 route show table main default | awk -v want="$(cat repeater-gateway)" '
        $2 == "via" && $3 == want && $4 == "dev" && $5 == "sta1" { found=1 }
        END { exit !found }'
}
restore() {
    [ ! -f dirty ] || {
        echo "$(date -Iseconds) Reconnecting saved Repeater"
        ubus -t 8 call repeater connect "$(cat reconnect.json)" >/dev/null || :
        for _ in $(seq 1 35); do
            if repeater_ok; then break; fi
            sleep 1
        done
        repeater_ok || return 1
        for config in network wireless repeater; do
            if ! cmp -s "original/$config" "/etc/config/$config"; then
                cp -p "original/$config" "/etc/config/.$config.givs9-restore" &&
                mv -f "/etc/config/.$config.givs9-restore" "/etc/config/$config" || return 1
            fi
            uci -q revert "$config" || :
        done
        for config in network wireless repeater; do
            cmp -s "original/$config" "/etc/config/$config" || return 1
        done
    }
    lan_ok && repeater_ok || return 1
    current=$(vpn_state) || return 1
    [ "$current" = "$(cat protections.json)" ] || return 1
    ip -4 route show table main default >restored-routes.txt
    if [ "$(primary_gateway)" = "$(cat original-gateway)" ]; then
        echo "Original Ethernet gateway restored" >>restored-routes.txt
    else
        echo "Replug the Slate WAN into its original upstream Ethernet port to restore the original wired route" >>restored-routes.txt
    fi
    echo "External connectivity unverified" >>restored-routes.txt
    : >restored
}
case "${1-}" in
    baseline)
        ip -4 route show table main default |
            awk '$2 == "via" && $4 == "dev" && $5 == "sta1" { print $3; exit }' >repeater-gateway
        primary_gateway >original-gateway
        [ -s repeater-gateway ] && [ -s original-gateway ]
        lan_ok && repeater_ok
        [ "$(uci -q get network.wan.proto)" = dhcp ]
        [ "$(uci -q get 'repeater.@main[0].disabled')" = 0 ]
        [ -z "$(uci changes)" ]
        mkdir -p original
        for config in network wireless repeater; do cp -p "/etc/config/$config" "original/$config"; done
        ubus -t 4 call repeater status |
            jq -ce '.config | select(.ssid and .key)' > reconnect.json
        protections=$(vpn_state)
        printf '%s\n' "$protections" > protections.json
        printf '%s\n' "$protections" | jq -e '.tunnels | length == 2 and all(.killswitch == true)' >/dev/null
        printf '%s\n' "$protections" | jq -e '.defaults == [{"enabled":false,"via":"novpn"}]' >/dev/null
        ip -4 route show table main default >original-routes.txt
        ;;
    arm|dry-run)
        [ ! -e /tmp/slate7-standby-active ]
        mkdir "$claim"
        [ ! -e dirty ] || { rmdir "$claim"; exit 1; }
        printf '%s\n' "$run_dir" >"$claim/owner"
        for flag in ready recover restored rollback-failed; do
            if [ -e "$flag" ]; then mv -f "$flag" "$flag.previous"; fi
        done
        if [ "$1" = dry-run ]; then seconds=10; else seconds=900; fi
        echo "$(( $(uptime_seconds) + seconds ))" >deadline
        (trap '' HUP; exec sh ./router.sh watch) </dev/null >watch.log 2>&1 &
        for _ in 1 2 3 4 5; do
            if [ -f ready ]; then cat ready; exit 0; fi
            sleep 1
        done
        release_claim
        exit 1
        ;;
    watch)
        owns_claim
        echo "Watchdog PID $$ ready until router uptime $(cat deadline)" >ready
        while [ ! -e recover ] && [ "$(uptime_seconds)" -lt "$(cat deadline)" ]; do sleep 1; done
        exec 9>router.lock
        flock -w 12 9
        for _ in 1 2 3; do
            if restore; then
                if [ -f dirty ]; then mv -f dirty dirty.previous; fi
                release_claim
                echo "Rollback verified on the Slate"
                exit 0
            fi
            sleep 4
        done
        : >rollback-failed
        exit 1
        ;;
    isolate)
        exec 9>router.lock
        flock -w 5 9
        owns_claim && [ -f ready ] && [ ! -e recover ] &&
        [ "$(uptime_seconds)" -lt "$(( $(cat deadline) - 60 ))" ]
        [ "$(vpn_state)" = "$(cat protections.json)" ]
        for config in network wireless repeater; do cmp -s "original/$config" "/etc/config/$config"; done
        [ -z "$(uci changes)" ]
        : >dirty
        ubus -t 8 call repeater disconnect >/dev/null
        ;;
    verify)
        gateway=$2
        defaults=$(ip -4 route show table main default)
        printf '%s\n' "$defaults"
        printf '%s\n' "$defaults" | awk -v gateway="$gateway" 'END { exit !(NR == 1 && $2 == "via" && $3 == gateway && $4 == "dev" && $5 == "eth0") }'
        [ -z "$(ip -6 route show table main default)" ]
        ! ip -4 route show table all default | grep -Eq '(^| )dev (sta1|wwan)( |$)'
        wwan=$(ubus -t 4 list network.interface.wwan)
        if [ -n "$wwan" ]; then
            [ "$(ubus -t 4 call network.interface.wwan status | jsonfilter -e '@.up')" = false ]
        fi
        [ "$(vpn_state)" = "$(cat protections.json)" ]
        lan_ok
        ping -I eth0 -c 3 -W 1 "$gateway"
        ip -4 neigh show to "$gateway" dev eth0
        ;;
    status)
        cat ready watch.log 2>/dev/null || :
        if [ -f restored-routes.txt ]; then cat restored-routes.txt; fi
        [ ! -f rollback-failed ]
        ;;
    recover) owns_claim && : >recover ;;
    gateway)
        current=$(primary_gateway)
        if [ -n "$current" ] && [ "$current" != "$(cat original-gateway)" ]; then
            printf '%s\n' "$current"
        fi
        ;;
    lan) lan_address ;;
    *) exit 2 ;;
esac
