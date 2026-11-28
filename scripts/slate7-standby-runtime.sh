#!/bin/sh
# Experimental per-interface standby swap. Secrets stay in the guard directory.
set -eu
umask 077

field() {
    uci -q get "wireguard.peer_$1.$2" || true
}

effective_field() {
    value=$(field "$1" "$2")
    if [ -n "$value" ]; then printf '%s' "$value"; else uci -q get "wireguard.group_$group.$2" || true; fi
}

case "$1" in
    prepare)
        shift
        device=$1
        primary=$2
        original=$3
        candidate=$4
        group=$5
        endpoint=$6
        case "$device" in wgclient[0-9]*) ;; *) exit 2 ;; esac
        case "${device#wgclient}" in *[!0-9]*) exit 2 ;; esac
        [ "$device" != "$primary" ] || exit 2
        [ "$(uci -q get "network.$device.config")" = "peer_$original" ] || exit 2
        [ "$(field "$original" group_id)" = "$group" ] || exit 2
        [ "$(field "$candidate" group_id)" = "$group" ] || exit 2
        for item in address_v4 address_v6 dns; do
            if [ "$(effective_field "$original" "$item")" != "$(effective_field "$candidate" "$item")" ]; then
                printf 'The standby profiles differ in %s\n' "$item" >&2
                exit 1
            fi
        done
        for item in allowed_ips route_allowed_ips nohostroute mtu fwmark type listen_port; do
            if [ "$(field "$original" "$item")" != "$(field "$candidate" "$item")" ]; then
                printf 'The standby profiles differ in %s\n' "$item" >&2
                exit 1
            fi
        done
        expected=$(field "$original" public_key)
        next=$(field "$candidate" public_key)
        [ -n "$expected" ] && [ -n "$next" ] && [ "$expected" != "$next" ] || exit 2
        [ "$(wg show "$device" peers)" = "$expected" ]
        private=$(effective_field "$candidate" private_key)
        [ -n "$private" ]
        candidate_identity=$(printf '%s\n' "$private" | wg pubkey)
        [ "$candidate_identity" != "$(wg show "$primary" public-key)" ] || {
            printf '%s\n' 'Candidate credentials match the active primary' >&2
            exit 1
        }
        wg showconf "$device" > runtime-original.conf
        allowed=$(awk -F ' = ' '$1 == "AllowedIPs" {print $2}' runtime-original.conf)
        [ -n "$allowed" ]
        {
            awk '/^\[Peer\]/{exit} !/^PrivateKey[[:space:]]*=/' runtime-original.conf
            printf 'PrivateKey = %s\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\n' \
                "$private" "$next" "$endpoint" "$allowed"
            preshared=$(field "$candidate" preshared_key)
            if [ -n "$preshared" ] && [ "$(field "$candidate" presharedkey_enable)" != 0 ]; then
                printf 'PresharedKey = %s\n' "$preshared"
            fi
            keepalive=$(field "$candidate" persistent_keepalive)
            printf 'PersistentKeepalive = %s\n' "${keepalive:-25}"
        } > runtime-candidate.conf
        printf '%s\n' "$device" > runtime-device
        printf '%s\n' "$expected" > runtime-original-peer
        printf '%s\n' "$next" > runtime-candidate-peer
        ;;
    switch)
        device=$(cat runtime-device)
        [ "$(wg show "$device" peers)" = "$(cat runtime-original-peer)" ]
        : > runtime-dirty
        wg syncconf "$device" runtime-candidate.conf 2>runtime-wg-error.log
        [ "$(wg show "$device" peers)" = "$(cat runtime-candidate-peer)" ]
        ;;
    restore)
        [ -f runtime-dirty ] || exit 0
        device=$(cat runtime-device)
        wg syncconf "$device" runtime-original.conf 2>runtime-wg-error.log
        [ "$(wg show "$device" peers)" = "$(cat runtime-original-peer)" ]
        rm runtime-dirty
        ;;
    confirm-restored)
        device=$(cat runtime-device)
        if [ "$(wg showconf "$device")" != "$(cat runtime-original.conf)" ]; then
            printf '%s\n' 'The original standby runtime configuration was not restored' >&2
            exit 1
        fi
        rm -f runtime-dirty
        ;;
    *) exit 2 ;;
esac
