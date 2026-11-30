#!/bin/sh
# Stage from this checkout. The staged copy runs from its private evidence directory.
set -eu
cd "${0%/*}"
umask 077
action=${1-}

ssh_to() {
    /usr/bin/perl -e 'alarm 30; exec @ARGV or die $!;' ssh -o BatchMode=yes -o ConnectTimeout=5 \
        -o ServerAliveInterval=3 -o ServerAliveCountMax=2 "$@"
}
slate() {
    ssh_to "$slate_host" "$@"
}
mini() {
    address=$1
    shift
    ssh_to -o "ProxyCommand=ssh -o BatchMode=yes -o ConnectTimeout=5 -W %h:%p $slate_host" \
        -o StrictHostKeyChecking=yes -o "HostKeyAlias=$mini_key" -o "HostName=$address" "$mini_host" "$@"
}
log() {
    printf '%s %s\n' "$(date -Iseconds)" "$*"
}
verdict() {
    printf '%s\n' "$*" >verdict.new
    mv verdict.new verdict.txt
    log "$*"
}

if [ "$action" = stage ]; then
    [ "$#" -eq 2 ] || { echo "Usage: sh $0 stage /absolute/new/run/directory" >&2; exit 2; }
    case "$2" in /*) run=$2 ;; *) echo "Use an absolute run directory" >&2; exit 2 ;; esac
    slate_host=${GIVS9_SLATE:-slate7}
    mini_host=${GIVS9_MINI:-CodexMacMini}
    for host in "$slate_host" "$mini_host"; do
        case "$host" in ''|[-]*|*[!a-zA-Z0-9_.-]*) echo "Use an SSH host alias" >&2; exit 2 ;; esac
    done
    mini_key=${GIVS9_MINI_HOST_KEY:-$(ssh -G "$mini_host" 2>/dev/null | awk '$1 == "hostname" { print $2 }')}
    [ -n "$mini_key" ]
    mkdir -m 700 "$run"
    cp controller.sh "$run/controller.sh"
    cp ../../docs/Slate7-GIVS9-Mac-Gateway.md "$run/OFFLINE.md"
    router_dir=$(slate 'umask 077; mktemp -d /tmp/slate7-givs9.XXXXXX')
    slate "cat >$router_dir/router.sh && sh -n $router_dir/router.sh && sh $router_dir/router.sh baseline" <router.sh
    slate_lan=$(slate "sh $router_dir/router.sh lan")
    mini_dir=$(ssh_to "$mini_host" 'umask 077; mktemp -d /tmp/slate7-givs9.XXXXXX')
    ssh_to "$mini_host" "cat >$mini_dir/mini.sh && sh -n $mini_dir/mini.sh" <mini.sh
    ssh_to "$mini_host" "cat >$mini_dir/capture-host.sh && sh -n $mini_dir/capture-host.sh" <../slate7-capture-host.sh
    mini_upstream=$(ssh_to "$mini_host" "sh $mini_dir/mini.sh upstream")
    mini "$mini_upstream" "sh $mini_dir/mini.sh baseline" >"$run/mini-baseline.txt"
    grep -q 'state = not running' "$run/mini-baseline.txt"
    printf '%s\n' "$slate_host" "$mini_host" "$mini_key" "$router_dir" "$mini_dir" "$slate_lan" "$mini_upstream" >"$run/hosts.txt"
    printf 'Staged. Run sh "%s/controller.sh" drill.\n' "$run"
    exit
fi

{
    read -r slate_host
    read -r mini_host
    read -r mini_key
    read -r router_dir
    read -r mini_dir
    read -r slate_lan
    read -r mini_upstream
} <hosts.txt
router_script="sh $router_dir/router.sh"
mini_script="sh $mini_dir/mini.sh"

start_recorder() {
    slate_boot_id=$(slate 'cat /proc/sys/kernel/random/boot_id')
    slate_mac=$(slate 'cat /sys/class/net/eth0/address')
    mini "$1" "$mini_script start $slate_boot_id $slate_mac"
}

case "$action" in
    drill)
        slate "$router_script dry-run"
        start_recorder "$mini_upstream" >drill-recorder.txt
        mini "$mini_upstream" "$mini_script status" >drill-capture.txt
        grep -qx running drill-capture.txt
        grep -q 'listening on en0' drill-capture.txt
        [ "$(mini "$mini_upstream" "$mini_script stop")" = 0 ]
        for _ in $(seq 1 15); do
            if slate "test -f $router_dir/restored"; then break; fi
            sleep 1
        done
        slate "test -f $router_dir/restored && $router_script status" >drill-rollback.txt
        : >drill-passed
        echo 'Offline drill passed. Recorder and watchdog survived their initiating SSH sessions.'
        ;;
    start)
        [ -f drill-passed ] || { echo 'Run the offline drill before starting.' >&2; exit 1; }
        if [ -r worker.pid ] && kill -0 "$(cat worker.pid)" 2>/dev/null; then
            echo 'Preflight worker is already running.' >&2
            exit 1
        fi
        for evidence in stop verdict.txt ready-to-connect; do
            if [ -e "$evidence" ]; then mv -f "$evidence" "$evidence.previous"; fi
        done
        nohup /bin/sh ./controller.sh worker </dev/null >>progress.log 2>&1 &
        echo "$!" >worker.pid
        echo 'Preflight worker started. Check progress with status.'
        ;;
    worker)
        done_ok=no
        armed=no
        trap 'if [ "$done_ok" != yes ]; then
            if [ "$armed" = yes ]; then slate "$router_script recover" || :; fi
            verdict "INCOMPLETE. See progress.log and OFFLINE.md for recovery."
        fi' EXIT
        trap 'exit 1' INT TERM
        [ -f drill-passed ]
        slate "$router_script arm"
        armed=yes
        log 'Ready for the cable move and macOS Internet Sharing. Router recovery deadline is 15 minutes from arming.'
        : >ready-to-connect
        start=$(date +%s)
        confirmed=
        while [ "$(( $(date +%s) - start ))" -lt 420 ] && [ ! -e stop ]; do
            gateway=$(slate "$router_script gateway") || gateway=
            case "$gateway" in
                ''|*[!0-9.]*) ;;
                *)
                    confirmed=$(mini "$gateway" "$mini_script gateway") || confirmed=
                    if [ "$confirmed" = "$gateway" ]; then break; fi
                    confirmed=
                    ;;
            esac
            sleep 4
        done
        [ ! -e stop ] && [ -n "$confirmed" ]
        log "Verified that the mini owns $gateway and its upstream is Wi-Fi."
        start_recorder "$gateway" >recorder.txt
        log 'The mini recorder is listening on built-in Ethernet.'
        [ ! -e stop ]
        slate "$router_script isolate"
        verified=no
        for _ in $(seq 1 10); do
            [ ! -e stop ]
            if slate "$router_script verify $gateway" >slate-verification.txt 2>&1; then
                verified=yes
                break
            fi
            sleep 2
        done
        [ "$verified" = yes ]
        [ "$(mini "$gateway" "$mini_script stop")" = 0 ]
        mini "$gateway" "$mini_script proof $gateway" >capture-proof.txt
        grep -q 'ICMP echo request' capture-proof.txt
        if mini "$gateway" "$mini_script pcap" >slate-ethernet.pcap.partial; then
            mv slate-ethernet.pcap.partial slate-ethernet.pcap
        else
            log "Capture remains on the mini at $(cat recorder.txt)."
        fi
        if route -n get 1.1.1.1 | awk -v want="$slate_lan" '$1 == "gateway:" && $2 == want { found=1 } END { exit !found }' &&
            /usr/bin/curl -q -fsS --noproxy '*' --connect-timeout 4 --max-time 8 \
            --resolve one.one.one.one:443:1.1.1.1 https://one.one.one.one/cdn-cgi/trace >external-https.txt 2>external-https-error.txt; then
            log 'External HTTPS through the Slate LAN passed.'
        else
            log 'External HTTPS is unverified.'
        fi
        verdict "PASS. Slate's only physical gateway is $gateway on eth0 and the mini captured a Slate ICMP echo request on en0."
        done_ok=yes
        ;;
    status)
        if [ -f progress.log ]; then tail -25 progress.log; else echo 'No live preflight worker started.'; fi
        if [ -r verdict.txt ]; then cat verdict.txt; fi
        slate "$router_script status"
        ;;
    recover)
        : >stop
        slate "$router_script recover"
        ;;
    *)
        echo 'Usage: sh controller.sh {drill|start|status|recover}' >&2
        exit 2
        ;;
esac
