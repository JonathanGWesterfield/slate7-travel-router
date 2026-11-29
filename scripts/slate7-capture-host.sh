#!/bin/sh
# Inspect an independent macOS or Linux observer for the Slate 7 WAN tests.
set -eu

usage() {
    cat <<'EOF'
This host observes the Slate's WAN packets. The controller stays on Slate LAN
Wi-Fi, runs the selector and fault cases, and collects the pcaps over SSH.

  sh scripts/slate7-capture-host.sh list
  sh scripts/slate7-capture-host.sh check INTERFACE SLATE_WAN_IPV4 GATEWAY_IPV4

Use an interface on the WAN path, such as a switch mirror or the upstream
router/AP's bridge. Run check as the same SSH account the Mac will use.
While check listens, send a ping from the Slate WAN to its gateway.

The Mac's test runner calls start, status, stop, pcap and log over SSH.
Each recorder runs independently for up to eight minutes, including while
the Mac loses internet access. Its private capture directory stays on this host.
EOF
}

reject() {
    printf '%s\n' "$*" >&2
    exit 1
}

host_os=$(uname -s)
case "$host_os" in
    Darwin|Linux) ;;
    *) reject "Use a macOS or Linux capture host" ;;
esac

boot_id() {
    case "$host_os" in
        Darwin) sysctl -n kern.bootsessionuuid ;;
        Linux) cat /proc/sys/kernel/random/boot_id ;;
    esac
}

check_interface() {
    case "$1" in ''|*[!a-zA-Z0-9_.-]*|-*) reject "Invalid capture interface" ;; esac
    command -v tcpdump >/dev/null || reject "Install tcpdump on the capture host"
}

directory_owner() {
    case "$host_os" in
        Darwin) stat -f %u "$1" ;;
        Linux) stat -c %u "$1" ;;
    esac
}

check_directory() {
    case "$1" in /tmp/slate7-capture.*) ;; *) reject "Invalid capture directory" ;; esac
    suffix=${1#/tmp/slate7-capture.}
    case "$suffix" in ''|*[!a-zA-Z0-9]*) reject "Invalid capture directory" ;; esac
    [ -d "$1" ] && [ ! -L "$1" ] && [ "$(directory_owner "$1")" = "$(id -u)" ] ||
        reject "Capture directory belongs to another host account or no longer exists"
}

uptime_seconds() {
    case "$host_os" in
        Darwin)
            /usr/bin/perl -MTime::HiRes=clock_gettime,CLOCK_MONOTONIC \
                -e 'print int(clock_gettime(CLOCK_MONOTONIC)), "\n";'
            ;;
        Linux)
            read -r seconds rest < /proc/uptime
            printf '%s\n' "${seconds%.*}"
            ;;
    esac
}

check_packet() {
    case "$host_os" in
        Darwin) /usr/bin/perl -e 'alarm shift; exec @ARGV or die "Cannot start $ARGV[0]: $!\n";' 20 tcpdump "$@" ;;
        Linux) timeout 20 tcpdump "$@" ;;
    esac
}

ipv4() {
    printf '%s\n' "$1" | awk -F. '
        NF == 4 { for (i = 1; i <= 4; i++) if ($i !~ /^[0-9]+$/ || $i > 255) exit 1; ok = 1 }
        END { if (!ok) exit 1 }
    '
}

case "${1-}" in
    list)
        [ "$#" -eq 1 ] || { usage >&2; exit 2; }
        command -v tcpdump >/dev/null || reject "Install tcpdump on the capture host"
        printf 'Capture host boot ID: '
        boot_id
        tcpdump -D
        ;;
    check)
        [ "$#" -eq 4 ] || { usage >&2; exit 2; }
        iface=$2
        source=$3
        gateway=$4
        check_interface "$iface"
        if ! ipv4 "$source" || ! ipv4 "$gateway"; then
            echo "Use IPv4 source and gateway addresses" >&2
            exit 2
        fi
        printf 'Waiting up to 20 seconds for Slate unicast IPv4 on %s\n' "$iface" >&2
        check_packet -nn -c 1 -i "$iface" "src host $source and dst host $gateway and icmp[icmptype] = icmp-echo"
        ;;
    start)
        [ "$#" -eq 4 ] || exit 2
        check_interface "$2"
        observer_boot_id=$(boot_id)
        [ -n "$observer_boot_id" ] && [ -n "$3" ] && [ "$observer_boot_id" != "$3" ] ||
            reject "An independent capture cannot run on the Slate"
        umask 077
        directory=$(mktemp -d /tmp/slate7-capture.XXXXXX)
        nohup sh "$0" record "$directory" "$2" "$4" </dev/null >/dev/null 2>&1 &
        for _ in 1 2 3 4 5 6 7 8; do
            if grep -q 'listening on ' "$directory/capture.log" 2>/dev/null; then
                printf '%s\n' "$directory"
                exit 0
            fi
            if [ -f "$directory/status" ]; then
                cat "$directory/capture.log" >&2
                reject "Capture could not start; retained files in $directory"
            fi
            sleep 1
        done
        : > "$directory/stop"
        reject "Capture did not become ready; retained files in $directory"
        ;;
    record)
        [ "$#" -eq 4 ] || exit 2
        directory=$2
        check_directory "$directory"
        check_interface "$3"
        started=$(uptime_seconds)
        printf '%s\n' "$started" >"$directory/started"
        tcpdump -i "$3" -nn -s 512 -U -w - "$4" >"$directory/packets.pcap" 2>"$directory/capture.log" &
        recorder=$!
        until_time=$((started + 480))
        while kill -0 "$recorder" 2>/dev/null; do
            if [ -f "$directory/stop" ] || [ "$(uptime_seconds)" -ge "$until_time" ]; then
                kill -TERM "$recorder" 2>/dev/null || :
                break
            fi
            sleep 1
        done
        result=0
        wait "$recorder" || result=$?
        printf '%s\n' "$(( $(uptime_seconds) - started ))" >"$directory/duration"
        printf '%s\n' "$result" >"$directory/status.new"
        mv "$directory/status.new" "$directory/status"
        ;;
    status|stop|pcap|log|duration)
        [ "$#" -eq 2 ] || { [ "$1" = stop ] && [ "$#" -eq 3 ]; } || exit 2
        directory=$2
        check_directory "$directory"
        case "$1" in
            status)
                if [ -f "$directory/status" ]; then cat "$directory/status"; else echo running; fi
                ;;
            stop)
                required=${3-0}
                case "$required" in ''|*[!0-9]*|????*) reject "Invalid minimum capture duration" ;; esac
                started=$(cat "$directory/started")
                for _ in 1 2 3 4 5 6 7 8; do
                    if [ -f "$directory/status" ] || [ "$(uptime_seconds)" -ge "$((started + required))" ]; then
                        break
                    fi
                    sleep 1
                done
                : > "$directory/stop"
                for _ in 1 2 3 4 5 6 7 8; do
                    if [ -f "$directory/status" ]; then cat "$directory/status"; exit; fi
                    sleep 1
                done
                reject "Capture is still stopping in $directory"
                ;;
            pcap) cat "$directory/packets.pcap" ;;
            log) cat "$directory/capture.log" ;;
            duration) cat "$directory/duration" ;;
        esac
        ;;
    -h|--help|'') usage ;;
    *) usage >&2; exit 2 ;;
esac
