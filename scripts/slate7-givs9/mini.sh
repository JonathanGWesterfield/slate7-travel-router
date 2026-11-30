#!/bin/sh
# Runs on the Mac mini, where the capture continues through SSH disconnects.
set -eu
cd "${0%/*}"
umask 077
case "${1-}" in
    baseline)
        /usr/sbin/networksetup -listnetworkserviceorder
        /sbin/route -n get default
        /sbin/ifconfig en0
        /usr/sbin/networksetup -getinfo Ethernet
        /bin/launchctl print system/com.apple.NetworkSharing | /usr/bin/sed -n '1,9p'
        /usr/sbin/tcpdump -D | /usr/bin/awk '/[.]en0 /'
        ;;
    start)
        slate_boot_id=$2
        mac=$3
        /bin/sh ./capture-host.sh start en0 "$slate_boot_id" "ether src $mac and icmp[icmptype] = icmp-echo" > recorder.txt
        cat recorder.txt
        ;;
    upstream)
        /sbin/route -n get default | /usr/bin/awk '$1 == "interface:" { print $2 }' | /usr/bin/grep -qx en1
        /usr/sbin/ipconfig getifaddr en1
        ;;
    gateway)
        /sbin/route -n get default | /usr/bin/awk '$1 == "interface:" { print $2 }' | /usr/bin/grep -qx en1
        /sbin/ifconfig en0 | /usr/bin/grep -q 'status: active'
        /bin/launchctl print system/com.apple.NetworkSharing | /usr/bin/grep -q 'state = running'
        /sbin/ifconfig -a | /usr/bin/awk '
            /^[^[:space:]]/ { iface=$1; sub(/:$/, "", iface); address=""; attached=0 }
            $1=="inet" { address=$2; if (iface=="en0") direct=address }
            iface ~ /^bridge/ && $1=="member:" && $2=="en0" { attached=1 }
            attached && address!="" { bridge=address }
            END { if (bridge!="") print bridge; else if (direct!="") print direct; else exit 1 }'
        ;;
    proof)
        recorder=$(cat recorder.txt)
        /usr/sbin/tcpdump -nn -e -r "$recorder/packets.pcap" "dst host $2 and icmp[icmptype] = icmp-echo"
        ;;
    status)
        recorder=$(cat recorder.txt)
        /bin/sh ./capture-host.sh status "$recorder"
        /bin/sh ./capture-host.sh log "$recorder"
        ;;
    stop) /bin/sh ./capture-host.sh stop "$(cat recorder.txt)" ;;
    pcap) /bin/sh ./capture-host.sh pcap "$(cat recorder.txt)" ;;
    *) exit 2 ;;
esac
