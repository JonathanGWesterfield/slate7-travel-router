#!/bin/sh
printf 'Router: %s (%s)\n' "$(uname -n)" "$(uname -m)"
uptime
printf '\nStorage\n'
df -h / /tmp
printf '\nMemory\n'
if command -v awk >/dev/null 2>&1; then
awk '/^MemAvailable:/ { printf "Available RAM: %.1f MiB\n", $2 / 1024; exit }' /proc/meminfo
else
printf 'awk is missing from PATH\n'
fi
printf '\nTools\n'
for tool in awk sed grep timeout curl wget jq jsonfilter uci ubus ip ping wg; do
if path=$(command -v "$tool"); then
printf '  %-11s %s\n' "$tool" "$path"
else
printf '  %-11s %s\n' "$tool" '(missing from PATH)'
fi
done
