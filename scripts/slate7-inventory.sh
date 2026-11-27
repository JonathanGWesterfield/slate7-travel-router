#!/bin/sh
# Run on the Slate 7, or stream this script over SSH with sh -s.

failed=0
inspect() {
    printf '\n== %s ==\n' "$*"
    "$@" || failed=1
}

inspect ubus call system board
inspect ubus call network.interface dump
inspect ip -4 rule show
inspect ip -6 rule show
inspect ip -4 route show table all
inspect ip -6 route show table all
inspect nft list ruleset
inspect fw4 print
inspect curl --version
inspect command -v wg

exit "$failed"
