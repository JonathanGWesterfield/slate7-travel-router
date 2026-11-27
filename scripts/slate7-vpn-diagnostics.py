#!/usr/bin/env python3
"""Inspect the stock VPN and optionally test a profile switch from a Slate LAN client."""

import argparse
from dataclasses import dataclass
import ipaddress
import json
import re
import shlex
import subprocess
import sys
import time
import uuid


PROBE_HOST = "example.com"
ROUTER_RPC = (
    "curl -q -fsS --noproxy '*' --max-time 5 -H 'glinet: 1' "
    "-H 'Content-Type: application/json' --data-binary @- http://127.0.0.1/rpc"
)
UI_ASSET = r"""
for root in /www /usr/share/gl-ngx; do
    [ -d "$root" ] || continue
    asset=$(find -L "$root" -type f \( -name 'gl-sdk4-ui-vpndashboard.common.js' -o -name 'gl-sdk4-ui-vpndashboard.common.js.gz' \) 2>/dev/null | head -n 1)
    case "$asset" in
        *.gz) gzip -cd "$asset" | head -c 4194304; exit ;;
        *.js) head -c 4194304 "$asset"; exit ;;
    esac
done
"""
FIND_RULE = r"""
rule=$(uci -q show route_policy | awk -F= -v id="$1" '
    $1 ~ /[.]tunnel_id$/ && ($2 == id || $2 == sprintf("%c%s%c", 39, id, 39)) {
        sub(/[.]tunnel_id$/, "", $1); print $1; exit
    }
')
[ -n "$rule" ] || exit 1
"""
RULE_STATE = FIND_RULE + r"""
peer=$(uci -q get "$rule.peer_id") || peer=''
printf '%s\n' "$peer"
[ -n "$peer" ] || exit 0
peer_key=$(uci -q get "wireguard.peer_$peer.public_key") || exit 0
[ -n "$peer_key" ] || exit 0
wg show "$2" latest-handshakes 2>/dev/null | awk -v key="$peer_key" '$1 == key {print $2}'
"""
PROFILE_LIST = FIND_RULE + r"""
profiles=$(uci -q get "$rule.profiles") || exit 1
[ "$profiles" = "/etc/vpn_profiles.d/profile$1" ] || exit 1
cat "$profiles"
"""
ACTIVE_ENDPOINT = r"""
peer_key=$(uci -q get "wireguard.peer_$1.public_key") || exit 1
[ -n "$peer_key" ] || exit 1
wg show "$2" endpoints | awk -v key="$peer_key" '
    $1 == key { endpoint = $2 }
    END { if (NR == 1) print endpoint }
'
"""


class DiagnosticError(Exception):
    pass


def run(args, *, payload=None, timeout=10):
    return subprocess.run(args, input=payload, capture_output=True, text=True,
                          timeout=timeout, check=False)


def remote(ssh_host, command, *, payload=None):
    result = run([
        "ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=4",
        "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
        "-o", "ServerAliveInterval=3", "-o", "ServerAliveCountMax=1", "--", ssh_host, command,
    ], payload=payload)
    if result.returncode:
        if result.returncode == 255:
            raise DiagnosticError(f"SSH to {ssh_host} failed: {result.stderr.strip()}")
        raise DiagnosticError(f"Router command failed with exit code {result.returncode}")
    return result.stdout


def rpc(ssh_host, method, options):
    request = {"jsonrpc": "2.0", "id": 1, "method": "call",
               "params": ["", "vpn-client", method, options]}
    response = json.loads(remote(ssh_host, ROUTER_RPC, payload=json.dumps(request)))
    if not isinstance(response, dict) or response.get("id") != 1 or "error" in response or not isinstance(response.get("result"), dict):
        raise DiagnosticError(f"Stock VPN RPC {method} was rejected by the router")
    result = response["result"]
    if result.get("err_code", 0) not in (0, "0"):
        raise DiagnosticError(f"Stock VPN RPC {method} reported an application error")
    return result


def get_tunnel(ssh_host):
    dashboard = rpc(ssh_host, "get_tunnel", {})
    tunnels = [tunnel for tunnel in dashboard["tunnels"] if tunnel.get("enabled") is True
               and tunnel.get("via", {}).get("type") == "wireguard"]
    defaults = dashboard["default_tunnels"]
    if len(tunnels) != 1 or len(dashboard["tunnels"]) != 1 or len(defaults) != 1:
        raise DiagnosticError("This test requires one configured WireGuard tunnel and one default rule")
    tunnel = tunnels[0]
    if defaults[0].get("via", {}).get("via") != "novpn":
        raise DiagnosticError("The default policy is not the stock non-VPN rule")
    default_enabled = defaults[0].get("enabled")
    if type(default_enabled) is not bool or type(tunnel.get("killswitch")) is not bool:
        raise DiagnosticError("The firmware did not provide both protection flags")
    return tunnel, default_enabled


def set_profiles(ssh_host, tunnel_id, group_id, peers):
    result = rpc(ssh_host, "set_tunnel", {"enabled": True, "tunnel_id": tunnel_id,
                 "via": {"type": "wireguard", "configs": [{"group_id": group_id, "id_list": peers}]}})
    if int(result.get("tunnel_id", 0)) != tunnel_id:
        raise DiagnosticError("The switch RPC did not acknowledge the expected tunnel")


def peer_state(ssh_host, tunnel_id, interface):
    command = shlex.join(["sh", "-c", RULE_STATE, "slate7-diagnostics", str(tunnel_id), interface])
    lines = remote(ssh_host, command).splitlines()
    return int(lines[0]) if lines and lines[0] else None, int(lines[1]) if len(lines) > 1 else 0


def saved_profiles(ssh_host, tunnel_id, group_id):
    command = shlex.join(["sh", "-c", PROFILE_LIST, "slate7-diagnostics", str(tunnel_id)])
    try:
        rows = remote(ssh_host, command).split()
    except DiagnosticError as error:
        raise DiagnosticError(f"Could not read the stock profile list for tunnel {tunnel_id}: {error}") from error
    matches = [re.fullmatch(rf"{group_id}_([0-9]+)", row) for row in rows]
    if not matches or any(match is None for match in matches):
        raise DiagnosticError(f"Tunnel {tunnel_id} has an empty profile list or an unexpected profile group")
    return [int(match.group(1)) for match in matches]


def peer_endpoint(ssh_host, peer_id):
    value = remote(ssh_host, f"uci -q get wireguard.peer_{peer_id}.end_point").strip()
    address, port = value.rsplit(":", 1)
    if not 0 < int(port) <= 65535:
        raise DiagnosticError("The peer must have a valid UDP endpoint port")
    return ipaddress.IPv4Address(address), int(port)


def show_control_hints(ssh_host):
    try:
        source = remote(ssh_host, UI_ASSET)
    except (DiagnosticError, subprocess.TimeoutExpired):
        print("Dashboard switch setter sites: the installed asset could not be read")
        return
    methods = r"set_default_tunnel|set_options|set_killswitch|set_kill_switch|set_default_policy|set_enhanced_killswitch"
    sites = list(re.finditer(methods, source, re.I))
    sites.extend(site for site in re.finditer(r"set_tunnel", source)
                 if re.search(r"kill_?switch", source[max(site.start() - 100, 0):site.end() + 155], re.I))
    if not sites:
        print("Dashboard switch setter sites: unavailable in the installed asset")
        return
    print("Dashboard setter references from the installed asset (static inspection):")
    for site in sites[:10]:
        snippet = source[max(site.start() - 100, 0):site.end() + 155]
        print("  " + " ".join(snippet.split()))
    option_sites = [site for site in sites if site.group() == "set_options"]
    if option_sites:
        field_sites = re.finditer(r"\bkill_?switch\b", source, re.I)
        closest = sorted(field_sites,
                         key=lambda field: min(abs(field.start() - option.start()) for option in option_sites))
        if closest:
            print("Dashboard kill switch fields nearest set_options:")
        previous_end = -1
        for field in sorted(closest[:8], key=lambda field: field.start()):
            if field.start() < previous_end:
                continue
            previous_end = field.end() + 160
            snippet = source[max(field.start() - 110, 0):previous_end]
            print("  " + " ".join(snippet.split()))


def resolve_lan(dns_server):
    result = run(["dig", f"@{dns_server}", PROBE_HOST, "A", "+short", "+time=2", "+tries=1"], timeout=4)
    for line in result.stdout.splitlines():
        try:
            return ipaddress.IPv4Address(line)
        except ipaddress.AddressValueError:
            continue
    return None


@dataclass(frozen=True)
class LanProbe:
    dns_server: ipaddress.IPv4Address
    https_address: ipaddress.IPv4Address

    def https_works(self):
        self.verify_gateway()
        result = run(["curl", "-q", "-fsS", "--noproxy", "*", "--ipv4", "--max-time", "2",
                      "--resolve", f"{PROBE_HOST}:443:{self.https_address}", "-o", "/dev/null",
                      f"https://{PROBE_HOST}/"], timeout=4)
        return result.returncode == 0

    def verify_gateway(self):
        result = run(["route", "-n", "get", str(self.https_address)])
        gateway = re.search(r"^\s*gateway:\s*(\S+)", result.stdout, re.M)
        if result.returncode or not gateway or gateway.group(1) != str(self.dns_server):
            raise DiagnosticError("The Mac's IPv4 test route does not use the specified Slate LAN address")


def lan_probe(dns_server):
    address = resolve_lan(dns_server)
    if address is None:
        raise DiagnosticError("LAN DNS did not return an IPv4 address for the baseline test")
    probe = LanProbe(dns_server, address)
    if not probe.https_works():
        raise DiagnosticError("The LAN HTTPS baseline failed before any switch was attempted")
    print("LAN baseline: DNS answered and pinned IPv4 HTTPS succeeded")
    return probe


def wait_for_peer(ssh_host, tunnel_id, interface, expected, probe, phase):
    started = time.monotonic()
    deadline = started + 35
    while time.monotonic() < deadline:
        peer, handshake = peer_state(ssh_host, tunnel_id, interface)
        https_ok = probe.https_works()
        dns_ok = resolve_lan(probe.dns_server) is not None
        print(f"{phase} +{time.monotonic()-started:.1f}s peer={peer} "
              f"handshake={'seen' if handshake else 'pending'} HTTPS={https_ok} DNS={dns_ok}", flush=True)
        if peer == expected and handshake > 0 and https_ok and dns_ok:
            return
        time.sleep(1)
    raise DiagnosticError(f"{phase} timed out before the expected peer and LAN probes passed")


def outage_test(ssh_host, target, endpoint, seconds, probe):
    table = "slate7_diag_" + uuid.uuid4().hex[:10]
    address, port = endpoint
    rules = f"""table inet {table} {{
        set blocked {{
            type ipv4_addr . inet_service
            flags timeout
            elements = {{ {address} . {port} timeout {seconds}s }}
        }}
        chain output {{
            type filter hook output priority -10; policy accept;
            ip daddr . udp dport @blocked counter drop
        }}
    }}"""
    remote(ssh_host, "nft --check -f -", payload=rules)
    try:
        started = time.monotonic()
        remote(ssh_host, "nft -f -", payload=rules)
        print(f"Outage trial: blocked the connected peer {target}'s WireGuard endpoint", flush=True)
        successes = samples = 0
        while time.monotonic() + 6 < started + seconds:
            https_ok = probe.https_works()
            dns_ok = resolve_lan(probe.dns_server) is not None
            elapsed = time.monotonic() - started
            if elapsed >= seconds:
                break
            successes += https_ok
            samples += 1
            print(f"Endpoint blocked +{elapsed:.1f}s HTTPS={https_ok} DNS={dns_ok}", flush=True)
            time.sleep(1)
        counts = json.loads(remote(ssh_host, f"nft -j list chain inet {table} output"))
        dropped = sum(item["counter"]["packets"] for entry in counts["nftables"]
                      for item in entry.get("rule", {}).get("expr", []) if "counter" in item)
        print(f"Outage evidence: VPN UDP drops={dropped}, successful LAN HTTPS probes={successes}/{samples}")
        if not dropped or not samples:
            raise DiagnosticError("Endpoint outage was inconclusive: need both VPN UDP drops and LAN probe samples")
        if successes:
            raise DiagnosticError("LAN HTTPS succeeded during the endpoint fault; the LAN egress path is unverified")
    finally:
        try:
            remote(ssh_host, f"nft delete table inet {table}")
        except (DiagnosticError, subprocess.TimeoutExpired):
            print("Could not confirm fault-table removal; its endpoint entry has a kernel timeout.", file=sys.stderr)


def trial(args, tunnel, default_enabled, probe):
    if tunnel["killswitch"] is not True or default_enabled:
        raise DiagnosticError("Switch trials require an enabled tunnel kill switch and disabled default WAN rule")
    tunnel_id = int(tunnel["tunnel_id"])
    interface = tunnel["via"].get("via")
    if not isinstance(interface, str) or not re.fullmatch(r"[a-zA-Z0-9_-]+", interface):
        raise DiagnosticError("The Dashboard did not report a WireGuard interface at baseline")
    configs = tunnel["via"].get("configs") or []
    if len(configs) != 1:
        raise DiagnosticError(f"Expected one WireGuard profile group at baseline, found {len(configs)}")
    config = configs[0]
    group_id = int(config["group_id"])
    original = saved_profiles(args.ssh, tunnel_id, group_id)
    if original != [int(peer) for peer in config["id_list"]]:
        raise DiagnosticError("The Dashboard and saved profile file disagree at baseline")
    current, handshake = peer_state(args.ssh, tunnel_id, interface)
    if not original or original[0] != current or not handshake or args.peer == current:
        raise DiagnosticError("A trial needs a different peer and a restorable, connected first profile")
    candidate_group = remote(args.ssh, f"uci -q get wireguard.peer_{args.peer}.group_id").strip()
    if candidate_group != str(group_id):
        raise DiagnosticError("The requested peer is outside the tunnel's current profile group")
    endpoint = peer_endpoint(args.ssh, args.peer) if args.outage_seconds else None
    if endpoint is not None and endpoint == peer_endpoint(args.ssh, current):
        raise DiagnosticError("The current and candidate profiles share an endpoint")
    try:
        set_profiles(args.ssh, tunnel_id, group_id, [args.peer])
        wait_for_peer(args.ssh, tunnel_id, interface, args.peer, probe, "Candidate")
        selected, default_after = get_tunnel(args.ssh)
        if int(selected["tunnel_id"]) != tunnel_id or saved_profiles(args.ssh, tunnel_id, group_id) != [args.peer]:
            raise DiagnosticError("The saved profile list differs from the requested single peer")
        if selected["killswitch"] is not True or default_after:
            raise DiagnosticError("A protection flag changed during the switch")
        if endpoint is not None:
            command = shlex.join(["sh", "-c", ACTIVE_ENDPOINT, "slate7-diagnostics", str(args.peer), interface])
            address, port = endpoint
            if remote(args.ssh, command).strip() != f"{address}:{port}":
                raise DiagnosticError("The live WireGuard interface does not have just the candidate peer at the fault endpoint")
            outage_test(args.ssh, args.peer, endpoint, args.outage_seconds, probe)
            set_profiles(args.ssh, tunnel_id, group_id, [args.peer])
            wait_for_peer(args.ssh, tunnel_id, interface, args.peer, probe, "Candidate recovery")
    finally:
        print(f"Restoring configured profile order {original}", flush=True)
        saved, default_now = get_tunnel(args.ssh)
        if int(saved["tunnel_id"]) != tunnel_id or saved["killswitch"] is not True or default_now:
            raise DiagnosticError("Router settings changed independently; verify both protections in the Dashboard")
        saved_order = saved_profiles(args.ssh, tunnel_id, group_id)
        with_candidate_first = [args.peer] + [peer for peer in original if peer != args.peer]
        with_candidate_last = [peer for peer in original if peer != args.peer] + [args.peer]
        if saved_order not in (original, [args.peer], with_candidate_first, with_candidate_last):
            raise DiagnosticError("Router settings changed independently; verify the original profile list in the Dashboard")
        saved_peer, _ = peer_state(args.ssh, tunnel_id, interface)
        if saved_order != original or saved_peer != current:
            set_profiles(args.ssh, tunnel_id, group_id, original)
        wait_for_peer(args.ssh, tunnel_id, interface, current, probe, "Restoration")
        restored, default_after = get_tunnel(args.ssh)
        if (int(restored["tunnel_id"]) != tunnel_id or restored["killswitch"] is not True or default_after
                or saved_profiles(args.ssh, tunnel_id, group_id) != original):
            raise DiagnosticError("The original profile list and protection flags could not be confirmed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh", default="slate7", help="SSH alias for the router")
    parser.add_argument("--lan", type=ipaddress.IPv4Address, help="Slate LAN IPv4 address for Mac probes")
    parser.add_argument("--peer", type=int, help="Peer ID for an optional switch-and-restore trial")
    parser.add_argument("--outage-seconds", type=int, choices=range(20, 61), metavar="20-60",
                        help="After connecting to the candidate, block its WireGuard UDP endpoint for a bounded trial")
    args = parser.parse_args()
    if args.peer is not None and (args.peer <= 0 or not args.lan):
        parser.error("--peer requires a positive ID and --lan")
    if args.outage_seconds is not None and args.peer is None:
        parser.error("--outage-seconds requires --peer")
    try:
        tunnel, default_enabled = get_tunnel(args.ssh)
        print(f"Tunnel {tunnel['tunnel_id']}, tunnel kill switch={tunnel['killswitch']}, "
              f"Enhanced Kill Switch (default WAN rule disabled)={not default_enabled}", flush=True)
        print(f"WireGuard profile groups: {tunnel['via'].get('configs') or []}", flush=True)
        show_control_hints(args.ssh)
        probe = lan_probe(args.lan) if args.lan else None
        if args.peer is not None:
            trial(args, tunnel, default_enabled, probe)
        return 0
    except (DiagnosticError, subprocess.TimeoutExpired, OSError, ValueError, KeyError, IndexError) as error:
        print(f"Diagnostic stopped: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
