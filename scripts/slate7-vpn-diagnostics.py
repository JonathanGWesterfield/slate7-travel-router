#!/usr/bin/env python3
"""Inspect the stock VPN and optionally test a profile switch from a Slate LAN client."""

import argparse
from contextlib import contextmanager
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
EXIT_PROBE_HOST = "api.ipify.org"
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


class StockTrialFailed(DiagnosticError):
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


def resolve_lan(dns_server, host=PROBE_HOST):
    result = run(["dig", f"@{dns_server}", host, "A", "+short", "+time=2", "+tries=1"], timeout=4)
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
    host: str = PROBE_HOST

    def https(self, output):
        self.verify_gateway()
        return run(["curl", "-q", "-fsS", "--noproxy", "*", "--ipv4", "--max-time", "2",
                    "--resolve", f"{self.host}:443:{self.https_address}", "-o", output,
                    f"https://{self.host}/"], timeout=4)

    def https_works(self):
        return self.https("/dev/null").returncode == 0

    def public_exit(self):
        result = self.https("-")
        if result.returncode:
            return None
        return ipaddress.IPv4Address(result.stdout.strip())

    def verify_gateway(self):
        result = run(["route", "-n", "get", str(self.https_address)])
        gateway = re.search(r"^\s*gateway:\s*(\S+)", result.stdout, re.M)
        if result.returncode or not gateway or gateway.group(1) != str(self.dns_server):
            raise DiagnosticError("The Mac's IPv4 test route does not use the specified Slate LAN address")


def lan_probe(dns_server, host=PROBE_HOST, address=None):
    if address is None:
        address = resolve_lan(dns_server, host)
    if address is None:
        raise DiagnosticError("LAN DNS did not return an IPv4 address for the baseline test")
    probe = LanProbe(dns_server, address, host)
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


@contextmanager
def block_endpoints(ssh_host, endpoints, seconds):
    table = "slate7_diag_" + uuid.uuid4().hex[:10]
    elements = ", ".join(f"{address} . {port} timeout {seconds}s" for address, port in endpoints)
    rules = f"""table inet {table} {{
        set blocked {{
            type ipv4_addr . inet_service
            flags timeout
            elements = {{ {elements} }}
        }}
        chain output {{
            type filter hook output priority -10; policy accept;
            ip daddr . udp dport @blocked counter drop
        }}
    }}"""
    remote(ssh_host, "nft --check -f -", payload=rules)
    try:
        remote(ssh_host, "nft -f -", payload=rules)
        yield table
    finally:
        try:
            remote(ssh_host, f"nft delete table inet {table}")
        except (DiagnosticError, subprocess.TimeoutExpired) as error:
            raise DiagnosticError(f"Could not confirm removal of {table}; its endpoint entries expire automatically. {error}") from error


def endpoint_drops(ssh_host, table):
    counts = json.loads(remote(ssh_host, f"nft -j list chain inet {table} output"))
    return sum(item["counter"]["packets"] for entry in counts["nftables"]
               for item in entry.get("rule", {}).get("expr", []) if "counter" in item)


def outage_test(ssh_host, target, endpoint, seconds, probe):
    started = time.monotonic()
    with block_endpoints(ssh_host, [endpoint], seconds) as table:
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
        dropped = endpoint_drops(ssh_host, table)
        print(f"Outage evidence: VPN UDP drops={dropped}, successful LAN HTTPS probes={successes}/{samples}")
        if not dropped or not samples:
            raise DiagnosticError("Endpoint outage was inconclusive: need both VPN UDP drops and LAN probe samples")
        if successes:
            raise DiagnosticError("LAN HTTPS succeeded during the endpoint fault; the LAN egress path is unverified")


def stock_state(ssh_host, tunnel, default_enabled):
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
    original = saved_profiles(ssh_host, tunnel_id, group_id)
    if original != [int(peer) for peer in config["id_list"]]:
        raise DiagnosticError("The Dashboard and saved profile file disagree at baseline")
    current, handshake = peer_state(ssh_host, tunnel_id, interface)
    if current not in original or not handshake:
        raise DiagnosticError("Start with a saved peer connected")
    return tunnel_id, interface, group_id, original, current


def verify_live_endpoint(ssh_host, peer, interface, endpoint):
    command = shlex.join(["sh", "-c", ACTIVE_ENDPOINT, "slate7-diagnostics", str(peer), interface])
    address, port = endpoint
    if remote(ssh_host, command).strip() != f"{address}:{port}":
        raise DiagnosticError(f"The live WireGuard interface does not have just peer {peer} at its saved endpoint")


def verify_profile_group(ssh_host, peer, group_id):
    if remote(ssh_host, f"uci -q get wireguard.peer_{peer}.group_id").strip() != str(group_id):
        raise DiagnosticError("The requested peer is outside the tunnel's current profile group")


def restore_profiles(args, tunnel_id, interface, group_id, original, current, probe):
    print(f"Restoring configured profile order {original}", flush=True)
    saved, default_now = get_tunnel(args.ssh)
    if int(saved["tunnel_id"]) != tunnel_id or saved["killswitch"] is not True or default_now:
        raise DiagnosticError("Router settings changed independently; verify both protections in the Dashboard")
    saved_order = saved_profiles(args.ssh, tunnel_id, group_id)
    other_peers = [peer for peer in original if peer != args.peer]
    if saved_order not in (original, [args.peer], [args.peer] + other_peers, other_peers + [args.peer]):
        raise DiagnosticError("Router settings changed independently; verify the original profile list in the Dashboard")
    saved_peer, _ = peer_state(args.ssh, tunnel_id, interface)
    if saved_order != original or saved_peer != current:
        set_profiles(args.ssh, tunnel_id, group_id, original)
    wait_for_peer(args.ssh, tunnel_id, interface, current, probe, "Restoration")
    restored, default_after = get_tunnel(args.ssh)
    if (int(restored["tunnel_id"]) != tunnel_id or restored["killswitch"] is not True or default_after
            or saved_profiles(args.ssh, tunnel_id, group_id) != original):
        raise DiagnosticError("The original profile list and protection flags could not be confirmed")


def trial(args, tunnel, default_enabled, probe):
    tunnel_id, interface, group_id, original, current = stock_state(args.ssh, tunnel, default_enabled)
    if original[0] != current or args.peer == current:
        raise DiagnosticError("Start the switch trial on the first saved peer and request a different peer")
    verify_profile_group(args.ssh, args.peer, group_id)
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
            verify_live_endpoint(args.ssh, args.peer, interface, endpoint)
            outage_test(args.ssh, args.peer, endpoint, args.outage_seconds, probe)
            set_profiles(args.ssh, tunnel_id, group_id, [args.peer])
            wait_for_peer(args.ssh, tunnel_id, interface, args.peer, probe, "Candidate recovery")
    finally:
        restore_profiles(args, tunnel_id, interface, group_id, original, current, probe)


def commanded_outage(args, tunnel, default_enabled, probe):
    tunnel_id, interface, group_id, original, current = stock_state(args.ssh, tunnel, default_enabled)
    if current != original[0] or args.peer == current:
        raise DiagnosticError(f"Reconnect the first saved peer {original[0]} in the Dashboard and choose a different "
                              f"saved peer as --peer. Currently connected: {current}")
    verify_profile_group(args.ssh, args.peer, group_id)
    active = peer_endpoint(args.ssh, current)
    candidate = peer_endpoint(args.ssh, args.peer)
    if active == candidate:
        raise DiagnosticError("The current and candidate peers share a WireGuard endpoint")
    verify_live_endpoint(args.ssh, current, interface, active)
    baseline_ip = probe.public_exit()
    if baseline_ip is None:
        raise DiagnosticError("The LAN public IPv4 probe failed before the fault")
    print(f"Baseline public IPv4 on peer {current}: {baseline_ip}", flush=True)

    requested = False
    try:
        with block_endpoints(args.ssh, [active], args.outage_seconds + 15) as table:
            started = time.monotonic()
            deadline = started + args.outage_seconds
            address, port = active
            fault_element = f"nft get element inet {table} blocked " + shlex.quote(f"{{ {address} . {port} }}")
            print(f"Endpoint block applied to peer {current}", flush=True)
            remote(args.ssh, fault_element)
            while time.monotonic() < started + 8:
                https_ok = probe.https_works()
                drops = endpoint_drops(args.ssh, table)
                if not https_ok and drops > 0:
                    break
                time.sleep(0.5)
            else:
                raise DiagnosticError("Could not confirm both WireGuard drops and a LAN HTTPS failure before switching")

            peer, _ = peer_state(args.ssh, tunnel_id, interface)
            selected, default_now = get_tunnel(args.ssh)
            if (peer != current or int(selected["tunnel_id"]) != tunnel_id or selected["killswitch"] is not True
                    or default_now or saved_profiles(args.ssh, tunnel_id, group_id) != original):
                raise DiagnosticError("Stock VPN selection or protection changed before the RPC request")
            remote(args.ssh, fault_element)
            if time.monotonic() >= deadline:
                raise DiagnosticError("The fault observation window ended before the RPC request")
            print(f"Fault confirmed: {drops} WireGuard drops and a failed LAN HTTPS probe", flush=True)
            request_time = time.monotonic()
            print(f"Requesting peer {args.peer} via set_tunnel at +{request_time-started:.1f}s after block", flush=True)
            requested = True
            set_profiles(args.ssh, tunnel_id, group_id, [args.peer])
            print(f"RPC acknowledged after {time.monotonic()-request_time:.1f}s", flush=True)

            while time.monotonic() < deadline:
                peer, handshake = peer_state(args.ssh, tunnel_id, interface)
                if peer == args.peer and handshake:
                    public_ip = probe.public_exit()
                    name = f"{args.dns_probe_prefix}rpc-{uuid.uuid4().hex[:8]}.1-1-1-1.sslip.io"
                    dns_ok = resolve_lan(probe.dns_server, name) == ipaddress.IPv4Address("1.1.1.1")
                    ready = time.monotonic()
                    if public_ip and dns_ok and ready < deadline:
                        verify_live_endpoint(args.ssh, args.peer, interface, candidate)
                        selected, default_after = get_tunnel(args.ssh)
                        if int(selected["tunnel_id"]) != tunnel_id or saved_profiles(args.ssh, tunnel_id, group_id) != [args.peer]:
                            raise DiagnosticError("The saved selection does not match the requested peer")
                        print(f"After switch: tunnel kill switch={selected['killswitch']}, "
                              f"Enhanced Kill Switch={not default_after}", flush=True)
                        if selected["killswitch"] is not True or default_after:
                            raise StockTrialFailed("A kill switch was disabled after the RPC")
                        remote(args.ssh, fault_element)
                        if endpoint_drops(args.ssh, table) < drops:
                            raise DiagnosticError("The WireGuard fault counter reset during the switch")
                        if args.expected_exit_ip is not None and public_ip != args.expected_exit_ip:
                            raise StockTrialFailed(f"Expected public IPv4 {args.expected_exit_ip}, observed {public_ip}")
                        print(f"Commanded fallback verified while peer {current} was blocked: peer={args.peer}, "
                              f"HTTPS=True fresh DNS=True public IPv4={public_ip}, "
                              f"{ready-request_time:.1f}s from request, {ready-started:.1f}s from block", flush=True)
                        return
                print(f"Waiting for peer {args.peer}, reported peer={peer} handshake={bool(handshake)}", flush=True)
                time.sleep(1)
            remote(args.ssh, fault_element)
            raise StockTrialFailed(f"Peer {args.peer} did not provide both HTTPS and fresh DNS during the block")
    finally:
        if requested:
            trial_error = sys.exc_info()[1]
            try:
                restore_profiles(args, tunnel_id, interface, group_id, original, current, probe)
            except (DiagnosticError, OSError, ValueError, KeyError, IndexError, subprocess.TimeoutExpired) as error:
                if trial_error is None:
                    raise
                print(f"Restoration also failed: {error}", file=sys.stderr, flush=True)


def stock_outage(args, tunnel, default_enabled, probe):
    tunnel_id, interface, group_id, original, current = stock_state(args.ssh, tunnel, default_enabled)
    failover = args.stock_outage == "failover"
    if len(original) < 2:
        raise DiagnosticError("Stock outage tests require multiple saved profiles")
    if failover and (current != original[0] or args.peer != original[1]):
        raise DiagnosticError(f"Reconnect saved peer {original[0]} in the Dashboard and pass --peer {original[1]}. "
                              f"Currently connected: {current}")
    if not failover and args.peer != current:
        raise DiagnosticError(f"Pass the currently connected peer as --peer {current} for all-down")
    endpoints = [peer_endpoint(args.ssh, peer) for peer in original]
    if len(set(endpoints)) != len(endpoints):
        raise DiagnosticError("Stock outage tests require an independent endpoint for each saved peer")
    command = shlex.join(["sh", "-c", ACTIVE_ENDPOINT, "slate7-diagnostics", str(current), interface])
    address, port = endpoints[original.index(current)]
    if remote(args.ssh, command).strip() != f"{address}:{port}":
        raise DiagnosticError("The active endpoint does not match the first saved profile")

    def observe(seconds, phase):
        outcomes = []
        started = time.monotonic()
        while time.monotonic() + 4 < started + seconds:
            before, _ = peer_state(args.ssh, tunnel_id, interface)
            https_ok = probe.https_works()
            peer, handshake = peer_state(args.ssh, tunnel_id, interface)
            elapsed = time.monotonic() - started
            print(f"{phase} +{elapsed:.1f}s peer={peer} handshake={bool(handshake)} HTTPS={https_ok}", flush=True)
            if elapsed <= seconds:
                outcomes.append((elapsed, peer if peer == before and handshake else None, https_ok))
            time.sleep(1)
        time.sleep(max(0, started + seconds - time.monotonic()))
        return outcomes

    print(f"Stock {args.stock_outage}: keeping saved order {original}", flush=True)
    with block_endpoints(args.ssh, endpoints[:1] if failover else endpoints, args.outage_seconds + 15) as table:
        print(f"Endpoint block applied for a {args.outage_seconds}-second observation", flush=True)
        fault = observe(args.outage_seconds, "Blocked")
        drops = endpoint_drops(args.ssh, table)
        print(f"Blocked WireGuard packets: {drops}", flush=True)
    print("Endpoint block removed", flush=True)
    recovered = observe(25, "After unblock")
    active_after, _ = peer_state(args.ssh, tunnel_id, interface)
    print(f"Peer after the 25-second observation: {active_after}", flush=True)
    selected, default_after = get_tunnel(args.ssh)
    if (int(selected["tunnel_id"]) != tunnel_id or selected["killswitch"] is not True or default_after
            or saved_profiles(args.ssh, tunnel_id, group_id) != original):
        raise DiagnosticError("Saved profile order or protection changed during the stock trial")
    if not drops or not fault:
        raise DiagnosticError("No endpoint drops or no usable observations during the fault")
    first_recovery = next(((elapsed, peer) for elapsed, peer, https_ok in recovered if peer in original and https_ok), None)
    if first_recovery:
        elapsed, peer = first_recovery
        print(f"First verified recovery after unblock: peer={peer} at +{elapsed:.1f}s", flush=True)
    if failover:
        first_fallback = next((elapsed for elapsed, peer, https_ok in fault if peer == args.peer and https_ok), None)
        if first_fallback is None:
            raise StockTrialFailed(f"Peer {args.peer} did not provide HTTPS during the {args.outage_seconds}-second block")
        print(f"First verified fallback while blocked: peer={args.peer} at +{first_fallback:.1f}s", flush=True)
    elif any(https_ok for _, _, https_ok in fault):
        raise StockTrialFailed("An HTTPS probe succeeded while all saved endpoints were blocked")
    if first_recovery is None:
        raise StockTrialFailed("No saved peer recovered during the 25-second post-fault observation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh", default="slate7", help="SSH alias for the router")
    parser.add_argument("--lan", type=ipaddress.IPv4Address, help="Slate LAN IPv4 address for Mac probes")
    parser.add_argument("--peer", type=int, help="Peer ID for an optional switch-and-restore trial")
    parser.add_argument("--outage-seconds", type=int, metavar="SECONDS", help="Endpoint outage observation window")
    parser.add_argument("--stock-outage", choices=("failover", "all-down", "commanded"),
                        help="Observe stock recovery or request the backup through its RPC during a fault")
    parser.add_argument("--expected-exit-ip", type=ipaddress.IPv4Address,
                        help="Require this public IPv4 during the commanded switch")
    parser.add_argument("--https-address", type=ipaddress.IPv4Address, help=argparse.SUPPRESS)
    parser.add_argument("--dns-probe-prefix", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.peer is not None and (args.peer <= 0 or not args.lan):
        parser.error("--peer requires a positive ID and --lan")
    if args.outage_seconds is not None and args.peer is None:
        parser.error("--outage-seconds requires --peer")
    if args.stock_outage and (args.peer is None or args.outage_seconds is None):
        parser.error("--stock-outage requires --peer and --outage-seconds")
    if args.expected_exit_ip and args.stock_outage != "commanded":
        parser.error("--expected-exit-ip requires --stock-outage commanded")
    if args.dns_probe_prefix is None:
        args.dns_probe_prefix = f"slate7-{uuid.uuid4().hex[:8]}-"
    if not re.fullmatch(r"slate7-[0-9a-f]{8}-", args.dns_probe_prefix):
        parser.error("Invalid DNS probe prefix")
    if args.outage_seconds is not None and not 20 <= args.outage_seconds <= (240 if args.stock_outage else 60):
        parser.error("Outage duration must be 20–60 seconds, or up to 240 seconds for --stock-outage")
    try:
        tunnel, default_enabled = get_tunnel(args.ssh)
        print(f"Tunnel {tunnel['tunnel_id']}, tunnel kill switch={tunnel['killswitch']}, "
              f"Enhanced Kill Switch (default WAN rule disabled)={not default_enabled}", flush=True)
        print(f"WireGuard profile groups: {tunnel['via'].get('configs') or []}", flush=True)
        if args.stock_outage != "commanded":
            show_control_hints(args.ssh)
        host = EXIT_PROBE_HOST if args.stock_outage == "commanded" else PROBE_HOST
        probe = lan_probe(args.lan, host, args.https_address) if args.lan else None
        if args.stock_outage == "commanded":
            commanded_outage(args, tunnel, default_enabled, probe)
        elif args.stock_outage:
            stock_outage(args, tunnel, default_enabled, probe)
        elif args.peer is not None:
            trial(args, tunnel, default_enabled, probe)
        return 0
    except StockTrialFailed as error:
        print(f"Stock trial failed: {error}", file=sys.stderr)
        return 3
    except (DiagnosticError, subprocess.TimeoutExpired, OSError, ValueError, KeyError, IndexError) as error:
        print(f"Diagnostic stopped: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
