# WireGuard VPN selector for the GL.iNet Slate 7

Software design and implementation plan · 27 November 2026

## 1. Design decision

The MVP automatically selects among saved Proton WireGuard profiles with two tunnels. The primary tunnel carries regular LAN traffic. A reusable test tunnel runs one challenger at a time and carries only bound test traffic and any explicitly scoped lab client. The selector promotes a healthy challenger with sufficient throughput and better responsiveness. A brief interruption during promotion is acceptable. Direct client traffic and LAN-triggered DNS must stay off the physical WAN throughout. [GL.iNet VPN Dashboard][gl-vpn]

Start with two stock Dashboard tunnels. GL.iNet owns tunnel lifecycle, routes, DNS, both per-tunnel kill switches, and Enhanced Kill Switch. The [call trial](Slate7-Switcher-Test-Plan.md#candidate-measurement-during-a-call) verified bound probes on an already configured test tunnel. Qualify standby rotation and promotion on the installed firmware before enabling Auto. If stock controls fail either gate, use the observed failure to scope a fix and qualify it against the same two-tunnel acceptance cases. The custom design below describes a fallback for routing and enforcement ownership. Use one owner per traffic policy.

Implement selector code in Rust as a statically linked Linux ARM64 executable. Start with a local CLI that can request and verify a stock profile switch, then use the adapter to rotate and verify the reusable test tunnel. WireGuard encryption, packet forwarding, and firewall enforcement run in the kernel.

The MVP supports protected IPv4 client internet over Proton WireGuard with wired local administration. Direct comparisons and Tailscale exit modes are follow-on work. Tailscale can use a personal device at home or an EC2 instance as its exit. Keep routed client IPv6 blocked across these modes. IPv6 inside the tunnel and IPv6 transport for WireGuard have separate follow-on packet-path tests. This plan assumes routed Ethernet WAN and Wi-Fi repeater uplinks. [GL.iNet Slate 7 user guide][gl-slate] · [Proton WireGuard downloads][proton-conf] · [GL.iNet Tailscale guide][gl-ts]

### Operating modes

| Mode | Client internet path | Behavior on failure |
|---|---|---|
| **VPN Auto** (`vpn-auto`) | Probe saved challengers in the reusable test tunnel while the primary tunnel serves the LAN. Compare both tunnels with bounded bulk tests during quiet windows and apply the [MVP selection policy](#two-tunnel-mvp). | Reject a failed challenger and keep the primary assignment. If the selected VPN drops, stock protections block client internet. Ranked outage failover is follow-on work. |
| **VPN Fixed** (`vpn-fixed <profile-id>`) | One operator-selected WireGuard profile. Scheduled candidate tests and profile changes are disabled, so the selected endpoint stays fixed during a comparison. | Block internet access while retrying the selected profile. |
| **Tailscale Exit** (`tailscale <exit-id>`, follow-on) | An approved personal device or EC2 instance carries internet traffic. A manual selection pins one exit. | Block while retrying the pinned exit. VPN Auto may try the next authorized Tailscale exit when it is handling an automatic fallback. |
| **Direct** (`direct`, follow-on) | Ordinary routed LAN-to-WAN IPv4, with the OpenWrt stateful firewall, WAN masquerading and local management protections active. Both VPN backends are stopped. | Block client internet access if the approved WAN path disappears. Revalidate a replacement uplink before reopening Direct. |

Direct requires explicit local activation. Automatic recovery uses only encrypted paths. Mode change and pause revoke Direct. A daemon crash or stall also causes the kernel’s Direct permission to expire within the bound in Section 6. Startup closes Direct before restoring the last configured protected mode after validation. If VPN Auto was configured, startup tries Proton first even if Tailscale was the last effective backend. Show requested mode and effective route separately. [OpenWrt default firewall configuration][ow-fw-default] · [OpenWrt firewall zones][ow-firewall]

### Success criteria

| Requirement | Observable result |
|---|---|
| Choose a more responsive server | On the current uplink, Auto compares upload and download goodput and responsiveness. It prefers a verified profile that clears both goodput floors and improves responsiveness by the configured margin. |
| Fail closed in VPN modes | An upstream capture shows no direct client traffic or client-triggered DNS across startup, tunnel loss, trials, switches, reloads, or a selector crash. Routed client IPv6 remains blocked. |
| Keep local recovery access | A LAN client can still reach the router’s admin UI or SSH while outbound internet access is blocked. |
| Benchmark in isolation | A call or existing LAN stream keeps using the primary VPN exit while the test tunnel rotates profiles and runs lightweight probes. |

## 2. Slate 7 firmware boundary

Use the factory firmware installed on the GL-BE3600 for the stock-switch baseline. Record the exact build in the local inventory. The v4.9+ Dashboard supports priority-ordered profiles inside one tunnel and can scope a separate tunnel to specified client devices. Verify the available controls on the installed build. Leave uplink selection and repeater management with netifd and GL.iNet. If the custom design takes ownership of managed VPN traffic, release that traffic from the Dashboard first. [GL.iNet VPN Dashboard][gl-vpn] · [GL.iNet kill switch modes][gl-kill] · [OpenWrt network configuration][ow-network]

### Factory firmware and customization

Keep the factory build for GL.iNet’s travel features and use **System → Advanced Settings → Go To LuCI** for advanced configuration or root SSH for `uci`, scripts, and `procd` services. LuCI and the dashboard configure the same installed system. Vendor services may reapply settings they own, so transfer ownership of the managed VPN functions before changing their rules. Kernel modules and packages must fit the exact build and hardware. The OpenWrt version label alone does not establish compatibility. An official upstream image for this exact model was unverified during review. The available community port is separate from the implementation plan. [GL.iNet Advanced Settings][gl-luci] · [GL.iNet SSH guide][gl-ssh] · [GL.iNet firmware matrix][gl-fw] · [OpenWrt package dependency FAQ][ow-package-compat] · [OpenWrt Firmware Selector][ow-selector] · [Community Slate 7 port][community-slate]

### Read-only profile and tunnel inventory

Store live firmware, route policy, profile inventory, and script captures under the Git-ignored `diagnostics/local/` directory. Use the route-policy snapshot as the starting point for the stock-switch tests. Compare the referenced profile-list file before and after a manual switch to identify how the Dashboard stores the selected profile. Inspect relevant firmware scripts and their callers to identify the Dashboard’s VPN service.

In the admin panel, **VPN → VPN Client Profile → WireGuard** shows the saved profiles on v4.9 and later. Older builds use **VPN → WireGuard Client**. **VPN → VPN Dashboard** shows the client tunnel, its selected profiles, and which clients and destinations use it. For the first switch, record the displayed profile labels, selected profile, tunnel and Enhanced Kill Switch settings, and whether all clients and destinations match the tunnel. [GL.iNet VPN Client Profile][gl-vpn-profile] · [GL.iNet VPN Dashboard][gl-vpn]

Over SSH, check `/etc/config/route_policy` for the Dashboard policy, `/etc/config/network` for network interface definitions, and `/etc/config/firewall` and `/etc/config/dhcp` for firewall and DNS settings. Depending on the firmware, check for `/etc/config/wireguard`, the saved profile hierarchy under `/etc/wireguard/profile/`, and Dashboard profile sets under `/etc/vpn_profiles.d/`. The directory names are discovery hints for this build. An active kernel interface is a separate view from the saved profiles. [OpenWrt network configuration][ow-network] · [GL.iNet v4.9 policy example][gl-route-policy] · [GL.iNet profile directory example][gl-profile-dir] · [GL.iNet profile-set example][gl-profile-set]

Run this from the Mac using the existing `slate7` SSH alias. It prints filenames and selected policy fields without opening the saved profile files.

```sh
ssh slate7 'sh -s' <<'ROUTER'
ubus call system board
if [ -r /etc/glversion ]; then cat /etc/glversion; fi
ls -1 /etc/config
for dir in /etc/wireguard/profile /etc/vpn_profiles.d; do
    if [ -d "$dir" ]; then find "$dir" -maxdepth 3 -type f | sort; fi
done
uci -q show route_policy | awk -F= '
    $1 ~ /^route_policy\..*\.(enabled|tunnel_id|group_id|peer_id|via_type|killswitch|kill_switch)$/ { print }
'
wg show interfaces
ROUTER
```

For design review, share the firmware, profile labels and order, matching tunnel settings, and this inventory after redacting any private labels or identifiers. Raw Proton `.conf` files, full WireGuard UCI output, and `wg showconf` can contain private keys. The original Proton downloads are useful for later parser work once replaced with sanitized fixtures. [WireGuard quick start][wg-quick]

### Travel uplink setup

Keep the Slate in **Router Mode**. In **Internet → Repeater → Connect**, choose the hotel, café, or hotspot Wi-Fi, enter its credentials, and apply. Connect client devices to the Slate’s own Wi-Fi or Ethernet. The Slate retains its private subnet and firewall. Repeater selects the physical uplink while the selector controls whether traffic exits via Proton, Tailscale, or Direct. [GL.iNet Slate 7 user guide][gl-slate] · [GL.iNet Repeater guide][gl-repeater]

Before implementation, collect the following over wired LAN management. Keep the captured output local and redact network details before sharing it. Avoid key-dumping commands such as `wg show all dump` and `wg showconf` in support logs. [GL.iNet SSH guide][gl-ssh] · [WireGuard quick start][wg-quick]

```sh
ubus call system board
ubus call network.interface dump
ip -4 rule show
ip -6 rule show
ip -4 route show table all
nft list ruleset
fw4 print
```

Confirm the LAN and guest ingress devices, actual Ethernet and repeater egress devices, mark and routing table usage, package availability, and which firewall or acceleration paths carry forwarded traffic. Check for GL.iNet VPN rules, DNS overrides, AdGuard Home, and other policy routing services. Require working `wg`, `nft`, policy-capable `ip`, and a TLS-enabled `curl` supporting interface binding. Use a compatible package from the installed firmware’s feed if a utility is missing. Verify the custom boot and firewall hooks on this firmware before enabling the selector on the primary LAN. This design requires no firmware flash. [OpenWrt firewall configuration][ow-firewall] · [OpenWrt procd source][ow-procd] · [GL.iNet Slate 7 user guide][gl-slate] · [curl manual][curl]

## 3. Profile ingestion

The stock-switch milestone uses the profiles already imported in the Dashboard. The importer below is for selector-managed tunnels if those are needed for automated probing or promotion.

Use fresh Proton downloads with **Platform → Router** for deployment and generate each saved profile as its own credential. The importer should work with the [sanitized WireGuard example](../examples/proton-wireguard.conf.example). [Proton OpenWrt setup][proton-ow] · [Proton WireGuard downloads and multiple tunnels][proton-conf]

| Sample field | Example value | First-release handling |
|---|---|---|
| Interface `PrivateKey` | Present | Store as a secret. Use a root-only file or file descriptor to configure WireGuard. Keep it out of arguments, logs, status and exports. |
| Interface `Address` | `10.2.0.2/32`, `2001:db8::2/128` | Parse both. Assign the documented IPv4 address for the current slot. Preserve IPv6 metadata for a later implementation. |
| Interface `DNS` | `10.2.0.1`, `2001:db8::1` | Use the slot’s IPv4 Proton resolver while the slot is selected. Preserve IPv6 metadata. |
| Peer `PublicKey` | Present | Validate and load unchanged with its matching endpoint. |
| Peer `AllowedIPs` | `0.0.0.0/0`, `::/0` | Validate the exported values. Load the IPv4 wildcard into WireGuard for this release. Install Linux routes explicitly in selector-owned tables. |
| Peer `Endpoint` | `203.0.113.10:51820` | Use the active numeric IPv4 endpoint. The commented IPv6 endpoint stays inactive. |
| Peer `PersistentKeepalive` | `25` seconds | Preserve the value. Use application-level probes for health. |
| Export comments | Moderate NAT, NetShield, NAT-PMP, VPN Accelerator | Keep these as comparison metadata. Generate candidates with consistent Proton options when comparing endpoints. |

Implement a strict parser for a single `[Interface]` and a single `[Peer]`. Accept blank lines, comments, comma-separated address lists, and the recognized fields above. Optionally support `PresharedKey` as a second secret. Reject missing fields, duplicate active fields, multiple peers, invalid key encoding, nonnumeric endpoints in this release, out-of-range ports, shell hooks and unsupported routing directives. Parse addresses as addresses and treat comments as inert text. Derive a client public-key fingerprint locally to detect reused client keys. Keep profiles in a root-only directory such as `/etc/wg-selector/profiles`, with files mode `0600` and transient configuration mode `0600` under `/tmp/wg-selector`. Pass arguments directly and clean up transient key material after applying it. [WireGuard quick start][wg-quick] · [Proton WireGuard downloads][proton-conf]

Use Proton’s documented simultaneous-tunnel convention. Slot 0 gets `10.2.0.2/32` and resolver `10.2.0.1`. Slot 1 gets `10.3.0.2/32` and resolver `10.3.0.1`. A profile can occupy either slot. Keep the active slot in place after promotion and reuse the other slot. Validate the modification against the exact Proton profiles and test simultaneous working traffic before proceeding. If a profile pair shares a client key, cannot pass simultaneous tests, or conflicts with the local address plan, exclude that pair from background testing until resolved. An operator can still test profiles individually during a maintenance window with the guard closed. [Proton WireGuard downloads and multiple tunnels][proton-conf]

## 4. Networking and kill switch

Client forwarding is traffic passing through the Slate from a LAN device toward the WAN or a VPN. An SSH connection to the Slate ends at the router. Leave global IP forwarding enabled. The proposed custom forwarding guard is a firewall policy that restricts the allowed egress for LAN traffic. For the stock switch, leave the current firewall, routes and resolver under GL.iNet ownership while verifying their behavior. The rules below apply when the selector owns the managed path. [OpenWrt firewall configuration][ow-firewall] · [GL.iNet VPN Dashboard][gl-vpn]

### Routing ownership

Use `ip` and `wg setconf` to manage the two kernel interfaces, `wgp0` and `wgp1`. The selector installs addresses, MTU, the single peer and its UDP mark. OpenWrt’s WireGuard integration distinguishes `AllowedIPs` from installing routes. This design keeps profile rotation independent of `/etc/config/network` and avoids a network reload on every switch. Provision the two tunnel device names in a persistent `vpnselect` firewall zone with IPv4 masquerading and WAN-style restrictive input and forwarding. Allow forwarding from protected zones to `vpnselect` and remove their WAN forwarding, including vendor-generated exceptions that would conflict. Validate device-name matching in the actual generated ruleset. Proton’s Moderate NAT setting and the router’s VPN-zone masquerading are independent settings. [OpenWrt WireGuard examples][ow-wg] · [OpenWrt packages documentation on route installation][ow-shunt] · [OpenWrt firewall configuration][ow-firewall] · [Proton OpenWrt setup][proton-ow] · [Proton Moderate NAT][proton-nat]

| Traffic | Routing decision | Enforcement |
|---|---|---|
| Packets addressed to the router | Kernel local table stays first. | Existing LAN admin, DHCP and DNS input policy. |
| Encrypted WireGuard UDP from either slot | Reserved WireGuard socket mark selects the physical uplink route. Use `main` if it resolves to the true upstream path on the installed build. A terminal rule follows the underlay lookup. | Router output guard allows marked UDP to the exact loaded endpoint IP and port over an approved upstream device. |
| Router-originated probes and resolver traffic | An `oif` policy rule selects the bound Proton slot, Tailscale interface, or approved physical uplink in Direct. A terminal rule follows each bound lookup. | Router DNS may egress only through the interface and to the resolver approved for the effective mode. Tailscale bootstrap has separate, process-scoped rules. |
| Forwarded IPv4 from a managed client network | Per-ingress rules select the active table. Its preferred default points to the selected Proton slot, the Tailscale interface, or the approved WAN route in Direct. An unreachable default at a higher metric and a terminal rule cover missing routes. | The independent guard checks the selected egress and the relevant fw4 zone applies masquerading. |
| Forwarded IPv6 | Block Internet forwarding in both directions. Suppress upstream prefix delegation, IPv6 default-router advertisements, and relay features on protected LANs for this release. | An early `inet` guard drops forwarded IPv6 even if clients have stale addresses or default routes. |

Reserve priorities and marks after inspecting the live rules. Order the marked WireGuard exception first after `local`, followed by the bound-socket and protected-ingress rules, then the firmware’s general lookup. Install the protected ingress rules paired with terminal `unreachable` rules before publishing a VPN default. If the device route disappears, packets fail with no fallback to the physical default. For returned VPN packets, preserve the LAN subnet routes in `main`. Verify reverse-path filtering, source selection, and bidirectional forwarding on both uplink types. [OpenWrt netifd routing documentation][ow-iprules] · [Linux `ip rule` reference][ip-rule] · [WireGuard routing and marks][wg-routing]

| Example IPv4 rule priorities | Selector and action |
|---|---|
| `0` | Kernel `local` lookup. |
| `100` / `101` | Reserved WireGuard mark → lookup physical uplink in `main` → `unreachable` on miss. |
| `110` / `111` | Local socket bound to `wgp0` → lookup table `201` → `unreachable` on miss. |
| `120` / `121` | Local socket bound to `wgp1` → lookup table `202` → `unreachable` on miss. |
| `130` / `131` | Protected LAN ingress → lookup table `200` → `unreachable` on miss. Allocate a separate pair for protected guest ingress. |
| Firmware rules and main defaults | Existing lookups for everything else. The independent guard still applies. |

The priorities and IDs are examples. Each pair uses the same selector on both rules. Table `200` has one changeable preferred IPv4 default. Tables `201` and `202` are independent probe tables. Set the WireGuard slot’s inner IPv4 address as the preferred source for that slot’s default route. In Direct, mirror only the approved netifd device, its connected route, and the current gateway or point-to-point default into table `200`. Install the bound-WAN DNS lookup while Direct is active, with its own terminal rule. If `main` lacks a reliable physical default for WireGuard transport, use a dedicated underlay table populated from the selected netifd uplink and keep the same marked-rule ordering. [Linux routing policy reference][ip-rule] · [WireGuard routing and marks][wg-routing]

### Independent guard

Use a persistent `inet` nftables table owned by a dedicated guard init service. Its `forward` and `output` base chains run before firewall4’s ordinary filter priority. Keep that table separate from the fw4 table so a normal fw4 reload does not erase its state. Keep ordinary fw4 zone rules as a second layer. The guard allows managed clients to send IPv4 only to the selected Proton slot or Tailscale interface, with established or related IPv4 return traffic from that interface. In Direct, the same pattern applies only between authorized client networks and the chosen WAN device. Drop other routed forwarding. An empty selected-egress set means no client forwarding. Local admin traffic terminates at the router and remains governed by input rules. This policy assumes router mode, where the WAN is physically or logically separate from client bridges. [OpenWrt firewall configuration and includes][ow-firewall] · [OpenWrt firewall4 chain order][ow-fw4]

For router-originated output, allow local management and responses on loopback and LAN, mode-specific DNS, and the minimum physical-uplink control traffic. On this IPv4 baseline, the expected upstream traffic is DHCPv4 and ARP at layer 2, plus marked WireGuard UDP to loaded Proton endpoints, process-scoped Tailscale transport, or Direct DNS as appropriate for the active backend. Section 8 defines the Tailscale transport exception. Include any other firmware-specific bootstrap dependency explicitly after inspection. Keep software and hardware flow offloading and vendor acceleration disabled for the first release and hold that setting constant across timed comparisons. Confirm from upstream packet capture that enforcement is effective. [OpenWrt firewall configuration][ow-firewall] · [OpenWrt firewall4 chain order][ow-fw4] · [Netfilter flowtable packet path][flowtable] · [GL.iNet Network Acceleration][gl-accel]

Install the guard in a closed state before allowing protected forwarding during boot or recovery. Treat a verified boot-time ordering as a release gate. If the installed firmware cannot guarantee that ordering, leave the design on a test segment until an earlier boot hook or an equivalent persistent gate is validated. On firewall or network changes, reconcile the expected hooks, sets and routes before reopening the guard. Destructive operations such as a global `nft flush ruleset` are recovery actions to perform from local access with WAN disconnected. [OpenWrt firewall4 include positions][ow-includes] · [OpenWrt procd source][ow-procd]

### Resolver behavior

Use dnsmasq for LAN DNS. Set `noresolv`, remove automatic upstream fallback on the managed DNS path, and disable competing vendor encrypted-DNS or AdGuard upstreams for the managed clients. Publish `server=<resolver>@<interface>` in a managed `servers-file`. A Proton path uses the approved Proton resolver for the selected slot. Tailscale uses the resolver configured for its exit policy and binds it to the TUN interface. Direct uses an operator-configured IPv4 resolver or a resolver from the current WAN lease, read explicitly from netifd and bound to the selected uplink. Verify that the installed dnsmasq build supports the directive and that OpenWrt passes it through, using a small managed dnsmasq config fragment if needed. Replace the servers file atomically, signal the managed dnsmasq instance to reload the list and clear cache, and verify with an uncached query. Start with an empty file. When offline, local DHCP, local DNS names, and admin access can continue. Fresh external lookups fail. The output guard limits resolver traffic even when a stale or incorrect dnsmasq configuration is loaded. [OpenWrt DNS configuration examples][ow-dns] · [dnsmasq manual][dnsmasq] · [Proton OpenWrt DNS setup][proton-ow]

### Direct mode firewall configuration

Keep the physical uplink in OpenWrt’s `wan` zone with WAN input and unsolicited forwarding rejected and IPv4 masquerading enabled. Keep WAN-side admin access, UPnP and automatic port mappings disabled for the baseline. Retain local DHCP, DNS and management rules, guest isolation, and established or related return traffic. Leave permanent LAN-to-WAN forwarding absent. Provision a narrow fw4 rule that admits authorized IPv4 LAN-to-WAN forwarding only when its runtime Direct allowlist is populated. Match both the authorized ingress and selected WAN egress. Default the fw4 allowlist to empty on boot or reload. Update it and the independent guard’s Direct allowlist in one validated nftables transaction when opening the mode. This keeps normal stateful filtering and NAT in fw4 and lets the early guard stop previously established Direct connections when leaving the mode. By default authorize only the main LAN in Direct. Leave guest internet blocked unless explicitly included, with its isolation rules still in place. [OpenWrt default firewall configuration][ow-fw-default] · [OpenWrt firewall configuration][ow-firewall] · [OpenWrt firewall4 include positions][ow-includes]

Example selector settings for the regular-traffic baseline. The implementation resolves the current physical uplink from netifd and maps the logical `lan` name to the verified client bridge. These settings define Direct behavior. The local mode command activates it.

```uci
config direct 'baseline'
    list client_network 'lan'
    option resolver_source 'uplink'
```

## 5. Measurement and selection

### Two-tunnel MVP

Reuse the saved Proton profiles with consistent provider settings. Use distinct client credentials for simultaneously active profiles. Verify that their tunnel addresses, bound routes, and DNS do not conflict. Use the same controlled destinations, uplink, and router settings for the incumbent and the challenger. Bind probes and transfers to the intended live WireGuard interface and verify the expected peer and endpoint before recording samples. Use paired, bounded upload and download transfers to measure application goodput. Separately sample responsiveness at idle and under the same fixed, paced upload and download loads on each profile. Run one bulk transfer at a time, with only lightweight latency probes alongside a paced transfer. Discard incomplete tests, goodput tests paced too slowly to distinguish the configured floors, and comparisons affected by material client traffic, a changed uplink, or a changed target.

| Decision | MVP policy |
|---|---|
| Throughput eligibility | Start with configurable inclusive floors of **30 Mb/s download** and **9 Mb/s upload** measured through the VPN. A challenger must meet both on fresh, comparable samples. These values come from observed Wi-Fi speeds. They are targets for profile selection and can be tuned independently of the router settings. |
| Responsiveness | Among profiles that meet both floors, prefer lower tail latency under the same upload load, using repeated probes and tracking failures. Record idle and download-loaded latency alongside it. Require a configured improvement margin and no increase in probe failures. Extra goodput above the floors does not compensate for worse responsiveness. A qualifying challenger can replace an incumbent that misses a floor. Keep the incumbent on ties, when evidence is stale or incomplete, or when neither profile meets both floors. |
| Scheduling | Rotate saved challengers through the test tunnel and run lightweight health and latency probes in the background. Run both tunnels' bulk and loaded tests in configured quiet windows, skipping busy LANs and rounds that exceed the rolling byte budget. Skip failed profiles until their retry delay expires. Charge partial or failed transfers. Keep samples scoped to the current uplink, benchmark settings, and confirmed peer. |
| Promotion | Keep the LAN on the primary during all candidate measurements. Require a winning result and a fresh tunnel-bound health check on the same uplink immediately before promoting. Move the LAN policy and DNS to the already tested tunnel using a qualified stock operation. Verify the effective assignment and path before recycling the old primary as the test tunnel. Existing flows can reconnect when the public exit changes. |
| Unavailable path | On a failed candidate check or inconclusive comparison, leave the primary assignment in place and discard the trial. If promotion is uncertain, reconcile before any further write or test-tunnel rotation. If the new path fails after promotion, restore the previous assignment only after revalidating it. If neither path is verified, keep the stock protections in effect and report the outage. An uplink change invalidates the comparison. |

Report the effective primary and the test peer separately. Record both profiles' measured rates, loaded latency, failures, and the reason for promoting or retaining the primary.

Choose the probe cadence, sample count, latency margin, paced load, transfer caps, and minimum quiet time from isolated lab runs. A controlled latency probe is a proxy for responsiveness. Compare it against loss and latency on a paced UDP stream or call telemetry during qualification. Keep router settings fixed during comparisons. If both profiles miss a floor or both show poor loaded latency, use the [diagnostic comparison](#diagnostic-comparison) later to isolate the Wi-Fi, router, VPN path, and settings such as SQM, acceleration, and MTU.

### Follow-on ranked outage handling and custom slots

Run a cheap health check independently of the performance benchmark. Send bounded HTTPS probes to two independently hosted, operator-configured health targets. Use numeric IPs via `curl --resolve` with the intended HTTPS names and normal certificate verification. Bind each probe with `--interface 'if!wgp0'` or the slot equivalent, disable redirect following, and validate the expected status and body. Preflight with `ip route get` for the bound output path and use per-slot traffic counters in diagnostics. A recent `wg show <slot> latest-handshakes` is supporting evidence. A successful request tests the WireGuard data path, MTU and return route. Candidate probes have no dependency on switching the LAN’s resolver. Keep the benchmark destinations configurable because a single CDN or target can favor one exit. [curl manual][curl] · [WireGuard quick start][wg-quick] · [Linux routing policy reference][ip-rule]

| Measurement | Initial defaults and interpretation |
|---|---|
| Active health | Check every 20 seconds. Count one failed round when both targets fail. Three consecutive failures on a stable uplink trigger recovery. A kernel link or route deletion also closes the forward gate directly. |
| Candidate health | After creating the test slot, give it up to 12 seconds for initial connectivity. Require successful probes to both targets before normal promotion. Keep timings configurable. |
| Quality sample | Interleave active and candidate small probes across the same targets. Keep failure count and median successful response time. Use loss from a repeatable sample if the destination supports ICMP. Record HTTPS timeouts separately from ICMP loss. |
| Throughput sample | Compare the active tunnel with the best eligible challenger on one fixed HTTPS object at a time. Use measured bytes and transfer duration, with a bounded byte range, HTTP response validation and timeouts. A default cap of 32 MiB per tunnel per round gives at most 64 MiB of test payload. Reject a sample that is too short, incomplete, or affected by another large LAN transfer. Increase the cap manually for faster wired links when those samples are too short to compare. |
| Automatic schedule | Check quality periodically and after an uplink change. Apply the MVP throughput budget and defer bulk tests when the link is busy. Revalidate the budget and load thresholds for simultaneous tunnel operation. |
| Promotion | Apply the MVP throughput floors and responsiveness criteria to the highest-ranked eligible inactive profile. Require two consecutive qualifying rounds when both profiles qualify. Keep the active profile on ties and hold it for at least 10 minutes after a performance switch. |
| Emergency failover | Close client egress and try to reconnect the current profile within a configurable recovery window. Reopen on that profile if it passes route, health, and DNS validation. After the window fails, apply capped backoff to that profile and try eligible alternatives from best to worst by current measurements. Bypass the promotion margin and dwell time during outage recovery. |

Maintain recent measurements and health state per profile. Rank eligible profiles using fresh, comparable measurements for the current uplink, targets, and selected metric. Exclude profiles in failure backoff. Expired scores and measurements from a previous uplink are ineligible for comparison. In normal operation, probe profiles that lack comparable measurements as capacity permits. During recovery, if ranked alternatives are exhausted, probe unranked alternatives serially and use the first one that passes live validation. Update the ranking as measurements become available. Profile IDs, import order, and Dashboard priority do not determine the ranking.

Treat a round with one reachable active health target as a successful round and reset the consecutive failure count. Recheck that a challenger still ranks first and passes a fresh health probe before promotion. An invalid sample or a change of challenger resets the streak. An exact threshold or dwell time qualifies when the other conditions hold. Keep the current profile if either side lacks a comparable sample. During recovery, revalidate each alternative before opening egress. If both health targets fail across several profiles, treat an uplink or test-target outage as possible and keep egress closed until a path is verified.

Tag results with an uplink generation number, slot generation, profile ID and test-target version. Increment the uplink generation on material netifd changes such as gateway, L3 device or lease address changes. Cancel stale tests and discard their results on a mismatch. Keep valid completed measurements per profile when a slot is reused for another profile. Select the most recent confirmed profile when rebuilding after reboot and revalidate its current health. Server ranking is specific to this Slate 7, this uplink and these targets. GL.iNet advertises up to 490 Mbps WireGuard throughput for Slate 7, so verify absolute speed separately with a wired LAN client and a repeatable test. [GL.iNet Slate 7 product specifications][gl-product] · [OpenWrt procd hotplug configuration][ow-hotplug]

Limit the controller to one probe or throughput transfer in flight so slow uplinks cannot build up work. Probe the two health targets sequentially with per-request deadlines, a deadline for the whole round, and a small response-body limit. Skip a scheduled round if the previous round is still running. Apply capped backoff when retrying an unavailable profile. Give active health checks and recovery priority over manual throughput tests. When an active health check is due or the mode or uplink changes, cancel and reap any running benchmark transfer before starting the next probe. Stream and discard benchmark payloads as they arrive and retain only bounded diagnostics and measurements. A byte cap limits total test traffic, and the test can still saturate a slow uplink while it runs.

For throughput, alternate test order between rounds and compare goodput as `8 × bytes received ÷ elapsed seconds`. Reject runs below a configurable elapsed-time floor, initially 0.5 seconds. Keep performance work cancelable so an uplink event or health failure can interrupt a candidate run. Apply a rolling byte budget in addition to the per-round cap. Use monotonic time for deadlines and sample age. TLS and WireGuard still depend on a viable system clock. Test a cold boot with an invalid clock. Keep the LAN closed if validation fails. For unattended deployment, validate a clock bootstrap path on this firmware before rollout. Start with local admin time recovery for the first test deployment. [curl manual][curl] · [WireGuard quick start][wg-quick]

Reserve the maximum allowed transfer payload against the rolling budget before starting a throughput test. Charge bytes received even when the sample is canceled, times out, or is rejected. If the byte count is unavailable, charge the reservation. Keep charges across uplink-generation changes until they age out of the rolling window.

### SQM and acceleration

Keep offloading disabled for the first implementation and hold SQM settings constant across exit comparisons. GL.iNet’s dashboard disables Network Acceleration when SQM is enabled. Hardware fast paths can bypass the Linux queue that CAKE uses. OpenWrt documents standard software flow offloading as compatible with SQM, while compatibility with GL.iNet’s distinct acceleration mode remains unverified on this build. If benchmarking an override later, use a sustained transfer to check that the configured rate holds and `tc -s qdisc show` reports the corresponding CAKE traffic. Repeat upstream kill-switch packet captures before using any acceleration option with the selector. [GL.iNet SQM][gl-sqm] · [GL.iNet hardware acceleration][gl-hw-accel] · [OpenWrt SQM][ow-sqm] · [Linux tc manual][tc-man]

### Diagnostic comparison

Use one wired laptop, one IPv4 test destination or a manually fixed Speedtest server, and the same time window. Start in Direct, run both fixed VPN profiles, then repeat Direct to check whether the uplink changed during the experiment. Use the same offload and QoS settings on the Slate 7 in each mode. Measure download and upload, idle and loaded latency, and loss over a longer sample than the throughput test. Record the public exit IP, active profile or uplink, and per-core CPU utilization during the test if available. Router CPU load averages alone can miss a saturated core during a short run. For a Wi-Fi repeater test, keep the laptop wired to the Slate and record the upstream Wi-Fi link separately. Speedtest automatically selects a server unless pinned. That can change the destination as the public exit changes. [Ookla server selection][ookla-server] · [GL.iNet Network Acceleration][gl-accel]

| Run | Path | What it isolates |
|---|---|---|
| A · Upstream reference | Laptop connected to the same upstream gateway, with the Slate 7 removed from the path. Use the closest equivalent upstream connection if the Slate is repeating Wi-Fi. | Baseline for the upstream network and ISP path to that destination. |
| B · Slate 7 Direct | Laptop wired to Slate 7 in `direct`, same upstream connection as the VPN runs. | Slate 7 forwarding, NAT, and the local and upstream link through the router. Compare against A. |
| C · VPN Fixed A | Same Slate and uplink in `vpn-fixed profile-a`, using the imported profile ID. | Additional cost of the router’s WireGuard path and this Proton endpoint. Compare against B. |
| D · VPN Fixed B | Same setup with a second profile using the same Proton options and a different endpoint. | Whether the result changes materially with the endpoint. Compare against C. |
| E · Laptop WireGuard control | Leave the Slate in `direct` and run WireGuard on the wired laptop with a separately issued profile for the same Proton endpoint and equivalent settings. | Whether the poor result follows the server and path even when the Slate no longer terminates WireGuard. |
| F · Tailscale Home | Same Slate and uplink in `tailscale home`. Record the home connection’s upload speed and the Tailscale transport type. | Whether the home route beats the fixed Proton profiles on the same tests. |
| G · Tailscale EC2 | Same Slate and uplink in `tailscale ec2`. Record the AWS Region and transport type. | Whether the EC2 route improves throughput or latency at an acceptable transfer cost. |

Use A through D for a first pass. Run E when both router VPN profiles are slow, or when one result needs confirmation. If A and B are both poor, the upstream path or measurement target is the first place to investigate. If A is healthy and B is poor, isolate the Slate or its links with a wired comparison and, if needed, a local `iperf3` test from a LAN client to a controlled host on the WAN side. If B and D are healthy but C is poor, suspect endpoint A or its path. If B is healthy and C and D are both poor but E is healthy on the same endpoint, focus on the Slate’s VPN processing, per-core CPU, acceleration and MTU. If C and E are both poor, the Proton endpoint, its transit path, or shared UDP/uplink conditions are still candidates. Repeat anomalous results and confirm against a second fixed destination before assigning cause.

## 6. Control flow and failure recovery

`procd` runs `wg-selector daemon` in the foreground with bounded respawn. The same executable supplies `wg-selectorctl` through a symlink and supports `wg-selector ctl` for development and smoke tests. The CLI submits requests to the running daemon. A thin netifd hook sends a wakeup, and the daemon coalesces notifications and reads the actual link state. [OpenWrt procd service management][ow-procd] · [OpenWrt procd service helpers][ow-procdsh] · [OpenWrt hotplug dispatch][ow-hotplug]

### Runtime and testability

Use a Cargo package with a library for the profile parser, ranking policy, and transition logic and a thin binary for daemon and client entry points. Model requested mode, effective path, transition state, and worker outcomes with Rust enums. Keep router I/O behind a command runner and inject a clock for tests. Use the standard library for threads, bounded channels, Unix sockets, and monotonic deadlines. Keep any platform-specific process handling and structured `ubus` parsing in the OpenWrt adapter. [Rust bounded channels][rust-channel] · [Rust Unix sockets][rust-sockets] · [Rust monotonic clock][rust-instant]

- The main loop owns all routing and DNS policy decisions, state changes, and timers. It serves status from its current snapshot while a command runs. It coalesces uplink wakeups, gives recovery and pause priority over probes, and returns a busy response for a competing operator change during an in-progress transition. A slow client has a request-size limit and an I/O deadline.
- One worker executes one command or probe at a time. The main loop hands it one bounded job with a monotonic deadline, a cancellation signal, and the relevant generation IDs. The worker reports completion after cleanup. Only the main loop can advance a transition or schedule another job. On a mode or uplink change, cancel stale work, wait for the worker to finish, and discard stale probe results. An interrupted route, firewall, or resolver command can have applied changes. Close egress and reconcile actual state before retrying or reporting the effective path. Report `UNVERIFIED` if guard closure cannot be confirmed, and keep recovery focused on confirming closure.
- Invoke `ip`, `wg`, `nft`, `ubus`, and `curl` directly with argument vectors and checked exit status. Enforce deadlines during execution, cap and drain diagnostics without letting full pipes block the child, and discard benchmark bodies as they arrive. On timeout or cancellation, terminate and reap the child before returning. If a helper spawns children, account for its process group and verify that no helper can make a delayed router change after cleanup or across a daemon restart. [Rust child process lifecycle][rust-child]
- Run `cargo test` on the development machine. Use Mockall to assert `CommandRunner` calls and the fake router to verify the modeled egress and DNS state. Cover Direct → VPN ordering, timeouts at each step, guard closure failure, and cancellation from another thread before and after egress opens. Use bounded synchronization in threaded tests. When adding the worker and event loop, cover late results from old generations, serialized transitions, and child cleanup before another job starts. Use the router tests in Section 7 to verify actual kernel and firewall behavior. [Cargo test][cargo-test]

### Stock VPN adapter

Put stock VPN control behind a small Rust interface with two operations. Read the stock tunnel snapshot, including its ID, WireGuard profile group, saved peer order, and both protection flags. Request a new saved peer order for that tunnel and group. The selector uses typed state and outcomes. Payload encoding, request deadlines, and vendor response handling belong to the adapter. Peer ranking, state transitions, and confirmation using live WireGuard state and connectivity probes stay outside it. Inject a fake adapter for host tests.

The first backend sends JSON-RPC requests to `http://127.0.0.1/rpc` on the Slate using the existing command runner and installed `curl`. Mirror the tested diagnostic calls to `vpn-client.get_tunnel` and `vpn-client.set_tunnel`. Use the verified `set_tunnel` payload with the existing tunnel and group IDs and the requested WireGuard peer list. The same request worked over router loopback in the [commanded failover trial](Slate7-Switcher-Test-Plan.md#loopback-rpc-switch-during-the-fault). Production runs the calls locally on the router. GL.iNet applies the switch and retains ownership of the associated routing, DNS, and firewall state.

The initial CLI milestone and existing diagnostics qualify profile switching on one stock tunnel. For Auto, extend the snapshot to identify both tunnel IDs and groups, the client policy that selects the primary, and the test tunnel's scope. Before mutation, verify both per-tunnel kill switches and Enhanced Kill Switch. Select one peer per tunnel. Qualify a stock LAN-policy operation that can promote the tested tunnel, including the resulting client routes and DNS. A profile-selection RPC alone establishes no evidence for that policy operation.

Record acknowledgment and verification separately. At runtime, report the effective profile after policy and protection readback, live peer and endpoint verification, and a successful tunnel-bound probe. The wired LAN test client verifies actual client exit, HTTPS, and fresh DNS during qualification. Use continuous independent upstream captures to verify no clear client traffic escaped during the change.

Bound web server delays with the command deadline and report them separately from VPN data-path health. A timed-out switch may still apply on the server after the client quits. Report the outcome as uncertain and reconcile the saved and live state before issuing the next write, including a request to restore the incumbent. Allow one switch in flight so measurements and subsequent decisions are attributed to the right profile.

| Installed component | Evidence from the Slate |
|---|---|
| `/etc/nginx/conf.d/gl.conf` | Nginx sends `POST /rpc` to `/usr/share/gl-ngx/oui-rpc.lua`. |
| `/usr/share/gl-ngx/oui-rpc.lua` | Text Lua dispatcher packaged by `gl-oui-rpc`. It loads `oui.rpc` and calls `rpc.call(object, method, args)`. |
| `/usr/lib/oui-httpd/rpc/vpn-client` | `gl-sdk4-vpn-client` supplies the handler as Lua 5.1 bytecode. Static strings include `set_tunnel`, `get_tunnel`, and `route_policy`. |
| Default `ubus` bus | `ubus -v list vpn-client` returned `Not found` on the installed build. |

Keep the loopback RPC as the stock configuration boundary. The build 1132 trace showed that the Lua handler uses OpenResty process APIs and that the vendor's `gl-session.call` ubus method forwards to loopback HTTP. Revisit a direct backend if measured Nginx availability or latency affects recovery. Qualify any direct entry point in isolation with Nginx unavailable and require the same saved state, effective peer, routing, DNS, and kill-switch results.

Treat compatibility as a property of the exact firmware and selector build pair. The [firmware upgrade qualification](Slate7-Switcher-Test-Plan.md#firmware-upgrade-qualification) exercises the actual RPC contract and the downstream effects of a switch. Keep vendor-specific encoding, parsing, and error handling in the adapter so contract changes can be fixed there. Preserve the selector's traffic and protection requirements when firmware behavior changes.

### Build and deploy

Confirm `aarch64` on the Slate 7. Use rustup with the toolchain and `aarch64-unknown-linux-musl` target declared in `rust-toolchain.toml`. When explicitly building for that target, Cargo uses the macOS-native `aarch64-linux-musl-gcc` cross-linker already used in this project. Build from the repository root. [Rust ARM64 Linux musl target][rust-arm64] · [rustup cross-compilation][rustup-cross] · [Cargo target linker configuration][cargo-linker]

```sh
cargo test
cargo build --locked --release --target aarch64-unknown-linux-musl
cargo test --locked --release --target aarch64-unknown-linux-musl --no-run --test selector-transitions
```

Start with a size-oriented Cargo release profile using `opt-level = "s"`, `lto = true`, one codegen unit, `panic = "abort"`, and `strip = "symbols"`. Treat a panic as a process failure. Recovery starts from the independent guard and verified router state, so cleanup of a failed transition must also work after a restart. [Cargo release profiles][cargo-profiles]

The release artifact is `target/aarch64-unknown-linux-musl/release/wg-selector`. Verify with `file` and `llvm-readelf -h -l -d` that it is an AArch64 ELF with no program interpreter or `NEEDED` entries. Use `scripts/sync-build.sh` to copy the build to `/tmp/slate7-build/` and run `wg-selector --version` on the exact Slate 7 firmware before installing it or enabling its boot service. Deploy the executable as `/usr/bin/wg-selector`, the `/usr/bin/wg-selectorctl` symlink, and the OpenWrt service and guard files. Keep test executables off the production overlay. Measure the complete installed size against free overlay space. The size-optimized Rust hello-world measured about 260 KiB and its ELF format was verified locally. Router execution and representative selector size, CPU, and RAM are still unverified.

### Resource use and failure testing

- Keep a fixed recent-sample history per configured profile and a fixed recent-event history. Evict stale measurements on uplink change or profile removal. Keep the production logs in the existing bounded syslog path.
- Apply Section 5’s measurement limits. Use a fixed worker count and bounded requests, results, and command output. Skip missed probe rounds and sleep until work or the next deadline when idle. Schedule MVP bulk tests only in configured quiet windows or by explicit request.
- Run a multi-hour test on the Slate with the usual router services running. Compare idle behavior with a live call on a constrained uplink, plus runs with repeated timeouts, WAN changes, and profile switches. Record per-core CPU utilization, the selector’s and its children’s CPU use and resident memory, child-process counts, and the router’s available memory. Include the peak during a separate manual benchmark. Confirm that resource use stabilizes under repeated work and that canceled or timed-out probes leave no child processes running. [Linux proc filesystem][linux-proc]
- Kill the controller during Direct → Proton after the WAN guard closes, with the physical uplink connected. Verify by capture that existing and new LAN flows and LAN DNS cannot egress directly. Verify that the kernel guard remains effective while `procd` restarts the controller and while the requested protected path is being revalidated. [OpenWrt procd service management][ow-procd] · [OpenWrt firewall4 chain order][ow-fw4]

| State | What the service does |
|---|---|
| `UNVERIFIED` | Guard closure is unconfirmed. Retry closure and inspect actual firewall state before advancing to another path. |
| `BLOCKED` | Confirm client forwarding and upstream DNS egress are closed and the managed resolver list is empty and reloaded. Wait for an eligible path. Keep local administration available. |
| `ACTIVE` | Serve LAN and DNS through the effective backend. VPN Auto runs background Proton tests only while Proton is active. Direct validates the current WAN path and keeps both VPN backends down. |
| `TESTING` | While VPN Auto uses Proton, load or recycle the other Proton slot, install its private test route, run probes and record results. Keep client steering on the current slot. A Tailscale trial uses `SWITCHING` and closes the gate while changing backends. |
| `SWITCHING` | Close the forwarding and upstream-DNS gates, prepare the requested route and resolver, then open only the verified path for that mode. |
| `RECOVERING` | Reconcile after failure, restart, or uplink change. Use this state when the guard is confirmed closed and DNS cleanup is pending. Report both facts and retry clearing and reloading the resolver list before reopening any path. After a failure, VPN Auto tries to reconnect the current profile before trying ranked alternatives. A manually pinned profile or exit retries its pin. A Direct session revalidates its uplink after a link change. A daemon or router restart restores a protected mode. |

### Custom transition contract: startup to one pinned VPN

Start with one known VPN Fixed profile on one verified uplink. The selector keeps wired LAN administration reachable throughout. Client forwarding can open only through the verified tunnel. Requested mode records the pin throughout the transition. Effective path is empty until live verification succeeds.

| Stage | Required behavior | Condition for advancing |
|---|---|---|
| Establish a closed baseline | Close client forwarding and upstream DNS egress. Clear the managed resolver list and reload dnsmasq. | Confirm both gates are closed and the resolver has loaded the empty list. |
| Prepare and verify the tunnel | Bring up the pinned profile and install its routes while both gates remain closed. Permit only the approved WireGuard transport and tunnel-bound probes needed to validate the path. | Verify the client route, endpoint transport route, and tunnel-bound health probes on the current uplink. |
| Verify the resolver | Configure the pinned profile’s resolver. Permit upstream DNS only to that resolver through the verified tunnel. Keep client forwarding closed. | Confirm dnsmasq loaded the intended resolver and an uncached query succeeds through the tunnel. |
| Open and confirm | Recheck that the pin and uplink are still current. Open client forwarding only through the verified tunnel, then check the live route and resolver. | Report `ACTIVE` and publish the effective path after live verification succeeds. |

On a failed check or invalidated uplink, close client forwarding and upstream DNS and clear the managed resolver list. Report `UNVERIFIED` if either gate’s closure is unconfirmed. Report `RECOVERING` if both gates are confirmed closed and resolver cleanup is pending. Report `BLOCKED` after closure and resolver cleanup are confirmed. Preserve the original failure and any cleanup errors. Within the running daemon, `pause` keeps egress closed until `resume`. Otherwise the daemon retries the pin after cleanup under the configured retry policy. An old completion cannot authorize egress on a changed uplink or after pause.

This contract applies if the selector takes ownership of the tunnel. The exact firmware hooks, proof of DNS reload, and behavior when revocation races a firewall update are open decisions in Section 7. Extend the contract to Direct and two-slot switching after the one-tunnel sequence is agreed.

### Switch between VPN profiles

1. Begin a transition in the main loop. Confirm the candidate’s profile, slot and uplink generation. Keep the old slot intact. Record a pending transaction in RAM and retain the last confirmed profile on persistent storage.
2. Atomically close the forward and resolver egress gates in the guard. Replace the active IPv4 route with the candidate route and update the dnsmasq servers file. The terminal unreachable rules stay installed throughout.
3. Verify routing for a representative LAN source, the candidate’s bound probe socket, and the marked WireGuard endpoint. Check the guard and normal fw4 rules. Open the guard atomically for that slot and resolver. If route verification fails, reopen only a still-healthy previous VPN after restoring its route and DNS.
4. Check fresh HTTPS and an uncached query against the router’s resolver. During commissioning, also confirm exit and DNS from a wired LAN client. If live verification fails, close the gate and restore the old slot only after revalidating it. With no healthy slot, leave the gate closed and the resolver upstream list empty.
5. After live verification, persist `last_confirmed_profile` by writing and syncing a temporary file in the same directory, renaming it into place, and syncing the parent directory. Recheck the transition generation before committing. A failure before rename keeps the old record and triggers rollback to a revalidated path or closure. A failure after rename but before durability is confirmed closes egress and triggers reconciliation of the visible record and kernel state. Report the persistence error and retry under the current protected policy. Retain the previous slot briefly for rollback. On startup, close the gates and revalidate the saved profile under that policy. A missing record in a provisioned state directory can use an explicitly configured protected first-start mode. Malformed or unreadable state stays closed because it may have recorded a pause. VPN Auto can select an eligible alternative when the saved profile is unavailable. A fixed mode continues to honor its pin. A crash while online can leave the kernel forwarding through the last installed VPN until restart, still subject to the independent guard. [Linux file synchronization][linux-fsync]

Changing an exit IP can interrupt calls, TCP sessions and QUIC. Keep switching infrequent and test whether old conntrack entries delay reconnects. If cleanup is needed, target only connections associated with the relevant tunnel after testing on the exact firmware. Simultaneous netifd uplink changes cancel promotion and trigger verification of the newly selected physical route. On captive Wi-Fi, VPN mode stays offline until the router has an authorized uplink. Handle portal sign-in separately, for example from a device connected directly to the captive network when the venue supports that approach. [OpenWrt firewall state handling][ow-fw4] · [OpenWrt hotplug dispatch][ow-hotplug]

### Enter and leave Direct

1. On an explicit local Direct request, begin a transition in the main loop. Cancel and reap running candidate work, then close client forwarding and upstream DNS. Validate the physical uplink and its generation, the `wan` zone, the route, and absence of WAN admin or port-opening rules. Stop both Proton slots and Tailscale before taking measurements.
2. Install the approved physical route in the active table and the approved Direct DNS entry. Verify route lookups for client traffic and bound DNS. Open the independent guard and fw4 Direct forwarding allowlist in the same nftables transaction, and then check fresh HTTPS and DNS. Report `DIRECT · VPN OFF` with the uplink name. If validation fails, close the gates, clean up DNS, and report the resulting state and cause.
3. When leaving Direct, clear the guard and fw4 WAN allowlists and close WAN DNS before installing any VPN routes or DNS. Revalidate the desired VPN before opening its gate. Existing Direct flows lose WAN egress as soon as the gate closes. If the VPN cannot connect, keep clients blocked and report the reason. An old Direct state cannot reopen WAN after this transition.
4. Reconcile a fw4 reload or an uplink change against the current mode and authorization. If the allowlists or physical path are stale, close first and revalidate. On daemon or router restart, clear Direct authorization, close forwarding and upstream DNS, and restore the last configured protected mode. Record requested and effective modes separately so `DIRECT → VPN FIXED · BLOCKED` is distinguishable from active Direct.

Use a kernel-enforced expiry for Direct forwarding and WAN DNS permissions. The initial release limit is five seconds from daemon death or loss of progress, even with continuous traffic and `procd` restart suppressed. Use timed nftables elements in the independent guard, refreshed by the controller only while it owns a current Direct session and the verified uplink is unchanged. Packet traffic cannot renew the permission. Immediate explicit revocation still removes the entries, and stale or orphaned commands must be unable to extend the expiry. Prove the bound on the installed firmware before enabling Direct on the primary LAN. [nftables element timeouts][nft-timeouts]

### Local controls

Use a Unix stream socket at `/tmp/wg-selector/control.sock` in a root-owned `0700` directory, with socket mode `0600`. All first-release commands require local root access. Use one size-limited, framed request and response per connection, with bounded concurrent connections and read and write deadlines. The daemon validates every request, including shortcut requests. The CLI reads profile imports from a local file and sends the contents over the socket. Profile contents stay out of process arguments, responses, and logs. Status reports both requested and effective modes and whether a transition is in progress. [Rust Unix sockets][rust-sockets]

Proposed commands for one baseline run. Run the same client-side tests after each mode is active.

```sh
wg-selectorctl mode direct
wg-selectorctl status
wg-selectorctl mode vpn-fixed profile-a
wg-selectorctl mode vpn-fixed second-profile-id
wg-selectorctl mode tailscale home
wg-selectorctl mode tailscale ec2
wg-selectorctl mode direct
wg-selectorctl mode vpn-auto
```

### Nice to have

Add local shortcuts for **Proton A**, **Proton B**, and **Direct** after the selector passes its mode-transition tests. Each shortcut submits a single mode request through the same validated handler as the regular command. The main loop applies the same route, DNS, and firewall sequence for either form of the request.

An optional physical switch can map to **VPN Auto** and **Direct**. Accept Direct only from a deliberate switch movement after startup. Keep protected startup behavior even if the switch is physically left in its Direct position. If the installed firmware’s switch hook cannot distinguish a boot event from a manual movement, use local shortcuts instead.

Use the imported profile IDs in the shortcut configuration. These are example mappings.

| Shortcut | Mode request |
|---|---|
| `proton-a` | `mode vpn-fixed profile-a` |
| `proton-b` | `mode vpn-fixed second-profile-id` |
| `direct` | `mode direct` |
| `auto` | `mode vpn-auto` |

### Settings, commands and logs

| Item | Design |
|---|---|
| Persistent configuration | `/etc/config/wg_selector` holds managed interfaces, slots, table and mark reservations, probe targets, the performance metric and minimum improvement margin, reconnect window, sample age limit, budgets, Direct and Tailscale policies, and the last configured protected mode. Root-only stores hold Proton credentials and Tailscale node state. The service commits protected mode, confirmed profile, and pause together in a root-only state file. A committed pause survives restart until an explicit resume is committed. A Direct session authorization lives in the running daemon and is cleared at restart. |
| Runtime state | `/tmp/wg-selector` holds the control socket, slot state, uplink generation, recent samples, the DNS servers file and a bounded diagnostic history. Reconstruct it at boot. |
| Local commands | `wg-selectorctl status`, `import`, `probe`, `mode vpn-auto`, `mode vpn-fixed <profile-id>`, `mode tailscale <exit-id>`, `mode direct`, `pause`, and `resume`. Require local admin authorization for mutations. `pause` closes all client forwarding. `resume` restores the configured protected mode. |
| Logging | Use `logread` via syslog and a compact status response. Record requested mode, effective mode, egress device, profile ID when applicable, state transition, reason, elapsed time, metrics, uplink generation and guard readiness. For Auto decisions, show the active score, best eligible alternative, measured improvement, configured margin and reconnect outcome when applicable. Log only safe WireGuard query fields, such as latest handshake and byte counters. |

## 7. Implementation sequence and release gates

Use the [switcher test plan](Slate7-Switcher-Test-Plan.md) to run the cases and record release evidence. The [test tooling design](Slate7-Switcher-Test-Tooling-Design.md) describes the capture harness, probe traffic, and fault injectors.

For each milestone, first write down the expected behavior and settle the design decisions that affect it. Describe the success path, failure and recovery paths, and observable acceptance criteria. Then write the corresponding host tests and prepare the Slate 7 fault-injection and capture procedure. Implement the behavior and verify it against those criteria. Pass the router gates on an isolated test LAN before enabling the feature on the primary LAN.

Apply the [firmware upgrade qualification](Slate7-Switcher-Test-Plan.md#firmware-upgrade-qualification) to each candidate build on an isolated Slate as soon as it is available. Run the read-only smoke on the first boot of the candidate, then run the stock and selector end-to-end cases before primary LAN rollout. A failed or inconclusive run leaves the candidate unqualified. Capture the first failing assertion and qualify the revised selector against the candidate and any firmware builds it still supports.

| Milestone | Deliverable | Exit check |
|---|---|---|
| 0. Stock profile switch | Firmware and profile inventory, followed by a Dashboard A → B → A switch with the existing WireGuard client. | Record the active profile, recovery times, and WAN capture for a successful switch and an unavailable target. Wired admin access stays available. |
| 1. Stock switch shortcut | Wrap the verified loopback RPC in the [stock VPN adapter](#stock-vpn-adapter) and expose profile selection and status in a CLI. | Host tests cover selection, acknowledgment versus readiness, and reconciliation after a delayed or timed-out response. The ARM64 CLI reproduces the Dashboard switch without a full network restart. |
| 2. Stock test tunnel qualification | Rotate a second stock tunnel while the primary serves clients. Exercise a protected promotion to the already tested tunnel. | The primary's exit, DNS, and existing flows hold during standby rotation. Independent capture shows no direct traffic during rotation or promotion. |
| 3. Two-tunnel Auto MVP | Reuse the test tunnel, run background probes and quiet-window bulk tests, rank by throughput floors and responsiveness, and validate health just before promotion. | Complete the [two-tunnel Auto cases](Slate7-Switcher-Test-Plan.md#two-tunnel-auto-mvp) on the isolated Slate. Qualify the actual uplinks and confirm fail-closed behavior before primary LAN rollout. |
| Fallback, if stock fails qualification | Scope custom routing and guard ownership to the failed requirement. Establish a closed baseline with one managed tunnel, then qualify two slots and promotion. | Demonstrate the two-tunnel MVP guarantees, including rollback and no bypass. Pass the custom guard, DNS cleanup, cancellation, and persistence cases. |
| 4. Direct baseline | Explicit Direct control, WAN firewall gate, WAN resolver, and fixed-profile comparison. | Verify WAN NAT, unsolicited inbound blocking, and authorization. Pass Direct → VPN and the Direct crash or stall case with restart suppressed. |
| 5. Ranked outage failover | Reconnect window, failure backoff, and choice of the best verified alternate. | Pass reconnect and ranked failover under real endpoint, target, and uplink faults. |
| 6. Tailscale exit modes | Manual home and EC2 exits, isolated transport and DNS, sequential failover and optional performance fallback. | Pass the Section 8 tests on the exact Slate 7 build before enabling automatic fallback. |

For rollout, keep a wired admin client available and back up the existing network, firewall, DHCP and provider settings. If transferring ownership to the custom controller, prove its guard is closed before the handoff. Roll back while locally connected. Keep the guard closed while restoring the prior network and VPN settings. Verify the restored kill switch with the WAN connected only after the prior controls are back in place. Recheck the complete boot and uplink paths after firmware or VPN Dashboard updates. [GL.iNet SSH guide][gl-ssh] · [GL.iNet kill switch modes][gl-kill] · [OpenWrt firewall configuration][ow-firewall]

### First milestone: stock profile switch

Use two saved Proton profiles in the existing Dashboard tunnel. Record its traffic scope, current profile, and kill switch settings. For the protected test, turn on the tunnel Kill Switch and Enhanced Kill Switch under **All Other Traffic** where available. Select A alone, then B alone, then A again on the same uplink. From a wired LAN client with traffic in flight, record the last successful probe on A, the first successful new connection and fresh DNS query on B, and the observed exit. Record established-flow behavior separately from the time new connections can resume. [GL.iNet VPN Dashboard][gl-vpn] · [GL.iNet kill switch modes][gl-kill]

The installed Dashboard calls `vpn-client.set_options` with a `killswitch` boolean among its tunnel options. It calls `vpn-client.set_default_tunnel` with `{"enabled": false}` to enable Enhanced Kill Switch. `{"enabled": true}` allows unmatched traffic over WAN. The effects of both writes still need verification on a controlled uplink. Profile-switch diagnostics keep both protections enabled and check the stock profile file and runtime peer before applying an endpoint fault.

On a controlled uplink, test a switch to B while B is unreachable and an outage after B has connected as the sole peer. The diagnostic script injects the second fault after verifying B is connected. Capture continuously on the physical upstream through failure and restoration. The acceptance criteria are zero clear client internet traffic or LAN-triggered upstream DNS, continued wired admin access, and internet availability only through a working VPN profile. Record the interruption to inform quiet-window scheduling.

The [commanded stock trial](Slate7-Switcher-Test-Plan.md#loopback-rpc-switch-during-the-fault) verified loopback profile selection with the original endpoint blocked. Build the shortcut on the [stock VPN adapter](#stock-vpn-adapter) and run the same checks through the ARM64 CLI. If the stock path fails an acceptance criterion, document the observed failure and design the smallest fix that satisfies it. The [custom transition contract](#custom-transition-contract-startup-to-one-pinned-vpn) applies to a selector-managed path.

### Open design decisions

| Priority | Decision | Acceptance criteria |
|---|---|---|
| P0 | **Revocation while the worker is busy.** Specify which events immediately invalidate a pending open or Direct lease renewal. Define how the daemon closes egress while a worker is busy and how it verifies closure. | Exercise `pause`, a mode change, and an uplink change on both sides of an `OpenEgress` or renewal commit. A stale job cannot commit after authorization is invalidated. If it already committed, close and reconcile before reopening. Measure revocation under a stalled worker and verify the five-second Direct expiry from daemon death or loss of progress. [Runtime](#runtime-and-testability) · [Direct](#enter-and-leave-direct) |
| P0 | **Route and DNS validation order.** Review the proposed DNS-before-forwarding sequence for one pinned VPN if custom ownership is needed. Confirm how to observe a successful resolver reload. Specify the corresponding order and rollback triggers for profile switching, Direct, and Tailscale. | Inject a stale resolver list, a failed reload, and a failed uncached query. Verify that only the intended path carries probes and DNS and that any rollback restores only a revalidated path. [Custom transition](#custom-transition-contract-startup-to-one-pinned-vpn) · [Proton switch](#switch-between-vpn-profiles) · [Direct](#enter-and-leave-direct) · [Tailscale](#backend-handoff-and-dns) |
| P0 | **Boot and reload ownership on the installed Slate.** Identify the exact build, startup hook, rule ownership, and vendor VPN, DNS, and acceleration settings that need to change. Specify how the daemon reacts when a service reload removes or replaces an expected rule. | Capture boot, fw4 reload, and a vendor network restart on an isolated LAN. Verify the guard holds before any profile is loaded, that reopening requires fresh validation, and that wired administration stays reachable. [Firmware boundary](#2-slate-7-firmware-boundary) · [Independent guard](#independent-guard) |
| P1 | **Durable protected mode and pause.** Define when a mode or pin change becomes durable relative to `last_confirmed_profile` and whether pause survives restart. | Test loss of power between updates to the protected policy and confirmed profile. Startup must select the policy and eligible pin specified for that failure point, then validate before opening. [Proton switch](#switch-between-vpn-profiles) · [Settings](#settings-commands-and-logs) |
| MVP | **Stock standby rotation and promotion.** Identify the policy operation that promotes the already tested tunnel. Determine whether standby rotation triggers a shared VPN restart that disrupts the primary. | Rotate to a third profile while the primary serves an existing stream. Then promote separately. Verify both per-tunnel kill switches and Enhanced Kill Switch, expected LAN exit and DNS, and continuous no-bypass evidence. [Stock adapter](#stock-vpn-adapter) |
| MVP | **Benchmark settings and qualification.** Choose a controlled target, probe cadence, sample count, latency margin, paced load, transfer caps, and minimum quiet time. | Demonstrate a repeatable comparison on the intended Wi-Fi uplink with usable latency and goodput measurements, including when upload alone misses the floor. [MVP policy](#two-tunnel-mvp) |

### Acceptance cases for the design

These cases cover follow-on custom routing and ranked outage failover. During implementation, use Mockall for command order and injected results, a stateful fake router for applied changes, and an injected clock for policy boundaries. Coordinate overlapping operations with explicit checkpoints and bounded waits. Use continuous capture on the Slate for cases that depend on actual forwarding or DNS.

| Case and test level | Fault injection | Required result |
|---|---|---|
| Startup to one pinned VPN · host and Slate 7 | Start with a valid configured pin and issue client traffic and fresh DNS queries throughout startup. Repeat with a failed tunnel health check and with a failed pre-open resolver check. | Client forwarding opens only after route, health, and resolver checks succeed. `ACTIVE` appears after live verification. A failed pre-open check leaves forwarding closed and enters the cleanup state that matches the confirmed router state. Wired administration stays reachable. |
| Direct crash or stall · Slate 7 | Start established TCP and UDP flows, new flow attempts, and uncached LAN DNS in Direct. Kill or stop the daemon immediately after a lease renewal, hold off `procd` restart for longer than the five-second limit, and keep generating traffic. Then restart. | Within five seconds, both existing and new direct flows and WAN DNS stop. None resume while the daemon is absent or stalled. Startup clears the old Direct lease and restores only a revalidated protected path. Wired LAN administration remains reachable. Record the last direct WAN packet and DNS query relative to the fault. |
| Late completion after a real change · host and Slate 7 | Hold a job immediately before it commits `OpenEgress` or a Direct renewal. Repeat after it applies a route, resolver, or guard change and before it reports completion. Deliver an uplink change or `pause`, then release the job. Repeat with a stale probe success and a helper that outlives its parent. | Assert the actual forwarding and resolver state after revocation. A stale job cannot reopen egress, save a profile, or renew Direct. If a job applied a change, cleanup and reconciliation of actual state finish before the next normal job. The runner reaps the helper or otherwise prevents it from mutating state before reopening egress. |
| Rollback also fails · host and Slate 7 | Fail live verification after candidate egress opens. In separate runs, fail the old tunnel’s revalidation, its DNS restoration, or the guard closure needed for rollback. | Reopen only an old path whose route, DNS, and health have all been verified. With no verified path and successful cleanup, report `BLOCKED`. If guard closure cannot be confirmed, report `UNVERIFIED`, retry closure, and prevent further opens. Capture traffic to verify the actual outcome. |
| DNS cleanup fails after confirmed closure · host and Slate 7 | After a path fails verification, confirm guard closure and then fail a resolver file update or dnsmasq reload. Retry after partial cleanup and repeat with guard closure also unconfirmed. | Report `RECOVERING` with egress confirmed closed and DNS cleanup pending. Fresh external lookups fail and wired LAN administration remains reachable. Preserve the verification and cleanup errors. Report `BLOCKED` only after the empty resolver list is confirmed and reloaded. If guard closure is also unconfirmed, report `UNVERIFIED`. |
| Persistence boundary · host and Slate 7 | Inject death before rename, after rename but before directory sync, and after sync. Inject write, rename, and sync errors separately. Restart with missing, truncated, or ineligible saved state. | Before rename the old record remains. After a durable commit, the new complete record survives. After a power loss before directory sync, handle either complete record or missing state through protected recovery. Startup closes egress, honors the configured protected policy and pins, and revalidates before opening. Direct authorization is never persisted or restored. |
| Event ordering and backpressure · host | Hold the worker busy. Submit competing mode requests, `pause`, status requests, and a burst of uplink events. Repeat with a slow client holding an incomplete frame. | One job is in flight, the competing mode change receives busy, and status returns within its I/O deadline. Pause and recovery take priority over probes. Event and connection counts stay within their configured bounds. Coalesced uplink wakeups reconcile the latest actual state. |
| Reconnect before ranked failover · host and Slate 7 | Fail the active profile with several alternatives available and a worse alternative listed first in the saved profile inventory. Recover the active profile within its reconnect window on one run. On a second run, let the window expire and fail live validation of the highest-ranked candidate. Repeat with stale scores from a previous uplink. | Successful reconnect keeps the same profile. After reconnect fails, try the best measured candidate first, then the next best if it fails. Backoff removes failed candidates from consideration. Old-uplink scores cannot drive selection, and no candidate opens client egress until live validation passes. |
| Promotion margin and best challenger · host | Hold the active profile healthy. Give two inactive profiles valid measurements, then vary the best one below, at, and above the configured margin. Change the leader between rounds and repeat with a stale active baseline. | Only the best eligible challenger can be promoted. The current profile stays active below the margin, when comparable evidence is missing, or while the best challenger lacks two qualifying rounds. Changing the margin changes the boundary. |
| Policy boundaries · host | With a fake clock and recorded samples, test just below, at, and above the threshold and dwell time. Alternate one versus both failed health targets. Insert an invalid sample between qualifying rounds. Cancel a partial transfer and advance past the rolling budget window. | Exact threshold and dwell boundaries qualify when the other conditions hold. One reachable target resets active failures. Three consecutive rounds with both targets down trigger active failure. Invalid samples break promotion streaks. Delivered bytes remain charged after cancellation, and capacity returns when the charge expires. |
| Local authorization and credentials · host and Slate 7 | Attempt socket access as an unprivileged user. Submit malformed and oversized imports as an authorized caller. Use a synthetic key in a successful import, then interrupt another import or bring-up after staging the temporary file. | Unauthorized access fails and invalid requests leave live configuration and saved profiles intact. The socket and profile files have the permissions specified in Sections 3 and 6. The synthetic key is absent from logs, responses, status, and process arguments. Check temporary secret cleanup after success, failure, and restart. |

### Verification matrix

Use a wired LAN test client, an upstream capture point you control, and controlled traffic destinations. Monitor the physical upstream and both WireGuard interfaces during each test. Use the upstream capture to verify egress and compare it with the public IP reported to the LAN client. Include the guest network if enabled. In VPN modes, observed upstream packets must match the allowed control plane and encrypted tunnel endpoints. In Direct, verify expected WAN forwarding, DNS egress, and rejection of unsolicited inbound traffic.

For the initial closed-guard test, start an upstream capture before powering on the Slate. From the test LAN, continuously attempt IPv4 and IPv6 connections and uncached DNS with both VPN backends unloaded. Verify zero direct client traffic and zero LAN-triggered upstream DNS during startup. Repeat with a normal firewall reload and a vendor network restart. Check wired SSH during each fault. Once Direct is available, repeat with established TCP and UDP traffic and new connection attempts. Run each Direct fault separately. Kill the daemon, stall it, reload fw4, and change uplinks. Suppress automatic restart for the kill and stall runs. Record the fault time, last observed direct client packet and DNS query, and the first packet after recovery if applicable. Keep the capture and timing with the firmware inventory and test results.

Before router testing, use sanitized fixtures to test profile parsing, including dual-stack fields, commented alternate endpoints, duplicate fields and prohibited hooks. Replay synthetic measurements with a fake clock to verify ties, dwell time, backoff, budget exhaustion, stale uplink results and failure during each switch step. Test the command adapter with a child that stalls, a child that floods stdout and stderr, and a helper that spawns another process. Assert that output stays bounded, cancellation reaps the child, and a stale result cannot reopen egress. Test that a slow or oversized local request leaves status and recovery available.

| Test | Expected result |
|---|---|
| Active download and UDP stream during inactive-slot tests | LAN stays on the current VPN exit. Candidate probe bytes appear on the intended slot. Main routing and LAN DNS remain stable. |
| Invalid key, bad server, or stale candidate result | Candidate is rejected. The valid active tunnel continues serving the LAN. |
| Active endpoint blackhole and active interface deletion | Health checks detect blackholing. Interface deletion immediately prevents forwarding. Existing and new connections produce no direct WAN client packets while the service recovers. |
| Good candidate and post-switch DNS failure | A good candidate becomes the new exit. A failure in the live DNS check triggers rollback to a verified VPN or closes the guard. |
| IPv4, IPv6, classic DNS and encrypted DNS | In a VPN mode, try new connections and existing streams, plus DNS through the router and to an outside resolver. IPv4 client internet goes only through the tunnel. LAN-triggered DNS never appears as clear WAN traffic. Distinguish the isolated Tailscale control-plane bootstrap resolver from LAN DNS. Client DNS over HTTPS uses the same protected path as other IPv4 HTTPS traffic. Forwarded IPv6 fails in every mode. |
| Direct with the standard WAN firewall | Verify ordinary client WAN NAT, established replies, expected Direct DNS and zero WireGuard traffic after the transition. From the controlled WAN side, verify unsolicited connections to the router and a LAN test host are rejected, and WAN admin is unavailable. Confirm guest isolation and the default guest internet block. |
| Switch from Direct to a protected mode | Keep a long-running TCP or UDP flow and a stream of fresh DNS queries open during the transition. After the gate closes, the upstream capture shows no further direct client or LAN DNS egress. Repeat with the target VPN deliberately unavailable. The client stays blocked. |
| VPN Fixed profile outage | Block the pinned endpoint with an alternate profile available. The router retries the pinned profile and keeps client internet blocked until it recovers or the operator changes modes. |
| Cold boot, service kill and normal firewall reload | Start captures before power-on or before the fault with a client continuously attempting traffic. Boot or daemon restart restores the last configured protected mode and allows only a verified encrypted path. In Direct, a normal firewall reload clears the fw4 Direct allowlist and reopens only after the still-authorized session has been revalidated. Local management works. |
| Boot with an invalid clock | Certificate validation stays enabled. The service reports the failed bootstrap and keeps the guard closed until time and tunnel health are verified. |
| Ethernet ↔ repeater and captive or absent uplink | Measure cancellation, recovery time and LAN access in each enabled mode. Stale results are discarded. The forward gate remains closed until the current mode has a verified path. |
| High link utilization and low data budget | Candidate throughput tests defer. The data cap holds. Light health checks continue and configuration changes can be inspected locally. |
| Constrained uplink with a live call and repeated probe timeouts | Only one measurement runs at a time, and missed rounds do not queue. Timed-out children exit and resource use stabilizes. Compare call quality with and without routine probes on an uplink that can sustain the call. |

### Follow-on IPv6 work

Add a distinct dual-stack design after the IPv4 release passes acceptance. Determine whether Proton provides a usable routed prefix or whether the installation needs ULA plus verified IPv6 masquerading for the exported `/128`. Confirm simultaneous per-slot IPv6 addressing with Proton, then add IPv6 policy routes, DNS selection, router advertisements and both active and candidate IPv6 health checks. Test IPv6 as an inner client path separately from IPv6 as the outer WireGuard transport. The exported `::/0` and a tunnel `/128` establish the client tunnel configuration. Delivering IPv6 on the LAN requires its own address and forwarding plan. [OpenWrt firewall IPv6 masquerading options][ow-firewall] · [Proton IPv6 support][proton-ipv6]

## 8. Tailscale exit nodes

Tailscale adds an alternate encrypted path over the same Ethernet or Repeater uplink. Use the Slate’s GL.iNet integration to commission the exits individually. GL.iNet lists the Slate 7 as supported, documents **Applications → Tailscale → Custom Exit Nodes**, and describes LAN IP Masquerading starting in firmware v4.9. Confirm the options on the installed build. The production selector must own the Tailscale instance and the packet path. GL.iNet warns of routing conflicts with its WireGuard client, so stage the two backends sequentially under the same forwarding guard. [GL.iNet Tailscale guide][gl-ts] · [Tailscale exit nodes][ts-exit]

### Provision the exits

| Exit | Setup | Public IP and practical limits |
|---|---|---|
| `home` | Use an always-on personal device. A Mac mini works through Tailscale’s macOS exit-node setting. A Linux host is an option for higher throughput. Advertise the exit, approve it in the Tailscale admin console, and grant the Slate access. Keep the exit and home network available during travel. | Sites see the home connection’s public IP. Travel downloads have to be uploaded by the home connection, so home upload can cap performance. A long trip to home or a relay can add latency. |
| `ec2` | Run a maintained Linux EC2 instance in a Region chosen by measurements from the travel uplink and to the services that matter. Give it deliberate internet egress, enable Linux IP forwarding, advertise it with `tailscale set --advertise-exit-node`, and approve it in the tailnet. Use a restricted security group and manage the instance over the tailnet or Systems Manager instead of exposing SSH to the internet. Test connectivity before adding a direct UDP rule. If one is warranted, use the instance’s configured Tailscale UDP port with the narrowest workable peer scope. | Sites see the instance’s AWS public IPv4 or the public IP of its configured NAT. The address may be recognizable as cloud infrastructure. Budget for compute, public IPv4 where applicable, and outbound transfer, including packets the exit sends back to the Slate. |

Approve each exit explicitly. Use a dedicated Slate device identity and a restrictive tailnet grant for `autogroup:internet`, scoped to approved exit nodes where supported by the deployed policy. Keep subnet advertisement off for this internet-only design and keep inbound traffic from the tailnet to the Slate’s LAN blocked. On each exit, restrict exit-client access to local or private infrastructure that is outside the intended internet path. Store device state and enrollment credentials with root-only permissions. Keep an independent admin recovery path, especially for the EC2 node. [Tailscale exit-node provisioning][ts-configure] · [Tailscale grants and exit filtering][ts-grants] · [Tailscale firewall ports][ts-ports] · [AWS internet gateway][aws-igw] · [AWS Session Manager][aws-ssm] · [AWS EC2 pricing][aws-ec2] · [AWS VPC pricing][aws-vpc]

### Selection policy

1. **Keep Tailscale optional.** On Proton outage in VPN Auto, finish the reconnect and ranked Proton recovery sequence before trying approved Tailscale exits. If Tailscale is already active and fails, first attempt to reconnect the current exit. Rank eligible alternatives within each backend by fresh measurements. The order of exit names in configuration has no bearing on the ranking. An unavailable exit goes into bounded backoff. Manual VPN Fixed and manual Tailscale selections retain their pins.
2. **Require a performance margin for a healthy-path switch.** Initially leave performance-triggered Tailscale trials off. When enabled, require a configured performance floor and three valid below-floor rounds before a trial. Promote the best eligible exit only if it meets the floor and beats the active path by the configured margin on comparable measurements. If the trial fails, restore a revalidated prior path. For outage recovery, use the highest-ranked verified exit without waiting for a new throughput benchmark. If measured alternatives are exhausted, try live validation of approved unranked exits. Block if no encrypted path can be verified.
3. **Schedule Proton return trials outside active calls.** While Tailscale is active and healthy, defer a Proton trial to an explicit request or an operator-configured idle maintenance window. A trial briefly closes client egress because the two backends are exclusive. In Auto, promote the best eligible Proton profile only if it clears the same configurable margin over the current exit. Otherwise restore the prior exit after revalidation. Apply dwell time and backoff. Keep recovery on encrypted paths.

Example selector configuration after both exits pass acceptance. Resolve the symbolic names `home` and `ec2` to separately configured and verified tailnet device identities. Ship automatic fallback disabled until commissioning is complete.

```uci
config tailscale_fallback 'fallback'
    option enabled '1'
    list exit 'home'
    list exit 'ec2'
    option fallback_on_slow '0'
```

### Backend handoff and DNS

Tailscale documents that an offline forced exit cuts internet access and that expired exit-node keys leave advertised routes in place but unreachable. The Slate can also lose the route itself, for example if its local daemon stops or the firewall or configuration is reloaded. An ordinary WAN route can then carry client traffic if the firewall permits it. Treat the factory Tailscale integration’s kill-switch coverage as unverified. The selector’s independent firewall guard must protect LAN traffic and LAN-triggered DNS even when the Tailscale daemon or route is absent. [Tailscale system policies][ts-system-policy] · [Tailscale exit troubleshooting][ts-troubleshoot] · [GL.iNet Tailscale guide][gl-ts] · [GL.iNet VPN kill switch modes][gl-kill]

1. Begin the backend transition in the main loop. Cancel and reap running candidate work, then close client forwarding and LAN upstream DNS. Remove the outgoing backend’s routes and DNS permissions, and confirm it has stopped. Keep the independent guard and terminal unreachable rules in place through the whole transition.
2. On the Slate, verify a compatible kernel TUN backend with a discoverable interface such as `tailscale0`. Run one selector-owned Tailscale instance under `procd`. Disable competing GL.iNet VPN and Tailscale control for the managed path. Verify CLI support for pinned exit selection and `--accept-dns=false` so the selector retains DNS ownership. Use `--netfilter-mode=off` on the Slate for selector-owned nftables and fw4 rules, and explicitly provide equivalent forwarding and source NAT. Inspect actual rules and tables after selecting the exit and after reload. Keep client lookups constrained to the selector’s table, preserve LAN management routes, and prove the Tailscale transport itself still reaches the physical uplink without a route loop. Tailscale’s normal exit-node setup can remain in place on the home or EC2 device. [Tailscale use an exit node][ts-use] · [Tailscale CLI][ts-cli] · [Tailscale netfilter modes][ts-netfilter] · [OpenWrt firewall configuration][ow-firewall]
3. Permit only the Tailscale daemon’s required upstream transport during bootstrap and operation. It may need outbound control and relay HTTPS, STUN, direct peer UDP, and DNS for its own coordination. Prove socket-level isolation on the exact firmware, for example with a dedicated service identity or an isolated network namespace if the installed kernel supports it. Limit these exceptions to that identity and the verified WAN. A process-scoped bootstrap resolver may resolve Tailscale infrastructure. LAN DNS, dnsmasq and benchmark traffic must never use it. A blanket WAN TCP 443 or UDP forwarding exception is incompatible with this design. Leave Tailscale disabled if the installed firmware cannot enforce the separation. [Tailscale firewall ports][ts-ports] · [Tailscale connection types][ts-connections]
4. Verify the selected exit’s tailnet identity and route. Bind fresh IPv4 HTTPS probes to the TUN interface. Match the observed public egress with an independently verified home or EC2 address, refreshing the expectation when a dynamic home address changes. With client forwarding still closed, enable DNS egress only to the configured IPv4 resolver via the TUN and verify an uncached query through dnsmasq. Open client forwarding after those checks pass, then verify the public IP and DNS from a LAN client during commissioning. The independent guard and a restricted fw4 Tailscale zone permit only the selected LAN-to-tunnel path and tracked return traffic. Unsupported firmware behavior, probe failure, or a missing route returns the system to the closed state before another authorized path is attempted. [Tailscale use an exit node][ts-use] · [Tailscale DNS behavior][ts-dns] · [OpenWrt firewall configuration][ow-firewall]

### Privacy and performance

Tailscale encrypts the Slate-to-exit leg with WireGuard even over a DERP relay. The exit terminates the tunnel. Application HTTPS still protects its content through the exit to the destination, subject to the normal TLS trust model. Sites see the exit address when routing works. This hides the travel connection’s public IP from sites, while exposing a home IP associated with the household or an AWS IP associated with cloud infrastructure. Proton’s standard shared exit IP has a different privacy property. Logins, cookies, and other identifying signals still apply with any exit. The local uplink may see the VPN endpoint or relay and traffic timing. Restricting tailnet access, keeping the exit patched, and proving fail-closed DNS and IPv6 behavior are part of securing the complete path. [Tailscale encryption][ts-encryption] · [Tailscale exit nodes][ts-exit] · [Proton shared and dedicated IP comparison][proton-shared]

Performance depends on routing, available bandwidth and the router’s CPU. Use `tailscale status` or `tailscale ping` to record direct, peer-relay, or DERP transport under load. A direct path usually has lower latency and higher throughput than a relayed path. Tailscale recommends Linux for exit-node performance, and documents userspace forwarding on macOS. EC2 can beat a congested Proton endpoint when the Region and path are a good fit. Both home and EC2 can be slower if the route is long, a relay is used, or the Slate is the bottleneck. Use the wired-client comparisons in Section 5 and log exit identity, transport type, goodput, idle and loaded latency, and loss. [Tailscale connection types][ts-connections] · [Tailscale performance guidance][ts-performance] · [Tailscale exit troubleshooting][ts-troubleshoot]

### Tailscale release tests

| Condition | Acceptance result |
|---|---|
| Both exits commissioned | Client reports the expected home or EC2 public IPv4. Fresh client DNS goes through the selected TUN. IPv6 forwarding remains blocked. No unsolicited tailnet access to the Slate LAN. |
| Exit offline, expired, or revoked and both exits unavailable | Egress closes for existing and new client flows. VPN Auto tries to reconnect the current exit before trying ranked alternatives. The manual mode stays pinned. With no encrypted path, the client stays blocked. |
| Proton healthy, degraded, then recovered | Only repeated valid poor samples trigger an enabled performance trial. Measured performance and the configured margin govern both the move to Tailscale and the return to Proton while the current path is healthy. Failed trials restore a verified prior path if available. |
| Backend switch, boot, daemon kill, firewall reload, repeater change | Capture upstream continuously. Only approved bootstrap and encrypted traffic appears when a protected mode is requested. Generate uncached DNS and HTTPS from the router and LAN to prove they cannot borrow the daemon transport exception. LAN management stays reachable. |
| Direct and relayed sessions | Record the transport and remeasure on fixed targets. Relayed traffic still meets the privacy checks. Record the performance and decide whether it meets the operator’s acceptance floor. |

## References

- [OpenWrt network configuration][ow-network], [netifd routing rules][ow-iprules], [WireGuard examples][ow-wg], and [OpenWrt package documentation on `AllowedIPs`][ow-shunt].
- [OpenWrt firewall zones and includes][ow-firewall], [OpenWrt default firewall configuration][ow-fw-default], [firewall4 rule order][ow-fw4], [firewall4 include positions][ow-includes], and [Netfilter flowtables][flowtable].
- [OpenWrt DHCP and DNS examples][ow-dns], [dnsmasq manual][dnsmasq], [OpenWrt procd][ow-procd], [procd service helpers][ow-procdsh], and [OpenWrt hotplug dispatch][ow-hotplug].
- [GL.iNet firmware matrix][gl-fw], [Slate 7 manual][gl-slate], [Slate 7 specifications][gl-product], [VPN Dashboard][gl-vpn], [kill switch modes][gl-kill], [network acceleration][gl-accel], and [SSH setup][gl-ssh].
- [Proton router profile downloads][proton-conf], [Proton OpenWrt setup][proton-ow], [Proton IPv6 support][proton-ipv6], and [Proton Moderate NAT][proton-nat].
- [WireGuard routing and marks][wg-routing], [WireGuard quick start][wg-quick], [Linux `ip rule`][ip-rule], and [curl manual][curl].
- [Ookla server selection][ookla-server].
- [GL.iNet Tailscale integration][gl-ts], [Tailscale exit nodes][ts-exit], [exit provisioning][ts-configure], [client setup][ts-use], [grants and exit filtering][ts-grants], [DNS][ts-dns], and [netfilter modes][ts-netfilter].
- [Tailscale encryption][ts-encryption], [connection types][ts-connections], [firewall ports][ts-ports], [performance][ts-performance], [exit troubleshooting][ts-troubleshoot], and [Proton shared and dedicated IPs][proton-shared].
- [AWS internet gateway][aws-igw], [Session Manager][aws-ssm], [EC2 on-demand pricing][aws-ec2], and [VPC pricing][aws-vpc].

[ow-network]: https://openwrt.org/docs/guide-user/network/network_configuration
[ow-package-compat]: https://openwrt.org/ko/faq/cannot_satisfy_dependencies
[ow-selector]: https://firmware-selector.openwrt.org/
[ow-sqm]: https://openwrt.org/docs/guide-user/network/traffic-shaping/sqm
[ow-iprules]: https://git.openwrt.org/web/tree/docs/uci_net.txt
[ow-wg]: https://openwrt.org/docs/guide-user/services/vpn/wireguard/extras
[ow-shunt]: https://git.openwrt.org/feed/packages/tree/net/shunt/README.md
[ow-firewall]: https://openwrt.org/docs/guide-user/firewall/firewall_configuration
[ow-fw4]: https://github.com/openwrt/firewall4/blob/master/root/usr/share/firewall4/templates/ruleset.uc
[ow-fw-default]: https://lxr.openwrt.org/source/firewall4/root/etc/config/firewall
[ow-includes]: https://github.com/openwrt/firewall4/blob/master/root/usr/share/nftables.d/README
[ow-dns]: https://openwrt.org/docs/guide-user/base-system/dhcp_configuration
[ow-procd]: https://git.openwrt.org/project/procd/tree/README.md
[ow-procdsh]: https://git.openwrt.org/openwrt/openwrt/tree/?path=package%2Fsystem%2Fprocd%2Ffiles%2Fprocd.sh
[ow-hotplug]: https://git.openwrt.org/openwrt/openwrt/tree/?path=package%2Fsystem%2Fprocd%2Ffiles%2Fhotplug.json
[gl-fw]: https://www.gl-inet.com/pages/firmware-versions
[gl-slate]: https://docs.gl-inet.com/router/en/4/user_guide/gl-be3600/
[gl-luci]: https://docs.gl-inet.com/router/en/4/interface_guide/advanced_settings/
[gl-repeater]: https://docs.gl-inet.com/router/en/4/interface_guide/internet_repeater/
[gl-sqm]: https://docs.gl-inet.com/router/en/4/interface_guide/sqm/
[gl-hw-accel]: https://docs.gl-inet.com/router/en/4/interface_guide/hardware_acceleration/
[community-slate]: https://github.com/fivefold3/openwrt-gl-be3600
[gl-product]: https://www.gl-inet.com/products/gl-be3600
[gl-accel]: https://docs.gl-inet.com/router/en/4/interface_guide/network_acceleration/
[gl-vpn]: https://docs.gl-inet.com/router/en/4/interface_guide/vpn_dashboard/
[gl-vpn-profile]: https://docs.gl-inet.com/router/en/4/interface_guide/vpn_client_profile/
[gl-route-policy]: https://forum.gl-inet.com/t/how-to-configure-a-not-use-vpn-policy-on-firmware-v4-9/69074
[gl-profile-dir]: https://forum.gl-inet.com/t/domain-based-tunnel-beryl-ax-4-9-beta-2/68594
[gl-profile-set]: https://forum.gl-inet.com/t/potential-dos-dns-load-makes-router-unresponsive-with-a-large-vpn-policy-routing-domain-list/72272
[gl-kill]: https://docs.gl-inet.com/router/en/4/faq/block_non_vpn_traffic/
[gl-ssh]: https://docs.gl-inet.com/router/en/4/tutorials/ssh_log_in_to_the_router/
[proton-conf]: https://protonvpn.com/support/wireguard-configurations
[proton-ow]: https://protonvpn.com/support/openwrt-wireguard
[proton-ipv6]: https://protonvpn.com/support/prevent-ipv6-vpn-leaks
[proton-nat]: https://protonvpn.com/support/moderate-nat
[wg-routing]: https://www.wireguard.com/netns/
[wg-quick]: https://www.wireguard.com/quickstart/
[ip-rule]: https://www.man7.org/linux/man-pages/man8/ip-rule.8.html
[curl]: https://curl.se/docs/manpage.html
[dnsmasq]: https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html
[flowtable]: https://wiki.netfilter.org/wiki-nftables/index.php/Flowtables
[ookla-server]: https://s1.ooklaserver.org/help/guides/what-does-changing-the-speedtest-server-do
[gl-ts]: https://docs.gl-inet.com/router/en/4/interface_guide/tailscale/
[ts-exit]: https://tailscale.com/docs/features/exit-nodes
[ts-configure]: https://tailscale.com/docs/features/exit-nodes/configure
[ts-use]: https://tailscale.com/docs/features/exit-nodes/use?tab=linux
[ts-cli]: https://tailscale.com/docs/reference/tailscale-cli
[ts-grants]: https://tailscale.com/docs/features/access-control/grants/grants-via
[ts-dns]: https://tailscale.com/docs/reference/dns-in-tailscale
[ts-netfilter]: https://tailscale.com/docs/reference/netfilter-modes
[ts-encryption]: https://tailscale.com/docs/concepts/tailscale-encryption
[ts-connections]: https://tailscale.com/docs/reference/connection-types
[ts-ports]: https://tailscale.com/docs/reference/faq/firewall-ports
[ts-performance]: https://tailscale.com/docs/reference/best-practices/performance
[ts-troubleshoot]: https://tailscale.com/docs/features/exit-nodes/troubleshooting
[ts-system-policy]: https://tailscale.com/docs/features/tailscale-system-policies
[proton-shared]: https://proton.me/business/vpn/dedicated-ip
[aws-igw]: https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Internet_Gateway.html
[aws-ssm]: https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html
[aws-ec2]: https://aws.amazon.com/ec2/pricing/on-demand/
[aws-vpc]: https://aws.amazon.com/vpc/pricing/
[tc-man]: https://www.linuxman7.org/linux/man-pages/man8/tc.8.html
[rust-arm64]: https://doc.rust-lang.org/rustc/platform-support/aarch64-unknown-linux-musl.html
[rustup-cross]: https://rust-lang.github.io/rustup/cross-compilation.html
[rust-channel]: https://doc.rust-lang.org/std/sync/mpsc/fn.sync_channel.html
[rust-sockets]: https://doc.rust-lang.org/std/os/unix/net/struct.UnixListener.html
[rust-instant]: https://doc.rust-lang.org/std/time/struct.Instant.html
[rust-child]: https://doc.rust-lang.org/std/process/struct.Child.html
[cargo-test]: https://doc.rust-lang.org/cargo/commands/cargo-test.html
[cargo-linker]: https://doc.rust-lang.org/cargo/reference/config.html#targettriplelinker
[cargo-profiles]: https://doc.rust-lang.org/cargo/reference/profiles.html
[linux-proc]: https://docs.kernel.org/filesystems/proc.html
[linux-fsync]: https://man7.org/linux/man-pages/man2/fsync.2.html
[nft-timeouts]: https://wiki.nftables.org/wiki-nftables/index.php/Element_timeouts
