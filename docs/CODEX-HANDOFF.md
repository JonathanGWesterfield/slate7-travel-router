# Slate 7 travel router project handoff

This project is for the GL.iNet Slate 7 (`GL-BE3600`). The goal is to keep a travel LAN behind a VPN by default, benchmark and switch Proton WireGuard servers on the router, and give the operator an explicit no-VPN mode for performance comparisons.

Read [the design](Slate7-WireGuard-Selector-Design.md) before implementing. The first milestone verifies a stock GL.iNet profile switch. The Cargo package contains a Direct and VPN Fixed transition prototype, host tests, and a `--version` smoke command. The operational CLI and router service are planned. Kill-switch and throughput acceptance on the Slate 7 are pending.

## Target and local inventory

| Item | Implementation notes |
|---|---|
| Hardware | Slate 7, model `GL-BE3600`. Build for `aarch64`. GL.iNet specifies four Qualcomm cores at 1.1 GHz, 1 GB of RAM and 512 MB of NAND. |
| Firmware | Stay on the factory firmware. Record the installed build in the local inventory. |
| VPN setup | Use the saved Proton profiles for stock-switch testing. Keep profile labels, Dashboard and peer IDs, and interface mappings in the local inventory. Auto builds its ranking from per-profile measurements. |
| Storage and RAM | Check actual overlay space and available memory before deployment. `/tmp` is RAM-backed. |
| Utilities | Confirm `uci`, `ubus`, `wg`, `curl`, `nft`, `fw4`, and the relevant `ip` command features on the installed firmware. |
| Travel uplink | Keep **Router Mode**. Use **Internet → Repeater → Connect** for hotel or hotspot Wi-Fi, or use Ethernet WAN. The Slate serves its own LAN, DHCP and firewall. Leave netifd and GL.iNet in charge of selecting the physical uplink. |

The repo includes the read-only [Slate 7 check](../scripts/slate7-check.sh) and a [sanitized Proton profile example](../examples/proton-wireguard.conf.example). Keep live router captures and performance measurements in the Git-ignored `diagnostics/local/` directory. Keep real `.conf` files, WireGuard keys, Tailscale state, AWS credentials and SSH keys out of Git. Retain working local administration throughout commissioning.

## Operating modes

| Mode | Intended behavior |
|---|---|
| **VPN Auto** | Measure inactive profiles while the active tunnel serves clients. Switch a healthy tunnel only when the best eligible challenger clears the configurable performance margin. After a failure, reconnect the current profile first. If that fails, recover through the best measured alternative that passes live checks. Tailscale recovery is optional. |
| **VPN Fixed** | Pin a single Proton profile for predictable use and A/B testing. If it fails, keep clients blocked while retrying the pin. |
| **Tailscale Exit** | Pin an approved personal device or EC2 exit. Home gives the home public IP and can be limited by home upload. EC2 gives a cloud IP and may incur transfer costs. Direct Tailscale paths are generally preferable to relays for performance. Validate the real exit IP, resolver path and fail-closed behavior. |
| **Direct** | Explicit temporary operator choice. Stop the VPN backends, use the approved physical WAN and DNS, and keep normal stateful firewall, NAT and LAN admin rules. A VPN outage cannot enter Direct. Restart returns to the last configured protected mode. |

A single local action for **Proton A**, **Proton B**, and **Direct** is a nice-to-have. The design maps those shortcuts to the same local mode requests as the CLI. An optional physical switch can map to **VPN Auto ↔ Direct** if its hook can distinguish an intentional movement from startup. Keep protected startup behavior even if the switch was left in the Direct position.

## Architecture and safety invariants

- Keep the stock VPN Dashboard in charge of manual switching if its traffic and DNS checks pass. The custom routing and guard details below apply if the selector needs to take ownership for automated operation.
- Ship one static Linux ARM64 Rust executable. OpenWrt `procd` runs `wg-selector daemon`, and the `wg-selectorctl` symlink uses the same executable as a client over a local root-only Unix socket. One main loop owns policy and transitions. One bounded worker handles commands and probes with argument vectors, deadlines, and explicit cancellation and reaping. WireGuard encryption, packet forwarding and the kill switch run in the kernel.
- The two Proton slots have isolated routes for interface-bound router probes. Only the active route carries client traffic. Check the live routing rules, marks, DNS ownership and the GL.iNet vendor acceleration path before allocating names or priorities. Avoid having the GL.iNet VPN Dashboard and our service both manage the same tunnel or policy.
- Use a persistent independent `nftables` forward and output guard, plus OpenWrt’s usual `fw4` zone rules. LAN forwarding and LAN DNS must never escape to physical WAN in a protected mode. Terminal unreachable rules stop a missing VPN route from falling through to `main`. Block forwarded IPv6 in the first release, including in Direct, and keep local admin access available.
- When entering Direct, stop both VPN backends and validate the physical route before opening Direct forwarding and DNS. When leaving Direct, **close WAN forwarding and WAN DNS first**, then verify the requested tunnel and only then open its path. If validation fails, stay closed. Prove enforcement across boot, controller crash, firewall reload, existing connections, and uplink changes rather than relying on a public-IP check alone.
- Treat Tailscale as its own backend. Proton and Tailscale should not steer LAN traffic at the same time. A missing exit route or stopped Tailscale daemon must still be blocked by the independent guard. Restrict coordination, relay and bootstrap DNS exceptions to the daemon. Do not enable Tailscale fallback until exit, DNS and failure tests pass.

## How to test and rank servers

Use the existing saved Proton profiles for the first comparison. Use the official Proton download portal to generate Router WireGuard profiles when more candidates are needed. Discover candidates in the Proton app by city and optionally load, then look up the exact server name in the portal search. The selector ranks the imported profiles by measured behavior and does not need a Proton account password or live load API. Use the same destination and uplink for each comparison.

Use two cheap HTTPS health targets and optional ICMP loss checks when supported. Route their sockets through the slot being tested. Interleave small current/candidate probes. In the first release, throughput tests require an operator request and defer when the link is busy or the data budget is exhausted. Run one bounded transfer at a time against a fixed object, with valid response and byte-count checks. Cap each transfer at 32 MiB by default, discard its body as it arrives, and keep only metrics. Bound stdout and stderr, child lifetimes, and retained samples. Rank alternatives using comparable measurements for the current uplink. Performance switching requires two qualifying rounds from the best eligible challenger and a configurable margin, initially 20% for goodput, with a latency and reliability guard. The call-quality draft ranks failures before median latency. **Loaded upload latency is a manual diagnostic today** and is a plausible follow-up because the user especially cares about video-call stability and upload.

For diagnosis, use the same client, fixed destination and time window for the upstream reference, Slate Direct and each VPN profile. If both router VPN profiles are slow, run WireGuard on the client through Slate Direct using a separate Proton config for the same endpoint. This helps separate the endpoint or uplink from router termination and forwarding. Keep SQM and acceleration settings constant across comparisons, verify per-core load if CPU saturation is suspected, and record whether a Tailscale comparison used direct or relayed transport.

## Development and first milestone

Develop on the Mac with Cargo. Use the Rust standard library for the control loop, worker, and local socket. Separate policy from command execution and inject a fake runner and monotonic clock into tests. Preserve transition ordering, failed transition recovery, stale probe handling, and explicit local authorization for Direct.

The size-optimized static Rust hello-world was about 260 KiB on disk. The ELF was checked locally, and execution on the Slate is still pending. Measure the full selector's deployed size, peak RSS, and CPU on the router. See [Build and deploy](Slate7-WireGuard-Selector-Design.md#build-and-deploy) for the direct macOS cross-build to `aarch64-unknown-linux-musl`.

Identify the installed firmware and run the [stock A → B → A acceptance checks](Slate7-WireGuard-Selector-Design.md#first-milestone-stock-profile-switch) before writing a router adapter. If the stock switch passes, verify the Dashboard action and wrap it in a CLI. Test candidate isolation with a spare client before deciding whether the selector needs custom routing and enforcement. If it does, validate the guard and one working tunnel on an isolated network before adding two-slot promotion, Direct, and Tailscale.

## Starter prompt for the new Codex project

> Read `docs/CODEX-HANDOFF.md` and `docs/Slate7-WireGuard-Selector-Design.md`. Confirm the exact installed firmware and profile inventory, then verify the built-in A → B → A switch and its failure behavior. Keep the router protected by default and keep credentials out of Git.
