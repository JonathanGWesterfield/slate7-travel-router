# Slate 7 travel router project handoff

This project is for the GL.iNet Slate 7 (`GL-BE3600`). The goal is to keep a travel LAN behind a VPN by default, benchmark and switch Proton WireGuard servers on the router, and give the operator an explicit no-VPN mode for performance comparisons. The user’s local repo is `/Users/jgwesterfield/Documents/slate7-trael-router`. Its filesystem spelling is intentional in these instructions. The repo currently calls itself `slate7-travel-router` in its README.

Read [the design](Slate7-WireGuard-Selector-Design.md) before implementing. The design includes architecture, transition ordering, default thresholds, cited documentation and release tests. There is no completed selector, router service, installer or one-click integration yet. The Go shortcut example was unit-tested and cross-compiled as an example. No kill-switch or throughput acceptance tests have been performed on the deployed selector.

## Target and what has been verified

| Item | Evidence |
|---|---|
| Hardware | Slate 7, model `GL-BE3600`. The router reported `aarch64`. GL.iNet specifies four Qualcomm cores at 1.1 GHz, 1 GB of RAM and 512 MB of NAND. |
| Firmware | Stay on the factory GL.iNet firmware. The design references GL.iNet 4.10.1 as OpenWrt 23.05-based with Qualcomm QSDK. Verify the unit’s exact installed build with `ubus call system board` before coding to version-specific behavior. |
| Actual storage and RAM | A read-only check reported the internal overlay as `320.3M` total and `309.4M` available, `/tmp` with `436.2M` available, and `481.0 MiB` available RAM. These are snapshots, and `/tmp` is RAM-backed. |
| Verified utilities | `awk`, `sed`, `grep`, `timeout`, `curl`, `wget`, `jq`, `jsonfilter`, `uci`, `ubus`, `ip`, `ping` and `wg` were on PATH. Check `nft`, `fw4`, the relevant `ip` command features, and their behavior on this firmware separately. |
| Travel uplink | Keep **Router Mode**. Use **Internet → Repeater → Connect** for hotel or hotspot Wi-Fi, or use Ethernet WAN. The Slate serves its own LAN, DHCP and firewall. Leave netifd and GL.iNet in charge of selecting the physical uplink. |

The package includes the recovered read-only [Slate 7 check](../scripts/slate7-check.sh), the [redacted Proton profile example](../examples/proton-wireguard.conf.example) and the [raw performance measurements](../diagnostics). Keep real `.conf` files, WireGuard keys, Tailscale state, AWS credentials and SSH keys out of Git. The user has a separate SSH recovery key and has been configuring key-based local management. Retain working local administration throughout commissioning.

## Operating modes

| Mode | Intended behavior |
|---|---|
| **VPN Auto** | Prefer an eligible Proton WireGuard profile. Keep the active tunnel in service while a separate slot probes candidates. Optional encrypted fallback tries Tailscale Home and then Tailscale EC2 after Proton fails or falls below an explicitly enabled performance floor. |
| **VPN Fixed** | Pin a single Proton profile for predictable use and A/B testing. If it fails, keep clients blocked while retrying the pin. |
| **Tailscale Exit** | Pin an approved personal device or EC2 exit. Home gives the home public IP and can be limited by home upload. EC2 gives a cloud IP and may incur transfer costs. Direct Tailscale paths are generally preferable to relays for performance. Validate the real exit IP, resolver path and fail-closed behavior. |
| **Direct** | Explicit temporary operator choice. Stop the VPN backends, use the approved physical WAN and DNS, and keep normal stateful firewall, NAT and LAN admin rules. A VPN outage cannot enter Direct. Restart returns to the last configured protected mode. |

A single local action for **Proton A**, **Proton B**, and **Direct** is a nice-to-have. An optional physical switch can map to **VPN Auto ↔ Direct** if its hook can distinguish an intentional movement from startup. Keep protected startup behavior even if the switch was left in the Direct position. The design includes a Go shortcut mapping draft. GL.iNet’s built-in **Allow Non-VPN Traffic** permits unmatched traffic to go out over WAN. It does not provide the explicit-Direct-only invariant we want.

## Architecture and safety invariants

- Use a single Go controller under OpenWrt `procd` and a local control client along the lines of `wg-selectorctl`. Use Go’s standard library, argument-vector subprocess calls, bounds and deadlines. Keep a tiny init or event hook where OpenWrt requires it. The controller manages policy. WireGuard encryption, packet forwarding and the kill switch run in the kernel.
- The two Proton slots have isolated routes for interface-bound router probes. Only the active route carries client traffic. Check the live routing rules, marks, DNS ownership and the GL.iNet vendor acceleration path before allocating names or priorities. Avoid having the GL.iNet VPN Dashboard and our service both manage the same tunnel or policy.
- Use a persistent independent `nftables` forward and output guard, plus OpenWrt’s usual `fw4` zone rules. LAN forwarding and LAN DNS must never escape to physical WAN in a protected mode. Terminal unreachable rules stop a missing VPN route from falling through to `main`. Block forwarded IPv6 in the first release, including in Direct, and keep local admin access available.
- When entering Direct, stop both VPN backends and validate the physical route before opening Direct forwarding and DNS. When leaving Direct, **close WAN forwarding and WAN DNS first**, then verify the requested tunnel and only then open its path. If validation fails, stay closed. Prove enforcement across boot, controller crash, firewall reload, existing connections, and uplink changes rather than relying on a public-IP check alone.
- Treat Tailscale as its own backend. Proton and Tailscale should not steer LAN traffic at the same time. A missing exit route or stopped Tailscale daemon must still be blocked by the independent guard. Restrict coordination, relay and bootstrap DNS exceptions to the daemon. Do not enable Tailscale fallback until exit, DNS and failure tests pass.

## How to test and rank servers

Use the official Proton download portal to generate Router WireGuard profiles. The user has two real profiles, including an example originally named `AsusWRTUS-NY-718.conf`. Discover candidates in the Proton app by city and optionally load, then look up the exact server name in the portal search. The selector ranks the imported profiles by measured behavior and does not need a Proton account password or live load API. Try Boston or New York for a nearby US exit from Berlin and compare Dallas or Houston when the East Coast choices are busier. Server load is a shortlist signal. The same destination on the same uplink is the real comparison.

Use two cheap HTTPS health targets and optional ICMP loss checks when supported. Route their sockets through the slot being tested. Interleave small current/candidate probes. Run one bounded throughput transfer at a time, against a fixed object, with valid response and byte-count checks. A 32 MiB transfer cap is a network budget. Stream the body to `/dev/null` and keep only metrics. Bound stdout and stderr, child lifetimes, and retained samples so neither tests nor failed subprocesses accumulate memory. The draft requires two qualifying rounds and a 20% goodput improvement in throughput mode, with a latency and reliability guard. The call-quality draft ranks failures before median latency. **Loaded upload latency is a manual diagnostic today** and is a plausible follow-up because the user especially cares about video-call stability and upload. Keep throughput testing off during busy or metered periods by default.

For diagnosis, use the same client, fixed destination and time window for the upstream reference, Slate Direct and each VPN profile. If both router VPN profiles are slow, run WireGuard on the client through Slate Direct using a separate Proton config for the same endpoint. This helps separate the endpoint or uplink from router termination and forwarding. Keep SQM and acceleration settings constant across comparisons, verify per-core load if CPU saturation is suspected, and record whether a Tailscale comparison used direct or relayed transport. The raw baseline logs predate commissioning. They show highly variable loaded-upload response, including multi-second results without VPN. They are context rather than proof of a specific bottleneck on the new Slate.

## Development and first milestone

Develop on the Mac using the Go standard library. Separate policy from command execution and inject a fake runner and monotonic clock into tests. Verify ordering, failed transition recovery, stale probe handling, and that Direct can only come from explicit local input. A representative stripped Go sample with JSON, subprocess execution and a Unix socket was `3.13 MiB`. The full binary size and RAM use are estimates until built and measured. The projected `3–4 MiB` stripped binary is small relative to the observed overlay. Rust remains an option if hardware measurements show a resource constraint. Go can reclaim unreachable allocations, but still needs bounded histories, cancellation and cleanup. Treat `GOMEMLIMIT` as a soft runtime target if measurement justifies setting one.

```sh
make
```

Run from the repo root. First capture the live firmware, LAN/WAN/repeater names, active routing tables, and firewall rules with local admin access. Validate a closed forwarding guard on an isolated test network. Then implement one WireGuard slot, bound probes, and DNS. Add two-slot manual switching and Direct before automatic ranking. Add Tailscale after the core transitions pass acceptance. Run a multi-hour memory test and fail the tunnel or controller while capturing upstream traffic. Implementation and deploy decisions belong in the new Codex project. Start with fake-runner tests and read-only router inventory, then validate actual firewall changes on a test LAN.

## Starter prompt for the new Codex project

> Read `docs/CODEX-HANDOFF.md` and `docs/Slate7-WireGuard-Selector-Design.md`. Use this repository as the implementation workspace. Start with the first milestone using the verified Slate inventory in the handoff. Confirm the exact installed firmware and inspect the rule and interface inventory before changing router configuration. Implement the Go controller incrementally, beginning with the mode transition logic and fake-runner tests. Keep the router protected by default and keep credentials out of Git.
