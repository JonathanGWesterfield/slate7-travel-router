# Slate 7 travel router project handoff

This project is for the GL.iNet Slate 7 (`GL-BE3600`). The goal is to keep a travel LAN behind a VPN by default, benchmark and switch Proton WireGuard servers on the router, and give the operator an explicit no-VPN mode for performance comparisons. The user’s local repo is `/Users/jgwesterfield/Documents/slate7-trael-router`. Its filesystem spelling is intentional in these instructions. The repo currently calls itself `slate7-travel-router` in its README.

Read [the design](Slate7-WireGuard-Selector-Design.md) before implementing. It specifies a Rust selector, transition ordering, default thresholds and release tests. The Cargo package contains the ported Direct and VPN Fixed transitions, four fake-runner tests, and a `--version` smoke command. The Rust daemon, operational CLI, and router service are planned. Kill-switch and throughput acceptance on the Slate 7 are pending.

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

A single local action for **Proton A**, **Proton B**, and **Direct** is a nice-to-have. The design maps those shortcuts to the same local mode requests as the CLI. An optional physical switch can map to **VPN Auto ↔ Direct** if its hook can distinguish an intentional movement from startup. Keep protected startup behavior even if the switch was left in the Direct position.

## Architecture and safety invariants

- Ship one static Linux ARM64 Rust executable. OpenWrt `procd` runs `wg-selector daemon`, and the `wg-selectorctl` symlink uses the same executable as a client over a local root-only Unix socket. One main loop owns policy and transitions. One bounded worker handles commands and probes with argument vectors, deadlines, and explicit cancellation and reaping. WireGuard encryption, packet forwarding and the kill switch run in the kernel.
- The two Proton slots have isolated routes for interface-bound router probes. Only the active route carries client traffic. Check the live routing rules, marks, DNS ownership and the GL.iNet vendor acceleration path before allocating names or priorities. Avoid having the GL.iNet VPN Dashboard and our service both manage the same tunnel or policy.
- Use a persistent independent `nftables` forward and output guard, plus OpenWrt’s usual `fw4` zone rules. LAN forwarding and LAN DNS must never escape to physical WAN in a protected mode. Terminal unreachable rules stop a missing VPN route from falling through to `main`. Block forwarded IPv6 in the first release, including in Direct, and keep local admin access available.
- When entering Direct, stop both VPN backends and validate the physical route before opening Direct forwarding and DNS. When leaving Direct, **close WAN forwarding and WAN DNS first**, then verify the requested tunnel and only then open its path. If validation fails, stay closed. Prove enforcement across boot, controller crash, firewall reload, existing connections, and uplink changes rather than relying on a public-IP check alone.
- Treat Tailscale as its own backend. Proton and Tailscale should not steer LAN traffic at the same time. A missing exit route or stopped Tailscale daemon must still be blocked by the independent guard. Restrict coordination, relay and bootstrap DNS exceptions to the daemon. Do not enable Tailscale fallback until exit, DNS and failure tests pass.

## How to test and rank servers

Use the official Proton download portal to generate Router WireGuard profiles. The user has two real profiles, including an example originally named `AsusWRTUS-NY-718.conf`. Discover candidates in the Proton app by city and optionally load, then look up the exact server name in the portal search. The selector ranks the imported profiles by measured behavior and does not need a Proton account password or live load API. Try Boston or New York for a nearby US exit from Berlin and compare Dallas or Houston when the East Coast choices are busier. Server load is a shortlist signal. The same destination on the same uplink is the real comparison.

Use two cheap HTTPS health targets and optional ICMP loss checks when supported. Route their sockets through the slot being tested. Interleave small current/candidate probes. In the first release, throughput tests require an operator request and defer when the link is busy or the data budget is exhausted. Run one bounded transfer at a time against a fixed object, with valid response and byte-count checks. Cap each transfer at 32 MiB by default, discard its body as it arrives, and keep only metrics. Bound stdout and stderr, child lifetimes, and retained samples. The draft requires two qualifying rounds and a 20% goodput improvement in throughput mode, with a latency and reliability guard. The call-quality draft ranks failures before median latency. **Loaded upload latency is a manual diagnostic today** and is a plausible follow-up because the user especially cares about video-call stability and upload.

For diagnosis, use the same client, fixed destination and time window for the upstream reference, Slate Direct and each VPN profile. If both router VPN profiles are slow, run WireGuard on the client through Slate Direct using a separate Proton config for the same endpoint. This helps separate the endpoint or uplink from router termination and forwarding. Keep SQM and acceleration settings constant across comparisons, verify per-core load if CPU saturation is suspected, and record whether a Tailscale comparison used direct or relayed transport. The raw baseline logs predate commissioning. They show highly variable loaded-upload response, including multi-second results without VPN. They are context rather than proof of a specific bottleneck on the new Slate.

## Development and first milestone

Develop on the Mac with Cargo. Use the Rust standard library for the control loop, worker, and local socket. Separate policy from command execution and inject a fake runner and monotonic clock into tests. Preserve transition ordering, failed transition recovery, stale probe handling, and explicit local authorization for Direct.

The size-optimized static Rust hello-world was about 260 KiB on disk, compared with 1.50 MiB for the stripped static Go hello-world. The Rust ELF was checked locally, and execution on the Slate is still pending. The samples establish a binary-size baseline. Measure the full selector's deployed size, peak RSS, and CPU on the router. See [Build and deploy](Slate7-WireGuard-Selector-Design.md#build-and-deploy) for the direct macOS cross-build to `aarch64-unknown-linux-musl`.

Run `cargo test` on the Mac and smoke-test the static Rust executable on the Slate. Capture the live firmware, LAN/WAN/repeater names, active routing tables, and firewall rules with local admin access. Validate a closed forwarding guard on an isolated test network. Then implement one WireGuard slot, bound probes, and DNS. Add two-slot manual switching and Direct before automatic ranking. Add Tailscale after the core transitions pass acceptance. Run a multi-hour resource test and fail the tunnel or controller while capturing upstream traffic.

## Starter prompt for the new Codex project

> Read `docs/CODEX-HANDOFF.md` and `docs/Slate7-WireGuard-Selector-Design.md`. Use the existing Cargo package and fake-runner transition tests. Smoke-test an ARM64 musl build on the Slate. Confirm the exact installed firmware and inspect the rule and interface inventory before changing router configuration. Keep the router protected by default and keep credentials out of Git.
