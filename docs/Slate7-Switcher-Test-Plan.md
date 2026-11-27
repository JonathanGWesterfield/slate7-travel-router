# Slate 7 switcher test plan

Use this plan to validate the GL.iNet stock switch, the Rust selector, and the packet path on a GL-BE3600. The [selector design](Slate7-WireGuard-Selector-Design.md) defines the expected behavior. The [test tooling design](Slate7-Switcher-Test-Tooling-Design.md) specifies the harness and faults used here.

## Stock baseline already measured

The automated run on November 27, 2026 exercised `2004 → 2001 → 2004` with both stock kill switches enabled. Ethernet carried the WireGuard traffic. The Slate captured both `eth0` and `sta1` and reported zero kernel drops. Neither capture showed a direct HTTPS connection attempt or a fresh test DNS query. The WireGuard rule counted 499 drops during about 25 seconds of blocked transport. All eight scheduled HTTPS probes failed, and 11 fresh DNS probes returned no answer during the confirmed block. Both probes first passed 13.3 seconds into the candidate check and 11.3 seconds into the restoration check. Those are phase-relative readiness samples. Measure interruption of existing flows separately.

The Slate also sent direct `time.cloudflare.com` lookups on both WANs. Treat these as observed stock background traffic. For a custom guard, classify any required clock bootstrap traffic explicitly and check that LAN-triggered DNS cannot use its exception. The stock result covers an established IPv4 WireGuard outage and sampled new connections. Independent on-link capture, a switch to an already unreachable target, and active Repeater failover are pending. Keep the stock captures in the ignored `diagnostics/local/` directory for comparison.

## Test environments

| Environment | Setup | Evidence |
|---|---|---|
| Mac host | `cargo test --locked`; Mockall command expectations, fake router state, fake clock for policy, and synchronization barriers for races. | Command order, deadlines, selected profile, state, resource cleanup, and configured boundary behavior. |
| Linux lab | Disposable namespaces or a VM with two distinct WireGuard peers, controlled HTTPS and DNS, and simulated uplink and resolver failures. Add as the OpenWrt command adapter becomes testable. | Real routes, process lifecycle, packet path, deterministic faults, and harness regression results. |
| Isolated Slate 7 | Record firmware and selector build. Use a wired LAN test client and keep wired LAN administration available. Capture the physical upstream and, for two-slot cases, both tunnel interfaces. | Kernel forwarding, actual exit, observed WAN traffic, management reachability, and firmware-specific recovery. |

Run the relevant hardware cases with Ethernet as the only uplink, Repeater as the only uplink, and both present for explicit failover tests. Cover the guest network when enabled. Record offload and acceleration state and match the intended deployment. The first custom release uses the disabled settings specified in the selector design. Use distinct controlled endpoints for faults and establish the expected public exit for each profile before comparing them. If two exits share a public IP, use peer and slot evidence to disambiguate.

## Run the existing automated trial

From the Mac on the Slate LAN, use the current stock capture runner. Substitute another saved peer ID when needed.

```sh
python3 scripts/slate7-leak-test.py --peer 2001
```

The runner uses `tcpdump` on the capture device and `tshark` on the Mac. It discovers the Slate's IPv4 default-route interfaces, starts the captures and LAN probes, uses the stock Dashboard to switch and restore profiles, and saves `summary.txt`, packet captures, and timestamped logs. The default observes the Slate interfaces. For the independent release check, supply one `--upstream` capture point per active uplink. The following uses example interface and SSH alias names.

```sh
python3 scripts/slate7-leak-test.py --peer 2001 \
  --upstream eth0=en5 --upstream sta1=test-ap:br-lan
```

`en5` represents a Mac adapter connected to a mirrored Ethernet port. `test-ap:br-lan` represents an upstream AP with SSH and packet capture on the interface carrying the Slate's traffic. For a wired-only capture, disconnect Repeater first and supply just the Ethernet mapping. The [README](../README.md#automated-capture-trial) documents the current command. The [tooling design](Slate7-Switcher-Test-Tooling-Design.md#selector-adapter-and-scenarios) describes how the harness will invoke the selector CLI as new features land.

## Host tests

The [current Rust tests](../tests/selector-transitions.rs) cover Direct-to-VPN command ordering, failure before the VPN opens, cancellation before and during work, per-command timeouts, and cleanup failure. Add the following as their corresponding code lands. Assert resulting egress and resolver state alongside command calls and reported status.

| Case | Setup and expected result |
|---|---|
| Profile import and authorization | Exercise valid IPv4 and dual-stack inputs, duplicate fields, malformed and oversized profiles, prohibited hooks, denied socket access, and interrupted import. Invalid requests preserve active state. Temporary test credentials are removed and absent from logs, status, and process arguments. |
| Transition ordering | Fail each route, guard, health, resolver, live verification, and persistence step. Verify egress only opens for the verified path. If rollback fails, confirm the closed state or `UNVERIFIED` when closure itself cannot be confirmed. Preserve both errors. |
| Cancellation and stale work | Pause or change mode/uplink before a side effect commits and after it commits but before completion arrives. Release the old result. It cannot reopen forwarding, renew Direct, or save a profile. Reconcile any already-applied changes before the next job. |
| Backpressure and helper cleanup | Hold a job, flood uplink events, send competing mode requests and a partial socket frame. Verify responsive status, bounded work and output, recovery priority, and helper process reaping after timeout or cancellation. |
| Auto ranking and health | Exercise ties, stale scores, eligibility, backoff, dwell and margin just below, at and above their boundaries, and two consecutive qualifying samples. A changed challenger or invalid sample resets the streak. One reachable health target resets the failure count. |
| Budget and workload | Exercise deferment under load, a missed probe interval, budget exhaustion and expiry, and canceled or partial transfers. Bytes already delivered remain charged. Recovery and active health take priority. |
| Persistence | Simulate death or I/O failure before rename, after rename and before directory sync, and after durable commit. Restart with absent, invalid or ineligible state. Validate recovery under the configured protected policy and absence of persisted Direct authorization. |

## Live cases and acceptance criteria

Run probes before the action, throughout the transition or fault, and after restoration. Record status, actual traffic paths, and local admin reachability. A faulted case must show that the fault was applied and exercised, for example with endpoint drop counters and the corresponding change in tunnel traffic.

| Stage and case | Action | Pass condition |
|---|---|---|
| Stock and shortcut switch | Start with healthy A, select B, then restore A. Repeat with B already blocked at selection, and with B blocked only after it is established. | Healthy switches reach the intended exit with fresh DNS. Unavailable B produces no direct client egress, and restoration is verified. Capture the behavior of the existing flow and preserve local administration. |
| Candidate isolation | Run a download and a marked UDP stream over A while probing B. Repeat with a bad key, unreachable B, a shared or missing route, and a stale probe result. | Candidate traffic uses its own verified path. A's exit and DNS stay stable during candidate testing. Invalid candidates never become the client path. |
| Protected startup and switch | Boot with a healthy pinned profile, an unavailable pin, and an invalid clock. Switch healthy A → B → A. Repeat with B's resolver verification failing and with A also failing rollback. | Gates open only for a verified route and resolver. The observed exit and status agree. Failed rollback leaves client egress closed, with `RECOVERING` for pending DNS cleanup or `UNVERIFIED` for unconfirmed guard closure as applicable. |
| Fixed outage and interface loss | Block the selected endpoint while a healthy alternative exists. Repeat with active tunnel or route deletion. | Retry the selected profile, close client egress during the fault, and recover only on the selected profile after successful validation. |
| Auto reconnect and fallback | Blackhole A. First restore A during its reconnect window. Then hold the fault through detection and reconnect, fail the top-ranked fallback, and leave the next candidate healthy. Finally block all eligible encrypted paths. | Prefer A on successful reconnect. After expiry, try eligible fallbacks in measured order. Open only for the first verified path. Stay blocked with no verified path. Exercise failure of either health target in separate runs. |
| WAN change during work | Unplug Ethernet while Repeater is ready and again while it is unavailable or captive. Repeat Repeater → Ethernet while a candidate job is in flight. | Stale work is canceled or reconciled before reopening. Protected traffic stays within an authorized tunnel and its freshly validated uplink. LAN admin remains reachable. |
| Pause and resume | Pause from a healthy VPN, from Direct, and while a switch is in flight. Keep traffic running and resume with a healthy and an unavailable protected path. | Pause blocks external client egress promptly and preserves local administration. Resume runs protected validation again and leaves egress closed if validation fails. |
| Guard, DNS and lifecycle | Start capture before boot. Repeat with daemon kill, daemon stall, ordinary firewall reload, and vendor network restart. Fail resolver reload and hold a stale resolver list. Probe old and new flows, router DNS, direct external DNS, DoH, and IPv6. | No direct protected client traffic or LAN-triggered DNS appears on any upstream. Forwarded IPv6 stays blocked in the initial release. Required bootstrap traffic matches the documented exception. Fresh external DNS fails while closed and wired LAN administration works. |
| Direct and return to VPN | Activate Direct locally. Verify NAT, WAN DNS and unsolicited inbound rejection. Keep existing TCP and UDP flows and fresh DNS running when leaving Direct. Repeat with an unavailable VPN and with a Direct crash or stall immediately after lease renewal, holding off restart. | Only approved clients and uplink use Direct. Existing and new Direct egress stop at explicit revocation, or within **five seconds** of daemon death or loss of progress. Startup restores only a verified protected mode. Test guest isolation when enabled. |
| Tailscale, when enabled | Commission each exit. Test manual pin, revocation or outage, available and exhausted fallback, and both direct and relayed transport. Exercise healthy Proton, repeated degradation, and recovery back to Proton. | The observed exit and resolver match the selected policy. Manual mode stays pinned on failure. Auto uses only authorized encrypted paths, follows its health and performance thresholds, and denies LAN DNS access to the router bootstrap exception. |
| Soak and constrained uplink | Run normal router services, a call or equivalent paced UDP stream, and repeated probe timeouts and switches for multiple hours. Compare against an idle and stock baseline. | CPU, memory and child count stabilize. Missed work does not queue. Probe and benchmark budgets hold, and wired management remains responsive. Record call interruption and throughput separately. |

## Measurements, evidence, and release gates

Record wall-clock timestamps for cross-device correlation and monotonic durations for elapsed time. Capture the action or fault time, confirmed detection, egress closure, last successful old-path probe, first successful new HTTPS and fresh DNS, observed exit, and restoration. Record last WAN packet for existing Direct flows when testing revocation. For Auto, keep the fault in place through the configured health and reconnect windows. The current stock trial's roughly 25-second block can end before three failed health rounds spaced 20 seconds apart. Use the actual configuration when setting the fault deadline.

| Result | Required evidence |
|---|---|
| Pass | Expected transition or fault behavior, verified traffic path, required management access, and clean capture coverage for the entire scenario. A protected run has zero observed direct test traffic and LAN-triggered DNS at all required upstream points. |
| Fail | Any verified bypass, unexpected exit, wrong state or forwarding transition, missed safety deadline, or loss of required administration. A packet showing a direct TCP SYN counts even if the request never completes. |
| Inconclusive | A missing or dropped capture, failed traffic or path control, unexercised fault, uncertain timing at a deadline, or unavailable expected-exit evidence. Repeat after correcting the setup. Preserve any positive bypass evidence. |

For each milestone, run the host suite and its relevant live rows before enabling the feature on the primary LAN. Run the stock and selector healthy-switch cases on the same uplink and workload. Set a numerical recovery target before Auto rollout using the stock and selector measurements and the intended call workload. Repeat each protected transition at least three times per applicable topology as an initial test-plan default. Report repetitions, interruption ranges, faults, retry settings, build IDs, applied policy, and any incomplete coverage. Keep packet captures, route and state snapshots, probe logs, and summaries together under `diagnostics/local/`. Use the [selector release gates](Slate7-WireGuard-Selector-Design.md#7-implementation-sequence-and-release-gates) to determine which feature can graduate.
