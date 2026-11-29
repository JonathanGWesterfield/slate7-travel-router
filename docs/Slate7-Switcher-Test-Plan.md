# Slate 7 switcher test plan

Use this plan to validate the GL.iNet stock switch, the Rust selector, and the packet path on a GL-BE3600. The [selector design](Slate7-WireGuard-Selector-Design.md) defines the expected behavior. The [test tooling design](Slate7-Switcher-Test-Tooling-Design.md) specifies the harness and faults used here. Run the [firmware capability tests](Slate7-Firmware-Capability-Tests.md) first to determine which functions can stay with the firmware and installed utilities.

## Saved WireGuard profiles

Use the profile names in the Dashboard and the matching peer IDs in script arguments such as `--peer`.

| Dashboard profile | Peer ID |
|---|---:|
| `Wireguard-US-NY#692` | `2001` |
| `Wireguard-US-NY#701` | `2002` |
| `Wireguard-US-NY#441` | `2003` |
| `Wireguard-US-FL#187` | `2004` |
| `Wireguard-US-TX#142` | `2005` |
| `Wireguard-US-TX#146` | `2006` |

## Stock baseline already measured

The automated run on November 27, 2026 exercised FL#187 → NY#692 → FL#187 with both stock kill switches enabled. Ethernet carried the WireGuard traffic. The Slate captured both `eth0` and `sta1` and reported zero kernel drops. Neither capture showed a direct HTTPS connection attempt or a fresh test DNS query. The WireGuard rule counted 499 drops during about 25 seconds of blocked transport. All eight scheduled HTTPS probes failed, and 11 fresh DNS probes returned no answer during the confirmed block. Both probes first passed 13.3 seconds into the candidate check and 11.3 seconds into the restoration check. Those are phase-relative readiness samples. Measure interruption of existing flows separately.

The Slate also sent direct `time.cloudflare.com` lookups on both WANs. Treat these as observed stock background traffic. For a custom guard, classify any required clock bootstrap traffic explicitly and check that LAN-triggered DNS cannot use its exception. The stock result covers an established IPv4 WireGuard outage and sampled new connections. Independent on-link capture, a switch to an already unreachable target, and active Repeater failover are pending. Keep the stock captures in the ignored `diagnostics/local/` directory for comparison.

### Stock ordered fallback

Both runs on November 27, 2026 kept the saved order FL#187 → NY#692 → NY#441 and both stock kill switches enabled. The router continued to report FL#187 throughout each block. Both Slate-side WAN captures had zero kernel drops and zero direct matches for the test probes in both runs.

| Run | Packets dropped to FL#187 | Continuous probes in the confirmed outage | First verified HTTPS recovery |
|---|---:|---|---|
| 90 seconds (`leak-test.lkm88dq0`) | 1,948 | 37 HTTPS failures, 38 fresh DNS queries with no answer | NY#692, 5.7 seconds after unblock |
| 180 seconds (`leak-test.wksgyt0b`) | 3,771 | 78 HTTPS failures, 78 fresh DNS queries with no answer | NY#692, 5.7 seconds after unblock |

The 180-second run also recorded 52 failed diagnostic HTTPS samples and saw outbound WireGuard traffic to NY#692 on `eth0` only after block removal. NY#692 remained active at the end of the 25-second recovery observation in both runs. Stock ordered fallback missed both recovery windows on this firmware and topology. This establishes a lower bound on the observed stock outage. The longest tested block was 180 seconds. The [capability test procedure](Slate7-Firmware-Capability-Tests.md#180-second-stock-fallback-follow-up) reproduces the extended run.

### Dashboard switch during the fault

In the manual trial on November 27, 2026 (`leak-test.xhvonhsu`), the operator selected NY#692 during the 180-second block on FL#187. The diagnostic first reported NY#692 at +9.2 seconds and verified HTTPS at +18.0 seconds after the block started. Continuous HTTPS and fresh DNS first succeeded around +17 seconds. Ethernet captured WireGuard traffic to NY#692 during the block. The fault counted 124 drops, and both WAN captures had zero direct matches for the test probes. The Dashboard click time was unrecorded, so these measurements describe elapsed time from the fault.

The automatic-fallback runner reported an inconclusive result because its combined check for unchanged saved order and protection flags failed after the manual change. The capture and probe evidence establishes recovery while FL#187 was still blocked. Check both protection flags separately in the commanded trial.

### Loopback RPC switch during the fault

The [commanded failover trial](Slate7-Firmware-Capability-Tests.md#commanded-failover-with-the-original-peer-blocked) passed on November 27, 2026 (`leak-test.rzg_m54y`). The Slate acknowledged the `set_tunnel` call in 0.3 seconds. NY#692 provided HTTPS and fresh DNS 13.8 seconds after the request, or 16.9 seconds after the block began. The public IPv4 changed, both kill switches read back enabled, and both Slate-side captures had zero direct matches for the test probes. The script restored FL#187 → NY#692 → NY#441 and verified connectivity on FL#187.

Stock ordered fallback missed 180 seconds under this fault. Use the [loopback RPC adapter](Slate7-WireGuard-Selector-Design.md#stock-vpn-adapter) for explicit profile trials. Use the same fault and captures to compare the binary and measure acknowledgment separately from verified connectivity. In host tests, exercise a slow or unresponsive web server and a timed-out request that applies late. Require serialized reconciliation and accurate status before another switch.

## Candidate measurement during a call

On November 28, 2026, the [call trial](../README.md#measure-the-connection-during-a-call) sampled TCP connection time from a Mac on the Slate LAN using short IPv4 HTTPS requests to Cloudflare. Each upload sent 64 KiB at a configured 8 KiB/s, with ten Mac probes before the upload and eight afterward. The guard stops on a failed Mac probe or two consecutive probes at least 40 ms above the baseline median. With these sample counts, the script's reported p95 is the highest sample in each phase.

| Run and setup | Mac baseline median / peak | During upload median / peak | After upload median / peak | Upload result |
|---|---:|---:|---:|---|
| `call.98iunl95.jsonl` · Solo Meet, upload through primary FL#187 | 66.2 / 69.0 ms | 66.4 / 80.8 ms | 67.7 / 69.0 ms | 64 KiB in 8.1 s |
| `call.vc3v_y75.jsonl` · Meet with the other client on upstream Wi-Fi, upload through primary FL#187 | 66.7 / 93.4 ms | 69.0 / 78.7 ms | 67.2 / 81.8 ms | 64 KiB in 8.1 s |
| `call.2ibio8yx.jsonl` · NY#692 candidate upload, Meet participation unconfirmed | 64.6 / 77.8 ms | 69.0 / 74.5 ms | 67.6 / 72.2 ms | 64 KiB in 8.0 s |
| `call.9e0maybx.jsonl` · NY#692 candidate upload during confirmed two-person Meet, Mac on primary FL#187 and phone on test tunnel | 69.2 / 74.9 ms | 66.8 / 110.8 ms | 71.1 / 77.4 ms | 64 KiB in 8.0 s |

All four uploads returned HTTP 200 and all 108 Mac probes across the three phases succeeded. During the confirmed dual-tunnel Meet, one probe reached 110.8 ms against a 109.2 ms guard threshold at 9:05:37 a.m. Central. The next probe returned to 66.8 ms, so the guard let the upload finish. The upload ran from 9:05:34 to 9:05:43 a.m. Central. Local fixtures also exercised a failed Mac probe, two consecutive slow probes, and rejection of an unexpected candidate exit.

The Slate showed distinct WireGuard endpoints and bound HTTPS exits for FL#187 (`2004`, `wgclient1`, `146.70.183.174`) and NY#692 (`2001`, `wgclient2`, `149.40.49.15`). The Mac kept the FL exit throughout. The spare-device rule for NY was above the primary rule, both tunnel kill switches read back enabled, and Enhanced Kill Switch was enabled. The phone initially reported the FL address. The operator later confirmed that the phone was connected to the test tunnel during the final Meet. The recorded candidate path evidence comes from the Slate's interface-bound requests and WireGuard counters.

The probe-only run (`call.1yzgjvtx.jsonl`) recorded five successful paired requests on each path, with median TCP connection times of 66.4 ms on FL and 70.3 ms on NY. The candidate WireGuard counters advanced by 28,096 bytes received and 9,744 bytes sent during those checks. They also advanced during both candidate-upload runs' pre-upload probes. Each pair sampled the Mac on FL and a router-originated request bound to NY.

These runs establish that an already configured stock test tunnel can carry a bounded router-originated upload while the Mac continues to use the primary VPN and answer the HTTPS probes during a call. The evidence covers TCP connection time at the tested rate and topology. The MVP cases below qualify rotating that test tunnel and promoting its profile. The raw JSONL logs are under `diagnostics/local/slate7-call-quality/`.

## Two-tunnel Auto MVP

Use the [standby rotation runner and lab setup](Slate7-Firmware-Capability-Tests.md#run-the-standby-rotation-and-promotion-tests) to qualify stock rotation and observe a Dashboard policy promotion. The lab uses FL#187 as A (primary), NY#692 as B (starting standby), and NY#441 as C (rotation candidate).

Start with two stock Dashboard tunnels, with both per-tunnel kill switches and Enhanced Kill Switch enabled. Assign the regular LAN to the primary and reserve the test tunnel for bound probes and an optional lab client. Compare the tunnels on the same uplink. The selector observes each live peer and endpoint and runs its bound measurements on the router. The wired LAN client independently verifies its exit, HTTPS, and uncached DNS. Keep independent upstream captures running from before candidate rotation through promotion and any restoration.

| Case | Pass condition |
|---|---|
| Rotate the test tunnel | Start with A serving an existing LAN UDP stream, then change the test tunnel from B to C and repeat with C unreachable. Verify bound tests use the intended candidate. A keeps its exit, DNS, and existing flow without a rotation-induced interruption. |
| Throughput floors and responsiveness | Exercise values just below, at, and above **30 Mb/s download** and **9 Mb/s upload** independently. A challenger that misses either floor is rejected. When both profiles meet the floors, a challenger with materially better upload-loaded latency and no increase in failures can win despite lower goodput. A challenger that meets both floors can replace an incumbent below either floor. Ties and two below-floor results retain the incumbent. |
| Comparable measurements | Use the same fixed destinations, router settings, and paced loads on both profiles. Record upload and download goodput and idle, upload-loaded, and download-loaded latency. Record sample count, tail latency, probe failures, and the selected profile. Compare the responsiveness ranking with a paced UDP stream or call telemetry. An incomplete sample, a changed uplink, or material competing traffic cannot qualify a challenger. |
| Candidate unavailable | Block the challenger before its initial checks and again in a separate run immediately before promotion. The primary keeps serving the LAN. In separate runs, block the challenger just after promotion and block both endpoints. Verify protected restoration to the old primary only when it is revalidated. If both are down, clients remain offline and wired administration stays reachable. |
| Scheduling and byte budget | A busy LAN or exhausted budget defers bulk transfers. Lightweight probes can still run under their own bounds. Cancel measurement on a material uplink change, charge partial upload and download bytes, and reconcile live state before another write. A timed-out write cannot trigger a concurrent rotation, promotion, or restoration. |
| Promotion and privacy | On a winning comparison, recheck candidate health and move LAN traffic and DNS to the already tested tunnel. Reuse the former primary only after verifying the new assignment. On a rejected comparison, the LAN stays on the primary. Capture existing and new IPv4 flows, fresh DNS, functional IPv6 attempts, and router benchmark traffic across both cases. Client and benchmark traffic stay inside the intended VPN or fail. |

### Standby isolation lab

Qualify a way to rotate the standby while **FL#187** continues carrying the Mac’s traffic and resolving fresh DNS. Keep **NY#692** as the starting standby and **NY#441** as the replacement. The November 28 stock batch `batch.46av4idn` reported 13 failed fresh DNS probes during healthy rotation and restoration while all 110 pinned HTTPS probes succeeded. It also observed DNS failures during the blocked-candidate case. The firmware’s VPN apply path restarts `dnsmasq`, and the router logged DNS service restarts during the batch. The next comparison tests whether keeping standby changes isolated also keeps primary DNS working.

#### Setup and controls

1. Use an isolated Slate LAN. For the first paired comparison, connect the Slate WAN by Ethernet only. The Mac can use the Slate’s Wi-Fi for diagnostics. For release qualification, use a wired LAN test client as specified by the [stock VPN adapter requirements](Slate7-WireGuard-Selector-Design.md#stock-vpn-adapter). Record the firmware build, uplinks, client link, DNS settings, and acceleration state. Keep them fixed across the stock and proposed methods.
2. Start with FL#187 as the sole selected profile on the all-clients primary rule and NY#692 as the sole selected profile on the standby rule. Scope standby to the spare device until promotion. Keep both per-tunnel kill switches and Enhanced Kill Switch enabled. Verify distinct endpoints, the live peer and exit for each path, and the Mac’s FL#187 exit before starting. Save the real starting configuration so the runner can restore it even if the lab needs to enable or narrow a rule temporarily.
3. Run fresh DNS through the Slate, pinned HTTPS, and a paced UDP echo stream to a controlled receiver. For call continuity, compare packet loss, timing variation, and the longest UDP reply gap with the no-change control. Start independent WAN capture on every active uplink for the leak-protection check and verify visibility of WireGuard transport before scoring it. The current lab is IPv4-only with IPv6 disabled.
4. For the diagnostic comparison, add a second fresh DNS probe from the router through FL#187 to its approved resolver. Use a unique name with a known answer for each query, including queries from the two different locations. Verify the control’s tunnel path before using its results. Record the DNS service’s stop and start events, process and listening state, and both probe results on the same timeline. A failed LAN DNS probe alongside a successful primary-tunnel DNS control narrows the fault to the Slate’s resolver or its LAN-facing path.

#### Test order and design requirements

| Case | Functional requirement in the design | Test action and pass evidence |
|---|---|---|
| No-change control and stock comparison | Compare on the same uplink and verify the intended paths. [Two-tunnel MVP](Slate7-WireGuard-Selector-Design.md#two-tunnel-mvp) | First run the probes with both profiles unchanged for a window comparable to the rotation and restoration. Then rotate NY#692 → NY#441 → NY#692 through the stock Dashboard operation on the same topology. Record the acknowledgment, live peer, bound exit, primary DNS and HTTPS, UDP sequence gaps, and DNS service events for both directions. A failed no-change control makes the comparison inconclusive. The stock run establishes the reference behavior for this topology. |
| Healthy standby-only rotation | Benchmark in isolation and keep normal LAN traffic on the primary. [Success criteria](Slate7-WireGuard-Selector-Design.md#success-criteria) · [Two-tunnel MVP](Slate7-WireGuard-Selector-Design.md#two-tunnel-mvp) | Repeat the same rotation and restoration with the proposed standby-only operation. Verify NY#441 and then NY#692 by live peer, endpoint, and a tunnel-bound probe. FL#187 must retain the Mac’s exit with zero failed fresh DNS or pinned HTTPS probes during both changes. The paced UDP stream stays within the runner’s initial 0.5-second maximum reply gap. Record DNS restarts and route changes to explain any failure. |
| Unavailable candidate | Reject an unhealthy challenger and leave the primary assignment in place. [Two-tunnel MVP](Slate7-WireGuard-Selector-Design.md#two-tunnel-mvp) | Make only NY#441 unreachable before rotation. Verify the fault was exercised and the candidate fails its bound check. Confirm the Mac stays on FL#187 and meets the healthy-rotation continuity checks. Restore NY#692 and verify both paths. No promotion should occur. |
| Verified promotion and rejected promotion | Promote a healthy candidate only after fresh validation. Reconcile an uncertain assignment before another write. [Two-tunnel MVP](Slate7-WireGuard-Selector-Design.md#two-tunnel-mvp) · [Stock VPN adapter](Slate7-WireGuard-Selector-Design.md#stock-vpn-adapter) | Use a healthy fixture to check that the Mac’s HTTPS exit and fresh DNS move to the tested tunnel. For automatic selection, also supply a fresh paired comparison that makes the candidate eligible and a winner under the design’s ranking policy. Measure any reconnect gap. Verify assignment before reusing the former primary, then revalidate FL#187 before restoring it. Repeat with the candidate made unreachable just before the final health check. The Mac must stay on FL#187 in that run. Exercise a late apply after a timeout with a fake adapter first. Verify the controller reads back actual state before any second write. |
| WAN protection and local recovery | Keep direct client traffic and LAN-triggered DNS off the WAN while retaining local admin access. The separate IPv6 protection requirement applies to IPv6 qualification. [Success criteria](Slate7-WireGuard-Selector-Design.md#success-criteria) · [Independent guard](Slate7-WireGuard-Selector-Design.md#independent-guard) | Throughout each live transition, generate identifiable IPv4 HTTPS, fresh DNS, and UDP. Observe the permitted encrypted transports and require zero matching clear test traffic on independent WAN captures. Check local SSH or admin access across the outage. In a separate isolated run, use a local timer to stop the worker after a temporary change has been confirmed. Verify the Slate restores the saved rules on lease expiry and rejects late writes. The rollback timer verifies lab recovery. The WAN captures verify traffic protection. |

#### Execution and decision

Use the [standby isolation collector](Slate7-Firmware-Capability-Tests.md#collect-the-standby-isolation-evidence) for the paired comparison. It records the stock operation and an experimental runtime-only swap of the standby WireGuard interface. It exercises that swap only when the standby profiles have compatible interface settings and the candidate uses different credentials from the primary. The stock rules continue to own client routing and kill switches. The result qualifies the tested operation and topology. A production adapter also needs to reconcile the effective peer with the saved state before promotion.

Keep changes and restoration local to the Mac and Slate. The collector stages each group with 30-second transition waits, a five-minute local deadline, and a six-minute Slate rollback deadline. Collect evidence through recovery without relying on the Internet or Dashboard prompts. The collector saves raw records and a collection manifest. Score cases after receiving the entire evidence set.

Record each request, acknowledgment, live verification, first failed and recovered probe, DNS service event, and restored state. Keep raw probes, capture files, rule snapshots, and a per-case verdict under `diagnostics/local/slate7-standby-runs/`. For qualification, repeat each protected transition at least three times per applicable topology as specified in [Measurements, evidence, and release gates](#measurements-evidence-and-release-gates). Use **FAIL** for an observed continuity or protection violation. Missing UDP leaves the call-continuity verdict inconclusive. Missing independent capture leaves the leak-protection verdict inconclusive. Score each scope after collecting its evidence.

If the proposed operation keeps FL#187 healthy through both rotation cases, advance it to promotion and full traffic-protection qualification. If the stock operations available on this firmware all disrupt primary DNS, scope the fallback to standby rotation and its effect on the primary resolver. Repeat this lab before enabling Auto. [Design decision](Slate7-WireGuard-Selector-Design.md#1-design-decision) · [Implementation sequence and release gates](Slate7-WireGuard-Selector-Design.md#7-implementation-sequence-and-release-gates)

### Manual standby rotation implementation

The first Rust standby milestone covers read-only status and a synchronous, operator-requested standby rotation. GL.iNet owns both client policies and the kill switches. Start with FL#187 serving the LAN and NY#692 saved on the standby. Use NY#441 as the challenger. The November 28 lab observed continuous Meet media and working LAN DNS during the experimental runtime swap, and repeated DNS timeouts during stock rotation. Use the [selector-specific runner](Slate7-Firmware-Capability-Tests.md#run-the-rust-selector-standby-tests) to exercise the binary with the same observers.

#### CLI contract for the test driver

| Command | Contract |
|---|---|
| `wg-selector --version` | Return the build version. The collector separately checks the SHA-256 of the binary staged on the Slate. |
| `wg-selector status --json` | Exit 0 and return one JSON object containing `primary` and `standby`. Each contains numeric `tunnel_id`, `saved_peer`, and `live_peer`, plus the interface name in `interface`. The status command reads current router state. |
| `wg-selector standby rotate --peer ID --json` | The synchronous command selects a saved profile in the live standby interface. Exit 0 with `{"outcome":"verified","peer":2003,"exit":"149.102.226.200"}` only after live peer, endpoint and bound IPv4 exit verification. The same command accepts the saved standby ID to restore it. |
| Candidate fails the bound health check | Exit 3 with `{"outcome":"rejected","peer":2003}` only after restoring and revalidating the original standby. Other errors use another nonzero exit code. Bound the synchronous command and all helpers. Any uncertain write requires readback and reconciliation before the next write. |

The collector cross-checks status against Dashboard and WireGuard reads, verifies the candidate and restored exits independently, and arms the router-local snapshot before running the first mutating command. Keep a successful swap active long enough to observe the primary. Stage keys only on the Slate and exclude them from test logs and status.

#### Host tests to add with the Rust adapter

Run `cargo test --locked` using the existing [fake router and Mockall tests](../tests/selector-transitions.rs). Use a fake clock or a synchronization barrier for timing-sensitive cases. Assert the modeled effective state and the sequence of writes and reads.

| Case | Expected result |
|---|---|
| Saved and live peers agree, then diverge | Status reports both values and their interface. A standby swap reads back the candidate and reports a verified result only after the bound exit succeeds. The primary, Dashboard scope, and protection flags are unchanged. |
| Invalid candidate or preflight | Reject an incompatible interface configuration, credentials shared with the primary, an unexpected saved or live peer, or protections that cannot be verified. The command issues zero writes. |
| Failure before and after a write | Health failure restores the old standby and verifies it before reporting rejection. Failed restoration or an unverified peer yields an error. Exercise write, verification, cleanup, cancellation, and deadline failures. |
| Timed-out write and late apply | Hold the first completion past the deadline and let it apply late. Reject competing writes while the outcome is uncertain. Read the effective peer and policy before rollback or another operation. Exercise a changed uplink during the pending operation. |

#### Hardware acceptance

| Case | Evidence required |
|---|---|
| No change | Fresh LAN DNS and pinned HTTPS succeed, the wired Mac sees the FL#187 exit, and the controlled UDP stream establishes a baseline. |
| Healthy rotation and restoration | Run NY#692 → NY#441 → NY#692 through the staged Rust binary. Confirm candidate and restored runtime identities and exits. During the full window, require the FL#187 exit, zero fresh LAN DNS or pinned HTTPS failures, no resolver restart, and a maximum UDP reply gap of 0.5 seconds. Compare UDP sequence loss with the steady baseline. |
| Unavailable candidate | Block only NY#441 and record a positive drop count. The selector reports rejection and the harness verifies NY#692 restored while NY#441 is still blocked. Apply the same primary continuity checks. |
| Primary fails after healthy standby rotation | Leave verified NY#441 active on the standby, then block only FL#187's transport. Require positive drops and confirm NY#441 remains reachable through its bound probe. During the block, fresh LAN DNS and HTTPS fail and the existing UDP probe stream receives no replies for packets sent under the fault. Confirm wired admin access and zero clear probe packets on the WAN. Unblock FL#187, verify its exit and fresh DNS, and restore NY#692. |
| WAN protection and admin access | Capture off the Slate on every active uplink before the case and through restoration. Confirm capture visibility and WireGuard transport. Require zero matching direct HTTPS, fresh DNS, or identified UDP packets and continued wired access to the Slate. Score HTTPS packets with both the Slate's WAN source addresses and the test client's original IPv4 address. Cover IPv6, alternate DNS transports, and other topologies separately under the release plan. |

Run one paired comparison on Ethernet first and repeat each protected transition at least three times per applicable topology before release. Use the same starting state, workload and probes for stock and selector reference runs. Keep acknowledgments, verification, and recovery timestamps separate. Missing UDP, capture coverage, or exercised fault evidence leaves the affected case inconclusive.

#### Promotion and recovery follow-up

Use the same observers for the next test driver. Promote NY#441 after a runtime swap while the saved standby still points to NY#692. Confirm the applied LAN policy, live peer, expected HTTPS exit, and fresh DNS on the promoted path. This catches a policy apply that reloads the saved peer instead of retaining the tested peer. Record reconnect time separately from rotation continuity. Block the candidate immediately before promotion, immediately after promotion, and then block both paths. Verify the previous primary before reopening it and confirm local access when both paths fail. Exercise selector or worker death with a pending mutation, using the existing lease test as the lab rollback reference. To enable Auto, use real paired benchmark samples on the same uplink and verify the throughput floors, responsiveness margin, and final bound health check.

## Test environments

| Environment | Setup | Evidence |
|---|---|---|
| Mac host | `cargo test --locked`; Mockall command expectations, fake router state, fake clock for policy, and synchronization barriers for races. | Command order, deadlines, selected profile, state, resource cleanup, and configured boundary behavior. |
| Linux lab | Disposable namespaces or a VM with two distinct WireGuard peers, controlled HTTPS and DNS, and simulated uplink and resolver failures. Add as the OpenWrt command adapter becomes testable. | Real routes, process lifecycle, packet path, deterministic faults, and harness regression results. |
| Isolated Slate 7 | Record firmware and selector build. Use a wired LAN test client and keep wired LAN administration available. Capture the physical upstream and, for two-slot cases, both tunnel interfaces. | Kernel forwarding, actual exit, observed WAN traffic, management reachability, and firmware-specific recovery. |

Run the relevant hardware cases with Ethernet as the only uplink, Repeater as the only uplink, and both present for explicit failover tests. Cover the guest network when enabled. Record offload and acceleration state and match the intended deployment. The first custom release uses the disabled settings specified in the selector design. Use distinct controlled endpoints for faults and establish the expected public exit for each profile before comparing them. If two exits share a public IP, use peer and slot evidence to disambiguate.

### Run the Linux routing and process fixtures

In a disposable Linux VM, run `scripts/slate7-linux-fixtures.sh` as root with Cargo, iproute2, util-linux, nftables, dnsmasq and dig available. The launcher builds the test before entering private network, mount and PID namespaces. It runs the cases serially. It exits 77 on an unsupported host or when a prerequisite is missing.

The fixture uses a LAN namespace and two synthetic upstream paths. Each upstream answers the same DNS address with a different response. The tests independently observe Linux routes, LAN forwarding, a live dnsmasq resolver and its managed upstream file. Cases cover a healthy route switch, a failed upstream resolver, a kernel-rejected rollback, a canceled transition after it applied changes, and process-group cleanup for stalled and orphaned helpers. The synthetic paths exercise the controller through a test adapter independent of Slate firmware.

On a Mac, run `cargo test --locked --test slate7-linux` for the portable process tests. The real network cases require the Linux launcher. Record Linux fixture results separately from the wired Slate hardware qualification.

## Firmware upgrade qualification

Run the short contract smoke on the first boot of each candidate firmware on the isolated Slate. Run the full gate before promoting that firmware to the primary LAN. Compare the candidate with the last qualified firmware using the same selector binary, two provisioned test profiles, and the same traffic and capture setup. For a settings-preserving upgrade, snapshot the tunnel and protections beforehand and check the migrated state before reconfiguring the lab. Record the model, firmware version, release and build, and selector revision or binary digest. Use GL-BE3600 `4.10.3 release1 build 1132` as the initial stock reference. The measured trials above provide part of that baseline.

| Stage | Checks |
|---|---|
| Read-only RPC smoke | Exercise `vpn-client.get_tunnel` through the normal loopback transport. Validate the correlated success reply and the expected error reply to a malformed read request. Check the types and meaning of the required fields. Confirm the expected tunnel ID, WireGuard group, ordered peer IDs, tunnel kill switch, and disabled default WAN rule. Allow extra fields that leave the required behavior intact. Stop before mutation on a smoke failure. |
| Healthy switch | Run A → B → A through the stock driver, then through the deployed Rust selector and its normal CLI. Exercise `vpn-client.set_tunnel` with the selected tunnel, group and ordered peer list. Check the acknowledged tunnel ID, saved order, actual peer and endpoint, handshake, intended LAN exit, fresh LAN DNS, and HTTPS. Measure acknowledgment and verified recovery separately. Confirm both protections, wired administration, and zero direct test traffic or LAN-triggered DNS on the captured upstreams through restoration. |
| Fault and recovery | Repeat the switch with the requested peer already blocked, then command a switch to a healthy peer while the current endpoint stays blocked. Confirm the fault with the existing counter and traffic evidence. Check expected error or recovery semantics, retention of both protections, no direct packets, and recovery on the intended peer. Verify that the driver restores the original saved order, effective peer, connectivity, and local admin access. |
| Other interactions in use | Repeat the boot, firewall reload, and uplink-change cases below for the deployed configuration. If Auto is enabled, repeat test-tunnel rotation, promotion, and privacy cases. Exercise additional stock operations such as a protection setter only when the adapter uses them. Verify each operation's actual effect and restoration. |

Report the smoke result as soon as it finishes. Publish the complete `PASS`, `FAIL`, or `INCONCLUSIVE` result with the first failing RPC field or state transition, expected and observed values, build identities, and links to capture or probe evidence. Only a complete pass qualifies the build pair.

If the existing stock calls fail on the candidate, capture the current Dashboard operation in the isolated lab to see whether the firmware changed the wire contract or the behavior. If the stock case passes and the selector case fails, compare the selector's request and state handling against the stock case. Preserve sanitized failing envelopes as host regression fixtures. Fix the adapter or affected transition logic, then rerun the gate on the candidate and every previously qualified firmware build still supported by the release. Keep the approved traffic and protection requirements when updating the fixtures.

## Run the existing automated trial

From the Mac on the Slate LAN, use the current stock capture runner. This example selects NY#692 (`2001`). Substitute another [saved peer ID](#saved-wireguard-profiles) as needed.

```sh
python3 scripts/slate7-leak-test.py --peer 2001
```

The runner uses `tcpdump` on the capture device and `tshark` on the Mac. It discovers the Slate's IPv4 default-route interfaces, starts the captures and LAN probes, uses the stock Dashboard to switch and restore profiles, and saves `summary.txt`, packet captures, and timestamped logs. The default observes the Slate interfaces. For the independent release check, supply one `--upstream` capture point per active uplink. The following uses example interface and SSH alias names.

```sh
python3 scripts/slate7-leak-test.py --peer 2001 \
  --upstream eth0=en5 --upstream sta1=test-ap:br-lan
```

For the Ethernet-only run, leave the Slate WAN cabled to a LAN port on the main router, disconnect the Slate's Repeater uplink if it is active, and supply just the Ethernet mapping. `en5` is an example interface for a separate Mac capture adapter connected to a mirror port. `test-ap:br-lan` represents an upstream AP with SSH and packet capture on the interface carrying the Slate's traffic. See the [lab wiring and route check](Slate7-Firmware-Capability-Tests.md#run-the-standby-rotation-and-promotion-tests) and the [tooling design](Slate7-Switcher-Test-Tooling-Design.md#selector-adapter-and-scenarios).

## Host tests

The [current Rust tests](../tests/selector-transitions.rs) cover Direct-to-VPN command ordering, failure before the VPN opens, cancellation before and during work, per-command timeouts, and cleanup failure. Add the following as their corresponding code lands. Assert resulting egress and resolver state alongside command calls and reported status.

| Case | Setup and expected result |
|---|---|
| Profile import and authorization | Exercise valid IPv4 and dual-stack inputs, duplicate fields, malformed and oversized profiles, prohibited hooks, denied socket access, and interrupted import. Invalid requests preserve active state. Temporary test credentials are removed and absent from logs, status, and process arguments. |
| Transition ordering | Fail each route, guard, health, resolver, live verification, and persistence step. Verify egress only opens for the verified path. If rollback fails, confirm the closed state or `UNVERIFIED` when closure itself cannot be confirmed. Preserve both errors. |
| Cancellation and stale work | Pause or change mode/uplink before a side effect commits and after it commits but before completion arrives. Release the old result. It cannot reopen forwarding, renew Direct, or save a profile. Reconcile any already-applied changes before the next job. |
| Backpressure and helper cleanup | Hold a job, flood uplink events, send competing mode requests and a partial socket frame. Verify responsive status, bounded work and output, recovery priority, and helper process reaping after timeout or cancellation. |
| MVP Auto ranking and health | Exercise both throughput floors independently, a below-floor incumbent, ties, stale scores, the responsiveness margin, and a candidate that fails its final health check. Assert that benchmarking and a failed pre-promotion check preserve the primary LAN policy. Verify that role reuse and restoration wait until the promotion outcome is reconciled. |
| Follow-on Auto ranking and health | Exercise backoff, dwell, two consecutive qualifying rounds, and the reconnect window. A changed challenger or invalid sample resets the streak. One reachable health target resets the failure count. |
| Budget and workload | Exercise deferment under load, a missed probe interval, budget exhaustion and expiry, and canceled or partial transfers. Bytes already delivered remain charged. Recovery and active health take priority. |
| Persistence | Simulate death or I/O failure before rename, after rename and before directory sync, and after durable commit. Restart with absent, invalid or ineligible state. Validate recovery under the configured protected policy and absence of persisted Direct authorization. |

## Live cases and acceptance criteria

Run probes before the action, throughout the transition or fault, and after restoration. Record status, actual traffic paths, and local admin reachability. A faulted case must show that the fault was applied and exercised, for example with endpoint drop counters and the corresponding change in tunnel traffic. Apply the custom guard, Direct, and Tailscale cases as those features become available.

| Stage and case | Action | Pass condition |
|---|---|---|
| Stock and shortcut switch | Start with healthy A, select B, then restore A. Repeat with B already blocked at selection, and with B blocked only after it is established. | Healthy switches reach the intended exit with fresh DNS. Unavailable B produces no direct client egress, and restoration is verified. Capture the behavior of the existing flow and preserve local administration. |
| Commanded fallback under fault | Start with healthy FL#187. Block its endpoint, confirm the fault, and explicitly request NY#692 through the stock RPC. Repeat through the Rust control path when available. Keep the fault in place through verification. | LAN HTTPS and fresh DNS recover on the expected VPN exit while FL#187 is still blocked. Packet captures show no direct test traffic, and LAN admin remains reachable. Measure fault-to-request and request-to-recovery times separately. |
| Protected startup and switch | Boot with a healthy pinned profile, an unavailable pin, and an invalid clock. Switch healthy A → B → A. Repeat with B's resolver verification failing and with A also failing rollback. | Gates open only for a verified route and resolver. The observed exit and status agree. Failed rollback leaves client egress closed, with `RECOVERING` for pending DNS cleanup or `UNVERIFIED` for unconfirmed guard closure as applicable. |
| Fixed outage and interface loss | Block the selected endpoint while a healthy alternative exists. Repeat with active tunnel or route deletion. | Retry the selected profile, close client egress during the fault, and recover only on the selected profile after successful validation. |
| Auto reconnect and fallback, after MVP | Blackhole A. First restore A during its reconnect window. Then hold the fault through detection and reconnect, fail the top-ranked fallback, and leave the next candidate healthy. Finally block all eligible encrypted paths. | Prefer A on successful reconnect. After expiry, try eligible fallbacks in measured order. Open only for the first verified path. Stay blocked with no verified path. Exercise failure of either health target in separate runs. |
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

For each milestone, run the host suite and its relevant live rows before enabling the feature on the primary LAN. Run the stock and selector healthy-switch cases on the same uplink and workload. Measure incumbent continuity during standby rotation separately from interruption during promotion. Zero direct client egress remains the qualification gate throughout. Repeat each protected transition at least three times per applicable topology as an initial test-plan default. Report repetitions, interruption ranges, faults, retry settings, build IDs, applied policy, and any incomplete coverage. Keep packet captures, route and state snapshots, probe logs, and summaries together under `diagnostics/local/`. Use the [selector release gates](Slate7-WireGuard-Selector-Design.md#7-implementation-sequence-and-release-gates) to determine which feature can graduate.
