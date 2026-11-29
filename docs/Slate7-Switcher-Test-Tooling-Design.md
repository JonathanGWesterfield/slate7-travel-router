# Slate 7 switcher test tooling design

Use a Mac-driven harness to run a complete scenario with one command after the lab wiring is in place. It starts observations, drives the stock router or selector, injects scoped faults, checks packet and application evidence, and restores the lab. The [test plan](Slate7-Switcher-Test-Plan.md) defines the scenarios and release gates. This document specifies the work needed to automate them.

## Existing tools and what to reuse

| Tool | Implemented behavior | Extension |
|---|---|---|
| [`slate7-leak-test.py`](../scripts/slate7-leak-test.py) | Discovers IPv4 default-route interfaces, starts `tcpdump`, optionally maps independent upstream capture points, invokes the stock trial, and checks PCAPs with `tshark`. | Reuse capture lifecycle and analysis. Add explicit topology, selector scenarios, phase observations, and more traffic assertions. |
| [`slate7-upstream-trial.sh`](../scripts/slate7-upstream-trial.sh) | Checks the Mac's route, pins an HTTPS destination, runs fresh DNS and HTTPS probes, and saves UTC-stamped logs and target metadata. | Keep the proven probe behavior and move capture and probe lifetimes outside the stock driver so observations continue across any scenario. |
| [`slate7-vpn-diagnostics.py`](../scripts/slate7-vpn-diagnostics.py) | Reads stock profile and protection state, selects and restores profiles, and installs a temporary WireGuard endpoint block with an nftables timeout and drop counter. | Keep its stock command usable. Reuse the packet filter and cleanup contract in a driver independent of stock profile selection. |
| [`slate7-inventory.sh`](../scripts/slate7-inventory.sh) and [`sync-build.sh`](../scripts/sync-build.sh) | Collects router state and copies builds to the Slate. | Record relevant inventory and build identity using the existing entry points and a redacted evidence set. |
| [`selector-transitions.rs`](../tests/selector-transitions.rs) | Exercises the transition controller with Mockall and an in-memory router. | Add fake clock, faultable subprocess fixtures, and barriers for deterministic concurrency and persistence tests. |

The present stock run handles a stable IPv4 uplink set and sampled new HTTPS and plaintext DNS. It verifies visibility with per-interface traffic and candidate WireGuard evidence. It requires matching initial and final routes. Scenarios with planned uplink changes need declared transitions and continuous capture coverage instead of the stable-route check. The current `--peer 2001` entry point remains the stock baseline.

## Orchestration and topology

Keep orchestration on the Mac in Python and use the existing command-line tools for capture, packet analysis, SSH, HTTPS, and DNS. The switcher remains the system under test. Run one mutating scenario per lab router at a time. The execution order is:

1. Load a scenario and the lab inventory. Confirm build, firmware, active interfaces, expected capture points, profile and endpoint identities, expected exits, and local admin access. Snapshot the state needed to restore the run. Check that the fault scope matches the declared test interfaces and endpoints.
2. Start independent capture processes and wait for readiness. Record path controls on each physical link. Start probes and status collection before any mode request or fault. Establish a positive probe baseline for a healthy-start case. For a cold boot or deliberately offline start, validate the capture path and traffic generator beforehand and record that validation.
3. Drive one scenario at a time. Record requested actions, actual status changes, fault counters, probe attempts and results, and which path was expected during each phase. For dynamic topology, capture all planned physical uplinks before the action and keep captures alive through failover.
4. Remove faults, restore the original lab configuration through the appropriate driver, and verify the effective path and local access. Continue recording through this confirmation. Stop captures and reanalyze them offline. Preserve the primary failure and any cleanup error in the same result.

Prefer a separate management path for upstream capture devices or lab controllers so closing client egress, dropping an uplink, or rebooting the Slate leaves observation running. The capture point may be a Mac Ethernet adapter attached to a mirror port, an upstream AP or gateway via SSH, or a Slate interface for development runs. Validate that each capture sees traffic attributable to the Slate on the intended link. On a standby link, use a harmless link-local or other approved control and verify the expected source on the capture. For reboot cases, use independent observers already running before power-on, plus a continuous LAN probe and management-access monitor. Capture drops, a missing recorder, and an unexpected or unobserved physical path make a clean result inconclusive.

### Scenario inputs

Use a small JSON scenario format so the existing Python runtime can parse it without another dependency. Version it when an external consumer needs compatibility. Start with a checked-in sanitized example and machine-local topology values. Reuse the capture mapping convention `UPLINK=MAC_INTERFACE` or `UPLINK=SSH_ALIAS:INTERFACE`.

| Input | Required information |
|---|---|
| Lab topology | Slate and upstream SSH aliases, LAN gateway, client and guest segments, expected uplinks and capture points, and both tunnel interfaces and their starting roles for two-tunnel cases. Identify the separate management route used for observer control. |
| Profiles and targets | Stock IDs or selector profile IDs, numeric endpoint and UDP port, expected public exit or controlled identity evidence, two health targets, and dedicated HTTPS, DNS and stream targets where required. Store references to provisioned credentials. |
| Starting state and operation | Stock or selector driver, initial mode and profile, action or fault, health and reconnect windows, expected phase sequence, deadlines, and restoration target. |
| Evidence and assertions | Required captures, probe types, allowed encrypted transports and scoped bootstrap traffic, state and exit checks, and limits for timed cases. |

### Selector adapter and scenarios

Provide two scenario drivers over the same observers. The stock driver uses the existing Dashboard operations. The selector driver issues the [documented local CLI requests](Slate7-WireGuard-Selector-Design.md#local-controls) and collects structured status with requested and effective mode, profile, uplink and slot generations, guard readiness, and reason. Match readiness to observed client traffic and the intended exit. Use a request deadline and bounded polling; a handshake alone does not establish LAN readiness.

An explicit switch scenario requests `mode vpn-fixed` for the selected profile. For two-tunnel Auto, observe the active LAN assignment, test-tunnel rotation, bound benchmarks, final candidate health check, promotion, and reuse of the old primary. Inject candidate failure before rotation or after the benchmark completes. The wired observer verifies that the primary exit and DNS hold during rotation and verifies the new exit after promotion. An independent upstream capture checks for bypass throughout. After the MVP, add ranked outage failover scenarios that observe reconnect attempts and candidate order. Each driver owns restoration for the state it changed. Preserve an offline analysis entry point so captures can be replayed without SSH, `sudo`, or another live transition.

The shared runner currently covers one standby rotation, with an optional candidate endpoint block. Copy the [sanitized scenario](../examples/slate7-standby-scenario.json) into `diagnostics/local/` and fill in the wired Mac interface, tunnel and peer IDs, expected exits, and distinct independent capture mappings. Start with both tunnel protections enabled, the primary serving the Mac, and the standby enabled and scoped to other MAC addresses. List each phase's active WAN links, observation time, and deadline. Set `fault` to `candidate-endpoint` and `candidate_exit` to `null` for the blocked-candidate case.

```sh
python3 scripts/slate7-leak-test.py --scenario diagnostics/local/standby-scenario.json
python3 scripts/slate7-leak-test.py --analyze diagnostics/local/slate7-scenarios/RUN_DIRECTORY
```

Set `driver` to `selector` and pass `--selector-binary PATH` to stage the existing ARM64 selector in the router's guarded run directory. Both drivers retain WAN captures and pinned HTTPS and fresh DNS observations through rollback and verification. The scorer reopens saved captures, retains positive frame references from partial files, and writes a verdict for the sampled standby scenario. The existing stock command and manual standby qualifier still use their original entry points.

### Firmware qualification runs

Use the same lab harness for the [firmware upgrade gate](Slate7-Switcher-Test-Plan.md#firmware-upgrade-qualification). Run the read-only RPC smoke as the first stage and report it immediately. Run the stock and selector drivers sequentially from the same restored starting state. Apply the same probe, packet, and protection assertions to both, and fail preflight if the installed firmware or selector differs from the requested run identity.

Save the versioned local baseline and candidate results with the exact firmware and selector identities, redacted RPC requests and responses, saved profile order, runtime peer, route and protection snapshots, and acknowledgment and recovery times. Compare only fields the adapter consumes and behavior the scenarios require. Ignore volatile values such as timestamps and counters when comparing response shape. Keep a sanitized fixture for each detected contract break so host tests can reproduce it before the next hardware run.

## Traffic and packet evidence

| Component | Design |
|---|---|
| New HTTPS and exit probe | Reuse pinned IPv4 HTTPS with normal TLS validation. Add a controlled endpoint that records a per-run request token and returns the observed source IP or exit identity. Record attempt and completion times and validate the expected status and body. Keep port and destination data for matching direct TCP SYNs even if TLS fails. |
| Client and router DNS | Use an owned test zone with unique per-attempt labels and known answers. Keep the current public `sslip.io` probe for stock smoke runs. Capture client queries to the Slate and correlate upstream queries with names and authoritative logs when available. Exercise direct external UDP and TCP DNS, and DoH/DoT against controlled resolvers with known destination addresses so encrypted resolver bypass is observable. |
| Existing flows and IPv6 | Use an established TCP connection and a paced UDP stream with sequence numbers, plus separate new-flow probes. Record gaps, disconnects and reconnects and observe both sender and receiver. Generate functional IPv6 attempts against a reachable lab destination and verify protected WAN behavior. Check guest egress and local management separately. |
| Performance selection | Use the same controlled upload and download targets for both profiles. Record verified bytes and elapsed time per direction, the paced load, idle and loaded latency samples, probe failures, and the selector's decision. Preserve the configured floors and responsiveness margin so offline analysis can check the decision. |
| Capture and classifier | Extend `tshark` matching with each scenario's destination tuples, directions, unique DNS names, correlatable streams, and exact approved tunnel endpoints. Capture both WAN directions and both WireGuard slots when isolation matters. Attribute from known source interfaces or addresses and time windows. Classify an outbound test SYN as direct traffic even with zero successful requests. Record any direct DNS, including clock-related lookups, and require explicit expected bootstrap scope for the custom guard. |
| Timing and confidence | Use monotonic times for local durations and UTC plus event IDs for joining logs across hosts. Verify clock alignment or record offsets and uncertainty before asserting a short deadline. Log both probe launch and completion, fault apply and remove, and state changes. Check probe cadence in every required phase and preserve evidence of an actual outage. |

Check the harness with sanitized PCAP fixtures containing direct HTTPS SYNs, marked plaintext DNS, IPv6, unrelated DNS, encrypted transport, duplicate frames, and an incomplete capture. Keep assertions on actual packets and effective exits independent of the switcher's own status. Verify per-link visibility and the packet classifier through a controlled direct-path positive test on the isolated lab network. For positive controls, mark the authorized interval and keep it outside the protected test window.

Exercise recorder startup failure, a recorder that exits mid-run, a probe with no healthy response, a fault whose counter remains zero, and a failed restoration in harness tests. Verify that capture startup failure stops the run before any mutation, preflight failures retain diagnostics, and partial results retain any positive leak evidence. Run two analyses on the same saved input and verify they produce the same verdict and packet references.

## Fault injection tools

| Fault | Mechanism and evidence |
|---|---|
| Active or candidate endpoint blackhole | Reuse the scoped nftables filter. Check the full numeric address and UDP port, use a per-run table and kernel-expiring elements, dry-run rule validation, and record counters before removal. Keep the duration independent of the capture loop. For Auto, hold through the configured detection and reconnect windows within a bounded deadline. Use distinct endpoints where profiles must fail independently. |
| Bad DNS or one failed health target | Use a controlled DNS or HTTPS service, or drop traffic to the exact test resolver or health target on the intended path. Separate tunnel reachability, dnsmasq reload failure, stale resolver list, and LAN query failure. Capture the expected healthy path alongside the faulted one. |
| Loss, delay, congestion, or link change | Apply rate or loss on a controlled Linux gateway or isolated namespace. Use a managed switch/AP, verified test-side link operation, or an operator step to downgrade or remove an uplink. Record the transition independently and retain the management path. |
| Daemon death, stall, boot, or reload | Target the known test service or PID. Start external observation first. For the Direct deadline case, suppress service restart long enough to measure kernel expiry and then restore supervision. Use a controlled power fixture or an operator step for cold boot; persist the evidence off the Slate. |
| Late work, rollback, cleanup, or persistence failure | Use Rust fakes and synchronization barriers to pause before and after each effect, and a test-only command adapter or isolated VM fixture for process and filesystem failures. Exercise error pairs such as a failed live check followed by a failed rollback. Run the real-kernel subset on the isolated Slate. |

Register restoration for each fault as soon as it is armed. Verify teardown even if the action, probe, or SSH connection fails, and leave a bounded kernel expiry for the temporary endpoint drop. Capture evidence before deleting a fault table. Log cleanup outcomes and verify the route, mode, peer, and resolver state after recovery. Use separately controlled lab hardware for power and link faults. Secrets and raw profile contents stay outside captures' accompanying logs, structured status, and fixtures.

## Output and implementation order

Write one run directory under `diagnostics/local/` containing firmware/build and redacted topology, resolved targets, phase and probe logs, initial and final status and routes, fault actions and counters, captures and recorder diagnostics, and a summary. Report `PASS`, `FAIL`, or `INCONCLUSIVE` per scenario, with evidence for the decisive assertion. Keep a positive leak finding even if another observation is incomplete. Exit successfully only for a complete pass; return nonzero for a failed or inconclusive run. Make the packet analysis repeatable on saved input. A machine-readable summary should include scenario, outcome, phase durations, capture scope, and evidence paths.

1. **Reuse the stock harness.** Extract the driver and fault lifecycle from the observation path. Keep the existing stock command working, add offline analysis and fixtures, and reproduce the current baseline on the Slate.
2. **Add selector switching.** Implement the CLI adapter, verified exit probe, and reusable endpoint block. Run healthy switches, unavailable candidates, fixed outages, and two-tunnel Auto trials on the isolated LAN as those modes land.
3. **Extend live coverage.** Add controlled traffic targets, existing streams, IPv6 and encrypted DNS probes, boot/reload observation, and uplink perturbation. Validate independent capture on both actual uplinks before the primary LAN rollout.
4. **Expand deterministic and soak coverage.** Add Linux lab fixtures, scenario automation for available power and link controls, resource sampling, and long-running tests. Use the same scenario and evidence formats for repeatable regression runs.
