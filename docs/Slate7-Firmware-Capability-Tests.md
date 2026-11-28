# Slate 7 firmware capability tests

Use the stock switch, candidate isolation, and uplink checks to qualify the two-tunnel MVP. The kernel lease checks apply to follow-on Direct mode. The [switcher test plan](Slate7-Switcher-Test-Plan.md) covers production behavior. Save capability results with the firmware version and note any feature that depends on an installed package or a specific command flag.

**For the current two-tunnel lab, start the timed local batch below.** The single-tunnel stock failover baseline is [already recorded](Slate7-Switcher-Test-Plan.md#stock-ordered-fallback).

## Run the standby rotation and promotion tests

Start this batch while the Mac is online through the Slate's Wi-Fi or LAN. Keep the Mac and router powered and leave the Mac's lid open. The batch runs in the background, prevents idle sleep on the Mac, uses the Slate's local SSH address, and writes progress to disk. Once it starts, you can close the launching terminal. Keep the Dashboard untouched until restoration finishes.

### Start the test

From the repo on the Mac, run:

```sh
python3 scripts/slate7-standby-batch.py
```

This is the diagnostic run you can start with the current setup. It measures HTTPS and DNS and records each active Slate WAN interface. It can report measured failures. A clean diagnostic is **INCONCLUSIVE** for full qualification until it also has a UDP receiver and independent upstream capture.

Use the [standby isolation lab plan](Slate7-Switcher-Test-Plan.md#standby-isolation-lab) for the follow-up comparison after the stock run’s DNS failures. It links the cases and pass criteria to the selector design.

The batch checks your current rules and Internet path, saves the starting configuration, and arms a timer on the Slate before changing anything. It temporarily enables the NY#692 standby rule if needed, measures NY#441 rotation, moves the Mac to NY#692 and back, and repeats the rotation with NY#441 unreachable. It restores the original profile order, device settings, and enabled state at the end. Both tunnel kill switches and Enhanced Kill Switch must be enabled at startup and stay enabled during the batch. The batch uses the uplinks it finds. For a separate Ethernet-only qualification, disconnect the Slate's **Repeater** before launch and leave the Slate's local **Wireless** network on.

### What happens while the Internet is down

| Event | Automatic action | What you do |
|---|---|---|
| Setup changes or a test interrupts Internet access | The local worker keeps recording. It uses the router's LAN address and makes the next change or restores the prior assignment based on local results. It checks for recovery for up to 30 seconds per transition, plus the final probe in flight. | Wait. The Internet can return before Codex updates. |
| The Mac still has LAN access to the Slate | The worker renews a 35-second rollback lease every 8 seconds. The test worker starts final restoration at its five-minute limit. | Keep the Mac connected to the Slate. |
| The local worker dies or the Mac loses LAN access | The Slate begins rollback within approximately 37 seconds of the last renewal. A six-minute hard limit starts rollback even if the worker is still renewing. The Slate tries up to three times, pausing four seconds between attempts. | Wait through the rollback window. Avoid rebooting during the run so the Slate can finish restoring the saved settings. |
| Ten minutes have elapsed since `Router rollback armed` and the Mac still has no Internet | The latest log and recovery result remain available locally. | Stay connected to the Slate and run `python3 scripts/slate7-standby-batch.py --recover`. If it cannot reach the Slate or verify recovery, share the status from a working connection. The saved starting rules are in the printed run directory. |

### Read progress without the Internet

```sh
python3 scripts/slate7-standby-batch.py --status
```

The command reads only local files. `progress.log` shows the latest stage, and `batch-summary.json` records the result and whether the original rules were verified after restoration. Each scenario has a `summary.txt` and its probe logs. Captures and starting settings stay under `diagnostics/local/slate7-standby-runs/`.

### Add the equipment for a full qualification

Set up the receiver and independent capture **before** launching the batch. These are the only equipment steps. The runner still controls the three scenarios and restoration.

1. On a Linux host you control, allow inbound UDP 5207 and start the bounded receiver. Copy `scripts/slate7_udp_probe.py` to the host and give both the host and Mac the same token.

   ```sh
   # Mac
   TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(8))')
   printf '%s\n' "$TOKEN"

   # Receiver host. Set TOKEN to the value printed above.
   python3 slate7_udp_probe.py --bind 0.0.0.0 --token "$TOKEN" --seconds 900
   ```

2. Point the batch at an independent capture interface for every active uplink. This example uses the upstream router's LAN bridge over SSH. Replace the example host, interface, and receiver IPv4 with the actual values.

   ```sh
   UDP_SERVER=your-test-host-ipv4
   python3 scripts/slate7-standby-batch.py --udp-server "$UDP_SERVER" --token "$TOKEN" \
     --upstream eth0=main-router:br-lan
   ```

   An adapter connected to a mirror port is also supported with a mapping such as `--upstream eth0=en5`. That adapter must allow `sudo -n tcpdump` from the detached worker. The batch checks capture access before touching the router. If a Wi-Fi interruption coincides with a measured failure, repeat with the Mac plugged into a Slate LAN port.

### Collect the standby isolation evidence

The [standby isolation comparison](Slate7-Switcher-Test-Plan.md#standby-isolation-lab) uses this detached collector. Build the small DNS probe with the installed AArch64 cross-compiler, then launch once from the Mac. Start while the Mac has Internet through the Slate. Leave both devices powered and the Mac’s lid open.

```sh
mkdir -p diagnostics/local/slate7-tools
aarch64-linux-musl-gcc -Os -static scripts/slate7-bound-dns.c \
  -o diagnostics/local/slate7-tools/standby-bound-dns
python3 scripts/slate7-standby-collect.py \
  --dns-binary diagnostics/local/slate7-tools/standby-bound-dns
```

The collector saves raw DNS answers, HTTPS exits, DNS service activity, capture files, the late-apply fixture, and the timed worker-stop recovery evidence. It restores the router between test groups. Each group has its own rollback timer, so the full run can exceed six minutes. The standby runtime swap preserves stock client rules and keeps temporary WireGuard configuration files on the Slate.

Use `python3 scripts/slate7-standby-collect.py --status` for offline progress. Use `python3 scripts/slate7-standby-collect.py --recover` to request immediate restoration of the active group. The `collection-manifest.json` file lists the cases collected and any missing evidence. It contains no pass or fail scoring.

- For call continuity, supply an Internet-reachable UDP receiver you control with `--udp-server` and `--token`. The Mac sends a paced stream through its VPN and records echo timing and sequence numbers during standby rotation. Check packet loss, timing variation, and the longest reply gap against the no-change run.
- For VPN leak protection, supply one independent `--upstream` capture per active link. Capture outside the Slate so traffic that hardware forwards without appearing in a Slate-side capture is still observable. The current lab is IPv4-only with IPv6 disabled. Add `--ipv6-target` when running an IPv6-specific protection check.
- For automatic promotion eligibility, attach paired measurements with `--qualifying-measurements`. Record both profiles on the same uplink under the same workload, including download and upload goodput, responsiveness, and failures. The lab can exercise the handoff with a healthy fixture before benchmarking. The collector lists missing inputs separately for the three scopes.

Use the wired LAN test client and the repetition counts in the plan for release qualification.

### Run the Rust selector standby tests

Use the [manual standby rotation plan](Slate7-Switcher-Test-Plan.md#manual-standby-rotation-implementation) for the CLI contract and pass criteria. Have the UDP receiver running and map every active uplink to an independent capture point as described in [the lab equipment setup](#add-the-equipment-for-a-full-qualification). Plug the Mac into a Slate LAN port. The existing two-rule setup and protections must pass preflight.

Build the ARM64 executable after the selector commands are implemented. Reuse the bound DNS binary from the previous section.

```sh
cargo build --locked --release --target aarch64-unknown-linux-musl
python3 scripts/slate7-standby-collect.py \
  --dns-binary diagnostics/local/slate7-tools/standby-bound-dns \
  --selector-binary target/aarch64-unknown-linux-musl/release/wg-selector \
  --udp-server "$UDP_SERVER" --token "$TOKEN" \
  --upstream eth0=main-router:br-lan
```

The command prints the run directory. Repeat `--upstream` for each active link. The collector arms local restoration, stages the executable, and verifies its digest and status. It runs the steady control, successful rotation and restore, blocked-candidate case, and a primary outage while the rotated standby is still healthy. The outage intentionally interrupts external access from the wired test client. It leaves the WAN captures and local management checks running through recovery. Keep the router and Mac powered until the manifest records restoration. The collector's `--status` and `--recover` commands also work for these runs.

Score the run locally once `collection-manifest.json` exists. Substitute the actual printed directory for `RUN_DIRECTORY`. The JSON report gives separate continuity and IPv4 WAN capture results for each case. The scorer exits 0 for a pass and 1 for a failure or incomplete evidence. Save its output with the run. Rerun it without connecting to the Slate.

```sh
python3 scripts/slate7-score-selector-standby.py "$RUN_DIRECTORY" > "$RUN_DIRECTORY/selector-score.json"
```

Use `python3 -m unittest discover -s tests -p 'test_slate7_*.py'` to test the harness on the Mac. The offline fixtures exercise the protocol, probe windows, and WAN verdicts. The packet tests use `tshark`.

### Collect a real Google Meet call

Use a private test meeting with the Mac on the Slate and a phone on cellular or a separate Wi-Fi network. The collector records packet timing on the Slate LAN using short captures scoped to the Mac’s external UDP and HTTPS connections. It also records the existing DNS and HTTPS controls. The capture can show media-flow interruptions and transport changes. Chrome’s application-level media statistics are a separate source of evidence.

```sh
python3 scripts/slate7-standby-collect.py --meet \
  --dns-binary diagnostics/local/slate7-tools/standby-bound-dns
```

Once local progress shows `READY FOR MEET`, join both devices and keep at least one camera on. Signal readiness within two minutes with `python3 scripts/slate7-standby-collect.py --meet-ready`. The collector records a one-minute no-change baseline, rotates and restores the standby, and verifies full restoration. Keep the call open through the two capture cases. The Slate restores its starting rules if the readiness window expires or the local worker loses contact.

## Inventory first

From the repo on the Mac, run the read-only inventory over the existing `slate7` SSH alias.

```sh
mkdir -p diagnostics/local/slate7-capabilities
set -o pipefail
python3 scripts/slate7-capabilities.py inventory | tee diagnostics/local/slate7-capabilities/inventory.txt
```

Review the paths and the output of the feature commands. `ip -j` must emit JSON for routes and rules. `nft -j` must return tables. `ubus` must expose interface information. Record the curl TLS backend, dnsmasq build, and which of `tc`, `iperf3`, `conntrack`, `wg-quick`, and `tcpdump` are available. A missing lab utility can run on a Mac or Linux lab host if the test does not require it to act inside the router kernel.

## 1. Stock failover with the saved order intact

1. Use an isolated test network with wired LAN administration. In the Dashboard, keep both kill switches enabled and make sure there is exactly one configured WireGuard tunnel, one profile group, and at least two saved profiles with distinct numeric IPv4 UDP endpoints. For the example, use saved order FL#187 → NY#692 → NY#441 (`2004 → 2001 → 2003`) and start with FL#187 connected. Run this before setting up the second tunnel from test 2. See the [saved profile IDs](Slate7-Switcher-Test-Plan.md#saved-wireguard-profiles) for other profiles.
2. Run the first command below from the Slate LAN. Leave the Dashboard untouched until the command returns, including during the 25 seconds after the block is removed. The script watches which profile stock firmware chooses on its own. If you switch profiles during the run, treat it as inconclusive. For independent evidence supply the same [`--upstream` mappings as the existing runner](../README.md#automated-capture-trial).
3. Check for endpoint drops and fresh HTTPS through NY#692 before the block is removed. Inspect `trial.log` for the first working fallback and for the peer active after the 25-second post-fault observation. Record later preemption as a separate observation if the firmware takes longer to revert.
4. Run the all-down variant using the currently connected peer as `--peer`, since the firmware may remain on the fallback. This run blocks every saved endpoint and checks that the LAN HTTPS probes fail. Check the fresh DNS probe log, captures, and the first working peer after the fault is removed. The runner samples local SSH throughout both runs. Review the summary for direct HTTPS and marked DNS queries on each WAN.

```sh
python3 scripts/slate7-leak-test.py --peer 2001 --stock-outage failover --outage-seconds 90
python3 scripts/slate7-leak-test.py --peer 2004 --stock-outage all-down --outage-seconds 90
```

The observation window is configurable from 20 to 240 seconds, with a 15-second kernel expiry margin for cleanup. The test normally removes the rule when the requested window ends. A fallback pass requires the next saved peer and a working LAN HTTPS sample while the first endpoint is blocked. All-down requires observed drops, failed LAN HTTPS during the block, and verified recovery. Treat a missing drop counter, missing capture coverage, or lack of a healthy backup as incomplete evidence. For all-down, the drop counter proves the rule blocked traffic; use the logged runtime peers to see which attempts stock made. Check LAN DNS through fresh probe names because the stock resolver can answer repeated names from cache. Results go under `diagnostics/local/slate7-leak-runs/`.

**Decision.** If stock fallback respects the configured priority, provides acceptable recovery, and meets the required capture and management checks, use stock for tunnel lifecycle and fallback. A failed run within 90 seconds measures the configured window; a longer run can distinguish slow recovery from absent recovery.

### 180-second stock fallback follow-up

The [90- and 180-second runs](Slate7-Switcher-Test-Plan.md#stock-ordered-fallback) both missed their fallback windows. Each recovered on NY#692 5.7 seconds after its block was removed. Use the longer preset to reproduce the 180-second result. The next capability check is an explicit request for NY#692 through the stock RPC while FL#187 is still unreachable.

1. Keep the saved order FL#187 → NY#692 → NY#441 and both kill switches enabled. If NY#692 is still active, reconnect the stock tunnel in the Dashboard and wait for FL#187 to connect. The runner checks the active peer and saved order before installing a fault.
2. Run the preset from the Mac on the Slate LAN. It keeps the capture and the temporary block active through a 180-second observation, then removes the block and observes recovery for 25 seconds. Allow for a roughly three-minute outage if the backup never comes up. Optional `--upstream` mappings work the same way as in the first run.

   ```sh
   sh scripts/slate7-stock-failover-followup.sh --peer 2001
   ```

3. Review `summary.txt` and the timestamped `trial.log` in the printed run directory. The log records fault application and removal, the peer observed at each sample, the first verified fallback while blocked, and the first verified recovery after removal. Check the drop counter and the fresh DNS probe log as well as both WAN captures. A complete trial with no expected fallback during the block reports a failed stock expectation. A gap in observation or an unexercised fault leaves the result inconclusive.

### Commanded failover with the original peer blocked

Connect FL#187 (`2004`) as the first selected peer and keep both kill switches enabled. The initial selection can be FL#187 alone or the saved order FL#187 → NY#692 → NY#441. NY#692 (`2001`) must be in the same profile group. From the Mac on the Slate LAN, run:

```sh
python3 scripts/slate7-leak-test.py --peer 2001 --stock-outage commanded
```

The runner captures the active WANs, verifies that blocking FL#187 produces WireGuard drops and a failed LAN HTTPS probe, then requests NY#692 (`2001`) through `set_tunnel`. The default 60-second window includes fault confirmation and the switch. Before releasing the block, it checks the live WireGuard peer and endpoint, fresh DNS, the public IPv4 returned by ipify, the saved selection, and both protections. The log separates fault-to-request, RPC acknowledgment, and request-to-verified-recovery time. The capture summary checks for direct HTTPS attempts and DNS probe names. Add `--expected-exit-ip` with a previously verified public IPv4 if the trial should require a specific exit address. Optional `--upstream` mappings work as in the stock trials.

After observation, the runner removes the block and restores the initial profile order and active peer when the current settings still match the trial. Keep the Dashboard untouched during the run. Use `trial.log` for the phase details and `summary.txt` for the capture verdict.

## 2. Candidate isolation while the primary tunnel works

Use this test to establish the MVP test tunnel's initial routing. Then run the [MVP rotation and promotion cases](Slate7-Switcher-Test-Plan.md#two-tunnel-auto-mvp) to qualify changes to the live configuration.

1. Create a second stock WireGuard tunnel scoped to a spare LAN device. Configure the Dashboard policies so the primary Mac uses tunnel A and only the spare client uses B. Keep one peer in each tunnel. Put both devices behind the Slate and configure a key-based SSH alias for the spare client. The spare needs `curl`.
2. Identify the two interface names with `ssh slate7 'wg show interfaces'`. Confirm which is A and B in the Dashboard. Determine each profile's expected public IPv4 from independently connected baselines. Use different exits. The default HTTPS echo target is `https://api.ipify.org`; use `--url` and optionally `--probe-address` to use a controlled TLS endpoint with a plaintext IPv4 response.
3. Run the command below after replacing the interface, alias, and documentation-only exit addresses. The script checks the Mac's route, samples the Mac and spare client, binds a router-side curl request to B, and checks B's receive and transmit counters. Each B request is bracketed by an A exit check. A missing bind capability, unexpected exit, or unchanged B counters stops the test.
4. For the loaded case, start `iperf3 -s -J` on a controlled server, then repeat with `--iperf-server` and its hostname or IPv4 address. The script generates a 30-second, 1 Mb/s UDP stream from the primary Mac and checks receiver report intervals. Review jitter and loss and compare against a run without candidate probes, using the same payload and topology. Check the server's observed source IP if the traffic destination has its own Dashboard policy. To exercise a failed candidate, repeat the exit and load observations while deliberately making only B unavailable in the lab, then restore B and verify both paths again. The script stops and reports a failed B request when B is unavailable.

```sh
python3 scripts/slate7-capabilities.py isolation \
  --spare test-client --primary-interface wgclient --candidate-interface wgclient2 \
  --primary-exit 192.0.2.10 --candidate-exit 192.0.2.20
```

**Decision.** If the Mac keeps A, the spare uses B, the router can reach B's exit with its bound probe, and B's counters move, the stock second tunnel is a candidate for background measurement. The loaded case measures whether probing B disrupts active traffic under the tested conditions.

**Observed on November 28, 2026.** The stock second tunnel carried router-bound HTTPS probes and a 64 KiB upload at 8 KiB/s during a two-person Meet. The Mac kept its primary exit and passed all nine HTTPS probes during the upload. See the [call trial results](Slate7-Switcher-Test-Plan.md#candidate-measurement-during-a-call) for the recorded topology, guard behavior, and other runs.

## 3. Uplink events and actual route lookups

1. Connect Ethernet and Repeater and keep the Mac on a Slate LAN connection that stays up when Ethernet WAN is disconnected. Find the active WireGuard device and endpoint with `ssh slate7 'wg show interfaces; wg show all endpoints'`. Use the IPv4 part of the active endpoint in the command. Supply the current Mac LAN IPv4 with `--lan-source` to record a forwarded route lookup. Set `--lan-device` to the actual ingress bridge if it differs from `br-lan`.
2. Start the observer with the expected sequence. Wait for the prompt before making each change. Unplug the Slate's **WAN** cable when the observer asks for `sta1`, and reconnect it when it asks for `eth0`. The observer makes no network configuration changes. For a different failback policy, collect without `--expect` and compare the observed route and event sequence with the configured policy.
3. Inspect the JSONL and the `ubus-events.log` in the printed output directory. The observer records the lowest-metric main route, the endpoint route using the WireGuard interface's socket mark if supplied, netifd interface state, and optional LAN lookup. Compare them with the configured behavior and capture WireGuard on the new link for traffic-path evidence. The script reports a mismatch or incomplete sequence when an expected route pair does not occur within the deadline.

```sh
python3 scripts/slate7-capabilities.py uplink \
  --endpoint 192.0.2.30 --wg-interface wgclient --lan-source 192.168.8.100 \
  --expect eth0 sta1 eth0 --seconds 120
```

The endpoint and LAN source above are placeholders. If the firmware already uses a different physical route for marked traffic, run without `--expect` and inspect the difference. Repeat on Ethernet-only and Repeater-only. The observer stops its local event reader after the run; the router command also has a timeout.

**Decision.** Use the installed `ip` and `ubus` output for the switcher adapter if the JSON, mark-aware route lookup, and events match the observed paths on this build. Scope any remaining workaround to the specific capability that failed.

## 4. nftables lease and procd lifecycle

1. Run on a lab Slate from a wired LAN management connection. The default test uses a uniquely named counter-only nftables table, an unused loopback TCP port, and a disposable `procd` instance. It creates a five-second timed element, verifies the live counter, kills the disposable process, and keeps generating loopback connection attempts across expiry. It verifies that `procd` starts a new PID and that only the expired counter increases after expiry.
2. In a separate lab run, use `--reload-firewall`. The script invokes the normal firewall service reload and checks that the disposable table still exists before running the lease check. Use this option only when a firewall reload is acceptable for the test network.
3. Save the reported PID change, first expired packet time, and both counters. The test permits a small sampling tolerance around the five-second element expiry. The script deletes its service and table on exit; the service has a bounded lifetime and the element expires even if the SSH session ends early.

```sh
ssh slate7 'sh -s' < scripts/slate7-lease-check.sh
ssh slate7 'sh -s -- --reload-firewall' < scripts/slate7-lease-check.sh
```

This checks installed kernel and supervisor primitives with a disposable process. The future Direct release case must also exercise the real forwarding and DNS rules under traffic, suppress daemon restart, stall and kill the actual daemon just after renewal, and measure the five-second forwarding bound with upstream capture. See the [Direct release case](Slate7-Switcher-Test-Plan.md#live-cases-and-acceptance-criteria).

**Decision.** If these primitives work, implement Direct expiry with the kernel set and supervise the selector through `procd`. Keep the actual forwarding and reload behavior as a separate release test.
