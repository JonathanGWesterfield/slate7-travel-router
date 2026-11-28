# Slate 7 firmware capability tests

Run these before choosing which functions the Rust switcher needs to own. The [switcher test plan](Slate7-Switcher-Test-Plan.md) covers production behavior. These tests answer what the installed firmware and utilities can provide. Save results with the firmware version and note any feature that depends on an installed package or a specific command flag.

## Inventory first

From the repo on the Mac, run the read-only inventory over the existing `slate7` SSH alias.

```sh
mkdir -p diagnostics/local/slate7-capabilities
set -o pipefail
python3 scripts/slate7-capabilities.py inventory | tee diagnostics/local/slate7-capabilities/inventory.txt
```

Review the paths and the output of the feature commands. `ip -j` must emit JSON for routes and rules. `nft -j` must return tables. `ubus` must expose interface information. Record the curl TLS backend, dnsmasq build, and which of `tc`, `iperf3`, `conntrack`, `wg-quick`, and `tcpdump` are available. A missing lab utility can run on a Mac or Linux lab host if the test does not require it to act inside the router kernel.

## 1. Stock failover with the saved order intact

1. Use an isolated test network with wired LAN administration. In the Dashboard, keep both kill switches enabled and make sure there is exactly one configured WireGuard tunnel, one profile group, and at least two saved profiles with distinct numeric IPv4 UDP endpoints. For the example, use saved order `2004 → 2001 → 2003` and start with `2004` connected. Run this before setting up the second tunnel from test 2.
2. Run the first command below from the Slate LAN. It records WAN traffic and LAN probes, applies a temporary endpoint-specific block, and watches the stock runtime peer. The saved list and protection flags are read back; the driver performs no profile selection or list writes. For independent evidence supply the same [`--upstream` mappings as the existing runner](../README.md#automated-capture-trial).
3. Check for endpoint drops and fresh HTTPS through `2001` before the block is removed. Inspect `trial.log` for the first working fallback and for the peer active after the 25-second post-fault observation. Record later preemption as a separate observation if the firmware takes longer to revert.
4. Run the all-down variant using the currently connected peer as `--peer`, since the firmware may remain on the fallback. This run blocks every saved endpoint and checks that the LAN HTTPS probes fail. Check the fresh DNS probe log, captures, and the first working peer after the fault is removed. The runner samples local SSH throughout both runs. Review the summary for direct HTTPS and marked DNS queries on each WAN.

```sh
python3 scripts/slate7-leak-test.py --peer 2001 --stock-outage failover --outage-seconds 90
python3 scripts/slate7-leak-test.py --peer 2004 --stock-outage all-down --outage-seconds 90
```

The observation window is configurable from 20 to 240 seconds, with a 15-second kernel expiry margin for cleanup. The test normally removes the rule when the requested window ends. A fallback pass requires the next saved peer and a working LAN HTTPS sample while the first endpoint is blocked. All-down requires observed drops, failed LAN HTTPS during the block, and verified recovery. Treat a missing drop counter, missing capture coverage, or lack of a healthy backup as incomplete evidence. For all-down, the drop counter proves the rule blocked traffic; use the logged runtime peers to see which attempts stock made. Check LAN DNS through fresh probe names because the stock resolver can answer repeated names from cache. Results go under `diagnostics/local/slate7-leak-runs/`.

**Decision.** If stock fallback respects the configured priority, provides acceptable recovery, and meets the required capture and management checks, use stock for tunnel lifecycle and fallback. A failed run within 90 seconds measures the configured window; a longer run can distinguish slow recovery from absent recovery.

### 180-second stock fallback follow-up

The [90- and 180-second runs](Slate7-Switcher-Test-Plan.md#stock-ordered-fallback) both missed their fallback windows. Each recovered on `2001` 5.7 seconds after its block was removed. Use the longer preset to reproduce the 180-second result. The next capability check is an explicit request for `2001` through the stock RPC while `2004` is still unreachable.

1. Leave `[2004, 2001, 2003]` and both kill switches enabled. If `2001` is still active, reconnect the stock tunnel in the Dashboard and wait for `2004` to connect. The runner checks the active peer and saved order before installing a fault.
2. Run the preset from the Mac on the Slate LAN. It keeps the capture and the temporary block active through a 180-second observation, then removes the block and observes recovery for 25 seconds. Allow for a roughly three-minute outage if the backup never comes up. Optional `--upstream` mappings work the same way as in the first run.

   ```sh
   sh scripts/slate7-stock-failover-followup.sh --peer 2001
   ```

3. Review `summary.txt` and the timestamped `trial.log` in the printed run directory. The log records fault application and removal, the peer observed at each sample, the first verified fallback while blocked, and the first verified recovery after removal. Check the drop counter and the fresh DNS probe log as well as both WAN captures. A complete trial with no expected fallback during the block reports a failed stock expectation. A gap in observation or an unexercised fault leaves the result inconclusive.

### Commanded failover with the original peer blocked

Connect FL#187 (`2004`) as the first selected peer and keep both kill switches enabled. The initial selection can be FL#187 alone or the saved order `[2004, 2001, 2003]`. NY#692 (`2001`) must be in the same profile group. From the Mac on the Slate LAN, run:

```sh
python3 scripts/slate7-leak-test.py --peer 2001 --stock-outage commanded
```

The runner captures both WANs, verifies that blocking `2004` produces WireGuard drops and a failed LAN HTTPS probe, then requests NY#692 (`2001`) through `set_tunnel`. The default 60-second window includes fault confirmation and the switch. Before releasing the block, it checks the live WireGuard peer and endpoint, fresh DNS, the public IPv4 returned by ipify, the saved selection, and both protections. The log separates fault-to-request, RPC acknowledgment, and request-to-verified-recovery time. The capture summary checks for direct HTTPS attempts and DNS probe names. Add `--expected-exit-ip` with a previously verified public IPv4 if the trial should require a specific exit address. Optional `--upstream` mappings work as in the stock trials.

After observation, the runner removes the block and restores the initial profile order and active peer when the current settings still match the trial. Keep the Dashboard untouched during the run. Use `trial.log` for the phase details and `summary.txt` for the capture verdict.

## 2. Candidate isolation while the primary tunnel works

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
