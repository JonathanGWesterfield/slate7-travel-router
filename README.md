# Slate 7 travel router

The [selector MVP](docs/Slate7-WireGuard-Selector-Design.md#two-tunnel-mvp) uses a primary Proton WireGuard tunnel for LAN traffic and a reusable test tunnel for saved challengers. It starts with throughput floors of 30 Mb/s download and 9 Mb/s upload and favors responsiveness once both are met. The Rust CLI implements manual standby rotation and reports saved and live peers separately. Automatic promotion and benchmarking are planned.

The [switcher test plan](docs/Slate7-Switcher-Test-Plan.md) lists the stock baseline, test cases, and release gates. The [test tooling design](docs/Slate7-Switcher-Test-Tooling-Design.md) describes how to extend the capture runner for repeatable selector and fault tests.

The [firmware capability tests](docs/Slate7-Firmware-Capability-Tests.md) give runnable checks for stock fallback, a second stock tunnel, marked uplink routing, and kernel lease expiry before implementing those functions in Rust.

## Source and tests

| Path | Purpose |
|---|---|
| [`src/main.rs`](src/main.rs) | Executable entry point. |
| [`src/standby.rs`](src/standby.rs) | Manual rotation, verification, and recovery. |
| [`src/standby/slate.rs`](src/standby/slate.rs) | Slate firmware and live WireGuard adapter. |
| [`src/selector.rs`](src/selector.rs) | Controller and mode transitions. |
| [`tests/selector-transitions.rs`](tests/selector-transitions.rs) | Transition regression tests using Mockall and a fake router. |

The suite checks command order, cleanup after a timeout at each transition step, and cancellation from another thread during route verification. Mockall is a test dependency. The fake router exercises forwarding and DNS state in memory. The release gates in the [selector design](docs/Slate7-WireGuard-Selector-Design.md#7-implementation-sequence-and-release-gates) cover actual forwarding and DNS on the Slate 7.

## Build and test

Use the Rust toolchain managed by [rustup](https://rustup.rs/). The repo's `rust-toolchain.toml` pins the toolchain and declares the Linux ARM64 musl target. For cross-building from macOS, put `aarch64-linux-musl-gcc` on `PATH`. Set `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER` if you use a different path or a compatible linker with another name.

Run these commands from the repo root. Cargo uses your Mac as the default target. Select the Slate 7 target when building for deployment.

| Command | Result |
|---|---|
| `cargo test` | Run the transition tests on the Mac. |
| `cargo build` | Build a debug executable for the Mac. |
| `cargo build --locked --release --target aarch64-unknown-linux-musl` | Build the static ARM64 release executable at `target/aarch64-unknown-linux-musl/release/wg-selector`. |
| `cargo test --locked --release --target aarch64-unknown-linux-musl --no-run --test selector-transitions` | Cross-build the selector test executable and print its path. |
| `cargo clean` | Remove Cargo build artifacts. |

Append `--bin NAME` or `--example NAME` to select a specific binary or Cargo example.

## Smoke-test on the Slate 7

The sync script uses the `slate7` SSH alias and requires `rsync` on both machines. It copies the release binary to `/tmp/slate7-build/` by default. `CARGO_TARGET_DIR` can override the local Cargo output directory.

```sh
cargo build --locked --release --target aarch64-unknown-linux-musl
./scripts/sync-build.sh
ssh slate7 /tmp/slate7-build/wg-selector --version
```

Use `--tests` to cross-build `tests/selector-transitions.rs` and sync its executable to `/tmp/slate7-build/tests/selector-transitions`. This option uses `jq` on the Mac to read Cargo's artifact path. The tests use a fake runner and can run without changing router configuration.

```sh
./scripts/sync-build.sh --tests
ssh slate7 /tmp/slate7-build/tests/selector-transitions
```

You can also pass explicit executable paths to the script to copy them to `/tmp/slate7-build/`.

### Qualify standby rotation

On the Slate, `wg-selector status --json` reads the saved and live peer assignments for both running tunnels. `wg-selector standby rotate --peer ID --json` updates the runtime standby on a protected, pinned two-tunnel configuration. It returns exit 0 after verifying the peer, endpoint, and tunnel-bound IPv4 exit, or exit 3 after an unhealthy candidate is rolled back and the previous standby is revalidated.

From a wired Mac on the isolated Slate LAN, start the UDP receiver and map each active uplink to an independent capture. The following command builds the ARM64 tools, runs the rotation and fault cases, and saves the verdict. [Lab setup instructions](docs/Slate7-Firmware-Capability-Tests.md#run-the-rust-selector-standby-tests)

```sh
python3 scripts/slate7-standby-collect.py --qualify-selector \
  --udp-server "$UDP_SERVER" --token "$TOKEN" \
  --upstream eth0=main-router:br-lan
```

## Pin one stock VPN profile

On the Slate, run this command as root with one enabled Dashboard WireGuard tunnel scoped to All Clients. Enable its tunnel kill switch and Enhanced Kill Switch. Start with a saved peer in that tunnel's current WireGuard group. Record a working IPv4 address for `api.ipify.org` before the trial so the bound HTTPS probe can run even while the current tunnel's DNS path is down.

```sh
wg-selector vpn-fixed "$PEER_ID" --probe-ip "$EXIT_PROBE_IPV4" --json
```

The command pins a singleton peer list and allows up to 35 seconds for readback and the router-bound HTTPS probe. It reports RPC acknowledgment and timing separately from the saved order, live peer, endpoint, handshake, and router exit. An already-pinned peer is probed without repeating the write. Stock WireGuard retains the pin and handles retries when the endpoint is down.

Exit 0 means the router-bound path was verified. Exit 3 means the probe could not verify that path. Exit 4 means a switch is still pending. A pending switch holds off later selector writes until the saved order and live peer and endpoint confirm it. If the previous state persists, coordinate a router reboot with a local recovery path and inspect the saved selection and kill switches before retrying. The pending record is scoped to the current router boot.

Qualify A → B → A, an unavailable pin, and recovery while A remains blocked. The detached lab records fresh LAN DNS, HTTPS, the expected exit, and independent upstream captures. [Fixed-profile lab runbook](docs/Slate7-Fixed-Lab.md)

## Stock VPN diagnostics

Run the diagnostics from a Mac on the Slate's LAN using the configured `slate7` SSH alias and a known SSH host key. The script uses the firmware's loopback RPC over SSH. Python 3 is sufficient for router inspection. The optional client probes also use macOS `route`, `dig`, and `curl`.

```sh
# Read both protection flags and inspect the installed Dashboard code for the write payloads.
python3 scripts/slate7-vpn-diagnostics.py

# Also check IPv4 HTTPS and DNS from the Mac.
python3 scripts/slate7-vpn-diagnostics.py --lan "$SLATE_LAN_IP"

# Attempt one saved alternate peer, verify it, and restore the original list and connection.
python3 scripts/slate7-vpn-diagnostics.py --lan "$SLATE_LAN_IP" --peer "$PEER_ID"

# Connect to the alternate peer, then block its IPv4 WireGuard UDP endpoint.
python3 scripts/slate7-vpn-diagnostics.py --lan "$SLATE_LAN_IP" --peer "$PEER_ID" --outage-seconds 30
```

The last two commands can interrupt LAN traffic. Both require the tunnel kill switch and Enhanced Kill Switch to be enabled. An outage trial requires `nft` and distinct IPv4 endpoints for the active and alternate peers. Before blocking the endpoint, the script verifies the alternate is the only saved and live peer, has a handshake, and passes the LAN probes. Its temporary filter drops UDP packets to that WireGuard endpoint and has a kernel expiry. The script reports the drop count and LAN probes during the fault. After a passing outage check, it verifies recovery on the alternate peer. It attempts to restore the original peer order and connection after either outcome.

| Protection | Dashboard control | Write in the installed Dashboard code | Readback |
|---|---|---|---|
| Tunnel Kill Switch | VPN Dashboard → gear on the tunnel card → Options → Kill Switch | `vpn-client.set_options` with the `tunnel_id` and Dashboard options, including the `killswitch` boolean. | `vpn-client.get_tunnel` → selected tunnel's `killswitch` |
| Enhanced Kill Switch | VPN Dashboard → top-right gear → All Other Traffic → Enhanced Kill Switch | `vpn-client.set_default_tunnel` with `{"enabled": false}` for protection on or `{"enabled": true}` to allow unmatched traffic over WAN. | The stock default `novpn` rule has `enabled: false` when protected. |

The write mapping comes from static inspection. Verify the writes and their readback on a controlled uplink before wiring either protection into the selector. The diagnostic script reads the protection settings and leaves them in place. A failing client HTTPS probe provides evidence for that test destination. DNS answers can be cached. Use an independent upstream capture to verify the no-leak requirements in the [selector design](docs/Slate7-WireGuard-Selector-Design.md#verification-matrix). Store unit-specific output under `diagnostics/local/`.

### Measure the connection during a call

Start a test call on the Mac behind the Slate. The first command samples short HTTPS requests and reports TCP connection time and failed requests. The second adds one 64 KiB upload to Cloudflare at a default target rate of 8 KiB/s. Watch the call's statistics during both runs. Press Ctrl-C to stop.

```sh
python3 scripts/slate7-call-quality.py
python3 scripts/slate7-call-quality.py --upload incumbent
```

For a [second stock tunnel](docs/Slate7-Firmware-Capability-Tests.md#2-candidate-isolation-while-the-primary-tunnel-works), supply its actual WireGuard device and independently verified public IPv4. The Mac stays on the primary VPN. The Slate binds its candidate HTTPS requests and upload to the second tunnel.

```sh
python3 scripts/slate7-call-quality.py --candidate-interface "$CANDIDATE_IFACE" \
  --candidate-exit "$CANDIDATE_EXIT_IPV4" --upload candidate
```

During an upload, a failed primary probe or two consecutive samples at least 40 ms above the baseline median stop the transfer. The script records the baseline, optional upload, and follow-up samples under `diagnostics/local/slate7-call-quality/`. See the [call trial results](docs/Slate7-Switcher-Test-Plan.md#candidate-measurement-during-a-call) for the observed routing and TCP connection times at the tested load.

### Automated capture trial

Run from the Slate LAN with `tshark` on the Mac and `tcpdump` on the capture device. By default the script captures on the Slate. It discovers the IPv4 default-route interfaces and records them all, runs the 30-second bounded outage diagnostic alongside pinned HTTPS and fresh DNS probes, and checks the resulting captures. Each run writes its captures, timestamped logs, and summary under `diagnostics/local/slate7-leak-runs/`.

```sh
python3 scripts/slate7-leak-test.py --peer 2001
```

For an independent capture, connect the Mac's capture adapter to a mirror port or use an upstream device with an SSH alias and packet-capture access. Supply a capture point for every active uplink. The example uses a mirrored Ethernet port and an upstream AP with the SSH alias `test-ap`. Substitute the names for your setup. The Mac must still use the Slate LAN for its probes.

```sh
python3 scripts/slate7-leak-test.py --peer 2001 \
  --upstream eth0=en5 --upstream sta1=test-ap:br-lan
```

For a wired-only test, disconnect the Slate's Repeater uplink before running with only `--upstream eth0=en5`. A Slate-side result can miss hardware-offloaded traffic. The summary reports test-probe matches and flags incomplete captures. The checks cover the sampled IPv4 HTTPS and plaintext DNS probes.

### Test standby rotation and promotion

Use the [two-tunnel lab instructions](docs/Slate7-Firmware-Capability-Tests.md#run-the-standby-rotation-and-promotion-tests) to launch the local batch, follow its progress offline, and add the equipment for a full qualification run.
