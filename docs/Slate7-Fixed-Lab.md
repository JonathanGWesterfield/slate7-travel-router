# Run the Slate 7 fixed-profile lab

The Mac stays on the Slate’s own LAN Wi-Fi. It runs the selector, injects endpoint faults, sends test traffic, and checks the original router configuration after the run. An independent Linux host records the Slate’s WAN packets. The recorder writes to its own disk and keeps running through internet loss or an SSH disconnect.

Before starting, reserve the Slate lab and verify local SSH, the starting profile order and live peer, both kill switches, and the rollback path. Stage the ARM64 selector, Python 3.11 or newer, `tshark` on the Mac, and the capture helper and `tcpdump` on the Linux host. Plan for internet and Codex to be unavailable for the rest of the run. Keep the Mac and Slate powered on and leave the Mac connected to Slate LAN Wi-Fi. [Lab requirements](../AGENTS.md)

## On the capture host

Check out the same Git revision on the Linux host and the Mac. The Linux host needs `tcpdump` and the standard Linux shell tools, including `timeout`. Connect its capture interface to a point that sees the Slate’s WAN traffic, such as a switch mirror or the upstream router or AP bridge. A host needs a distinct observation point for each WAN it monitors. Verify that the Mac can reach the host by noninteractive SSH over its management path while the Mac is on Slate LAN Wi-Fi. As that SSH account, run:

```sh
sh scripts/slate7-capture-host.sh list
sh scripts/slate7-capture-host.sh check "$CAPTURE_INTERFACE" "$SLATE_WAN_IPV4" "$WAN_GATEWAY_IPV4"
```

While the check listens, run this from the Mac to generate a Slate-sourced packet on the matching WAN. Obtain the active interfaces, source addresses, and gateways from `ssh slate7 'ip -4 route show table main default'`.

```sh
ssh slate7 "ping -I $SLATE_WAN_INTERFACE -c 2 -W 1 $WAN_GATEWAY_IPV4"
```

The host check must see the **unicast IPv4 echo request** from the Slate. Repeat it for each WAN. A Linux account that can list interfaces but receives a permission error when opening one needs capture access for that interface. The Mac uses the same account to run the capture helper over SSH. The helper returns a private directory under `/tmp/slate7-capture.*` on the Linux host. It closes the recording after eight minutes if the Mac cannot reach it sooner.

Use a controlled, internet-reachable IPv4 UDP receiver for lab readiness. It can be on a separate machine. Start the existing echo tool with the same token supplied to the Mac. [UDP receiver setup](Slate7-Firmware-Capability-Tests.md#add-the-equipment-for-a-full-qualification)

## On the Mac

Build the selector from the repository root while the toolchain is available. The [build prerequisites](../README.md#build-and-test) cover the pinned Rust toolchain and ARM64 cross-linker.

```sh
cargo build --locked --release --target aarch64-unknown-linux-musl
ARM64_SELECTOR=target/aarch64-unknown-linux-musl/release/wg-selector
```

Run from the repository root with the Mac on the Slate’s LAN Wi-Fi. Set `ALTERNATE_PEER_ID` to a different saved peer in the same WireGuard group and confirm that the currently connected peer is first in the saved order. Verify the original profile, both kill switches, fresh DNS, and HTTPS before starting, especially after an interrupted run. The `--capture-helper` path is on the Linux host and can be absolute or relative to the SSH login directory. Use one `--upstream` mapping per active WAN. The aliases and interface names below illustrate a dual-uplink topology.

```sh
PYTHON=python3.14
"$PYTHON" scripts/slate7-fixed-qualify.py \
  --selector-binary "$ARM64_SELECTOR" --peer "$ALTERNATE_PEER_ID" --client-interface en0 \
  --capture-helper slate7-travel-router/scripts/slate7-capture-host.sh \
  --upstream eth0=ethernet-observer:mirror0 --upstream sta1=repeater-observer:br-lan \
  --udp-server "$UDP_SERVER" --token "$TOKEN"
```

The command launches a detached local worker and prints its run directory. The worker checks that every recorder sees a Slate-sourced unicast packet before it changes the router. It records A → B → A, unavailable B and recovery on the same pin, and commanded recovery while A is blocked. For a functional diagnostic on the Slate, supply `--slate-side` as the capture mode. Those captures can reveal a sampled leak and leave leak qualification inconclusive when clean.

Use the printed directory in these commands. Status and recovery are local and work without internet. Recovery requests that the worker stop and restore, or invokes the router-local guard directly if the worker has exited. The guard also attempts restoration automatically if it stops receiving heartbeats.

```sh
"$PYTHON" scripts/slate7-fixed-qualify.py --status "$RUN_DIRECTORY"
"$PYTHON" scripts/slate7-fixed-qualify.py --recover "$RUN_DIRECTORY"
```

If the capture host was unreachable after restoration, `capture-state.json` retains its recorder path. Reconnect to its management path whenever available and collect the evidence. This step is independent of router restoration.

```sh
"$PYTHON" scripts/slate7-fixed-qualify.py --collect "$RUN_DIRECTORY"
```

The capture host can export a recording locally if the Mac cannot reach it. Use the recorder path from `capture-state.json`.

```sh
sh scripts/slate7-capture-host.sh stop "$RECORDER_DIRECTORY"
sh scripts/slate7-capture-host.sh duration "$RECORDER_DIRECTORY"
sh scripts/slate7-capture-host.sh pcap "$RECORDER_DIRECTORY" > observer.pcap
sh scripts/slate7-capture-host.sh log "$RECORDER_DIRECTORY" > observer.tcpdump.log
```

Review `qualification.json` for the functional verdict, local policy restoration, LAN connectivity after restoration, and independent capture verdict. A clean capture verdict requires complete coverage of every active WAN, WireGuard transport observed for both peers, and zero direct matches for the pinned HTTPS and fresh plaintext-DNS probes. Repeat the run for the applicable topologies and repetition count in the test plan. [Firmware qualification criteria](Slate7-Switcher-Test-Plan.md#firmware-upgrade-qualification)
