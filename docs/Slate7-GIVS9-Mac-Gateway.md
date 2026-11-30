# Preflight the Slate 7 Ethernet WAN through a Mac mini

The Mac mini shares its upstream Wi-Fi over its built-in Ethernet port. Connect the Slate WAN directly to that port. Keep the controller Mac on the Slate LAN Wi-Fi and keep a USB Ethernet adapter available for wired recovery through a Slate **LAN** port. The preflight temporarily disconnects Repeater and verifies the physical gateway, VPN protections, and an ICMP echo request captured on the mini. It does not inject faults.

## Stage and drill before changing the network

Run from the repository root on the controller. Read [AGENTS.md](../AGENTS.md). The default SSH aliases are `slate7` and `CodexMacMini`. The controller needs public-key SSH to the Slate over its LAN, to the mini for staging, and through the Slate's SSH forwarding to the mini's Wi-Fi address. Set `GIVS9_SLATE` and `GIVS9_MINI` to use different aliases. The forwarded connections verify the mini against its existing known host key. Set `GIVS9_MINI_HOST_KEY` if your SSH configuration uses a separate host key alias. The mini's SSH user needs capture access to built-in Ethernet `en0`. The mini's upstream Wi-Fi is `en1`.

```sh
RUN="$PWD/diagnostics/local/givs9-mini-$(date +%Y%m%d-%H%M%S)"
sh scripts/slate7-givs9/controller.sh stage "$RUN"
sh "$RUN/controller.sh" drill
```

The drill opens and stops the mini's bounded recorder and verifies the Slate's no-change watchdog expiry after the initiating SSH sessions close. It saves the baseline, results, and offline instructions. Stage a new directory if the Slate or mini baseline has changed. The Slate stores rollback snapshots of its configuration and saved Repeater connection in a private directory under `/tmp`. Keep those snapshots on the Slate.

## Run the live preflight

```sh
sh "$RUN/controller.sh" start
sh "$RUN/controller.sh" status
```

Wait for the ready message. The controller worker and the Slate's watchdog are already running. The worker waits up to seven minutes for the mini gateway, and the Slate watchdog requests recovery 15 minutes after arming.

1. On the mini, open System Settings → General → Sharing. Record the existing Internet Sharing choices if macOS shows them.
2. Move the far end of the Slate WAN cable from its original upstream Ethernet port to the mini's built-in Ethernet. Keep the Slate end plugged into WAN and note the original upstream port.
3. Enable Internet Sharing from **Wi-Fi** to **Ethernet** only. Approve locally as a Mac administrator if prompted. [Apple Internet Sharing instructions](https://support.apple.com/guide/mac-help/share-internet-connection-mchlp1540/mac)
4. Check `status` for the verdict. The worker verifies that the mini owns the DHCP gateway and is reachable through it before starting the recorder and disconnecting Repeater. It records the Slate's routing and ping along with the packet evidence from the mini. External HTTPS is recorded separately when available. If capture retrieval fails, the mini retains its recorder directory, printed in the controller's `recorder.txt`.

## Return to normal use

1. Turn Internet Sharing off on the mini and restore any sharing choices you recorded. Verify the mini still uses upstream Wi-Fi and its Ethernet service still uses DHCP.
2. Move the Slate WAN cable from the mini back to the original upstream port. Keep the Slate's LAN Wi-Fi on.
3. Run `sh "$RUN/controller.sh" recover` before the watchdog expires to request immediate Slate restoration. The watchdog can also recover on expiry without the controller. If Slate Wi-Fi is unavailable, attach the controller to a Slate **LAN** port and use local SSH. To use a separate recovery key, read the Slate's run directory from line four of the controller's `hosts.txt` and run `sh /tmp/slate7-givs9.SUFFIX/router.sh recover` over that SSH connection.
4. Run `sh "$RUN/controller.sh" status` to check the restoration evidence. Use `ssh slate7 'ip -4 route show table main default'` to confirm that the original Ethernet and Repeater routes are back after recabling. The watchdog verifies the saved VPN policy, both tunnel kill switches, and Enhanced Kill Switch. Check external access separately when it is available.

The mini's recorder stops after eight minutes even if SSH is unavailable. If you need it, the capture is kept locally on the mini in the recorder directory, and Internet Sharing can be turned off before retrieving it.
