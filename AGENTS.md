# Repository instructions

## Lab runs must work through internet loss

Assume every lab can cut internet access for the Mac, the Slate, or both. Assume Codex becomes unavailable when that happens. Write, verify, and stage the entire lab before the first router change or fault. The run must be able to finish or recover with internet access unavailable for the rest of the session.

- Start the lab as a bounded local process on the Mac or lab controller. Keep it running if the Codex session, terminal, or internet connection disappears. Pre-stage the binaries, dependencies, scripts, arguments, and offline instructions it needs.
- Use the Slate’s LAN Wi-Fi and local SSH for probes and administration. For cases that can also interrupt LAN Wi-Fi, arrange a recovery path that survives that fault. Arm router-local rollback and time-limited fault rules before making changes.
- Capture on independent WAN observers for leak qualification. Start recorders on their own hosts with local storage and a runtime limit so they keep running if their SSH session closes. Retrieve their files when a management path is available. Restoration must be able to complete while those files are still remote.
- Write progress, verdicts, and restoration evidence to local files as the run proceeds. Provide local commands to check progress and request recovery. Verify the original configuration and protections locally, and record external connectivity as unverified if it cannot be checked.
- Before running a live lab, verify that disconnecting Codex or the controller leaves a bounded path to safe cleanup. Make internet services, live chat, Jira, cloud storage, and notifications optional for test execution and recovery.
