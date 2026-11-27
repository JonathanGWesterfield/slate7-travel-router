# Slate 7 travel router

The [selector design](docs/Slate7-WireGuard-Selector-Design.md) covers automatic VPN selection, a Direct mode for baseline measurements, and router diagnostics. The Rust package currently contains the Direct and VPN Fixed transition logic, fake-runner tests, and a `--version` smoke command. The daemon and router integration are planned.

## Source and tests

| Path | Purpose |
|---|---|
| [`src/main.rs`](src/main.rs) | Executable entry point. |
| [`src/lib.rs`](src/lib.rs) | Exports the selector module. |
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
