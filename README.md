# Slate 7 travel router

The [selector design](docs/Slate7-WireGuard-Selector-Design.md) covers automatic VPN selection, a Direct mode for baseline measurements, and router diagnostics. The Rust package currently contains the Direct and VPN Fixed transition logic, fake-runner tests, and a `--version` smoke command. The daemon and router integration are planned.

## Build and test

Use the Rust toolchain managed by [rustup](https://rustup.rs/). The repo's `rust-toolchain.toml` pins the toolchain and declares the Linux ARM64 musl target. For cross-building from macOS, put `aarch64-linux-musl-gcc` on `PATH`. Set `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER` if you use a different path or a compatible linker with another name.

Run these commands from the repo root. Cargo uses your Mac as the default target. Select the Slate 7 target when building for deployment.

| Command | Result |
|---|---|
| `cargo test` | Run the transition tests on the Mac. |
| `cargo build` | Build a debug executable for the Mac. |
| `cargo build --locked --release --target aarch64-unknown-linux-musl` | Build the static ARM64 release executable at `target/aarch64-unknown-linux-musl/release/wg-selector`. |
| `cargo test --locked --release --target aarch64-unknown-linux-musl --no-run --lib` | Cross-build the selector test executable and print its path. |
| `cargo clean` | Remove Cargo build artifacts. |

Append `--bin NAME` or `--example NAME` to select a specific binary or Cargo example.

## Smoke-test on the Slate 7

The sync script uses the `slate7` SSH alias and requires `rsync` on both machines. It copies the release binary to `/tmp/slate7-build/` by default. `CARGO_TARGET_DIR` can override the local Cargo output directory.

```sh
cargo build --locked --release --target aarch64-unknown-linux-musl
./scripts/sync-build.sh
ssh slate7 /tmp/slate7-build/wg-selector --version
```

To run the transition tests on the router, pass the executable path printed by the `cargo test --no-run` cross-build command above to `./scripts/sync-build.sh`. Then run that filename under `/tmp/slate7-build/` over SSH. These tests use a fake runner and can run without changing router configuration.

The Go prototype and its Makefile are available for reference while the Rust build is validated on the router.
