# slate7-travel-router
Repo to hold my scripts for my travel router. Should hold stuff like my auto VPN switch, direct connection switch and other scripts to help me diagnose issues

## Cross-compile for the Slate 7

Use GNU Make and Go 1.22 or later on your development machine. Run these commands from the repo root.

```sh
make                                        # Build build/bin/hello-world for the router
make build FILE=src/cmd/hello-world/main.go  # Build just this file to build/adhoc/main
make build FILE=src/cmd/hello-world          # Build the command to build/adhoc/hello-world
make test                                   # Build build/test/selector.test for the router
go test ./...                               # Run the unit tests on your development machine
```

The build targets Linux ARM64 with cgo disabled. The `all` target in the [Makefile](Makefile) lists the default binaries in `build/bin/`. Add each new binary there and give it a build rule. Run `make clean` to clear generated outputs when you remove or rename a binary.

For one-off builds, pass a file with `package main` and a `main` function. Pass the containing directory when the command needs other Go files in that package. Paths can be absolute or relative to your current directory.

Run `go run ./src/cmd/hello-world` to try the smoke test on your development machine. To try the cross-compiled build, copy `build/bin/hello-world` to the Slate 7 and run it there. You can also copy `build/test/selector.test` to the router and run it with `-test.v`.
