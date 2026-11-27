BUILD_DIR := build
BIN_DIR := $(BUILD_DIR)/bin
ADHOC := $(BUILD_DIR)/adhoc
TEST_DIR := $(BUILD_DIR)/test
ROUTER_GO := GOOS=linux GOARCH=arm64 GOARM64=v8.0 CGO_ENABLED=0 go
BUILD_FLAGS := -trimpath -ldflags '-s -w'

.PHONY: all build test clean FORCE
.DELETE_ON_ERROR:

# List the default binaries here and add a rule for each one.
all: $(BIN_DIR)/hello-world

# Let Go check source and dependency changes through its build cache.
$(BIN_DIR)/hello-world: FORCE
	@mkdir -p "$(@D)"
	$(ROUTER_GO) build $(BUILD_FLAGS) -o "$@" ./src/cmd/hello-world

build:
	@set -eu; \
	path="$${FILE:?Usage: make build FILE=path/to/main.go}"; \
	if [ -d "$$path" ]; then \
		dir="$$path"; target=.; \
	else \
		dir=$$(dirname "$$path"); target="./$$(basename "$$path")"; \
	fi; \
	package=$$($(ROUTER_GO) -C "$$dir" list -f '{{.Name}}' "$$target"); \
	if [ "$$package" != main ]; then printf 'Expected package main: %s\n' "$$path" >&2; exit 2; fi; \
	mkdir -p "$(ADHOC)"; \
	$(ROUTER_GO) -C "$$dir" build $(BUILD_FLAGS) -o "$(CURDIR)/$(ADHOC)/" "$$target"

test:
	@mkdir -p "$(TEST_DIR)"
	$(ROUTER_GO) test -c $(BUILD_FLAGS) -o "$(TEST_DIR)/selector.test" ./src/internal/selector

clean:
	rm -rf "$(BIN_DIR)" "$(ADHOC)" "$(TEST_DIR)"

FORCE:
