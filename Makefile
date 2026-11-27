BUILD_DIR := build
BIN_DIR := $(BUILD_DIR)/bin
ADHOC := $(BUILD_DIR)/adhoc
TEST_DIR := $(BUILD_DIR)/test
LIB_DIR := $(BUILD_DIR)/lib
RUNTIME_PKGDIR := $(abspath $(BUILD_DIR)/.go-shared)
RUNTIME_LIB := $(LIB_DIR)/libruntime,sync-atomic.so
TOOLCHAIN_IMAGE := slate7-toolchain:go1.27.4-openwrt23.05.6
ROUTER_TARGETS ?= all test
ROUTER_CC ?= aarch64-openwrt-linux-musl-gcc
ROUTER_ENV := GOTOOLCHAIN=local GOOS=linux GOARCH=arm64 GOARM64=v8.0 CGO_ENABLED=1 CC="$(ROUTER_CC)"
ROUTER_GO := GO111MODULE=on $(ROUTER_ENV) go
BUILD_FLAGS := -trimpath -linkshared -pkgdir "$(RUNTIME_PKGDIR)" -ldflags '-s -w -r $$ORIGIN/../lib'

.PHONY: all build test toolchain router clean FORCE
.DELETE_ON_ERROR:

# List the default binaries here and add a rule for each one.
all: $(BIN_DIR)/hello-world

# Let Go check source and dependency changes through its build cache.
$(BIN_DIR)/hello-world: $(RUNTIME_LIB) FORCE
	@mkdir -p "$(@D)"
	$(ROUTER_GO) build $(BUILD_FLAGS) -o "$@" ./src/cmd/hello-world

# Keep the .so and Go's package-linking metadata out of the global toolchain.
$(RUNTIME_LIB): FORCE
	@command -v "$(ROUTER_CC)" >/dev/null 2>&1 || { printf '%s\n' 'Set ROUTER_CC to a Linux ARM64 musl C cross-compiler for the Slate 7 firmware.' >&2; exit 1; }
	@mkdir -p "$(@D)" "$(RUNTIME_PKGDIR)"
	GO111MODULE=off $(ROUTER_ENV) go install -trimpath -ldflags '-s -w' -buildmode=shared -pkgdir "$(RUNTIME_PKGDIR)" runtime sync/atomic
	@set -eu; \
	library="$(RUNTIME_PKGDIR)/$(@F)"; \
	linked=$$($(ROUTER_GO) list -linkshared -pkgdir "$(RUNTIME_PKGDIR)" -f '{{.Shlib}}' runtime); \
	if [ "$$linked" != "$$library" ]; then printf '%s\n' 'Go could not resolve the shared runtime.' >&2; exit 1; fi; \
	if [ -e "$@" ]; then \
		if ! cmp -s "$$library" "$@"; then printf '%s\n' 'The shared runtime changed. Run make clean and rebuild all router artifacts together.' >&2; exit 1; fi; \
	else \
		cp "$$library" "$@"; \
	fi

build: $(RUNTIME_LIB)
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

test: $(RUNTIME_LIB)
	@mkdir -p "$(TEST_DIR)"
	$(ROUTER_GO) test -c $(BUILD_FLAGS) -o "$(TEST_DIR)/selector.test" ./src/internal/selector

toolchain:
	docker build --platform linux/amd64 --tag "$(TOOLCHAIN_IMAGE)" - < Dockerfile.toolchain

router:
	docker run --rm --pull=never --platform linux/amd64 \
		--user "$$(id -u):$$(id -g)" --env FILE \
		--mount "type=bind,source=$(CURDIR),target=/src" \
		"$(TOOLCHAIN_IMAGE)" make $(ROUTER_TARGETS)

clean:
	rm -rf "$(BIN_DIR)" "$(ADHOC)" "$(TEST_DIR)" "$(LIB_DIR)" "$(RUNTIME_PKGDIR)"

FORCE:
