#!/bin/sh
set -eu

repo_dir=$(CDPATH='' cd "$(dirname "$0")/.." && pwd)
router_target=aarch64-unknown-linux-musl
remote_dir=/tmp/slate7-build
destination="slate7:$remote_dir/"
remote_rsync=rsync

if [ "${1:-}" = --tests ]; then
    if [ "$#" -ne 1 ]; then
        printf 'Usage: %s [--tests | executable ...]\n' "$0" >&2
        exit 2
    fi
    if ! command -v jq >/dev/null 2>&1; then
        printf '%s\n' 'jq is required to sync the transition tests.' >&2
        exit 1
    fi

    test_target=selector-transitions
    # Resolve a relative override before changing into the repository.
    case ${CARGO_TARGET_DIR:-} in
        ''|/*) ;;
        *) export CARGO_TARGET_DIR="$PWD/$CARGO_TARGET_DIR" ;;
    esac
    artifacts=$(
        cd "$repo_dir" || exit 1
        cargo test --locked --release --target "$router_target" \
            --no-run --test "$test_target" --message-format=json-render-diagnostics
    )
    if ! test_executable=$(printf '%s\n' "$artifacts" | jq -er --arg name "$test_target" '
        select(.reason == "compiler-artifact" and .target.kind == ["test"] and .target.name == $name)
        | .executable // empty
    '); then
        printf 'Cargo did not report an executable for %s.\n' "$test_target" >&2
        exit 1
    fi
    set -- "$test_executable"
    destination="slate7:$remote_dir/tests/$test_target"
    remote_rsync="mkdir -p $remote_dir/tests && rsync"
elif [ "$#" -eq 0 ]; then
    target_dir=${CARGO_TARGET_DIR:-"$repo_dir/target"}
    set -- "$target_dir/$router_target/release/wg-selector"
fi

for artifact do
    if [ ! -f "$artifact" ] || [ ! -x "$artifact" ]; then
        printf 'Executable not found: %s\nBuild it with cargo build --locked --release --target %s.\n' "$artifact" "$router_target" >&2
        exit 1
    fi
done

exec rsync -ptv -e ssh --rsync-path="$remote_rsync" -- "$@" "$destination"
