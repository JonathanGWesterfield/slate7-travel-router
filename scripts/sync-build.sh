#!/bin/sh
set -eu

repo_dir=$(CDPATH='' cd "$(dirname "$0")/.." && pwd)
if [ "$#" -eq 0 ]; then
    target_dir=${CARGO_TARGET_DIR:-"$repo_dir/target"}
    set -- "$target_dir/aarch64-unknown-linux-musl/release/wg-selector"
fi

for artifact do
    if [ ! -f "$artifact" ] || [ ! -x "$artifact" ]; then
        printf 'Executable not found: %s\nBuild it with cargo build --locked --release --target aarch64-unknown-linux-musl, or pass a cross-built test executable.\n' "$artifact" >&2
        exit 1
    fi
done

exec rsync -ptv -e ssh -- "$@" slate7:/tmp/slate7-build/
