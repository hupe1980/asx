#!/usr/bin/env bash
# Check the library alone under each feature, without dev-dependencies: they
# enable `test-util` (and with it as2, as4, http-client) on every `--tests`
# build, which hides a missing gate in library code. cargo-hack strips them by
# editing Cargo.toml and Cargo.lock, so it runs on a copy, never the checkout.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
# Tracked and new files, as they are in the working tree (deleted ones skipped).
git ls-files -z --cached --others --exclude-standard |
    while IFS= read -r -d '' f; do if [ -e "$f" ]; then printf '%s\0' "$f"; fi; done |
    tar --null -T - -cf - | tar -xf - -C "$dir"
cd "$dir"
RUSTFLAGS='-D warnings' CARGO_TARGET_DIR="$root/target/features" \
    cargo hack check -p asx --each-feature --no-dev-deps --lib
