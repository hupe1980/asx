#!/usr/bin/env bash
# `just fuzz [seconds] [target…]`: the coverage-guided search, `seconds` for
# each target, as many at once as the machine has cores to spare. Needs a
# nightly toolchain, cargo-fuzz and libxml2.
#
# A crash is a panic, a broken invariant, 5 s for one input or 512 MiB. Its
# input stays in fuzz/artifacts/<target>/: fix the cause and move the file to
# tests/fixtures/fuzz/<target>/, where the normal suite replays it. The corpus
# in fuzz/corpus/ is kept between runs.
set -euo pipefail
cd "$(dirname "$0")/../fuzz"
seconds=${1:-60}
shift || true
cores=$(getconf _NPROCESSORS_ONLN)

# No AddressSanitizer: the crate forbids `unsafe`, and OpenSSL is not
# instrumented. Overflow checks and debug assertions are on.
cargo +nightly fuzz build --sanitizer none parsers
bin=$(ls -t target/*/release/parsers | head -1)
[[ $# -gt 0 ]] || set -- $("$bin")

run() {
    mkdir -p "corpus/$1" "artifacts/$1"
    log="artifacts/$1.log"
    if ASX_FUZZ_TARGET=$1 ASX_FUZZ_SEEDS="corpus/$1" "$bin" "corpus/$1" \
        -max_total_time="$seconds" -timeout=5 -rss_limit_mb=512 \
        -artifact_prefix="artifacts/$1/" >"$log" 2>&1; then
        echo "ok     $1  $(grep -E 'DONE' "$log" | tr -s ' ' | cut -d' ' -f1-5)"
    else
        echo "CRASH  $1  $(grep -aE 'panicked at|ERROR: libFuzzer' -A1 "$log" | head -2 | tr '\n' ' ')"
        return 1
    fi
}
export -f run
export bin seconds
printf '%s\n' "$@" | xargs -P $((cores > 2 ? cores - 2 : 1)) -I{} bash -c 'run {}'
