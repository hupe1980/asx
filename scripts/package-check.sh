#!/usr/bin/env bash
# Build the published package, not the working tree: unpack the .crate
# outside the workspace and check it with every feature. Fails when a file a
# feature needs is left out of the package (the `include` allowlist, a path).
# Then link an application that depends on it: only there are the features
# exactly what a user gets, without what the dev-dependencies turn on.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
cargo package --locked --no-verify --allow-dirty -p asx >/dev/null
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
tar -xzf "target/package/asx-$version.crate" -C "$dir"
mkdir -p "$dir/app/src"
cat > "$dir/app/Cargo.toml" <<EOF
[package]
name = "app"
version = "0.0.0"
edition = "2024"
[dependencies]
asx = { path = "../asx-$version", features = ["peppol", "metrics"] }
EOF
cat > "$dir/app/src/main.rs" <<'EOF'
fn main() -> asx::Result<()> {
    asx::peppol::Smp::new(asx::peppol::Network::Production).map(|_| ())
}
EOF
CARGO_TARGET_DIR="$dir/target" cargo check --locked --all-features \
    --manifest-path "$dir/asx-$version/Cargo.toml" &
CARGO_TARGET_DIR="$dir/app-target" cargo run --manifest-path "$dir/app/Cargo.toml"
wait $!
echo "package: asx $version builds from its .crate with every feature, and links"
