#!/bin/sh
# Builds a test .deb with the dev-unlock feature. Each build gets its own version,
# for example 0.2.0-dev.202611281100. To apt that sorts above the 0.2.0 release and
# above every earlier test build, so apt install upgrades in place. The next release,
# 0.2.1, sorts above it and replaces it.
set -eu
cd "$(dirname "$0")/../crates/quietledger"
release=$(sed -n 's/^version = "\(.*\)"/\1/p' ../../Cargo.toml | head -1)
version="$release-dev.$(date -u +%Y%m%d%H%M)"
QL_BUILD_COMMIT=${QL_BUILD_COMMIT:-$(git rev-parse --short HEAD)} \
  cargo tauri build --bundles deb --features dev-unlock --config "{\"version\":\"$version\"}"
ls ../../target/release/bundle/deb/quietledger_"$version"_amd64.deb
