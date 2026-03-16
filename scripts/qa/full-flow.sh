#!/usr/bin/env bash
set -euo pipefail

echo "[qa] format check"
cargo fmt --all -- --check

echo "[qa] clippy"
cargo clippy --workspace --all-targets --all-features -- -D warnings

echo "[qa] core tests"
cargo test --workspace --all-features

echo "[qa] targeted e2e flows"
cargo test -p vmctl --test binary_e2e -- --nocapture
cargo test -p vmctl --test runtime_lifecycle -- --nocapture
cargo test -p vmctl --test auth -- --nocapture
cargo test -p vmctl --test trust_policy -- --nocapture

echo "[qa] build"
cargo build --workspace --all-features

echo "[qa] done"
