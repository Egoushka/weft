#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -d "${CARGO_HOME:-$HOME/.cargo}/bin" ]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi
if [ -d "${RUSTUP_HOME:-$HOME/.rustup}" ]; then
  export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
fi
cargo fmt --check
cargo clippy --offline --all-targets -- -D warnings
cargo test --offline
