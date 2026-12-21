#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
tool_dir="$root"
while [ "$tool_dir" != "/" ]; do
  if [ -f "$tool_dir/.devbox/env-rust.sh" ]; then
    # Workspace devbox toolchain (host layout: <workspace>/.devbox), also from a worktree.
    . "$tool_dir/.devbox/env-rust.sh"
    break
  fi
  tool_dir="$(dirname "$tool_dir")"
done
if [ -d "${CARGO_HOME:-$HOME/.cargo}/bin" ]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi
if [ -d "${RUSTUP_HOME:-$HOME/.rustup}" ]; then
  export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
fi
main_repo="$(cd "$(dirname "$(git -C "$root" rev-parse --path-format=absolute --git-common-dir)")" && pwd)"
keel_dir="${KEEL_DIR:-$main_repo/../keel}"
if [ -f "$keel_dir/src/keel/__init__.py" ]; then
  PYTHONPATH="$keel_dir/src" PYTHONDONTWRITEBYTECODE=1 python3 -m keel validate "$root/keel.json" --json >/dev/null
fi
cargo fmt --check
cargo clippy --offline --all-targets -- -D warnings
cargo test --offline
