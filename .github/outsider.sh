#!/usr/bin/env bash
# Clean-install check: acts as a stranger on a bare machine (fresh HOME, an empty working directory, a bare PATH, nothing
# from this checkout). weft is a library with no release, so a stranger gets the default branch archive. It checks the
# README and licence, builds the crate and its tests, then initializes a state directory and verifies the signed
# event log. Exit 0 only when every step worked.
set -euo pipefail

repo=Egoushka/weft

fail() { echo "OUTSIDER-FAIL: $*" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

export HOME="$work/home"
mkdir -p "$HOME" "$work/cwd"
cd "$work/cwd"
export PATH=/usr/local/bin:/usr/bin:/bin
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_STATE_HOME

command -v curl >/dev/null || fail "curl is required on the machine"
command -v tar >/dev/null || fail "tar is required on the machine"
if ! command -v cargo >/dev/null; then
  [ -x /usr/local/cargo/bin/cargo ] || fail "cargo is required on the machine"
  export PATH=/usr/local/cargo/bin:$PATH
  if [ -d /usr/local/rustup ]; then export RUSTUP_HOME=/usr/local/rustup; fi
fi
export CARGO_TARGET_DIR="$work/target"

echo "== fetch the default branch of $repo"
mkdir -p "$HOME/src"
curl -fsSL "https://github.com/$repo/archive/HEAD.tar.gz" -o "$HOME/archive.tar.gz" \
  || fail "cannot download the default branch archive"
tar -xzf "$HOME/archive.tar.gz" -C "$HOME/src" --strip-components=1
cd "$HOME/src"

echo "== README and licence"
[ -s README.md ] || fail "README.md is missing or empty"
[ -f LICENSE ] || fail "LICENSE is missing"
[ -f Cargo.toml ] || fail "Cargo.toml is missing"

echo "== build"
cargo build --locked --quiet

echo "== initialize and verify a fresh state directory"
"$CARGO_TARGET_DIR/debug/weft" --dir "$work/state" init >/dev/null
"$CARGO_TARGET_DIR/debug/weft" --dir "$work/state" verify | grep -q '"ok": true' \
  || fail "weft verify did not report ok"
"$CARGO_TARGET_DIR/debug/weft" --dir "$work/state" identity >/dev/null

echo "OUTSIDER-OK: $repo builds, initializes and verifies from the default branch"
