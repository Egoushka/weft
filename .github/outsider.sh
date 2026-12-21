#!/usr/bin/env bash
# Clean-install check: installs the latest published release as a stranger would (fresh HOME, empty working directory,
# bare PATH, nothing from this checkout), initializes a fresh state directory, then verifies its signed event log.
# No published release is a failure, not a skip. No token and no GitHub API call: a stranger has neither.
set -euo pipefail

repo=Egoushka/weft
binary=weft

fail() { echo "OUTSIDER-FAIL: $*" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export HOME="$work/home"
mkdir -p "$HOME" "$work/cwd"
cd "$work/cwd"
export PATH=/usr/local/bin:/usr/bin:/bin
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_STATE_HOME

command -v curl >/dev/null || fail "curl is required on the machine"

echo "== latest release of $repo"
final=$(curl -sSL -o /dev/null -w '%{http_code} %{url_effective}' "https://github.com/$repo/releases/latest") \
  || fail "could not reach github.com"
code=${final%% *}
url=${final#* }
case "$url" in
  */releases/tag/*) tag=${url##*/releases/tag/} ;;
  *) fail "$repo has no published release yet; there is nothing to install (HTTP $code, $url)" ;;
esac
[ -n "$tag" ] || fail "the latest release has no tag"
echo "latest: $tag"

echo "== install"
curl -fsSL "https://github.com/$repo/releases/download/$tag/install.sh" -o "$work/install.sh" \
  || fail "release $tag has no install.sh asset"
INSTALL_DIR="$HOME/.local/bin" VERSION="$tag" sh "$work/install.sh"
bin="$HOME/.local/bin/$binary"
[ -x "$bin" ] || fail "$binary is not installed at $bin"

echo "== initialize and verify a fresh state directory"
"$bin" --dir "$work/state" init >/dev/null
"$bin" --dir "$work/state" verify | grep -q '"ok": true' \
  || fail "weft verify did not report ok"
"$bin" --dir "$work/state" identity >/dev/null

echo "OUTSIDER-OK: $repo $tag init, verify and identity"
