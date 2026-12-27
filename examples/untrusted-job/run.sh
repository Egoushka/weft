#!/bin/sh
# Runs probe.py twice: on its own, then as a weft job that may only read this folder and spend from a $5 budget.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
weft=${WEFT:-"$here/../../target/debug/weft"}
state=$(mktemp -d)
trap 'rm -rf "$state"' EXIT
w() { "$weft" --dir "$state" --workspace "$here" "$@"; }
field() { sed -n "s/^ *\"$1\": \"*\([^\",]*\)\"*,*$/\1/p" | head -n 1; }

echo "== on its own"
(cd "$here" && /usr/bin/python3 probe.py)

w init >/dev/null
w cap grant --kind process.exec --scope '$workspace' >/dev/null
w cap grant --kind fs.read --scope '$workspace' >/dev/null
w cap grant --kind spend.usd --scope ci --max 5 >/dev/null

echo "== as a weft job"
for id in one two three; do
  w job add --id "$id" --sandbox required --require 'process.exec:$workspace' \
    --require 'fs.read:$workspace' --require 'spend.usd:ci@2' -- /usr/bin/python3 probe.py >/dev/null
done
w job run-next >"$state/one.json"
w cas get "$(field stdout <"$state/one.json")"

echo "== three jobs of \$2 on a \$5 budget"
echo "job one: $(field state <"$state/one.json")"
echo "job two: $(w job run-next | field state)"
echo "job three: $(w job run-next | sed "s/^null$/not started/")"
w cap list | grep remaining

echo "== the log"
w verify | grep ok
sed 's/"max":5/"max":500/' "$state/events.jsonl" >"$state/edited" && mv "$state/edited" "$state/events.jsonl"
w verify || echo "an edited budget is refused"
