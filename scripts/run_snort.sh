#!/usr/bin/env bash
# Run Snort over a saved capture and store its alerts as JSON lines.
#   scripts/run_snort.sh <capture.pcap> <alerts.json> [tuned|baseline]
# For your own capture, set the protected address: HOME_NET=192.168.1.20/32 scripts/run_snort.sh ...
# AUTOMATION_HOST=<address> is left out of the SSH rule.
set -euo pipefail

if [ $# -lt 2 ]; then
  sed -n '2,5p' "$0" >&2
  exit 2
fi
pcap=$1
out=$2
ruleset=${3:-tuned}
root=$(cd "$(dirname "$0")/.." && pwd)

command -v snort >/dev/null || { echo "Snort 3 not found. On a Mac: brew install snort" >&2; exit 1; }
[ -r "$pcap" ] || { echo "Cannot read capture: $pcap" >&2; exit 1; }
[ "$ruleset" = tuned ] || [ "$ruleset" = baseline ] || { echo "Unknown ruleset: $ruleset" >&2; exit 2; }

etc=${SNORT_ETC:-$(cd "$(dirname "$(command -v snort)")/.." && pwd)/etc/snort}
[ -r "$etc/snort_defaults.lua" ] || { echo "snort_defaults.lua not in $etc. Set SNORT_ETC." >&2; exit 1; }

export LAB_ROOT=$root LAB_RULESET=$ruleset LAB_SNORT_ETC=$etc
export LAB_HOME_NET=${HOME_NET:-192.168.56.10/32} LAB_AUTOMATION_HOST=${AUTOMATION_HOST:-192.168.56.30}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { echo "$1" >&2; exit 1; }

# Clear old results first, so a failed run cannot leave them looking current.
: >"$out"
# Snort splits the capture path at spaces, so give it a link without any.
ln -s "$(cd "$(dirname "$pcap")" && pwd)/$(basename "$pcap")" "$work/input.pcap"

# UTC, so the readable timestamp agrees with the epoch seconds on every machine.
TZ=UTC snort -c "$root/snort/snort.lua" -r "$work/input.pcap" -l "$work" >"$work/log" 2>&1 ||
  { tail -20 "$work/log" >&2; fail "Snort failed on $pcap"; }

# Snort exits 0 even when it read nothing, which would look like "no alerts".
if grep -q 'No codec found' "$work/log"; then
  fail "Snort cannot decode this capture's link type. Capture on one interface (such as eth0), not 'any' or loopback."
fi
grep -Eq '^ *analyzed: *[1-9]' "$work/log" || fail "Snort read no packets from $pcap"

# Snort creates no file when nothing matched. That is a valid, empty result.
if [ -f "$work/alert_json.txt" ]; then cat "$work/alert_json.txt" >"$out"; fi
