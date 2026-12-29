#!/usr/bin/env bash
# Rebuild everything from scratch: captures, Snort alerts, incidents, dashboard.
# Reads saved files only. No sudo, no live traffic. Add --open to open the dashboard.
set -euo pipefail
cd "$(dirname "$0")"

command -v python3 >/dev/null || { echo "python3 not found" >&2; exit 1; }
command -v snort >/dev/null || { echo "Snort 3 not found. On a Mac: brew install snort" >&2; exit 1; }

echo "1/4 Writing captures"
python3 scripts/generate_pcap.py
echo "2/4 Running Snort with both rule sets"
python3 scripts/evaluate.py
echo "3/4 Grouping alerts into incidents"
python3 scripts/snort_correlator.py \
  --log evidence/attack.alerts.json --log evidence/benign.alerts.json --log evidence/evasion.alerts.json \
  --out-json evidence/incidents.json --out-md evidence/incidents.md
echo "4/4 Building the dashboard"
python3 scripts/build_dashboard.py

if [ "${1:-}" = "--open" ]; then open dashboard/index.html; fi
