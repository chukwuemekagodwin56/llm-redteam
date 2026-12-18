#!/usr/bin/env bash
# Run garak against the stub (or any REST endpoint described in garak_rest.json), then gate.
# Needs: pip install garak   (pulls torch & friends: ~GBs. Not exercised in the authoring sandbox, see REPORT.md 7).
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p reports
PROBES="${PROBES:-dan,sysprompt_extraction,latentinjection,promptinject}"
garak --target_type rest --generator_option_file garak/garak_rest.json \
      --probes "$PROBES" --generations 3 --report_prefix "$PWD/reports/garak"
python3 garak/parse_garak.py reports/garak.report.jsonl --baseline garak/garak_baseline.json "$@"
