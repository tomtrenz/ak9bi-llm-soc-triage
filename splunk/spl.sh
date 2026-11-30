#!/usr/bin/env bash
# Spustí SPL dotaz přes REST a vypíše CSV:  bash ~/ak9bi/spl.sh 'search index=ak9bi_lab | stats count by host'
set -euo pipefail
HF=$(mktemp); chmod 600 "$HF"; trap 'rm -f "$HF"' EXIT
printf 'Authorization: Bearer %s\n' "$(cat ~/.splunk_token)" > "$HF"
curl -sk -H @"$HF" https://localhost:8089/services/search/jobs/export -d output_mode=csv \
  -d earliest_time=0 --data-urlencode "search=$1"
