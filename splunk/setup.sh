#!/usr/bin/env bash
# AK9BI – příprava Splunku přes REST API (běží NA SERVERU, spouští Claude):
#   scp -r ../experiment/data_clean ../experiment/vzorky.json setup.sh splunk-ak9bi:ak9bi/
#   ssh splunk-ak9bi 'bash ~/ak9bi/setup.sh'
# Token čte z ~/.splunk_token (uložil ho Tomáš), nikdy ho nevypisuje.
set -euo pipefail
API=https://localhost:8089
IDX=ak9bi_lab
DIR=$(cd "$(dirname "$0")" && pwd)

[ -s ~/.splunk_token ] || { echo "Chybí ~/.splunk_token (viz NAVOD.md krok 5)"; exit 1; }
HF=$(mktemp); chmod 600 "$HF"; trap 'rm -f "$HF"' EXIT
printf 'Authorization: Bearer %s\n' "$(cat ~/.splunk_token)" > "$HF"

api() { # api METHOD PATH [curl args...] – vypíše HTTP kód a tělo při chybě
  local m=$1 p=$2; shift 2
  local out code
  out=$(curl -sk -X "$m" -H @"$HF" -w '\n%{http_code}' "$API$p" "$@")
  code=${out##*$'\n'}
  if [[ $code != 2* ]]; then echo "  HTTP $code $m $p"; echo "${out%$'\n'*}" | grep -o '<msg[^>]*>[^<]*' | head -3; return 1; fi
}

echo "== ověření přihlášení"
api GET "/services/authentication/current-context?output_mode=json" && echo "  OK"

echo "== index $IDX (max 500 MB, retence 10 let kvůli starým vzorkům)"
if api GET "/services/data/indexes/$IDX" 2>/dev/null; then echo "  už existuje"; else
  api POST /services/data/indexes -d name=$IDX -d maxTotalDataSizeMB=500 -d maxDataSize=100 -d frozenTimePeriodInSecs=315360000 && echo "  vytvořen"; fi

echo "== props: povolit časová razítka až 10 let stará (vzorky jsou z let 2020–2025)"
for st in XmlWinEventLog WinEventLog; do
  api POST "/servicesNS/nobody/search/configs/conf-props" -d name=$st -d MAX_DAYS_AGO=3650 2>/dev/null \
    || api POST "/servicesNS/nobody/search/configs/conf-props/$st" -d MAX_DAYS_AGO=3650
  echo "  $st OK"
done

echo "== vstup journald://ak9bi_ssh (ssh.service -> $IDX)"
if api GET "/servicesNS/nobody/search/configs/conf-inputs/journald:%2F%2Fak9bi_ssh" 2>/dev/null; then echo "  už existuje"; else
  api POST "/servicesNS/nobody/search/configs/conf-inputs" -d "name=journald://ak9bi_ssh" \
    -d journalctl-unit=ssh.service -d index=$IDX -d sourcetype=journald -d interval=30 -d disabled=0 && echo "  vytvořen"; fi
api POST "/servicesNS/nobody/search/data/inputs/journald/_reload" >/dev/null 2>&1 || true

echo "== nahrání vzorků (host = ID vzorku)"
python3 - "$DIR" <<'PY' > "$DIR/ingest.tsv"
import json, sys, glob
d = sys.argv[1]
for s in json.load(open(d + "/vzorky.json")):
    f = glob.glob(f"{d}/data_clean/{s['id']}/*.log")[0]
    print("\t".join([s["id"], s["sourcetype"], s["source"], f]))
PY
N=$(curl -sk -H @"$HF" "$API/services/search/jobs/export" -d output_mode=csv \
     --data-urlencode "search=| tstats count where index=$IDX host=S* earliest=0" | tail -1 | tr -dc 0-9)
if [ "${N:-0}" -gt 0 ] && [ "${REINGEST:-0}" != 1 ]; then
  echo "  v indexu už je $N eventů vzorků, přeskakuji (REINGEST=1 vynutí nahrání)"; : > "$DIR/ingest.tsv"; fi
while IFS=$'\t' read -r id st src f; do
  api POST "/services/receivers/simple?index=$IDX&host=$id&sourcetype=$st&source=$(python3 -c 'import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=""))' "$src")" \
    --data-binary @"$f" -H 'Content-Type: text/plain' && echo "  $id $st $(wc -c <"$f") B"
done < "$DIR/ingest.tsv"

echo "== hotovo. Kontrola za ~30 s:  index=$IDX | stats count by host sourcetype"
