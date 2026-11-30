#!/usr/bin/env python3
"""AK9BI – vytvoří SPL detekce jako uložená hledání (bez plánování, bez alertů),
spustí je a uloží zachycené eventy jako alerty (alerts/Sxx.txt).
Běží NA SERVERU:  python3 ~/ak9bi/detekce.py   (token z ~/.splunk_token)"""
import json, os, re, ssl, sys, urllib.parse, urllib.request
from pathlib import Path

API = "https://localhost:8089"
IDX = "ak9bi_lab"
D = Path(__file__).resolve().parent
TOKEN = Path.home().joinpath(".splunk_token").read_text().strip()
CTX = ssl._create_unverified_context()   # lokální self-signed certifikát Splunku

def call(path, data=None, method=None):
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    req = urllib.request.Request(API + path, data=body, method=method,
                                 headers={"Authorization": "Bearer " + TOKEN})
    try:
        return urllib.request.urlopen(req, context=CTX, timeout=120).read().decode()
    except urllib.error.HTTPError as e:
        return "HTTP %d %s" % (e.code, e.read().decode()[:200])

def export(spl):
    out = call("/services/search/jobs/export", {"search": spl, "output_mode": "json", "earliest_time": "0"})
    rows = []
    for line in out.splitlines():
        if line.strip().startswith("{"):
            r = json.loads(line).get("result")
            if r: rows.append(r)
    return rows

dets = json.loads((D / "detekce.json").read_text())
(D / "alerts").mkdir(exist_ok=True)
base = "/servicesNS/nobody/search/saved/searches"
print("%-4s %-10s %-58s %6s %s" % ("ID", "technika", "detekce", "zásahy", "hosty"))
summary = []
for d in dets:
    name = "AK9BI - %s - %s" % (d["id"], d["name"])
    spl = "search index=%s %s" % (IDX, d["spl"])
    params = {"search": spl, "description": "AK9BI %s (%s)" % (d["technique"], d["name"]),
              "dispatch.earliest_time": "0", "is_scheduled": "0", "disabled": "0"}
    r = call(base, dict(params, name=name))
    if r.startswith("HTTP 409"):                       # už existuje -> aktualizace
        call(base + "/" + urllib.parse.quote(name, safe=""), params)
    rows = export(spl + " | fields + * ")
    hosts = sorted({h for r in rows for h in ([r["host"]] if isinstance(r.get("host"), str) else r.get("host", []))})
    print("%-4s %-10s %-58s %6d %s" % (d["id"], d["technique"], d["name"][:58], len(rows), ",".join(hosts)))
    summary.append({"id": d["id"], "technique": d["technique"], "hits": len(rows), "hosts": hosts,
                    "rows": rows if d["id"] == "SSH" else None})
    # alert pro LLM = surové eventy zachycené detekcí na hostu vzorku
    if re.fullmatch(r"S\d\d", d["id"]):
        # filtry za rourou (eval/where/regex) zachovat; u agregací (stats) vzít zdrojové události
        spl_ev = d["spl"].split("| stats")[0] if "| stats" in d["spl"] else d["spl"]
        raw = export("search index=%s host=%s %s | head 20 | table _raw" % (IDX, d["id"], spl_ev))
        (D / "alerts" / (d["id"] + ".txt")).write_text("\n".join(r["_raw"] for r in raw if "_raw" in r))
(D / "detekce_vysledky.json").write_text(json.dumps(summary, indent=1, ensure_ascii=False))
