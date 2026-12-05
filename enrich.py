#!/usr/bin/env python3
"""IOC Enrichment Tool
Reads indicators (IP, domain, URL, file hash) from a text/CSV file, enriches them with
VirusTotal and AbuseIPDB, and writes a CSV and a Markdown summary.

API keys are read from environment variables (never hard-code keys):
  VT_API_KEY, ABUSEIPDB_API_KEY
Use --offline to classify indicators without calling any API.
"""
import argparse, base64, csv, ipaddress, os, re, sys, time
from datetime import datetime, timezone

try:
    import requests
except ImportError:
    requests = None

HASH_RE = re.compile(r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,}$")


def defang(v: str) -> str:
    """Convert defanged indicators (hxxp, [.]) back to normal form."""
    return v.strip().replace("hxxp", "http").replace("[.]", ".").replace("(.)", ".")


def classify(ioc: str) -> str:
    if ioc.lower().startswith(("http://", "https://")):
        return "url"
    try:
        ipaddress.ip_address(ioc)
        return "ip"
    except ValueError:
        pass
    if HASH_RE.match(ioc):
        return "hash"
    if DOMAIN_RE.match(ioc):
        return "domain"
    return "unknown"


def vt_lookup(ioc, kind, key):
    base = "https://www.virustotal.com/api/v3"
    if kind == "ip":
        url = f"{base}/ip_addresses/{ioc}"
    elif kind == "domain":
        url = f"{base}/domains/{ioc}"
    elif kind == "hash":
        url = f"{base}/files/{ioc}"
    elif kind == "url":
        uid = base64.urlsafe_b64encode(ioc.encode()).decode().strip("=")
        url = f"{base}/urls/{uid}"
    else:
        return {}
    r = requests.get(url, headers={"x-apikey": key}, timeout=30)
    if r.status_code == 404:
        return {"vt_status": "not found"}
    if r.status_code != 200:
        return {"vt_status": f"error {r.status_code}"}
    stats = r.json()["data"]["attributes"].get("last_analysis_stats", {})
    return {
        "vt_status": "ok",
        "vt_malicious": stats.get("malicious", 0),
        "vt_suspicious": stats.get("suspicious", 0),
        "vt_harmless": stats.get("harmless", 0),
    }


def abuse_lookup(ip, key):
    r = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": key, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90},
        timeout=30,
    )
    if r.status_code != 200:
        return {"abuse_status": f"error {r.status_code}"}
    d = r.json()["data"]
    return {
        "abuse_status": "ok",
        "abuse_score": d.get("abuseConfidenceScore"),
        "abuse_country": d.get("countryCode"),
        "abuse_isp": d.get("isp"),
    }


def verdict(row):
    mal = row.get("vt_malicious") or 0
    sus = row.get("vt_suspicious") or 0
    score = row.get("abuse_score") or 0
    if mal >= 5 or score >= 75:
        return "malicious"
    if mal >= 1 or sus >= 1 or score >= 25:
        return "suspicious"
    if row.get("vt_status") == "ok" or row.get("abuse_status") == "ok":
        return "no detections"
    return "unknown"


def main():
    p = argparse.ArgumentParser(description="Enrich IOCs with VirusTotal and AbuseIPDB")
    p.add_argument("input", help="file with one IOC per line")
    p.add_argument("-o", "--output", default="enriched_iocs.csv")
    p.add_argument("--offline", action="store_true", help="classify only, no API calls")
    p.add_argument("--delay", type=float, default=16.0,
                   help="seconds between VT calls (free tier is limited to 4 per minute)")
    a = p.parse_args()

    vt_key = os.getenv("VT_API_KEY")
    ab_key = os.getenv("ABUSEIPDB_API_KEY")
    online = not a.offline
    if online and requests is None:
        sys.exit("Install requests: pip install -r requirements.txt")
    if online and not (vt_key or ab_key):
        sys.exit("Set VT_API_KEY and/or ABUSEIPDB_API_KEY, or use --offline")

    with open(a.input) as f:
        iocs = [defang(l) for l in f if l.strip() and not l.startswith("#")]
    seen, rows = set(), []
    for ioc in iocs:
        if ioc in seen:
            continue
        seen.add(ioc)
        row = {"ioc": ioc, "type": classify(ioc)}
        if online:
            if vt_key and row["type"] != "unknown":
                row.update(vt_lookup(ioc, row["type"], vt_key))
                time.sleep(a.delay)
            if ab_key and row["type"] == "ip":
                row.update(abuse_lookup(ioc, ab_key))
        row["verdict"] = verdict(row)
        rows.append(row)
        print(f"{row['type']:8} {ioc:50} {row['verdict']}")

    fields = ["ioc", "type", "verdict", "vt_status", "vt_malicious", "vt_suspicious",
              "vt_harmless", "abuse_status", "abuse_score", "abuse_country", "abuse_isp"]
    with open(a.output, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)

    md = a.output.rsplit(".", 1)[0] + "_summary.md"
    with open(md, "w") as f:
        f.write(f"# IOC Enrichment Summary\n\nGenerated: {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC\n\n")
        f.write("| IOC | Type | Verdict |\n|---|---|---|\n")
        for r in rows:
            f.write(f"| `{r['ioc']}` | {r['type']} | {r['verdict']} |\n")
    print(f"\nWrote {a.output} and {md}")


if __name__ == "__main__":
    main()
