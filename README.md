# IOC Enrichment Tool

Python command-line tool that takes a list of indicators of compromise and enriches them with VirusTotal and AbuseIPDB, producing a CSV and a Markdown summary an analyst can paste into a ticket.

## Problem
SOC analysts spend time pasting IPs, domains and hashes into threat intelligence sites one by one. This automates the repetitive lookup and gives a consistent verdict.

## Features
- Auto-detects IOC type: IP, domain, URL, MD5/SHA1/SHA256
- Accepts defanged input (`hxxp`, `[.]`)
- VirusTotal v3 lookups for all types, AbuseIPDB check for IPs
- Deduplication, rate-limit delay for free API tiers
- Verdict logic: malicious / suspicious / no detections / unknown
- `--offline` mode for classification without API keys
- CSV and Markdown outputs

## Setup
```bash
pip install -r requirements.txt
export VT_API_KEY="your_virustotal_key"
export ABUSEIPDB_API_KEY="your_abuseipdb_key"
```

## Usage
```bash
python enrich.py sample_iocs.txt                 # online enrichment
python enrich.py sample_iocs.txt --offline       # classify only
python enrich.py iocs.txt -o results.csv --delay 16
```

## Example output
```
ip       203.0.113.45     no detections
domain   example.com      no detections
unknown  not-an-ioc       unknown
```

## Verdict thresholds (editable in `verdict()`)
- Malicious: 5 or more VirusTotal engines, or AbuseIPDB score of 75 or more
- Suspicious: at least 1 engine, or AbuseIPDB score of 25 or more

## Security notes
- Never commit API keys. Use environment variables.
- Do not submit confidential or customer-specific indicators to public services without approval.

## Ideas to extend
Add URLScan and Shodan, output to Sentinel watchlist format, or push results to a ticketing API.

## Skills demonstrated
Python, threat intelligence, API integration, SOC automation.
