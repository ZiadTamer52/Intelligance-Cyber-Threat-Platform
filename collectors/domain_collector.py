"""
collectors/domain_collector.py
Collects malicious domains and phishing URLs from public threat feeds
"""

import requests
import csv
import io
from datetime import datetime

HEADERS = {"User-Agent": "CTI-Dashboard/1.0 (Academic Research)"}

def collect_phishtank():
    """PhishTank - Verified phishing URLs"""
    threats = []
    try:
        url = "http://data.phishtank.com/data/online-valid.csv"
        resp = requests.get(url, headers=HEADERS, timeout=30)
        reader = csv.DictReader(io.StringIO(resp.text))
        for i, row in enumerate(reader):
            if i >= 200:
                break
            phish_url = row.get("url", "")
            # Extract domain
            try:
                domain = phish_url.split("/")[2] if "//" in phish_url else phish_url
            except:
                domain = phish_url

            threats.append({
                "url":         phish_url,
                "domain":      domain,
                "threat_type": "phishing",
                "source":      "PhishTank",
                "severity":    "high",
                "confidence":  95,
                "tags":        ["phishing", "verified"],
                "description": f"Verified phishing URL - target: {row.get('target', 'unknown')}",
                "timestamp":   row.get("submission_time", datetime.utcnow().isoformat()),
            })
        print(f"[PhishTank] Collected {len(threats)} phishing URLs")
    except Exception as e:
        print(f"[PhishTank] Error: {e}")
    return threats

def collect_urlhaus_domains():
    """URLhaus - Malware hosting domains"""
    threats = []
    try:
        url = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/200/"
        resp = requests.post(url, headers=HEADERS, timeout=20)
        data = resp.json()
        if data.get("query_status") == "ok":
            seen = set()
            for entry in data.get("urls", []):
                host = entry.get("host", "")
                # Only domains (not IPs)
                if host and any(c.isalpha() for c in host) and host not in seen:
                    seen.add(host)
                    threats.append({
                        "domain":      host,
                        "url":         entry.get("url", ""),
                        "threat_type": "malware",
                        "source":      "URLhaus",
                        "severity":    "high",
                        "confidence":  85,
                        "tags":        ["malware", "hosting", entry.get("threat", "unknown")],
                        "description": f"Malware hosting domain - {entry.get('threat', 'unknown')}",
                        "timestamp":   entry.get("date_added", datetime.utcnow().isoformat()),
                    })
        print(f"[URLhaus Domains] Collected {len(threats)} domains")
    except Exception as e:
        print(f"[URLhaus Domains] Error: {e}")
    return threats

def collect_openphish():
    """OpenPhish - Phishing URLs feed"""
    threats = []
    try:
        url = "https://openphish.com/feed.txt"
        resp = requests.get(url, headers=HEADERS, timeout=20)
        lines = resp.text.strip().split("\n")
        for line in lines[:150]:
            line = line.strip()
            if line.startswith("http"):
                try:
                    domain = line.split("/")[2]
                except:
                    domain = line
                threats.append({
                    "url":         line,
                    "domain":      domain,
                    "threat_type": "phishing",
                    "source":      "OpenPhish",
                    "severity":    "high",
                    "confidence":  80,
                    "tags":        ["phishing", "openphish"],
                    "description": "Active phishing URL from OpenPhish feed",
                })
        print(f"[OpenPhish] Collected {len(threats)} phishing URLs")
    except Exception as e:
        print(f"[OpenPhish] Error: {e}")
    return threats

def collect_all_domains():
    """Run all domain collectors."""
    all_threats = []
    all_threats += collect_phishtank()
    all_threats += collect_urlhaus_domains()
    all_threats += collect_openphish()
    print(f"[Domain Collector] Total: {len(all_threats)}")
    return all_threats

if __name__ == "__main__":
    threats = collect_all_domains()
    for t in threats[:3]:
        print(t)
