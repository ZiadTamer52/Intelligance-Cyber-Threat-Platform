"""
collectors/ip_collector.py
Collects malicious IP addresses from multiple public threat feeds
"""

import requests
import csv
import io
from datetime import datetime

HEADERS = {"User-Agent": "CTI-Dashboard/1.0 (Academic Research)"}

def collect_feodo_tracker():
    """Feodo Tracker - Botnet C2 IP addresses"""
    threats = []
    try:
        url = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
        data = requests.get(url, headers=HEADERS, timeout=15).json()
        for entry in data:
            threats.append({
                "ip":          entry.get("ip_address", ""),
                "threat_type": "botnet",
                "source":      "Feodo Tracker",
                "country":     entry.get("country", "Unknown"),
                "country_code":entry.get("country", "XX"),
                "severity":    "high",
                "confidence":  90,
                "tags":        ["botnet", "c2", entry.get("malware", "unknown").lower()],
                "description": f"Botnet C2 server - {entry.get('malware', 'Unknown malware')}",
                "first_seen":  entry.get("first_seen", datetime.utcnow().isoformat()),
                "last_seen":   entry.get("last_online", datetime.utcnow().isoformat()),
            })
        print(f"[Feodo Tracker] Collected {len(threats)} botnet IPs")
    except Exception as e:
        print(f"[Feodo Tracker] Error: {e}")
    return threats

def collect_urlhaus_ips():
    """URLhaus - Malware distribution IPs"""
    threats = []
    try:
        url = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/200/"
        resp = requests.post(url, headers=HEADERS, timeout=20)
        data = resp.json()
        if data.get("query_status") == "ok":
            seen_ips = set()
            for entry in data.get("urls", []):
                ip = entry.get("host", "")
                # Only IPs, not domains
                if ip and "." in ip and not any(c.isalpha() for c in ip) and ip not in seen_ips:
                    seen_ips.add(ip)
                    threats.append({
                        "ip":          ip,
                        "url":         entry.get("url", ""),
                        "threat_type": "malware",
                        "source":      "URLhaus",
                        "severity":    "high" if entry.get("threat") == "malware_download" else "medium",
                        "confidence":  85,
                        "tags":        ["malware", "urlhaus", entry.get("threat", "unknown")],
                        "description": f"Malware distribution - {entry.get('threat', 'unknown')}",
                        "timestamp":   entry.get("date_added", datetime.utcnow().isoformat()),
                    })
        print(f"[URLhaus] Collected {len(threats)} malware IPs")
    except Exception as e:
        print(f"[URLhaus] Error: {e}")
    return threats

def collect_blocklist_de():
    """Blocklist.de - Brute force & scanner IPs"""
    threats = []
    try:
        url = "https://lists.blocklist.de/lists/all.txt"
        resp = requests.get(url, headers=HEADERS, timeout=20)
        lines = resp.text.strip().split("\n")
        for line in lines[:300]:  # Limit to 300
            line = line.strip()
            if line and not line.startswith("#"):
                threats.append({
                    "ip":          line,
                    "threat_type": "scanner",
                    "source":      "Blocklist.de",
                    "severity":    "medium",
                    "confidence":  75,
                    "tags":        ["scanner", "brute-force"],
                    "description": "Reported for brute force or scanning activity",
                })
        print(f"[Blocklist.de] Collected {len(threats)} scanner IPs")
    except Exception as e:
        print(f"[Blocklist.de] Error: {e}")
    return threats

def collect_cinsscore():
    """CINS Score - Known bad IPs"""
    threats = []
    try:
        url = "http://cinsscore.com/list/ci-badguys.txt"
        resp = requests.get(url, headers=HEADERS, timeout=20)
        lines = resp.text.strip().split("\n")
        for line in lines[:200]:
            line = line.strip()
            if line and not line.startswith("#"):
                threats.append({
                    "ip":          line,
                    "threat_type": "malicious",
                    "source":      "CINS Score",
                    "severity":    "high",
                    "confidence":  80,
                    "tags":        ["known-bad", "cins"],
                    "description": "Known bad actor from CINS Score list",
                })
        print(f"[CINS Score] Collected {len(threats)} malicious IPs")
    except Exception as e:
        print(f"[CINS Score] Error: {e}")
    return threats

def collect_all_ips():
    """Run all IP collectors and return combined results."""
    all_threats = []
    all_threats += collect_feodo_tracker()
    all_threats += collect_urlhaus_ips()
    all_threats += collect_blocklist_de()
    all_threats += collect_cinsscore()
    print(f"[IP Collector] Total collected: {len(all_threats)}")
    return all_threats

if __name__ == "__main__":
    threats = collect_all_ips()
    for t in threats[:3]:
        print(t)
