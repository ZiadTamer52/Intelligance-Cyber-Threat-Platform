"""
collectors/orchestrator.py
Master collector - runs all collectors and stores results in Elasticsearch
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors.ip_collector     import collect_all_ips
from collectors.domain_collector import collect_all_domains
from collectors.malware_collector import collect_all_malware
from database.elastic_client    import bulk_store_threats, ensure_indices, get_threat_count
from datetime import datetime

_collection_log = []

def run_collection(sources=None):
    """
    Run all (or selected) collectors and persist to Elasticsearch.
    sources: list of strings, e.g. ['ips', 'domains', 'malware']
             None = run everything
    Returns a summary dict.
    """
    global _collection_log
    ensure_indices()

    summary = {
        "started_at": datetime.utcnow().isoformat(),
        "results": {},
        "total_stored": 0,
        "errors": []
    }

    all_threats = []

    if sources is None or "ips" in sources:
        try:
            ips = collect_all_ips()
            all_threats += ips
            summary["results"]["ips"] = len(ips)
        except Exception as e:
            summary["errors"].append(f"IPs: {e}")

    if sources is None or "domains" in sources:
        try:
            domains = collect_all_domains()
            all_threats += domains
            summary["results"]["domains"] = len(domains)
        except Exception as e:
            summary["errors"].append(f"Domains: {e}")

    if sources is None or "malware" in sources:
        try:
            malware = collect_all_malware()
            all_threats += malware
            summary["results"]["malware"] = len(malware)
        except Exception as e:
            summary["errors"].append(f"Malware: {e}")

    if all_threats:
        stored = bulk_store_threats(all_threats)
        summary["total_stored"] = stored
    
    summary["finished_at"] = datetime.utcnow().isoformat()
    summary["total_in_db"]  = get_threat_count()

    log_entry = {
        "timestamp": summary["started_at"],
        "collected": len(all_threats),
        "stored":    summary["total_stored"],
        "sources":   list(summary["results"].keys()),
        "errors":    summary["errors"]
    }
    _collection_log.insert(0, log_entry)
    _collection_log = _collection_log[:20]  # Keep last 20 runs

    print(f"[Orchestrator] Done. Stored {summary['total_stored']} / {len(all_threats)} threats.")
    return summary

def get_collection_log():
    return _collection_log

if __name__ == "__main__":
    result = run_collection()
    print(result)
