"""
collectors/sandbox_hybrid_analysis.py
On-demand sandbox lookups via Hybrid Analysis (Falcon Sandbox) public API.

Docs: https://www.hybrid-analysis.com/docs/api/v2

This module is intentionally "on-demand" rather than a scheduled collector:
analysts submit a single hash/URL from the IOC Search page and get back a
sandbox verdict, instead of it running on the hourly collection cycle.

Requires HYBRID_ANALYSIS_API_KEY to be set in the environment / .env file.
Get a free key at https://www.hybrid-analysis.com/apikeys/info
"""

import os
import re
import time
import requests

# Hybrid Analysis retired the non-www host redirect quirks and, as of 2025,
# deprecated POST /search/hash. The current supported way to look up an
# existing report by hash is GET /overview/{sha256} (SHA256 only).
BASE_URL = "https://hybrid-analysis.com/api/v2"
API_KEY = os.getenv("HYBRID_ANALYSIS_API_KEY", "")

HEADERS = {
    "api-key": API_KEY,
    "user-agent": "Falcon Sandbox",  # required by Hybrid Analysis API
    "accept": "application/json",
}

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def is_configured():
    """Whether an API key has been set."""
    return bool(API_KEY)


def _verdict_from_score(threat_score, verdict_field):
    """Normalize Hybrid Analysis' verdict fields into our simple verdict scheme."""
    if verdict_field:
        v = verdict_field.lower()
        if v in ("malicious", "suspicious", "no verdict", "whitelisted"):
            return v
    if isinstance(threat_score, (int, float)):
        if threat_score >= 70:
            return "malicious"
        if threat_score >= 40:
            return "suspicious"
    return "no verdict"


def search_hash(file_hash):
    """
    Look up an existing sandbox report by SHA256 hash via the Analysis
    Overview endpoint (GET /overview/{sha256}).

    Note: Hybrid Analysis deprecated the old POST /search/hash endpoint
    (which used to accept MD5/SHA1/SHA256) in 2025. The current public
    API only supports direct lookups by full SHA256.

    Returns a dict: {"status": "ok"/"not_found"/"error", "reports": [...], "message": ...}
    """
    if not is_configured():
        return {"status": "error", "message": "HYBRID_ANALYSIS_API_KEY is not set"}

    file_hash = (file_hash or "").strip()
    if not _SHA256_RE.match(file_hash):
        return {
            "status": "error",
            "message": (
                "Hybrid Analysis' public API only supports hash lookups by full SHA256 now "
                "(their MD5/SHA1 search endpoint was retired). Paste a 64-character SHA256 hash."
            ),
        }

    try:
        resp = requests.get(f"{BASE_URL}/overview/{file_hash}", headers=HEADERS, timeout=20)
        if resp.status_code == 404:
            return {"status": "not_found", "reports": []}
        if resp.status_code == 403:
            return {"status": "error", "message": "Invalid or missing Hybrid Analysis API key"}
        resp.raise_for_status()
        r = resp.json()

        if not r or not r.get("sha256"):
            return {"status": "not_found", "reports": []}

        threat_score = r.get("threat_score")
        reports = [{
            "job_id":        r.get("job_id"),
            "sha256":        r.get("sha256"),
            "verdict":       _verdict_from_score(threat_score, r.get("verdict")),
            "threat_score":  threat_score,
            "av_detect":     r.get("av_detect"),
            "vx_family":     r.get("vx_family"),
            "environment":   r.get("environment_description"),
            "submit_name":   r.get("submit_name"),
            "analysis_start_time": r.get("analysis_start_time"),
            "report_url":    f"https://www.hybrid-analysis.com/sample/{r.get('sha256')}",
        }]

        return {"status": "ok", "reports": reports}

    except requests.exceptions.RequestException as e:
        return {"status": "error", "message": str(e)}


def submit_url_for_scan(url):
    """
    Submit a URL to Hybrid Analysis' quick-scan sandbox for a fresh detonation.
    This starts an asynchronous job; poll `get_scan_result` with the returned
    job_id / sha256 until the state is no longer "IN_PROGRESS".

    Returns: {"status": "ok", "job_id": ..., "sha256": ...} or {"status": "error", ...}
    """
    if not is_configured():
        return {"status": "error", "message": "HYBRID_ANALYSIS_API_KEY is not set"}

    try:
        resp = requests.post(
            f"{BASE_URL}/quick-scan/url",
            headers=HEADERS,
            data={"url": url, "scan_type": "all"},
            timeout=20,
        )
        if resp.status_code == 403:
            return {"status": "error", "message": "Invalid or missing Hybrid Analysis API key"}
        resp.raise_for_status()
        result = resp.json()
        return {
            "status": "ok",
            "job_id": result.get("id"),
            "sha256": result.get("sha256"),
            "submission_type": "url",
        }
    except requests.exceptions.RequestException as e:
        return {"status": "error", "message": str(e)}


def get_scan_result(job_id):
    """
    Poll the state / result of a previously submitted quick-scan job.
    """
    if not is_configured():
        return {"status": "error", "message": "HYBRID_ANALYSIS_API_KEY is not set"}

    try:
        resp = requests.get(f"{BASE_URL}/quick-scan/{job_id}", headers=HEADERS, timeout=20)
        if resp.status_code == 403:
            return {"status": "error", "message": "Invalid or missing Hybrid Analysis API key"}
        resp.raise_for_status()
        result = resp.json()

        state = result.get("finished") and "FINISHED" or "IN_PROGRESS"
        scanners = result.get("scanners") or []
        positives = sum(1 for s in scanners if s.get("status") == "malicious")

        return {
            "status": "ok",
            "state": state,
            "job_id": job_id,
            "verdict": "malicious" if positives > 0 else ("no verdict" if state == "IN_PROGRESS" else "clean"),
            "positives": positives,
            "total_scanners": len(scanners),
            "report_url": f"https://www.hybrid-analysis.com/sample/{result.get('sha256', '')}"
                            if result.get("sha256") else None,
        }
    except requests.exceptions.RequestException as e:
        return {"status": "error", "message": str(e)}


if __name__ == "__main__":
    # Quick manual test: python -m collectors.sandbox_hybrid_analysis <hash>
    import sys
    if len(sys.argv) > 1:
        print(search_hash(sys.argv[1]))
    else:
        print("Usage: python -m collectors.sandbox_hybrid_analysis <md5|sha1|sha256>")
