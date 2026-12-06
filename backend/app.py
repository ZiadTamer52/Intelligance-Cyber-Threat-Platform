"""
backend/app.py
CTI Dashboard - Flask Backend
Main application entry point
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Load variables from a .env file (if present) into the environment.
# Must happen BEFORE importing modules that read os.getenv(...) at import
# time, e.g. collectors.sandbox_hybrid_analysis.
from dotenv import load_dotenv
load_dotenv(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env"))

from flask import Flask, render_template, jsonify, request
from flask_cors import CORS
from apscheduler.schedulers.background import BackgroundScheduler
from datetime import datetime
import threading

from database.elastic_client import (
    get_all_threats, get_threat_stats, search_ioc,
    get_threat_count, ensure_indices
)
from collectors.orchestrator import run_collection, get_collection_log
from collectors.news_collector import collect_all_news
from ai import service as ai_service, groq_client as ai_client
from ai.ratelimit import SlidingWindowLimiter
from collectors.sandbox_hybrid_analysis import (
    search_hash as ha_search_hash,
    submit_url_for_scan as ha_submit_url,
    get_scan_result as ha_get_scan_result,
    is_configured as ha_is_configured,
)

# ─── App Setup ────────────────────────────────────────────────────────────────
app = Flask(
    __name__,
    template_folder=os.path.join(os.path.dirname(__file__), '..', 'frontend', 'templates'),
    static_folder=os.path.join(os.path.dirname(__file__), '..', 'frontend', 'static')
)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "cti-dev-secret-2026")
# CORS is off unless you list trusted origins. The dashboard is same-origin, so it needs none.
_cors_origins = [o.strip() for o in os.getenv("CORS_ORIGINS", "").split(",") if o.strip()]
if _cors_origins:
    CORS(app, resources={r"/api/*": {"origins": _cors_origins}})

# ─── Cache ───────────────────────────────────────────────────────────────────
_news_cache = []
_news_cache_time = None
_collection_running = False

# ─── Scheduler ───────────────────────────────────────────────────────────────
scheduler = BackgroundScheduler()
scheduler.add_job(
    func=run_collection,
    trigger='interval',
    hours=1,
    id='auto_collect',
    name='Automated Threat Collection'
)
scheduler.start()

# ─── Pages ───────────────────────────────────────────────────────────────────

@app.route("/")
def dashboard():
    return render_template("dashboard.html")

@app.route("/threats")
def threats_page():
    return render_template("threats.html")

@app.route("/search")
def search_page():
    return render_template("search.html")

@app.route("/news")
def news_page():
    return render_template("news.html")

@app.route("/sandbox")
def sandbox_page():
    return render_template("sandbox.html")

# ─── API: Stats ──────────────────────────────────────────────────────────────

@app.route("/api/stats")
def api_stats():
    try:
        stats = get_threat_stats()
        return jsonify({"status": "ok", "data": stats})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route("/api/threats")
def api_threats():
    try:
        threat_type = request.args.get("type")
        country     = request.args.get("country")
        source      = request.args.get("source")
        query       = request.args.get("q")
        size        = int(request.args.get("size", 200))

        threats = get_all_threats(
            size=size,
            threat_type=threat_type,
            country=country,
            source=source,
            search=query
        )
        return jsonify({"status": "ok", "data": threats, "count": len(threats)})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

# ─── API: IOC Search ─────────────────────────────────────────────────────────

@app.route("/api/search")
def api_search():
    query = request.args.get("q", "").strip()
    if not query:
        return jsonify({"status": "error", "message": "No query provided"}), 400
    try:
        results = search_ioc(query)
        verdict = "malicious" if results else "clean"
        return jsonify({
            "status":  "ok",
            "query":   query,
            "verdict": verdict,
            "count":   len(results),
            "results": results
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

# ─── API: News ───────────────────────────────────────────────────────────────

@app.route("/api/news")
def api_news():
    global _news_cache, _news_cache_time
    try:
        # Cache news for 30 minutes
        now = datetime.utcnow()
        if (not _news_cache or not _news_cache_time or
                (now - _news_cache_time).seconds > 1800):
            _news_cache = collect_all_news(limit_per_feed=8)
            _news_cache_time = now

        return jsonify({"status": "ok", "data": _news_cache, "count": len(_news_cache)})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

# ─── API: Collect ─────────────────────────────────────────────────────────────

@app.route("/api/collect", methods=["POST"])
def api_collect():
    global _collection_running
    if _collection_running:
        return jsonify({"status": "busy", "message": "Collection already running"}), 409

    sources = request.json.get("sources") if request.json else None

    def run():
        global _collection_running
        _collection_running = True
        try:
            run_collection(sources)
        finally:
            _collection_running = False

    thread = threading.Thread(target=run, daemon=True)
    thread.start()

    return jsonify({"status": "ok", "message": "Collection started in background"})

@app.route("/api/collect/status")
def api_collect_status():
    log = get_collection_log()
    return jsonify({
        "status":   "ok",
        "running":  _collection_running,
        "log":      log,
        "total_db": get_threat_count()
    })

# ─── API: Sandbox (Hybrid Analysis) ───────────────────────────────────────────

@app.route("/api/sandbox/status")
def api_sandbox_status():
    return jsonify({"status": "ok", "configured": ha_is_configured()})

@app.route("/api/sandbox/hash")
def api_sandbox_hash():
    """Look up an existing sandbox report for a file hash (MD5/SHA1/SHA256)."""
    file_hash = request.args.get("hash", "").strip()
    if not file_hash:
        return jsonify({"status": "error", "message": "No hash provided"}), 400
    result = ha_search_hash(file_hash)
    return jsonify(result)

@app.route("/api/sandbox/submit", methods=["POST"])
def api_sandbox_submit():
    """Submit a URL for a fresh sandbox detonation (async quick-scan job)."""
    url = (request.json or {}).get("url", "").strip()
    if not url:
        return jsonify({"status": "error", "message": "No URL provided"}), 400
    result = ha_submit_url(url)
    return jsonify(result)

@app.route("/api/sandbox/result/<job_id>")
def api_sandbox_result(job_id):
    """Poll the state/result of a previously submitted quick-scan job."""
    result = ha_get_scan_result(job_id)
    return jsonify(result)

# ─── API: AI Analyst (Groq) ──────────────────────────────────────────────────
# The model explains records the database already holds. It never sets a verdict.

_ai_limiter = SlidingWindowLimiter(max_calls=10, window_seconds=60)

def _ai_call(fn, *args):
    if not ai_client.is_enabled():
        return jsonify({"status": "disabled",
                        "message": "AI is off. Set GROQ_API_KEY in .env to enable it."}), 503
    if not _ai_limiter.allow(request.remote_addr or "unknown"):
        return jsonify({"status": "error", "message": "Too many AI requests. Wait a minute and retry."}), 429
    try:
        return jsonify({"status": "ok", "data": fn(*args)})
    except ai_client.AIError as e:
        return jsonify({"status": "error", "message": str(e)}), 502
    except Exception:
        app.logger.exception("AI request failed")
        return jsonify({"status": "error", "message": "Internal error"}), 500

@app.route("/api/ai/status")
def api_ai_status():
    return jsonify({"status": "ok", "enabled": ai_client.is_enabled(), "model": ai_client.model_name()})

@app.route("/api/ai/explain", methods=["POST"])
def api_ai_explain():
    ioc = str((request.get_json(silent=True) or {}).get("ioc", "")).strip()[:200]
    if not ioc:
        return jsonify({"status": "error", "message": "No indicator provided"}), 400
    return _ai_call(ai_service.explain_indicator, ioc)

@app.route("/api/ai/report", methods=["POST"])
def api_ai_report():
    try:
        hours = min(max(int((request.get_json(silent=True) or {}).get("hours", 24)), 1), 168)
    except (TypeError, ValueError):
        return jsonify({"status": "error", "message": "hours must be a number"}), 400
    return _ai_call(ai_service.report, hours)

@app.route("/api/ai/ask", methods=["POST"])
def api_ai_ask():
    question = str((request.get_json(silent=True) or {}).get("question", "")).strip()[:300]
    if len(question) < 3:
        return jsonify({"status": "error", "message": "Question is too short"}), 400
    return _ai_call(ai_service.ask, question)

# ─── API: File scan (static, never executes the file) ─────────────────────────

from scanner import file_scan as scanner_file
app.config["MAX_CONTENT_LENGTH"] = 2 * scanner_file.MAX_BYTES + 1024 * 1024  # up to two files per scan
_scan_limiter = SlidingWindowLimiter(max_calls=20, window_seconds=60)

def _file_ai(result):
    """AI explanation of the scan evidence. The scanner's verdict is never changed here."""
    if not ai_client.is_enabled():
        return {"status": "disabled", "message": "AI is off. Add GROQ_API_KEY to .env to get an AI explanation of this file."}
    if not _ai_limiter.allow(request.remote_addr or "unknown"):
        return {"status": "error", "message": "AI rate limit reached. Wait a minute and scan again."}
    try:
        return {"status": "ok", **ai_service.explain_file(result)}
    except ai_client.AIError as e:
        return {"status": "error", "message": str(e)}
    except Exception:
        app.logger.exception("File AI analysis failed")
        return {"status": "error", "message": "AI analysis failed unexpectedly"}

@app.route("/api/scan/file", methods=["POST"])
def api_scan_file():
    if not _scan_limiter.allow(request.remote_addr or "unknown"):
        return jsonify({"status": "error", "message": "Too many scans. Wait a minute and retry."}), 429
    uploads = [f for f in request.files.getlist("file") if f and f.filename][:2]
    if not uploads:
        return jsonify({"status": "error", "message": "No file uploaded"}), 400
    files = [(f.filename, f.read(scanner_file.MAX_BYTES + 1)) for f in uploads]
    try:
        result = scanner_file.scan(*files[0])
        if len(files) > 1:
            scanner_file.pair_shortcut(result, *files[1])
        result["ai_analysis"] = _file_ai(result)
        return jsonify({"status": "ok", "data": result})
    except ValueError as e:
        return jsonify({"status": "error", "message": str(e)}), 400
    except Exception:
        app.logger.exception("File scan failed")
        return jsonify({"status": "error", "message": "Internal error while scanning"}), 500

# ─── API: Health ─────────────────────────────────────────────────────────────

@app.route("/api/health")
def api_health():
    try:
        count = get_threat_count()
        return jsonify({
            "status":   "ok",
            "threats":  count,
            "time":     datetime.utcnow().isoformat(),
            "version":  "1.0.0"
        })
    except Exception as e:
        return jsonify({"status": "degraded", "error": str(e)}), 503

# ─── Startup ─────────────────────────────────────────────────────────────────

def startup():
    print("[App] Initializing database indices...")
    try:
        ensure_indices()
        print("[App] Database ready.")
        count = get_threat_count()
        if count == 0:
            print("[App] Database empty — running initial collection...")
            thread = threading.Thread(target=run_collection, daemon=True)
            thread.start()
        else:
            print(f"[App] {count} threats already in database.")
    except Exception as e:
        print(f"[App] Startup warning: {e}")

if __name__ == "__main__":
    startup()
    port = int(os.getenv("FLASK_PORT", 5000))
    debug = os.getenv("FLASK_DEBUG", "True").lower() == "true"
    print(f"[App] Starting CTI Dashboard on http://localhost:{port}")
    app.run(host=os.getenv("FLASK_HOST", "127.0.0.1"), port=port, debug=debug, use_reloader=False)
