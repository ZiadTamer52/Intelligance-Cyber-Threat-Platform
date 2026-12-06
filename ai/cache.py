"""
ai/cache.py
Caches AI answers in the existing SQLite database so repeat lookups cost no quota.
Cache failures never break a request: a miss just means a fresh call.
"""
import hashlib
import json
import time

from database.sqlite_client import get_conn

TTL_SECONDS = 6 * 3600


def key(*parts) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _conn():
    conn = get_conn()
    conn.execute(
        "CREATE TABLE IF NOT EXISTS ai_cache (key TEXT PRIMARY KEY, value TEXT NOT NULL, created_at REAL NOT NULL)"
    )
    return conn


def get(k: str):
    try:
        conn = _conn()
        row = conn.execute("SELECT value, created_at FROM ai_cache WHERE key = ?", (k,)).fetchone()
        conn.close()
        if row and time.time() - row["created_at"] < TTL_SECONDS:
            return json.loads(row["value"])
    except Exception:
        return None
    return None


def put(k: str, value) -> None:
    try:
        conn = _conn()
        conn.execute("INSERT OR REPLACE INTO ai_cache (key, value, created_at) VALUES (?, ?, ?)",
                     (k, json.dumps(value, default=str), time.time()))
        conn.commit()
        conn.close()
    except Exception:
        pass
