"""
database/sqlite_client.py
SQLite database client for CTI Dashboard — No Docker, no Elasticsearch needed.
Uses Python's built-in sqlite3 module. Zero extra installation required.
"""

import sqlite3
import json
import os
from datetime import datetime, timedelta
from collections import defaultdict

# Database file path — stored in the project root
DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "cti_threats.db")

def get_conn():
    """Get a SQLite connection with row factory for dict-like access."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def ensure_indices():
    """Create the threats table if it doesn't exist."""
    conn = get_conn()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS threats (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            ip            TEXT,
            domain        TEXT,
            url           TEXT,
            hash          TEXT,
            threat_type   TEXT,
            source        TEXT,
            country       TEXT,
            country_code  TEXT,
            asn           TEXT,
            severity      TEXT DEFAULT 'medium',
            confidence    INTEGER DEFAULT 75,
            tags          TEXT,
            description   TEXT,
            timestamp     TEXT,
            first_seen    TEXT,
            last_seen     TEXT
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_threat_type ON threats(threat_type)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_source      ON threats(source)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_country     ON threats(country)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_timestamp   ON threats(timestamp)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_ip          ON threats(ip)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_domain      ON threats(domain)")
    conn.commit()
    conn.close()
    print(f"[DB] SQLite database ready: {DB_PATH}")

def _row_to_dict(row):
    d = dict(row)
    # Parse JSON tags back to list
    if d.get("tags") and isinstance(d["tags"], str):
        try:
            d["tags"] = json.loads(d["tags"])
        except:
            d["tags"] = []
    return d

def store_threat(threat: dict):
    """Store a single threat record."""
    bulk_store_threats([threat])

def bulk_store_threats(threats: list):
    """Bulk insert threats — fast batch operation."""
    if not threats:
        return 0
    conn = get_conn()
    now  = datetime.utcnow().isoformat()
    rows = []
    for t in threats:
        tags = t.get("tags", [])
        rows.append((
            t.get("ip"),
            t.get("domain"),
            t.get("url"),
            t.get("hash"),
            t.get("threat_type", "unknown"),
            t.get("source", "unknown"),
            t.get("country", "Unknown"),
            t.get("country_code", "XX"),
            t.get("asn"),
            t.get("severity", "medium"),
            int(t.get("confidence", 75)),
            json.dumps(tags) if isinstance(tags, list) else tags,
            t.get("description", ""),
            t.get("timestamp", now),
            t.get("first_seen", now),
            t.get("last_seen", now),
        ))
    conn.executemany("""
        INSERT INTO threats
            (ip, domain, url, hash, threat_type, source, country, country_code,
             asn, severity, confidence, tags, description, timestamp, first_seen, last_seen)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    """, rows)
    conn.commit()
    count = conn.total_changes
    conn.close()
    return count

def get_all_threats(size=500, threat_type=None, country=None, source=None, search=None):
    """Retrieve threats with optional filters."""
    conn   = get_conn()
    wheres = []
    params = []

    if threat_type:
        wheres.append("threat_type = ?")
        params.append(threat_type)
    if country:
        wheres.append("country = ?")
        params.append(country)
    if source:
        wheres.append("source = ?")
        params.append(source)
    if search:
        wheres.append("(ip LIKE ? OR domain LIKE ? OR url LIKE ? OR hash LIKE ? OR description LIKE ?)")
        q = f"%{search}%"
        params += [q, q, q, q, q]

    where_clause = ("WHERE " + " AND ".join(wheres)) if wheres else ""
    params.append(size)

    rows = conn.execute(
        f"SELECT * FROM threats {where_clause} ORDER BY timestamp DESC LIMIT ?",
        params
    ).fetchall()
    conn.close()
    return [_row_to_dict(r) for r in rows]

def get_threat_stats():
    """Aggregated stats for the dashboard — counts by type, country, source, timeline."""
    conn = get_conn()

    def agg(col):
        rows = conn.execute(
            f"SELECT {col}, COUNT(*) as cnt FROM threats "
            f"WHERE {col} IS NOT NULL AND {col} != '' "
            f"GROUP BY {col} ORDER BY cnt DESC LIMIT 20"
        ).fetchall()
        return [{"key": r[0], "count": r[1]} for r in rows]

    total      = conn.execute("SELECT COUNT(*) FROM threats").fetchone()[0]
    by_type    = agg("threat_type")
    by_country = agg("country")
    by_source  = agg("source")
    by_sev     = agg("severity")

    # Timeline — last 30 days
    cutoff  = (datetime.utcnow() - timedelta(days=30)).isoformat()
    tl_rows = conn.execute(
        "SELECT substr(timestamp, 1, 10) as day, COUNT(*) as cnt "
        "FROM threats WHERE timestamp >= ? GROUP BY day ORDER BY day ASC",
        (cutoff,)
    ).fetchall()
    conn.close()

    day_map  = {r[0]: r[1] for r in tl_rows}
    timeline = []
    for i in range(30):
        day = (datetime.utcnow() - timedelta(days=29 - i)).strftime("%Y-%m-%d")
        timeline.append({"date": day, "count": day_map.get(day, 0)})

    return {
        "total":       total,
        "by_type":     by_type,
        "by_country":  by_country,
        "by_source":   by_source,
        "by_severity": by_sev,
        "timeline":    timeline,
    }

def search_ioc(query: str):
    """Search for a specific IP, domain, URL, or hash."""
    conn   = get_conn()
    q      = f"%{query}%"
    rows   = conn.execute(
        "SELECT * FROM threats WHERE ip LIKE ? OR domain LIKE ? OR url LIKE ? OR hash LIKE ? "
        "ORDER BY timestamp DESC LIMIT 50",
        (q, q, q, q)
    ).fetchall()
    conn.close()
    return [_row_to_dict(r) for r in rows]

def get_threat_count():
    """Return total number of stored threats."""
    conn  = get_conn()
    count = conn.execute("SELECT COUNT(*) FROM threats").fetchone()[0]
    conn.close()
    return count

def clear_old_threats(days=30):
    """Remove threats older than N days to keep DB size manageable."""
    cutoff = (datetime.utcnow() - timedelta(days=days)).isoformat()
    conn   = get_conn()
    conn.execute("DELETE FROM threats WHERE timestamp < ?", (cutoff,))
    conn.commit()
    conn.close()
