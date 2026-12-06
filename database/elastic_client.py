"""
database/elastic_client.py
This file now points to the SQLite backend.
No Elasticsearch or Docker needed — everything runs with built-in Python.
"""
from database.sqlite_client import (
    ensure_indices,
    store_threat,
    bulk_store_threats,
    get_all_threats,
    get_threat_stats,
    search_ioc,
    get_threat_count,
    clear_old_threats,
)

__all__ = [
    "ensure_indices", "store_threat", "bulk_store_threats",
    "get_all_threats", "get_threat_stats", "search_ioc",
    "get_threat_count", "clear_old_threats",
]
