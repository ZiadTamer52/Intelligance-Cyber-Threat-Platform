"""
ai/attack.py
MITRE ATT&CK technique allowlist. The model may only return IDs in this list;
anything else is dropped, so invented technique IDs never reach an analyst.
"""
import json
import os

_PATH = os.path.join(os.path.dirname(__file__), "data", "attack_techniques.json")
_CACHE = None


def _load() -> dict:
    global _CACHE
    if _CACHE is None:
        with open(_PATH, encoding="utf-8") as f:
            data = json.load(f)
        _CACHE = {t["id"]: t["name"] for t in data["techniques"]}
    return _CACHE


def prompt_list() -> list:
    return [{"id": i, "name": n} for i, n in _load().items()]


def filter_ids(ids) -> list:
    valid = _load()
    out = []
    if not isinstance(ids, list):
        return out
    for raw in ids:
        if not isinstance(raw, str):
            continue
        tid = raw.strip().upper()
        if tid in valid and tid not in out:
            out.append(tid)
    return out
