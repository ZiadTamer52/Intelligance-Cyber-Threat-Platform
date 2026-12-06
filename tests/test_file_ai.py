"""
tests/test_file_ai.py
Offline tests for behaviour rules and the AI file analysis. The Groq call is mocked.
"""
import io
import os
import sys
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from ai import attack, cache, groq_client, service  # noqa: E402
from scanner import file_scan  # noqa: E402


def _scan_stub(**overrides):
    base = {
        "filename": "x.exe", "size_bytes": 1000, "hashes": {"sha256": "ab" * 32, "sha1": "cd" * 20, "md5": "ef" * 16},
        "file_type": "Windows executable (PE)", "entropy": 6.1, "warnings": [],
        "indicators_found": {"ips": 1, "domains": 0, "urls": 0},
        "indicator_samples": {"ips": ["185.220.101.12"], "domains": [], "urls": []},
        "local_matches": [{"id": 1, "matched_on": "185.220.101.12", "matched_type": "ip",
                           "threat_type": "c2", "source": "feodo", "severity": "high"}],
        "hybrid_analysis": {"status": "not_configured"},
        "behaviour_indicators": [{"term": "VirtualAllocEx", "meaning": "injection", "count": 2, "attack": ["T1055"]}],
        "verdict": "bad_indicators", "verdict_label": "Contains indicators",
    }
    base.update(overrides)
    return base


class BehaviourRuleTests(unittest.TestCase):
    def test_rules_match_case_insensitively_and_count(self):
        text = "VIRTUALALLOCEX ... createremotethread ... CreateRemoteThread"
        hits = {h["term"]: h for h in file_scan.behaviour_hits(text)}
        self.assertEqual(hits["CreateRemoteThread"]["count"], 2)
        self.assertIn("VirtualAllocEx", hits)

    def test_every_rule_maps_to_an_allowlisted_technique(self):
        for item in file_scan._knowledge_base():
            self.assertEqual(attack.filter_ids(item["attack"]), [t.upper() for t in item["attack"]],
                             f"rule {item['term']} uses a technique not in the allowlist")


class ExplainFileTests(unittest.TestCase):
    def test_invented_technique_and_fake_evidence_are_removed(self):
        raw = {"summary": "Injects code into another process.", "likely_behaviours": ["Process injection"],
               "attack_techniques": ["T1055", "T7777"], "confidence": "certain",
               "limitations": "Static only.", "recommended_actions": ["Isolate host"],
               "cited_evidence": ["behaviour:VirtualAllocEx", "match:1.2.3.4", "match:185.220.101.12", "made_up"]}
        with mock.patch.object(groq_client, "chat_json", return_value=raw) as call, \
             mock.patch.object(cache, "get", return_value=None), mock.patch.object(cache, "put"):
            out = service.explain_file(_scan_stub())
        self.assertEqual(out["attack_techniques"], ["T1055"])
        self.assertEqual(out["confidence"], "low")
        self.assertEqual(out["cited_evidence"], ["behaviour:VirtualAllocEx", "match:185.220.101.12"])
        system, payload = call.call_args[0]
        self.assertIn("NOT run", system)
        self.assertIn("behaviour_indicators", payload["evidence"])

    def test_no_file_contents_are_sent_only_evidence(self):
        with mock.patch.object(groq_client, "chat_json", return_value={}) as call, \
             mock.patch.object(cache, "get", return_value=None), mock.patch.object(cache, "put"):
            service.explain_file(_scan_stub())
        payload_text = str(call.call_args[0][1])
        self.assertNotIn("strings", payload_text.lower().split("evidence")[0])


class ScanRouteAITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.modules.setdefault("feedparser", types.ModuleType("feedparser"))
        from backend import app as appmod
        cls.client = appmod.app.test_client()

    def test_scan_still_returns_verdict_when_ai_is_off(self):
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": ""}), \
             mock.patch.object(file_scan, "lookup_local", return_value=[]), \
             mock.patch.object(file_scan, "lookup_ha", return_value={"status": "not_configured"}):
            r = self.client.post("/api/scan/file", data={"file": (io.BytesIO(b"hello world text"), "a.txt")},
                                 content_type="multipart/form-data")
        data = r.get_json()["data"]
        self.assertEqual(data["verdict"], "no_match")
        self.assertEqual(data["ai_analysis"]["status"], "disabled")

    def test_scan_includes_ai_analysis_when_ai_answers(self):
        fake = {"summary": "Plain text file.", "likely_behaviours": [], "attack_techniques": [],
                "confidence": "high", "limitations": "", "recommended_actions": [], "cited_evidence": ["file_type"]}
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": "test"}), \
             mock.patch.object(groq_client, "chat_json", return_value=fake), \
             mock.patch.object(cache, "get", return_value=None), mock.patch.object(cache, "put"), \
             mock.patch.object(file_scan, "lookup_local", return_value=[]), \
             mock.patch.object(file_scan, "lookup_ha", return_value={"status": "not_configured"}):
            r = self.client.post("/api/scan/file", data={"file": (io.BytesIO(b"hello world text"), "a.txt")},
                                 content_type="multipart/form-data")
        ai = r.get_json()["data"]["ai_analysis"]
        self.assertEqual(ai["status"], "ok")
        self.assertEqual(ai["cited_evidence"], ["file_type"])


if __name__ == "__main__":
    unittest.main()
