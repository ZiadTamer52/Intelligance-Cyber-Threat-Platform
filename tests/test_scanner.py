"""
tests/test_scanner.py
Offline tests for the file scanner and the AI connection helper.
Run:  python -m unittest discover -s tests -v
"""
import os
import sys
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner import file_scan  # noqa: E402


class IdentifyTests(unittest.TestCase):
    def test_pe_header(self):
        self.assertIn("Windows executable", file_scan.identify(b"MZ\x90\x00" + b"\x00" * 60))

    def test_pdf_and_plain_text(self):
        self.assertEqual(file_scan.identify(b"%PDF-1.7 ..."), "PDF document")
        self.assertEqual(file_scan.identify(b"hello world, plain text"), "Plain text")


class ScanTests(unittest.TestCase):
    def test_disguised_executable_is_flagged(self):
        fake_pe = b"MZ" + b"\x00" * 200
        with mock.patch.object(file_scan, "lookup_local", return_value=[]), \
             mock.patch.object(file_scan, "lookup_ha", return_value={"status": "not_configured"}):
            out = file_scan.scan("invoice.pdf", fake_pe)
        self.assertTrue(any("disguised" in w.lower() for w in out["warnings"]))
        self.assertEqual(out["verdict"], "no_match")
        self.assertIn("does NOT mean", out["verdict_label"])

    def test_empty_and_oversized_are_rejected(self):
        with self.assertRaises(ValueError):
            file_scan.scan("a.txt", b"")
        with self.assertRaises(ValueError):
            file_scan.scan("a.txt", b"x" * (file_scan.MAX_BYTES + 1))

    def test_hash_hit_is_known_malicious(self):
        rec = {"id": 1, "matched_on": "x", "matched_type": "hash"}
        with mock.patch.object(file_scan, "lookup_local", return_value=[rec]), \
             mock.patch.object(file_scan, "lookup_ha", return_value={"status": "not_configured"}):
            out = file_scan.scan("a.bin", b"some bytes here")
        self.assertEqual(out["verdict"], "known_malicious")

    def test_path_in_filename_is_stripped(self):
        with mock.patch.object(file_scan, "lookup_local", return_value=[]), \
             mock.patch.object(file_scan, "lookup_ha", return_value={"status": "not_configured"}):
            out = file_scan.scan("..\\..\\evil\\report.txt", b"plain text content")
        self.assertEqual(out["filename"], "report.txt")


class ExtractionTests(unittest.TestCase):
    def test_private_ips_and_file_extensions_are_ignored(self):
        text = "connect 185.220.101.12 and 10.0.0.5 then load kernel32.dll from evil-cdn.example and http://evil-cdn.example/p.exe"
        iocs = file_scan.extract_iocs(text)
        self.assertEqual(iocs["ips"], ["185.220.101.12"])
        self.assertIn("evil-cdn.example", iocs["domains"])
        self.assertNotIn("kernel32.dll", iocs["domains"])
        self.assertEqual(iocs["urls"], ["http://evil-cdn.example/p.exe"])

    def test_string_extraction_finds_readable_runs(self):
        data = b"\x00\x01binary-junk\x02" + b"http://bad.example/x" + b"\xff\xfe"
        text = " ".join(m.decode() for m in file_scan.STRING_RE.findall(data))
        self.assertIn("http://bad.example/x", text)


class AIConnectionMessageTests(unittest.TestCase):
    def test_missing_package_message(self):
        from ai import groq_client
        msg = groq_client._explain_failure(ImportError("No module named groq"))
        self.assertIn("pip install -r requirements.txt", msg)

    def test_bad_key_message_never_contains_key(self):
        from ai import groq_client
        msg = groq_client._explain_failure(Exception("Error code: 401 - Invalid API Key"))
        self.assertIn("GROQ_API_KEY", msg)
        self.assertNotIn("gsk_", msg)


class ScanRouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.modules.setdefault("feedparser", types.ModuleType("feedparser"))  # sandbox stub only
        from backend import app as appmod
        cls.client = appmod.app.test_client()

    def test_upload_returns_scan(self):
        import io
        with mock.patch.object(file_scan, "lookup_local", return_value=[]), \
             mock.patch.object(file_scan, "lookup_ha", return_value={"status": "not_configured"}):
            r = self.client.post("/api/scan/file", data={"file": (io.BytesIO(b"hello"), "hello.txt")},
                                 content_type="multipart/form-data")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["data"]["file_type"], "Plain text")

    def test_missing_file_is_400(self):
        r = self.client.post("/api/scan/file", data={}, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 400)


if __name__ == "__main__":
    unittest.main()
