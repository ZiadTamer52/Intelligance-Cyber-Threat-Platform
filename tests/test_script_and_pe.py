"""
tests/test_script_and_pe.py
Offline tests for script text and PE import evidence.
"""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from ai import cache, groq_client, service  # noqa: E402
from scanner import file_scan  # noqa: E402


class ScriptPreviewTests(unittest.TestCase):
    def test_batch_file_text_is_returned_with_obfuscation_hint(self):
        data = b"@echo off\r\npowershell -WindowStyle Hidden -EncodedCommand SQBFAFgA\r\n"
        out = file_scan.script_preview(data, "bat")
        self.assertIn("EncodedCommand", out["text"])
        self.assertIn("-encodedcommand", out["obfuscation_hints"])
        self.assertIn("-windowstyle hidden", out["obfuscation_hints"])

    def test_binary_content_is_not_previewed_as_script(self):
        self.assertIsNone(file_scan.script_preview(bytes(range(0, 256)) * 4, "bat"))

    def test_non_script_extension_is_skipped(self):
        self.assertIsNone(file_scan.script_preview(b"echo hi", "exe"))

    def test_very_long_lines_are_flagged(self):
        data = b"echo a\n" + b"x" * 600 + b"\n"
        out = file_scan.script_preview(data, "txt")
        self.assertEqual(out["very_long_line_numbers"], [2])


class PEImportTests(unittest.TestCase):
    def test_non_pe_returns_none(self):
        self.assertIsNone(file_scan.pe_imports(b"hello"))

    def test_corrupt_pe_reports_error_without_crashing(self):
        out = file_scan.pe_imports(b"MZ" + b"\x00" * 40)
        self.assertIn(out["status"], {"error", "ok"})

    def test_import_list_is_capped_in_ai_evidence(self):
        scan = {
            "filename": "a.exe", "size_bytes": 10, "hashes": {"sha256": "ab" * 32},
            "file_type": "Windows executable (PE)", "entropy": 5.0, "warnings": [],
            "indicators_found": {"ips": 0, "domains": 0, "urls": 0},
            "indicator_samples": {"ips": [], "domains": [], "urls": []},
            "local_matches": [], "hybrid_analysis": {"status": "not_configured"},
            "behaviour_indicators": [], "verdict": "no_match", "verdict_label": "x",
            "script_preview": None,
            "pe_imports": {"status": "ok", "function_count": 400,
                           "dlls": {f"d{i}.dll": [f"f{i}_{j}" for j in range(100)] for i in range(4)}},
        }
        with mock.patch.object(groq_client, "chat_json", return_value={}) as call, \
             mock.patch.object(cache, "get", return_value=None), mock.patch.object(cache, "put"):
            service.explain_file(scan)
        imports = call.call_args[0][1]["evidence"]["pe_imports"]["dlls"]
        self.assertLessEqual(sum(len(v) for v in imports.values()), 150)


if __name__ == "__main__":
    unittest.main()


class ContentTypeTests(unittest.TestCase):
    """The content decides the type. The file name must not."""

    def test_shutdown_script_is_batch_even_when_named_lnk(self):
        data = b"@echo off\r\nshutdown /s /f /t 0\r\n"
        self.assertEqual(file_scan.identify(data), "Windows batch script")
        self.assertEqual(file_scan.real_extension(data, file_scan.identify(data)), "bat")
        self.assertIsNotNone(file_scan.script_preview(data, "lnk"))

    def test_single_shutdown_command_is_batch(self):
        self.assertEqual(file_scan.script_kind("shutdown /s /f /t 0")[0], "bat")

    def test_lnk_header_is_identified_and_not_previewed(self):
        data = file_scan.LNK_MAGIC + b"\x00" * 60
        self.assertEqual(file_scan.identify(data), "Windows shortcut (LNK)")
        self.assertEqual(file_scan.real_extension(data, "Windows shortcut (LNK)"), "lnk")
        self.assertIsNone(file_scan.script_preview(data, "txt"))

    def test_ordinary_note_stays_plain_text(self):
        data = b"hello there\nthis is a note for later\n"
        self.assertEqual(file_scan.identify(data), "Plain text")
        self.assertEqual(file_scan.real_extension(data, "Plain text"), "txt")

    def test_powershell_script_is_detected(self):
        data = b"param($x)\n$name = 'a'\nWrite-Host $name\n"
        self.assertEqual(file_scan.script_kind(data.decode())[0], "ps1")

    def test_arabic_utf8_batch_is_still_detected(self):
        data = "@echo off\r\nrem \u0645\u0644\u0641\r\nshutdown /s /t 0\r\n".encode("utf-8")
        self.assertEqual(file_scan.real_extension(data, file_scan.identify(data)), "bat")
