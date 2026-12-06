"""
tests/test_lnk.py
Offline tests for the shortcut (.lnk) reader. The shortcut is built byte by byte in the MS-SHLLINK layout.
"""
import os
import struct
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner.lnk import CLSID, parse_shortcut  # noqa: E402


def build_lnk(local_path: str, arguments: str, workdir: str) -> bytes:
    flags = 0x02 | 0x10 | 0x20 | 0x80  # LinkInfo, WorkingDir, Arguments, Unicode
    header = struct.pack("<I", 0x4C) + CLSID + struct.pack("<I", flags)
    header += b"\x00" * (0x4C - len(header))
    volume_id = struct.pack("<IIII", 16, 3, 0, 0)  # 16 bytes, fixed drive
    base = local_path.encode("cp1252") + b"\x00"
    li_size = 0x1C + len(volume_id) + len(base)
    linkinfo = struct.pack("<IIIIIII", li_size, 0x1C, 1, 0x1C, 0x1C + len(volume_id), 0, 0) + volume_id + base
    def wide(text):
        raw = text.encode("utf-16-le")
        return struct.pack("<H", len(text)) + raw
    return header + linkinfo + wide(workdir) + wide(arguments)


class ShortcutTests(unittest.TestCase):
    def test_reads_target_arguments_and_script_it_runs(self):
        data = build_lnk(r"C:\Windows\System32\cmd.exe", r"/c C:\Users\Ali\Documents\Passwords.bat", r"C:\Users\Ali")
        s = parse_shortcut(data)
        self.assertIsNone(s["error"])
        self.assertEqual(s["target"], r"C:\Windows\System32\cmd.exe")
        self.assertEqual(s["arguments"], r"/c C:\Users\Ali\Documents\Passwords.bat")
        self.assertEqual(s["working_dir"], r"C:\Users\Ali")
        self.assertEqual(s["runs"], [r"C:\Windows\System32\cmd.exe", r"C:\Users\Ali\Documents\Passwords.bat"])

    def test_non_shortcut_returns_none(self):
        self.assertIsNone(parse_shortcut(b"@echo off\r\nshutdown /s /t 0\r\n"))

    def test_truncated_shortcut_reports_error_without_crashing(self):
        data = build_lnk(r"C:\x\cmd.exe", "/c a.bat", r"C:\x")
        s = parse_shortcut(data[:90])
        self.assertIsNotNone(s["error"])


if __name__ == "__main__":
    unittest.main()


class PairingAndCommandTests(unittest.TestCase):
    """Same case as the real test files: a shortcut to D:\\Passwords.bat plus that batch file."""

    def setUp(self):
        from scanner import file_scan
        self.fs = file_scan
        file_scan.lookup_local = lambda hashes, iocs: []  # no database needed

    def test_shortcut_is_paired_with_the_file_it_launches(self):
        lnk = build_lnk(r"D:\Passwords.bat", "", "D:\\")
        result = self.fs.scan("Passwords.txt.lnk", lnk)
        self.fs.pair_shortcut(result, "Passwords.bat", b"@echo off\r\nshutdown /s /f /t 0")
        tf = result["shortcut"]["target_file"]
        self.assertEqual(tf["name"], "Passwords.bat")
        self.assertIn("shutdown /s /f /t 0", tf["script_text"]["text"])

    def test_unmatched_upload_is_not_paired(self):
        result = self.fs.scan("Passwords.txt.lnk", build_lnk(r"D:\Passwords.bat", "", "D:\\"))
        self.fs.pair_shortcut(result, "other.bat", b"@echo off\r\nshutdown /s\r\n")
        self.assertNotIn("target_file", result["shortcut"])

    def test_one_line_ping_in_a_txt_is_a_command_script(self):
        result = self.fs.scan("loveu.txt", b"ping 8.8.8.8\r\n")
        self.assertEqual(result["real_extension"], "bat")
        self.assertTrue(any("txt" in w for w in result["warnings"]))
        self.assertIn("8.8.8.8", result["indicator_samples"]["ips"])

    def test_prose_with_the_word_ping_is_not_a_script(self):
        result = self.fs.scan("note.txt", b"ping me when you are free\r\n")
        self.assertEqual(result["real_extension"], "txt")
