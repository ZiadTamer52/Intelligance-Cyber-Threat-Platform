#!/usr/bin/env python3
"""
run.py - CTI Dashboard Launcher
Just run:  python run.py
"""

import sys
import os

def check_python():
    if sys.version_info < (3, 8):
        print("[!] Python 3.8+ is required.")
        sys.exit(1)

def check_deps():
    missing = []
    for pkg in ["flask", "requests", "feedparser", "apscheduler"]:
        try:
            __import__(pkg.replace("-", "_"))
        except ImportError:
            missing.append(pkg)
    if missing:
        print("[!] Missing libraries:", ", ".join(missing))
        print("    Run:  pip install -r requirements.txt")
        sys.exit(1)

def main():
    print()
    print("=" * 56)
    print("  CTI Dashboard - Cyber Threat Intelligence Platform")
    print("=" * 56)
    print()

    check_python()
    check_deps()

    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

    from backend.app import app, startup

    print("[*] Initializing SQLite database...")
    startup()

    port = int(os.environ.get("FLASK_PORT", 5000))
    print(f"[*] Open your browser: http://localhost:{port}")
    print("[*] Press Ctrl+C to stop\n")

    # Local-only by default. Set FLASK_HOST=0.0.0.0 in .env to expose it on your network.
    app.run(host=os.environ.get("FLASK_HOST", "127.0.0.1"), port=port, debug=False, use_reloader=False)

if __name__ == "__main__":
    main()
