"""
ai/check.py
Step-by-step AI connection test. Run from the project folder:
    python -m ai.check
It never prints your API key, only whether it is set and its length.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from dotenv import load_dotenv  # noqa: E402

load_dotenv(os.path.join(ROOT, ".env"))

from ai import groq_client as gc  # noqa: E402


def step(ok: bool, msg: str) -> bool:
    print(("[ OK ] " if ok else "[FAIL] ") + msg)
    return ok


def main() -> int:
    step(True, f"Python running this check: {sys.executable}")
    key = os.getenv("GROQ_API_KEY", "").strip()
    if not step(bool(key), "GROQ_API_KEY is set in .env" if key else "GROQ_API_KEY is empty in .env. Add your key and save."):
        return 1
    step(True, f"Key length {len(key)} characters (value hidden)")
    step(os.getenv("AI_ENABLED", "true").lower() == "true", "AI_ENABLED is not set to false")
    step(True, f"Model: {gc.model_name()}")
    try:
        import groq  # noqa: F401
        step(True, f"groq package installed (version {getattr(groq, '__version__', 'unknown')})")
    except ImportError:
        step(False, "groq package is missing. Run: pip install -r requirements.txt")
        return 1
    try:
        gc._get_client().models.list()
        step(True, "Groq accepted the key and can be reached")
    except Exception as e:
        step(False, f"Groq key or network check failed: {type(e).__name__}: {str(e)[:200]}")
        return 1
    try:
        out = gc.chat_json("Reply with a JSON object that has the key ok set to true.", {"ping": 1})
        step(bool(out), f"Model answered: {out}")
        return 0
    except gc.AIError as e:
        step(False, str(e))
        return 1


if __name__ == "__main__":
    sys.exit(main())
