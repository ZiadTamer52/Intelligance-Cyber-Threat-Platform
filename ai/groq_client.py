"""
ai/groq_client.py
Thin, failure-tolerant wrapper around the Groq API.

- Reads config from environment only (GROQ_API_KEY, GROQ_MODEL, AI_ENABLED, GROQ_TIMEOUT).
- Never logs the API key or the prompt contents.
- Always asks for JSON and raises AIError on any failure, so callers never see raw SDK errors.
"""
import json
import logging
import os
import sys

log = logging.getLogger("ai")

DEFAULT_MODEL = "openai/gpt-oss-20b"


class AIError(Exception):
    """Raised for any AI failure the caller should show as a clean message."""


def is_enabled() -> bool:
    return bool(os.getenv("GROQ_API_KEY")) and os.getenv("AI_ENABLED", "true").lower() == "true"


def model_name() -> str:
    # Model IDs are retired by Groq over time. Keep this in .env, never hardcode it.
    return os.getenv("GROQ_MODEL", DEFAULT_MODEL)


_client = None


def _get_client():
    global _client
    if _client is None:
        from groq import Groq  # imported lazily so the app still starts without the package
        _client = Groq(
            api_key=os.environ["GROQ_API_KEY"],
            timeout=float(os.getenv("GROQ_TIMEOUT", "20")),
            max_retries=2,
        )
    return _client


def _explain_failure(e: Exception) -> str:
    """Turn an SDK or network error into one actionable sentence. Never includes the key."""
    name = type(e).__name__
    log.warning("Groq request failed: %s: %s", name, str(e)[:300])
    if isinstance(e, ImportError):
        return (f"The server runs under {sys.executable}, and 'groq' is not installed there. "
                f"Run: \"{sys.executable}\" -m pip install -r requirements.txt, then restart run.py")
    text = f"{name} {e}".lower()
    if "authentication" in text or "invalid api key" in text or "invalid_api_key" in text or "401" in text:
        return "Groq rejected the API key. Check GROQ_API_KEY in .env (no quotes or spaces), then restart run.py."
    if "notfound" in text or "404" in text or "decommission" in text or "does not exist" in text:
        return f"Groq does not serve the model '{model_name()}'. Set GROQ_MODEL in .env to an active model, then restart."
    if "badrequest" in text or "400" in text:
        detail = str(e).replace(os.getenv("GROQ_API_KEY", "") or "\x00", "***")[:160]
        return (f"Groq rejected the request for model '{model_name()}' (400): {detail}. "
                "Check GROQ_MODEL in .env, then run: python -m ai.check")
    if "ratelimit" in text or "rate limit" in text or "429" in text:
        return "Groq rate limit reached. Wait a minute and try again."
    if "timeout" in text or "connect" in text:
        return "Could not reach Groq (network, firewall or proxy). Check your internet connection, then run: python -m ai.check"
    return f"The AI provider failed ({name}). Run 'python -m ai.check' for step-by-step details."


def _is_json_failure(e: Exception) -> bool:
    """Groq's JSON mode rejected the model's answer (often because it was cut off)."""
    text = f"{type(e).__name__} {e} {getattr(e, 'body', '') or ''}".lower()
    return "failed_generation" in text or "validate json" in text or "generate json" in text


def _extract_json(text: str):
    """Pull the first JSON object out of model text (code fences and extra prose are tolerated)."""
    if not text:
        return None
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        parsed = json.loads(text[start:end + 1])
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _salvage(e: Exception):
    """Groq's JSON-mode error carries the model's raw answer in failed_generation. Use it if it holds JSON."""
    body = getattr(e, "body", None)
    if isinstance(body, dict):
        raw = (body.get("error") or {}).get("failed_generation")
        if isinstance(raw, str):
            return _extract_json(raw)
    return None


def chat_json(system: str, user_payload: dict, max_tokens: int = 900, json_mode: bool = True) -> dict:
    """Send a system prompt plus a JSON payload; return the parsed JSON object.

    One retry with double the token budget covers answers cut off mid-JSON, which
    reasoning models can produce when their thinking uses up the budget.
    """
    if not is_enabled():
        raise AIError("AI is off. Set GROQ_API_KEY in .env to enable it.")
    messages = [
        {"role": "system", "content": system},
        {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False, default=str)},
    ]
    for attempt, budget in enumerate((max_tokens, max_tokens * 2)):
        last_attempt = attempt == 1
        kwargs = {"response_format": {"type": "json_object"}} if json_mode else {}
        try:
            resp = _get_client().chat.completions.create(
                model=model_name(),
                temperature=0.1,
                max_tokens=budget,
                messages=messages,
                **kwargs,
            )
        except Exception as e:  # network, auth, rate limit, model retired, missing package, etc.
            if _is_json_failure(e):
                recovered = _salvage(e)
                if recovered is not None:
                    return recovered
            if _is_json_failure(e) and not last_attempt:
                log.warning("Groq could not validate the JSON answer; retrying with a larger budget")
                continue
            if _is_json_failure(e):
                raise AIError("The AI's answer was cut off or malformed twice. Try again. "
                              "If it repeats, run python -m ai.check.") from e
            raise AIError(_explain_failure(e)) from e

        content = resp.choices[0].message.content or ""
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError:
            parsed = _extract_json(content)
            if parsed is None:
                if not last_attempt:
                    log.warning("Groq returned non-JSON output; retrying with a larger budget")
                    continue
                log.warning("Groq returned non-JSON output twice")
                raise AIError("The AI returned an unreadable answer. Try again.")
        if not isinstance(parsed, dict):
            raise AIError("The AI returned an unexpected format. Try again.")
        return parsed
    raise AIError("The AI returned no usable answer. Try again.")  # unreachable safety net
