"""
tests/test_groq_retry.py
Offline tests for the JSON-validation retry. The Groq client is replaced by a fake.
"""
import os
import sys
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from ai import groq_client as gc  # noqa: E402


class _BadJson(Exception):
    pass


def _ok(text):
    msg = types.SimpleNamespace(content=text)
    return types.SimpleNamespace(choices=[types.SimpleNamespace(message=msg)])


class RetryTests(unittest.TestCase):
    def setUp(self):
        self.env = mock.patch.dict(os.environ, {"GROQ_API_KEY": "gsk_test_key_123", "AI_ENABLED": "true"})
        self.env.start()

    def tearDown(self):
        self.env.stop()

    def _client(self, side_effect):
        create = mock.Mock(side_effect=side_effect)
        client = types.SimpleNamespace(chat=types.SimpleNamespace(completions=types.SimpleNamespace(create=create)))
        return client, create

    def test_retries_once_with_double_budget_after_failed_generation(self):
        err = _BadJson("Error code: 400 - {'error': {'message': \"Failed to validate JSON\", 'failed_generation': '{\"a\":'}}")
        client, create = self._client([err, _ok('{"summary": "ok"}')])
        with mock.patch.object(gc, "_get_client", return_value=client):
            out = gc.chat_json("sys", {"x": 1}, max_tokens=900)
        self.assertEqual(out, {"summary": "ok"})
        budgets = [c.kwargs["max_tokens"] for c in create.call_args_list]
        self.assertEqual(budgets, [900, 1800])

    def test_two_failures_give_a_clear_message_without_the_key(self):
        err = _BadJson("Failed to validate JSON, failed_generation")
        client, _ = self._client([err, err])
        with mock.patch.object(gc, "_get_client", return_value=client):
            with self.assertRaises(gc.AIError) as cm:
                gc.chat_json("sys", {"x": 1})
        self.assertIn("cut off or malformed twice", str(cm.exception))
        self.assertNotIn("gsk_test_key_123", str(cm.exception))

    def test_non_json_answer_is_retried_then_reported(self):
        client, create = self._client([_ok("not json"), _ok("still not json")])
        with mock.patch.object(gc, "_get_client", return_value=client):
            with self.assertRaises(gc.AIError):
                gc.chat_json("sys", {"x": 1})
        self.assertEqual(create.call_count, 2)


if __name__ == "__main__":
    unittest.main()


class TolerantJsonTests(RetryTests):
    def test_answer_wrapped_in_fences_and_prose_is_parsed(self):
        client, create = self._client([_ok('Here you go:\n```json\n{"summary": "ok"}\n```')])
        with mock.patch.object(gc, "_get_client", return_value=client):
            out = gc.chat_json("sys", {"x": 1}, json_mode=False)
        self.assertEqual(out, {"summary": "ok"})
        self.assertNotIn("response_format", create.call_args.kwargs)

    def test_json_failure_is_salvaged_from_failed_generation(self):
        err = _BadJson("Failed to generate JSON")
        err.body = {"error": {"message": "Failed to generate JSON", "failed_generation": '{"summary": "salvaged"}'}}
        client, create = self._client([err])
        with mock.patch.object(gc, "_get_client", return_value=client):
            out = gc.chat_json("sys", {"x": 1})
        self.assertEqual(out, {"summary": "salvaged"})
        self.assertEqual(create.call_count, 1)
