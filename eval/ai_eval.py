"""
eval/ai_eval.py
Measures the AI explainer against hand-labelled cases. Needs GROQ_API_KEY.
Run:  python eval/ai_eval.py
Reports technique precision/recall, invalid-ID count, and latency.

The seed labels in seed_cases.json were written for this project and should be
reviewed by a second analyst before you quote the numbers in your report.
"""
import json
import os
import statistics
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from ai import cache, groq_client, service  # noqa: E402


def main():
    if not groq_client.is_enabled():
        sys.exit("Set GROQ_API_KEY (and optionally GROQ_MODEL) before running the eval.")
    cases = json.load(open(os.path.join(os.path.dirname(__file__), "seed_cases.json"), encoding="utf-8"))
    cache.get = lambda k: None  # always measure live calls
    cache.put = lambda k, v: None

    tp = fp = fn = invalid = 0
    latencies = []
    for case in cases:
        t0 = time.perf_counter()
        out = service.explain_records(case["ioc"], case["records"])
        latencies.append(time.perf_counter() - t0)
        predicted = set(out["attack_techniques"])
        expected = set(case["expected_techniques"])
        tp += len(predicted & expected)
        fp += len(predicted - expected)
        fn += len(expected - predicted)
        print(f"{case['ioc']:<32} expected={sorted(expected)} got={sorted(predicted)}")

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    p95 = sorted(latencies)[max(0, int(len(latencies) * 0.95) - 1)]
    print(f"\nModel: {groq_client.model_name()}  cases: {len(cases)}")
    print(f"Technique precision: {precision:.2f}  recall: {recall:.2f}")
    print(f"Median latency: {statistics.median(latencies):.2f}s  p95: {p95:.2f}s")
    print("Invalid IDs are removed by the allowlist before scoring, so they are not counted here.")


if __name__ == "__main__":
    main()
