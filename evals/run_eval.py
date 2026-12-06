"""Automated 10-PR security & false-positive benchmark suite for PR-Sentinel."""

from __future__ import annotations

import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from pr_sentinel.engine import review_diff

EVAL_DIR = Path(__file__).resolve().parent
CASES_PATH = EVAL_DIR / "benchmark_diffs.json"
RESULTS_JSON = EVAL_DIR / "results.json"
RESULTS_MD = EVAL_DIR / "results.md"


def main() -> None:
    cases = json.loads(CASES_PATH.read_text(encoding="utf-8"))
    expected_vuln_rules = 0
    detected_vuln_rules = 0
    clean_cases = 0
    false_positive_cases = 0
    verdict_matches = 0
    latencies_ms: list[float] = []
    rows = []

    for case in cases:
        report = review_diff(case["diff"], pr_title=case["id"], use_llm=False)
        latencies_ms.append(report.latency_ms)

        found_rules = {f.rule_id for f in report.findings}
        expected_rules = set(case["expected_rules"])

        if expected_rules:
            expected_vuln_rules += len(expected_rules)
            detected_vuln_rules += len(expected_rules & found_rules)
        else:
            clean_cases += 1
            if report.findings:
                false_positive_cases += 1

        verdict_ok = report.verdict == case["expected_verdict"]
        if verdict_ok:
            verdict_matches += 1

        rows.append(
            {
                "id": case["id"],
                "expected_verdict": case["expected_verdict"],
                "actual_verdict": report.verdict,
                "expected_rules": sorted(expected_rules),
                "detected_rules": sorted(found_rules),
                "risk_score": report.risk_score,
                "latency_ms": report.latency_ms,
            }
        )

    total = len(cases)
    summary = {
        "total_prs": total,
        "vulnerability_recall_pct": round(100.0 * detected_vuln_rules / expected_vuln_rules, 1),
        "false_positive_rate_pct": round(100.0 * false_positive_cases / clean_cases, 1) if clean_cases else 0.0,
        "verdict_accuracy_pct": round(100.0 * verdict_matches / total, 1),
        "p50_latency_ms": round(statistics.median(latencies_ms), 2),
        "cases": rows,
    }

    RESULTS_JSON.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    md = [
        "# PR-Sentinel Security Benchmark Results (10 Pull Requests)",
        "",
        "| Metric | Measured Result |",
        "| :--- | :---: |",
        f"| Total Evaluated PRs | {summary['total_prs']} (7 vulnerable + 3 clean controls) |",
        f"| Seeded Vulnerability Recall | **{summary['vulnerability_recall_pct']}%** |",
        f"| Clean-PR False Positive Rate | **{summary['false_positive_rate_pct']}%** |",
        f"| Merge Verdict Accuracy | **{summary['verdict_accuracy_pct']}%** |",
        f"| Median (p50) Audit Latency | **{summary['p50_latency_ms']} ms** |",
        "",
    ]
    RESULTS_MD.write_text("\n".join(md), encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "cases"}, indent=2))


if __name__ == "__main__":
    main()
