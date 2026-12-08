"""Core PR review orchestrator: diff parsing, static/AST rules, LLM review, risk scoring, Markdown output."""

from __future__ import annotations

import time

from pr_sentinel.diff_parser import parse_unified_diff
from pr_sentinel.llm_reviewer import run_llm_review
from pr_sentinel.schemas import ReviewFinding, ReviewReport, Verdict
from pr_sentinel.static_analyzer import analyze_file_static

SEVERITY_WEIGHTS = {
    "critical": 35,
    "high": 20,
    "medium": 10,
    "low": 4,
    "info": 1,
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def compute_risk_and_verdict(findings: list[ReviewFinding]) -> tuple[int, Verdict, dict[str, int]]:
    """Deterministically calculate risk score (0-100) and PR merge verdict."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    raw_score = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        raw_score += SEVERITY_WEIGHTS[f.severity]

    risk_score = min(100, raw_score)
    if counts["critical"] > 0 or counts["high"] > 0 or risk_score >= 40:
        verdict: Verdict = "REQUEST_CHANGES"
    elif counts["medium"] > 0 or counts["low"] > 0:
        verdict = "COMMENT"
    else:
        verdict = "APPROVE"
    return risk_score, verdict, counts


def review_diff(
    diff_text: str,
    pr_title: str = "Pull Request Review",
    use_llm: bool = True,
) -> ReviewReport:
    """Execute full static + AST + optional Gemini semantic review on a unified git diff."""
    started = time.perf_counter()
    files = parse_unified_diff(diff_text)
    total_added = sum(len(fd.added_lines) for fd in files)

    findings: list[ReviewFinding] = []
    for fd in files:
        findings.extend(analyze_file_static(fd))

    llm_findings, llm_summary, llm_used = run_llm_review(files, findings, use_llm=use_llm)
    findings.extend(llm_findings)
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.file_path, f.line))

    risk_score, verdict, severity_counts = compute_risk_and_verdict(findings)
    latency_ms = round((time.perf_counter() - started) * 1000, 2)

    if llm_summary:
        summary = llm_summary
    elif not findings:
        summary = f"Clean diff across {len(files)} file(s) ({total_added} added lines). No security or bug risks detected."
    else:
        summary = (
            f"Detected {len(findings)} issue(s) across {len(files)} file(s) "
            f"(Risk Score: {risk_score}/100, Verdict: {verdict})."
        )

    return ReviewReport(
        pr_title=pr_title,
        files_reviewed=len(files),
        total_added_lines=total_added,
        risk_score=risk_score,
        verdict=verdict,
        findings=findings,
        severity_counts=severity_counts,
        llm_used=llm_used,
        summary=summary,
        latency_ms=latency_ms,
    )


def format_markdown_review(report: ReviewReport) -> str:
    """Render a clean GitHub-ready Pull Request Markdown review comment."""
    lines = [
        f"## Abyss-CodeGuard Audit: `{report.verdict}` (Risk Score: {report.risk_score}/100)",
        "",
        report.summary,
        "",
        f"- **Files Reviewed:** {report.files_reviewed} | **Added Lines:** {report.total_added_lines} | **Latency:** {report.latency_ms} ms",
        f"- **Severity Breakdown:** Critical `{report.severity_counts.get('critical', 0)}` | High `{report.severity_counts.get('high', 0)}` | Medium `{report.severity_counts.get('medium', 0)}` | Low `{report.severity_counts.get('low', 0)}`",
        "",
    ]

    if not report.findings:
        lines.append("No blocking security or reliability issues found. Ready to merge.")
        return "\n".join(lines)

    lines.append("### Line-Anchored Findings")
    lines.append("")
    for f in report.findings:
        lines.append(
            f"- **[{f.severity.upper()}] `{f.rule_id}`** `{f.file_path}:L{f.line}` — **{f.title}** *({f.source})*"
        )
        lines.append(f"  - *Why:* {f.explanation}")
        if f.suggested_fix:
            lines.append(f"  - *Fix:* {f.suggested_fix}")
    return "\n".join(lines)
