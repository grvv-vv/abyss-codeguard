"""Core Abyss-CodeGuard review orchestrator: diff parsing, AST/OWASP rules, Walkthrough, Mermaid, inline GitHub suggestions."""

from __future__ import annotations

import re
import time

from pr_sentinel.diff_parser import parse_unified_diff
from pr_sentinel.llm_reviewer import run_llm_review
from pr_sentinel.schemas import (
    FileDiff,
    FileWalkthroughItem,
    InlineComment,
    ReviewFinding,
    ReviewReport,
    Verdict,
)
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


def _build_suggestion_code(finding: ReviewFinding, source_line: str | None) -> str | None:
    """Synthesize a 1-click GitHub ```suggestion replacement line when a safe deterministic patch exists."""
    if not source_line:
        return None
    indent = source_line[: len(source_line) - len(source_line.lstrip())]
    stripped = source_line.strip()

    if finding.rule_id == "BUG001" and re.match(r"^except\s*:", stripped):
        return f"{indent}except Exception as exc:"

    if finding.rule_id == "SEC005" and "verify=False" in source_line:
        return source_line.replace("verify=False", "verify=True")

    if finding.rule_id == "SEC003" and "shell=True" in source_line:
        return source_line.replace("shell=True", "shell=False")

    if finding.rule_id == "SEC004":
        if re.search(r"\byaml\.load\s*\(", source_line) and "SafeLoader" not in source_line:
            return re.sub(r"\byaml\.load\s*\(", "yaml.safe_load(", source_line, count=1)
        if re.search(r"\beval\s*\(", source_line) and finding.file_path.endswith(".py"):
            return re.sub(r"\beval\s*\(", "ast.literal_eval(", source_line, count=1)

    if finding.rule_id == "SEC001":
        assign_match = re.match(r"^(\s*)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*['\"].+['\"]", source_line)
        if assign_match and finding.file_path.endswith(".py"):
            var_indent, var_name = assign_match.group(1), assign_match.group(2)
            return f'{var_indent}{var_name} = os.environ["{var_name.upper()}"]'

    return None


def build_file_walkthrough(
    files: list[FileDiff],
    findings: list[ReviewFinding],
) -> list[FileWalkthroughItem]:
    """Build CodeRabbit-style per-file change table with status badges."""
    by_file: dict[str, list[ReviewFinding]] = {}
    for f in findings:
        by_file.setdefault(f.file_path, []).append(f)

    items: list[FileWalkthroughItem] = []
    for fd in files:
        file_findings = by_file.get(fd.file_path, [])
        has_blocking = any(f.severity in {"critical", "high"} for f in file_findings)
        if has_blocking:
            status = "Action Required"
            rules = ", ".join(sorted({f.rule_id for f in file_findings}))
            summary = f"Flagged {len(file_findings)} issue(s) ({rules}) requiring fix before merge."
        elif file_findings:
            status = "Comment"
            rules = ", ".join(sorted({f.rule_id for f in file_findings}))
            summary = f"Found {len(file_findings)} non-blocking suggestion(s) ({rules})."
        else:
            status = "Clean"
            summary = f"Clean {fd.language} changes (+{len(fd.added_lines)}/-{fd.removed_count} lines)."

        items.append(
            FileWalkthroughItem(
                file_path=fd.file_path,
                language=fd.language,
                added_lines=len(fd.added_lines),
                removed_lines=fd.removed_count,
                findings_count=len(file_findings),
                status=status,
                summary=summary,
            )
        )
    return items


def build_mermaid_diagram(
    files: list[FileDiff],
    findings: list[ReviewFinding],
) -> str:
    """Generate a clean Mermaid PR impact flowchart grouped by modified files & audit verdict."""
    if not files:
        return ""

    by_file: dict[str, list[ReviewFinding]] = {}
    for f in findings:
        by_file.setdefault(f.file_path, []).append(f)

    lines = ["flowchart LR", '    PR["Pull Request Diff"] --> Engine["Abyss-CodeGuard AST + OWASP"]']
    for idx, fd in enumerate(files[:12], start=1):
        node_id = f"F{idx}"
        file_findings = by_file.get(fd.file_path, [])
        safe_name = fd.file_path.replace('"', "'")
        if any(f.severity in {"critical", "high"} for f in file_findings):
            rules = ", ".join(sorted({f.rule_id for f in file_findings}))
            lines.append(f'    Engine --> {node_id}["BLOCKED: {safe_name} ({rules})"]')
        elif file_findings:
            rules = ", ".join(sorted({f.rule_id for f in file_findings}))
            lines.append(f'    Engine --> {node_id}["REVIEW: {safe_name} ({rules})"]')
        else:
            lines.append(f'    Engine --> {node_id}["CLEAN: {safe_name}"]')
    return "\n".join(lines)


def build_inline_comments(
    files: list[FileDiff],
    findings: list[ReviewFinding],
) -> list[InlineComment]:
    """Generate GitHub-native line-anchored inline comments with 1-click ```suggestion patches."""
    line_lookup: dict[tuple[str, int], str] = {}
    for fd in files:
        for dl in fd.added_lines:
            line_lookup[(fd.file_path, dl.line_number)] = dl.content

    comments: list[InlineComment] = []
    for f in findings:
        source_line = line_lookup.get((f.file_path, f.line))
        if source_line is None:
            # GitHub rejects inline comments pointing outside added diff hunks
            continue

        body_parts = [
            f"**[{f.severity.upper()}] `{f.rule_id}` — {f.title}** *({f.source})*",
            "",
            f.explanation,
        ]
        if f.suggested_fix:
            body_parts.extend(["", f"**Recommended Fix:** {f.suggested_fix}"])

        suggestion = _build_suggestion_code(f, source_line)
        if suggestion is not None:
            body_parts.extend(["", "```suggestion", suggestion, "```"])

        comments.append(
            InlineComment(
                path=f.file_path,
                line=f.line,
                side="RIGHT",
                body="\n".join(body_parts),
            )
        )
    return comments


def review_diff(
    diff_text: str,
    pr_title: str = "Pull Request Review",
    use_llm: bool = True,
) -> ReviewReport:
    """Execute full static + AST + optional Gemini semantic review, Walkthrough, Mermaid & inline suggestions."""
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
    walkthrough = build_file_walkthrough(files, findings)
    mermaid_diagram = build_mermaid_diagram(files, findings)
    inline_comments = build_inline_comments(files, findings)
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
        walkthrough=walkthrough,
        mermaid_diagram=mermaid_diagram,
        inline_comments=inline_comments,
        llm_used=llm_used,
        summary=summary,
        latency_ms=latency_ms,
    )


def format_markdown_review(report: ReviewReport) -> str:
    """Render a CodeRabbit-style GitHub Pull Request Walkthrough + Mermaid + Line-Anchored Review."""
    lines = [
        f"## Abyss-CodeGuard Audit: `{report.verdict}` (Risk Score: {report.risk_score}/100)",
        "",
        report.summary,
        "",
        f"- **Files Reviewed:** {report.files_reviewed} | **Added Lines:** {report.total_added_lines} | **Inline Comments:** {len(report.inline_comments)} | **Latency:** {report.latency_ms} ms",
        f"- **Severity Breakdown:** Critical `{report.severity_counts.get('critical', 0)}` | High `{report.severity_counts.get('high', 0)}` | Medium `{report.severity_counts.get('medium', 0)}` | Low `{report.severity_counts.get('low', 0)}`",
        "",
    ]

    if report.walkthrough:
        lines.extend(
            [
                "### Changes Walkthrough",
                "",
                "| File | Language | Diff | Status | Summary |",
                "| :--- | :--- | :---: | :---: | :--- |",
            ]
        )
        for item in report.walkthrough:
            lines.append(
                f"| `{item.file_path}` | {item.language} | `+{item.added_lines}/-{item.removed_lines}` "
                f"| **{item.status}** | {item.summary} |"
            )
        lines.append("")

    if report.mermaid_diagram:
        lines.extend(
            [
                "### PR Impact Map",
                "",
                "```mermaid",
                report.mermaid_diagram,
                "```",
                "",
            ]
        )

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
