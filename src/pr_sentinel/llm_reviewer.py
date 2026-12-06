"""Semantic LLM code reviewer using Google GenAI structured outputs with strict diff-line grounding."""

from __future__ import annotations

import logging
import os

from dotenv import load_dotenv

from pr_sentinel.schemas import FileDiff, LLMReviewBatch, ReviewFinding

load_dotenv()
logger = logging.getLogger(__name__)

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"


def _build_review_prompt(files: list[FileDiff], existing_findings: list[ReviewFinding]) -> str:
    diff_blocks = []
    for fd in files:
        if not fd.added_lines:
            continue
        numbered = "\n".join(f"L{dl.line_number}: +{dl.content}" for dl in fd.added_lines[:120])
        diff_blocks.append(f"=== FILE: {fd.file_path} ({fd.language}) ===\n{numbered}")

    already_flagged = (
        "\n".join(f"- {f.file_path}:L{f.line} [{f.rule_id}] {f.title}" for f in existing_findings)
        or "None"
    )

    return (
        "You are PR-Sentinel, a Principal Security & Backend Engineer performing a strict Pull Request audit.\n"
        "Review ONLY the added lines shown below. Focus on subtle logic bugs, edge cases, race conditions, "
        "missing validation, performance bottlenecks, or security flaws NOT already caught by static rules.\n\n"
        "Strict rules:\n"
        "1. Every finding MUST reference an exact `file_path` and `line` number shown in the diff (L<number>).\n"
        "2. Do NOT duplicate issues already flagged below.\n"
        "3. If the code looks clean and production-safe, return an empty findings list.\n\n"
        f"Already flagged by static analyzer:\n{already_flagged}\n\n"
        "Added Diff Lines:\n"
        + "\n\n".join(diff_blocks)
    )


def run_llm_review(
    files: list[FileDiff],
    existing_findings: list[ReviewFinding],
    use_llm: bool = True,
) -> tuple[list[ReviewFinding], str, bool]:
    """Run semantic Gemini review and validate every returned line against the real diff."""
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not use_llm or not api_key or api_key == "your_gemini_api_key_here":
        return [], "", False

    valid_lines_by_file = {
        fd.file_path: {dl.line_number for dl in fd.added_lines} for fd in files if fd.added_lines
    }
    if not valid_lines_by_file:
        return [], "", False

    try:
        from google import genai
        from google.genai import types

        model_name = os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip()
        client = genai.Client(api_key=api_key)
        prompt = _build_review_prompt(files, existing_findings)

        response = client.models.generate_content(
            model=model_name,
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                response_schema=LLMReviewBatch,
            ),
        )
        batch = LLMReviewBatch.model_validate_json(response.text)

        existing_keys = {(f.file_path, f.line, f.category) for f in existing_findings}
        grounded: list[ReviewFinding] = []
        for idx, item in enumerate(batch.findings, start=1):
            # Reject any finding pointing to a non-existent file or line outside the diff
            allowed_lines = valid_lines_by_file.get(item.file_path)
            if not allowed_lines or item.line not in allowed_lines:
                continue
            key = (item.file_path, item.line, item.category)
            if key in existing_keys:
                continue
            existing_keys.add(key)
            grounded.append(
                ReviewFinding(
                    file_path=item.file_path,
                    line=item.line,
                    severity=item.severity,
                    category=item.category,
                    source="llm-reviewer",
                    rule_id=f"LLM{idx:03d}",
                    title=item.title,
                    explanation=item.explanation,
                    suggested_fix=item.suggested_fix,
                )
            )

        return grounded, batch.overall_summary, True
    except (ImportError, OSError, RuntimeError, ValueError) as exc:
        logger.warning("Gemini PR review skipped (falling back to static/AST only): %s", exc)
        return [], "", False
