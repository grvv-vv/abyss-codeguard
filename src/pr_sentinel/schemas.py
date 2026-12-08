"""Strict Pydantic v2 schemas for unified diffs, review findings, and PR audit reports."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "info"]
Category = Literal["security", "bug", "performance", "maintainability"]
FindingSource = Literal["static-rule", "ast-analyzer", "llm-reviewer"]
Verdict = Literal["APPROVE", "COMMENT", "REQUEST_CHANGES"]


class DiffLine(BaseModel):
    """A single added line inside a unified diff hunk with its exact new-file line number."""

    line_number: int = Field(..., ge=1)
    content: str


class FileDiff(BaseModel):
    """Parsed unified diff representation for one changed file."""

    file_path: str
    language: str
    added_lines: list[DiffLine] = Field(default_factory=list)
    removed_count: int = 0
    raw_hunks: str = ""


class ReviewFinding(BaseModel):
    """A single verifiable line-anchored code or security finding."""

    file_path: str
    line: int = Field(..., ge=1)
    severity: Severity
    category: Category
    source: FindingSource
    rule_id: str = Field(..., min_length=2)
    title: str = Field(..., min_length=3)
    explanation: str = Field(..., min_length=5)
    suggested_fix: str = Field(default="")


class LLMFindingItem(BaseModel):
    """Schema enforced on Gemini structured JSON output for semantic PR review."""

    file_path: str
    line: int = Field(..., ge=1)
    severity: Severity
    category: Category
    title: str
    explanation: str
    suggested_fix: str


class LLMReviewBatch(BaseModel):
    """Structured batch of semantic findings returned by the LLM Reviewer."""

    findings: list[LLMFindingItem] = Field(default_factory=list)
    overall_summary: str = Field(default="")


class FileWalkthroughItem(BaseModel):
    """Per-file CodeRabbit-style walkthrough summary for a Pull Request."""

    file_path: str
    language: str
    added_lines: int = 0
    removed_lines: int = 0
    findings_count: int = 0
    status: Literal["Clean", "Comment", "Action Required"] = "Clean"
    summary: str = ""


class InlineComment(BaseModel):
    """GitHub Pull Request Reviews API inline line-anchored review comment."""

    path: str
    line: int = Field(..., ge=1)
    side: Literal["RIGHT"] = "RIGHT"
    body: str


class ReviewReport(BaseModel):
    """Complete audited PR review report produced by Abyss-CodeGuard."""

    pr_title: str = "Pull Request Review"
    files_reviewed: int
    total_added_lines: int
    risk_score: int = Field(..., ge=0, le=100)
    verdict: Verdict
    findings: list[ReviewFinding] = Field(default_factory=list)
    severity_counts: dict[str, int] = Field(default_factory=dict)
    walkthrough: list[FileWalkthroughItem] = Field(default_factory=list)
    mermaid_diagram: str = ""
    inline_comments: list[InlineComment] = Field(default_factory=list)
    llm_used: bool = False
    summary: str
    latency_ms: float
