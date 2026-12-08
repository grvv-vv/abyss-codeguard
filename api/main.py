"""FastAPI REST service exposing diff auditing and live GitHub PR review endpoints."""

from __future__ import annotations

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from pr_sentinel.engine import format_markdown_review, review_diff
from pr_sentinel.github_client import fetch_github_pr
from pr_sentinel.schemas import ReviewReport

app = FastAPI(
    title="Abyss-CodeGuard — AI PR Security & Code Reviewer API",
    version="0.2.0",
    description="Autonomous Pull Request auditing combining hunk-level Python/C AST + JS/TS XSS OWASP checks with Gemini 3.5 structured review.",
)


class DiffReviewRequest(BaseModel):
    diff_text: str = Field(..., min_length=5, description="Raw unified git diff")
    pr_title: str = Field(default="Pull Request Review")
    use_llm: bool = Field(default=True)


class GitHubPRReviewRequest(BaseModel):
    repo: str = Field(..., pattern=r"^[\w.\-]+/[\w.\-]+$", description="GitHub repo as owner/name")
    pr_number: int = Field(..., ge=1)
    use_llm: bool = Field(default=True)


class ReviewAPIResponse(BaseModel):
    report: ReviewReport
    markdown: str


@app.get("/health")
def health_check() -> dict[str, str]:
    return {"status": "ok", "service": "abyss-codeguard-api"}


@app.post("/review/diff", response_model=ReviewAPIResponse)
def review_raw_diff(payload: DiffReviewRequest) -> ReviewAPIResponse:
    report = review_diff(payload.diff_text, pr_title=payload.pr_title, use_llm=payload.use_llm)
    return ReviewAPIResponse(report=report, markdown=format_markdown_review(report))


@app.post("/review/github", response_model=ReviewAPIResponse)
def review_github_pr(payload: GitHubPRReviewRequest) -> ReviewAPIResponse:
    try:
        title, diff_text = fetch_github_pr(payload.repo, payload.pr_number)
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Failed to fetch GitHub PR: {exc}") from exc

    report = review_diff(diff_text, pr_title=title, use_llm=payload.use_llm)
    return ReviewAPIResponse(report=report, markdown=format_markdown_review(report))
