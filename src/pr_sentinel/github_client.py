"""GitHub REST API client to fetch Pull Request diffs and publish automated PR reviews."""

from __future__ import annotations

import os

import httpx

GITHUB_API_BASE = "https://api.github.com"


def _auth_headers(accept: str = "application/vnd.github+json") -> dict[str, str]:
    headers = {
        "Accept": accept,
        "User-Agent": "Abyss-CodeGuard/0.3",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.getenv("GITHUB_TOKEN", "").strip()
    if token and token != "your_github_token_here":
        headers["Authorization"] = f"Bearer {token}"
    return headers


def fetch_github_pr(
    repo: str,
    pr_number: int,
    timeout: float = 15.0,
    client: httpx.Client | None = None,
) -> tuple[str, str]:
    """Fetch PR title and raw unified diff from GitHub (works for any public repo with zero token)."""
    owns_client = client is None
    http = client or httpx.Client(timeout=timeout, follow_redirects=True)
    url = f"{GITHUB_API_BASE}/repos/{repo.strip('/')}/pulls/{pr_number}"

    try:
        meta_resp = http.get(url, headers=_auth_headers("application/vnd.github+json"))
        meta_resp.raise_for_status()
        pr_title = meta_resp.json().get("title") or f"{repo}#{pr_number}"

        diff_resp = http.get(url, headers=_auth_headers("application/vnd.github.v3.diff"))
        diff_resp.raise_for_status()
        return pr_title, diff_resp.text
    finally:
        if owns_client:
            http.close()


def post_pr_review(
    repo: str,
    pr_number: int,
    body: str,
    event: str = "COMMENT",
    comments: list[dict[str, object]] | None = None,
    timeout: float = 15.0,
    client: httpx.Client | None = None,
) -> dict[str, object]:
    """
    Post a CodeRabbit-style Walkthrough + line-anchored inline review comments to a GitHub PR.
    Falls back cleanly to summary-only review if GitHub rejects an inline comment offset (HTTP 422).
    """
    headers = _auth_headers("application/vnd.github+json")
    if client is None and "Authorization" not in headers:
        raise ValueError("GITHUB_TOKEN environment variable is required to post PR reviews.")

    owns_client = client is None
    http = client or httpx.Client(timeout=timeout, follow_redirects=True)
    url = f"{GITHUB_API_BASE}/repos/{repo.strip('/')}/pulls/{pr_number}/reviews"

    payload: dict[str, object] = {"body": body, "event": event}
    if comments:
        payload["comments"] = comments

    try:
        resp = http.post(url, headers=headers, json=payload)
        if resp.status_code == 422 and comments:
            # Graceful retry without inline comments if a line offset wasn't addressable
            resp = http.post(url, headers=headers, json={"body": body, "event": event})
        resp.raise_for_status()
        return resp.json()
    finally:
        if owns_client:
            http.close()
