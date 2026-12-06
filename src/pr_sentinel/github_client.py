"""GitHub REST API client to fetch Pull Request metadata/diffs and optionally post reviews."""

from __future__ import annotations

import os

import httpx

GITHUB_API_BASE = "https://api.github.com"


def _auth_headers(accept: str = "application/vnd.github+json") -> dict[str, str]:
    headers = {
        "Accept": accept,
        "User-Agent": "PR-Sentinel/0.1",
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
