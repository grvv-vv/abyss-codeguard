"""Command-line interface for auditing local git diffs or live GitHub Pull Requests."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pr_sentinel.engine import format_markdown_review, review_diff
from pr_sentinel.github_client import fetch_github_pr, post_pr_review


def main() -> None:
    parser = argparse.ArgumentParser(description="Abyss-CodeGuard: Autonomous PR Security & Code Reviewer")
    sub = parser.add_subparsers(dest="command", required=True)

    p_diff = sub.add_parser("diff", help="Review a local unified diff file")
    p_diff.add_argument("--file", required=True, help="Path to unified .diff/.patch file")
    p_diff.add_argument("--no-llm", action="store_true", help="Run deterministic static + AST engine only")
    p_diff.add_argument("--json", action="store_true", dest="as_json", help="Print JSON instead of Markdown")

    p_gh = sub.add_parser("github", help="Review a live GitHub Pull Request")
    p_gh.add_argument("repo", help="GitHub repo in owner/name format")
    p_gh.add_argument("pr_number", type=int, help="Pull Request number")
    p_gh.add_argument("--no-llm", action="store_true", help="Run deterministic static + AST engine only")
    p_gh.add_argument("--post", action="store_true", help="Publish formatted review to GitHub PR (requires GITHUB_TOKEN)")
    p_gh.add_argument("--json", action="store_true", dest="as_json", help="Print JSON instead of Markdown")

    args = parser.parse_args()

    if args.command == "diff":
        diff_text = Path(args.file).read_text(encoding="utf-8")
        report = review_diff(diff_text, pr_title=Path(args.file).name, use_llm=not args.no_llm)
    else:
        title, diff_text = fetch_github_pr(args.repo, args.pr_number)
        report = review_diff(diff_text, pr_title=title, use_llm=not args.no_llm)
        if args.post:
            inline_payload = [c.model_dump() for c in report.inline_comments]
            post_pr_review(
                args.repo,
                args.pr_number,
                format_markdown_review(report),
                event=report.verdict,
                comments=inline_payload,
            )

    if args.as_json:
        print(json.dumps(report.model_dump(), indent=2))
    else:
        print(format_markdown_review(report))

    if report.verdict == "REQUEST_CHANGES":
        sys.exit(1)


if __name__ == "__main__":
    main()
