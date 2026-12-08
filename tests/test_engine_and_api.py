"""Unit tests for PR-Sentinel risk engine, Markdown formatter, GitHub client, and FastAPI routes."""

import httpx

from api.main import DiffReviewRequest, app, health_check, review_raw_diff
from pr_sentinel.engine import format_markdown_review, review_diff
from pr_sentinel.github_client import fetch_github_pr, post_pr_review


def test_review_engine_approves_clean_diff():
    diff = """diff --git a/math_utils.py b/math_utils.py
--- a/math_utils.py
+++ b/math_utils.py
@@ -1,1 +1,3 @@
+def safe_divide(a: float, b: float) -> float:
+    return a / b if b else 0.0
"""
    report = review_diff(diff, pr_title="Add safe_divide", use_llm=False)
    assert report.verdict == "APPROVE"
    assert report.risk_score == 0
    assert report.findings == []
    assert "Ready to merge" in format_markdown_review(report)


def test_review_engine_requests_changes_on_critical_vuln():
    diff = """diff --git a/query.py b/query.py
--- a/query.py
+++ b/query.py
@@ -1,1 +1,2 @@
+cursor.execute(f"DELETE FROM orders WHERE id = {order_id}")
"""
    report = review_diff(diff, pr_title="Delete order endpoint", use_llm=False)
    assert report.verdict == "REQUEST_CHANGES"
    assert report.risk_score >= 35
    md = format_markdown_review(report)
    assert "SEC002" in md
    assert "query.py:L1" in md


def test_github_client_fetches_pr_title_and_diff():
    def handler(request: httpx.Request) -> httpx.Response:
        if "v3.diff" in request.headers.get("accept", ""):
            return httpx.Response(200, text="diff --git a/a.py b/a.py\n+++ b/a.py\n@@ -1 +1 @@\n+x = 1\n")
        return httpx.Response(200, json={"title": "Fix timeout handling"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    title, diff = fetch_github_pr("grvv-vv/travelbrain-multi-agent", 1, client=client)
    assert title == "Fix timeout handling"
    assert "+++ b/a.py" in diff


def test_github_client_posts_pr_review():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["method"] = request.method
        captured["url"] = str(request.url)
        return httpx.Response(200, json={"id": 999, "state": "COMMENTED"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    res = post_pr_review("grvv-vv/pr-sentinel-ai", 2, "## Audit", event="COMMENT", client=client)
    assert res["id"] == 999
    assert captured["method"] == "POST"
    assert captured["url"].endswith("/repos/grvv-vv/pr-sentinel-ai/pulls/2/reviews")


def test_fastapi_routes_and_openapi_schema():
    schema = app.openapi()
    assert "/health" in schema["paths"]
    assert "/review/diff" in schema["paths"]
    assert "/review/github" in schema["paths"]
    assert health_check()["status"] == "ok"

    resp = review_raw_diff(
        DiffReviewRequest(
            diff_text="diff --git a/x.py b/x.py\n+++ b/x.py\n@@ -1 +1 @@\n+eval(user_input)\n",
            pr_title="Test PR",
            use_llm=False,
        )
    )
    assert resp.report.verdict == "REQUEST_CHANGES"
    assert resp.report.findings[0].rule_id == "SEC004"


def test_coderabbit_walkthrough_mermaid_and_inline_suggestions():
    diff = """diff --git a/app/client.py b/app/client.py
--- a/app/client.py
+++ b/app/client.py
@@ -1,1 +1,7 @@
+API_KEY = "AIzaSyD9876543210abcdefghijklmnopqrstuv"
+def fetch():
+    try:
+        return requests.get("https://example.com", verify=False)
+    except:
+        return None
diff --git a/app/clean.py b/app/clean.py
--- a/app/clean.py
+++ b/app/clean.py
@@ -1,1 +1,2 @@
+def add(a: int, b: int) -> int:
+    return a + b
"""
    report = review_diff(diff, pr_title="HTTP Client Update", use_llm=False)
    assert len(report.walkthrough) == 2
    by_path = {w.file_path: w for w in report.walkthrough}
    assert by_path["app/client.py"].status == "Action Required"
    assert by_path["app/clean.py"].status == "Clean"

    assert "flowchart LR" in report.mermaid_diagram
    assert "BLOCKED: app/client.py" in report.mermaid_diagram
    assert "CLEAN: app/clean.py" in report.mermaid_diagram

    # Verify clickable 1-click GitHub ```suggestion code blocks are synthesized
    bodies = "\n".join(c.body for c in report.inline_comments)
    assert "```suggestion" in bodies
    assert "verify=True" in bodies
    assert "except Exception as exc:" in bodies
    assert 'os.environ["API_KEY"]' in bodies

    md = format_markdown_review(report)
    assert "### Changes Walkthrough" in md
    assert "### PR Impact Map" in md


def test_post_pr_review_sends_inline_comments_and_falls_back_on_422():
    calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        body = json.loads(request.content.decode("utf-8"))
        calls.append(body)
        if "comments" in body:
            return httpx.Response(422, json={"message": "Unprocessable Entity"})
        return httpx.Response(200, json={"id": 42, "state": "COMMENTED"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    res = post_pr_review(
        "grvv-vv/abyss-codeguard",
        5,
        "## Walkthrough",
        event="COMMENT",
        comments=[{"path": "a.py", "line": 10, "side": "RIGHT", "body": "Fix me"}],
        client=client,
    )
    assert res["id"] == 42
    assert len(calls) == 2
    assert "comments" in calls[0]
    assert "comments" not in calls[1]
