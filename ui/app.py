"""Streamlit Interactive Dashboard for Abyss-CodeGuard AI Code & Security Reviewer."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT_SRC = Path(__file__).resolve().parent.parent / "src"
if str(ROOT_SRC) not in sys.path:
    sys.path.insert(0, str(ROOT_SRC))

import httpx
import streamlit as st

from pr_sentinel.engine import format_markdown_review, review_diff
from pr_sentinel.github_client import fetch_github_pr

st.set_page_config(page_title="Abyss-CodeGuard — AI PR Security Reviewer", page_icon="🛡️", layout="wide")

PRESET_DIFFS = {
    "Python Security Leak PR (SQLi + API Key + Mutable Default)": """diff --git a/app/auth.py b/app/auth.py
--- a/app/auth.py
+++ b/app/auth.py
@@ -10,2 +10,12 @@
+API_KEY = "AIzaSyD9876543210abcdefghijklmnopqrstuv"
+
+def get_user(cursor, username, cache=[]):
+    query = cursor.execute(f"SELECT * FROM users WHERE username = '{username}'")
+    try:
+        return query.fetchone()
+    except:
+        return None
""",
    "C Buffer Overflow PR (strcpy + gets)": """diff --git a/src/parser.c b/src/parser.c
--- a/src/parser.c
+++ b/src/parser.c
@@ -1,2 +1,8 @@
+#include <stdio.h>
+#include <string.h>
+void handle_input(char *src) {
+    char buf[64];
+    strcpy(buf, src);
+    gets(buf);
+}
""",
    "Clean Production PR (Parameterized SQL + Typed Python)": """diff --git a/app/repo.py b/app/repo.py
--- a/app/repo.py
+++ b/app/repo.py
@@ -1,2 +1,7 @@
+def fetch_order(cursor, order_id: int, filters: list[str] | None = None):
+    active_filters = filters or []
+    cursor.execute("SELECT id, total FROM orders WHERE id = %s", (order_id,))
+    return cursor.fetchone(), active_filters
""",
}

st.title("Abyss-CodeGuard — Autonomous GitHub PR Security Reviewer")
st.caption("Deterministic Hunk-Level Python/C AST + JS/TS XSS OWASP Engine fused with Google Gemini 3.5 Structured Review")

with st.sidebar:
    st.header("Audit Mode")
    input_mode = st.radio("Select Source", ["Paste / Preset Unified Diff", "Live GitHub Pull Request"])
    use_llm = st.checkbox("Enable Gemini 3.5 Semantic Review (uses GEMINI_API_KEY if set)", value=False)

    if input_mode == "Paste / Preset Unified Diff":
        preset_name = st.selectbox("Load Sample PR Diff", list(PRESET_DIFFS.keys()))
    else:
        gh_repo = st.text_input("GitHub Repo (owner/name)", value="grvv-vv/atlasflow")
        gh_pr = st.number_input("Pull Request #", min_value=1, value=1)

if input_mode == "Paste / Preset Unified Diff":
    diff_input = st.text_area("Unified Git Diff", value=PRESET_DIFFS[preset_name], height=240)
    run_btn = st.button("Audit Pull Request Diff", type="primary")
else:
    diff_input = ""
    run_btn = st.button("Fetch & Audit GitHub PR", type="primary")

if run_btn:
    with st.spinner("Running diff parser, OWASP/AST rules, and risk scoring..."):
        try:
            if input_mode == "Live GitHub Pull Request":
                pr_title, diff_text = fetch_github_pr(gh_repo, int(gh_pr))
            else:
                pr_title, diff_text = preset_name, diff_input
            report = review_diff(diff_text, pr_title=pr_title, use_llm=use_llm)
        except (httpx.HTTPError, ValueError, RuntimeError) as exc:
            st.error(f"Review failed: {exc}")
            st.stop()

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Verdict", report.verdict)
    c2.metric("Risk Score", f"{report.risk_score} / 100")
    c3.metric("Total Findings", str(len(report.findings)))
    c4.metric("Latency", f"{report.latency_ms} ms")

    st.subheader("Line-Anchored Findings")
    if not report.findings:
        st.success("Zero issues found — PR is clean and approved!")
    else:
        for f in report.findings:
            with st.expander(f"[{f.severity.upper()}] {f.rule_id} | {f.file_path}:L{f.line} — {f.title}", expanded=True):
                st.markdown(f"**Category:** `{f.category}` | **Engine:** `{f.source}`")
                st.markdown(f"**Explanation:** {f.explanation}")
                if f.suggested_fix:
                    st.code(f.suggested_fix, language="text")

    st.subheader("GitHub-Ready Markdown Review Comment")
    md_out = format_markdown_review(report)
    st.code(md_out, language="markdown")
