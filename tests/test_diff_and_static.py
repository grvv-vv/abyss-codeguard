"""Unit tests for unified Git diff parsing and OWASP + Python/C AST static analyzers."""

from pr_sentinel.diff_parser import parse_unified_diff
from pr_sentinel.static_analyzer import analyze_file_static


def test_parse_unified_diff_tracks_exact_line_numbers_and_skips_lockfiles():
    diff = """diff --git a/package-lock.json b/package-lock.json
--- a/package-lock.json
+++ b/package-lock.json
@@ -1,1 +1,2 @@
+{"lock": true}
diff --git a/app/service.py b/app/service.py
--- a/app/service.py
+++ b/app/service.py
@@ -10,2 +10,4 @@
 existing = 1
-old_val = 2
+new_val = 3
+next_val = 4
"""
    files = parse_unified_diff(diff)
    assert len(files) == 1
    assert files[0].file_path == "app/service.py"
    assert files[0].language == "python"
    assert files[0].removed_count == 1
    assert [(dl.line_number, dl.content) for dl in files[0].added_lines] == [
        (11, "new_val = 3"),
        (12, "next_val = 4"),
    ]


def test_static_analyzer_catches_python_owasp_and_ast_issues():
    diff = """diff --git a/auth.py b/auth.py
--- a/auth.py
+++ b/auth.py
@@ -1,1 +1,10 @@
+SECRET = "AIzaSyD9876543210abcdefghijklmnopqrstuv"
+def login(cursor, user, roles=[]):
+    cursor.execute(f"SELECT * FROM users WHERE name = '{user}'")
+    try:
+        return subprocess.run(f"id {user}", shell=True)
+    except:
+        return None
"""
    fd = parse_unified_diff(diff)[0]
    findings = analyze_file_static(fd)
    rule_ids = {f.rule_id for f in findings}
    assert {"SEC001", "SEC002", "SEC003", "BUG001", "AST001"}.issubset(rule_ids)


def test_static_analyzer_catches_unsafe_c_buffer_overflow_and_ignores_comments():
    diff = """diff --git a/net.c b/net.c
--- a/net.c
+++ b/net.c
@@ -1,1 +1,5 @@
+// strcpy(buf, src) in comment must be ignored
+void parse(char *src) {
+    char buf[32];
+    strcpy(buf, src);
+}
"""
    fd = parse_unified_diff(diff)[0]
    findings = analyze_file_static(fd)
    assert len(findings) == 1
    assert findings[0].rule_id == "C001"
    assert findings[0].line == 4
