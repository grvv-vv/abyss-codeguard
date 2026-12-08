"""Deterministic OWASP security & multi-line Python/JS/C AST static analyzer (<5ms, zero LLM)."""

from __future__ import annotations

import ast
import re
import textwrap
from dataclasses import dataclass

from pr_sentinel.schemas import Category, DiffLine, FileDiff, ReviewFinding, Severity


@dataclass(frozen=True)
class StaticRule:
    rule_id: str
    severity: Severity
    category: Category
    title: str
    explanation: str
    suggested_fix: str
    pattern: re.Pattern[str]
    languages: frozenset[str] | None = None


HIGH_ENTROPY_KEY_RE = re.compile(
    r"(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk-[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_\-]{30,}|AQ\.[A-Za-z0-9_\-]{30,})"
)
GENERIC_SECRET_ASSIGN_RE = re.compile(
    r"(?:api_key|secret_key|password|passwd|db_password)\s*=\s*['\"]([^'\"$]{8,})['\"]",
    re.IGNORECASE,
)
DUMMY_SECRET_MARKERS = ("test", "dummy", "fake", "example", "mock", "sample", "placeholder", "changeme")


STATIC_RULES: tuple[StaticRule, ...] = (
    StaticRule(
        rule_id="SEC002",
        severity="critical",
        category="security",
        title="Potential SQL Injection via dynamic query formatting",
        explanation="Interpolating untrusted input into SQL statements via f-strings, `%`, or `+` enables SQL injection.",
        suggested_fix="Use parameterized queries (e.g., `cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))`).",
        pattern=re.compile(
            r"\.execute\(\s*(?:f['\"]|['\"][^'\"]*(?:SELECT|INSERT|UPDATE|DELETE)[^'\"]*['\"]\s*(?:\+|%|\.format))",
            re.IGNORECASE,
        ),
        languages=frozenset({"python", "javascript", "typescript"}),
    ),
    StaticRule(
        rule_id="SEC003",
        severity="high",
        category="security",
        title="OS Command Injection risk (`shell=True` or `os.system`)",
        explanation="Invoking a system shell with interpolated arguments allows arbitrary command execution.",
        suggested_fix="Pass an argument list to `subprocess.run([...], shell=False, check=True)` without shell expansion.",
        pattern=re.compile(r"\b(?:os\.system\s*\(|subprocess\.[a-zA-Z_]+\([^)]*shell\s*=\s*True)"),
        languages=frozenset({"python"}),
    ),
    StaticRule(
        rule_id="SEC004",
        severity="high",
        category="security",
        title="Unsafe dynamic code execution or deserialization",
        explanation="`eval()`, `exec()`, `new Function()`, `pickle.loads()`, or unsafe `yaml.load()` can execute arbitrary payloads.",
        suggested_fix="Replace with `ast.literal_eval()`, `json.loads()`, `JSON.parse()`, or `yaml.safe_load()`.",
        pattern=re.compile(
            r"\b(?:eval\s*\(|exec\s*\(|new\s+Function\s*\(|pickle\.loads\s*\(|yaml\.load\s*\((?![^)]*SafeLoader))"
        ),
        languages=frozenset({"python", "javascript", "typescript"}),
    ),
    StaticRule(
        rule_id="SEC005",
        severity="medium",
        category="security",
        title="Weak hashing or disabled TLS certificate verification",
        explanation="MD5/SHA1 are cryptographically broken for security use, and `verify=False` exposes MITM attacks.",
        suggested_fix="Use SHA-256/Argon2/bcrypt for hashing and keep TLS verification enabled (`verify=True`).",
        pattern=re.compile(r"(?:hashlib\.(?:md5|sha1)\s*\(|verify\s*=\s*False\b)"),
        languages=frozenset({"python"}),
    ),
    StaticRule(
        rule_id="JS001",
        severity="high",
        category="security",
        title="Cross-Site Scripting (XSS) sink detected",
        explanation="`dangerouslySetInnerHTML`, `.innerHTML =`, or `document.write()` injects unsanitized HTML into the DOM.",
        suggested_fix="Render escaped text nodes or sanitize HTML explicitly with DOMPurify before rendering.",
        pattern=re.compile(r"(?:dangerouslySetInnerHTML|\.innerHTML\s*=|\bdocument\.write\s*\()"),
        languages=frozenset({"javascript", "typescript"}),
    ),
    StaticRule(
        rule_id="C001",
        severity="critical",
        category="security",
        title="Unsafe C buffer function (Buffer Overflow risk)",
        explanation="`gets()`, `strcpy()`, and `sprintf()` do not enforce buffer bounds and allow stack buffer overflows.",
        suggested_fix="Use bounded alternatives: `fgets()`, `strncpy()` / `strlcpy()`, and `snprintf()`.",
        pattern=re.compile(r"\b(?:gets|strcpy|strcat|sprintf)\s*\("),
        languages=frozenset({"c", "cpp"}),
    ),
    StaticRule(
        rule_id="BUG001",
        severity="medium",
        category="bug",
        title="Bare `except:` swallows system signals and hides errors",
        explanation="Catching all exceptions with bare `except:` intercepts KeyboardInterrupt/SystemExit and masks real bugs.",
        suggested_fix="Catch specific exception types (e.g., `except ValueError as exc:`) and log or handle explicitly.",
        pattern=re.compile(r"^\s*except\s*:\s*(?:#.*)?$"),
        languages=frozenset({"python"}),
    ),
)


def _is_test_file(file_path: str) -> bool:
    norm = file_path.replace("\\", "/").lower()
    parts = norm.split("/")
    filename = parts[-1]
    return (
        "tests" in parts
        or "test" in parts
        or filename.startswith("test_")
        or filename.endswith(("_test.py", ".spec.ts", ".test.ts", ".test.js"))
    )


def _check_secrets(file_diff: FileDiff, diff_line: DiffLine) -> ReviewFinding | None:
    """Detect real API key prefixes everywhere, while avoiding dummy password false positives in tests/."""
    text = diff_line.content
    if HIGH_ENTROPY_KEY_RE.search(text):
        return ReviewFinding(
            file_path=file_diff.file_path,
            line=diff_line.line_number,
            severity="critical",
            category="security",
            source="static-rule",
            rule_id="SEC001",
            title="Hardcoded API key or cloud credential detected",
            explanation="Committing live provider API keys directly in source code risks immediate account compromise.",
            suggested_fix="Move secrets to environment variables loaded via `.env` / secret manager and rotate the exposed key.",
        )

    match = GENERIC_SECRET_ASSIGN_RE.search(text)
    if match:
        val_lower = match.group(1).lower()
        if _is_test_file(file_diff.file_path) and any(m in val_lower for m in DUMMY_SECRET_MARKERS):
            return None
        return ReviewFinding(
            file_path=file_diff.file_path,
            line=diff_line.line_number,
            severity="critical",
            category="security",
            source="static-rule",
            rule_id="SEC001",
            title="Hardcoded credential or password detected",
            explanation="Committing hardcoded credentials in source code risks unauthorized access.",
            suggested_fix="Load credentials from environment variables or a secret manager.",
        )
    return None


def _group_contiguous_lines(lines: list[DiffLine]) -> list[list[DiffLine]]:
    if not lines:
        return []
    blocks: list[list[DiffLine]] = [[lines[0]]]
    for dl in lines[1:]:
        if dl.line_number == blocks[-1][-1].line_number + 1:
            blocks[-1].append(dl)
        else:
            blocks.append([dl])
    return blocks


def _is_dynamic_sql_arg(node: ast.AST) -> bool:
    """Return True if a SQL `.execute(...)` argument uses f-strings, `+`/`%`, or `.format()`."""
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    )


def _inspect_python_tree(tree: ast.AST, file_path: str, line_map: dict[int, int]) -> list[ReviewFinding]:
    """Walk parsed Python AST to catch multi-line SQLi, shell=True, and mutable default arguments."""
    findings: list[ReviewFinding] = []

    for node in ast.walk(tree):
        node_line = line_map.get(getattr(node, "lineno", 1), next(iter(line_map.values()), 1))

        # 1. Multi-line mutable default arguments (AST001)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
            if any(isinstance(d, (ast.List, ast.Dict, ast.Set)) for d in defaults):
                findings.append(
                    ReviewFinding(
                        file_path=file_path,
                        line=node_line,
                        severity="medium",
                        category="bug",
                        source="ast-analyzer",
                        rule_id="AST001",
                        title=f"Mutable default argument in `{node.name}()`",
                        explanation=(
                            "Default list/dict/set arguments are instantiated once at function definition "
                            "and shared across all calls, causing subtle state-leak bugs."
                        ),
                        suggested_fix="Default to `None` and initialize inside the function body (`items = [] if items is None else items`).",
                    )
                )

        # 2. Multi-line dangerous calls (SEC002 SQLi, SEC003 shell=True)
        if isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "execute"
                and node.args
                and _is_dynamic_sql_arg(node.args[0])
            ):
                findings.append(
                    ReviewFinding(
                        file_path=file_path,
                        line=node_line,
                        severity="critical",
                        category="security",
                        source="ast-analyzer",
                        rule_id="SEC002",
                        title="Potential SQL Injection via dynamic query formatting",
                        explanation="Interpolating untrusted input into SQL statements inside `.execute(...)` enables SQL injection.",
                        suggested_fix="Use parameterized queries (e.g., `cursor.execute('SELECT * FROM orders WHERE id = %s', (oid,))`).",
                    )
                )

            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "subprocess"
            ):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        findings.append(
                            ReviewFinding(
                                file_path=file_path,
                                line=node_line,
                                severity="high",
                                category="security",
                                source="ast-analyzer",
                                rule_id="SEC003",
                                title="OS Command Injection risk (`subprocess(..., shell=True)`)",
                                explanation="Passing `shell=True` to `subprocess` allows arbitrary command injection via shell expansion.",
                                suggested_fix="Pass an argument list with `shell=False` and avoid shell interpolation.",
                            )
                        )
    return findings


def _analyze_python_blocks(file_diff: FileDiff) -> list[ReviewFinding]:
    """Run hunk-level Python AST analysis across multi-line blocks with partial-block fallback."""
    if file_diff.language != "python" or not file_diff.added_lines:
        return []

    findings: list[ReviewFinding] = []
    for block in _group_contiguous_lines(file_diff.added_lines):
        raw_code = "\n".join(dl.content for dl in block)
        dedented = textwrap.dedent(raw_code)
        line_map = {idx + 1: dl.line_number for idx, dl in enumerate(block)}

        try:
            tree = ast.parse(dedented)
            findings.extend(_inspect_python_tree(tree, file_diff.file_path, line_map))
            continue
        except SyntaxError:
            pass

        # Fallback for partial diff hunks: parse individual multi-line def headers cleanly
        idx = 0
        while idx < len(block):
            stripped = block[idx].content.strip()
            if stripped.startswith(("def ", "async def ")):
                header_parts = [stripped]
                start_line = block[idx].line_number
                end_idx = idx
                while not header_parts[-1].endswith(":") and end_idx + 1 < len(block) and end_idx - idx < 8:
                    end_idx += 1
                    header_parts.append(block[end_idx].content.strip())
                joined = " ".join(header_parts)
                if not joined.endswith(":"):
                    joined += ":"
                try:
                    stub_tree = ast.parse(f"{joined}\n    pass\n")
                    findings.extend(_inspect_python_tree(stub_tree, file_diff.file_path, {1: start_line}))
                except SyntaxError:
                    pass
                idx = end_idx + 1
            else:
                idx += 1

    return findings


def analyze_file_static(file_diff: FileDiff) -> list[ReviewFinding]:
    """Run deterministic OWASP regex rules, multi-line Python AST analysis, and JS/C security checks."""
    findings: list[ReviewFinding] = []

    for diff_line in file_diff.added_lines:
        stripped = diff_line.content.strip()
        if stripped.startswith(("#", "//", "/*", "*")):
            continue

        secret_hit = _check_secrets(file_diff, diff_line)
        if secret_hit is not None:
            findings.append(secret_hit)

        for rule in STATIC_RULES:
            if rule.languages is not None and file_diff.language not in rule.languages:
                continue
            if rule.pattern.search(diff_line.content):
                findings.append(
                    ReviewFinding(
                        file_path=file_diff.file_path,
                        line=diff_line.line_number,
                        severity=rule.severity,
                        category=rule.category,
                        source="static-rule",
                        rule_id=rule.rule_id,
                        title=rule.title,
                        explanation=rule.explanation,
                        suggested_fix=rule.suggested_fix,
                    )
                )

    findings.extend(_analyze_python_blocks(file_diff))

    # Deduplicate findings across single-line regex and multi-line AST passes
    deduped: list[ReviewFinding] = []
    seen: set[tuple[str, int, str]] = set()
    for f in findings:
        key = (f.file_path, f.line, f.rule_id)
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    return deduped
