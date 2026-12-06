"""Deterministic OWASP security & Python/C AST static analyzer (runs in <5ms, zero LLM needed)."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass

from pr_sentinel.schemas import Category, FileDiff, ReviewFinding, Severity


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


STATIC_RULES: tuple[StaticRule, ...] = (
    StaticRule(
        rule_id="SEC001",
        severity="critical",
        category="security",
        title="Hardcoded API key or credential detected",
        explanation="Committing secrets or API keys directly in source code risks immediate account compromise.",
        suggested_fix="Move secrets to environment variables loaded via `.env` / secret manager and rotate the exposed key.",
        pattern=re.compile(
            r"(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk-[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_\-]{30,}"
            r"|AQ\.[A-Za-z0-9_\-]{30,}|(?:api_key|secret_key|password|passwd|db_password)\s*=\s*['\"][^'\"$]{8,}['\"])",
            re.IGNORECASE,
        ),
    ),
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
        explanation="`eval()`, `exec()`, `pickle.loads()`, or unsafe `yaml.load()` can execute arbitrary attacker payloads.",
        suggested_fix="Replace with `ast.literal_eval()`, `json.loads()`, or `yaml.safe_load()`.",
        pattern=re.compile(
            r"\b(?:eval\s*\(|exec\s*\(|pickle\.loads\s*\(|yaml\.load\s*\((?![^)]*SafeLoader))"
        ),
        languages=frozenset({"python"}),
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


def _analyze_python_ast(file_diff: FileDiff) -> list[ReviewFinding]:
    """Run Python AST checks on added function signatures (e.g., mutable default args)."""
    findings: list[ReviewFinding] = []
    if file_diff.language != "python":
        return findings

    for diff_line in file_diff.added_lines:
        stripped = diff_line.content.strip()
        if not stripped.startswith(("def ", "async def ")):
            continue
        snippet = stripped if stripped.endswith(":") else f"{stripped}:"
        try:
            tree = ast.parse(f"{snippet}\n    pass\n")
        except SyntaxError:
            continue

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
                if any(isinstance(default, (ast.List, ast.Dict, ast.Set)) for default in defaults):
                    findings.append(
                        ReviewFinding(
                            file_path=file_diff.file_path,
                            line=diff_line.line_number,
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
    return findings


def analyze_file_static(file_diff: FileDiff) -> list[ReviewFinding]:
    """Run all deterministic OWASP regex rules and Python AST checks on one FileDiff."""
    findings: list[ReviewFinding] = []

    for diff_line in file_diff.added_lines:
        # Ignore pure comments to avoid false positives
        stripped = diff_line.content.strip()
        if stripped.startswith(("#", "//", "/*", "*")):
            continue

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

    findings.extend(_analyze_python_ast(file_diff))
    return findings
