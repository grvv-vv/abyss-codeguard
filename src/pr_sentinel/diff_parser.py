"""Unified Git diff parser mapping added lines to exact target-file line numbers."""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from pr_sentinel.schemas import DiffLine, FileDiff

HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

SKIPPED_FILENAMES = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "uv.lock",
    }
)

EXT_TO_LANG = {
    ".py": "python",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".js": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".jsx": "javascript",
    ".go": "go",
    ".java": "java",
    ".sql": "sql",
    ".sh": "bash",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".json": "json",
    ".dockerfile": "dockerfile",
}


def detect_language(file_path: str) -> str:
    name = PurePosixPath(file_path).name.lower()
    if name == "dockerfile":
        return "dockerfile"
    suffix = PurePosixPath(file_path).suffix.lower()
    return EXT_TO_LANG.get(suffix, "text")


def parse_unified_diff(diff_text: str) -> list[FileDiff]:
    """Parse standard unified git diff text into structured FileDiff entries."""
    files: list[FileDiff] = []
    current_path: str | None = None
    added_lines: list[DiffLine] = []
    removed_count = 0
    raw_lines: list[str] = []
    new_line_no = 0
    in_hunk = False

    def flush() -> None:
        nonlocal current_path, added_lines, removed_count, raw_lines
        if current_path and PurePosixPath(current_path).name not in SKIPPED_FILENAMES:
            files.append(
                FileDiff(
                    file_path=current_path,
                    language=detect_language(current_path),
                    added_lines=added_lines,
                    removed_count=removed_count,
                    raw_hunks="\n".join(raw_lines),
                )
            )
        current_path = None
        added_lines = []
        removed_count = 0
        raw_lines = []

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            flush()
            in_hunk = False
            continue

        if line.startswith("+++ "):
            target = line[4:].strip()
            if target == "/dev/null":
                current_path = None
            else:
                current_path = target.removeprefix("b/")
            continue

        if line.startswith("--- "):
            continue

        hunk_match = HUNK_HEADER_RE.match(line)
        if hunk_match:
            new_line_no = int(hunk_match.group(1))
            in_hunk = True
            raw_lines.append(line)
            continue

        if not in_hunk or current_path is None:
            continue

        raw_lines.append(line)
        if line.startswith("+") and not line.startswith("+++"):
            added_lines.append(DiffLine(line_number=new_line_no, content=line[1:]))
            new_line_no += 1
        elif line.startswith("-") and not line.startswith("---"):
            removed_count += 1
        elif line.startswith(" "):
            new_line_no += 1

    flush()
    return files
