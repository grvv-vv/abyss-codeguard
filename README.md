# Abyss-CodeGuard — Autonomous GitHub PR Security & Code Reviewer

[![Live Demo](https://img.shields.io/badge/Live%20Demo-abyss--codeguard.streamlit.app-FF4B4B?logo=streamlit&logoColor=white)](https://abyss-codeguard.streamlit.app/)
[![CI](https://github.com/grvv-vv/abyss-codeguard/actions/workflows/ci.yml/badge.svg)](https://github.com/grvv-vv/abyss-codeguard/actions/workflows/ci.yml)
![Python 3.12](https://img.shields.io/badge/Python-3.12-blue)
![OWASP + AST](https://img.shields.io/badge/Engine-Python%2FC%20AST%20%2B%20JS%20XSS%20%2B%20Gemini-orange)
![FastAPI](https://img.shields.io/badge/API-FastAPI-009688)
![Docker](https://img.shields.io/badge/Container-Docker-2496ED)

**Abyss-CodeGuard** is an autonomous Pull Request security & code auditing engine that parses unified Git diffs into exact line-anchored hunks, executes deterministic **hunk-level Python/C AST & JS/TS XSS OWASP checks** in `< 1 ms`, optionally layers **Google Gemini 3.5 (`gemini-3.5-flash-lite`)** structured semantic review with strict diff-line grounding, computes a quantified **Risk Score (0–100)** + merge verdict (`APPROVE`, `COMMENT`, `REQUEST_CHANGES`), and can publish reviews directly to live GitHub PRs via `--post`.

Built by **Gaurav Chaudhary** ([@grvv-vv](https://github.com/grvv-vv) | `grvv.off@gmail.com`).

---

## System Architecture

```mermaid
flowchart TD
    A["Unified Git Diff / Live GitHub PR API"] --> B["Unified Diff Parser (Exact Line Mapping)"]
    B --> C["Hunk-Level Python/C AST & JS/TS XSS Analyzer (<1ms)"]
    C -->|"SEC001-005, JS001, C001, BUG001, AST001"| D["Gemini 3.5 Structured Reviewer (Optional)"]
    D -->|"Strict Diff-Line Validation + Deduplication"| E["Risk Scorer & Merge Verdict Engine"]
    E --> F["PR Walkthrough + Mermaid + Inline ```suggestion Comments (GitHub Action / CLI / UI)"]
```

### CodeRabbit-Style Features (Zero Paid SaaS Required)
- **Drop-In Auto-PR GitHub Action (`.github/workflows/abyss-codeguard-pr.yml`):** Automatically audits every opened or updated Pull Request using `GITHUB_TOKEN`.
- **Inline Line-Anchored Comments + 1-Click `Commit suggestion`:** Attaches comments straight to exact diff lines in GitHub's *Files Changed* tab with ready-to-commit ` ```suggestion ` fix blocks (`verify=True`, `shell=False`, `yaml.safe_load`, `except Exception as exc:`, env-var secret replacement).
- **Executive PR Walkthrough & Mermaid Impact Map:** Auto-generates a per-file change table (`Clean` / `Comment` / `Action Required`) plus a Mermaid PR impact diagram on every review.

### What It Catches Deterministically (Zero LLM Needed)
- **`SEC001`** (Critical): Hardcoded real secrets (`AKIA`, `ghp_`, `sk-`, `AIza`, `AQ.`) everywhere + credentials in production code (ignores dummy test fixtures inside `tests/` for **0% false positives**)
- **`SEC002`** (Critical): Single-line & **multi-line AST** SQL Injection via dynamic query interpolation inside `.execute(...)`
- **`SEC003`** (High): Single-line & **multi-line AST** OS Command Injection (`subprocess(..., shell=True)`, `os.system(...)`)
- **`SEC004`** (High): Unsafe dynamic execution & deserialization across Python & JS/TS (`eval`, `new Function`, `exec`, `pickle.loads`, unsafe `yaml.load`)
- **`SEC005`** (Medium): Weak crypto (`md5`/`sha1`) & disabled TLS verification (`verify=False`)
- **`JS001`** (High): React/JS/TS Cross-Site Scripting sinks (`dangerouslySetInnerHTML`, `.innerHTML =`, `document.write`)
- **`C001`** (Critical): Unsafe C buffer functions (`gets`, `strcpy`, `strcat`, `sprintf`)
- **`AST001`** (Medium): Single-line & **multi-line** Python AST detection of mutable default arguments (`def fn(x=[]):`)
- **`BUG001`** (Medium): Bare `except:` clauses swallowing signals and masking bugs

---

## Adversarial Security Benchmark Results (15 Pull Requests)

Measured via `python evals/run_eval.py` (full logs in [`evals/results.md`](evals/results.md)):

| Metric | Measured Result |
| :--- | :---: |
| Evaluated PRs | **15** (11 seeded + multi-line AST/XSS adversarial PRs + 4 clean/test-fixture controls) |
| Seeded & Adversarial Vulnerability Recall | **100.0%** |
| Clean & Test-Fixture False Positive Rate | **0.0%** |
| Merge Verdict Accuracy | **100.0%** |
| Median (p50) Audit Latency | **0.18 ms** |

---

## Quickstart

```bash
git clone https://github.com/grvv-vv/abyss-codeguard.git
cd abyss-codeguard

python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
```

### Run CLI, FastAPI Backend, or Streamlit Dashboard
```bash
# Audit any live public GitHub PR from the CLI (add --post with GITHUB_TOKEN to publish review)
abyss-codeguard github grvv-vv/atlasflow 1 --no-llm

# Launch FastAPI server (Swagger UI at http://localhost:8000/docs)
uvicorn api.main:app --reload

# Launch Streamlit interactive dashboard (http://localhost:8501)
streamlit run ui/app.py

# Run lint, tests, and 15-PR adversarial security benchmark
ruff check src api ui evals tests
pytest -v
python evals/run_eval.py
```

---

## Project Structure

```text
abyss-codeguard/
├── src/pr_sentinel/
│   ├── schemas.py             # Strict Pydantic v2 diff, finding, and report models
│   ├── diff_parser.py         # Unified Git diff parser tracking exact new-file lines
│   ├── static_analyzer.py     # Hunk-level Python/C AST + JS/TS XSS + secret analyzer
│   ├── llm_reviewer.py        # Gemini 3.5 structured review with diff-line grounding
│   ├── engine.py              # Risk score (0-100), verdict engine, Markdown renderer
│   ├── github_client.py       # GitHub REST API PR fetcher & live PR review poster
│   └── cli.py                 # `abyss-codeguard` CLI entrypoint (--post supported)
├── api/main.py                # FastAPI (/health, /review/diff, /review/github)
├── ui/app.py                  # Streamlit interactive PR security reviewer
├── evals/                     # 15-PR adversarial security & false-positive benchmark
├── tests/                     # Pytest suite covering diff, AST, XSS, GitHub POST, API
├── .github/workflows/ci.yml   # Automated Ruff + Pytest + 15-PR Benchmark CI
└── Dockerfile
```
