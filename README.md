# PR-Sentinel — Autonomous GitHub PR Code & Security Reviewer

[![CI](https://github.com/grvv-vv/pr-sentinel-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/grvv-vv/pr-sentinel-ai/actions/workflows/ci.yml)
![Python 3.12](https://img.shields.io/badge/Python-3.12-blue)
![OWASP + AST](https://img.shields.io/badge/Engine-OWASP%20%2B%20AST%20%2B%20Gemini-orange)
![FastAPI](https://img.shields.io/badge/API-FastAPI-009688)
![Docker](https://img.shields.io/badge/Container-Docker-2496ED)

**PR-Sentinel** is an autonomous Pull Request auditing engine that parses unified Git diffs into exact line-anchored hunks, runs deterministic **OWASP security & Python/C AST checks** in `< 2 ms`, optionally layers **Google Gemini 3.5 (`gemini-3.5-flash-lite`)** structured semantic review with strict diff-line validation, and outputs a quantified **Risk Score (0–100)** and merge verdict (`APPROVE`, `COMMENT`, `REQUEST_CHANGES`).

Built by **Gaurav Chaudhary** ([@grvv-vv](https://github.com/grvv-vv) | `grvv.off@gmail.com`).

---

## System Architecture

```mermaid
flowchart TD
    A["Unified Git Diff / Live GitHub PR API"] --> B["Unified Diff Parser (Exact Line Mapping)"]
    B --> C["Deterministic Static & AST Analyzer (<2ms)"]
    C -->|"SEC001-005, C001, BUG001, AST001"| D["Gemini 3.5 Structured Reviewer (Optional)"]
    D -->|"Strict Diff-Line Validation + Deduplication"| E["Risk Scorer & Merge Verdict Engine"]
    E --> F["CLI / FastAPI REST API / Streamlit UI / GitHub Markdown Review"]
```

### What It Catches Deterministically (Zero LLM Needed)
- **`SEC001`** (Critical): Hardcoded API keys & credentials (`AWS`, `GitHub`, `OpenAI`, `Google`, `password=...`)
- **`SEC002`** (Critical): SQL Injection via dynamic query interpolation inside `.execute(...)`
- **`SEC003`** (High): OS Command Injection (`subprocess(..., shell=True)`, `os.system(...)`)
- **`SEC004`** (High): Unsafe dynamic execution & deserialization (`eval`, `exec`, `pickle.loads`, unsafe `yaml.load`)
- **`SEC005`** (Medium): Weak crypto (`md5`/`sha1`) & disabled TLS certificate verification (`verify=False`)
- **`C001`** (Critical): Unsafe C buffer functions (`gets`, `strcpy`, `strcat`, `sprintf`)
- **`AST001`** (Medium): Python AST detection of mutable default arguments (`def fn(x=[]):`)
- **`BUG001`** (Medium): Bare `except:` clauses swallowing signals and masking bugs

---

## Security Benchmark Results (10 Pull Requests)

Measured via `python evals/run_eval.py` (full logs in [`evals/results.md`](evals/results.md)):

| Metric | Measured Result |
| :--- | :---: |
| Evaluated PRs | 10 (7 seeded vulnerability PRs + 3 clean control PRs) |
| Seeded Vulnerability Recall | **100.0%** |
| Clean-PR False Positive Rate | **0.0%** |
| Merge Verdict Accuracy | **100.0%** |
| Median (p50) Audit Latency | **0.16 ms** |

---

## Quickstart

```bash
git clone https://github.com/grvv-vv/pr-sentinel-ai.git
cd pr-sentinel-ai

python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
```

### Run CLI, FastAPI Backend, or Streamlit Dashboard
```bash
# Audit any live public GitHub PR from the CLI
pr-sentinel github grvv-vv/travelbrain-multi-agent 1 --no-llm

# Launch FastAPI server (Swagger UI at http://localhost:8000/docs)
uvicorn api.main:app --reload

# Launch Streamlit interactive dashboard (http://localhost:8501)
streamlit run ui/app.py

# Run lint, tests, and 10-PR security benchmark
ruff check src api ui evals tests
pytest -v
python evals/run_eval.py
```

---

## Project Structure

```text
pr-sentinel-ai/
├── src/pr_sentinel/
│   ├── schemas.py             # Strict Pydantic v2 diff, finding, and report models
│   ├── diff_parser.py         # Unified Git diff parser tracking exact new-file lines
│   ├── static_analyzer.py     # OWASP Top-10 rules + Python AST + C buffer checks
│   ├── llm_reviewer.py        # Gemini 3.5 structured review with diff-line grounding
│   ├── engine.py              # Risk score (0-100), verdict engine, Markdown renderer
│   ├── github_client.py       # GitHub REST API PR fetcher
│   └── cli.py                 # `pr-sentinel` CLI entrypoint
├── api/main.py                # FastAPI (/health, /review/diff, /review/github)
├── ui/app.py                  # Streamlit interactive PR security reviewer
├── evals/                     # 10-PR security & false-positive benchmark
├── tests/                     # Pytest suite covering diff, AST, engine, GitHub, API
├── .github/workflows/ci.yml   # Automated Ruff + Pytest + Benchmark CI
└── Dockerfile
```
