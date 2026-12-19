# nanovec-bench

Deterministic, ablation-controlled 36-task benchmark suite evaluating code-navigation and impact-analysis tools for coding agents across Go, TypeScript, and Python repositories.

## Scope & Fairness Principles

1. **Strong Baseline (No Strawman)**: Arm A (`standard`) gives the agent full `rg` (regex + glob), `glob`, and line-range `read_file`—matching real-world Claude Code defaults.
2. **Ablation Control**: Arm B (`nanovec_search_only`) isolates hybrid search (`code_search` + `code_read_range`) from graph tools (`call_graph` + `code_impact`) in Arm C (`nanovec_full`).
3. **Symmetric File Exclusions (Prometheus Guest-Tier Parity)**: `scripts/setup_repos.py` installs `configs/prometheus.nanovecignore` as both `.nanovecignore` (for NanoVec) and `.ignore` (for `rg`) so Prometheus `v3.17.0` fits cleanly under the `nanovec.dev` Guest 10 MB RAM limit while guaranteeing Arm A and Arm B/C search the exact same file set. Pass `--no-guest-ignore` when benchmarking on a PRO plan.
4. **Why not compare against LSP (`gopls`, `tsserver`, `pyright`)?**
   LSP servers require per-language runtimes, build toolchains, and heavy resident processes. This benchmark explicitly measures what a **zero-dependency, language-agnostic, single-binary search + call-graph layer** adds over standard lexical search (`rg`). In real workflows, users combine `rg` with NanoVec; Arm C omits `rg` strictly to measure isolated tool capability (so Category 5a lexical lookups intentionally show where `rg` remains stronger).
5. **Deterministic Scoring (No LLM-as-a-Judge)**:
   - Categories 1–2 & 5: Exact set matching on normalized `(file, symbol)` pairs (`Zero-Miss Rate`, `Zero-Miss & High-Precision Rate (P>=0.8)`, `Recall`, `Precision`, `F1`).
   - Category 3: Binary safety classification + reachable path set matching.
   - Category 4: Markdown-fence stripping + `git apply` in an isolated worktree + native test suite (`go test`, `pnpm test`, `pytest`) Pass@1.
6. **Contamination Control (Pinned Late-2026 Releases)**:
   - Go: `prometheus/prometheus` `v3.17.0` (`09044a3c117f4690a75518ae0ef591a9c7181939`)
   - TypeScript: `vitejs/vite` `v8.4.2` (`e6dcf986d63006cf31fdaa3dc31fdfa4237f11b6`)
   - Python: `celery/celery` `v5.7.0` (`6fcdbf904d410749ad7676d8ff6b1b25d6e19675`)

## Repository Layout

- `tasks/smoke.jsonl`: 6 verified smoke tasks covering all 5 categories across the 3 repos.
- `tasks/full_36.jsonl`: Full 36-task suite (`prometheus_12.jsonl` + `vite_12.jsonl` + `celery_12.jsonl`).
- `configs/prometheus.nanovecignore`: Verified exclusion rules for Guest-tier parity.
- `run_bench.py`: 3-arm runner with zero-dependency stdio JSON-RPC 2.0 MCP client (`nanovec-mcp --profile core`), Cold/Warm index timing (`index_timings.json`), Prompt Caching, Windows `npx.cmd` resolution, and `--mock` dry-run mode.
- `scorer.py`: Deterministic normalizer, 5-category scorer, diff-fence stripper, hop-depth curve aggregator, and USD cost calculator.
- `scripts/setup_repos.py`: Auto-clones, pins exact SHAs, and installs symmetric `.nanovecignore` / `.ignore`.
- `scripts/verify_ground_truth.py`: Strict JSONL schema & placeholder validator.
- `tests/test_scorer.py`: Unit tests for normalization, diff-fence stripping, anti-hack scoring, and stdio MCP handshake.

## Quickstart

### 1. Verify tests & mock pipeline (zero API cost)

```bash
python -m unittest discover -s tests -v
python scripts/verify_ground_truth.py tasks/full_36.jsonl
python run_bench.py --tasks tasks/smoke.jsonl --mock --out runs/mock_run
python scorer.py --tasks tasks/smoke.jsonl --traces runs/mock_run/traces --dry-run-patch --out runs/mock_run/summary.json
```

### 2. Run live 6-task smoke benchmark (macOS / Linux)

```bash
pip install anthropic
python3 scripts/setup_repos.py --tasks tasks/smoke.jsonl --repos-dir ./repos
export ANTHROPIC_API_KEY="sk-ant-..."
python3 run_bench.py --tasks tasks/smoke.jsonl --repos-dir ./repos --out runs/live_smoke
python3 scorer.py --tasks tasks/smoke.jsonl --traces runs/live_smoke/traces --repos-dir ./repos --out runs/live_smoke/summary.json
```

### 3. Run live 6-task smoke benchmark (Windows PowerShell)

```powershell
pip install anthropic
python scripts/setup_repos.py --tasks tasks/smoke.jsonl --repos-dir .\repos
$env:ANTHROPIC_API_KEY="sk-ant-..."
python run_bench.py --tasks tasks/smoke.jsonl --repos-dir .\repos --out runs\live_smoke
python scorer.py --tasks tasks/smoke.jsonl --traces runs\live_smoke\traces --repos-dir .\repos --out runs\live_smoke\summary.json
```

To run the full 36-task suite, replace `tasks/smoke.jsonl` with `tasks/full_36.jsonl` (168 runs with default `N=3` on the 10-task variance subset; pass `--runs 3` for 324 full runs).
