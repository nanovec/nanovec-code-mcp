# NanoVec MCP (`nanovec-mcp`)

<p>
  <a href="https://www.npmjs.com/package/nanovec-mcp"><img src="https://img.shields.io/npm/v/nanovec-mcp?color=10B981&label=npm" alt="npm version" /></a>
  <a href="https://nodejs.org/"><img src="https://img.shields.io/badge/node-%3E%3D18-38BDF8" alt="Node.js 18+" /></a>
  <a href="./package.json"><img src="https://img.shields.io/badge/dependencies-0-10B981" alt="Zero Dependencies" /></a>
  <a href="#why-nanovec"><img src="https://img.shields.io/badge/languages-15-A78BFA" alt="15 Languages" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License" /></a>
  <a href="https://glama.ai/mcp/servers/nanovec/nanovec-code-mcp"><img src="https://glama.ai/mcp/servers/nanovec/nanovec-code-mcp/badges/score.svg" alt="Glama MCP Score" /></a>
</p>

**Cut AI coding input tokens by ~15–30% on everyday multi-file tasks (and up to ~70% on heavy exploration runs) so your session limits last longer.** You typed one sentence — yet your coding agent ran `grep` and read half the repo to answer it. Those files stay in context and get re-sent on every later turn, burning rate limits and diluting accuracy as the session grows.

NanoVec replaces blind search-and-read loops with a single call-graph and concept-search query for **Claude Code, Cursor, OpenAI Codex CLI, OpenCode, and Antigravity**. No Docker, no GPU, and zero npm dependencies — Node.js 18+ is all you need.

<p>
  <img src="https://raw.githubusercontent.com/nanovec/nanovec-code-mcp/main/docs/nanovec-benchmark-comparison.png" alt="NanoVec MCP vs Ripgrep 550B & 35B Multi-Turn Benchmark" width="100%" />
</p>

## Quick Setup (1 Command — No Signup to Try)

Run inside your repository:

```bash
npx -y nanovec-mcp@latest setup
```

For Antigravity (or install via the bundled [Antigravity Plugin](./antigravity-plugin/README.md)):

```bash
npx -y nanovec-mcp@latest setup --client antigravity
```

Want to see exactly what would be synced before connecting? Preview locally with zero network calls:

```bash
npx -y nanovec-mcp@latest --dry-run --root .
```

> **Note**: Any UTF-8 text file not excluded by `.gitignore`, `.nanovecignore`, or the local secret filter (including `.md` notes and config files) is eligible for sync — if your repository contains sensitive documents, exclude them in `.nanovecignore` and verify with `--dry-run` first.

`setup` configures `nanovec-mcp@stable` by default (pass `--pin` to lock the exact version or `--floating` for `@latest`) and appends concise AI usage rules (`AGENTS.md` / `CLAUDE.md`) without touching your existing servers. API keys are stored outside your repo in `~/.nanovec/credentials.json` (`0600`) — never in git-tracked project files.

Check your saved tokens and remaining quota anytime, including in keyless guest mode:

```bash
npx -y nanovec-mcp@latest stats
```

## Benchmark Results (Multi-Turn Agent Runs)

Evaluated head-to-head against a standard `rg` + file-read baseline on unseen real-world OSS repositories (`celery`, `prometheus`, `vite` — 6 smoke tasks covering safe deletion, negative lexical checks, generic symbol disambiguation, multi-hop tracing, refactoring, and dynamic dispatch):

| Model & Budget | Total Input Tokens | Median Input Tokens | Zero-Miss Accuracy (5 scorable) | Lines Read | Total Wall Time |
| --- | --- | --- | --- | --- | --- |
| **550B MoE** (`Nemotron-3-Ultra`, 25 turns) | **-74.1%** (4.77M → 1.24M) | **-75.7%** (752K → 182K) | **20% → 80%** (1/5 → 4/5, **4.0×**) | **-99.8%** (17,644 → 42) | **-35.5%** (623s → 402s) |
| **35B Local MoE** (`Qwen4 35B-A3B Q5`, 15 turns) | **-69.4%** (2.24M → 685K) | **-90.0%** (339K → 34K) | **40% → 80%** (2/5 → 4/5, **2.0×**) | — | **-35.8%** (median **-58.2%**) |

- On the 550B run, NanoVec reduced input tokens on **6/6 tasks** (up to **-99.2%** on `celery-safedel-01` and **-97.9%** on `vite-neg-lex-01`).
- Honest caveats: both arms scored 0% on `celery-neg-dyn-01` (dynamic runtime dispatch) and failed `git apply` on `celery-refactor-01`; actual savings vary by repository and task.
- Read the full methodology and per-task breakdown: [Dev.to Benchmark Write-up (EN)](https://dev.to/nanovecdev/90-fewer-tokens-2x-accuracy-benchmarking-a-zero-disk-call-graph-mcp-against-ripgrep-on-50a2) | [Zenn ベンチマーク解説 (JP)](https://zenn.dev/warifu_dev/articles/1e7748eeaea487) | [Single-Call Payload & 5-Language Benchmark](./docs/PUBLIC_OSS_BENCHMARK.md)

### 5 Statically Typed Languages Benchmark (`nanovec_hybrid` 4-tool vs `ripgrep 16.0.0`)

Measured with local LLM `Qwen4-35B-A3B-UD-Q5_K_XL` (honest real-world runs comparing 4-tool `nanovec_hybrid` against native `ripgrep 16.0.0`):

| Language & Repository | Tasks | Input Tokens | Cost / Wall Time | Lines Read (Median) | Accuracy / Hallucinations |
| :--- | ---: | :--- | :--- | :--- | :--- |
| **TypeScript** (`vitejs/vite`) | 13 | **-29.6%** | — | — | — |
| **Rust** (`BurntSushi/ripgrep`) | 8 | **-22.2%** (median **-39.2%**) | Cost **-22.5%** / Time **-18.5%** | **-54.6%** (295 → 134) | — |
| **C#** (`serilog/serilog`) | 8 | **-18.4%** | Cost **-23.6%** | **-25.6%** (125 → 93) | Mean F1 **+12.5pt** (70.8% → 83.3%) / Hallucinations **-57%** (7 → 3) |
| **Go** (`prometheus/prometheus`) | 13 | **-15.0%** | — | — | — |
| **Rattle** (`anthropics/rattle/compiler`) | 8 | Median **-23.6%** (29,415 → 22,479)\* | Cost **-6.5%** ($0.6756 → $0.6314) / Time **-16.2%** (218.26s → 182.91s) | **-55.5%** (220 → 98) | Mean F1 **100.0%** / Zero-Miss **100.0%** / Hallucinations **0** |

\* **Rattle honest note**: Across all 8 tasks combined, total Input Tokens was **+3.1%** due to 1 outlier task where the agent did not invoke NanoVec; across the remaining 7 tasks, total Input Tokens changed by **-19.3%** and Cost by **-25.8%**.

## Why NanoVec

1. **Your limits last longer** — Lean 4-tool default profile (**`~746 tok`** / `2,983 chars` schema in `v0.9.38`) cuts input tokens by **15–30%** across 5 statically typed languages vs. `ripgrep 16.0.0`, and up to **~69–74% total** (**-75.7% to -90.0% median**) on heavy multi-turn exploration smoke tasks.
2. **Find the right code in 1 call** — Search English codebases in **English, Japanese, Chinese, Korean, Spanish, French, German, and more**, and jump straight to the matching functions.
3. **Static call graphs & pre-edit impact across 15 languages** — One call lists callers, callees, references, and affected test files across `Python`, `TypeScript`, `JavaScript`, `Go`, `Rust`, `Rattle (.rt)` (symbol extraction & cross-file call graphs), `Blood (.blood)`, `Java`, `C#`, `C`, `C++`, `PHP`, `Ruby`, `Kotlin`, and `Swift`.

## Pricing

| Plan | Calls / month | Max Repo Size | Price |
| --- | ---: | ---: | --- |
| Guest (no signup) | 100 | 10 MB | Free |
| Free (GitHub/Google sign-in, no card) | 1,000 | 10 MB | Free |
| Pro | 10,000 | 50 MB | $9/month |

Get a free key at https://nanovec.dev/#pricing and save it outside git, without leaving it in your shell history:

```bash
printf '%s\n' "nv_live_YOUR_API_KEY" | npx -y nanovec-mcp@latest setup --key-stdin
```

## How It Works

- **Default profile (`--profile core`, 4 tools, `~746 tok` schema)** — `code_search(query, top_k=3, path_prefix, lang, kind)`, `code_impact(target, path, receiver, max_hops, verbose)`, `call_graph(symbol, direction, depth, lang, path, max_results, max_chars)`, and local `code_read_range(path, start_line, end_line, force_full)` (with `--root auto`, `root` is also exposed). `code_search` returns ranked locations and a focused top-1 snippet by default, while `grep` remains preferred for simple 1-word literal lookups.
- **Full profile (`--profile full`, 16 tools)** — Adds `code_symbol`, `code_grep`, `workspace_brief`, `workspace_overview`, `workspace_tree`, `code_outline`, `code_references`, `code_audit`, `code_check`, `code_idioms`, `project_memory`, and `workspace_sync`.
- **Versioning** — `nanovec-mcp` (CLI/npm client package, install with `npx -y nanovec-mcp@latest`) and the cloud analysis engine (`NanoVec Engine`, reported via `/v1/health`) follow independent semantic versions.
- **Local where it counts** — `code_read_range` and `code_check` run 100% locally and use zero cloud quota.

## Security & Privacy

- **Secrets are blocked locally, before upload (best-effort).** The client respects `.gitignore` / `.nanovecignore`, scans file paths and contents for credentials (`.env` files, private keys, cloud/API tokens, database URLs, network-device CLI passwords, and more), and excludes files containing detected literal secrets **in full** from upload, search, and local `code_read_range`. Note that pattern-based secret filtering (including network-device CLI configs) is **best-effort and not a 100% guarantee** — always review with `--dry-run` and exclude sensitive configs/docs in `.nanovecignore`.
- **Zero-disk server storage.** Indexes live in server memory only (`0 B` stored on server disk) and are wiped after 60 minutes of inactivity or immediately via `nanovec-mcp purge`.
- **No human access & no code in logs.** Source code is never written to server logs or telemetry, and operators do not inspect or access customer source code held in ephemeral memory.
- **Workspace boundaries are enforced.** The client refuses to scan the filesystem root or your home directory by default, rejects paths that escape the configured `--root`, requires HTTPS (`redirect: "error"`) for non-loopback endpoints, and quarantines suspicious instruction lines in returned code snippets.
- **Zero external npm dependencies.** The client is built only on Node.js built-ins, so you can audit it in minutes.
- **Guest isolation.** Each guest client is isolated from other guests, including behind shared corporate NAT. See [Privacy Policy](https://nanovec.dev/privacy).

## Manual Configuration

If you prefer to configure your client yourself instead of running `setup`:

**Claude Code (`.mcp.json`) / Cursor (`.cursor/mcp.json`)**

```json
{
  "mcpServers": {
    "nanovec-code": {
      "command": "npx",
      "args": ["-y", "nanovec-mcp@latest", "--root", "."]
    }
  }
}
```

**OpenAI Codex CLI (`~/.codex/config.toml`)**

```toml
[mcp_servers.nanovec-code]
command = "npx"
args = ["-y", "nanovec-mcp@latest", "--root", "."]
```

**OpenCode (`opencode.json`)**

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "nanovec-code": {
      "type": "local",
      "command": ["npx", "-y", "nanovec-mcp@latest", "--root", "."],
      "enabled": true
    }
  }
}
```

**Claude Code CLI**

```bash
claude mcp add nanovec-code -- npx -y nanovec-mcp@latest --root .
```

After manual configuration, add the agent rules once so your AI actively uses NanoVec:

```bash
npx -y nanovec-mcp@latest init-rules
```

## Glama MCP Server Listing

<a href="https://glama.ai/mcp/servers/nanovec/nanovec-code-mcp">
  <img width="380" height="200" src="https://glama.ai/mcp/servers/nanovec/nanovec-code-mcp/badges/card.svg" alt="NanoVec MCP server" />
</a>

Visit the [NanoVec MCP listing on Glama](https://glama.ai/mcp/servers/nanovec/nanovec-code-mcp) to browse the server's tools, check its quality score, or test it online with the [MCP Inspector](https://glama.ai/mcp/inspector).

## 日本語サマリー

- **特長**: Claude Code / Cursor / Codex / OpenCode / Antigravity の入力トークン消費を抑え、上限を長持ちさせるゼロディスク Call-Graph MCP です。最新の静的型付け 5 言語ベンチマーク（TypeScript / Rust / C# / Go / Rattle）では `ripgrep 16.0.0` に対し入力トークンを **15〜30% 削減**（大規模探索スモーク 6 タスク検証 `celery` / `prometheus` / `vite` では **550Bモデルで入力トークン -74.1%（中央値 -75.7%）・Zero-Miss 精度 20% → 80%（1/5 → 4/5、4.0倍）**、**35Bローカルモデルで入力トークン -69.4%（中央値 -90.0%）・精度 40% → 80%（2/5 → 4/5、2.0倍）**、詳細：[Zenn 記事](https://zenn.dev/warifu_dev/articles/1e7748eeaea487)）を記録しています。Docker / GPU 不要、依存ゼロ、4ツール標準構成（`~746 tok`）で **Rattle (`.rt`)・Blood (`.blood`) を含む 15 言語**に対応します。
- **登録不要・1コマンドで月100回お試し**: リポジトリで `npx -y nanovec-mcp@latest setup` を実行するだけで、MCP設定とAI向けルール追記が完了します（Antigravityは `--client antigravity` または同梱の [Antigravity Plugin](./antigravity-plugin/README.md) に対応）。
- **料金**: Guest 100回/月（登録不要・10 MB）/ Free 1,000回/月（GitHub・Google認証、クレカ不要・10 MB）/ Pro 10,000回/月 $9/月（50 MB）。
- **安心のローカル防御 & No Human Access**: `.env` や秘密鍵、トークン類は送信前にローカルでファイル単位で遮断されます（ネットワーク機器 CLI 設定を含め**ベストエフォートであり完全保証ではない**ため、`--dry-run` と `.nanovecignore` での事前確認を推奨します）。ソースはサーバーのディスクやログに一切保存されず、運営者も閲覧不可（No Human Access）。メモリ上の索引は60分の無操作または `nanovec-mcp purge` で即時消去されます。
- **ライセンス**: MIT License ([LICENSE](./LICENSE)) | Repository: https://github.com/nanovec/nanovec-code-mcp
