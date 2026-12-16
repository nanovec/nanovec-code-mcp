# NanoVec MCP (`nanovec-mcp`)

[![warifudev/nanovec-code-mcp MCP server](https://glama.ai/mcp/servers/warifudev/nanovec-code-mcp/badges/score.svg)](https://glama.ai/mcp/servers/warifudev/nanovec-code-mcp)

**Make your Antigravity / Claude Code limits last longer.** You typed one sentence — but your agent read half the repo to answer it. Those files don't disappear: they stay in context and get carried through every later turn, so the baggage piles up and your limits melt faster the longer the session runs.

NanoVec breaks that cycle. It finds the right code in one call for Claude Code, Antigravity, Cursor, Codex, and OpenCode, so your agent spends its turns writing code instead of searching for it — and stops dragging the whole repo along.

![NanoVec MCP vs git grep 15-second comparison demo](https://raw.githubusercontent.com/warifudev/nanovec-code-mcp/main/docs/nanovec-vs-grep-demo-en.gif)

## Why NanoVec

1. **Your limits last longer** — In a benchmark on unseen public OSS (`gin`, `reqwest`, `hono`), NanoVec cut single-call search payload tokens by **up to 82.0%** versus `git grep` plus ±20-line reads, with a lean 4-tool default profile (`~419 tok` schema; [full benchmark](./docs/PUBLIC_OSS_BENCHMARK.md); actual savings vary by repo and query).
2. **Find the right code in 1 call** — Search English codebases in **English, Japanese, Chinese, Korean, Spanish, French, German, and more**, and jump straight to the matching functions.
3. **See edit impact before you change code** — One call lists callers, references, and affected test files across **13 programming languages**: `Python`, `TypeScript`, `JavaScript`, `Go`, `Rust`, `Java`, `C#`, `C`, `C++`, `PHP`, `Ruby`, `Kotlin`, `Swift`.

No Docker, no GPU, and zero npm dependencies. Node.js 18+ is all you need.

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

`setup` pins the installed version in your project MCP config (pass `--floating` if you prefer `@latest`) and appends concise AI usage rules (`AGENTS.md` / `CLAUDE.md`) without touching your existing servers. API keys are stored outside your repo in `~/.nanovec/credentials.json` (`0600`) — never in git-tracked project files.

Check your saved tokens and remaining quota anytime, including in keyless guest mode:

```bash
npx -y nanovec-mcp@latest stats
```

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

- **Default profile (`--profile core`, 4 tools)** — `code_search(query, top_k=3, path_prefix, lang, kind)`, `code_impact(target, path, receiver, max_hops, verbose)`, `call_graph(symbol, direction, depth, lang, path, max_results, max_chars)`, and local `code_read_range(path, start_line, end_line, force_full)` (with `--root auto`, `root` is also exposed). `code_search` returns ranked locations and a focused top-1 snippet by default, while `grep` remains preferred for simple 1-word literal lookups.
- **Full profile (`--profile full`, 16 tools)** — Adds `code_symbol`, `code_grep`, `workspace_brief`, `workspace_overview`, `workspace_tree`, `code_outline`, `code_references`, `code_audit`, `code_check`, `code_idioms`, `project_memory`, and `workspace_sync`.
- **Versioning** — `nanovec-mcp` (CLI/npm client package, install with `npx -y nanovec-mcp@latest`) and the cloud analysis engine (`NanoVec Engine`, reported via `/v1/health`) follow independent semantic versions.
- **Local where it counts** — `code_read_range` and `code_check` run 100% locally and use zero cloud quota.

## Security & Privacy

- **Secrets are blocked locally, before upload.** The client respects `.gitignore` / `.nanovecignore`, scans file paths and contents for credentials (`.env` files, private keys, cloud/API tokens, database URLs, network-device CLI passwords, and more), and excludes files containing detected literal secrets **in full** from upload, search, and local `code_read_range`. Run `--dry-run` to verify exactly what would be sent.
- **Your source is not stored on server disk.** Indexes live in server memory only (`0 B` stored on server disk) and are wiped after 60 minutes of inactivity or immediately via `nanovec-mcp purge`.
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

<a href="https://glama.ai/mcp/servers/warifudev/nanovec-code-mcp">
  <img width="380" height="200" src="https://glama.ai/mcp/servers/warifudev/nanovec-code-mcp/badges/card.svg" alt="NanoVec MCP server" />
</a>

Visit the [NanoVec MCP listing on Glama](https://glama.ai/mcp/servers/warifudev/nanovec-code-mcp) to browse the server's tools, check its quality score, or test it online with the [MCP Inspector](https://glama.ai/mcp/inspector).

## 日本語サマリー

- **特長**: Antigravity / Claude Code の上限が長持ちします。あなたは1文しか打っていないのに、エージェントは大量のファイルを読み、その荷物を以後の毎ターン運び続けます。NanoVecはその探索を1回の検索に置き換え、荷物が積み上がるのを止めます。コード探索で消費される単発検索ペイロードを、公開OSSベンチマークで最大82%削減しました。Docker / GPU / 重量モデルは不要で、13言語に対応し、多言語クエリからのコード検索と、修正前の影響調査を1コマンドで追加できます。
- **登録不要・1コマンドで月100回お試し**: リポジトリで `npx -y nanovec-mcp@latest setup` を実行するだけで、MCP設定とAI向けルール追記が完了します（Antigravityは `--client antigravity` または同梱の [Antigravity Plugin](./antigravity-plugin/README.md) に対応）。
- **料金**: Guest 100回/月（登録不要・10 MB）/ Free 1,000回/月（GitHub・Google認証、クレカ不要・10 MB）/ Pro 10,000回/月 $9/月（50 MB）。
- **安心のローカル防御**: `.env` や秘密鍵、トークン類は送信前にローカルでファイル単位で遮断され、`--dry-run` で送信対象を事前確認できます。ソースはサーバーのディスクに保存されず、メモリ上の索引は60分の無操作または `nanovec-mcp purge` で即時消去されます。
- **ライセンス**: MIT License ([LICENSE](./LICENSE))
