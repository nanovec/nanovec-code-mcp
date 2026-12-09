# NanoVec MCP (`nanovec-mcp`)

[![warifudev/nanovec-code-mcp MCP server](https://glama.ai/mcp/servers/warifudev/nanovec-code-mcp/badges/score.svg)](https://glama.ai/mcp/servers/warifudev/nanovec-code-mcp)

**Cut AI coding search tokens by up to 82% for Claude Code, Antigravity, Cursor, Codex & OpenCode** — 1-call edit-impact analysis (`code_impact`), dependency tracing (`call_graph`), and multilingual code search (`code_search`) across **13 programming languages**, with zero Docker, zero GPU, and zero npm dependencies.

![NanoVec MCP vs git grep 15-second comparison demo](https://raw.githubusercontent.com/warifudev/nanovec-code-mcp/main/docs/nanovec-vs-grep-demo-en.gif)

### What NanoVec Does in 3 Points
1. **Find the right code in 1 call**: Search English codebases in **English, Japanese, Chinese, Korean, or European languages** and jump directly to matching functions without multi-turn `grep` loops or whole-file dumps.
2. **See edit impact before changing code**: List callers, references, and affected test files in 1 call across **13 programming languages** (`Python`, `TypeScript`, `JavaScript`, `Go`, `Rust`, `Java`, `C#`, `C`, `C++`, `PHP`, `Ruby`, `Kotlin`, `Swift`).
3. **Make your AI usage limits last longer**: Cuts exploration tokens by up to **82%** with a 4-tool default profile (`359 tok` schema), local secret blocking, and `0 B` persisted on server disk.

---

- **1-Command Setup — Try 100 Calls/Month With NO Signup**:
  ```bash
  npx -y nanovec-mcp@latest setup
  ```
  *(For Antigravity, pass `--client antigravity`.)*  
  For supply-chain safety, `setup` automatically pins the installed version inside your project MCP config (`.mcp.json` / `.cursor/mcp.json` / `opencode.json` / `.codex/config.toml` / `~/.gemini/antigravity/mcp_config.json`; pass `--floating` if you prefer `@latest` in config) **and** appends concise AI usage rules (`AGENTS.md` / `CLAUDE.md`) without touching existing servers. API keys are saved strictly outside your repo in `~/.nanovec/credentials.json` (`0600`) — **never written in plaintext to git-tracked project files**.
- **Proven on Unseen Public OSS (`gin`, `reqwest`, `hono`)**: **-82.0% net tokens** (including 4-tool schema overhead), **37 → 6 tool turns**, **6/6 (100%) hit rate**, **~1.8 ms** cross-lingual search vs `git grep` + ±20-line reads ([full benchmark](./docs/PUBLIC_OSS_BENCHMARK.md)).
- **Ultra-Lean 4-Tool Default (`359 tok` schema, -75% vs 16-tool profiles)**: Focuses strictly on what plain `grep` cannot do (`code_impact`, `call_graph`, `code_search`, local `code_read_range`) so your agent keeps using native `grep` for simple 1-word lookups.
- **Offline Security Audit (`--dry-run`)**: Verify every file that would sync and every secret blocked locally with 0 network calls.
- **Unlock 3,000 FREE Calls/Month (1-click GitHub/Google, no card)**: https://nanovec.dev/#pricing

---

## Supported Languages

- **13 Programming Languages**: `Python`, `TypeScript`, `JavaScript`, `Go`, `Rust`, `Java`, `C#`, `C`, `C++`, `PHP`, `Ruby`, `Kotlin`, `Swift`
- **Multilingual Natural-Language Queries**: `English`, `日本語`, `中文`, `한국어`, `Español`, `Français`, `Deutsch` & more

---

## Security & Privacy Guarantees

- **0 External npm Dependencies**: Built 100% on Node.js built-ins (`node:fs`, `node:os`, `node:path`, `node:crypto`, `node:child_process`) so you can audit the entire client in minutes.
- **Strict Workspace, Transport & Execution Boundaries**:
  - Refuses to scan filesystem root (`/`, `C:\\`) or user home directory (`~`) by default.
  - Rejects MCP `arguments.root` escapes outside the configured `--root` boundary (mitigating prompt-injection exfiltration of sibling repositories or `~/.nanovec`).
  - Enforces HTTPS for non-loopback `--api-url` endpoints and sets `redirect: "error"` on `fetch()` so 307 redirects cannot replay upload bodies or auth headers to another origin.
  - Strictly enforces `--profile core` (4 tools) at dispatch time; when `code_check` is enabled in `--profile full`, subprocesses receive a minimal allowlisted environment (never inheriting `NANOVEC_API_KEY`, `AWS_*`, or other secrets).
  - Local `code_read_range` blocks `.git/` / `.hg/` / `.svn/` metadata and enforces the exact same secret path & secret content filters as cloud upload.
  - `setup` / `init-rules` refuse to write through symlinks or corrupt unbalanced rule markers.
- **Layered Local Secret Blocking (Path + Content + Network CLI Scan)**:
  - Blocks `.env*`, `.envrc`, `.pgpass`, `.my.cnf`, `kubeconfig`, `.kube/config`, `*.tfstate*`, `*.pem`, `*.key`, `*.ppk`, `*.p12`, `*.pfx`, `*.jks`, `*.kdbx`, `*.ovpn`, `*.jwk`, `*.tfvars`, `id_rsa`, `id_ed25519`, `*secret*`, `*credential*`, `.npmrc`, `.netrc`, `.pypirc`.
  - **Content scanner** inspects file text locally (with whole-file prefilters + `mtime/size` `statCache` for fast repeat scans) and blocks private key headers (PEM / PGP / PuTTY), AWS/GitHub/Stripe/Slack/OpenAI/Anthropic/Google/npm/PyPI/HuggingFace/SendGrid/Age/Azure/JWT/GCP service-account/NanoVec keys, DB & HTTP basic-auth URLs (`https://user:pass@`), ODBC/JDBC `Password=` connection strings, **network device CLI credentials** (Cisco IOS / NEC IX / Yamaha RTX / Juniper / VyOS `password plain`, `administrator password`, `pp auth username`, `ipsec ike pre-shared-key`, `snmp-server community|host|user`, `ntp authentication-key`, `enable secret`, `crypto isakmp key`, `radius/tacacs-server key`, `neighbor ... password`, OSPF/HSRP/`key-string`, `line vty` plain passwords regardless of CR/LF endings), XML `<password>` tags, quoted passphrases, and secret assignments or object/dict literals in configs (`.cfg`/`.conf`/`.cnf`/`.ini`/`.yaml`/`.toml`/`.json`/`.properties`/`.hcl`/`.tf`), scripts, and source code (with strict ISO 639-1 locale protection so `db.yml`/`pg.json` are never skipped).
  - Respects `.git/info/exclude`, **nested `.gitignore`** (`**/`, `[ab]`), and **`.nanovecignore`**, and reports non-UTF-8 files separately in `--dry-run`.
  - **Out-of-repo credential storage & version pinning**: `setup` pins the installed client version by default (or `@latest` with `--floating`) and stores keys strictly in `~/.nanovec/credentials.json` (`0600`).
- **Zero-Disk RAM Server & Per-Client Guest Isolation**: Source files never touch server SSD (`0 B` persisted). In-memory indexes wipe automatically after 60 minutes of inactivity. Guest mode enforces fail-closed per-client `X-Nanovec-Guest-Id` isolation even behind shared corporate NAT.
- **Hybrid Local Execution (0 Cloud Quota)**: `code_read_range` and `code_check` run 100% locally.

---

## Quick Setup (1 Command — No API Key Needed to Try!)

Run inside your repository (preview first with `--dry-run`):

```bash
npx -y nanovec-mcp@latest setup
```

For **Antigravity** (writes `~/.gemini/antigravity/mcp_config.json` with your repository's absolute path):
```bash
npx -y nanovec-mcp@latest setup --client antigravity
```

When ready for **3,000 FREE calls/month**, grab a free key at **https://nanovec.dev/#pricing** and save it outside git (without leaving the key in shell history):

```bash
# Recommended (avoids recording key in shell history):
printf '%s\n' "nv_live_YOUR_API_KEY" | npx -y nanovec-mcp@latest setup --key-stdin

# Or via environment variable:
NANOVEC_API_KEY=nv_live_YOUR_API_KEY npx -y nanovec-mcp@latest setup
```

### Optional: Audit Locally or Configure Manually

Inspect exactly what will be synced before connecting (0 network calls):

```bash
npx -y nanovec-mcp@latest --dry-run --root .
```

Manual config snippets (never paste plaintext API keys into git-tracked files — save your key once to `~/.nanovec/credentials.json` via `setup --key-stdin`, or export `NANOVEC_API_KEY` in your shell):

**Claude Code (`.mcp.json`) / Cursor (`.cursor/mcp.json`)**:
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

**OpenAI Codex CLI (`~/.codex/config.toml`)**:
```toml
[mcp_servers.nanovec-code]
command = "npx"
args = ["-y", "nanovec-mcp@latest", "--root", "."]
```

**OpenCode (`opencode.json`)**:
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

**Claude Code CLI**:
```bash
claude mcp add nanovec-code -- npx -y nanovec-mcp@latest --root .
```

### For Manual Setup Only: Add Agent Rules (`init-rules`)

*(Already handled automatically when you run `npx -y nanovec-mcp@latest setup` above.)* If you configured JSON manually, run this once so your AI agent actively uses NanoVec:

```bash
npx -y nanovec-mcp@latest init-rules
```

Check your saved tokens and remaining monthly quota anytime (works in keyless guest mode too):
```bash
npx -y nanovec-mcp@latest stats
```

---

## Tool Profiles

- **Default (`--profile core`, 4 tools — recommended)**: `code_impact`, `call_graph`, `code_search`, `code_read_range` (local, 0 quota). Simple 1-word exact lookups pair seamlessly with native `grep`.
- **Full (`--profile full`, 16 tools)**: Adds `code_symbol`, `code_grep`, `workspace_brief`, `workspace_overview`, `workspace_tree`, `code_outline`, `code_references`, `code_audit`, `code_check` (local, 0 quota), `code_idioms`, `project_memory`, `workspace_sync`.

---

## Glama MCP Server Listing

<a href="https://glama.ai/mcp/servers/warifudev/nanovec-code-mcp">
  <img width="380" height="200" src="https://glama.ai/mcp/servers/warifudev/nanovec-code-mcp/badges/card.svg" alt="NanoVec MCP server" />
</a>

Visit the [NanoVec MCP listing on Glama](https://glama.ai/mcp/servers/warifudev/nanovec-code-mcp) to:

- browse the server's tools and check its quality score
- test the server online using [MCP Inspector](https://glama.ai/mcp/inspector)

---

## 日本語サマリー

- **特長**: Claude Code・Antigravity・Cursor・Codex の探索トークンを **最大 82% 削減**。Docker / GPU / 重量モデル不要で、**Python / TypeScript / JavaScript / Go / Rust / Java / C# / C / C++ / PHP / Ruby / Kotlin / Swift の 13 言語**に対応し、**修正前の影響調査・呼び出し関係・多言語（日本語・英語・中国語・韓国語など）からのコード検索** を 1 コマンドで追加できます。
- **登録不要・1 コマンドで月 100 回お試し**: リポジトリで `npx -y nanovec-mcp@latest setup` を 1 回実行するだけで、MCP 設定と `AGENTS.md` / `CLAUDE.md` ルール追記が一括完了します（Antigravity は `--client antigravity` 対応）。
- **安心のローカル防御**: `.env` や秘密鍵、Cisco / NEC IX / Yamaha RTX 機器設定、空白入りパスフレーズ、JWT・トークン類をローカルで自動遮断。`--root` 境界保護・ホームディレクトリ誤送信防止・`code_read_range` 秘密遮断も標準装備し、`npx -y nanovec-mcp@latest --dry-run` で送信対象を事前確認できます（サーバーはディスク保存ゼロ・60 分でメモリ消去・共有 NAT 下でも端末単位で完全分離）。
- **無料 3,000 回/月プラン**: 気に入ったら 1 クリック認証（GitHub / Google・クレカ不要）で月 3,000 回へ拡張可能: https://nanovec.dev/
- **ライセンス**: MIT License ([LICENSE](./LICENSE))
