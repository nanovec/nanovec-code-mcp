# NanoVec

Make your AI coding limits last longer. NanoVec gives your agent concept-based
code search and pre-edit impact analysis in a single call, instead of burning
turns on grep loops and whole-file reads.

## What it does

- **Find the right code in 1 call** — ask in English, Japanese, Chinese,
  Korean, or European languages and jump straight to the matching symbol in
  an English codebase.
- **See edit impact before changing code** — callers, references, and
  affected test files across 15 programming languages (including Rattle `.rt` & Blood `.blood`).
- **Stop dead-end searches** — when a feature does not exist in the repo,
  NanoVec says so with calibrated confidence instead of returning misleading
  near-matches.

## Pricing

- **100 calls/month free, no signup, no API key.**
- **1,000 calls/month free** with a 1-click GitHub/Google account link at
  https://nanovec.dev/#pricing — save the key outside your repo with
  `npx -y nanovec-mcp@latest setup --key-stdin` and the plugin picks it up
  automatically.
- Pro ($9/month) for 10,000 calls/month and larger repositories.

## Security

- Secrets (`.env*`, keys, tokens, binaries, `.gitignore`d files) are blocked
  locally before anything is uploaded.
- Each workspace is validated (requiring a project marker such as `.git` or a
  package manifest, while blocking home, credential, and system directories)
  and bound in isolation (up to 4 workspaces per session; reload the MCP
  server to bind a 5th, or set `NANOVEC_ROOT` to pre-bind a single path).
- Indexed code lives only in server RAM — 0 B stored on server disk — and is
  wiped after 60 minutes idle.
- The client is open source with zero npm dependencies:
  https://github.com/nanovec/nanovec-code-mcp

## Requirements

- Node.js 18+ (for `npx`). No Docker required. On Windows, run setup in
  Command Prompt or Git Bash if PowerShell blocks `npx`.
