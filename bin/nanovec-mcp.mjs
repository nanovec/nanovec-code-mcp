#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline/promises";
import { fileURLToPath } from "node:url";
import { CloudClient, DEFAULT_API_URL } from "../src/cloud_client.mjs";
import { resolveApiKey } from "../src/credentials.mjs";
import { CLIENT_VERSION, McpSession, normalizeProfile, serveStdio } from "../src/mcp_stdio.mjs";
import { initAgentRules } from "../src/rules_init.mjs";
import { scanWorkspace } from "../src/scanner.mjs";
import { detectSetupClients, runSetupWizard } from "../src/setup_wizard.mjs";

function printHelp() {
  process.stdout.write(
    [
      `nanovec-mcp v${CLIENT_VERSION} — Zero-dependency MCP client for NanoVec Code Cloud`,
      "",
      "Usage:",
      "  nanovec-mcp setup [--root DIR] [--client auto|claude|cursor|opencode|codex|antigravity|all] [--key KEY | --key-stdin] [--floating | --pin] [--dry-run]",
      "  nanovec-mcp [--root DIR] [--profile core|full] [--api-url URL] [--api-key KEY] [--allow-external-roots] [--strict-secrets]",
      "  nanovec-mcp --dry-run [--root DIR] [--strict-secrets] [--json]",
      "  nanovec-mcp init-rules [--root DIR] [--target auto|agents|claude|cursor|all] [--dry-run]",
      "  nanovec-mcp stats [--api-url URL] [--api-key KEY] [--json]",
      "  nanovec-mcp purge [--root DIR] [--api-url URL] [--api-key KEY] [--json]",
      "",
      "Options:",
      "  --root DIR              Workspace root directory (default: current directory or NANOVEC_ROOT)",
      "  --client NAME           For setup: auto (default), claude, cursor, opencode, codex, antigravity, or all",
      "  --profile NAME          Tool schema profile: core (4 tools, default) or full (16 tools)",
      "  --floating              For setup: write nanovec-mcp@latest instead of default nanovec-mcp@stable",
      "  --pin                   For setup: pin the exact current version (nanovec-mcp@X.Y.Z) instead of @stable",
      "  --key-stdin             For setup: read API key from piped stdin (avoids shell history exposure)",
      "  --allow-external-roots  Allow tool arguments.root outside the configured --root boundary",
      "  --strict-secrets        Redact warn-tier Stage 2 secret candidates (or set NANOVEC_STRICT_SECRETS=1)",
      "  --dry-run               Preview actions/files with 0 writes and 0 network calls",
      "  --target TARGET         For init-rules: auto (default), agents, claude, cursor, or all",
      "  --api-url URL           Cloud endpoint URL (default: NANOVEC_API_URL or built-in endpoint; saved credentials apply only to default endpoint)",
      "  --api-key, --key        NanoVec API key (persisted to ~/.nanovec/credentials.json only during 'setup'; never written to repo)",
      "  --json                  Output JSON for setup, --dry-run, stats, or purge",
      "  -v, --version           Show client version",
      "  -h, --help              Show this help",
      "",
      `Default API URL: ${DEFAULT_API_URL}`,
    ].join("\n") + "\n"
  );
}

const VALUE_OPTIONS = new Set([
  "--root",
  "--api-url",
  "--api-key",
  "--key",
  "--profile",
  "--client",
  "--target",
]);

export function parseArgs(
  argv,
  {
    env = process.env,
    stdinIsTTY = Boolean(process.stdin.isTTY),
    readStdin = () => fs.readFileSync(0, "utf8"),
  } = {}
) {
  let command = "serve";
  let startIdx = 0;
  if (argv[0] === "setup" || argv[0] === "init-rules" || argv[0] === "stats" || argv[0] === "purge") {
    command = argv[0];
    startIdx = 1;
  }

  let root = env.NANOVEC_ROOT || process.cwd();
  let autoBindRoot = false;
  let apiUrl = env.NANOVEC_API_URL || DEFAULT_API_URL;
  let explicitKey = "";
  let keyStdin = false;
  let profile = env.NANOVEC_PROFILE || "core";
  let client = "auto";
  let floating = false;
  let pin = false;
  let allowExternalRoots = false;
  let strictSecrets = env.NANOVEC_STRICT_SECRETS === "1";
  let dryRun = false;
  let jsonOut = false;
  let target = "auto";
  let showHelp = false;
  let showVersion = false;

  for (let i = startIdx; i < argv.length; i += 1) {
    const rawArg = String(argv[i] ?? "");
    let flag = rawArg;
    let inlineVal = null;
    const eqIdx = rawArg.indexOf("=");
    if (rawArg.startsWith("--") && eqIdx > 2) {
      flag = rawArg.slice(0, eqIdx);
      inlineVal = rawArg.slice(eqIdx + 1);
    }

    if (VALUE_OPTIONS.has(flag)) {
      let val;
      if (inlineVal !== null) {
        val = inlineVal;
      } else {
        const next = argv[i + 1];
        if (next === undefined || String(next).startsWith("-")) {
          throw new Error(`Option '${flag}' requires a value.`);
        }
        val = String(next);
        i += 1;
      }
      if (flag === "--root") {
        if (String(val).trim().toLowerCase() === "auto") {
          autoBindRoot = true;
          root = env.NANOVEC_ROOT ? String(env.NANOVEC_ROOT).trim() : "";
        } else {
          autoBindRoot = false;
          root = val;
        }
      }
      else if (flag === "--api-url") apiUrl = val;
      else if (flag === "--api-key" || flag === "--key") explicitKey = val;
      else if (flag === "--profile") profile = val;
      else if (flag === "--client") client = val;
      else if (flag === "--target") target = val;
      continue;
    }

    if (flag === "--key-stdin") {
      keyStdin = true;
    } else if (flag === "--floating") {
      floating = true;
    } else if (flag === "--pin") {
      pin = true;
    } else if (flag === "--allow-external-roots") {
      allowExternalRoots = true;
    } else if (flag === "--strict-secrets") {
      strictSecrets = true;
    } else if (flag === "--dry-run") {
      dryRun = true;
    } else if (flag === "--json") {
      jsonOut = true;
    } else if (flag === "--version" || flag === "-v") {
      showVersion = true;
    } else if (flag === "--help" || flag === "-h") {
      showHelp = true;
    }
  }

  if (keyStdin && !explicitKey) {
    if (stdinIsTTY) {
      throw new Error(
        "--key-stdin cannot read from an interactive TTY; pipe your key via stdin (e.g. printf '%s\\n' \"$KEY\" | npx -y nanovec-mcp@latest setup --key-stdin)."
      );
    }
    try {
      explicitKey = String(readStdin() || "").trim();
    } catch {
      explicitKey = "";
    }
  }

  const apiKey = resolveApiKey({ explicitKey, envKey: env.NANOVEC_API_KEY || "", apiUrl });

  return {
    command,
    root,
    autoBindRoot,
    apiUrl,
    explicitKey,
    apiKey,
    profile: normalizeProfile(profile),
    client,
    floating,
    pin,
    allowExternalRoots,
    strictSecrets,
    dryRun,
    jsonOut,
    target,
    showHelp,
    showVersion,
  };
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

async function main() {
const opts = parseArgs(process.argv.slice(2));

if (opts.showHelp) {
  printHelp();
  process.exit(0);
}

if (opts.showVersion) {
  process.stdout.write(`${CLIENT_VERSION}\n`);
  process.exit(0);
}

if (opts.command === "setup") {
  let selectedClient = opts.client;
  if (selectedClient === "auto" && !opts.dryRun && !opts.jsonOut && process.stdin.isTTY && process.stdout.isTTY) {
    const det = detectSetupClients(fs.realpathSync(opts.root));
    if (det.fallbackAll) {
      const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
      try {
        const answer = await rl.question(
          "No AI coding client detected. Choose client (claude/cursor/codex/opencode/antigravity/all) or press Enter to cancel: "
        );
        const trimmed = answer.trim().toLowerCase();
        if (trimmed) {
          selectedClient = trimmed;
        }
      } finally {
        rl.close();
      }
    }
  }

  const res = runSetupWizard(opts.root, {
    client: selectedClient,
    apiKey: opts.explicitKey || process.env.NANOVEC_API_KEY || "",
    profile: opts.profile,
    floating: opts.floating,
    pin: opts.pin,
    dryRun: opts.dryRun,
  });
  if (!opts.jsonOut) {
    process.stdout.write(
      `[nanovec-mcp v${CLIENT_VERSION}] setup (root=${res.root}, client=${res.client}, profile=${res.profile}, pkg=${res.packageSpec}${res.dryRun ? ", dry-run" : ""})\n`
    );
    if (res.client === "auto") {
      if (res.detected && res.detected.length > 0) {
        const detSummary = res.detected.map((d) => `${d.client} (${d.reasons.join(", ")})`).join(", ");
        process.stdout.write(`  Detected: ${detSummary}\n`);
      } else if (res.noClientDetected) {
        process.stdout.write("  Detected: none (no files written; pass --client claude|cursor|codex|opencode|antigravity|all)\n");
      }
    }
    process.stdout.write(
      `  Mode : ${res.mode === "api_key" ? "API Key configured (stored outside repo in user credentials)" : "Keyless Guest Trial (100 free calls/month, no signup required)"}\n`
    );
    if (res.credentials) {
      process.stdout.write(`  Credentials (0600, NOT git-tracked):\n    - ${res.credentials.path}: ${res.credentials.status}\n`);
    }
    if (res.configs.length > 0) {
      process.stdout.write("  MCP Config (0 plaintext keys written):\n");
      for (const c of res.configs) {
        process.stdout.write(`    - ${c.path}: ${c.status}${c.error ? ` (${c.error})` : ""}\n`);
      }
    }
    if (res.rules.length > 0) {
      process.stdout.write("  Agent Rules:\n");
      for (const r of res.rules) {
        process.stdout.write(`    - ${r.path}: ${r.status}\n`);
      }
    }
    for (const n of res.notices || []) {
      process.stdout.write(`  [NOTE] ${n}\n`);
    }
    for (const w of res.warnings || []) {
      process.stdout.write(`  [WARNING] ${w}\n`);
    }
    if (res.preflight) {
      process.stdout.write(
        `  Workspace Scan: ${res.preflight.sync_file_count} files (${formatBytes(res.preflight.sync_total_bytes)})\n`
      );
      for (const n of res.preflight.notices || []) {
        process.stdout.write(`  [NOTE] ${n}\n`);
      }
      for (const w of res.preflight.warnings || []) {
        process.stdout.write(`  [WARNING] ${w}\n`);
      }
    }
  }

  let health = null;
  if (!res.dryRun && !res.noClientDetected) {
    if (!opts.jsonOut) {
      process.stdout.write("  Checking server connectivity (no code is sent)...\n");
    }
    try {
      const healthClient = new CloudClient({
        apiUrl: opts.apiUrl,
        timeoutMs: 3000,
      });
      const h = await healthClient.getHealth({ maxRetries: 0 });
      health = { ok: true, status: h?.status || "ok", version: h?.version || "" };
    } catch (err) {
      health = { ok: false, error: err?.message || String(err) };
    }
    res.health = health;
  }

  if (opts.jsonOut) {
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } else if (!res.dryRun && !res.noClientDetected) {
    if (health && health.ok) {
      process.stdout.write(
        `  Server Check: OK (${opts.apiUrl}${health.version ? ` v${health.version}` : ""})\n`
      );
      process.stdout.write(
        [
          "",
          "Done! Reload your AI coding client (Claude Code / Cursor / Antigravity / Codex / OpenCode).",
          res.mode === "guest_trial"
            ? `Enjoy 100 free calls/month immediately. When ready for 1,000 FREE calls/month (1-click GitHub/Google): ${opts.apiUrl}/#pricing`
            : `Check your saved tokens anytime: npx -y nanovec-mcp@${CLIENT_VERSION} stats`,
        ].join("\n") + "\n"
      );
    } else {
      process.stdout.write(
        [
          "",
          `[WARNING] Server connectivity check failed (${health ? health.error : "unknown error"}).`,
          `Config files were written, but ${opts.apiUrl} could not be reached. Please check your network/proxy settings.`,
        ].join("\n") + "\n"
      );
    }
  }
  process.exit(res.noClientDetected && !res.dryRun ? 1 : 0);
}

if (opts.command === "init-rules") {
  const res = initAgentRules(opts.root, { target: opts.target, dryRun: opts.dryRun });
  if (opts.jsonOut) {
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } else {
    process.stdout.write(
      `[nanovec-mcp v${CLIENT_VERSION}] init-rules (root=${res.root}, target=${res.target}${res.dryRun ? ", dry-run" : ""})\n`
    );
    for (const f of res.files) {
      process.stdout.write(`  - ${f.path}: ${f.status}\n`);
    }
    if (res.dryRun) {
      process.stdout.write("\nPreview block:\n" + res.ruleBlock + "\n");
    } else {
      process.stdout.write("\nDone! Your AI agent will now prefer code_impact / call_graph / code_search automatically.\n");
    }
  }
  process.exit(0);
}

if (opts.command === "stats") {
  const client = new CloudClient({ apiUrl: opts.apiUrl, apiKey: opts.apiKey });
  try {
    const usage = await client.getUsage();
    const saved = Number(usage.total_saved_tokens || 0);
    const estUsd = ((saved / 1_000_000) * 3.0).toFixed(2);
    const planUpper = String(usage.plan || "guest").toUpperCase();
    if (opts.jsonOut) {
      process.stdout.write(JSON.stringify({ ...usage, estimated_usd_saved: Number(estUsd) }, null, 2) + "\n");
    } else {
      const used = Number(usage.used_calls || 0).toLocaleString();
      const quota = Number(usage.monthly_quota || 0).toLocaleString();
      const lines = [
        `NanoVec Cloud Stats (${usage.key_prefix || "guest"} | plan: ${planUpper})`,
        `  Monthly calls : ${used} / ${quota}`,
        `  Total calls   : ${Number(usage.total_calls || 0).toLocaleString()}`,
        `  Tokens saved  : ${saved.toLocaleString()} tok (~$${estUsd} est. at $3/1M tok)`,
        `  Max repo size : ${usage.max_workspace_mb || 10} MB pure code`,
      ];
      if (planUpper === "GUEST") {
        lines.push(`  Upgrade FREE  : 1,000 calls/mo (1-click GitHub/Google): ${opts.apiUrl}/#pricing`);
      }
      process.stdout.write(lines.join("\n") + "\n");
    }
    process.exit(0);
  } catch (err) {
    process.stderr.write(`Error: ${err.message || err}\n`);
    process.exit(1);
  }
}

if (opts.command === "purge") {
  const client = new CloudClient({ apiUrl: opts.apiUrl, apiKey: opts.apiKey });
  try {
    const res = await client.purgeWorkspace(opts.root);
    if (opts.jsonOut) {
      process.stdout.write(JSON.stringify(res, null, 2) + "\n");
    } else {
      process.stdout.write(`Purged cloud workspace ${res.workspace_id} (status=${res.status}, cache_cleared=${res.cache_cleared})\n`);
    }
    process.exit(0);
  } catch (err) {
    process.stderr.write(`Error: ${err.message || err}\n`);
    process.exit(1);
  }
}

if (opts.dryRun) {
  const scanned = scanWorkspace(opts.root, { strictSecrets: opts.strictSecrets });
  const stage2RedactedCount = scanned.stage2RedactedCount || 0;
  const stage2RedactedFiles = Array.isArray(scanned.stage2RedactedFiles) ? scanned.stage2RedactedFiles : [];
  const stage2Findings = Array.isArray(scanned.stage2Findings)
    ? scanned.stage2Findings.map((f) => ({
        path: f.path,
        line: f.line,
        score: f.score,
        severity: f.severity,
        maskedToken: f.maskedToken,
      }))
    : [];
  const strictSecretsMode = Boolean(scanned.strictSecrets ?? opts.strictSecrets);
  const isStage2Redact = (severity) => {
    const sev = String(severity || "").toLowerCase();
    return sev === "block" || sev === "redact" || sev === "redacted" || sev === "high" || sev === "critical";
  };
  const stage2WarnCount = stage2Findings.filter((f) => !isStage2Redact(f.severity)).length;
  const FREE_PLAN_LIMIT_BYTES = 10 * 1024 * 1024;
  const exceedsFreeLimit = scanned.totalBytes > FREE_PLAN_LIMIT_BYTES;
  const warnings = [];
  const notices = [];
  const syncedRuleFiles = ["AGENTS.md", "CLAUDE.md"].filter((f) => scanned.files.has(f));
  if (syncedRuleFiles.length > 0) {
    notices.push(
      `Agent instruction file(s) (${syncedRuleFiles.join(", ")}) are included in cloud sync; add them to .nanovecignore if they contain private instructions.`
    );
  }
  if (exceedsFreeLimit) {
    warnings.push(
      `Repository size (${formatBytes(scanned.totalBytes)}) exceeds the 10 MB Guest/Free plan limit. Add exclusions to .nanovecignore (e.g. tests/, **/fixtures/, docs/) or upgrade to Pro (50 MB) at https://nanovec.dev/#pricing.`
    );
  }
  if (scanned.testFixtureRatio > 0.5 && scanned.files.size >= 20) {
    warnings.push(
      `High test/fixture ratio (${Math.round(scanned.testFixtureRatio * 100)}%, ${scanned.testFixtureCount}/${scanned.files.size} files). Recommended .nanovecignore entries: tests/, **/fixtures/, **/__snapshots__/`
    );
  }
  if (scanned.blockedProductionFiles.length > 0) {
    warnings.push(
      `${scanned.blockedProductionFiles.length} non-test source file(s) were blocked by local secret scanning (${scanned.blockedProductionFiles.slice(0, 5).map((b) => b.path).join(", ")}).`
    );
  }
  const fileList = Array.from(scanned.files.entries()).map(([p, meta]) => ({
    path: p,
    bytes: meta.bytes,
  }));
  if (opts.jsonOut) {
    process.stdout.write(
      JSON.stringify(
        {
          version: CLIENT_VERSION,
          root: scanned.canonRoot,
          workspace_id: scanned.workspaceId,
          sync_file_count: fileList.length,
          sync_total_bytes: scanned.totalBytes,
          exceeds_free_limit: exceedsFreeLimit,
          free_limit_bytes: FREE_PLAN_LIMIT_BYTES,
          test_fixture_ratio: Number(scanned.testFixtureRatio.toFixed(3)),
          skipped_secrets: scanned.skippedSecrets,
          skipped_by_reason: scanned.skippedByReason,
          blocked_secret_files: scanned.blockedSecretFiles,
          blocked_prod_secret_files: scanned.blockedProductionFiles,
          strict_secrets: strictSecretsMode,
          stage2_redacted_count: stage2RedactedCount,
          stage2_redacted_files: stage2RedactedFiles,
          stage2_findings: stage2Findings,
          warnings,
          files: fileList,
        },
        null,
        2
      ) + "\n"
    );
  } else {
    process.stdout.write(
      [
        `[nanovec-mcp v${CLIENT_VERSION}] --dry-run (0 bytes sent to cloud)`,
        `  Root           : ${scanned.canonRoot}`,
        `  Workspace ID   : ${scanned.workspaceId}`,
        `  Would sync     : ${fileList.length} files (${formatBytes(scanned.totalBytes)} pure text)`,
        `  Secrets blocked: ${scanned.skippedSecrets} (path=${scanned.skippedByReason.secret_path}, content=${scanned.skippedByReason.secret_content}, prod_source=${scanned.blockedProductionFiles.length})`,
        `  Stage 2 guard  : ${stage2RedactedCount} redacted, ${stage2RedactedFiles.length} file(s), ${stage2WarnCount} warning(s), mode=${strictSecretsMode ? "strict" : "default"}`,
        `  Ignored/Skipped: gitignore=${scanned.skippedByReason.gitignore}, nanovecignore=${scanned.skippedByReason.nanovecignore}, default_dirs=${scanned.skippedByReason.skipped_dir}, binary=${scanned.skippedByReason.binary}, non_utf8=${scanned.skippedByReason.non_utf8}, >512KB=${scanned.skippedByReason.too_large}`,
      ].join("\n") + "\n"
    );
    for (const n of notices) {
      process.stdout.write(`  [NOTE] ${n}\n`);
    }
    for (const w of warnings) {
      process.stdout.write(`  [WARNING] ${w}\n`);
    }
    if (scanned.blockedSecretFiles.length > 0) {
      process.stdout.write("\nBlocked secret files (NEVER uploaded):\n");
      for (const b of scanned.blockedSecretFiles) {
        process.stdout.write(`  [BLOCKED] ${b.path} (${b.reason})\n`);
      }
    }
    if (stage2Findings.length > 0) {
      process.stdout.write("\nStage 2 secret guard findings (masked):\n");
      for (const f of stage2Findings) {
        const tag = isStage2Redact(f.severity) ? "[REDACT]" : "[WARN]";
        const scoreStr = Number(f.score ?? 0).toFixed(4);
        process.stdout.write(`  ${tag} ${f.path}:${f.line} score=${scoreStr} token=${f.maskedToken}\n`);
      }
    }
    process.stdout.write("\nFiles that would be synced:\n");
    for (const f of fileList) {
      process.stdout.write(`  ${f.path} (${formatBytes(f.bytes)})\n`);
    }
  }
  process.exit(0);
}

const pluginDirs = opts.autoBindRoot
  ? [process.cwd(), process.env.PLUGIN_ROOT, process.env.PLUGIN_DATA].filter(Boolean)
  : [];

const session = new McpSession({
  defaultRoot: opts.root,
  autoBindRoot: opts.autoBindRoot,
  autoBindOptions: opts.autoBindRoot ? { pluginDirs } : {},
  apiUrl: opts.apiUrl,
  apiKey: opts.apiKey,
  profile: opts.profile,
  allowExternalRoots: opts.allowExternalRoots,
  strictSecrets: opts.strictSecrets,
});

process.stderr.write(
  `[nanovec-mcp-client v${CLIENT_VERSION}] ready (profile=${session.profile}, api=${opts.apiUrl}, root=${session.activeRoot || "auto(unbound)"}, zero-deps)\n`
);

await serveStdio(session, process.stdin, process.stdout);
}

const isDirectRun = (() => {
  try {
    const entryPath = process.argv[1] ? fs.realpathSync(process.argv[1]) : "";
    const selfPath = fs.realpathSync(fileURLToPath(import.meta.url));
    return entryPath === selfPath;
  } catch {
    return false;
  }
})();

if (isDirectRun) {
  main().catch((err) => {
    process.stderr.write(`Error: ${err?.message || err}\n`);
    process.exit(1);
  });
}
