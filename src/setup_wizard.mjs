import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { hasSymlinkInWriteTarget, loadSavedApiKey, saveApiKey } from "./credentials.mjs";
import { CLIENT_VERSION } from "./mcp_stdio.mjs";
import { initAgentRules } from "./rules_init.mjs";
import { scanWorkspace } from "./scanner.mjs";

export const VALID_SETUP_CLIENTS = new Set(["auto", "claude", "cursor", "opencode", "codex", "antigravity", "all"]);

function normalizeSetupClient(raw) {
  const c = String(raw || "auto").trim().toLowerCase();
  return VALID_SETUP_CLIENTS.has(c) ? c : "auto";
}

function buildPackageSpec({ floating = false, pin = false } = {}) {
  if (pin) return `nanovec-mcp@${CLIENT_VERSION}`;
  if (floating) return "nanovec-mcp@latest";
  return "nanovec-mcp@stable";
}

function buildServerEntry({ profile, floating = false, pin = false, rootArg = "." }) {
  // Never write plaintext API keys into git-trackable project MCP configs!
  // Keys are stored strictly outside the repo in ~/.nanovec/credentials.json (0600) or NANOVEC_API_KEY env.
  const args = ["-y", buildPackageSpec({ floating, pin }), "--root", rootArg];
  if (profile === "full") {
    args.push("--profile", "full");
  }
  return {
    command: "npx",
    args,
  };
}

export function getAntigravityMcpConfigPath(overridePath = "", homeDir = "") {
  const clean = String(overridePath || process.env.NANOVEC_ANTIGRAVITY_MCP_CONFIG || "").trim();
  if (clean) return clean;
  const home = homeDir ? path.resolve(homeDir) : os.homedir();
  return path.join(home, ".gemini", "antigravity", "mcp_config.json");
}

export function detectSetupClients(canonRoot, { homeDir = "", env = process.env } = {}) {
  const home = homeDir ? path.resolve(homeDir) : os.homedir();
  const detected = [];

  const cursorReasons = [];
  if (fs.existsSync(path.join(canonRoot, ".cursor"))) cursorReasons.push(".cursor");
  if (fs.existsSync(path.join(home, ".cursor"))) cursorReasons.push("~/.cursor");
  if (cursorReasons.length > 0) detected.push({ client: "cursor", reasons: cursorReasons });

  const codexReasons = [];
  if (fs.existsSync(path.join(canonRoot, ".codex"))) codexReasons.push(".codex");
  if (fs.existsSync(path.join(home, ".codex"))) codexReasons.push("~/.codex");
  if (codexReasons.length > 0) detected.push({ client: "codex", reasons: codexReasons });

  const opencodeReasons = [];
  if (fs.existsSync(path.join(canonRoot, "opencode.json"))) opencodeReasons.push("opencode.json");
  const xdgConfigHome = String(env.XDG_CONFIG_HOME || "").trim();
  const opencodeHomeDir = xdgConfigHome
    ? path.join(xdgConfigHome, "opencode")
    : path.join(home, ".config", "opencode");
  if (fs.existsSync(opencodeHomeDir)) {
    opencodeReasons.push(xdgConfigHome ? "$XDG_CONFIG_HOME/opencode" : "~/.config/opencode");
  }
  if (opencodeReasons.length > 0) detected.push({ client: "opencode", reasons: opencodeReasons });

  const claudeReasons = [];
  if (fs.existsSync(path.join(canonRoot, ".mcp.json"))) claudeReasons.push(".mcp.json");
  if (fs.existsSync(path.join(canonRoot, "CLAUDE.md"))) claudeReasons.push("CLAUDE.md");
  if (fs.existsSync(path.join(home, ".claude"))) claudeReasons.push("~/.claude");
  if (claudeReasons.length > 0) detected.push({ client: "claude", reasons: claudeReasons });

  const agDir = path.join(home, ".gemini", "antigravity");
  if (fs.existsSync(agDir)) {
    detected.push({ client: "antigravity", reasons: ["~/.gemini/antigravity"] });
  }

  return {
    detected,
    fallbackAll: detected.length === 0,
  };
}

function upsertJsonMcpConfig(absPath, rootKey, serverName, serverObj, { dryRun = false, extraRoot = {}, stopDir = "" } = {}) {
  if (hasSymlinkInWriteTarget(absPath, stopDir)) {
    return { path: absPath, status: "skipped_symlink", error: "refusing to write through symlink" };
  }
  const exists = fs.existsSync(absPath);
  let doc = {};
  if (exists) {
    const raw = fs.readFileSync(absPath, "utf8");
    if (raw.trim().length > 0) {
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return { path: absPath, status: "skipped_invalid_json", error: "root is not a JSON object" };
        }
        doc = parsed;
      } catch (err) {
        return { path: absPath, status: "skipped_invalid_json", error: err.message };
      }
    }
  } else {
    doc = { ...extraRoot };
  }

  if (!doc[rootKey] || typeof doc[rootKey] !== "object" || Array.isArray(doc[rootKey])) {
    doc[rootKey] = {};
  }

  const prevJson = JSON.stringify(doc[rootKey][serverName] || null);
  const nextJson = JSON.stringify(serverObj);
  if (exists && prevJson === nextJson) {
    return { path: absPath, status: "unchanged" };
  }

  doc[rootKey][serverName] = serverObj;
  const serialized = JSON.stringify(doc, null, 2) + "\n";

  if (!dryRun) {
    fs.mkdirSync(path.dirname(absPath), { recursive: true });
    fs.writeFileSync(absPath, serialized, "utf8");
  }
  return {
    path: absPath,
    status: exists ? (dryRun ? "would_update" : "updated") : (dryRun ? "would_create" : "created"),
  };
}

function upsertCodexToml(absPath, { profile, floating = false, pin = false, dryRun = false, stopDir = "" }) {
  if (hasSymlinkInWriteTarget(absPath, stopDir)) {
    return { path: absPath, status: "skipped_symlink", error: "refusing to write through symlink" };
  }
  const exists = fs.existsSync(absPath);
  const prev = exists ? fs.readFileSync(absPath, "utf8") : "";
  const markerStart = "# nanovec-code:start";
  const markerEnd = "# nanovec-code:end";

  const pkgSpec = buildPackageSpec({ floating, pin });
  const args = profile === "full"
    ? `["-y", "${pkgSpec}", "--root", ".", "--profile", "full"]`
    : `["-y", "${pkgSpec}", "--root", "."]`;

  const block = [
    markerStart,
    "[mcp_servers.nanovec-code]",
    'command = "npx"',
    `args = ${args}`,
    markerEnd,
  ].join("\n");

  let next;
  let status;
  const sIdx = prev.indexOf(markerStart);
  const eIdx = prev.indexOf(markerEnd);
  if (sIdx !== -1 && eIdx !== -1 && eIdx > sIdx) {
    next = prev.slice(0, sIdx) + block + prev.slice(eIdx + markerEnd.length);
    status = next === prev ? "unchanged" : (dryRun ? "would_update" : "updated");
  } else if (prev.includes("[mcp_servers.nanovec-code]")) {
    return { path: absPath, status: "unchanged" };
  } else {
    const sep = prev.length === 0 ? "" : (prev.endsWith("\n\n") ? "" : prev.endsWith("\n") ? "\n" : "\n\n");
    next = prev + sep + block + "\n";
    status = exists ? (dryRun ? "would_update" : "updated") : (dryRun ? "would_create" : "created");
  }

  if (!dryRun && status !== "unchanged") {
    fs.mkdirSync(path.dirname(absPath), { recursive: true });
    fs.writeFileSync(absPath, next, "utf8");
  }
  return { path: absPath, status };
}

export function runSetupWizard(
  rootDir,
  {
    client = "auto",
    apiKey = "",
    profile = "core",
    floating = false,
    pin = false,
    configDir = "",
    homeDir = "",
    antigravityConfigPath = "",
    dryRun = false,
  } = {}
) {
  const canonRoot = fs.realpathSync(rootDir);
  const normClient = normalizeSetupClient(client);
  const cleanKey = String(apiKey || "").trim();
  const resolvedHome = homeDir ? path.resolve(homeDir) : os.homedir();

  let credentials = null;
  if (cleanKey) {
    credentials = saveApiKey(cleanKey, { configDir, dryRun });
  }
  const hasKey = Boolean(cleanKey || loadSavedApiKey({ configDir }));
  const mode = hasKey ? "api_key" : "guest_trial";

  const configChanges = [];
  const stdEntry = buildServerEntry({ profile, floating, pin, rootArg: "." });
  const agEntry = buildServerEntry({ profile, floating, pin, rootArg: canonRoot });

  // Detect which MCP config(s) to write (always 0 secrets inside project files)
  let detected = [];
  let noClientDetected = false;
  const targets = [];
  const notices = [];
  const warnings = [];

  if (normClient === "auto") {
    const det = detectSetupClients(canonRoot, { homeDir: resolvedHome });
    detected = det.detected;
    if (det.fallbackAll) {
      noClientDetected = true;
      notices.push(
        "No AI coding client was detected (0 files written). Re-run with --client <claude|cursor|codex|opencode|antigravity|all>."
      );
    } else {
      for (const item of detected) {
        targets.push(item.client);
      }
    }
  } else if (normClient === "all") {
    targets.push("claude", "cursor", "codex", "opencode");
  } else {
    targets.push(normClient);
  }

  const seenTargets = new Set();
  for (const t of targets) {
    if (seenTargets.has(t)) continue;
    seenTargets.add(t);

    if (t === "cursor") {
      configChanges.push(
        upsertJsonMcpConfig(path.join(canonRoot, ".cursor", "mcp.json"), "mcpServers", "nanovec-code", stdEntry, {
          dryRun,
          stopDir: canonRoot,
        })
      );
    } else if (t === "antigravity") {
      const agPath = getAntigravityMcpConfigPath(antigravityConfigPath, resolvedHome);
      configChanges.push(
        upsertJsonMcpConfig(agPath, "mcpServers", "nanovec-code", agEntry, {
          dryRun,
          stopDir: path.dirname(path.dirname(agPath)),
        })
      );
    } else if (t === "opencode") {
      const ocEntry = {
        type: "local",
        command: ["npx", ...stdEntry.args],
        enabled: true,
      };
      configChanges.push(
        upsertJsonMcpConfig(path.join(canonRoot, "opencode.json"), "mcp", "nanovec-code", ocEntry, {
          dryRun,
          extraRoot: { $schema: "https://opencode.ai/config.json" },
          stopDir: canonRoot,
        })
      );
    } else if (t === "codex") {
      configChanges.push(
        upsertCodexToml(path.join(canonRoot, ".codex", "config.toml"), {
          profile,
          floating,
          pin,
          dryRun,
          stopDir: canonRoot,
        })
      );
    } else {
      configChanges.push(
        upsertJsonMcpConfig(path.join(canonRoot, ".mcp.json"), "mcpServers", "nanovec-code", stdEntry, {
          dryRun,
          stopDir: canonRoot,
        })
      );
    }
  }

  if (seenTargets.has("antigravity")) {
    warnings.push(
      `Antigravity uses a global config, so the target repository is fixed to this folder (${canonRoot}). Running setup in another repository will overwrite it.`
    );
  }
  if (seenTargets.has("codex")) {
    notices.push(
      "Codex requires trusting this project before .codex/config.toml will be loaded."
    );
  }

  let rulesRes = { files: [] };
  if (!noClientDetected) {
    const ruleTarget = normClient === "cursor" ? "cursor" : normClient === "claude" ? "claude" : "auto";
    rulesRes = initAgentRules(canonRoot, {
      target: ruleTarget,
      clients: Array.from(seenTargets),
      dryRun,
    });
  }

  let preflight = null;
  try {
    const scanned = scanWorkspace(canonRoot);
    const planLimitBytes = 10 * 1024 * 1024;
    const preflightWarnings = [];
    const preflightNotices = [];
    const syncedRuleFiles = ["AGENTS.md", "CLAUDE.md"].filter((f) => scanned.files.has(f));
    if (syncedRuleFiles.length > 0) {
      preflightNotices.push(
        `Agent instruction file(s) (${syncedRuleFiles.join(", ")}) are included in cloud sync; add them to .nanovecignore if they contain private instructions.`
      );
    }
    if (scanned.totalBytes > planLimitBytes) {
      const mb = (scanned.totalBytes / (1024 * 1024)).toFixed(2);
      preflightWarnings.push(
        `Repository pure text (${mb} MB) exceeds the 10 MB Guest/Free plan limit. Add exclusions (e.g. tests/, **/fixtures/) to .nanovecignore or upgrade to Pro (50 MB) at https://nanovec.dev/#pricing.`
      );
    }
    if (scanned.testFixtureRatio > 0.5 && scanned.files.size >= 20) {
      preflightWarnings.push(
        `High test/fixture ratio (${Math.round(scanned.testFixtureRatio * 100)}%, ${scanned.testFixtureCount}/${scanned.files.size} files). Consider adding 'tests/', '**/fixtures/', '**/__snapshots__/' to .nanovecignore to speed up sync and reduce search noise.`
      );
    }
    if (scanned.blockedProductionFiles.length > 0) {
      preflightWarnings.push(
        `${scanned.blockedProductionFiles.length} non-test source file(s) were excluded by local secret scanning (run --dry-run to inspect).`
      );
    }
    preflight = {
      sync_file_count: scanned.files.size,
      sync_total_bytes: scanned.totalBytes,
      exceeds_free_limit: scanned.totalBytes > planLimitBytes,
      test_fixture_ratio: Number(scanned.testFixtureRatio.toFixed(3)),
      blocked_prod_secret_count: scanned.blockedProductionFiles.length,
      notices: preflightNotices,
      warnings: preflightWarnings,
    };
  } catch {
    preflight = null;
  }

  return {
    root: canonRoot,
    client: normClient,
    targets: Array.from(seenTargets),
    detected,
    noClientDetected,
    fallbackAll: false,
    notices,
    warnings,
    profile,
    packageSpec: buildPackageSpec({ floating, pin }),
    mode,
    dryRun,
    credentials,
    configs: configChanges,
    rules: rulesRes.files,
    preflight,
  };
}
