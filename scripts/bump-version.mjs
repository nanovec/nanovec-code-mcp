#!/usr/bin/env node
/**
 * Syncs version pins across nanovec-code-mcp (and optional server.json / nanovec-pack mcp_config).
 * Usage:
 *   node scripts/bump-version.mjs 0.9.26
 *   node scripts/bump-version.mjs 0.9.34 --pack-config ../nanovec-pack/plugin/mcp_config.json
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

const args = process.argv.slice(2);
const nextVersion = args.find((a) => !a.startsWith("--"));
const packIdx = args.indexOf("--pack-config");
const packConfigPath = packIdx >= 0 ? args[packIdx + 1] : null;

if (!nextVersion || !/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(nextVersion)) {
  console.error("Usage: node scripts/bump-version.mjs <X.Y.Z> [--pack-config <path>]");
  process.exit(1);
}

function updateFile(absPath, updater) {
  const raw = fs.readFileSync(absPath, "utf8");
  const eol = raw.includes("\r\n") ? "\r\n" : "\n";
  const lf = raw.replace(/\r\n/g, "\n");
  const updated = updater(lf);
  if (updated === lf) return false;
  fs.writeFileSync(absPath, eol === "\r\n" ? updated.replace(/\n/g, "\r\n") : updated, "utf8");
  return true;
}

const changed = [];

// 1. package.json
const pkgPath = path.join(REPO_ROOT, "package.json");
const prevVersion = JSON.parse(fs.readFileSync(pkgPath, "utf8")).version;
if (updateFile(pkgPath, (s) => s.replace(`"version": "${prevVersion}"`, `"version": "${nextVersion}"`))) {
  changed.push("package.json");
}

// 2. antigravity-plugin/plugin.json & .cursor-plugin/plugin.json
for (const pluginDir of ["antigravity-plugin", ".cursor-plugin"]) {
  const pluginJsonPath = path.join(REPO_ROOT, pluginDir, "plugin.json");
  if (fs.existsSync(pluginJsonPath)) {
    if (updateFile(pluginJsonPath, (s) => s.replace(/"version":\s*"[^"]+"/, `"version": "${nextVersion}"`))) {
      changed.push(`${pluginDir}/plugin.json`);
    }
  }
}

// 3. antigravity-plugin/mcp_config.json
const pluginMcpPath = path.join(REPO_ROOT, "antigravity-plugin", "mcp_config.json");
if (fs.existsSync(pluginMcpPath)) {
  if (updateFile(pluginMcpPath, (s) => s.replace(/nanovec-mcp@[0-9A-Za-z._-]+/g, `nanovec-mcp@${nextVersion}`))) {
    changed.push("antigravity-plugin/mcp_config.json");
  }
}

// 4. test/client.test.mjs
const clientTestPath = path.join(REPO_ROOT, "test", "client.test.mjs");
if (fs.existsSync(clientTestPath)) {
  if (
    updateFile(clientTestPath, (s) =>
      s
        .replace(
          /test\("CLIENT_VERSION and CLI --version match package\.json \([^)]+\)"/,
          `test("CLIENT_VERSION and CLI --version match package.json (${nextVersion})"`
        )
        .replace(/assert\.equal\(PKG_VERSION,\s*"[^"]+"\);/, `assert.equal(PKG_VERSION, "${nextVersion}");`)
    )
  ) {
    changed.push("test/client.test.mjs");
  }
}

// 5. src/mcp_stdio.mjs fallback CLIENT_VERSION
const mcpStdioPath = path.join(REPO_ROOT, "src", "mcp_stdio.mjs");
if (fs.existsSync(mcpStdioPath)) {
  if (
    updateFile(mcpStdioPath, (s) =>
      s.replace(/PKG_JSON\.version\s*\|\|\s*"[^"]+"/, `PKG_JSON.version || "${nextVersion}"`)
    )
  ) {
    changed.push("src/mcp_stdio.mjs");
  }
}

// 6. Optional server.json (MCP Registry)
const serverJsonPath = path.join(REPO_ROOT, "server.json");
if (fs.existsSync(serverJsonPath)) {
  if (
    updateFile(serverJsonPath, (s) => {
      const obj = JSON.parse(s);
      obj.version = nextVersion;
      if (Array.isArray(obj.packages) && obj.packages[0]) {
        obj.packages[0].version = nextVersion;
      }
      return JSON.stringify(obj, null, 2) + "\n";
    })
  ) {
    changed.push("server.json");
  }
}

// 7. Optional external nanovec-pack mcp_config.json
if (packConfigPath && fs.existsSync(packConfigPath)) {
  if (updateFile(packConfigPath, (s) => s.replace(/nanovec-mcp@[0-9A-Za-z._-]+/g, `nanovec-mcp@${nextVersion}`))) {
    changed.push(packConfigPath);
  }
}

console.log(`Bumped ${prevVersion} -> ${nextVersion}`);
console.log("Updated:", changed.length ? changed.join(", ") : "(no changes)");
console.log("");
console.log("Next steps:");
console.log("  npm test");
console.log(`  git add -A && git commit -m "release(v${nextVersion})" && git tag v${nextVersion} && git push origin main --tags`);
console.log("  npm publish");
console.log(`  npm dist-tag add nanovec-mcp@${nextVersion} stable`);
