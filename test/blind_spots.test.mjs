import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  buildLocalBlindSpots,
  formatCodeImpactResult,
  formatCodeSearchResult,
  formatMcpToolOutput,
} from "../src/mcp_formatter.mjs";
import { McpSession, cloudToolDefinitions } from "../src/mcp_stdio.mjs";
import { MCP_INITIALIZE_INSTRUCTIONS, NANOVEC_RULE_BODY } from "../src/rules_init.mjs";
import { scanWorkspace } from "../src/scanner.mjs";

test("zero-knowledge local_blind_spots: never sent to cloud, injected locally on code_search/code_impact/call_graph with path_prefix/path scoping, and index_state behaves accurately", async () => {
  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), "nv-blind-spots-e2e-"));
  const prevAllowHttp = process.env.NANOVEC_ALLOW_INSECURE_HTTP;
  process.env.NANOVEC_ALLOW_INSECURE_HTTP = "1";

  const receivedCloudPayloads = [];
  const serverFiles = new Map();

  const srv = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (chunk) => {
      raw += chunk;
    });
    req.on("end", () => {
      receivedCloudPayloads.push({ url: req.url, raw });
      const body = raw ? JSON.parse(raw) : {};
      res.setHeader("Content-Type", "application/json");

      if (req.url === "/v1/sync/manifest") {
        const incoming = body.files || {};
        const needUpload = Object.keys(incoming).filter((rel) => serverFiles.get(rel) !== incoming[rel]);
        res.end(
          JSON.stringify({
            workspace_exists: serverFiles.size > 0,
            need_upload: needUpload,
            to_delete: [],
          })
        );
        return;
      }
      if (req.url === "/v1/sync/upload") {
        for (const f of body.files || []) {
          const sha = crypto.createHash("sha256").update(f.content, "utf8").digest("hex");
          serverFiles.set(f.path, sha);
        }
        res.end(JSON.stringify({ sync_mode: "full" }));
        return;
      }
      if (req.url === "/v1/mcp/call") {
        const tool = body.tool;
        const toolArgs = body.arguments || {};
        if (tool === "code_search") {
          const empty = toolArgs.query === "no-hit-query";
          res.end(
            JSON.stringify({
              result: {
                query: toolArgs.query,
                confidence: empty ? "low" : "medium",
                total_hits: empty ? 0 : 1,
                coverage_status: empty ? "none_of_the_above" : "strong",
                hits: empty
                  ? []
                  : [
                      {
                        path: "src/clean.ts",
                        symbol: "handleClean",
                        start_line: 1,
                        end_line: 3,
                        score: 0.91,
                        match_kind: "symbol",
                      },
                    ],
              },
            })
          );
          return;
        }
        if (tool === "code_impact") {
          res.end(
            JSON.stringify({
              result: {
                target: toolArgs.target,
                target_kind: "symbol",
                symbol_found: true,
                risk_level: "low",
                reference_count: 1,
                direct_callers: ["main"],
                completeness: "COMPLETE",
              },
            })
          );
          return;
        }
        if (tool === "call_graph") {
          res.end(
            JSON.stringify({
              result: {
                symbol: toolArgs.symbol,
                direction: toolArgs.direction || "both",
                edges: [{ caller: "main", callee: toolArgs.symbol }],
              },
            })
          );
          return;
        }
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: "not_found" }));
    });
  });

  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const port = srv.address().port;

  try {
    fs.mkdirSync(path.join(tmpRepo, ".git"), { recursive: true });
    fs.mkdirSync(path.join(tmpRepo, "src", "config"), { recursive: true });
    fs.mkdirSync(path.join(tmpRepo, "src", "other"), { recursive: true });

    // 1 clean file
    fs.writeFileSync(
      path.join(tmpRepo, "src", "clean.ts"),
      "export function handleClean() {\n  return 42;\n}\n",
      "utf8"
    );
    // 1 secret-filtered file (constructed dynamically so this test file itself stays secret-free)
    const dynamicAwsKey = ["AKIA", "1234567890ABCDEF"].join("");
    fs.writeFileSync(
      path.join(tmpRepo, "src", "config", "router_setup.rs"),
      `pub const KEY: &str = "${dynamicAwsKey}";\n`,
      "utf8"
    );
    // 1 oversized file (> 512 KB)
    fs.writeFileSync(path.join(tmpRepo, "src", "other", "huge.json"), "x".repeat(520 * 1024), "utf8");

    const sess = new McpSession({
      defaultRoot: tmpRepo,
      apiUrl: `http://127.0.0.1:${port}`,
      apiKey: ["nv_live", "unit_test_dummy_token"].join("_"),
      profile: "core",
    });

    // First code_search (unscoped): should include initial index_state AND workspace-wide local_blind_spots
    const res1 = await sess.handleRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "code_search", arguments: { query: "clean handler" } },
    });
    const out1 = JSON.parse(res1.result.content[0].text);
    assert.deepEqual(out1.local_blind_spots, {
      secret_filtered: ["src/config/router_setup.rs"],
      oversized_count: 1,
    });
    assert.equal(out1.local_blind_spots.secret_filtered_more, undefined);
    assert.equal(out1.local_blind_spots.budget_or_limit_skipped_count, undefined);
    assert.ok(out1.index_state, "first code_search after bind must include index_state");
    assert.equal(out1.index_state.root, fs.realpathSync(tmpRepo));
    assert.equal(out1.index_state.synced_files, 1);
    assert.equal(out1.hits[0].match_kind, "symbol");

    // Second code_search with hits > 0 and path_prefix="src/config":
    // index_state omitted on subsequent hit>0 call; only src/config secret blind spot included (oversized_count omitted)
    const res2 = await sess.handleRequest({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "code_search", arguments: { query: "clean handler", path_prefix: "src/config" } },
    });
    const out2 = JSON.parse(res2.result.content[0].text);
    assert.equal(out2.index_state, undefined, "subsequent non-empty code_search should omit index_state");
    assert.deepEqual(out2.local_blind_spots, {
      secret_filtered: ["src/config/router_setup.rs"],
    });

    // Scoped to src/other: only oversized_count: 1, secret_filtered omitted
    const res3 = await sess.handleRequest({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "code_search", arguments: { query: "clean handler", path_prefix: "src/other" } },
    });
    const out3 = JSON.parse(res3.result.content[0].text);
    assert.deepEqual(out3.local_blind_spots, {
      oversized_count: 1,
    });

    // Scoped to clean prefix with 0 blind spots + 0 hits: local_blind_spots omitted, index_state present due to 0 hits
    const res4 = await sess.handleRequest({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "code_search", arguments: { query: "no-hit-query", path_prefix: "src/clean_only" } },
    });
    const out4 = JSON.parse(res4.result.content[0].text);
    assert.equal("local_blind_spots" in out4, false, "0 matching blind spots must omit local_blind_spots key");
    assert.equal(out4.hits.length, 0);
    assert.deepEqual(out4.index_state, {
      root: fs.realpathSync(tmpRepo),
      synced_files: 1,
    });

    // code_impact and call_graph with path scoping also inject local_blind_spots locally
    const impRes = await sess.handleRequest({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "code_impact", arguments: { target: "handleClean", path: "src/config" } },
    });
    const impOut = JSON.parse(impRes.result.content[0].text);
    assert.deepEqual(impOut.local_blind_spots, {
      secret_filtered: ["src/config/router_setup.rs"],
    });

    const cgRes = await sess.handleRequest({
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: { name: "call_graph", arguments: { symbol: "handleClean" } },
    });
    const cgOut = JSON.parse(cgRes.result.content[0].text);
    assert.deepEqual(cgOut.local_blind_spots, {
      secret_filtered: ["src/config/router_setup.rs"],
      oversized_count: 1,
    });

    // Privacy invariant: ZERO bytes of excluded file paths or secret contents ever sent to cloud!
    assert.ok(receivedCloudPayloads.length >= 5);
    for (const reqLog of receivedCloudPayloads) {
      assert.equal(
        reqLog.raw.includes("router_setup.rs"),
        false,
        `LEAK DETECTED in ${reqLog.url}: secret path router_setup.rs was sent to cloud`
      );
      assert.equal(
        reqLog.raw.includes(dynamicAwsKey),
        false,
        `LEAK DETECTED in ${reqLog.url}: secret content was sent to cloud`
      );
      assert.equal(
        reqLog.raw.includes("huge.json"),
        false,
        `LEAK DETECTED in ${reqLog.url}: oversized path huge.json was sent to cloud`
      );
    }
  } finally {
    if (prevAllowHttp === undefined) delete process.env.NANOVEC_ALLOW_INSECURE_HTTP;
    else process.env.NANOVEC_ALLOW_INSECURE_HTTP = prevAllowHttp;
    srv.close();
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});

test("local_blind_spots omits key when 0 exclusions exist, caps secret_filtered at 10 with secret_filtered_more, and tracks budget_or_limit_skipped_count", () => {
  // 0 exclusions -> undefined (key completely omitted from formatted output)
  const cleanOut = formatCodeSearchResult(
    {
      query: "clean",
      confidence: "medium",
      total_hits: 1,
      hits: [{ path: "a.ts", symbol: "fn", start_line: 1, end_line: 2, score: 0.8 }],
    },
    {
      localBlindSpots: {
        secretFiltered: [],
        oversizedFiles: [],
        oversizedCount: 0,
        budgetSkippedFiles: [],
        budgetOrLimitSkippedCount: 0,
      },
    }
  );
  assert.equal("local_blind_spots" in cleanOut, false);

  // 13 secret files -> 10 listed + secret_filtered_more: 3
  const manySecrets = Array.from({ length: 13 }, (_, i) => `src/sec_${i}.cfg`);
  const capped = buildLocalBlindSpots(
    {
      secretFiltered: manySecrets,
      oversizedCount: 0,
      budgetOrLimitSkippedCount: 2,
    },
    ""
  );
  assert.equal(capped.secret_filtered.length, 10);
  assert.equal(capped.secret_filtered_more, 3);
  assert.equal("oversized_count" in capped, false);
  assert.equal(capped.budget_or_limit_skipped_count, 2);

  // scanWorkspace maxWorkspaceFiles budget tracking
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nv-budget-skip-"));
  try {
    fs.writeFileSync(path.join(tmp, "a.ts"), "export const a = 1;\n");
    fs.writeFileSync(path.join(tmp, "b.ts"), "export const b = 2;\n");
    fs.writeFileSync(path.join(tmp, "c.ts"), "export const c = 3;\n");
    const scanned = scanWorkspace(tmp, { maxWorkspaceFiles: 1, crossProcessCache: false });
    assert.equal(scanned.files.size, 1);
    assert.equal(scanned.localBlindSpots.budgetOrLimitSkippedCount, 2);
    assert.equal(scanned.localBlindSpots.budgetSkippedFiles.length, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("formatCodeSearchResult records client_trimmed_hits on budget trimming and preserves new optional server fields", () => {
  // Build 6 long hits so serialized JSON exceeds MAX_CODE_SEARCH_CHARS (1200) and triggers tail trimming
  const longHits = Array.from({ length: 6 }, (_, i) => ({
    path: `packages/core/src/modules/feature_${i}/very_descriptive_service_handler_${i}.ts`,
    symbol: `executeComplexDomainOperationWithLongIdentifier_${i}`,
    start_line: 100 + i * 20,
    end_line: 118 + i * 20,
    score: 0.95 - i * 0.05,
    match_kind: i === 0 ? "exact_symbol" : "semantic",
    signature: `export async function executeComplexDomainOperationWithLongIdentifier_${i}(ctx: RequestContext, opts: ExecutionOptions): Promise<OperationOutcome>`,
    preview: `const result = await performStep_${i}(ctx.tenantId, opts.timeoutMs, opts.retryPolicy);`,
  }));

  const trimmed = formatCodeSearchResult({
    query: "complex domain operation",
    confidence: "medium",
    total_hits: 6,
    indexed_files_in_scope: 42,
    truncated_files_in_scope: 3,
    match_kind: "hybrid",
    blind_spots: { server_skipped_minified: 1 },
    coverage_status: "low_confidence",
    hits: longHits,
  });

  assert.ok(trimmed.hits.length < 6, `expected tail hits to be trimmed, got ${trimmed.hits.length}`);
  assert.equal(trimmed.client_trimmed_hits, 6 - trimmed.hits.length);
  assert.equal(trimmed.indexed_files_in_scope, 42);
  assert.equal(trimmed.truncated_files_in_scope, 3);
  assert.equal(trimmed.match_kind, "hybrid");
  assert.deepEqual(trimmed.blind_spots, { server_skipped_minified: 1 });
  assert.equal(trimmed.coverage_status, "low_confidence");
  assert.equal(trimmed.hits[0].match_kind, "exact_symbol");
  assert.ok(JSON.stringify(trimmed).length <= 1200, `trimmed output exceeded 1200 chars: ${JSON.stringify(trimmed).length}`);

  // When no hits are trimmed, client_trimmed_hits must be omitted
  const untrimmed = formatCodeSearchResult({
    query: "short",
    confidence: "medium",
    total_hits: 1,
    coverage_status: "low_confidence",
    indexed_files_in_scope: 10,
    hits: [{ path: "a.ts", symbol: "a", start_line: 1, end_line: 2, score: 0.9, match_kind: "lexical" }],
  });
  assert.equal("client_trimmed_hits" in untrimmed, false);
  assert.equal(untrimmed.coverage_status, "low_confidence");
  assert.equal(untrimmed.indexed_files_in_scope, 10);
  assert.equal(untrimmed.hits[0].match_kind, "lexical");

  // code_impact and call_graph also preserve optional scope/passthrough fields
  const imp = formatCodeImpactResult({
    target: "fn",
    symbol_found: true,
    risk_level: "low",
    reference_count: 1,
    indexed_files_in_scope: 18,
    truncated_files_in_scope: 1,
    match_kind: "symbol",
    blind_spots: { dynamic_dispatch_possible: true },
    coverage_status: "low_confidence",
  });
  assert.equal(imp.indexed_files_in_scope, 18);
  assert.equal(imp.truncated_files_in_scope, 1);
  assert.equal(imp.match_kind, "symbol");
  assert.deepEqual(imp.blind_spots, { dynamic_dispatch_possible: true });
  assert.equal(imp.coverage_status, "low_confidence");

  const cg = formatMcpToolOutput({
    toolName: "call_graph",
    args: { symbol: "fn" },
    cloudRes: {
      result: {
        symbol: "fn",
        indexed_files_in_scope: 18,
        truncated_files_in_scope: 2,
        match_kind: "symbol",
        blind_spots: { unresolved_macros: 1 },
        coverage_status: "low_confidence",
      },
    },
  });
  assert.equal(cg.indexed_files_in_scope, 18);
  assert.equal(cg.truncated_files_in_scope, 2);
  assert.equal(cg.match_kind, "symbol");
  assert.deepEqual(cg.blind_spots, { unresolved_macros: 1 });
  assert.equal(cg.coverage_status, "low_confidence");
});

test("tools/list schema length is unchanged and public text contains sensor-contract rules without internal algorithm names", () => {
  assert.equal(JSON.stringify(cloudToolDefinitions("core", { autoBindRoot: false })).length, 2983);
  assert.equal(JSON.stringify(cloudToolDefinitions("core", { autoBindRoot: true })).length, 3094);
  assert.equal(JSON.stringify(cloudToolDefinitions("full", { autoBindRoot: false })).length, 9447);

  const readme = fs.readFileSync(new URL("../README.md", import.meta.url), "utf8");
  const pluginAgents = fs.readFileSync(new URL("../antigravity-plugin/rules/AGENTS.md", import.meta.url), "utf8");
  const toolDescs = cloudToolDefinitions("full").map((t) => JSON.stringify(t)).join("\n");

  const forbiddenAlgoRe = /\b(?:BM25|Model2Vec|tree-sitter|AST)\b/i;
  for (const [label, text] of [
    ["README.md", readme],
    ["NANOVEC_RULE_BODY", NANOVEC_RULE_BODY],
    ["MCP_INITIALIZE_INSTRUCTIONS", MCP_INITIALIZE_INSTRUCTIONS],
    ["antigravity-plugin/rules/AGENTS.md", pluginAgents],
    ["tool descriptions", toolDescs],
  ]) {
    assert.doesNotMatch(text, forbiddenAlgoRe, `${label} must not mention internal algorithm/data-structure names`);
  }

  for (const ruleText of [NANOVEC_RULE_BODY, pluginAgents]) {
    assert.match(ruleText, /none_of_the_above/);
    assert.match(ruleText, /local_blind_spots/);
    assert.match(ruleText, /secret_filtered/);
    assert.match(ruleText, /low_confidence/);
    assert.match(ruleText, /synced_files > 0/);
    assert.match(ruleText, /indexed_files_in_scope > 0/);
  }
});
