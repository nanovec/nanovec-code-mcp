import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { CloudClient } from "../src/cloud_client.mjs";
import { formatCodeSearchResult, formatMcpToolOutput } from "../src/mcp_formatter.mjs";
import { isBlockedSecretPath, scanWorkspace, validateAutoBindRoot } from "../src/scanner.mjs";

test("H2: scanWorkspace on --root <subdir> applies ancestor .gitignore and .git/info/exclude up to Git root", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "nv-h2-parent-gi-"));
  try {
    fs.mkdirSync(path.join(repo, ".git", "info"), { recursive: true });
    fs.mkdirSync(path.join(repo, "packages", "app", "src"), { recursive: true });
    fs.mkdirSync(path.join(repo, "packages", "app", "generated"), { recursive: true });

    // Root .gitignore ignores *.log and anchored packages/app/generated/
    fs.writeFileSync(path.join(repo, ".gitignore"), "*.log\n/packages/app/generated/\n", "utf8");
    // .git/info/exclude ignores local-only.txt
    fs.writeFileSync(path.join(repo, ".git", "info", "exclude"), "packages/app/src/excluded_by_git_info.ts\n", "utf8");
    // Intermediate packages/.gitignore ignores app/src/mid_ignored.ts
    fs.writeFileSync(path.join(repo, "packages", ".gitignore"), "app/src/mid_ignored.ts\n", "utf8");

    const subRoot = path.join(repo, "packages", "app");
    fs.writeFileSync(path.join(subRoot, "src", "keep.ts"), "export const ok = 1;\n", "utf8");
    fs.writeFileSync(path.join(subRoot, "src", "debug.log"), "noisy log\n", "utf8");
    fs.writeFileSync(path.join(subRoot, "src", "excluded_by_git_info.ts"), "export const hidden = 1;\n", "utf8");
    fs.writeFileSync(path.join(subRoot, "src", "mid_ignored.ts"), "export const mid = 1;\n", "utf8");
    fs.writeFileSync(path.join(subRoot, "generated", "bundle.js"), "console.log(1);\n", "utf8");

    const scanned = scanWorkspace(subRoot, { crossProcessCache: false });
    assert.equal(scanned.files.has("src/keep.ts"), true);
    assert.equal(scanned.files.has("src/debug.log"), false, "root .gitignore *.log must apply to subdir root");
    assert.equal(
      scanned.files.has("src/excluded_by_git_info.ts"),
      false,
      ".git/info/exclude at Git root must apply to subdir root"
    );
    assert.equal(
      scanned.files.has("src/mid_ignored.ts"),
      false,
      "intermediate parent .gitignore must apply to subdir root"
    );
    assert.equal(
      scanned.files.has("generated/bundle.js"),
      false,
      "anchored parent .gitignore directory rule must apply to subdir root"
    );
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("H3: *.env files and _netrc are blocked by path while explicit env templates remain allowed", () => {
  for (const blocked of ["prod.env", "config/staging.env", "local.ENV", "_netrc", "home/_netrc", ".netrc"]) {
    assert.equal(isBlockedSecretPath(blocked), true, `expected ${blocked} to be blocked`);
  }
  for (const allowed of [".env.example", ".env.sample", ".env.template", "prod.env.example", "app.env.sample"]) {
    assert.equal(isBlockedSecretPath(allowed), false, `expected template ${allowed} to be allowed`);
  }
});

test("H4: validateAutoBindRoot rejects Desktop/Documents/Downloads/Library case-insensitively on darwin, linux, and win32", () => {
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), "nv-h4-case-"));
  try {
    const fakeHome = path.join(tmpBase, "home");
    const desktopDir = path.join(fakeHome, "Desktop");
    const documentsDir = path.join(fakeHome, "Documents");
    const keychainsDir = path.join(fakeHome, "Library", "Keychains");
    const validProject = path.join(fakeHome, "Desktop", "my-repo");

    for (const d of [desktopDir, documentsDir, keychainsDir, validProject]) {
      fs.mkdirSync(path.join(d, ".git"), { recursive: true });
    }

    for (const platform of ["darwin", "linux", "win32"]) {
      assert.throws(
        () => validateAutoBindRoot(desktopDir, { homeDir: fakeHome, platform }),
        /Refusing denied workspace root/i,
        `Desktop must be denied on ${platform}`
      );
      assert.throws(
        () => validateAutoBindRoot(documentsDir, { homeDir: fakeHome, platform }),
        /Refusing denied workspace root/i,
        `Documents must be denied on ${platform}`
      );
      assert.throws(
        () => validateAutoBindRoot(keychainsDir, { homeDir: fakeHome, platform }),
        /Refusing denied sensitive\/credential directory/i,
        `Library/Keychains must be denied on ${platform}`
      );
      // A project folder inside Desktop is allowed
      const okRoot = validateAutoBindRoot(validProject, { homeDir: fakeHome, platform });
      assert.equal(okRoot, fs.realpathSync(validProject));
    }
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});

test("H5: LICENSE belongs to MIT / warifu.dev and does not contain third-party MCP license text", () => {
  const lic = fs.readFileSync(new URL("../LICENSE", import.meta.url), "utf8");
  assert.match(lic, /MIT License/);
  assert.match(lic, /warifu\.dev/);
  assert.doesNotMatch(lic, /Model Context Protocol/i);
  assert.doesNotMatch(lic, /LF Projects/i);
  assert.doesNotMatch(lic, /Apache License/i);
});

test("M1 & M2: abnormal HTTP 200 responses throw explicitly, missing hits throws, and /v1/mcp/call timeout does not retry", async () => {
  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), "nv-m1-m2-"));
  const prevAllowHttp = process.env.NANOVEC_ALLOW_INSECURE_HTTP;
  process.env.NANOVEC_ALLOW_INSECURE_HTTP = "1";

  let mode = "html200";
  let mcpCallAttempts = 0;

  const srv = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => {
      raw += c;
    });
    req.on("end", () => {
      if (req.url === "/v1/sync/manifest") {
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ workspace_exists: true, need_upload: [], to_delete: [] }));
        return;
      }
      if (req.url === "/v1/mcp/call") {
        mcpCallAttempts += 1;
        if (mode === "html200") {
          res.statusCode = 200;
          res.setHeader("Content-Type", "text/html");
          res.end("<html><body>502 Proxy Landing Page</body></html>");
          return;
        }
        if (mode === "error200") {
          res.statusCode = 200;
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ error: "index_corrupted", message: "backend error in 200" }));
          return;
        }
        if (mode === "timeout") {
          // Hold open longer than client min timeoutMs (1000ms) so AbortSignal.timeout triggers
          const timer = setTimeout(() => {
            if (!res.writableEnded) {
              res.statusCode = 200;
              res.end("{}");
            }
          }, 1500);
          timer.unref();
          return;
        }
      }
      res.statusCode = 404;
      res.end("{}");
    });
  });

  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const port = srv.address().port;

  try {
    fs.writeFileSync(path.join(tmpRepo, "a.ts"), "export const x = 1;\n", "utf8");
    const client = new CloudClient({
      apiUrl: `http://127.0.0.1:${port}`,
      apiKey: ["nv_live", "m1_m2_test_key"].join("_"),
      timeoutMs: 1000,
      circuitFailureThreshold: 10,
    });

    // M1a: HTTP 200 non-JSON HTML must throw
    mode = "html200";
    await assert.rejects(
      () => client.callTool(tmpRepo, "code_search", { query: "x" }),
      /invalid non-JSON response \(200\)/i
    );

    // M1b: HTTP 200 JSON with error field must throw
    mode = "error200";
    await assert.rejects(
      () => client.callTool(tmpRepo, "code_search", { query: "x" }),
      /cloud error \(200\)/i
    );

    // M1c: Formatter rejects missing hits array and error objects instead of returning empty hits
    assert.throws(
      () => formatCodeSearchResult({ query: "x", confidence: "low" }),
      /missing hits array/i
    );
    assert.throws(
      () => formatMcpToolOutput({ toolName: "code_search", cloudRes: { result: { error: "bad_state" } } }),
      /returned error/i
    );

    // M2: /v1/mcp/call timeout must NOT retry (sent at most once)
    mode = "timeout";
    mcpCallAttempts = 0;
    await assert.rejects(
      () => client.callTool(tmpRepo, "code_search", { query: "x" }),
      /timed out/i
    );
    assert.equal(mcpCallAttempts, 1, `expected /v1/mcp/call to be sent once on timeout, got ${mcpCallAttempts}`);
  } finally {
    if (prevAllowHttp === undefined) delete process.env.NANOVEC_ALLOW_INSECURE_HTTP;
    else process.env.NANOVEC_ALLOW_INSECURE_HTTP = prevAllowHttp;
    srv.close();
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});

test("M7, IP protection, cutoff_applied/dropped_hits, and README formatting checks", () => {
  const releaseMd = fs.readFileSync(new URL("../docs/RELEASE.md", import.meta.url), "utf8");
  const bumpScript = fs.readFileSync(new URL("../scripts/bump-version.mjs", import.meta.url), "utf8");
  assert.doesNotMatch(releaseMd, /C:\\Users\\/i);
  assert.doesNotMatch(bumpScript, /C:\\Users\\/i);

  const benchMd = fs.readFileSync(new URL("../docs/PUBLIC_OSS_BENCHMARK.md", import.meta.url), "utf8");
  assert.doesNotMatch(benchMd, /\b(?:vsBM25|6_full_ppr|ONNX Reranker|ablation_eval|AST)\b/i);

  const readme = fs.readFileSync(new URL("../README.md", import.meta.url), "utf8");
  assert.match(readme, /"\$schema": "https:\/\/opencode\.ai\/config\.json"/);
  assert.doesNotMatch(readme, /\[\[https:\/\//);
  assert.match(readme, /https:\/\/github\.com\/nanovec\/nanovec-code-mcp/);

  const searchOut = formatCodeSearchResult({
    query: "auth",
    confidence: "medium",
    total_hits: 5,
    cutoff_applied: true,
    dropped_hits: 3,
    hits: [{ path: "src/auth.ts", symbol: "verify", start_line: 1, end_line: 5, score: 0.9 }],
  });
  assert.equal(searchOut.cutoff_applied, true);
  assert.equal(searchOut.dropped_hits, 3);
});
