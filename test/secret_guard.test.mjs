import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { parseArgs } from "../bin/nanovec-mcp.mjs";
import { CloudClient } from "../src/cloud_client.mjs";
import { McpSession } from "../src/mcp_stdio.mjs";
import {
  isKnownBenignToken,
  maskSecretToken,
  redactSecretsInText,
  scanTextForSecrets,
  scoreSecretCandidate,
} from "../src/nanovec_secret_guard.mjs";
import {
  SCANNER_VERSION,
  applyStage2SecretGuard,
  computeWorkspaceId,
  detectSecretContent,
  isBlockedSecretPath,
  readUploadFileContent,
  scanWorkspace,
} from "../src/scanner.mjs";

const BIN_PATH = new URL("../bin/nanovec-mcp.mjs", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");
const GUARD_PATH = new URL("../src/nanovec_secret_guard.mjs", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");

test("Stage 2 guard built-in self-test (node src/nanovec_secret_guard.mjs) passes all 6 cases", () => {
  const out = execFileSync(process.execPath, [GUARD_PATH], { encoding: "utf8" });
  const lines = out.trim().split(/\r?\n/).filter(Boolean);
  assert.equal(lines.length, 6, `expected 6 self-test output lines, got: ${out}`);
  for (const line of lines) {
    assert.match(line, /^PASS\s+/, `expected PASS line, got: ${line}`);
  }

  // maskSecretToken always masks both short (<=10) and long (>10) tokens
  assert.equal(maskSecretToken("Ab12Cd34Ef"), "Ab***Ef");
  const rawLong = ["Tn8vX4qL", "mZ2bR7cW", "5kP3yG6h"].join("");
  const masked = maskSecretToken(rawLong);
  assert.equal(masked, "Tn8v...yG6h");
  assert.ok(!masked.includes(rawLong));

  // isKnownBenignToken excludes 0x hex constants and standard X-* HTTP headers
  assert.equal(isKnownBenignToken("0x517cc1b727220a95"), true);
  assert.equal(isKnownBenignToken("X-Request-Trace-Id"), true);
  assert.ok(scoreSecretCandidate('const hdr = "X-NanoVec-Request-Id";', "X-NanoVec-Request-Id", "src/billing.rs") < 0.5);
  assert.equal(isKnownBenignToken(rawLong), false);
});

test("Stage 0 preservation: .env, .pem, AKIA, ghp_, sk_live_, and PEM private keys remain whole-file blocked", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nv-stage0-preserve-"));
  try {
    fs.writeFileSync(path.join(tmp, ".env"), "APP_MODE=production\n", "utf8");
    fs.writeFileSync(path.join(tmp, "server.pem"), "not even a key body\n", "utf8");
    fs.writeFileSync(
      path.join(tmp, "aws.ts"),
      `export const k = "${["AKIA", "7Q9M2X4K8P3R5V6N"].join("")}";\n`,
      "utf8"
    );
    fs.writeFileSync(
      path.join(tmp, "github.ts"),
      `export const t = "${["ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].join("_")}";\n`,
      "utf8"
    );
    fs.writeFileSync(
      path.join(tmp, "stripe.ts"),
      `export const s = "${["sk", "live", "AbCdEfGhIjKlMnOpQrStUvWx"].join("_")}";\n`,
      "utf8"
    );
    fs.writeFileSync(
      path.join(tmp, "cert.txt"),
      `${["-----BEGIN RSA", "PRIVATE KEY-----"].join(" ")}\nMIIEowIBAAKCAQEA\n`,
      "utf8"
    );
    fs.writeFileSync(path.join(tmp, "clean.ts"), "export const answer = 42;\n", "utf8");

    assert.equal(isBlockedSecretPath(".env"), true);
    assert.equal(isBlockedSecretPath("server.pem"), true);

    const scanned = scanWorkspace(tmp, { crossProcessCache: false });
    assert.deepEqual([...scanned.files.keys()], ["clean.ts"]);
    assert.equal(scanned.skippedByReason.secret_path, 2);
    assert.equal(scanned.skippedByReason.secret_content, 4);
    assert.equal(scanned.skippedSecrets, 6);
    assert.equal(scanned.localBlindSpots.secretFiltered.length, 6);
    assert.equal(scanned.stage2RedactedCount, 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stage 2 token-level redaction: generic API keys & DB credentials are masked as [REDACTED_SECRET] without dropping the file", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nv-stage2-redact-"));
  try {
    const genericKey1 = ["Tn8vX4qL", "mZ2bR7cW", "5kP3yG6h"].join("");
    const genericKey2 = ["Zq8mKp2x", "Vn9tLr4w", "Bc6yDf7h"].join("");
    const genericKey3 = ["R2xKv7Lm", "9Qp3ZbWe", "5Yn8TgHd1sCf"].join("");

    const clientSrc = [
      "export function buildVendorClient() {",
      `  const clientCred = "${genericKey1}";`,
      `  return connectDb("admin", "${genericKey2}");`,
      "}",
      "",
    ].join("\n");
    const yamlSrc = `service: billing\ncredential_val: ${genericKey3}\n`;

    // Verify these generic patterns escape Stage 0 regexes and are caught by Stage 2
    assert.equal(detectSecretContent(clientSrc, "src/vendor.ts"), null);
    assert.equal(detectSecretContent(yamlSrc, "config/vendor.yaml"), null);

    fs.mkdirSync(path.join(tmp, "src"), { recursive: true });
    fs.mkdirSync(path.join(tmp, "config"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "src", "vendor.ts"), clientSrc, "utf8");
    fs.writeFileSync(path.join(tmp, "config", "vendor.yaml"), yamlSrc, "utf8");

    const scanned = scanWorkspace(tmp, { crossProcessCache: false });

    // Guardrail 3.2: files MUST remain synced (NOT excluded whole-file)
    assert.equal(scanned.skippedSecrets, 0);
    assert.equal(scanned.localBlindSpots.secretFiltered.length, 0);
    assert.ok(scanned.files.has("src/vendor.ts"));
    assert.ok(scanned.files.has("config/vendor.yaml"));

    const vendorEntry = scanned.files.get("src/vendor.ts");
    const yamlEntry = scanned.files.get("config/vendor.yaml");

    // Tokens are masked to [REDACTED_SECRET], surrounding symbols/code preserved
    assert.ok(vendorEntry.content.includes("export function buildVendorClient()"));
    assert.ok(vendorEntry.content.includes('const clientCred = "[REDACTED_SECRET]";'));
    assert.ok(vendorEntry.content.includes('return connectDb("admin", "[REDACTED_SECRET]");'));
    assert.ok(!vendorEntry.content.includes(genericKey1));
    assert.ok(!vendorEntry.content.includes(genericKey2));

    assert.ok(yamlEntry.content.includes("service: billing"));
    assert.ok(yamlEntry.content.includes("credential_val: [REDACTED_SECRET]"));
    assert.ok(!yamlEntry.content.includes(genericKey3));

    // SHA-256 and byte length match redacted UTF-8 content
    const expectedVendorSha = crypto.createHash("sha256").update(vendorEntry.content, "utf8").digest("hex");
    assert.equal(scanned.manifest["src/vendor.ts"], expectedVendorSha);
    assert.equal(vendorEntry.bytes, Buffer.byteLength(vendorEntry.content, "utf8"));
    assert.equal(vendorEntry.redactedCount, 2);
    assert.equal(yamlEntry.redactedCount, 1);
    assert.equal(scanned.stage2RedactedCount, 3);
    assert.equal(scanned.stage2RedactedFiles.length, 2);

    // readUploadFileContent (lazy upload path) also redacts identically
    const lazyRead = readUploadFileContent(vendorEntry.abs, "src/vendor.ts", scanned.canonRoot);
    assert.equal(lazyRead, vendorEntry.content);
    assert.ok(!lazyRead.includes(genericKey1));
    assert.ok(!lazyRead.includes(genericKey2));

    // Guardrail 3.3: stage2Findings NEVER contain raw tokens
    const findingsJson = JSON.stringify(scanned.stage2Findings);
    assert.ok(!findingsJson.includes(genericKey1));
    assert.ok(!findingsJson.includes(genericKey2));
    assert.ok(!findingsJson.includes(genericKey3));
    assert.ok(scanned.stage2Findings.some((f) => f.maskedToken === maskSecretToken(genericKey1)));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stage 2 false-positive pass-through: Base64 images, SHA hashes, test dummies, 0x constants, X-* headers, and >2000-char minified lines", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nv-stage2-benign-"));
  try {
    const assetsContent = [
      'export const PNG_B64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";',
      'export const PNG_URI = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";',
      'export const SVG_B64 = "PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIxMCIgaGVpZ2h0PSIxMCI+PC9zdmc+";',
      'export const GIT_SHA1 = "4e7a1c92bd83f05e6a2714cb9d3f08e5a6c71b24";',
      'export const SHA256_HEX = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";',
      'export const FNV_SEED = "0x517cc1b727220a95";',
      'export const REQ_HEADER = "X-NanoVec-Request-Id";',
      "",
    ].join("\r\n");

    const testDummyContent = [
      'export const API_KEY = "dummy_key_1234567890";',
      'export const SAMPLE_TOKEN = "example_placeholder_token_9999";',
      "",
    ].join("\n");

    // Guardrail 3.4: single line > 2000 chars skipped (minified bundle protection)
    const rawInsideMinified = ["Tn8vX4qL", "mZ2bR7cW", "5kP3yG6h"].join("");
    const minifiedLine = `${"var a=1;".repeat(260)}const clientCred="${rawInsideMinified}";\n`;
    assert.ok(minifiedLine.length > 2000);

    fs.mkdirSync(path.join(tmp, "src"), { recursive: true });
    fs.mkdirSync(path.join(tmp, "tests"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "src", "assets.ts"), assetsContent, "utf8");
    fs.writeFileSync(path.join(tmp, "tests", "auth.test.ts"), testDummyContent, "utf8");
    fs.writeFileSync(path.join(tmp, "src", "bundle.min.js"), minifiedLine, "utf8");

    const scanned = scanWorkspace(tmp, { crossProcessCache: false });
    assert.equal(scanned.skippedSecrets, 0);
    assert.equal(scanned.stage2RedactedCount, 0);
    assert.equal(scanned.stage2Findings.length, 0);
    assert.equal(scanned.files.size, 3);

    // Exact original bytes including CRLF are preserved when redactedCount === 0
    assert.equal(scanned.files.get("src/assets.ts").content, assetsContent);
    assert.equal(scanned.files.get("tests/auth.test.ts").content, testDummyContent);
    assert.equal(scanned.files.get("src/bundle.min.js").content, minifiedLine);

    // Direct helper check on Base64 image & SHA & dummy
    assert.equal(redactSecretsInText(assetsContent, "src/assets.ts").redactedCount, 0);
    assert.equal(scanTextForSecrets(assetsContent, "src/assets.ts").length, 0);
    assert.ok(scoreSecretCandidate('const API_KEY = "dummy_key_1234567890";', "dummy_key_1234567890", "tests/auth.test.ts") < 0.5);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("CLI --dry-run, --dry-run --json, and --strict-secrets display masked Stage 2 findings and NEVER print raw tokens", () => {
  // parseArgs supports --strict-secrets and NANOVEC_STRICT_SECRETS=1
  assert.equal(parseArgs(["--dry-run"], { env: {} }).strictSecrets, false);
  assert.equal(parseArgs(["--dry-run", "--strict-secrets"], { env: {} }).strictSecrets, true);
  assert.equal(parseArgs(["--dry-run"], { env: { NANOVEC_STRICT_SECRETS: "1" } }).strictSecrets, true);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nv-stage2-dryrun-"));
  try {
    const rawBlockSecret = ["Tn8vX4qL", "mZ2bR7cW", "5kP3yG6h"].join("");
    const rawWarnToken = "sha256-AbCdEf1234567890";

    fs.mkdirSync(path.join(tmp, "src"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".env"), "DB_URL=postgres://user:pass@host/db\n", "utf8");
    fs.writeFileSync(
      path.join(tmp, "src", "client.ts"),
      `export const clientCred = "${rawBlockSecret}";\n`,
      "utf8"
    );
    fs.writeFileSync(
      path.join(tmp, "src", "warn_only.ts"),
      `export const sigFmt = "${rawWarnToken}";\n`,
      "utf8"
    );
    fs.writeFileSync(
      path.join(tmp, "src", "clean.ts"),
      'export const commit = "4e7a1c92bd83f05e6a2714cb9d3f08e5a6c71b24";\n',
      "utf8"
    );

    // 1. Default --dry-run text output
    const dryText = execFileSync(process.execPath, [BIN_PATH, "--dry-run", "--root", tmp], {
      encoding: "utf8",
    });
    assert.match(dryText, /Stage 2 guard\s*:/);
    assert.match(dryText, /\[REDACT\]\s+src\/client\.ts:1/);
    assert.match(dryText, /\[WARN\]\s+src\/warn_only\.ts:1/);
    assert.match(dryText, new RegExp(maskSecretToken(rawBlockSecret).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
    assert.match(dryText, new RegExp(maskSecretToken(rawWarnToken).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
    assert.match(dryText, /\[BLOCKED\]\s+\.env\s+\(secret_path\)/);
    assert.match(dryText, /src\/client\.ts \(/); // Stage 2 file is still listed to sync
    // Guardrail 3.3: raw candidate tokens MUST NEVER appear in stdout
    assert.ok(!dryText.includes(rawBlockSecret), "raw block secret leaked in --dry-run text stdout");
    assert.ok(!dryText.includes(rawWarnToken), "raw warn token leaked in --dry-run text stdout");

    // 2. Default --dry-run --json output
    const dryJsonRaw = execFileSync(process.execPath, [BIN_PATH, "--dry-run", "--root", tmp, "--json"], {
      encoding: "utf8",
    });
    assert.ok(!dryJsonRaw.includes(rawBlockSecret), "raw block secret leaked in --dry-run --json stdout");
    assert.ok(!dryJsonRaw.includes(rawWarnToken), "raw warn token leaked in --dry-run --json stdout");
    const dryJson = JSON.parse(dryJsonRaw);
    assert.equal(dryJson.strict_secrets, false);
    assert.equal(dryJson.stage2_redacted_count, 1);
    assert.deepEqual(dryJson.stage2_redacted_files, [{ path: "src/client.ts", redactedCount: 1 }]);
    assert.equal(dryJson.stage2_findings.length, 2);
    assert.equal(dryJson.skipped_secrets, 1);
    assert.equal(dryJson.sync_file_count, 3);

    // 3. --strict-secrets promotes warn-tier (>=0.55) token to redact without dropping file
    const strictJsonRaw = execFileSync(
      process.execPath,
      [BIN_PATH, "--dry-run", "--root", tmp, "--strict-secrets", "--json"],
      { encoding: "utf8" }
    );
    assert.ok(!strictJsonRaw.includes(rawBlockSecret));
    assert.ok(!strictJsonRaw.includes(rawWarnToken));
    const strictJson = JSON.parse(strictJsonRaw);
    assert.equal(strictJson.strict_secrets, true);
    assert.equal(strictJson.stage2_redacted_count, 2);
    assert.equal(strictJson.stage2_redacted_files.length, 2);
    assert.equal(strictJson.sync_file_count, 3);

    // Verify disk scan cache never stores raw tokens and updates stage2_mode cleanly
    const canon = fs.realpathSync(tmp);
    const wid = computeWorkspaceId(canon);
    const uidPart = typeof process.getuid === "function" ? `-${process.getuid()}` : "";
    const cacheFile = path.join(os.tmpdir(), `nanovec-scan-cache${uidPart}`, `${wid}.v1.json`);
    const cacheRaw = fs.readFileSync(cacheFile, "utf8");
    const cacheParsed = JSON.parse(cacheRaw);
    assert.equal(cacheParsed.scanner_version, SCANNER_VERSION);
    assert.equal(cacheParsed.stage2_mode, "strict");
    assert.ok(!cacheRaw.includes(rawBlockSecret), "disk cache must never store raw secrets");
    assert.ok(!cacheRaw.includes(rawWarnToken), "disk cache must never store raw warn tokens");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("End-to-end CloudClient & McpSession sync uploads Stage 2 redacted content (fresh & lazy cache) with matching SHA-256 and 0 raw leakage", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nv-stage2-sync-"));
  const prevAllowHttp = process.env.NANOVEC_ALLOW_INSECURE_HTTP;
  process.env.NANOVEC_ALLOW_INSECURE_HTTP = "1";

  const rawSecret = ["Tn8vX4qL", "mZ2bR7cW", "5kP3yG6h"].join("");
  const rawWarnToken = "sha256-AbCdEf1234567890";
  const serverFiles = new Map();
  const uploadedPayloads = [];
  const allRawBodies = [];

  const srv = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => {
      raw += c;
    });
    req.on("end", () => {
      allRawBodies.push(raw);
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
        uploadedPayloads.push(body);
        for (const f of body.files || []) {
          const sha = crypto.createHash("sha256").update(f.content, "utf8").digest("hex");
          serverFiles.set(f.path, sha);
        }
        res.end(JSON.stringify({ sync_mode: "incremental" }));
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: "not_found" }));
    });
  });

  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const port = srv.address().port;
  const apiUrl = `http://127.0.0.1:${port}`;

  try {
    fs.mkdirSync(path.join(tmp, ".git"), { recursive: true });
    fs.mkdirSync(path.join(tmp, "src"), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, "src", "client.ts"),
      `export const clientCred = "${rawSecret}";\n`,
      "utf8"
    );
    fs.writeFileSync(
      path.join(tmp, "src", "warn.ts"),
      `export const sigFmt = "${rawWarnToken}";\n`,
      "utf8"
    );

    // 1. Fresh sync via default CloudClient
    const client1 = new CloudClient({ apiUrl, apiKey: ["nv_live", "stage2_e2e_key_1"].join("_") });
    const sync1 = await client1.syncWorkspace(tmp, true);
    assert.equal(sync1.uploaded_files, 2);
    assert.equal(sync1.stage2_redacted_tokens, 1);

    const uploadedClient = uploadedPayloads[0].files.find((f) => f.path === "src/client.ts");
    const uploadedWarn = uploadedPayloads[0].files.find((f) => f.path === "src/warn.ts");
    assert.ok(uploadedClient, "src/client.ts must still be uploaded");
    assert.equal(uploadedClient.content, 'export const clientCred = "[REDACTED_SECRET]";\n');
    assert.equal(uploadedWarn.content, `export const sigFmt = "${rawWarnToken}";\n`);

    // 2. Second fresh CloudClient hits disk cache -> manifest hashes match server -> 0 re-uploads!
    const client2 = new CloudClient({ apiUrl, apiKey: ["nv_live", "stage2_e2e_key_2"].join("_") });
    const sync2 = await client2.syncWorkspace(tmp, true);
    assert.equal(sync2.sync_mode, "unchanged");
    assert.equal(sync2.stage2_redacted_tokens, 1);
    assert.equal(uploadedPayloads.length, 1);

    // 3. Clear server state so lazy disk-cache path must re-upload via readUploadFileContent
    serverFiles.clear();
    const client3 = new CloudClient({ apiUrl, apiKey: ["nv_live", "stage2_e2e_key_3"].join("_") });
    const sync3 = await client3.syncWorkspace(tmp, true);
    assert.equal(sync3.uploaded_files, 2);
    const lazyUploadedClient = uploadedPayloads[1].files.find((f) => f.path === "src/client.ts");
    assert.equal(lazyUploadedClient.content, 'export const clientCred = "[REDACTED_SECRET]";\n');

    // 4. McpSession forwards strictSecrets: true -> CloudClient redacts warn.ts too
    const session = new McpSession({
      defaultRoot: tmp,
      apiUrl,
      apiKey: ["nv_live", "stage2_e2e_key_4"].join("_"),
      strictSecrets: true,
    });
    assert.equal(session.strictSecrets, true);
    assert.equal(session.cloud.strictSecrets, true);
    const syncStrict = await session.cloud.syncWorkspace(tmp, true);
    assert.equal(syncStrict.stage2_redacted_tokens, 2);
    const strictWarn = uploadedPayloads[2].files.find((f) => f.path === "src/warn.ts");
    assert.equal(strictWarn.content, 'export const sigFmt = "[REDACTED_SECRET]";\n');

    // Guardrail: raw high-confidence secret NEVER appeared in ANY HTTP request body
    for (const bodyStr of allRawBodies) {
      assert.ok(!bodyStr.includes(rawSecret), "raw generic secret leaked in HTTP upload payload!");
    }

    // applyStage2SecretGuard direct API check
    const directRes = applyStage2SecretGuard(`const clientCred = "${rawSecret}";`, "src/client.ts");
    assert.equal(directRes.redactedCount, 1);
    assert.equal(directRes.text, 'const clientCred = "[REDACTED_SECRET]";');
  } finally {
    if (prevAllowHttp === undefined) delete process.env.NANOVEC_ALLOW_INSECURE_HTTP;
    else process.env.NANOVEC_ALLOW_INSECURE_HTTP = prevAllowHttp;
    srv.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stage 2 regression: SCREAMING_SNAKE_CASE.method and env.CONSTANT identifier chains are never redacted while dot-delimited secrets stay detected", () => {
  const codeLines = [
    "const authMatch = AUTH_PREFIX_VAL_RE.exec(val);",
    "const hasAuthPrefix = AUTH_PREFIX_VAL_RE.test(val);",
    'const apiKey = resolveApiKey({ envKey: env.NANOVEC_API_KEY || "" });',
    "const parsed = CONFIG_SCHEMA_V2.safeParse(input);",
    "",
  ].join("\n");

  assert.equal(isKnownBenignToken("AUTH_PREFIX_VAL_RE.exec"), true);
  assert.equal(isKnownBenignToken("AUTH_PREFIX_VAL_RE.test"), true);
  assert.equal(isKnownBenignToken("env.NANOVEC_API_KEY"), true);
  assert.equal(isKnownBenignToken("CONFIG_SCHEMA_V2.safeParse"), true);

  assert.deepEqual(scanTextForSecrets(codeLines, "src/scanner.mjs"), []);
  const red = redactSecretsInText(codeLines, "src/scanner.mjs");
  assert.equal(red.redactedCount, 0);
  assert.equal(red.text, codeLines);

  // Dot-delimited real secrets (e.g. random key.secret pairs and JWT-like tokens) must NOT be exempted
  const dotSecret = ["AbCd12Ef34Gh56Ij", "k9m2p7q4r8v1w3x5"].join(".");
  const upperDotSecret = ["XK9M2P7Q4R8W", "a9f3k2m8x4z7q1"].join(".");
  assert.equal(isKnownBenignToken(dotSecret), false);
  assert.equal(isKnownBenignToken(upperDotSecret), false);
  const dotRed = redactSecretsInText(`const clientCred = "${dotSecret}";\n`, "src/client.ts");
  assert.equal(dotRed.redactedCount, 1);
  assert.equal(dotRed.text, 'const clientCred = "[REDACTED_SECRET]";\n');

  // src/nanovec_secret_guard.mjs itself must not be blocked by Stage 0
  const guardSource = fs.readFileSync(GUARD_PATH, "utf8");
  assert.equal(detectSecretContent(guardSource, "src/nanovec_secret_guard.mjs"), null);
});

test("Stage 2 redactSecretsInText preserves original CRLF and LF line endings when redacting", () => {
  const rawSecret = ["Tn8vX4qL", "mZ2bR7cW", "5kP3yG6h"].join("");
  const crlfInput = [
    "export function connect() {",
    `  const clientCred = "${rawSecret}";`,
    "  return clientCred;",
    "}",
    "",
  ].join("\r\n");

  const crlfOut = redactSecretsInText(crlfInput, "src/client.ts");
  assert.equal(crlfOut.redactedCount, 1);
  assert.equal(
    crlfOut.text,
    [
      "export function connect() {",
      '  const clientCred = "[REDACTED_SECRET]";',
      "  return clientCred;",
      "}",
      "",
    ].join("\r\n")
  );
  assert.ok(!crlfOut.text.replace(/\r\n/g, "").includes("\n"), "CRLF input must not be converted to bare LF");

  const lfInput = `const clientCred = "${rawSecret}";\nexport const ok = true;\n`;
  const lfOut = redactSecretsInText(lfInput, "src/client.ts");
  assert.equal(lfOut.redactedCount, 1);
  assert.equal(lfOut.text, 'const clientCred = "[REDACTED_SECRET]";\nexport const ok = true;\n');
  assert.ok(!lfOut.text.includes("\r\n"), "LF input must remain LF");
});
