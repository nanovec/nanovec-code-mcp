import crypto from "node:crypto";
import fs from "node:fs";
import { DEFAULT_API_URL, getOrCreateGuestId, isDefaultApiUrl } from "./credentials.mjs";
import {
  SCANNER_VERSION,
  assertSafeWorkspaceRoot,
  clearDiskScanCache,
  computeWorkspaceId,
  readUploadFileContent,
  scanWorkspace,
} from "./scanner.mjs";

const SYNC_DEBOUNCE_MS = 2000;
const MAX_BATCH_BYTES = 6 * 1024 * 1024;
const MAX_BATCH_FILES = 1000;
const DEFAULT_FETCH_TIMEOUT_MS = 25_000;
const DEFAULT_SESSION_MAX_CALLS = 12;
const DEFAULT_SESSION_TTL_MS = 5 * 60 * 1000;
const DEFAULT_CIRCUIT_THRESHOLD = 2;
const DEFAULT_CIRCUIT_COOLDOWN_MS = 60_000;

function computeManifestFingerprint(manifest) {
  const hash = crypto.createHash("sha256");
  const keys = Object.keys(manifest || {}).sort();
  for (const k of keys) {
    hash.update(k);
    hash.update("\0");
    hash.update(String(manifest[k] || ""));
    hash.update("\n");
  }
  return hash.digest("hex");
}

export { DEFAULT_API_URL };

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

export function validateApiUrl(rawUrl) {
  const clean = String(rawUrl || DEFAULT_API_URL).trim().replace(/\/+$/, "");
  let parsed;
  try {
    parsed = new URL(clean);
  } catch {
    throw new Error(`Invalid API URL: '${rawUrl}'`);
  }
  const proto = parsed.protocol.toLowerCase();
  const host = parsed.hostname.toLowerCase();
  if (proto === "https:") {
    return clean;
  }
  if (proto === "http:" && (LOOPBACK_HOSTS.has(host) || process.env.NANOVEC_ALLOW_INSECURE_HTTP === "1")) {
    return clean;
  }
  throw new Error(
    `Refusing insecure API URL '${clean}': HTTPS is required for non-loopback hosts (set NANOVEC_ALLOW_INSECURE_HTTP=1 only for trusted local networks).`
  );
}

function hasProxyEnv(env = process.env) {
  return Boolean(
    env.HTTPS_PROXY || env.https_proxy || env.HTTP_PROXY || env.http_proxy || env.ALL_PROXY || env.all_proxy
  );
}

function formatFetchError(err, endpoint, env = process.env) {
  const code = err?.cause?.code || err?.code || "";
  const baseMsg = String(err?.message || err || "fetch failed");
  const codeTag = code && !baseMsg.includes(code) ? ` (${code})` : "";
  const proxyHint =
    hasProxyEnv(env) && env.NODE_USE_ENV_PROXY !== "1"
      ? " Hint: proxy env detected (HTTP_PROXY/HTTPS_PROXY) — restart with NODE_USE_ENV_PROXY=1."
      : "";
  return new Error(`request to ${endpoint} failed${codeTag}: ${baseMsg}.${proxyHint}`.trim());
}

function formatHttpErrorBody(status, data) {
  if (status === 426) {
    const msg = data?.message ? String(data.message).slice(0, 200) : "Client version is too old.";
    return `${msg} Upgrade with: npx -y nanovec-mcp@latest setup`;
  }
  const rawMsg = data?.message ? String(data.message) : typeof data?.raw === "string" ? data.raw : JSON.stringify(data);
  const trimmed = String(rawMsg || "").trim();
  if (/^\s*(?:<!doctype|<html\b)/i.test(trimmed)) {
    return `HTTP ${status} upstream HTML error response (omitted)`;
  }
  return trimmed.length > 300 ? `${trimmed.slice(0, 297)}...` : trimmed;
}

const PKG_VERSION = (() => {
  try {
    const raw = fs.readFileSync(new URL("../package.json", import.meta.url), "utf8");
    return String(JSON.parse(raw).version || "unknown").trim() || "unknown";
  } catch {
    return "unknown";
  }
})();

function isDebugTimingEnabled() {
  return process.env.NANOVEC_DEBUG_TIMING === "1" || process.env.NANOVEC_DEBUG === "1";
}

function logDebugTiming(event, fields) {
  if (!isDebugTimingEnabled()) return;
  try {
    process.stderr.write(`[nanovec-timing] ${JSON.stringify({ event, ...fields })}\n`);
  } catch {
    // ignore stderr write errors
  }
}

export class CloudClient {
  constructor({
    apiUrl,
    apiKey,
    guestId = "",
    sessionId,
    profile = "unknown",
    clientVersion = PKG_VERSION,
    timeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
    sessionMaxCalls = DEFAULT_SESSION_MAX_CALLS,
    sessionTtlMs = DEFAULT_SESSION_TTL_MS,
    circuitFailureThreshold = DEFAULT_CIRCUIT_THRESHOLD,
    circuitCooldownMs = DEFAULT_CIRCUIT_COOLDOWN_MS,
    strictSecrets = process.env.NANOVEC_STRICT_SECRETS === "1",
    nowFn = () => Date.now(),
  }) {
    this.apiUrl = validateApiUrl(apiUrl || DEFAULT_API_URL);
    this.apiKey = String(apiKey || "").trim();
    this.strictSecrets = Boolean(strictSecrets);
    this.profile = String(profile || "unknown").trim().toLowerCase() === "full"
      ? "full"
      : String(profile || "unknown").trim().toLowerCase() === "core"
        ? "core"
        : "unknown";
    this.clientVersion = String(clientVersion || PKG_VERSION).trim() || "unknown";
    this._pendingPrevSyncErr = "";
    const explicitGuest = String(guestId || "").trim();
    this.guestId = this.apiKey
      ? ""
      : explicitGuest || (isDefaultApiUrl(this.apiUrl) ? getOrCreateGuestId() : "");
    this.nowFn = typeof nowFn === "function" ? nowFn : () => Date.now();
    this.sessionPinned = typeof sessionId === "string";
    this.sessionDisabled = process.env.NANOVEC_SESSION_DELTA === "0";
    this.sessionId = this.sessionPinned
      ? sessionId.trim()
      : this.sessionDisabled
        ? ""
        : crypto.randomUUID();
    this.sessionMaxCalls = Math.max(1, Number(sessionMaxCalls) || DEFAULT_SESSION_MAX_CALLS);
    this.sessionTtlMs = Math.max(1000, Number(sessionTtlMs) || DEFAULT_SESSION_TTL_MS);
    this.sessionCallCount = 0;
    this.sessionStartedAt = this.nowFn();
    this.circuitFailureThreshold = Math.max(1, Number(circuitFailureThreshold) || DEFAULT_CIRCUIT_THRESHOLD);
    this.circuitCooldownMs = Math.max(1000, Number(circuitCooldownMs) || DEFAULT_CIRCUIT_COOLDOWN_MS);
    this.consecutiveFailures = 0;
    this.circuitOpenUntil = 0;
    this.timeoutMs = Math.max(1000, Number(timeoutMs) || DEFAULT_FETCH_TIMEOUT_MS);
    this.lastSyncedAt = new Map();
    this.lastScanMeta = new Map();
    this.lastManifestFingerprints = new Map();
    this.syncedRoots = new Map();
    this.statCaches = new Map();
    this.failedSyncErrors = new Map();
    this.sessionsByWorkspace = new Map();
    this.localWorkspaceState = new Map();
  }

  _buildSyncError(stage, resp, fileCount) {
    const errCode = resp.data?.error ? ` ${resp.data.error}` : "";
    const detail = formatHttpErrorBody(resp.status, resp.data);
    if (resp.status === 413) {
      return new Error(
        `${stage} failed (${resp.status}${errCode}): ${detail}. Use --root <subdir> to scope a smaller directory or exclude extra files in .nanovecignore (matched ${fileCount} files), then retry with workspace_sync.`
      );
    }
    return new Error(`${stage} failed (${resp.status}${errCode}): ${detail}`);
  }

  _nextSessionId(workspaceKey = "") {
    if (this.sessionDisabled || !this.sessionId) return "";
    if (this.sessionPinned) return this.sessionId;
    const now = this.nowFn();
    const wsKey = String(workspaceKey || "");
    if (!wsKey || (this.sessionsByWorkspace.size === 0 && !this.sessionsByWorkspace.has(wsKey))) {
      if (this.sessionCallCount >= this.sessionMaxCalls || now - this.sessionStartedAt > this.sessionTtlMs) {
        this.sessionId = crypto.randomUUID();
        this.sessionCallCount = 0;
        this.sessionStartedAt = now;
      }
      this.sessionCallCount += 1;
      if (wsKey) {
        this.sessionsByWorkspace.set(wsKey, {
          id: this.sessionId,
          callCount: this.sessionCallCount,
          startedAt: this.sessionStartedAt,
          isPrimary: true,
        });
      }
      return this.sessionId;
    }
    let st = this.sessionsByWorkspace.get(wsKey);
    if (!st) {
      st = { id: crypto.randomUUID(), callCount: 0, startedAt: now, isPrimary: false };
      this.sessionsByWorkspace.set(wsKey, st);
    }
    if (st.callCount >= this.sessionMaxCalls || now - st.startedAt > this.sessionTtlMs) {
      st.id = crypto.randomUUID();
      st.callCount = 0;
      st.startedAt = now;
    }
    st.callCount += 1;
    if (st.isPrimary) {
      this.sessionId = st.id;
      this.sessionCallCount = st.callCount;
      this.sessionStartedAt = st.startedAt;
    }
    return st.id;
  }

  _recordCircuitSuccess() {
    this.consecutiveFailures = 0;
    this.circuitOpenUntil = 0;
  }

  _recordCircuitFailure() {
    this.consecutiveFailures += 1;
    if (this.consecutiveFailures >= this.circuitFailureThreshold) {
      this.circuitOpenUntil = this.nowFn() + this.circuitCooldownMs;
    }
  }

  async _jsonFetch(
    endpoint,
    method = "GET",
    body = null,
    maxRetries = 2,
    { anonymous = false, bypassCircuit = false, retryOnTimeout = true } = {}
  ) {
    if (!bypassCircuit && this.circuitOpenUntil > 0) {
      const now = this.nowFn();
      if (now < this.circuitOpenUntil) {
        const waitSec = Math.ceil((this.circuitOpenUntil - now) / 1000);
        throw new Error(
          `NanoVec cloud temporarily unavailable (circuit open for ${waitSec}s); fallback to local grep / code_read_range.`
        );
      }
      // Half-open probe allowed
      this.circuitOpenUntil = 0;
    }

    const headers = {
      "X-Nanovec-Client-Version": this.clientVersion,
      "X-Nanovec-Profile": this.profile,
      "X-Nanovec-Scanner-Version": String(SCANNER_VERSION),
    };
    if (!anonymous) {
      if (this.apiKey) {
        headers.Authorization = `Bearer ${this.apiKey}`;
      } else if (this.guestId) {
        headers["X-Nanovec-Guest-Id"] = this.guestId;
      }
      if (endpoint === "/v1/mcp/call") {
        const sid = this._nextSessionId(body?.workspace_id || "");
        if (sid) {
          headers["X-Nanovec-Session"] = sid;
        }
      }
      if (endpoint === "/v1/sync/manifest" && this._pendingPrevSyncErr) {
        headers["X-Nanovec-Prev-Sync-Err"] = this._pendingPrevSyncErr;
        this._pendingPrevSyncErr = "";
      }
    }
    if (body !== null) {
      headers["Content-Type"] = "application/json";
    }
    const payloadStr = body !== null ? JSON.stringify(body) : undefined;

    for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
      let resp;
      let text;
      const controller = new AbortController();
      let timeoutId;
      const timeoutPromise = new Promise((_, reject) => {
        timeoutId = setTimeout(() => {
          controller.abort();
          const timeoutErr = new Error(`request to ${endpoint} timed out after ${this.timeoutMs}ms.`);
          timeoutErr.name = "TimeoutError";
          reject(timeoutErr);
        }, this.timeoutMs);
        if (typeof timeoutId.unref === "function") timeoutId.unref();
      });
      try {
        const fetchPromise = fetch(`${this.apiUrl}${endpoint}`, {
          method,
          headers,
          body: payloadStr,
          redirect: "error",
          signal: controller.signal,
        });
        fetchPromise.catch(() => {});
        resp = await Promise.race([fetchPromise, timeoutPromise]);
        const textPromise = resp.text();
        textPromise.catch(() => {});
        text = await Promise.race([textPromise, timeoutPromise]);
      } catch (err) {
        const isTimeout = err?.name === "TimeoutError" || err?.name === "AbortError";
        const allowTimeoutRetry = retryOnTimeout && endpoint !== "/v1/mcp/call";
        if (attempt < maxRetries && (!isTimeout || allowTimeoutRetry)) {
          const delayMs = 400 * Math.pow(2, attempt);
          await new Promise((r) => setTimeout(r, delayMs));
          continue;
        }
        if (!bypassCircuit) this._recordCircuitFailure();
        if (endpoint === "/v1/sync/manifest" || endpoint === "/v1/sync/upload") {
          this._pendingPrevSyncErr = "network_proxy";
        }
        if (isTimeout) {
          const codeHint = hasProxyEnv() && process.env.NODE_USE_ENV_PROXY !== "1"
            ? " Hint: proxy env detected — restart with NODE_USE_ENV_PROXY=1."
            : "";
          throw new Error(`request to ${endpoint} timed out after ${this.timeoutMs}ms.${codeHint}`);
        }
        throw formatFetchError(err, endpoint);
      } finally {
        clearTimeout(timeoutId);
      }

      let json;
      let parsedJson = true;
      try {
        json = JSON.parse(text);
      } catch {
        parsedJson = false;
        json = { raw: text };
      }

      if (resp.status === 503 && attempt < maxRetries) {
        const retryHdr = Number(resp.headers.get("retry-after") || json?.retry_after_secs || 0);
        const delayMs = retryHdr > 0 ? Math.min(retryHdr * 1000, 5000) : 500 * Math.pow(2, attempt);
        await new Promise((r) => setTimeout(r, delayMs));
        continue;
      }
      if (resp.status >= 500) {
        if (!bypassCircuit) this._recordCircuitFailure();
      } else if (resp.ok && resp.status !== 204 && !parsedJson) {
        if (!bypassCircuit) this._recordCircuitFailure();
        throw new Error(
          `invalid non-JSON response (${resp.status}) from ${endpoint}: ${text.slice(0, 120).replace(/\s+/g, " ")}`
        );
      } else if (resp.ok && json && typeof json === "object" && !Array.isArray(json) && json.error) {
        if (!bypassCircuit) this._recordCircuitFailure();
        throw new Error(`cloud error (${resp.status}) from ${endpoint}: ${formatHttpErrorBody(resp.status, json)}`);
      } else {
        this._recordCircuitSuccess();
      }
      return { status: resp.status, ok: resp.ok, data: json };
    }
  }

  async getHealth({ maxRetries = 2 } = {}) {
    const r = await this._jsonFetch("/v1/health", "GET", null, maxRetries, { anonymous: true, bypassCircuit: true });
    if (!r.ok) {
      throw new Error(`health error (${r.status}): ${formatHttpErrorBody(r.status, r.data)}`);
    }
    return r.data;
  }

  async getUsage() {
    const r = await this._jsonFetch("/v1/account/usage", "GET", null);
    if (!r.ok) {
      throw new Error(`usage error (${r.status}): ${formatHttpErrorBody(r.status, r.data)}`);
    }
    return r.data;
  }

  async purgeWorkspace(rootDir) {
    const canon = fs.realpathSync(rootDir);
    assertSafeWorkspaceRoot(canon);
    const workspaceId = computeWorkspaceId(canon);
    const r = await this._jsonFetch(`/v1/workspace/${encodeURIComponent(workspaceId)}`, "DELETE", null, 1, {
      bypassCircuit: true,
    });
    if (!r.ok && r.status !== 404) {
      throw new Error(`purge failed (${r.status}): ${formatHttpErrorBody(r.status, r.data)}`);
    }
    this.lastSyncedAt.delete(workspaceId);
    this.lastScanMeta.delete(workspaceId);
    this.lastManifestFingerprints.delete(workspaceId);
    this.syncedRoots.delete(workspaceId);
    this.statCaches.delete(workspaceId);
    this.failedSyncErrors.delete(workspaceId);
    this.localWorkspaceState.delete(workspaceId);
    const cacheCleared = clearDiskScanCache(workspaceId);
    return { purged: true, workspace_id: workspaceId, status: r.status, cache_cleared: cacheCleared };
  }

  async syncWorkspace(rootDir, force = false) {
    const canon = fs.realpathSync(rootDir);
    assertSafeWorkspaceRoot(canon);
    const workspaceId = computeWorkspaceId(canon);
    if (force) {
      this.failedSyncErrors.delete(workspaceId);
    } else {
      const cachedErr = this.failedSyncErrors.get(workspaceId);
      if (cachedErr) {
        throw cachedErr;
      }
    }
    const now = this.nowFn();
    const prevTs = this.lastSyncedAt.get(workspaceId) || 0;
    const prevMeta = this.lastScanMeta.get(workspaceId);
    const prevFingerprint = this.lastManifestFingerprints.get(workspaceId) || "";

    let statCache = this.statCaches.get(workspaceId);
    if (!statCache) {
      statCache = new Map();
      this.statCaches.set(workspaceId, statCache);
    }
    // Always run fast local stat-cached scan so immediate post-edit tool calls
    // detect file additions, edits, or deletions even within SYNC_DEBOUNCE_MS.
    const syncStartMs = Date.now();
    const scanStartMs = Date.now();
    const scanned = scanWorkspace(canon, {
      statCache,
      lazyContent: true,
      retainFreshContent: true,
      strictSecrets: this.strictSecrets,
    });
    const scanMs = Date.now() - scanStartMs;
    const fpStartMs = Date.now();
    const curFingerprint = computeManifestFingerprint(scanned.manifest);
    const fingerprintMs = Date.now() - fpStartMs;
    this.lastScanMeta.set(workspaceId, {
      totalFiles: scanned.files.size,
      skippedSecrets: scanned.skippedSecrets,
      skippedSecretContents: scanned.skippedByReason?.secret_content || 0,
      blockedProdSecretFiles: scanned.blockedProductionFiles?.length || 0,
      stage2RedactedTokens: scanned.stage2RedactedCount || 0,
    });
    this.localWorkspaceState.set(workspaceId, {
      root: canon,
      syncedFiles: scanned.files.size,
      localBlindSpots: scanned.localBlindSpots,
    });

    // Skip the network manifest round-trip ONLY when local files are provably unchanged
    // within the debounce window. Any local edit/add/delete triggers immediate delta re-sync.
    if (!force && prevMeta && prevFingerprint && prevFingerprint === curFingerprint && now - prevTs < SYNC_DEBOUNCE_MS) {
      logDebugTiming("sync_workspace", {
        workspace_id: workspaceId,
        mode: "debounce_skip",
        files: scanned.files.size,
        scan_ms: scanMs,
        fingerprint_ms: fingerprintMs,
        total_sync_ms: Date.now() - syncStartMs,
      });
      return {
        skipped_debounce: true,
        sync_mode: "unchanged_local",
        workspace_id: workspaceId,
        total_files: scanned.files.size,
        skipped_secrets: scanned.skippedSecrets,
        skipped_secret_contents: scanned.skippedByReason?.secret_content || 0,
        blocked_prod_secret_files: scanned.blockedProductionFiles?.length || 0,
        stage2_redacted_tokens: scanned.stage2RedactedCount || 0,
      };
    }

    const manifestStartMs = Date.now();
    const manResp = await this._jsonFetch("/v1/sync/manifest", "POST", {
      workspace_id: scanned.workspaceId,
      scanner_version: SCANNER_VERSION,
      blocked_secret_files: scanned.skippedSecrets || 0,
      files: scanned.manifest,
      total_bytes: scanned.totalBytes,
    });
    if (!manResp.ok) {
      const err = this._buildSyncError("manifest sync", manResp, scanned.files.size);
      if (manResp.status === 413) {
        this.failedSyncErrors.set(workspaceId, err);
      }
      throw err;
    }

    const manifestMs = Date.now() - manifestStartMs;
    const needUpload = Array.isArray(manResp.data.need_upload) ? manResp.data.need_upload : [];
    const toDelete = Array.isArray(manResp.data.to_delete) ? manResp.data.to_delete : [];
    const wsExists = Boolean(manResp.data.workspace_exists);

    let lastUploadResp = null;
    if (needUpload.length === 0 && toDelete.length === 0 && wsExists) {
      this.lastSyncedAt.set(scanned.workspaceId, this.nowFn());
      this.lastManifestFingerprints.set(scanned.workspaceId, curFingerprint);
      this.syncedRoots.set(scanned.workspaceId, canon);
      logDebugTiming("sync_workspace", {
        workspace_id: scanned.workspaceId,
        mode: "manifest_up_to_date",
        files: scanned.files.size,
        scan_ms: scanMs,
        fingerprint_ms: fingerprintMs,
        manifest_ms: manifestMs,
        total_sync_ms: Date.now() - syncStartMs,
      });
      return {
        workspace_id: scanned.workspaceId,
        sync_mode: "unchanged",
        added: 0,
        updated: 0,
        deleted: 0,
        unchanged: scanned.files.size,
        total_files: scanned.files.size,
        skipped_secrets: scanned.skippedSecrets,
        skipped_secret_contents: scanned.skippedByReason?.secret_content || 0,
        blocked_prod_secret_files: scanned.blockedProductionFiles?.length || 0,
        stage2_redacted_tokens: scanned.stage2RedactedCount || 0,
      };
    }

    // Batch uploads into <= 6MB and <= 1000-file chunks; apply deletions on final batch
    const batches = [];
    let current = [];
    let currentBytes = 0;
    for (const rel of needUpload) {
      const entry = scanned.files.get(rel);
      if (!entry) continue;
      const content = entry.content !== null
        ? entry.content
        : readUploadFileContent(entry.abs, rel, canon, { strictSecrets: this.strictSecrets });
      if (current.length > 0 && (currentBytes + entry.bytes > MAX_BATCH_BYTES || current.length >= MAX_BATCH_FILES)) {
        batches.push(current);
        current = [];
        currentBytes = 0;
      }
      current.push({ path: rel, content });
      currentBytes += entry.bytes;
    }
    if (current.length > 0 || batches.length === 0) {
      batches.push(current);
    }

    const useMultiBatchStaging = batches.length > 1;
    const readFilesMs = Date.now() - (manifestStartMs + manifestMs);
    const uploadStartMs = Date.now();
    const syncId = useMultiBatchStaging ? crypto.randomBytes(12).toString("hex") : null;
    for (let i = 0; i < batches.length; i += 1) {
      const isLast = i === batches.length - 1;
      const payload = {
        workspace_id: scanned.workspaceId,
        scanner_version: SCANNER_VERSION,
        files: batches[i],
        deletions: isLast ? toDelete : [],
      };
      if (useMultiBatchStaging) {
        payload.sync_id = syncId;
        payload.stage_only = !isLast;
        payload.commit = isLast;
      }
      const upResp = await this._jsonFetch("/v1/sync/upload", "POST", payload);
      if (!upResp.ok) {
        const err = this._buildSyncError("upload", upResp, scanned.files.size);
        if (upResp.status === 413) {
          this.failedSyncErrors.set(workspaceId, err);
        }
        throw err;
      }
      lastUploadResp = upResp.data;
    }

    this.failedSyncErrors.delete(scanned.workspaceId);

    const uploadMs = Date.now() - uploadStartMs;
    this.lastSyncedAt.set(scanned.workspaceId, this.nowFn());
    this.lastManifestFingerprints.set(scanned.workspaceId, curFingerprint);
    this.syncedRoots.set(scanned.workspaceId, canon);
    logDebugTiming("sync_workspace", {
      workspace_id: scanned.workspaceId,
      mode: lastUploadResp?.sync_mode || "incremental",
      files: scanned.files.size,
      uploaded_files: needUpload.length,
      deleted_files: toDelete.length,
      batches: batches.length,
      scan_ms: scanMs,
      fingerprint_ms: fingerprintMs,
      manifest_ms: manifestMs,
      read_files_ms: readFilesMs,
      upload_ms: uploadMs,
      total_sync_ms: Date.now() - syncStartMs,
    });
    return {
      workspace_id: scanned.workspaceId,
      sync_mode: lastUploadResp?.sync_mode || "incremental",
      skipped_secrets: scanned.skippedSecrets,
      skipped_secret_contents: scanned.skippedByReason?.secret_content || 0,
      blocked_prod_secret_files: scanned.blockedProductionFiles?.length || 0,
      stage2_redacted_tokens: scanned.stage2RedactedCount || 0,
      uploaded_files: needUpload.length,
      deleted_files: toDelete.length,
      sync: lastUploadResp?.sync || null,
      overview: lastUploadResp?.overview || null,
      ram_bytes: lastUploadResp?.ram_bytes || 0,
    };
  }

  getWorkspaceLocalState(rootDir) {
    if (!rootDir) return null;
    try {
      const canon = fs.realpathSync(rootDir);
      const workspaceId = computeWorkspaceId(canon);
      return this.localWorkspaceState.get(workspaceId) || null;
    } catch {
      return null;
    }
  }

  async callTool(rootDir, toolName, args = {}) {
    const callTotalStartMs = Date.now();
    const syncInfo = await this.syncWorkspace(rootDir, false);
    const syncMs = Date.now() - callTotalStartMs;
    const workspaceId = syncInfo.workspace_id;

    let retry410 = false;
    const mcpCallStartMs = Date.now();
    let res = await this._jsonFetch(
      "/v1/mcp/call",
      "POST",
      {
        workspace_id: workspaceId,
        tool: toolName,
        arguments: args,
      },
      2,
      { retryOnTimeout: false }
    );

    // Transparent 410 WORKSPACE_EXPIRED auto-resync + single retry
    if (res.status === 410 && res.data?.error === "WORKSPACE_EXPIRED") {
      retry410 = true;
      await this.syncWorkspace(rootDir, true);
      res = await this._jsonFetch(
        "/v1/mcp/call",
        "POST",
        {
          workspace_id: workspaceId,
          tool: toolName,
          arguments: args,
        },
        2,
        { retryOnTimeout: false }
      );
    }
    const mcpCallMs = Date.now() - mcpCallStartMs;
    logDebugTiming("call_tool", {
      workspace_id: workspaceId,
      tool: toolName,
      sync_ms: syncMs,
      mcp_call_ms: mcpCallMs,
      retry_410: retry410,
      status: res.status,
      total_ms: Date.now() - callTotalStartMs,
    });

    if (!res.ok) {
      const errCode = res.data?.error ? ` ${res.data.error}` : "";
      throw new Error(
        `cloud tool '${toolName}' failed (${res.status}${errCode}): ${formatHttpErrorBody(res.status, res.data)}`
      );
    }
    return res.data;
  }
}
