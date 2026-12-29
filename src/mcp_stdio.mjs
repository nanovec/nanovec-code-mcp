import fs from "node:fs";
import path from "node:path";
import { CloudClient } from "./cloud_client.mjs";
import { localCodeCheck, localReadRange, LocalSessionDelta } from "./local_tools.mjs";
import { formatMcpToolOutput } from "./mcp_formatter.mjs";
import { MCP_INITIALIZE_INSTRUCTIONS } from "./rules_init.mjs";
import { MAX_AUTO_BOUND_ROOTS, validateAutoBindRoot } from "./scanner.mjs";

const PKG_JSON = JSON.parse(
  fs.readFileSync(new URL("../package.json", import.meta.url), "utf8")
);
export const CLIENT_VERSION = String(PKG_JSON.version || "0.9.42");
const MCP_PROTOCOL_VERSION = "2024-11-05";
export const SKILL_RESOURCE_URI = "skill://nanovec-code-navigator/SKILL.md";
const SKILL_MD_URL = new URL("../skill/SKILL.md", import.meta.url);

export const CORE_TOOL_NAMES = new Set([
  "code_impact",
  "call_graph",
  "code_search",
  "code_read_range",
]);

export const EAGER_TOOL_META = Object.freeze({
  "antigravity/alwaysLoad": true,
  "anthropic/alwaysLoad": true,
});

const READ_ONLY_ANNOTATIONS = Object.freeze({
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
});

const TOOL_ANNOTATIONS_BY_NAME = Object.freeze({
  code_check: Object.freeze({
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  }),
  project_memory: Object.freeze({
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: false,
  }),
  workspace_sync: Object.freeze({
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  }),
});

function toolAnnotationsFor(name) {
  return { ...(TOOL_ANNOTATIONS_BY_NAME[name] || READ_ONLY_ANNOTATIONS) };
}

export function normalizeProfile(profile) {
  const p = String(profile || "core").trim().toLowerCase();
  if (p === "full") return "full";
  return "core";
}

export function cloudToolDefinitions(profile = "core", { autoBindRoot = false } = {}) {
  const all = [
    {
      name: "workspace_brief",
      description: "One-shot repo onboarding overview. Skip for targeted bug/symbol lookups; call code_search directly.",
      inputSchema: {
        type: "object",
        properties: {
          max_findings: { type: "integer", default: 10 },
          root: { type: "string" },
        },
      },
    },
    {
      name: "workspace_overview",
      description: "Returns workspace index statistics and language breakdown.",
      inputSchema: {
        type: "object",
        properties: { root: { type: "string" } },
      },
    },
    {
      name: "workspace_tree",
      description: "Lists workspace directory tree respecting .gitignore (allows .github/.gitlab/.circleci).",
      inputSchema: {
        type: "object",
        properties: {
          path: { type: "string", default: "." },
          max_depth: { type: "integer", default: 3 },
          include_hidden: { type: "boolean", default: false },
          ext: { type: "string" },
          limit: { type: "integer", default: 200 },
          root: { type: "string" },
        },
      },
    },
    {
      name: "code_grep",
      description: "Fast parallel literal/regex search across synced workspace files.",
      inputSchema: {
        type: "object",
        required: ["pattern"],
        properties: {
          pattern: { type: "string" },
          is_regex: { type: "boolean", default: false },
          case_sensitive: { type: "boolean", default: false },
          path_prefix: { type: "string" },
          ext: { type: "string" },
          include_unindexed: { type: "boolean", default: true },
          context_lines: { type: "integer", default: 0 },
          limit: { type: "integer", default: 50 },
          root: { type: "string" },
        },
      },
    },
    {
      name: "code_search",
      description: "Start here before grep/find for concept, cross-cutting, or multilingual code exploration. Fast multilingual (EN/JA/ZH/KO & more) codebase search across 15 programming languages returning symbol locations, top-1 match snippet, and line ranges (default top_k: 3).",
      inputSchema: {
        type: "object",
        required: ["query"],
        properties: {
          query: {
            type: "string",
            description:
              'Search query; supports optional inline filters lang:, kind:, path:, name: (quote spaces e.g. path:"my dir"; unknown prefixes are treated as plain query terms)',
          },
          top_k: {
            type: "integer",
            default: 3,
            description: "Max hits to return (default 3; when include_text:true, weak tail hits may be trimmed unless adaptive_cutoff:false)",
          },
          lang: { type: "string" },
          kind: { type: "string" },
          path_prefix: { type: "string" },
          dedupe_symbols: { type: "boolean", default: true },
          include_text: { type: "boolean", default: false },
          adaptive_cutoff: {
            type: "boolean",
            description: "When include_text:true (default true), prunes low-relevance tail hits so returned may be < top_k (cutoff_applied:true, dropped_hits); set false to keep up to top_k hits",
          },
          include_generated: { type: "boolean", default: false },
          max_response_tokens: {
            type: "integer",
            description: "Optional token budget for high-density result packing",
          },
          force_full: {
            type: "boolean",
            default: false,
            description: "Return full text instead of a compact session pointer/diff",
          },
          root: { type: "string" },
        },
      },
    },
    {
      name: "code_outline",
      description: "Lists extracted symbols and line ranges for a file or directory; auto-summarizes large trees.",
      inputSchema: {
        type: "object",
        properties: {
          path: { type: "string", default: "." },
          exported_only: { type: "boolean", default: false },
          summary_only: { type: "boolean" },
          verbose: { type: "boolean", default: false },
          max_depth: { type: "integer", default: 0 },
          limit: { type: "integer", default: 0 },
          root: { type: "string" },
        },
      },
    },
    {
      name: "code_symbol",
      description: "Looks up symbol definition + body by name.",
      inputSchema: {
        type: "object",
        required: ["name"],
        properties: {
          name: { type: "string" },
          kind: { type: "string" },
          lang: { type: "string" },
          include_body: { type: "boolean", default: true },
          verbose: { type: "boolean", default: false },
          force_full: {
            type: "boolean",
            default: false,
            description: "Return full text instead of a compact session pointer/diff",
          },
          root: { type: "string" },
        },
      },
    },
    {
      name: "code_references",
      description: "Finds identifier definitions, calls, and references skipping comments and string literals.",
      inputSchema: {
        type: "object",
        required: ["symbol"],
        properties: {
          symbol: { type: "string" },
          path_prefix: { type: "string" },
          receiver_or_type: { type: "string" },
          limit: { type: "integer", default: 50 },
          root: { type: "string" },
        },
      },
    },
    {
      name: "call_graph",
      description: "Use when tracing multi-hop callers or callees across files. Builds bounded intra-workspace callers/callees graph (depth 1..3; supports Type.Method).",
      inputSchema: {
        type: "object",
        required: ["symbol"],
        properties: {
          symbol: { type: "string" },
          direction: {
            type: "string",
            enum: ["callers", "callees", "both"],
            default: "both",
            description: "Graph direction: callers, callees, or both",
          },
          depth: { type: "integer", default: 1 },
          lang: { type: "string" },
          path: { type: "string" },
          max_results: { type: "integer", default: 50 },
          max_chars: { type: "integer", default: 16000 },
          root: { type: "string" },
        },
      },
    },
    {
      name: "code_impact",
      description: "Call before renaming, deleting, or changing a symbol's signature or public contract (skip for internal-only edits). Static change impact for a file or symbol (callers, affected tests; verbose expands samples).",
      inputSchema: {
        type: "object",
        required: ["target"],
        properties: {
          target: { type: "string" },
          verbose: { type: "boolean", default: false },
          path: { type: "string" },
          receiver: { type: "string" },
          max_hops: { type: "integer", default: 3 },
          root: { type: "string" },
        },
      },
    },
    {
      name: "code_read_range",
      description: "Use instead of whole-file reads when you only need lines around a code_search hit. Reads bounded 1-based line range from a local file (executed 100% locally).",
      inputSchema: {
        type: "object",
        required: ["path"],
        properties: {
          path: { type: "string" },
          start_line: { type: "integer", default: 1 },
          end_line: { type: "integer" },
          force_full: {
            type: "boolean",
            default: false,
            description: "Return full text instead of a compact session pointer/diff",
          },
          root: { type: "string" },
        },
      },
    },
    {
      name: "code_audit",
      description: "Parallel static audit for Go, Rust, TypeScript/JS, Python, C, and C# bug, concurrency, and safety patterns.",
      inputSchema: {
        type: "object",
        properties: {
          path_prefix: { type: "string" },
          lang: { type: "string" },
          min_severity: { type: "string", default: "warning" },
          rule_id: { type: "string" },
          limit: { type: "integer", default: 50 },
          root: { type: "string" },
        },
      },
    },
    {
      name: "code_check",
      description: "Safe allowlisted local compiler/linter/test runner (executed 100% locally).",
      inputSchema: {
        type: "object",
        properties: {
          lang: { type: "string" },
          action: { type: "string" },
          target: { type: "string" },
          test_filter: { type: "string" },
          timeout_sec: { type: "integer", default: 60 },
          root: { type: "string" },
        },
      },
    },
    {
      name: "code_idioms",
      description: "Lookup of curated Go, Rust, TypeScript, and Go-to-Rust best-practice idioms.",
      inputSchema: {
        type: "object",
        required: ["query"],
        properties: {
          query: { type: "string" },
          lang: { type: "string" },
          top_k: { type: "integer", default: 4 },
          root: { type: "string" },
        },
      },
    },
    {
      name: "project_memory",
      description: "Stores, recalls, lists, or deletes session notes inside RAM workspace.",
      inputSchema: {
        type: "object",
        required: ["action"],
        properties: {
          action: { type: "string" },
          title: { type: "string" },
          content: { type: "string" },
          category: { type: "string" },
          tags: { type: "array", items: { type: "string" } },
          files: { type: "array", items: { type: "string" } },
          query: { type: "string" },
          id: { type: "string" },
          top_k: { type: "integer", default: 5 },
          root: { type: "string" },
        },
      },
    },
    {
      name: "workspace_sync",
      description: "Synchronizes changed local workspace files (SHA-256 diff) to NanoVec Cloud RAM.",
      inputSchema: {
        type: "object",
        properties: { root: { type: "string" } },
      },
    },
  ];
  const attachCoreMeta = (tools) =>
    tools.map((t) => {
      const base = { ...t, annotations: toolAnnotationsFor(t.name) };
      return CORE_TOOL_NAMES.has(t.name)
        ? { ...base, _meta: { ...EAGER_TOOL_META } }
        : base;
    });

  const isFull = normalizeProfile(profile) === "full";
  const list = isFull ? all : all.filter((t) => CORE_TOOL_NAMES.has(t.name));
  if (isFull) {
    return attachCoreMeta(list);
  }
  const coreList = list.map((t) => {
    if (t.name !== "code_search") return t;
    const props = {
      query: {
        type: "string",
        description:
          'Search query; supports optional inline filters lang:, kind:, path:, name: (quote spaces e.g. path:"my dir"; unknown prefixes are treated as plain query terms)',
      },
      top_k: { type: "integer", default: 3 },
      path_prefix: { type: "string" },
      lang: { type: "string" },
      kind: { type: "string" },
    };
    if (autoBindRoot) {
      props.root = { type: "string", description: "Active workspace absolute path (pass on first call in auto-root mode)" };
    }
    return {
      name: "code_search",
      description: "Start here before grep/find for concept, cross-cutting, or multilingual code exploration. Multilingual codebase search across 15 languages returning symbol locations and top-1 snippet (default top_k: 3).",
      inputSchema: {
        type: "object",
        required: ["query"],
        properties: props,
      },
    };
  });
  return attachCoreMeta(coreList);
}

function isWithinDirectory(baseDir, targetDir) {
  const normBase = process.platform === "win32" ? baseDir.toLowerCase() : baseDir;
  const normTarget = process.platform === "win32" ? targetDir.toLowerCase() : targetDir;
  const rel = path.relative(normBase, normTarget);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

function isStrictParentOf(candidateParent, existingChild) {
  const normParent = process.platform === "win32" ? candidateParent.toLowerCase() : candidateParent;
  const normChild = process.platform === "win32" ? existingChild.toLowerCase() : existingChild;
  const rel = path.relative(normParent, normChild);
  return Boolean(rel) && !rel.startsWith("..") && !path.isAbsolute(rel);
}

export class McpSession {
  constructor({
    defaultRoot,
    apiUrl,
    apiKey,
    profile = "core",
    allowExternalRoots = false,
    autoBindRoot = false,
    autoBindOptions = {},
    strictSecrets = process.env.NANOVEC_STRICT_SECRETS === "1",
  }) {
    this.autoBindRoot = Boolean(autoBindRoot);
    this.autoBindOptions = autoBindOptions && typeof autoBindOptions === "object" ? autoBindOptions : {};
    this.pinnedRoots = [];
    this.localDeltasByRoot = new Map();
    this.indexStateReportedRoots = new Set();
    this.profile = normalizeProfile(profile);
    this.strictSecrets = Boolean(strictSecrets);
    this.cloud = new CloudClient({
      apiUrl,
      apiKey,
      profile: this.profile,
      clientVersion: CLIENT_VERSION,
      strictSecrets: this.strictSecrets,
    });
    this.localDelta = new LocalSessionDelta();

    if (this.autoBindRoot) {
      this.allowExternalRoots = false;
      this.baseRoot = null;
      this.activeRoot = null;
      const envInitial = typeof defaultRoot === "string" ? defaultRoot.trim() : "";
      if (envInitial) {
        const canonEnv = validateAutoBindRoot(envInitial, this.autoBindOptions);
        this.pinnedRoots.push(canonEnv);
        this.localDeltasByRoot.set(canonEnv, new LocalSessionDelta());
        this.baseRoot = canonEnv;
        this.activeRoot = canonEnv;
      }
    } else {
      this.baseRoot = fs.realpathSync(defaultRoot || process.cwd());
      this.activeRoot = this.baseRoot;
      this.allowExternalRoots = Boolean(
        allowExternalRoots || process.env.NANOVEC_ALLOW_EXTERNAL_ROOTS === "1"
      );
    }
  }

  _resolveAutoBindRoot(args) {
    const rawRoot = typeof args?.root === "string" ? args.root : "";
    const reqRoot = rawRoot.trim();
    if (!reqRoot) {
      if (this.pinnedRoots.length === 0) {
        throw new Error(
          "Workspace root is not bound yet. Pass the active workspace absolute path in the 'root' argument (or set NANOVEC_ROOT). Do not retry without a valid workspace path."
        );
      }
      if (this.pinnedRoots.length === 1) {
        const p = this.pinnedRoots[0];
        return { pinnedRoot: p, targetRoot: p, newlyBound: false };
      }
      const names = this.pinnedRoots.map((p) => path.basename(p)).join(", ");
      throw new Error(
        `Multiple workspaces are bound (${names}). Pass the target workspace absolute path in 'root' so workspaces are never mixed.`
      );
    }

    const retryHint =
      "If this was the wrong path, retry once with the active repository's absolute path; otherwise stop and ask the user rather than retrying repeatedly.";
    if (/[\x00-\x1f\x7f]/.test(rawRoot)) {
      throw new Error(`Invalid workspace root: contains NUL or control characters. ${retryHint}`);
    }
    if (/^(?:\\\\|\/\/)[^/\\]/.test(reqRoot)) {
      throw new Error(`Refusing UNC or network share workspace root. ${retryHint}`);
    }
    if (!path.isAbsolute(reqRoot)) {
      throw new Error(
        `Relative workspace root '${reqRoot}' is not allowed in auto-bind mode; pass an absolute path. ${retryHint}`
      );
    }

    let canonCandidate;
    try {
      canonCandidate = fs.realpathSync(reqRoot);
    } catch {
      throw new Error(`Workspace root does not exist: '${reqRoot}'. ${retryHint}`);
    }
    let st;
    try {
      st = fs.statSync(canonCandidate);
    } catch {
      throw new Error(`Workspace root is not accessible: '${canonCandidate}'. ${retryHint}`);
    }
    if (!st.isDirectory()) {
      throw new Error(`Workspace root must be a directory: '${canonCandidate}'. ${retryHint}`);
    }

    // 1. Check if candidate is identical to or inside an already pinned root
    for (const pinned of this.pinnedRoots) {
      if (isWithinDirectory(pinned, canonCandidate)) {
        return { pinnedRoot: pinned, targetRoot: canonCandidate, newlyBound: false };
      }
    }

    // 2. Reject widening boundary upward to any parent of an already pinned root
    for (const pinned of this.pinnedRoots) {
      if (isStrictParentOf(canonCandidate, pinned)) {
        throw new Error(
          `Cannot widen boundary to parent directory of already bound workspace '${path.basename(pinned)}'. Stay within the bound workspace or reload the MCP server; do not retry.`
        );
      }
    }

    // 3. Enforce max bound workspaces per process
    if (this.pinnedRoots.length >= MAX_AUTO_BOUND_ROOTS) {
      throw new Error(
        `Workspace limit reached (max ${MAX_AUTO_BOUND_ROOTS} bound workspaces per process). Do not retry; ask the user to reload the MCP server to bind a new workspace.`
      );
    }

    // 4. Full strict validation (denylist, markers, plugin-self rejection, canonicalization)
    const validated = validateAutoBindRoot(rawRoot, this.autoBindOptions);
    this.pinnedRoots.push(validated);
    this.localDeltasByRoot.set(validated, new LocalSessionDelta());
    if (!this.baseRoot) {
      this.baseRoot = validated;
    }
    this.activeRoot = validated;
    return { pinnedRoot: validated, targetRoot: validated, newlyBound: true };
  }

  _resolveTargetRoot(args) {
    if (this.autoBindRoot) {
      return this._resolveAutoBindRoot(args).targetRoot;
    }
    const reqRoot = typeof args?.root === "string" ? args.root.trim() : "";
    if (!reqRoot) {
      return this.activeRoot;
    }
    if (reqRoot.includes("\0")) {
      throw new Error("invalid root: contains NUL byte");
    }
    const candidate = path.isAbsolute(reqRoot)
      ? reqRoot
      : path.resolve(this.activeRoot, reqRoot);
    const resolved = fs.realpathSync(candidate);
    if (!this.allowExternalRoots) {
      const rel = path.relative(this.baseRoot, resolved);
      if (rel.startsWith("..") || path.isAbsolute(rel)) {
        throw new Error(
          `Access denied: requested root '${reqRoot}' escapes configured workspace boundary '${this.baseRoot}'.`
        );
      }
    }
    return resolved;
  }

  async handleRequest(req) {
    const id = req.id ?? null;
    const method = String(req.method || "");
    const params = req.params || {};

    if (method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: {
            tools: { listChanged: false },
            resources: { subscribe: false, listChanged: false },
            prompts: { listChanged: false },
          },
          serverInfo: {
            name: "nanovec-mcp-client",
            title: "NanoVec Cloud Thin MCP Client",
            version: CLIENT_VERSION,
          },
          instructions:
            this.autoBindRoot && !this.activeRoot
              ? `${MCP_INITIALIZE_INSTRUCTIONS}\n- Pass the active workspace absolute path in 'root' on your first call.`
              : MCP_INITIALIZE_INSTRUCTIONS,
        },
      };
    }

    if (method === "ping") {
      return { jsonrpc: "2.0", id, result: {} };
    }

    if (method === "prompts/list") {
      return { jsonrpc: "2.0", id, result: { prompts: [] } };
    }

    if (method === "tools/list") {
      return { jsonrpc: "2.0", id, result: { tools: cloudToolDefinitions(this.profile, { autoBindRoot: this.autoBindRoot }) } };
    }

    if (method === "resources/list") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          resources: [
            {
              uri: "nanovec://overview",
              name: "Cloud Workspace Overview",
              mimeType: "application/json",
            },
            {
              uri: "nanovec://usage",
              name: "Cloud Account Usage & Saved Tokens",
              mimeType: "application/json",
            },
            {
              uri: SKILL_RESOURCE_URI,
              name: "NanoVec Code Navigator Skill Guide",
              description: "Recommended AI coding workflow for NanoVec MCP (local read, zero cloud calls)",
              mimeType: "text/markdown",
            },
          ],
        },
      };
    }

    if (method === "resources/read") {
      const uri = String(params.uri || "");
      try {
        let text;
        let mimeType = "application/json";
        if (uri === "nanovec://overview") {
          if (!this.activeRoot) {
            throw new Error("Workspace root is not bound yet. Call a NanoVec tool with your workspace absolute path in 'root' first.");
          }
          const r = await this.cloud.callTool(this.activeRoot, "workspace_overview", {});
          text = JSON.stringify(r.result, null, 2);
        } else if (uri === "nanovec://usage") {
          const u = await this.cloud.getUsage();
          text = JSON.stringify(u, null, 2);
        } else if (uri === SKILL_RESOURCE_URI) {
          text = fs.readFileSync(SKILL_MD_URL, "utf8");
          mimeType = "text/markdown";
        } else {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: `unknown resource uri: ${uri}` },
          };
        }
        return {
          jsonrpc: "2.0",
          id,
          result: { contents: [{ uri, mimeType, text }] },
        };
      } catch (err) {
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32602, message: err.message || String(err) },
        };
      }
    }

    if (method === "tools/call") {
      const toolName = String(params.name || "");
      const args = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
      try {
        if (this.profile !== "full" && !CORE_TOOL_NAMES.has(toolName)) {
          throw new Error(
            `Tool '${toolName}' is not enabled in '${this.profile}' profile (restart with --profile full to enable).`
          );
        }
        const resolved = this.autoBindRoot
          ? this._resolveAutoBindRoot(args)
          : { pinnedRoot: this.baseRoot, targetRoot: this._resolveTargetRoot(args), newlyBound: false };
        const targetRoot = resolved.targetRoot;
        const cloudRoot = this.autoBindRoot ? resolved.pinnedRoot : targetRoot;
        const deltaStore = this.autoBindRoot
          ? this.localDeltasByRoot.get(resolved.pinnedRoot) || this.localDelta
          : this.localDelta;
        let resultVal;
        if (toolName === "code_read_range") {
          const rawRead = localReadRange(targetRoot, args);
          resultVal = deltaStore.applyReadRange(targetRoot, rawRead, args);
        } else if (toolName === "code_check") {
          resultVal = localCodeCheck(targetRoot, args);
        } else if (toolName === "workspace_sync") {
          this.activeRoot = cloudRoot;
          resultVal = await this.cloud.syncWorkspace(cloudRoot, true);
        } else {
          const cleanArgs = { ...args };
          delete cleanArgs.root;
          if (this.autoBindRoot && targetRoot !== cloudRoot) {
            const subRel = path.relative(cloudRoot, targetRoot).replace(/\\/g, "/");
            if (
              subRel &&
              !subRel.startsWith("..") &&
              (toolName === "code_search" || toolName === "code_grep" || toolName === "code_audit") &&
              !cleanArgs.path_prefix
            ) {
              cleanArgs.path_prefix = subRel;
            }
          }
          if (toolName === "code_search" && cleanArgs.top_k === undefined) {
            cleanArgs.top_k = 3;
          }
          const cloudRes = await this.cloud.callTool(cloudRoot, toolName, cleanArgs);
          const wsState = this.cloud.getWorkspaceLocalState(cloudRoot);
          const includeIndexState =
            toolName === "code_search" && (resolved.newlyBound || !this.indexStateReportedRoots.has(cloudRoot));
          if (toolName === "code_search") {
            this.indexStateReportedRoots.add(cloudRoot);
          }
          resultVal = formatMcpToolOutput({
            toolName,
            args: cleanArgs,
            cloudRes,
            targetRoot: cloudRoot,
            verbose: Boolean(cleanArgs?.verbose),
            localBlindSpots: wsState?.localBlindSpots || null,
            indexState: wsState
              ? { root: wsState.root, synced_files: wsState.syncedFiles }
              : { root: cloudRoot, synced_files: 0 },
            includeIndexState,
          });
        }
        if (resolved.newlyBound && resultVal && typeof resultVal === "object" && !Array.isArray(resultVal)) {
          resultVal = { bound_workspace: path.basename(resolved.pinnedRoot), ...resultVal };
        }
        const textOut = JSON.stringify(resultVal === undefined ? null : resultVal);
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: textOut }],
          },
        };
      } catch (err) {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            isError: true,
            content: [{ type: "text", text: err.message || String(err) }],
          },
        };
      }
    }

    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `method not found: ${method}` },
    };
  }
}

function writeResponse(stdout, obj, useContentLength) {
  const payload = JSON.stringify(obj);
  if (useContentLength) {
    const buf = Buffer.from(payload, "utf8");
    stdout.write(`Content-Length: ${buf.length}\r\n\r\n`);
    stdout.write(buf);
  } else {
    stdout.write(`${payload}\n`);
  }
}

export function serveStdio(session, stdin = process.stdin, stdout = process.stdout) {
  let buf = Buffer.alloc(0);
  let queue = Promise.resolve();

  const processBuffer = () => {
    while (buf.length > 0) {
      // Strip UTF-8 BOM and leading ASCII whitespace
      while (buf.length > 0) {
        if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
          buf = buf.subarray(3);
          continue;
        }
        if (buf[0] === 0x20 || buf[0] === 0x09 || buf[0] === 0x0d || buf[0] === 0x0a) {
          buf = buf.subarray(1);
          continue;
        }
        break;
      }
      if (buf.length === 0) break;

      const looksLikeHeader =
        buf.subarray(0, 15).toString("ascii").toLowerCase().startsWith("content-length:");
      if (looksLikeHeader) {
        const sepIdx = buf.indexOf("\r\n\r\n");
        const lfSepIdx = sepIdx >= 0 ? -1 : buf.indexOf("\n\n");
        const headerEnd = sepIdx >= 0 ? sepIdx : lfSepIdx;
        const delimLen = sepIdx >= 0 ? 4 : 2;
        if (headerEnd < 0) break;

        const headerStr = buf.subarray(0, headerEnd).toString("ascii");
        const match = /content-length:\s*(\d+)/i.exec(headerStr);
        if (!match) {
          buf = buf.subarray(headerEnd + delimLen);
          continue;
        }
        const len = Number(match[1]);
        const bodyStart = headerEnd + delimLen;
        if (buf.length < bodyStart + len) break;

        const bodyBytes = buf.subarray(bodyStart, bodyStart + len);
        buf = buf.subarray(bodyStart + len);
        dispatchBytes(bodyBytes, true);
      } else {
        const nlIdx = buf.indexOf(0x0a);
        if (nlIdx < 0) break;
        const lineBytes = buf.subarray(0, nlIdx);
        buf = buf.subarray(nlIdx + 1);
        dispatchBytes(lineBytes, false);
      }
    }
  };

  const dispatchBytes = (rawBytes, useContentLength) => {
    const trimmed = rawBytes.toString("utf8").trim();
    if (!trimmed) return;
    let req;
    try {
      req = JSON.parse(trimmed);
    } catch (err) {
      queue = queue.then(() =>
        writeResponse(
          stdout,
          { jsonrpc: "2.0", id: null, error: { code: -32700, message: `parse error: ${err.message}` } },
          useContentLength
        )
      );
      return;
    }

    if (!req || typeof req !== "object" || Array.isArray(req)) {
      queue = queue.then(() =>
        writeResponse(
          stdout,
          { jsonrpc: "2.0", id: null, error: { code: -32600, message: "invalid request: expected JSON object" } },
          useContentLength
        )
      );
      return;
    }

    if (req.id === undefined || req.id === null || String(req.method || "").startsWith("notifications/")) {
      return;
    }

    queue = queue
      .then(async () => {
        const resp = await session.handleRequest(req);
        writeResponse(stdout, resp, useContentLength);
      })
      .catch((err) => {
        try {
          writeResponse(
            stdout,
            {
              jsonrpc: "2.0",
              id: req.id ?? null,
              error: { code: -32603, message: `internal error: ${err?.message || String(err)}` },
            },
            useContentLength
          );
        } catch {
          // Ignore broken pipe on stdout close
        }
      });
  };

  return new Promise((resolve) => {
    stdin.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      processBuffer();
    });
    stdin.on("end", () => {
      if (buf.length > 0) {
        const tail = buf.toString("utf8").trim();
        if (tail.startsWith("{")) {
          buf = Buffer.concat([buf, Buffer.from("\n")]);
          processBuffer();
        }
      }
      queue.then(resolve, resolve);
    });
  });
}
