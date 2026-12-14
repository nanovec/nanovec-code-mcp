import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const DEFAULT_API_URL = "https://nanovec.dev";

export function isDefaultApiUrl(rawUrl) {
  const clean = String(rawUrl || DEFAULT_API_URL).trim();
  if (!clean) return true;
  try {
    return new URL(clean).origin.toLowerCase() === DEFAULT_API_URL;
  } catch {
    return false;
  }
}

export function isSymlinkPath(targetPath) {
  try {
    return fs.lstatSync(targetPath).isSymbolicLink();
  } catch {
    return false;
  }
}

export function hasSymlinkInWriteTarget(absPath, stopDir = "") {
  if (isSymlinkPath(absPath)) return true;
  let cur = path.dirname(absPath);
  const stop = stopDir ? path.resolve(stopDir) : "";
  for (let depth = 0; depth < 6; depth += 1) {
    if (isSymlinkPath(cur)) return true;
    if (stop && path.resolve(cur) === stop) break;
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return false;
}

export function getConfigDir(configDir = "") {
  return String(configDir || process.env.NANOVEC_CONFIG_DIR || "").trim()
    || path.join(os.homedir(), ".nanovec");
}

export function getCredentialsPath(configDir = "") {
  return path.join(getConfigDir(configDir), "credentials.json");
}

export function getOrCreateGuestId({ configDir = "" } = {}) {
  const idPath = path.join(getConfigDir(configDir), "guest_id");
  try {
    if (fs.existsSync(idPath)) {
      const existing = fs.readFileSync(idPath, "utf8").trim();
      if (/^[A-Za-z0-9_-]{32,128}$/.test(existing)) {
        return existing;
      }
    }
  } catch {
    // regenerate below
  }
  const fresh = crypto.randomBytes(16).toString("hex");
  try {
    const dir = path.dirname(idPath);
    if (isSymlinkPath(dir) || isSymlinkPath(idPath)) {
      return fresh;
    }
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(idPath, fresh + "\n", { encoding: "utf8", mode: 0o600 });
    fs.chmodSync(dir, 0o700);
    fs.chmodSync(idPath, 0o600);
  } catch {
    // Fallback to in-memory random guest ID if home dir is read-only
  }
  return fresh;
}

export function loadSavedApiKey({ configDir = "" } = {}) {
  const credPath = getCredentialsPath(configDir);
  try {
    if (!fs.existsSync(credPath)) return "";
    const parsed = JSON.parse(fs.readFileSync(credPath, "utf8"));
    return typeof parsed?.apiKey === "string" ? parsed.apiKey.trim() : "";
  } catch {
    return "";
  }
}

export function saveApiKey(apiKey, { configDir = "", dryRun = false } = {}) {
  const clean = String(apiKey || "").trim();
  const credPath = getCredentialsPath(configDir);
  if (!clean) {
    return { path: credPath, status: "skipped_empty" };
  }
  const dir = path.dirname(credPath);
  if (hasSymlinkInWriteTarget(credPath)) {
    return { path: credPath, status: "skipped_symlink", error: "refusing to write credentials through symlink" };
  }
  const existed = fs.existsSync(credPath);
  const prev = existed ? loadSavedApiKey({ configDir }) : "";
  if (existed && prev === clean) {
    return { path: credPath, status: "unchanged" };
  }
  if (!dryRun) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmpPath = `${credPath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(
      tmpPath,
      JSON.stringify({ apiKey: clean, updatedAt: new Date().toISOString() }, null, 2) + "\n",
      { encoding: "utf8", mode: 0o600 }
    );
    try {
      fs.chmodSync(dir, 0o700);
      fs.chmodSync(tmpPath, 0o600);
    } catch {
      // Windows NTFS ACLs ignore POSIX chmod; safe to continue
    }
    fs.renameSync(tmpPath, credPath);
  }
  return {
    path: credPath,
    status: existed ? (dryRun ? "would_update" : "updated") : (dryRun ? "would_create" : "created"),
  };
}

export function resolveApiKey({
  explicitKey = "",
  envKey = process.env.NANOVEC_API_KEY || "",
  configDir = "",
  apiUrl = DEFAULT_API_URL,
} = {}) {
  const e1 = String(explicitKey || "").trim();
  if (e1) return e1;
  const e2 = String(envKey || "").trim();
  if (e2) return e2;
  if (!isDefaultApiUrl(apiUrl)) {
    return "";
  }
  return loadSavedApiKey({ configDir });
}
