import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  redactSecretsInText,
  scanTextForSecrets,
} from "./nanovec_secret_guard.mjs";

const MAX_FILE_BYTES = 512 * 1024;
// IMPORTANT: Bump SCANNER_VERSION whenever secret-detection rules, blocked paths,
// or file-inclusion filters change so stale disk/in-process scan caches are invalidated
// and previously cached "safe" files are re-scanned under the new rules.
export const SCANNER_VERSION = 12;
export const STAGE2_WARN_THRESHOLD = 0.55;
export const STAGE2_REDACT_THRESHOLD = 0.85;
const SKIP_DIRS = new Set([
  ".git",
  ".hg",
  ".svn",
  "node_modules",
  "target",
  "dist",
  "build",
  "out",
  "bin",
  "obj",
  "vendor",
  ".nanovec",
  ".vscode",
  ".idea",
  "__pycache__",
  ".next",
  ".nuxt",
  ".turbo",
  "coverage",
  "venv",
]);
const VCS_OR_IDE_SKIP_DIRS = new Set([".git", ".hg", ".svn", ".nanovec", ".vscode", ".idea"]);
const ALLOWED_DOT_DIRS = new Set([".github", ".gitlab", ".circleci"]);
const BINARY_EXTS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svgz",
  ".pdf", ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".zst",
  ".exe", ".dll", ".so", ".dylib", ".pdb", ".lib", ".a", ".o", ".obj",
  ".class", ".jar", ".war", ".pyc", ".pyo", ".wasm", ".m2v", ".nvtr",
  ".nvrs", ".db", ".db-wal", ".db-shm", ".sqlite", ".sqlite3",
  ".mp3", ".mp4", ".wav", ".ogg", ".webm", ".woff", ".woff2", ".ttf", ".eot",
]);
const CONFIG_EXTS = new Set([
  ".cfg", ".conf", ".cnf", ".ini", ".yaml", ".yml", ".toml", ".json",
  ".properties", ".hcl", ".tf", ".tfvars", ".dockerfile", ".mk", "",
]);
const SCRIPT_SECRET_EXTS = new Set([
  ".sh", ".bash", ".zsh", ".ps1", ".py", ".rb", ".php", ".envrc",
]);
const CODE_HARDCODED_SECRET_EXTS = new Set([
  ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".go", ".rs", ".rt", ".blood", ".java", ".cs", ".kt", ".kts", ".swift",
  ".c", ".h", ".cpp", ".hpp", ".cc", ".cxx", ".hh", ".hxx",
]);
const C_CPP_EXTS = new Set([".c", ".h", ".cpp", ".hpp", ".cc", ".cxx", ".hh", ".hxx"]);
const SQL_EXTS = new Set([".sql"]);
const XML_CONFIG_EXTS = new Set([".xml", ".config"]);
const DOC_EXTS = new Set([".md", ".markdown", ".rst"]);
const TEXT_NOTE_EXTS = new Set([".txt"]);
const ALLOWED_ENV_TEMPLATES = new Set([".env.example", ".env.sample", ".env.template"]);

const utf8FatalDecoder = new TextDecoder("utf-8", { fatal: true });

// Fast whole-file prefilters avoid running dozens of line-by-line regexes on normal source files.
const FAST_HIGH_CONF_PREFILTER_RE =
  /(?:PRIVATE KEY|PuTTY-User-Key-File-|\b(?:AKIA|ASIA|gh[pousr]_|github_pat_|glpat-|gsk_|xai-|pplx-|sbp_|re_|shp(?:at|ca|pa|ss)_|dop_v1_|sk_|rk_|whsec_|xox[baprs]-|AIza|sk-|npm_|hf_|pypi-|SG\.|AGE-SECRET-KEY-1|eyJ|nv_live_|AccountKey=|service_account)|:\/\/[^/\s:@"'<>`]+:|jdbc:|hooks\.slack(?:-gov)?\.com\/services\/|(?:discord|discordapp)\.com\/api\/(?:v\d+\/)?webhooks\/|\bAuthorization["']?\s*[:=]\s*["'`]?(?:Bearer|Basic|Token)\s+|\b(?:Password|Pwd)\s*=|[?&](?:api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?token|secret|token|password|pwd|key)=)/i;

const FAST_NET_CLI_PREFILTER_RE =
  /\b(?:password|preshared|pre-shared|psk|ikev2|ike\s+policy|radius\s+host|virtual-link|community|enable\s+(?:secret|password)|isakmp|radius-server|tacacs-server|wpa-psk|pp\s+auth|authentication-key|key-string|message-digest-key|standby|plaintext-password|encrypted-password|pre-shared-secret|snmp-server|snmp-agent|ntp\s+authentication-key|neighbor\s+\S+\s+password|line\s+(?:vty|con|aux))\b/i;

const FAST_ASSIGN_PREFILTER_RE =
  /(?:password|passwd|passphrase|secret|api[_-]?key|access[_-]?key|private[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|auth[_-]?key|auth[_-]?header|token|pass|pwd|identified\s+by|パスワード|暗証番号)/i;

// All high-confidence patterns use global flag so a placeholder on line 1 can NEVER mask a real key on line 2.
const HIGH_CONFIDENCE_SECRET_PATTERNS = [
  { reason: "private_key_block", re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/g },
  { reason: "putty_private_key", re: /PuTTY-User-Key-File-\d+:/g },
  { reason: "aws_access_key", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { reason: "github_token", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/g },
  { reason: "github_pat", re: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
  { reason: "gitlab_pat", re: /\bglpat-[A-Za-z0-9_-]{20,}\b/g },
  { reason: "groq_key", re: /\bgsk_[A-Za-z0-9]{20,}\b/g },
  { reason: "xai_key", re: /\bxai-[A-Za-z0-9_-]{20,}\b/g },
  { reason: "perplexity_key", re: /\bpplx-[A-Za-z0-9]{20,}\b/g },
  { reason: "supabase_pat", re: /\bsbp_[a-f0-9]{30,}\b/g },
  { reason: "resend_key", re: /\bre_[A-Za-z0-9_]{20,}\b/g },
  { reason: "shopify_token", re: /\bshp(?:at|ca|pa|ss)_[A-Fa-f0-9]{24,}\b/g },
  { reason: "digitalocean_token", re: /\bdop_v1_[a-f0-9]{40,}\b/g },
  { reason: "stripe_key", re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { reason: "stripe_webhook_secret", re: /\bwhsec_[A-Za-z0-9]{16,}\b/g },
  { reason: "slack_token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { reason: "google_api_key", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { reason: "openai_or_anthropic_key", re: /\bsk-(?:proj-|ant-api\d+-)[A-Za-z0-9_-]{20,}\b/g },
  { reason: "openai_legacy_key", re: /\bsk-[A-Za-z0-9]{32,}\b/g },
  { reason: "npm_token", re: /\bnpm_[A-Za-z0-9]{30,}\b/g },
  { reason: "huggingface_token", re: /\bhf_[A-Za-z0-9]{20,}\b/g },
  { reason: "pypi_token", re: /\bpypi-[A-Za-z0-9_-]{20,}\b/g },
  { reason: "sendgrid_key", re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g },
  { reason: "age_secret_key", re: /\bAGE-SECRET-KEY-1[0-9A-Z]{20,}\b/g },
  { reason: "azure_storage_key", re: /\bAccountKey=[A-Za-z0-9+/=]{20,}/g },
  { reason: "jwt_token", re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  {
    reason: "gcp_service_account",
    re: /"type"\s*:\s*"service_account"[\s\S]{0,1200}"private_key_id"\s*:\s*"([a-f0-9]{16,})"/gi,
  },
  {
    reason: "slack_webhook",
    re: /https?:\/\/hooks\.slack(?:-gov)?\.com\/services\/T[A-Za-z0-9_]{6,}\/B[A-Za-z0-9_]{6,}\/([A-Za-z0-9_-]{16,})/gi,
  },
  {
    reason: "discord_webhook",
    re: /https?:\/\/(?:ptb\.|canary\.)?(?:discord|discordapp)\.com\/api\/(?:v\d+\/)?webhooks\/\d{15,22}\/([A-Za-z0-9_-]{32,})/gi,
  },
  {
    reason: "db_connection_password",
    re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?|nats|kafka|stomp):\/\/([^/\s:@"'<>`]+):([^/\s"'<>`]{6,})@([^/\s@"'<>`]+)/gi,
  },
  {
    reason: "jdbc_connection_password",
    re: /\bjdbc:[a-z0-9:+-]+:\/\/([^/\s"'<>`]+)[^\s"'<>`]*[?&](?:password|pwd)=([^\s&"'<>`]{6,})/gi,
  },
  {
    reason: "url_query_secret_token",
    re: /\bhttps?:\/\/([^/\s"'<>`]+)[^\s"'<>`]*[?&](?:api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?token|secret|token|password|pwd|key)=([^\s&"'<>`]{10,})/gi,
  },
  {
    reason: "http_basic_auth_url",
    re: /\bhttps?:\/\/([^/\s:@"'<>`]{1,64}):([^/\s"'<>`]{4,})@([^/\s@"'<>`]+)/gi,
  },
  {
    reason: "conn_string_password",
    re: /(?:;\s*(?:Password|Pwd)\s*=\s*([^;\s"'}{]{6,})|\b(?:Password|Pwd)\s*=\s*([^;\s"'}{]{6,})\s*;)/gi,
  },
];

// Extension-agnostic network device CLI patterns (Cisco IOS / NEC IX / Yamaha RTX / Juniper / VyOS)
const NETWORK_CLI_SECRET_PATTERNS = [
  {
    reason: "network_cli_password",
    re: /^\s*(?:set\s+)?(?:[a-z0-9_./-]+\s+){0,4}password\s+(?:plain|cipher|encrypted|md5|sha\d*|0|5|7|8|9)\s+(\S{4,})/i,
  },
  {
    reason: "nec_ix_auth_password",
    re: /^\s*authentication\s+password\s+\S+\s+(\S{4,})/i,
  },
  {
    reason: "nec_ix_ike_policy_key",
    re: /^\s*(?:ipsec\s+)?ike(?:v2)?\s+policy\b.*?\bkey\s+(?:(?:char|text|encrypted|hex|ascii|plain|cipher)\s+)?(\S{4,})/i,
  },
  {
    reason: "network_cli_ike_psk",
    re: /^\s*(?:ipsec\s+)?ike(?:v2)?\s+(?:pre-?shared-?key|preshared-?key|authentication\s+psk)\b.*?\b(?:(?:key\s+)?(?:char|text|encrypted|hex|ascii|plain|cipher)|key(?!\s+(?:char|text|encrypted|hex|ascii|plain|cipher)\b))\s+(\S{4,})/i,
  },
  {
    reason: "network_cli_preshared_key",
    re: /^\s*(?:pre-?shared-?key|preshared-?key)\s+(?:(?:text|key|ascii|hex|plain|cipher|encrypted)\s+)?(\S{4,})/i,
  },
  {
    reason: "network_cli_snmp_community",
    re: /^\s*(?:set\s+snmp\s+community|snmp-server\s+community|snmp-agent\s+(?:ip|ipv6)\s+community)\s+(?:(?:read|write|ro|rw)\s+)?(\S{3,})/i,
  },
  {
    reason: "network_cli_snmp_host",
    re: /^\s*snmp-server\s+host\s+\S+\s+(?:vrf\s+\S+\s+)?(?:informs\s+|traps\s+)?(?:version\s+(?:1|2c|3\s+(?:noauth|auth|priv))?\s+)?(\S{4,})/i,
  },
  {
    reason: "network_cli_snmp_v3_user",
    re: /^\s*snmp-server\s+user\s+\S+\s+\S+\s+v3\s+.*?\b(?:auth\s+(?:md5|sha\d*)|priv\s+(?:des|3des|aes\d*))\s+(\S{4,})/i,
  },
  {
    reason: "network_cli_ntp_key",
    re: /^\s*ntp\s+authentication-key\s+\d+\s+(?:md5|sha\d*)\s+(\S{4,})/i,
  },
  {
    reason: "network_cli_enable_secret",
    re: /^\s*enable\s+(?:secret|password)\s+(?:(?:0|5|7|8|9|plain|cipher|encrypted|level\s+\d+)\s+)*(\S{4,})/i,
  },
  {
    reason: "network_cli_username_secret",
    re: /^\s*username\s+\S+\s+.*?\b(?:secret|password)\s+(?:(?:0|5|7|8|9|plain|cipher|encrypted)\s+)*(\S{4,})/i,
  },
  {
    reason: "yamaha_rtx_admin_password",
    re: /^\s*(?:administrator|login)\s+password\s+(\S{4,})/i,
  },
  {
    reason: "yamaha_rtx_pp_auth",
    re: /^\s*pp\s+auth\s+username\s+\S+\s+(\S{4,})/i,
  },
  {
    reason: "network_cli_isakmp_key",
    re: /^\s*crypto\s+isakmp\s+key\s+(?:(?:0|6|7)\s+)?(\S{4,})/i,
  },
  {
    reason: "nec_ix_radius_host_key",
    re: /^\s*radius\s+host\s+\S+.*?\bkey\s+(?:(?:char|text|encrypted|hex|ascii|plain|cipher|0|6|7)\s+)?(\S{4,})/i,
  },
  {
    reason: "network_cli_aaa_key",
    re: /^\s*(?:radius-server|tacacs-server)\b.*?\bkey\s+(?:(?:0|6|7|plain|cipher|encrypted)\s+)?(\S{4,})/i,
  },
  {
    reason: "network_cli_ppp_password",
    re: /^\s*ppp\s+(?:chap|pap)\s+(?:sent-username\s+\S+\s+)?password\s+(?:(?:0|7|plain|cipher|encrypted)\s+)?(\S{4,})/i,
  },
  {
    reason: "network_cli_wpa_psk",
    re: /^\s*wpa-psk\s+(?:ascii|hex)\s+(?:(?:0|7)\s+)?(\S{6,})/i,
  },
  {
    reason: "network_cli_bgp_neighbor_password",
    re: /^\s*neighbor\s+\S+\s+password\s+(?:(?:0|7)\s+)?(\S{4,})/i,
  },
  {
    reason: "network_cli_ospf_auth",
    re: /^\s*ip\s+ospf\s+(?:authentication-key\s+(?:(?:0|7)\s+)?|message-digest-key\s+\d+\s+md5\s+(?:(?:0|7)\s+)?)(\S{4,})/i,
  },
  {
    reason: "network_cli_ospf_virtual_link",
    re: /^\s*(?:area\s+\S+\s+)?virtual-link\s+\S+.*?\b(?:authentication-key\s+(?:(?:0|7)\s+)?|message-digest-key\s+\d+\s+md5\s+(?:(?:0|7)\s+)?)(\S{4,})/i,
  },
  {
    reason: "network_cli_key_string",
    re: /^\s*key-string\s+(?:(?:0|7)\s+)?(\S{4,})/i,
  },
  {
    reason: "network_cli_hsrp_auth",
    re: /^\s*standby\s+\d+\s+authentication\s+(?:(?:md5\s+key-string|text)\s+)?(?:(?:0|7)\s+)?(\S{4,})/i,
  },
  {
    reason: "network_cli_junos_vyos_secret",
    re: /^\s*(?:set\s+.*?\s+)?(?:encrypted-password|plaintext-password|pre-shared-secret|authentication-key)\s+["']?([^\s"']{4,})["']?;?/i,
  },
];

// Structural markers identifying a network device configuration file (for ambiguous `password <val>` lines like under `line vty`)
const NETWORK_CONFIG_STRUCTURAL_RE =
  /^\s*(?:hostname\s+\S+|interface\s+\S+|line\s+(?:vty|con|aux)\b|router\s+(?:bgp|ospf|eigrp|rip)\b|ip\s+route\s+|snmp-server\s+|enable\s+(?:secret|password)|crypto\s+|vlan\s+\d+|set\s+(?:system|interfaces|protocols|vpn|service)\s+|pp\s+select\s+)/i;
const NETWORK_VTY_PLAIN_PASSWORD_RE = /^\s*password\s+(?:(?:0|7)\s+)?(\S{4,})\s*$/i;

const PLACEHOLDER_RE =
  /(your[_-]?|example|changeme|placeholder|replace[_-]?me|dummy|sample|test[_-]?key|xxxx|^\*+$|^<.+>$|\$\{|\{\{|process\.env|os\.environ|os\.getenv)/i;

// Strict placeholder check for fixed-prefix high-entropy tokens (sk_live_, ghp_, AKIA, etc.)
// and GCP private_key_id so accidental lowercase substrings like "yOuR" or "sample" never exempt real keys.
const HIGH_ENTROPY_PLACEHOLDER_RE =
  /(?:YOUR_[A-Z0-9_]+|EXAMPLE(?:$|[^a-z])|PLACEHOLDER|CHANGEME|CHANGE_ME|REPLACE_ME|DUMMY_KEY|TEST_KEY|REDACTED|\*{6,}|([A-Za-z0-9])\1{5,}|^<.+>$|\$\{|\{\{)/;

const UI_LABEL_PHRASE_RE =
  /\b(?:enter your|please enter|invalid password|wrong password|forgot password|confirm password|reset password|current password|new password)\b/i;

const BENIGN_KEY_SUFFIX_RE =
  /(?:(?:^|[_.-])(?:label|hint|message|msg|placeholder|title|error|help|desc|description|text|prompt|field|column|header|env|var|file|path|url|uri|type|format|mode|policy|rules?|min|max|length|regex|regexp?|pattern|strings?|chars?|charset|alphabet|prefix|suffix|realm|scheme|scopes?|matcher|validator|parser|extractor|encoding|algorithm|alg|required|optional|enabled|disabled|header_name|name|ref|id)|[a-z](?:Header|Url|Uri|Path|Env|Var|Name|Ref|Hint|Label|Title|Msg|Message|Desc|Description|Text|Prompt|Error|Help|Placeholder|Type|Format|Mode|Policy|Rules?|Min|Max|Length|Regex|Regexp?|Pattern|Strings?|Chars?|Charset|Alphabet|Prefix|Suffix|Realm|Scheme|Scopes?|Matcher|Validator|Parser|Extractor|Encoding|Algorithm|Alg|Required|Optional|Enabled|Disabled|Id))$/;

const PROSE_OR_PATTERN_SUFFIX_RE =
  /(?:label|hint|message|msg|placeholder|title|error|help|desc|description|text|prompt|regex|regexp?|pattern|strings?|chars?|charset|alphabet)$/i;

const ENV_VAR_REF_RE =
  /^(?:\$\{[A-Za-z_][A-Za-z0-9_.:-]*\}|\$\([A-Za-z_][A-Za-z0-9_.-]*\)|\$(?:[A-Z_][A-Z0-9_]*|[a-z_][a-z0-9_]*)|env\.[A-Za-z_][A-Za-z0-9_.]*)$/;

const AUTH_PREFIX_VAL_RE = /^(?:Bearer|Basic|Token)\s+([^\s"'`<>}{$,;\\]{8,})$/i;
const AUTH_HEADER_SECRET_RE =
  /(?:["']?Authorization["']?\s*[:=]\s*["'`]?)(Bearer|Basic|Token)\s+([^\s"'`<>}{$,;\\]{10,})/gi;

const NON_NIL_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const REPEATED_HEX_UUID_RE = /^([0-9a-f])\1{7}-/i;
const HIGH_SENSITIVITY_KEY_RE = /(?:secret|password|passwd|passphrase|signing|private)/i;
const TEST_FIXTURE_BENIGN_VAL_RE =
  /(?:test|fixture|mock|fake|stub|dummy|sample|example|default|local|dev|foo|bar|baz|qux|123456|abcdef|qwerty|password|secret|token)/i;

function shannonEntropy(str) {
  if (!str) return 0;
  const freq = new Map();
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let ent = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    ent -= p * Math.log2(p);
  }
  return ent;
}

function hasSecretLikeEntropy(val) {
  if (!val || val.length < 8) return false;
  if (/^[A-Z][a-z]+$/.test(val)) return false;
  let classes = 0;
  if (/[a-z]/.test(val)) classes += 1;
  if (/[A-Z]/.test(val.slice(1)) || /[A-Z]{2,}/.test(val)) classes += 1;
  if (/[0-9]/.test(val)) classes += 1;
  if (/[^A-Za-z0-9_-]/.test(val)) classes += 1;
  const ent = shannonEntropy(val);
  if (classes >= 2 && ent >= 2.6) return true;
  if (val.length >= 20 && ent >= 3.4) return true;
  return false;
}

const URL_QUERY_SECRET_PARAM_RE =
  /[?&](?:api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?token|secret|token|password|pwd|key)=([^\s&"'<>`]{10,})/i;

function isPlainUrlOrPath(val) {
  if (/^https?:\/\/[^@\s]+$/i.test(val)) {
    const qm = URL_QUERY_SECRET_PARAM_RE.exec(val);
    if (qm && !PLACEHOLDER_RE.test(qm[1]) && hasSecretLikeEntropy(qm[1])) {
      return false;
    }
    return true;
  }
  if (/^(?:\.{0,2}\/|[A-Za-z]:\\|projects\/|arn:)/.test(val)) return true;
  return false;
}

function shouldOverrideBenignSuffix(keyStr, val) {
  if (/secret[_-]?id$/i.test(keyStr) || /secretId$/.test(keyStr)) {
    return !PLACEHOLDER_RE.test(val) && !NON_SECRET_LITERALS.has(val.toLowerCase());
  }
  const authMatch = AUTH_PREFIX_VAL_RE.exec(val);
  if (authMatch) {
    return !PLACEHOLDER_RE.test(authMatch[1]);
  }
  if (NON_NIL_UUID_RE.test(val) && !REPEATED_HEX_UUID_RE.test(val)) {
    return true;
  }
  if (PROSE_OR_PATTERN_SUFFIX_RE.test(keyStr)) {
    return false;
  }
  if (
    /\s/.test(val) ||
    isPlainUrlOrPath(val) ||
    /^[A-Z][A-Z0-9_]{2,}$/.test(val) ||
    /^[a-z]+(?:_[a-z]+)+$/.test(val) ||
    /^[a-z]+(?:-[a-z]+)+$/.test(val) ||
    /^[A-Za-z]+$/.test(val)
  ) {
    return false;
  }
  return val.length >= 16 && shannonEntropy(val) >= 3.5;
}

const NON_SECRET_LITERALS = new Set([
  "true", "false", "null", "none", "disabled", "enabled", "required", "optional",
  "password", "passwd", "passphrase", "pass", "pwd", "secret", "token", "apikey", "api_key",
  "string", "integer", "boolean", "undefined", "default", "bearer", "basic", "oauth2",
  "anonymous", "login", "local", "radius", "tacacs", "none", "public", "private",
]);

const SECRET_KEY_CORE =
  "(?:[a-z0-9_.-]*(?:(?:password|passwd)(?:[_-]?hash)?|passphrase|secret(?:[_-]?id|[_-][a-z0-9_.-]*)?|api[_-]?key|access[_-]?key|private[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|auth[_-]?key|(?:auth|token|secret|api[_-]?key)[_-]?header|token(?:[_-][a-z0-9_.-]*)?)|(?:[a-z0-9_.-]+[_-])?(?:pass|pwd))";

const CONFIG_SECRET_LINE_RE = new RegExp(
  `^\\s*(?:(?:export|ENV|ARG)\\s+)?["']?(${SECRET_KEY_CORE})["']?\\s*(?:[:?+]?=|:)\\s*(?!=)(?:(["'])([^"'\\r\\n]{6,})\\2|([^"'\\s;,]{6,}))`,
  "i"
);

const DOCKER_ENV_SPACE_SECRET_RE = new RegExp(
  `^\\s*(?:ENV|ARG)\\s+(${SECRET_KEY_CORE})\\s+(?:(["'])([^"'\\r\\n]{6,})\\2|([^"'\\s#;,]{6,}))\\s*$`,
  "i"
);

const SCRIPT_SECRET_ASSIGN_RE = new RegExp(
  `^\\s*(?:export\\s+|\\$)?["']?(${SECRET_KEY_CORE})["']?(?:\\s*:\\s*[A-Za-z_][A-Za-z0-9_.\\[\\]| ]{0,32}?\\s*=|\\s*(?:[:?+]?=|:))\\s*(?!=)(?:(["'])([^"'\\r\\n]{6,})\\2|([^\\s#;,$"'()[\\]{}]{6,}))`,
  "i"
);

const CODE_HARDCODED_SECRET_RE = new RegExp(
  `(?:^|[{;])\\s*(?:export\\s+)?(?:(?:const|let|var|final|static|public|private|protected|internal|pub|val|readonly|constexpr|extern|inline|mut|volatile|transient|sealed|override|virtual|required)\\s+)*(?:[A-Za-z_][A-Za-z0-9_.:<>\\[\\]*&?]*\\s+){0,3}[*&]*["']?(${SECRET_KEY_CORE})["']?(?:\\[[0-9]*\\])?(?:(?:\\s*:\\s*[A-Za-z_&*][A-Za-z0-9_:<>.\\[\\]|&*? ]{0,32}?|\\s+[A-Za-z_*][A-Za-z0-9_.*\\[\\]]{0,24})\\s*(?::=|=)|\\s*(?::=|=>|=|:))\\s*(?!=)@?(["'\`])([^"'\`\\r\\n]{6,})\\2`,
  "i"
);

const SQL_IDENTIFIED_BY_RE =
  /\b(?:IDENTIFIED\s+BY|WITH\s+(?:ENCRYPTED\s+)?PASSWORD|SET\s+PASSWORD\s*(?:FOR\s+\S+\s*)?=)\s*(['"])([^'"\r\n]{6,})\1/i;

const DOC_PASSWORD_ASSIGN_RE =
  /^\s*(?:[-*]\s+)?(?:\*{1,2}|`)?(password|passwd|passphrase|パスワード|暗証番号)(?:\*{1,2}|`)?\s*[:=：]\s*(?:["'`]([^"'`\r\n]{6,})["'`]|([^\s"'`,;()[\]{}]{6,}))/i;

const C_DEFINE_SECRET_RE = new RegExp(
  `^\\s*#\\s*define\\s+(${SECRET_KEY_CORE})\\s+(["'])([^"'\\r\\n]{8,})\\2`,
  "i"
);

const INLINE_OBJECT_SECRET_RE = new RegExp(
  `(?:^|[{,\\s])["']?(${SECRET_KEY_CORE})["']?\\s*:\\s*(["'\`])([^"'\`\\r\\n]{6,})\\2`,
  "gi"
);

const XML_SECRET_TAG_RE =
  /<([a-z0-9_.-]*(?:password|passwd|passphrase|secret|apiKey|accessToken|clientSecret|privateKey|signingKey|token))>([^<\r\n]{6,})<\/\1>/i;

const XML_SECRET_ATTR_RE =
  /\b(?:key|name)\s*=\s*["']([^"']*(?:password|passwd|passphrase|secret|api[_-]?key|access[_-]?key|private[_-]?key|signing[_-]?key|token)[^"']*)["'][^>]*\bvalue\s*=\s*["']([^"'\r\n]{6,})["']/i;

const XML_SECRET_ATTR_REV_RE =
  /\bvalue\s*=\s*["']([^"'\r\n]{6,})["'][^>]*\b(?:key|name)\s*=\s*["']([^"']*(?:password|passwd|passphrase|secret|api[_-]?key|access[_-]?key|private[_-]?key|signing[_-]?key|token)[^"']*)["']/i;

const KNOWN_SECRET_KEY_ASSIGN_RE =
  /^\s*(?:export\s+)?["']?(aws_secret_access_key|aws_session_token|azure_client_secret|gcp_private_key|stripe_secret_key|stripe_webhook_secret|github_token|gh_token|gitlab_token|slack_bot_token|slack_signing_secret|discord_bot_token|openai_api_key|anthropic_api_key|sendgrid_api_key|twilio_auth_token|datadog_api_key|npm_token|pypi_token|db_password|postgres_password|mysql_root_password|redis_password|jwt_secret|session_secret|encryption_key|master_key|private_key)["']?\s*(?:[:?+]?=|:)\s*(?!=)(?:(["'])([^"'\r\n]{8,})\2|([^"'\s#;,]{8,}))/i;

const SHORT_PASSWORD_KEY_RE = /(?:password|passwd|passphrase|pass|pwd)$/i;
const KEBAB_RESOURCE_SLUG_RE = /^[a-z]{2,}(?:-[a-z]{2,}){1,2}$/;

function isLocaleFilePath(relPath) {
  const low = String(relPath || "").replace(/\\/g, "/").toLowerCase();
  if (/(?:^|\/)(?:i18n|locales?|lang|languages|translations?)\//.test(low)) {
    return true;
  }
  const base = low.split("/").pop() || low;
  if (/^messages(?:[_-]([a-z]{2})(?:[_-](?:[a-z]{2}|[a-z]{4}))?)?\.properties$/.test(base)) {
    return true;
  }
  return false;
}

function isRegexPatternLiteral(val) {
  if (!val || /\s/.test(val)) return false;
  // Character class definitions / regex syntax fragments (e.g. "[A-Za-z0-9._~+/-]+=*", "^[a-z0-9_-]+$")
  if (/^\[[^\]\r\n]{4,}\](?:[+*?]|{\d+(?:,\d*)?}|\\[A-Za-z]|[.=*/+-])*$/.test(val)) {
    return true;
  }
  if (/^\^.*(?:\\.|\[[^\]]+\]).*\$?$/.test(val) || /\\(?:d|w|s|b)\+?(?:\[|\(|\{|$)/.test(val)) {
    return true;
  }
  return false;
}

function isBenignConfigValue(keyName, val, { isCode = false } = {}) {
  const lowVal = val.toLowerCase();
  const keyStr = String(keyName || "");
  const lowKey = keyStr.toLowerCase().replace(/[^a-z0-9]/g, "");
  const cleanVal = lowVal.replace(/[^a-z0-9]/g, "");
  if (BENIGN_KEY_SUFFIX_RE.test(keyStr) && !shouldOverrideBenignSuffix(keyStr, val)) return true;
  if (NON_SECRET_LITERALS.has(lowVal)) return true;
  if (lowKey && cleanVal === lowKey) return true;
  if (PLACEHOLDER_RE.test(val)) return true;
  if (UI_LABEL_PHRASE_RE.test(val)) return true;
  if (ENV_VAR_REF_RE.test(val)) return true;
  if (isCode && isRegexPatternLiteral(val)) return true;
  if (isCode && !HIGH_SENSITIVITY_KEY_RE.test(keyStr)) {
    if (KEBAB_RESOURCE_SLUG_RE.test(val)) return true;
    // Lowercase snake_case protocol/error constants (e.g. "invalid_token", "insufficient_scope")
    if (/^[a-z]{2,}(?:_[a-z]{2,}){1,3}$/.test(val)) return true;
    // Plain lowercase or uppercase single words / HTTP constants (e.g. "authorization", "BEARER")
    if (/^[a-z]{6,24}$/.test(val) || /^[A-Z][A-Z0-9_]{2,}$/.test(val)) return true;
  }
  return false;
}

function minLenForKey(keyName) {
  return SHORT_PASSWORD_KEY_RE.test(String(keyName || "")) ? 6 : 8;
}

export function assertSafeWorkspaceRoot(canonRoot, { homeDir = "" } = {}) {
  if (process.env.NANOVEC_ALLOW_HOME_ROOT === "1") {
    return;
  }
  const norm = normalizeForRootCompare(canonRoot, process.platform);
  const normLower = norm.toLowerCase();
  const fsRoot = path.parse(canonRoot).root;
  const normFsRoot = normalizeForRootCompare(fsRoot, process.platform);
  if (norm === normFsRoot) {
    throw new Error(
      `Refusing to scan filesystem root '${canonRoot}'. Pass --root <project-dir> pointing to a repository.`
    );
  }
  try {
    const homeCanon = fs.realpathSync(homeDir || os.homedir());
    const normHome = normalizeForRootCompare(homeCanon, process.platform);
    if (norm === normHome) {
      throw new Error(
        `Refusing to scan user home directory '${canonRoot}'. Pass --root <project-dir> pointing to a repository (or set NANOVEC_ALLOW_HOME_ROOT=1 to override).`
      );
    }
    for (const stdDir of AUTO_BIND_HOME_DIRECT_STANDARD_DIRS) {
      const stdNormLower = normalizeForRootCompare(path.join(homeCanon, stdDir), process.platform).toLowerCase();
      if (normLower === stdNormLower) {
        throw new Error(
          `Refusing to scan home standard folder '${canonRoot}'. Pass --root <project-dir> pointing to a repository inside it (or set NANOVEC_ALLOW_HOME_ROOT=1 to override).`
        );
      }
    }
  } catch (err) {
    if (String(err?.message || "").startsWith("Refusing to scan")) {
      throw err;
    }
  }
}

export const MAX_AUTO_BOUND_ROOTS = 4;

const AUTO_BIND_VCS_MARKERS = new Set([".git", ".hg", ".svn"]);
const AUTO_BIND_MANIFEST_MARKERS = new Set([
  "package.json",
  "cargo.toml",
  "go.mod",
  "pyproject.toml",
  "setup.py",
  "requirements.txt",
  "pom.xml",
  "build.gradle",
  "build.gradle.kts",
  "composer.json",
  "gemfile",
  "package.swift",
  "cmakelists.txt",
  "makefile",
  "meson.build",
  "build.zig",
  "mix.exs",
  "pubspec.yaml",
  "deno.json",
  "deno.jsonc",
  "tsconfig.json",
]);

const AUTO_BIND_HOME_DIRECT_STANDARD_DIRS = new Set([
  "desktop",
  "downloads",
  "documents",
  "pictures",
  "videos",
  "music",
  "onedrive",
  "public",
]);

const AUTO_BIND_HOME_DENIED_SUBTREES = [
  ".ssh",
  ".aws",
  ".gnupg",
  ".gpg",
  ".kube",
  ".docker",
  ".config",
  ".gemini",
  ".nanovec",
  ".npm",
  ".cargo",
  ".rustup",
  ".azure",
  ".gcloud",
  ".claude",
  ".cursor",
  ".codex",
  ".antigravity",
  ".opencode",
  ".1password",
  ".bitwarden",
  ".keepass",
  ".password-store",
  ".pki",
  ".mozilla",
  ".chrome",
  ".chromium",
  ".brave",
  ".vivaldi",
  ".opera",
  ".netrc",
  ".local/share",
  ".local/share/keyrings",
  ".terraform.d",
  ".cache",
  ".var",
  ".helm",
  ".gsutil",
  ".minikube",
  "appdata",
  "library/keychains",
  "library/application support",
  "library/preferences",
  "library/cookies",
  "library/safari",
  "library/google/chrome",
  "library/containers",
  "library/mobile documents",
];

const AUTO_BIND_SENSITIVE_SEGMENT_PATTERNS = [
  /(?:^|\/)(?:google\/chrome|microsoft\/edge|mozilla\/firefox|bravesoftware|opera software|vivaldi)(?:\/|$)/i,
  /(?:^|\/)(?:1password|bitwarden|keepass|keepassxc|keychains?|password-store)(?:\/|$)/i,
];

const AUTO_BIND_UNIX_SYSTEM_ROOTS = [
  "/etc",
  "/var",
  "/usr",
  "/bin",
  "/sbin",
  "/lib",
  "/lib64",
  "/proc",
  "/sys",
  "/dev",
  "/root",
  "/boot",
  "/opt",
  "/system",
  "/library",
  "/private/etc",
  "/private/var",
];

function normalizeForRootCompare(p, platform = process.platform) {
  let out = String(p || "").replace(/\\/g, "/");
  if (platform === "win32") {
    out = out.toLowerCase();
  }
  while (out.length > 1 && out.endsWith("/") && !/^[a-z]:\/$/i.test(out)) {
    out = out.slice(0, -1);
  }
  return out;
}

function isSameOrDescendantPath(candidateNorm, baseNorm) {
  if (!candidateNorm || !baseNorm) return false;
  if (candidateNorm === baseNorm) return true;
  const prefix = baseNorm.endsWith("/") ? baseNorm : `${baseNorm}/`;
  return candidateNorm.startsWith(prefix);
}

function resolveRealIfPossible(p) {
  if (!p) return "";
  try {
    return fs.realpathSync(p);
  } catch {
    return path.resolve(p);
  }
}

export function validateAutoBindRoot(rawRoot, options = {}) {
  const platform = options.platform || process.platform;
  const env = options.env || process.env;
  const homeDirRaw = options.homeDir || os.homedir();
  const pluginDirsRaw = Array.isArray(options.pluginDirs) ? options.pluginDirs : [];

  const retryHint =
    "If this was the wrong path, retry once with the active repository's absolute path; otherwise stop and ask the user rather than retrying repeatedly.";

  if (typeof rawRoot !== "string" || !rawRoot.trim()) {
    throw new Error(`Workspace root path is required. ${retryHint}`);
  }
  if (/[\x00-\x1f\x7f]/.test(rawRoot)) {
    throw new Error(`Invalid workspace root: contains NUL or control characters. ${retryHint}`);
  }
  const trimmed = rawRoot.trim();
  if (/^(?:\\\\|\/\/)[^/\\]/.test(trimmed)) {
    throw new Error(`Refusing UNC or network share workspace root. ${retryHint}`);
  }
  const withoutDrive = /^[A-Za-z]:[\\/]/.test(trimmed) ? trimmed.slice(2) : trimmed;
  if (withoutDrive.includes(":")) {
    throw new Error(`Invalid workspace root: contains unexpected colon. ${retryHint}`);
  }
  if (!path.isAbsolute(trimmed)) {
    throw new Error(
      `Relative workspace root '${trimmed}' is not allowed in auto-bind mode; pass an absolute path. ${retryHint}`
    );
  }

  let canonRoot;
  try {
    canonRoot = fs.realpathSync(trimmed);
  } catch {
    throw new Error(`Workspace root does not exist: '${trimmed}'. ${retryHint}`);
  }

  let stat;
  try {
    stat = fs.statSync(canonRoot);
  } catch {
    throw new Error(`Workspace root is not accessible: '${canonRoot}'. ${retryHint}`);
  }
  if (!stat.isDirectory()) {
    throw new Error(`Workspace root must be a directory: '${canonRoot}'. ${retryHint}`);
  }

  const normCanon = normalizeForRootCompare(canonRoot, platform);
  const normRaw = normalizeForRootCompare(path.resolve(trimmed), platform);
  const normFsRoot = normalizeForRootCompare(path.parse(canonRoot).root, platform);
  const tmpCanon = resolveRealIfPossible(options.tmpDir || os.tmpdir());
  const normTmp = normalizeForRootCompare(tmpCanon, platform);
  const isInsideOsTmp =
    Boolean(normTmp) &&
    normCanon !== normTmp &&
    isSameOrDescendantPath(normCanon, normTmp) &&
    normRaw !== normTmp &&
    isSameOrDescendantPath(normRaw, normTmp);

  // 1. Filesystem root or OS temp root itself (never overridable)
  if (normCanon === normFsRoot || normRaw === normFsRoot || normCanon === normTmp || normRaw === normTmp) {
    throw new Error(`Refusing denied workspace root (filesystem or temp root). ${retryHint}`);
  }

  // 2. User home directory itself, home direct standard dirs, and credential/config subtrees (never overridable)
  // Compare standard/sensitive home subtrees case-insensitively across all OSes (Windows, macOS, Linux).
  const normCanonLower = normCanon.toLowerCase();
  const normRawLower = normRaw.toLowerCase();
  if (homeDirRaw) {
    const homeCanon = resolveRealIfPossible(homeDirRaw);
    const normHome = normalizeForRootCompare(homeCanon, platform);
    if (normCanon === normHome || normRaw === normHome) {
      throw new Error(`Refusing denied workspace root (user home directory). ${retryHint}`);
    }
    for (const stdDir of AUTO_BIND_HOME_DIRECT_STANDARD_DIRS) {
      const stdNormLower = normalizeForRootCompare(path.join(homeCanon, stdDir), platform).toLowerCase();
      if (normCanonLower === stdNormLower || normRawLower === stdNormLower) {
        throw new Error(
          `Refusing denied workspace root (home standard folder '${stdDir}'; select a project folder inside it instead). ${retryHint}`
        );
      }
    }
    for (const sub of AUTO_BIND_HOME_DENIED_SUBTREES) {
      if (sub === "appdata" && isInsideOsTmp) continue;
      const subNormLower = normalizeForRootCompare(path.join(homeCanon, sub), platform).toLowerCase();
      if (isSameOrDescendantPath(normCanonLower, subNormLower) || isSameOrDescendantPath(normRawLower, subNormLower)) {
        throw new Error(
          `Refusing denied sensitive/credential directory '${path.basename(canonRoot)}'. ${retryHint}`
        );
      }
    }
  }

  // 3. Browser profiles, password managers, keychains
  for (const re of AUTO_BIND_SENSITIVE_SEGMENT_PATTERNS) {
    if (re.test(normCanon) || re.test(normRaw)) {
      throw new Error(`Refusing denied sensitive browser/credential directory. ${retryHint}`);
    }
  }

  // 4. OS / system directories & env-specified AppData/XDG dirs (recursive, never overridable)
  const deniedSubtrees = [];
  for (const envKey of ["APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "SystemRoot", "WINDIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"]) {
    if (envKey === "LOCALAPPDATA" && isInsideOsTmp) continue;
    const v = env?.[envKey];
    if (v && typeof v === "string" && v.trim()) {
      deniedSubtrees.push(normalizeForRootCompare(resolveRealIfPossible(v.trim()), platform));
    }
  }
  if (platform === "win32") {
    const drive = (path.parse(canonRoot).root || "C:\\").replace(/\\/g, "/").toLowerCase();
    for (const winSys of ["windows", "program files", "program files (x86)", "programdata", "recovery", "system volume information"]) {
      deniedSubtrees.push(`${drive}${winSys}`);
    }
  } else {
    for (const u of AUTO_BIND_UNIX_SYSTEM_ROOTS) {
      deniedSubtrees.push(normalizeForRootCompare(u, platform));
    }
  }
  for (const d of deniedSubtrees) {
    const dLower = d.toLowerCase();
    if (isSameOrDescendantPath(normCanonLower, dLower) || isSameOrDescendantPath(normRawLower, dLower)) {
      throw new Error(`Refusing denied OS/system or application data directory. ${retryHint}`);
    }
  }

  // 5. Plugin own directories (recursive)
  for (const pd of pluginDirsRaw) {
    if (!pd || typeof pd !== "string") continue;
    const pdNorm = normalizeForRootCompare(resolveRealIfPossible(pd), platform);
    if (isSameOrDescendantPath(normCanon, pdNorm) || isSameOrDescendantPath(normRaw, pdNorm)) {
      throw new Error(`Refusing plugin installation/data directory as workspace root. ${retryHint}`);
    }
  }

  // 6. Required project marker + plugin-manifest-only guard (ignore broken/dangling symlinks)
  let entries;
  try {
    entries = fs.readdirSync(canonRoot);
  } catch {
    throw new Error(`Unable to read workspace root directory: '${canonRoot}'. ${retryHint}`);
  }
  const liveEntries = entries.filter((e) => {
    try {
      fs.statSync(path.join(canonRoot, e));
      return true;
    } catch {
      return false;
    }
  });
  const lowerSet = new Set(liveEntries.map((e) => e.toLowerCase()));
  const hasVcs = Array.from(AUTO_BIND_VCS_MARKERS).some((m) => lowerSet.has(m));
  const hasManifest =
    Array.from(AUTO_BIND_MANIFEST_MARKERS).some((m) => lowerSet.has(m)) ||
    liveEntries.some((e) => /\.(?:sln|csproj|fsproj)$/i.test(e));

  if (lowerSet.has("plugin.json") && !hasVcs) {
    throw new Error(`Refusing plugin manifest directory without VCS project marker. ${retryHint}`);
  }
  if (!hasVcs && !hasManifest) {
    throw new Error(
      `Refusing workspace root without project marker (.git, package.json, Cargo.toml, go.mod, etc.). ${retryHint}`
    );
  }

  return canonRoot;
}

export function computeWorkspaceId(canonRoot) {
  const digest = crypto.createHash("sha256").update(canonRoot, "utf8").digest("hex");
  return `ws-${digest.slice(0, 32)}`;
}

const SOURCE_CODE_EXTS_FOR_PATH_ALLOW = new Set([
  ".go", ".rs", ".rt", ".blood", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".java",
  ".cs", ".c", ".h", ".cpp", ".hpp", ".cc", ".cxx", ".hh", ".hxx", ".php", ".rb", ".kt", ".kts", ".swift",
]);

function isTestOrFixtureRelPath(relPath) {
  const low = relPath.replace(/\\/g, "/").toLowerCase();
  const segs = low.split("/");
  if (
    segs.some((s) =>
      [
        "test", "tests", "__tests__", "fixture", "fixtures", "__fixtures__",
        "__snapshots__", "testdata", "test_data", "examples", "example",
      ].includes(s)
    )
  ) {
    return true;
  }
  const base = segs[segs.length - 1] || "";
  return (
    base.endsWith("_test.go") ||
    base.endsWith(".test.ts") ||
    base.endsWith(".test.tsx") ||
    base.endsWith(".test.js") ||
    base.endsWith(".spec.ts") ||
    base.endsWith(".spec.tsx") ||
    base.endsWith(".spec.js") ||
    base.endsWith("_test.rs") ||
    base.endsWith("_test.rt") ||
    base.endsWith("_test.blood") ||
    base.endsWith(".test.blood") ||
    base.endsWith("_test.py") ||
    (base.startsWith("test_") && base.endsWith(".py")) ||
    base.endsWith("_spec.rb")
  );
}

export function normalizePathSegmentForSecretCheck(seg) {
  let s = String(seg || "").trim().toLowerCase();
  const colonIdx = s.indexOf(":");
  if (colonIdx !== -1) {
    s = s.slice(0, colonIdx);
  }
  return s.replace(/[\s.]+$/, "");
}

export function isBlockedSecretPath(relPath) {
  const rawSegs = String(relPath || "").replace(/\\/g, "/").split("/");
  const rawBase = rawSegs[rawSegs.length - 1] || "";
  const normSegs = rawSegs.map((seg) => normalizePathSegmentForSecretCheck(seg));
  const low = normSegs.join("/");
  const base = normSegs[normSegs.length - 1] || low;
  if (
    low === ".kube/config" ||
    low.endsWith("/.kube/config") ||
    low === ".docker/config.json" ||
    low.endsWith("/.docker/config.json") ||
    low === ".aws/credentials" ||
    low.endsWith("/.aws/credentials") ||
    low === ".aws/config" ||
    low.endsWith("/.aws/config") ||
    low === ".pip/pip.conf" ||
    low.endsWith("/.pip/pip.conf")
  ) {
    return true;
  }
  const isEnvTemplate =
    ALLOWED_ENV_TEMPLATES.has(base) ||
    base.endsWith(".env.example") ||
    base.endsWith(".env.sample") ||
    base.endsWith(".env.template");
  if (isEnvTemplate && !rawBase.includes(":")) {
    return false;
  }
  if (
    base === ".env" ||
    base.startsWith(".env.") ||
    base.endsWith(".env") ||
    base === ".envrc" ||
    base === ".npmrc" ||
    base === ".yarnrc" ||
    base === ".yarnrc.yml" ||
    base === ".netrc" ||
    base === "_netrc" ||
    base === ".pypirc" ||
    base === ".htpasswd" ||
    base === "htpasswd" ||
    base === ".pgpass" ||
    base === ".my.cnf" ||
    base === ".s3cfg" ||
    base === ".boto" ||
    base === ".dockercfg" ||
    base === ".vault-token" ||
    base === ".terraformrc" ||
    base === "terraform.rc" ||
    base === "kubeconfig" ||
    base.startsWith("kubeconfig.") ||
    base.endsWith(".kubeconfig") ||
    base === "id_rsa" ||
    base === "id_ed25519" ||
    base === "id_ecdsa" ||
    base === "id_dsa"
  ) {
    return true;
  }
  if (
    base.endsWith(".pem") ||
    base.endsWith(".key") ||
    base.endsWith(".ppk") ||
    base.endsWith(".p12") ||
    base.endsWith(".pkcs12") ||
    base.endsWith(".pfx") ||
    base.endsWith(".jks") ||
    base.endsWith(".bks") ||
    base.endsWith(".keystore") ||
    base.endsWith(".p8") ||
    base.endsWith(".kdbx") ||
    base.endsWith(".ovpn") ||
    base.endsWith(".jwk") ||
    base.endsWith(".tfvars") ||
    base.endsWith(".tfstate") ||
    base.includes(".tfstate.")
  ) {
    return true;
  }
  const ext = path.extname(base);
  if (SOURCE_CODE_EXTS_FOR_PATH_ALLOW.has(ext)) {
    // Source code files are screened by detectSecretContent instead of filename substrings
    // so legitimate modules like `credentials.go` remain searchable unless they contain real secrets.
    return false;
  }
  if (base.includes("secret") || base.includes("credential")) {
    return true;
  }
  return false;
}

function extractLineAt(text, index) {
  const start = text.lastIndexOf("\n", Math.max(0, index - 1)) + 1;
  const endIdx = text.indexOf("\n", index);
  return endIdx === -1 ? text.slice(start) : text.slice(start, endIdx);
}

const BENIGN_HOST_RE =
  /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|example\.com|example\.org|example\.net|[^/\s:@"'<>`]+\.(?:local|test|example))(?:[:/?#\s"'`]|$)/i;
const DB_CONN_MARKER_RE = /(?:Server|Data\s*Source|Host|Database|Uid|User\s*Id|Initial\s*Catalog)\s*=/i;
const BENIGN_CONN_HOST_RE =
  /(?:Server|Data\s*Source|Host)\s*=\s*(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\(local\)|\(localdb\)|\.\\|example\.com|example\.org|example\.net|[^\s;,"']+\.(?:local|test|example))(?:[,;:\s"']|$)/i;

function isConfigFileForScan(relPath, ext) {
  if (CONFIG_EXTS.has(ext)) return true;
  const base = String(relPath || "").replace(/\\/g, "/").split("/").pop()?.toLowerCase() || "";
  if (ALLOWED_ENV_TEMPLATES.has(base)) return true;
  return (
    base === "dockerfile" ||
    base.startsWith("dockerfile.") ||
    base === "makefile" ||
    base.startsWith("makefile.")
  );
}

function isAcceptableAssignmentValue(keyName, val, { isCode = false, isTestOrFixture = false, requireEntropy = false } = {}) {
  const hasAuthPrefix = AUTH_PREFIX_VAL_RE.test(val);
  if (!hasAuthPrefix && /\s/.test(val)) return false;
  if (isPlainUrlOrPath(val)) return false;
  if (isBenignConfigValue(keyName, val, { isCode })) return false;
  if (isTestOrFixture) {
    if (val.length < 10) return false;
    if (hasAuthPrefix) {
      const tok = AUTH_PREFIX_VAL_RE.exec(val)[1];
      return !TEST_FIXTURE_BENIGN_VAL_RE.test(tok) && hasSecretLikeEntropy(tok);
    }
    return !TEST_FIXTURE_BENIGN_VAL_RE.test(val) && hasSecretLikeEntropy(val);
  }
  if (requireEntropy) {
    if (hasAuthPrefix) {
      return hasSecretLikeEntropy(AUTH_PREFIX_VAL_RE.exec(val)[1]);
    }
    return hasSecretLikeEntropy(val);
  }
  return true;
}

function isBenignTestJwt(jwtToken) {
  const parts = String(jwtToken || "").split(".");
  if (parts.length !== 3) return true;
  const sig = parts[2] || "";
  if (HIGH_ENTROPY_PLACEHOLDER_RE.test(sig) || TEST_FIXTURE_BENIGN_VAL_RE.test(sig) || !hasSecretLikeEntropy(sig)) {
    return true;
  }
  try {
    const payloadB64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const decoded = Buffer.from(payloadB64, "base64").toString("utf8");
    if (/(?:john doe|example|sample|dummy|mock|fake|fixture|test_user|testuser|"sub"\s*:\s*"1234567890")/i.test(decoded)) {
      return true;
    }
  } catch {
    // Non-decodable payload: fall through to signature check
  }
  return false;
}

function detectCommentedSecretAssignment(trimmedLine, { isTestOrFixture = false } = {}) {
  const uncommented = trimmedLine
    .replace(/^(?:#+|\/\/+|\/\*+|\*+|;+)\s*/, "")
    .replace(/\*\/\s*$/, "")
    .trim();
  if (uncommented.length < 10 || (!uncommented.includes("=") && !uncommented.includes(":"))) {
    return null;
  }
  const km = KNOWN_SECRET_KEY_ASSIGN_RE.exec(uncommented);
  if (km) {
    const keyName = km[1];
    const val = (km[3] !== undefined ? km[3] : km[4] || "").trim();
    if (val.length >= 8 && isAcceptableAssignmentValue(keyName, val, { isTestOrFixture, requireEntropy: true })) {
      return "commented_secret_assignment";
    }
  }
  const cm = CODE_HARDCODED_SECRET_RE.exec(uncommented) || CONFIG_SECRET_LINE_RE.exec(uncommented);
  if (cm) {
    const keyName = cm[1];
    const val = (cm[3] !== undefined ? cm[3] : cm[4] || "").trim();
    if (
      HIGH_SENSITIVITY_KEY_RE.test(keyName) &&
      val.length >= 8 &&
      isAcceptableAssignmentValue(keyName, val, { isCode: true, isTestOrFixture, requireEntropy: true })
    ) {
      return "commented_secret_assignment";
    }
  }
  return null;
}

export function detectSecretContent(text, relPath = "") {
  if (!text) return null;
  const isTestOrFixture = isTestOrFixtureRelPath(relPath);
  const ext = path.extname(relPath).toLowerCase();

  // 1. High-confidence patterns (global scan so earlier placeholders never mask later real secrets)
  if (FAST_HIGH_CONF_PREFILTER_RE.test(text)) {
    for (const item of HIGH_CONFIDENCE_SECRET_PATTERNS) {
      item.re.lastIndex = 0;
      for (const m of text.matchAll(item.re)) {
        if (item.reason === "jwt_token" && isTestOrFixture) {
          if (isBenignTestJwt(m[0])) continue;
          return item.reason;
        }
        if (item.reason === "private_key_block" || item.reason === "putty_private_key") {
          return item.reason;
        }
        if (item.reason === "db_connection_password") {
          const pass = m[2] || "";
          const host = m[3] || "";
          if (PLACEHOLDER_RE.test(pass) || BENIGN_HOST_RE.test(host)) {
            continue;
          }
          return item.reason;
        }
        if (item.reason === "jdbc_connection_password") {
          const host = m[1] || "";
          const pass = m[2] || "";
          if (PLACEHOLDER_RE.test(pass) || BENIGN_HOST_RE.test(host)) {
            continue;
          }
          return item.reason;
        }
        if (item.reason === "url_query_secret_token") {
          const host = m[1] || "";
          const tok = m[2] || "";
          if (
            PLACEHOLDER_RE.test(tok) ||
            BENIGN_HOST_RE.test(host) ||
            !hasSecretLikeEntropy(tok) ||
            (isTestOrFixture && TEST_FIXTURE_BENIGN_VAL_RE.test(tok))
          ) {
            continue;
          }
          return item.reason;
        }
        if (item.reason === "http_basic_auth_url") {
          const pass = m[2] || "";
          const host = m[3] || "";
          const lowPass = pass.toLowerCase();
          if (
            lowPass === "pass" ||
            lowPass === "password" ||
            PLACEHOLDER_RE.test(pass) ||
            BENIGN_HOST_RE.test(host)
          ) {
            continue;
          }
          return item.reason;
        }
        if (item.reason === "conn_string_password") {
          const candidate = m[1] !== undefined ? m[1] : (m[2] !== undefined ? m[2] : m[0]);
          const line = extractLineAt(text, m.index || 0);
          if (
            isBenignConfigValue("password", candidate) ||
            ((CODE_HARDCODED_SECRET_EXTS.has(ext) || isTestOrFixture) && !DB_CONN_MARKER_RE.test(line)) ||
            (isTestOrFixture && (BENIGN_CONN_HOST_RE.test(line) || TEST_FIXTURE_BENIGN_VAL_RE.test(candidate)))
          ) {
            continue;
          }
          return item.reason;
        }
        if (item.reason === "gcp_service_account" || item.reason === "slack_webhook" || item.reason === "discord_webhook") {
          const tok = m[1] || "";
          if (!HIGH_ENTROPY_PLACEHOLDER_RE.test(tok)) {
            return item.reason;
          }
          continue;
        }
        if (!HIGH_ENTROPY_PLACEHOLDER_RE.test(m[0])) {
          return item.reason;
        }
      }
    }

    // Detect hardcoded Authorization: Bearer / Basic / Token headers
    AUTH_HEADER_SECRET_RE.lastIndex = 0;
    for (const am of text.matchAll(AUTH_HEADER_SECRET_RE)) {
      const tok = am[2] || "";
      if (
        !PLACEHOLDER_RE.test(tok) &&
        hasSecretLikeEntropy(tok) &&
        !(isTestOrFixture && TEST_FIXTURE_BENIGN_VAL_RE.test(tok))
      ) {
        return "auth_header_secret";
      }
    }

    // Detect live NanoVec keys while allowing documentation placeholders (nv_live_YOUR_API_KEY)
    const nvMatches = text.match(/\bnv_live_[A-Za-z0-9_-]{16,}\b/g);
    if (nvMatches) {
      for (const tok of nvMatches) {
        if (!HIGH_ENTROPY_PLACEHOLDER_RE.test(tok)) {
          return "nanovec_live_key";
        }
      }
    }
  }

  const needNetCli = FAST_NET_CLI_PREFILTER_RE.test(text);
  const isLocale = isLocaleFilePath(relPath);
  const isCfg = isConfigFileForScan(relPath, ext);
  const isScript = SCRIPT_SECRET_EXTS.has(ext);
  const isCode = CODE_HARDCODED_SECRET_EXTS.has(ext);
  const isXml = XML_CONFIG_EXTS.has(ext);
  const isTxt = TEXT_NOTE_EXTS.has(ext);
  const needAssign = !isLocale && FAST_ASSIGN_PREFILTER_RE.test(text);

  if (!needNetCli && !needAssign) {
    return null;
  }

  // Handle CRLF, LF, and legacy CR-only line endings (fast path for pure LF)
  const lines = text.includes("\r") ? text.split(/\r\n|\n|\r/) : text.split("\n");

  // 2. Network device CLI config secret check (Cisco / NEC IX / Yamaha RTX / Juniper / VyOS)
  if (needNetCli) {
    let structuralHits = 0;
    let sawPlainVtyPassword = false;
    for (const line of lines) {
      if (line.length < 6) continue;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("!") || trimmed.startsWith("#") || trimmed.startsWith("//")) {
        continue;
      }
      const isStruct = NETWORK_CONFIG_STRUCTURAL_RE.test(line);
      if (isStruct) {
        structuralHits += 1;
      }
      if (FAST_NET_CLI_PREFILTER_RE.test(line) || /\bsecret\b/i.test(line)) {
        for (const pat of NETWORK_CLI_SECRET_PATTERNS) {
          const m = pat.re.exec(line);
          if (m) {
            const val = m[1].trim();
            if (
              !PLACEHOLDER_RE.test(val) &&
              !NON_SECRET_LITERALS.has(val.toLowerCase()) &&
              !(isTestOrFixture && (TEST_FIXTURE_BENIGN_VAL_RE.test(val) || /\b(?:localhost|127\.0\.0\.1|example\.com)\b/i.test(line)))
            ) {
              return pat.reason;
            }
          }
        }
        if (!sawPlainVtyPassword) {
          const pm = NETWORK_VTY_PLAIN_PASSWORD_RE.exec(line);
          if (pm) {
            const val = pm[1].trim();
            if (
              !PLACEHOLDER_RE.test(val) &&
              !NON_SECRET_LITERALS.has(val.toLowerCase()) &&
              !(isTestOrFixture && TEST_FIXTURE_BENIGN_VAL_RE.test(val))
            ) {
              sawPlainVtyPassword = true;
            }
          }
        }
      }
    }
    if (sawPlainVtyPassword && structuralHits >= 2) {
      return "network_cli_plain_password";
    }
  }

  if (!needAssign) {
    return null;
  }

  // 3. Config files (.cfg/.conf/.cnf/.ini/.yaml/.toml/.json/.properties/.hcl/.tf/.dockerfile/.mk or extensionless)
  if (isCfg) {
    for (const line of lines) {
      const trimmed = line.trim();
      const isDockerEnvLine = /^(?:ENV|ARG)\s+/i.test(trimmed);
      if (line.length < 8 || (!isDockerEnvLine && !line.includes("=") && !line.includes(":"))) continue;
      if (!FAST_ASSIGN_PREFILTER_RE.test(line)) continue;
      if (!trimmed) continue;
      if (trimmed.startsWith("#") || trimmed.startsWith(";") || trimmed.startsWith("//") || trimmed.startsWith("!")) {
        const cReason = detectCommentedSecretAssignment(trimmed, { isTestOrFixture });
        if (cReason) return cReason;
        continue;
      }
      const m = CONFIG_SECRET_LINE_RE.exec(line) || (isDockerEnvLine ? DOCKER_ENV_SPACE_SECRET_RE.exec(line) : null);
      if (m) {
        const keyName = m[1];
        const val = (m[3] !== undefined ? m[3] : m[4] || "").trim();
        if (val.length >= minLenForKey(keyName) && isAcceptableAssignmentValue(keyName, val, { isTestOrFixture })) {
          return "config_secret_assignment";
        }
      }
      // Also catch inline JSON/object pairs like {"password": "..."}
      if (trimmed.includes(":")) {
        INLINE_OBJECT_SECRET_RE.lastIndex = 0;
        for (const om of line.matchAll(INLINE_OBJECT_SECRET_RE)) {
          const keyName = om[1];
          const val = om[3].trim();
          if (val.length >= minLenForKey(keyName) && isAcceptableAssignmentValue(keyName, val, { isTestOrFixture })) {
            return "config_secret_assignment";
          }
        }
      }
    }
  } else if (isScript) {
    // Shell / Python / Ruby / PHP / PowerShell literal assignments & dict literals
    for (const line of lines) {
      if (line.length < 8 || (!line.includes("=") && !line.includes(":"))) continue;
      if (!FAST_ASSIGN_PREFILTER_RE.test(line)) continue;
      const trimmed = line.trim();
      if (!trimmed) continue;
      if (trimmed.startsWith("#") || trimmed.startsWith("//")) {
        const cReason = detectCommentedSecretAssignment(trimmed, { isTestOrFixture });
        if (cReason) return cReason;
        continue;
      }
      const m = SCRIPT_SECRET_ASSIGN_RE.exec(line);
      if (m) {
        const keyName = m[1];
        const quotedVal = m[3];
        const unquotedVal = m[4];
        if (quotedVal === undefined && ![".sh", ".bash", ".zsh", ".envrc"].includes(ext)) {
          continue;
        }
        const val = (quotedVal !== undefined ? quotedVal : unquotedVal || "").trim();
        if (val.length >= minLenForKey(keyName) && isAcceptableAssignmentValue(keyName, val, { isTestOrFixture })) {
          return "script_secret_assignment";
        }
      }
      if (trimmed.includes(":")) {
        INLINE_OBJECT_SECRET_RE.lastIndex = 0;
        for (const om of line.matchAll(INLINE_OBJECT_SECRET_RE)) {
          const keyName = om[1];
          const val = om[3].trim();
          if (val.length >= minLenForKey(keyName) && isAcceptableAssignmentValue(keyName, val, { isCode: true, isTestOrFixture })) {
            return "script_secret_assignment";
          }
        }
      }
    }
  } else if (isCode) {
    // Hardcoded quoted secret constants & object/struct literals in TS/JS/Go/Rust/Java/C#/Kotlin/Swift/C/C++
    const isCCpp = C_CPP_EXTS.has(ext);
    for (const line of lines) {
      const hasDefine = isCCpp && line.includes("#define");
      if (
        line.length < 10 ||
        (!line.includes('"') && !line.includes("'") && !line.includes("`")) ||
        (!hasDefine && !line.includes("=") && !line.includes(":"))
      ) {
        continue;
      }
      if (!FAST_ASSIGN_PREFILTER_RE.test(line)) continue;
      const trimmed = line.trim();
      if (!trimmed) continue;
      if (trimmed.startsWith("//") || trimmed.startsWith("*") || trimmed.startsWith("/*")) {
        const cReason = detectCommentedSecretAssignment(trimmed, { isTestOrFixture });
        if (cReason) return cReason;
        continue;
      }
      const m = CODE_HARDCODED_SECRET_RE.exec(line) || (hasDefine ? C_DEFINE_SECRET_RE.exec(line) : null);
      if (m) {
        const keyName = m[1];
        const val = m[3].trim();
        if (val.length >= minLenForKey(keyName) && isAcceptableAssignmentValue(keyName, val, { isCode: true, isTestOrFixture })) {
          return "code_hardcoded_secret";
        }
      }
      if (trimmed.includes(":")) {
        INLINE_OBJECT_SECRET_RE.lastIndex = 0;
        for (const om of line.matchAll(INLINE_OBJECT_SECRET_RE)) {
          const keyName = om[1];
          const val = om[3].trim();
          if (val.length >= minLenForKey(keyName) && isAcceptableAssignmentValue(keyName, val, { isCode: true, isTestOrFixture })) {
            return "code_hardcoded_secret";
          }
        }
      }
    }
  } else if (isXml) {
    // XML configs (Maven settings.xml, web.config, NuGet.Config)
    for (const line of lines) {
      if (line.length < 14 || !line.includes("<") || !FAST_ASSIGN_PREFILTER_RE.test(line)) continue;
      const m = XML_SECRET_TAG_RE.exec(line);
      if (m) {
        const keyName = m[1];
        const val = m[2].trim();
        if (val.length >= minLenForKey(keyName) && isAcceptableAssignmentValue(keyName, val, { isTestOrFixture })) {
          return "xml_secret_tag";
        }
      }
      if (!/<input\b/i.test(line)) {
        const am = XML_SECRET_ATTR_RE.exec(line);
        if (am) {
          const keyName = am[1];
          const val = am[2].trim();
          if (val.length >= minLenForKey(keyName) && isAcceptableAssignmentValue(keyName, val, { isTestOrFixture })) {
            return "xml_secret_attr";
          }
        }
        const rm = XML_SECRET_ATTR_REV_RE.exec(line);
        if (rm) {
          const keyName = rm[2];
          const val = rm[1].trim();
          if (val.length >= minLenForKey(keyName) && isAcceptableAssignmentValue(keyName, val, { isTestOrFixture })) {
            return "xml_secret_attr";
          }
        }
      }
    }
  } else if (isTxt) {
    // Operational notes / handover docs (.txt): require no spaces (except Bearer/Basic/Token) + secret-like entropy
    for (const line of lines) {
      if (line.length < 8 || (!line.includes("=") && !line.includes(":"))) continue;
      if (!FAST_ASSIGN_PREFILTER_RE.test(line)) continue;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith(";") || trimmed.startsWith("//")) {
        continue;
      }
      const m = CONFIG_SECRET_LINE_RE.exec(line);
      if (m) {
        const keyName = m[1];
        const val = (m[3] !== undefined ? m[3] : m[4] || "").trim();
        if (
          val.length >= minLenForKey(keyName) &&
          isAcceptableAssignmentValue(keyName, val, { isTestOrFixture, requireEntropy: true })
        ) {
          return "txt_secret_assignment";
        }
      }
      if (trimmed.includes(":")) {
        INLINE_OBJECT_SECRET_RE.lastIndex = 0;
        for (const om of line.matchAll(INLINE_OBJECT_SECRET_RE)) {
          const keyName = om[1];
          const val = om[3].trim();
          if (
            val.length >= minLenForKey(keyName) &&
            isAcceptableAssignmentValue(keyName, val, { isTestOrFixture, requireEntropy: true })
          ) {
            return "txt_secret_assignment";
          }
        }
      }
    }
  } else if (SQL_EXTS.has(ext)) {
    // SQL scripts & migrations: block IDENTIFIED BY / WITH PASSWORD / SET PASSWORD / password='...'
    for (const line of lines) {
      if (line.length < 10 || !FAST_ASSIGN_PREFILTER_RE.test(line)) continue;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("--") || trimmed.startsWith("/*")) continue;
      const sm = SQL_IDENTIFIED_BY_RE.exec(line);
      if (sm) {
        const val = sm[2].trim();
        if (val.length >= 6 && isAcceptableAssignmentValue("password", val, { isTestOrFixture })) {
          return "sql_secret_password";
        }
      }
      const cm = CONFIG_SECRET_LINE_RE.exec(line);
      if (cm) {
        const keyName = cm[1];
        const val = (cm[3] !== undefined ? cm[3] : cm[4] || "").trim();
        if (val.length >= minLenForKey(keyName) && isAcceptableAssignmentValue(keyName, val, { isTestOrFixture })) {
          return "sql_secret_password";
        }
      }
    }
  } else {
    // Docs (.md/.markdown/.rst) & other extensions: block known secret keys and explicit password:/パスワード: lines with real entropy
    for (const line of lines) {
      if (line.length < 10 || (!line.includes("=") && !line.includes(":") && !line.includes("："))) continue;
      if (!FAST_ASSIGN_PREFILTER_RE.test(line)) continue;
      const m = KNOWN_SECRET_KEY_ASSIGN_RE.exec(line);
      if (m) {
        const keyName = m[1];
        const val = (m[3] !== undefined ? m[3] : m[4] || "").trim();
        if (
          val.length >= 8 &&
          isAcceptableAssignmentValue(keyName, val, { isTestOrFixture, requireEntropy: true })
        ) {
          return "doc_secret_assignment";
        }
      }
      const dm = DOC_PASSWORD_ASSIGN_RE.exec(line);
      if (dm) {
        const keyName = dm[1];
        const val = (dm[2] !== undefined ? dm[2] : dm[3] || "").trim();
        if (
          val.length >= 6 &&
          isAcceptableAssignmentValue(keyName, val, { isTestOrFixture, requireEntropy: true })
        ) {
          return "doc_secret_assignment";
        }
      }
    }
  }

  return null;
}

export function applyStage2SecretGuard(
  text,
  relPath = "",
  {
    strictSecrets = process.env.NANOVEC_STRICT_SECRETS === "1",
    warnThreshold = STAGE2_WARN_THRESHOLD,
    redactThreshold = undefined,
  } = {}
) {
  const effectiveStrict = Boolean(strictSecrets);
  const effectiveRedactThreshold =
    typeof redactThreshold === "number"
      ? redactThreshold
      : effectiveStrict
        ? warnThreshold
        : STAGE2_REDACT_THRESHOLD;
  if (!text) {
    return { text: text || "", redactedCount: 0, findings: [] };
  }
  const findings = scanTextForSecrets(text, relPath, {
    warnThreshold,
    blockThreshold: effectiveRedactThreshold,
  });
  const shouldRedact =
    findings.some((f) => f.severity === "block") || effectiveRedactThreshold < warnThreshold;
  if (!shouldRedact) {
    return { text, redactedCount: 0, findings };
  }
  const redacted = redactSecretsInText(text, relPath, {
    redactThreshold: effectiveRedactThreshold,
  });
  if (redacted.redactedCount === 0) {
    return { text, redactedCount: 0, findings };
  }
  return {
    text: redacted.text,
    redactedCount: redacted.redactedCount,
    findings,
  };
}

export function readUploadFileContent(absPath, relPath, canonRoot = "", options = {}) {
  try {
    if (fs.lstatSync(absPath).isSymbolicLink()) {
      throw new Error(`Refusing symlink upload candidate: ${relPath}`);
    }
  } catch (err) {
    if (String(err?.message || "").startsWith("Refusing symlink")) throw err;
  }
  if (canonRoot) {
    const resolvedRoot = fs.realpathSync(canonRoot);
    const resolvedTarget = fs.realpathSync(absPath);
    const relFromRoot = path.relative(resolvedRoot, resolvedTarget);
    if (relFromRoot.startsWith("..") || path.isAbsolute(relFromRoot)) {
      throw new Error(`Refusing upload candidate outside workspace root: ${relPath}`);
    }
  }
  const buf = fs.readFileSync(absPath);
  if (buf.includes(0)) {
    throw new Error(`Refusing binary upload candidate: ${relPath}`);
  }
  const text = utf8FatalDecoder.decode(buf);
  const contentSecretReason = detectSecretContent(text, relPath);
  if (contentSecretReason) {
    throw new Error(`Refusing secret content upload (${contentSecretReason}): ${relPath}`);
  }
  const stage2 = applyStage2SecretGuard(text, relPath, options);
  return stage2.text;
}

export function clearDiskScanCache(workspaceId) {
  const cachePath = getScanCachePath(workspaceId);
  if (!cachePath) return false;
  let removed = false;
  for (const p of [cachePath, `${cachePath}.lock`]) {
    try {
      if (fs.existsSync(p)) {
        fs.unlinkSync(p);
        removed = true;
      }
    } catch {
      // Best-effort cache cleanup
    }
  }
  return removed;
}

function getScanCachePath(workspaceId) {
  if (process.env.NANOVEC_DISABLE_SCAN_CACHE === "1") return null;
  try {
    const uidPart = typeof process.getuid === "function" ? `-${process.getuid()}` : "";
    const dir = path.join(os.tmpdir(), `nanovec-scan-cache${uidPart}`);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }
    return path.join(dir, `${workspaceId}.v1.json`);
  } catch {
    return null;
  }
}

const SLEEP_INT32 = new Int32Array(new SharedArrayBuffer(4));

function sleepSyncMs(ms) {
  Atomics.wait(SLEEP_INT32, 0, 0, ms);
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code !== "ESRCH";
  }
}

function acquireScanLock(cachePath, { staleMs = 10_000, waitBudgetMs = 8_000 } = {}) {
  const lockPath = `${cachePath}.lock`;
  if (fs.existsSync(cachePath) && !fs.existsSync(lockPath)) {
    return { acquired: false, waited: false, lockPath };
  }
  const deadline = Date.now() + waitBudgetMs;
  while (Date.now() < deadline) {
    if (!fs.existsSync(lockPath)) {
      if (fs.existsSync(cachePath)) {
        return { acquired: false, waited: true, lockPath };
      }
      try {
        const fd = fs.openSync(lockPath, "wx", 0o600);
        try {
          fs.writeFileSync(fd, `${process.pid}:${Date.now()}\n`, "utf8");
        } finally {
          fs.closeSync(fd);
        }
        return { acquired: true, waited: false, lockPath };
      } catch (err) {
        if (err?.code !== "EEXIST") {
          return { acquired: false, waited: false, lockPath };
        }
      }
    }
    try {
      const st = fs.statSync(lockPath);
      let ownerAlive = true;
      try {
        const raw = fs.readFileSync(lockPath, "utf8");
        const pid = Number(raw.split(":")[0]);
        if (Number.isInteger(pid) && pid > 0) {
          ownerAlive = isPidAlive(pid);
        }
      } catch {
        // Ignore transient read race
      }
      if (!ownerAlive || Date.now() - st.mtimeMs > staleMs) {
        try {
          fs.unlinkSync(lockPath);
          continue;
        } catch {
          // Another waiter unlinked it first
        }
      }
    } catch {
      continue;
    }
    sleepSyncMs(25);
  }
  return { acquired: false, waited: true, lockPath };
}

function releaseScanLock(lockHandle) {
  if (!lockHandle?.acquired) return;
  try {
    fs.unlinkSync(lockHandle.lockPath);
  } catch {
    // Best-effort cleanup
  }
}

function loadDiskScanCache(cachePath, canonRoot, stage2Mode = "default") {
  if (!cachePath) return new Map();
  try {
    const raw = fs.readFileSync(cachePath, "utf8");
    const parsed = JSON.parse(raw);
    if (
      !parsed ||
      parsed.ver !== 1 ||
      parsed.scanner_version !== SCANNER_VERSION ||
      parsed.stage2_mode !== stage2Mode ||
      parsed.root !== canonRoot ||
      typeof parsed.files !== "object"
    ) {
      return new Map();
    }
    const out = new Map();
    for (const [rel, rec] of Object.entries(parsed.files)) {
      if (rec && typeof rec.m === "number" && typeof rec.z === "number") {
        out.set(rel, rec);
      }
    }
    return out;
  } catch {
    return new Map();
  }
}

function saveDiskScanCache(cachePath, canonRoot, diskMap, stage2Mode = "default") {
  if (!cachePath) return;
  try {
    const filesObj = Object.create(null);
    for (const [rel, rec] of diskMap.entries()) {
      filesObj[rel] = rec;
    }
    const payload = JSON.stringify({
      ver: 1,
      scanner_version: SCANNER_VERSION,
      stage2_mode: stage2Mode,
      root: canonRoot,
      files: filesObj,
    });
    const tmpPath = `${cachePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, payload, { encoding: "utf8", mode: 0o600 });
    fs.renameSync(tmpPath, cachePath);
  } catch {
    // Non-fatal metadata cache write failure
  }
}

function globToRegex(pat) {
  let re = "";
  for (let i = 0; i < pat.length; i += 1) {
    const ch = pat[i];
    if (ch === "*") {
      if (pat[i + 1] === "*") {
        if (pat[i + 2] === "/") {
          re += "(?:.*/)?";
          i += 2;
        } else {
          re += ".*";
          i += 1;
        }
      } else {
        re += "[^/]*";
      }
    } else if (ch === "?") {
      re += "[^/]";
    } else if (ch === "[") {
      const closeIdx = pat.indexOf("]", i + 1);
      if (closeIdx > i + 1) {
        let cls = pat.slice(i + 1, closeIdx);
        if (cls.startsWith("!")) {
          cls = "^" + cls.slice(1);
        }
        re += `[${cls}]`;
        i = closeIdx;
      } else {
        re += "\\[";
      }
    } else if ("\\^$.|+()]{}".includes(ch)) {
      re += "\\" + ch;
    } else {
      re += ch;
    }
  }
  try {
    return new RegExp(`^${re}$`);
  } catch {
    const safeLit = pat.replace(/[\\^$.|+()[\]{}*?]/g, (c) => (c === "*" ? "[^/]*" : c === "?" ? "[^/]" : `\\${c}`));
    try {
      return new RegExp(`^${safeLit}$`);
    } catch {
      return null;
    }
  }
}

function parseIgnoreFile(filePath) {
  if (!fs.existsSync(filePath)) {
    return null;
  }
  let raw = "";
  try {
    raw = fs.readFileSync(filePath, "utf8");
  } catch {
    return null;
  }
  const rules = [];
  for (const rawLine of raw.split(/\r\n|\n|\r/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    const negated = line.startsWith("!");
    let body = negated ? line.slice(1).trim() : line;
    const dirOnly = body.endsWith("/");
    if (dirOnly) {
      body = body.slice(0, -1);
    }
    const anchored = body.startsWith("/");
    if (anchored) {
      body = body.slice(1);
    }
    if (!body) {
      continue;
    }
    const hasSlash = body.includes("/");
    const regex = globToRegex(body);
    if (regex) {
      rules.push({ negated, dirOnly, anchored, hasSlash, regex });
    }
  }
  return rules.length > 0 ? rules : null;
}

function applyRuleList(localRel, isDir, rules, state) {
  const slash = localRel.replace(/\\/g, "/");
  const base = slash.split("/").pop() || slash;
  let ignored = state.ignored;
  let matched = false;

  for (const rule of rules) {
    if (rule.dirOnly && !isDir) {
      const parts = slash.split("/");
      let dirMatch = false;
      for (let i = 1; i < parts.length; i += 1) {
        const sub = parts.slice(0, i).join("/");
        const target = rule.hasSlash || rule.anchored ? sub : parts[i - 1];
        if (rule.regex.test(target)) {
          dirMatch = true;
          break;
        }
      }
      if (dirMatch) {
        ignored = !rule.negated;
        matched = true;
      }
      continue;
    }
    const target = rule.hasSlash || rule.anchored ? slash : base;
    if (rule.regex.test(target)) {
      ignored = !rule.negated;
      matched = true;
    }
  }
  return { ignored, matched };
}

export function loadRootGitignore(rootDir) {
  const rules = parseIgnoreFile(path.join(rootDir, ".gitignore"));
  if (!rules) {
    return () => false;
  }
  return (relPath, isDir) => applyRuleList(relPath, isDir, rules, { ignored: false }).ignored;
}

function evaluateIgnoreLayers(relPath, isDir, layers) {
  const slash = relPath.replace(/\\/g, "/");
  let ignored = false;
  let reason = null;

  for (const layer of layers) {
    let localRel = slash;
    if (layer.parentPrefix) {
      localRel = `${layer.parentPrefix}/${slash}`;
    } else if (layer.baseRel) {
      const prefix = `${layer.baseRel}/`;
      if (!slash.startsWith(prefix)) {
        continue;
      }
      localRel = slash.slice(prefix.length);
    }
    const res = applyRuleList(localRel, isDir, layer.rules, { ignored });
    if (res.matched) {
      ignored = res.ignored;
      reason = ignored ? layer.source : null;
    }
  }
  return { ignored, reason };
}

const EXCLUDED_MCP_CLIENT_CONFIGS = new Set([
  ".mcp.json",
  ".cursor/mcp.json",
  "opencode.json",
  ".codex/config.toml",
]);

export function scanWorkspace(
  rootDir,
  {
    statCache = null,
    lazyContent = false,
    crossProcessCache = true,
    retainFreshContent = false,
    maxWorkspaceFiles = 0,
    maxWorkspaceBytes = 0,
    strictSecrets = process.env.NANOVEC_STRICT_SECRETS === "1",
  } = {}
) {
  const effectiveStrictSecrets = Boolean(strictSecrets);
  const stage2Mode = effectiveStrictSecrets ? "strict" : "default";
  const canonRoot = fs.realpathSync(rootDir);
  assertSafeWorkspaceRoot(canonRoot);
  const workspaceId = computeWorkspaceId(canonRoot);
  const manifest = Object.create(null);
  const files = new Map();
  const diskCachePath = crossProcessCache ? getScanCachePath(workspaceId) : null;
  const lockHandle = diskCachePath ? acquireScanLock(diskCachePath) : null;
  const skippedByReason = {
    secret_path: 0,
    secret_content: 0,
    mcp_config: 0,
    gitignore: 0,
    nanovecignore: 0,
    binary: 0,
    non_utf8: 0,
    too_large: 0,
    budget_or_limit: 0,
    skipped_dir: 0,
  };
  const blockedSecretFiles = [];
  const oversizedFiles = [];
  const budgetSkippedFiles = [];
  const skippedDefaultDirs = [];
  const gitignoreSkippedPaths = [];
  const nonUtf8Files = [];
  const stage2RedactedFiles = [];
  const stage2Findings = [];
  let stage2RedactedCount = 0;
  let totalBytes = 0;

  function recordStage2Meta(rel, redactedCount, findings) {
    if (redactedCount > 0) {
      stage2RedactedCount += redactedCount;
      stage2RedactedFiles.push({ path: rel, redactedCount });
    }
    if (Array.isArray(findings) && findings.length > 0) {
      for (const f of findings) {
        stage2Findings.push({
          path: rel,
          line: f.line,
          score: f.score,
          severity: f.severity,
          maskedToken: f.maskedToken,
        });
      }
    }
  }

  try {
  const diskCache = diskCachePath ? loadDiskScanCache(diskCachePath, canonRoot, stage2Mode) : new Map();
  const nextDiskCache = diskCachePath ? new Map() : null;
  let diskCacheDirty = false;

  // Load .git/info/exclude and ancestor .gitignore / .nanovecignore layers up to Git root (H2, F7)
  const rootLayers = [];
  let gitRootDir = null;
  const ancestorDirs = [];
  {
    let cur = canonRoot;
    while (true) {
      if (fs.existsSync(path.join(cur, ".git"))) {
        gitRootDir = cur;
        break;
      }
      const parent = path.dirname(cur);
      if (parent === cur) break;
      ancestorDirs.push(parent);
      cur = parent;
    }
  }
  if (gitRootDir) {
    const gitRootPrefix = gitRootDir === canonRoot ? "" : path.relative(gitRootDir, canonRoot).replace(/\\/g, "/");
    const gitExcludeRules = parseIgnoreFile(path.join(gitRootDir, ".git", "info", "exclude"));
    if (gitExcludeRules) {
      rootLayers.push({ baseRel: "", parentPrefix: gitRootPrefix, rules: gitExcludeRules, source: "gitignore" });
    }
    // Apply ancestor .gitignore/.nanovecignore from outermost (gitRootDir) down to direct parent of canonRoot
    const parentsOuterToInner = ancestorDirs.slice().reverse();
    for (const ancDir of parentsOuterToInner) {
      const parentPrefix = path.relative(ancDir, canonRoot).replace(/\\/g, "/");
      const ancGi = parseIgnoreFile(path.join(ancDir, ".gitignore"));
      if (ancGi) {
        rootLayers.push({ baseRel: "", parentPrefix, rules: ancGi, source: "gitignore" });
      }
      const ancNv = parseIgnoreFile(path.join(ancDir, ".nanovecignore"));
      if (ancNv) {
        rootLayers.push({ baseRel: "", parentPrefix, rules: ancNv, source: "nanovecignore" });
      }
    }
  }

  function walk(absDir, relDir, parentLayers) {
    let entries;
    try {
      entries = fs.readdirSync(absDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));

    let layers = parentLayers;
    const giRules = parseIgnoreFile(path.join(absDir, ".gitignore"));
    const nvRules = parseIgnoreFile(path.join(absDir, ".nanovecignore"));
    if (giRules || nvRules) {
      layers = parentLayers.slice();
      if (giRules) {
        layers.push({ baseRel: relDir, rules: giRules, source: "gitignore" });
      }
      if (nvRules) {
        layers.push({ baseRel: relDir, rules: nvRules, source: "nanovecignore" });
      }
    }

    for (const ent of entries) {
      if (ent.isSymbolicLink()) {
        continue;
      }
      const name = ent.name;
      const rel = relDir ? `${relDir}/${name}` : name;
      const abs = path.join(absDir, name);

      if (ent.isDirectory()) {
        if (SKIP_DIRS.has(name)) {
          if (!VCS_OR_IDE_SKIP_DIRS.has(name)) {
            skippedByReason.skipped_dir += 1;
            skippedDefaultDirs.push(rel);
          }
          continue;
        }
        if (name.startsWith(".") && !ALLOWED_DOT_DIRS.has(name)) {
          continue;
        }
        const ign = evaluateIgnoreLayers(rel, true, layers);
        if (ign.ignored) {
          if (ign.reason === "nanovecignore") skippedByReason.nanovecignore += 1;
          else {
            skippedByReason.gitignore += 1;
            gitignoreSkippedPaths.push(rel);
          }
          continue;
        }
        walk(abs, rel, layers);
        continue;
      }

      if (!ent.isFile()) {
        continue;
      }
      if (name === ".git") {
        continue;
      }
      if (EXCLUDED_MCP_CLIENT_CONFIGS.has(rel.replace(/\\/g, "/").toLowerCase())) {
        skippedByReason.mcp_config += 1;
        continue;
      }
      if (isBlockedSecretPath(rel)) {
        skippedByReason.secret_path += 1;
        blockedSecretFiles.push({ path: rel, reason: "secret_path" });
        continue;
      }
      const ign = evaluateIgnoreLayers(rel, false, layers);
      if (ign.ignored) {
        if (ign.reason === "nanovecignore") skippedByReason.nanovecignore += 1;
        else {
          skippedByReason.gitignore += 1;
          gitignoreSkippedPaths.push(rel);
        }
        continue;
      }

      const ext = path.extname(name).toLowerCase();
      if (BINARY_EXTS.has(ext)) {
        skippedByReason.binary += 1;
        continue;
      }

      let st;
      try {
        st = fs.statSync(abs);
      } catch {
        continue;
      }
      if (!st.isFile() || st.size > MAX_FILE_BYTES) {
        if (st.isFile() && st.size > MAX_FILE_BYTES) {
          skippedByReason.too_large += 1;
          oversizedFiles.push(rel);
        }
        continue;
      }
      if (
        (maxWorkspaceFiles > 0 && files.size >= maxWorkspaceFiles) ||
        (maxWorkspaceBytes > 0 && totalBytes + st.size > maxWorkspaceBytes)
      ) {
        skippedByReason.budget_or_limit += 1;
        budgetSkippedFiles.push(rel);
        continue;
      }

      // Fast path 1: reuse in-process cached scan result when mtimeMs, size, scannerVersion, & stage2Mode are unchanged
      const cached = statCache?.get(abs);
      if (
        cached &&
        cached.scannerVersion === SCANNER_VERSION &&
        cached.stage2Mode === stage2Mode &&
        cached.mtimeMs === st.mtimeMs &&
        cached.size === st.size &&
        (lazyContent || cached.skipReason !== null || cached.content !== null)
      ) {
        if (cached.skipReason === "binary") {
          skippedByReason.binary += 1;
          nextDiskCache?.set(rel, { m: st.mtimeMs, z: st.size, s: "binary" });
          continue;
        }
        if (cached.skipReason === "non_utf8") {
          skippedByReason.non_utf8 += 1;
          nonUtf8Files.push(rel);
          nextDiskCache?.set(rel, { m: st.mtimeMs, z: st.size, s: "non_utf8" });
          continue;
        }
        if (cached.skipReason === "secret_content") {
          skippedByReason.secret_content += 1;
          blockedSecretFiles.push({ path: rel, reason: `secret_content:${cached.secretDetail}` });
          nextDiskCache?.set(rel, {
            m: st.mtimeMs,
            z: st.size,
            s: "secret_content",
            d: cached.secretDetail,
          });
          continue;
        }
        const cachedRedactedCount = cached.redactedCount || 0;
        const cachedFindings = Array.isArray(cached.stage2Findings) ? cached.stage2Findings : [];
        manifest[rel] = cached.sha256;
        totalBytes += cached.bytes;
        recordStage2Meta(rel, cachedRedactedCount, cachedFindings);
        files.set(rel, {
          abs,
          content: cached.content,
          bytes: cached.bytes,
          sha256: cached.sha256,
          redactedCount: cachedRedactedCount,
        });
        const nextRec = { m: st.mtimeMs, z: st.size, h: cached.sha256 };
        if (cached.bytes !== st.size) nextRec.b = cached.bytes;
        if (cachedRedactedCount > 0) nextRec.r = cachedRedactedCount;
        if (cachedFindings.length > 0) nextRec.f = cachedFindings;
        nextDiskCache?.set(rel, nextRec);
        continue;
      }

      // Fast path 2: cross-process metadata-only cache (never stores source text or raw secrets)
      const diskCached = diskCache.get(rel);
      if (diskCached && diskCached.m === st.mtimeMs && diskCached.z === st.size) {
        if (diskCached.s === "binary") {
          skippedByReason.binary += 1;
          nextDiskCache?.set(rel, diskCached);
          statCache?.set(abs, { scannerVersion: SCANNER_VERSION, stage2Mode, mtimeMs: st.mtimeMs, size: st.size, skipReason: "binary" });
          continue;
        }
        if (diskCached.s === "non_utf8") {
          skippedByReason.non_utf8 += 1;
          nonUtf8Files.push(rel);
          nextDiskCache?.set(rel, diskCached);
          statCache?.set(abs, { scannerVersion: SCANNER_VERSION, stage2Mode, mtimeMs: st.mtimeMs, size: st.size, skipReason: "non_utf8" });
          continue;
        }
        if (diskCached.s === "secret_content") {
          const detail = diskCached.d || "cached";
          skippedByReason.secret_content += 1;
          blockedSecretFiles.push({ path: rel, reason: `secret_content:${detail}` });
          nextDiskCache?.set(rel, diskCached);
          statCache?.set(abs, {
            scannerVersion: SCANNER_VERSION,
            stage2Mode,
            mtimeMs: st.mtimeMs,
            size: st.size,
            skipReason: "secret_content",
            secretDetail: detail,
          });
          continue;
        }
        if (typeof diskCached.h === "string") {
          const entryBytes = typeof diskCached.b === "number" ? diskCached.b : st.size;
          const entryRedactedCount = Number(diskCached.r || 0);
          const entryFindings = Array.isArray(diskCached.f) ? diskCached.f : [];
          manifest[rel] = diskCached.h;
          totalBytes += entryBytes;
          recordStage2Meta(rel, entryRedactedCount, entryFindings);
          let entry;
          if (lazyContent) {
            entry = {
              abs,
              content: null,
              bytes: entryBytes,
              sha256: diskCached.h,
              redactedCount: entryRedactedCount,
            };
          } else {
            let loaded = false;
            let cachedContent = null;
            entry = {
              abs,
              bytes: entryBytes,
              sha256: diskCached.h,
              redactedCount: entryRedactedCount,
            };
            Object.defineProperty(entry, "content", {
              enumerable: true,
              configurable: true,
              get() {
                if (!loaded) {
                  loaded = true;
                  cachedContent = readUploadFileContent(abs, rel, canonRoot, {
                    strictSecrets: effectiveStrictSecrets,
                  });
                }
                return cachedContent;
              },
            });
          }
          files.set(rel, entry);
          nextDiskCache?.set(rel, diskCached);
          statCache?.set(abs, {
            scannerVersion: SCANNER_VERSION,
            stage2Mode,
            mtimeMs: st.mtimeMs,
            size: st.size,
            skipReason: null,
            abs,
            content: null,
            bytes: entryBytes,
            sha256: diskCached.h,
            redactedCount: entryRedactedCount,
            stage2Findings: entryFindings,
          });
          continue;
        }
      }

      let buf;
      try {
        buf = fs.readFileSync(abs);
      } catch {
        continue;
      }
      if (buf.includes(0)) {
        skippedByReason.binary += 1;
        statCache?.set(abs, { scannerVersion: SCANNER_VERSION, stage2Mode, mtimeMs: st.mtimeMs, size: st.size, skipReason: "binary" });
        nextDiskCache?.set(rel, { m: st.mtimeMs, z: st.size, s: "binary" });
        diskCacheDirty = true;
        continue;
      }

      let text;
      try {
        text = utf8FatalDecoder.decode(buf);
      } catch {
        skippedByReason.non_utf8 += 1;
        nonUtf8Files.push(rel);
        statCache?.set(abs, { scannerVersion: SCANNER_VERSION, stage2Mode, mtimeMs: st.mtimeMs, size: st.size, skipReason: "non_utf8" });
        nextDiskCache?.set(rel, { m: st.mtimeMs, z: st.size, s: "non_utf8" });
        diskCacheDirty = true;
        continue;
      }

      const contentSecretReason = detectSecretContent(text, rel);
      if (contentSecretReason) {
        skippedByReason.secret_content += 1;
        blockedSecretFiles.push({ path: rel, reason: `secret_content:${contentSecretReason}` });
        statCache?.set(abs, {
          scannerVersion: SCANNER_VERSION,
          stage2Mode,
          mtimeMs: st.mtimeMs,
          size: st.size,
          skipReason: "secret_content",
          secretDetail: contentSecretReason,
        });
        nextDiskCache?.set(rel, {
          m: st.mtimeMs,
          z: st.size,
          s: "secret_content",
          d: contentSecretReason,
        });
        diskCacheDirty = true;
        continue;
      }

      // Stage 2: 160B i8 micro-MLP complementary filter (token-level redaction only; never drops whole file)
      const stage2 = applyStage2SecretGuard(text, rel, {
        strictSecrets: effectiveStrictSecrets,
      });
      const finalText = stage2.text;
      const finalBuf = stage2.redactedCount > 0 ? Buffer.from(finalText, "utf8") : buf;
      const sha256 = crypto.createHash("sha256").update(finalBuf).digest("hex");
      manifest[rel] = sha256;
      totalBytes += finalBuf.length;
      recordStage2Meta(rel, stage2.redactedCount, stage2.findings);
      const entry = {
        abs,
        content: lazyContent && !retainFreshContent ? null : finalText,
        bytes: finalBuf.length,
        sha256,
        redactedCount: stage2.redactedCount,
      };
      files.set(rel, entry);
      const diskRec = { m: st.mtimeMs, z: st.size, h: sha256 };
      if (finalBuf.length !== st.size) diskRec.b = finalBuf.length;
      if (stage2.redactedCount > 0) diskRec.r = stage2.redactedCount;
      if (stage2.findings.length > 0) diskRec.f = stage2.findings;
      nextDiskCache?.set(rel, diskRec);
      diskCacheDirty = true;
      statCache?.set(abs, {
        scannerVersion: SCANNER_VERSION,
        stage2Mode,
        mtimeMs: st.mtimeMs,
        size: st.size,
        skipReason: null,
        abs,
        content: lazyContent ? null : finalText,
        bytes: finalBuf.length,
        sha256,
        redactedCount: stage2.redactedCount,
        stage2Findings: stage2.findings,
      });
    }
  }

  walk(canonRoot, "", rootLayers);
  if (diskCachePath && nextDiskCache) {
    if (diskCacheDirty || nextDiskCache.size !== diskCache.size) {
      saveDiskScanCache(diskCachePath, canonRoot, nextDiskCache, stage2Mode);
    }
  }
  } finally {
    releaseScanLock(lockHandle);
  }
  const skippedSecrets = skippedByReason.secret_path + skippedByReason.secret_content;
  const blockedProductionFiles = blockedSecretFiles.filter(
    (b) => SOURCE_CODE_EXTS_FOR_PATH_ALLOW.has(path.extname(b.path).toLowerCase()) && !isTestOrFixtureRelPath(b.path)
  );
  let testFixtureCount = 0;
  for (const rel of files.keys()) {
    if (isTestOrFixtureRelPath(rel)) testFixtureCount += 1;
  }
  const testFixtureRatio = files.size > 0 ? testFixtureCount / files.size : 0;
  const localBlindSpots = {
    secretFiltered: blockedSecretFiles.map((b) => b.path),
    oversizedFiles,
    oversizedCount: skippedByReason.too_large,
    budgetSkippedFiles,
    budgetOrLimitSkippedCount: skippedByReason.budget_or_limit,
    skippedDefaultDirs,
    skippedDirsCount: skippedByReason.skipped_dir,
    gitignoreSkippedPaths,
    gitignoreSkippedCount: skippedByReason.gitignore,
    nonUtf8Files,
    nonUtf8Count: skippedByReason.non_utf8,
  };
  return {
    workspaceId,
    canonRoot,
    manifest,
    files,
    totalBytes,
    skippedSecrets,
    skippedByReason,
    blockedSecretFiles,
    blockedProductionFiles,
    oversizedFiles,
    budgetSkippedFiles,
    localBlindSpots,
    testFixtureCount,
    testFixtureRatio,
    stage2RedactedFiles,
    stage2RedactedCount,
    stage2Findings,
    strictSecrets: effectiveStrictSecrets,
  };
}
