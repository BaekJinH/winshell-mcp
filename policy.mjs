// Deny rules and startup policy loading.
import { readFileSync } from "node:fs";
import { win32 } from "node:path";

// Python "(?i)" prefix == JS "i" flag. Order matters (first hit wins), same as spec DENY_RULES.
export const DENY_RULES = {
  delete: /(\bRemove-Item\b|\bri\b|\brm\b|\bdel\b|\berase\b|\brmdir\b|\brd\b|::Delete\b|\.Delete\s*\()/i,
  format_disk: /(\bFormat-Volume\b|\bformat\s+[a-z]:|\bdiskpart\b|\bClear-Disk\b)/i,
  registry_write: /(\breg(\.exe)?\s+(add|delete|import|copy)\b|\b(Set|New|Remove)-ItemProperty\b|HKLM:|HKCU:)/i,
  power: /(\bshutdown\b|\bStop-Computer\b|\bRestart-Computer\b|\blogoff\b)/i,
  git_danger: /\bgit\b[^|;&]*\b(push|clean|reset\s+--hard|filter-branch|update-ref\s+-d)\b/i,
  raw_download: /(\bInvoke-WebRequest\b|\biwr\b|\bInvoke-RestMethod\b|\birm\b|\bcurl(\.exe)?\b|\bwget\b|\bStart-BitsTransfer\b|\bbitsadmin\b)/i,
  obfuscation: /(-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{8,}|\bInvoke-Expression\b|\biex\b|FromBase64String)/i,
  elevation: /(-Verb\s+RunAs\b|\brunas\b|\bSet-ExecutionPolicy\b)/i,
  secrets: /(\.secrets\b|\.env\b|watcher\.env|[\\/]\.ssh\b|\.winshell-mcp\b|\bpolicy\.local\.json\b|claude_desktop_config\.json|\.codex[\\/]+config\.toml)/i,
  deploy: /(\bwrangler\s+(deploy|pages\s+deploy)\b|\bvercel\b.*--prod|\bnpm\s+publish\b)/i,
};

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const normalizeForCheck = (path) => String(path).replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();

export function readPolicy(path) {
  let contents;
  try {
    contents = readFileSync(path, "utf8");
  } catch (error) {
    if (error.code === "ENOENT") return createPolicy(null, []);
    throw error;
  }
  const config = JSON.parse(contents.replace(/^\uFEFF/, ""));
  if (!config || typeof config.root !== "string" || !/^[a-z]:[\\/]/i.test(config.root)
      || /[<>:"|?*\x00-\x1f]/.test(config.root.slice(2))
      || config.root.split(/[\\/]/).some((part) => part === ".." || (part && /[. ]$/.test(part)))) {
    throw new Error("policy.local.json root must be an absolute Windows drive path");
  }
  if (!Array.isArray(config.protectedFolders) || config.protectedFolders.some((name) =>
    typeof name !== "string" || !name || name.trim() !== name || /[<>:"/\\|?*\x00-\x1f]/.test(name) || /\.$/.test(name))) {
    throw new Error("policy.local.json protectedFolders must be an array of folder names");
  }
  const root = win32.normalize(config.root);
  return createPolicy(root.length > 3 ? root.replace(/\\+$/, "") : root, config.protectedFolders);
}

export function isWithinRoot(path, root) {
  const candidate = normalizeForCheck(path);
  const boundary = normalizeForCheck(root);
  return /^[a-z]:[\\/]/i.test(path) && (candidate === boundary || candidate.startsWith(boundary + "\\"));
}

function createPolicy(root, protectedFolders) {
  const protectedPattern = protectedFolders.length
    ? new RegExp("(^|[\\\\/\\s\"'])(" + protectedFolders.map(esc).join("|") + ")([\\\\/\\s\"']|$)", "i")
    : null;
  const protectedHit = (text) => protectedPattern?.test(text) ?? false;

  function checkCommand(command, cwd) {
    if (normalizeForCheck(cwd).split("\\").includes("..")) return [false, "cwd_dotdot"];
    if (!root || !isWithinRoot(cwd, root)) return [false, "cwd_outside_roots"];
    if (protectedHit(cwd) || protectedHit(command)) return [false, "protected_path"];
    for (const [name, re] of Object.entries(DENY_RULES)) {
      if (re.test(command)) return [false, name];
    }
    return [true, "ok"];
  }

  return { root, protectedHit, checkCommand };
}
