#!/usr/bin/env node
// winshell-mcp MCP server — zero npm deps, hand-written JSON-RPC 2.0 over newline-delimited stdio.
// Reference policy cases: spec.py. Verdicts come from policy.mjs (mirror of spec check_command).
// No tool changes policy/config at runtime: policy files are read once at startup.
import { spawn, spawnSync } from "node:child_process";
import { appendFileSync, createWriteStream, existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { createInterface } from "node:readline";
import { DENY_RULES, isWithinRoot, readPolicy } from "./policy.mjs";

const SERVER_INFO = { name: "winshell-mcp", version: "0.1.0" };
const PROTOCOLS = ["2025-06-18", "2025-03-26", "2024-11-05"];
const LIMITS = {
  timeout_default_s: 120,
  timeout_max_s: 600,
  background_timeout_max_s: 1800,
  output_tail_bytes: 65536,
  max_background_jobs: 4,
  strip_env_pattern: "(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)",
};
const STRIP_RE = new RegExp(LIMITS.strip_env_pattern, "i"); // env names are case-insensitive on Windows
const MAX_COMMAND_CHARS = 20000;
const AUDIT_COMMAND_CHARS = 4000;
// Best effort UTF-8 stdout; try/catch because there may be no attached console.
const PS_PREFIX = "try{[Console]::OutputEncoding=[Text.Encoding]::UTF8}catch{};";

// ---------------------------------------------------------------- home / policy / audit
const HOME = process.env.WINSHELL_MCP_HOME || join(process.env.USERPROFILE || homedir(), ".winshell-mcp");
const AUDIT_PATH = join(HOME, "audit.jsonl");
const JOB_LOG_DIR = join(HOME, "jobs"); // full stdout/stderr of background jobs (the tail keeps only the last 64 KB)

function loadApps() {
  mkdirSync(HOME, { recursive: true });
  const p = join(HOME, "policy.json");
  if (!existsSync(p)) {
    writeFileSync(p, JSON.stringify({ version: 1, roots: ALLOWED_CWD_ROOTS, limits: LIMITS, apps: {} }, null, 2));
    return {};
  }
  try {
    const j = JSON.parse(readFileSync(p, "utf8").replace(/^\uFEFF/, ""));
    const apps = {};
    for (const [k, v] of Object.entries(j.apps || {})) {
      if (v && typeof v.exe === "string" && v.exe && (v.args === undefined || (Array.isArray(v.args) && v.args.every((a) => typeof a === "string")))) {
        apps[k] = { exe: v.exe, args: v.args || [] };
      } else {
        process.stderr.write(`[winshell-mcp] policy.json app "${k}" malformed, ignored\n`);
      }
    }
    return apps;
  } catch (e) {
    // fail closed: no apps. Never overwrite a file we cannot parse.
    process.stderr.write(`[winshell-mcp] policy.json unreadable (${e.message}); apps disabled\n`);
    return {};
  }
}

let APPS;
let ROOT;
let ALLOWED_CWD_ROOTS;
let checkCommand;
let protectedHit;
let REAL_ROOT;
try {
  ({ root: ROOT, checkCommand, protectedHit } = readPolicy(join(HOME, "policy.local.json")));
  ALLOWED_CWD_ROOTS = ROOT ? [ROOT] : [];
  if (ROOT !== null) {
    REAL_ROOT = realpathSync.native(ROOT);
    if (!statSync(REAL_ROOT).isDirectory()) throw new Error("configured root must be a directory");
  }
  APPS = loadApps();
  appendFileSync(AUDIT_PATH, ""); // writability probe: refuse to run without an audit trail
} catch (e) {
  process.stderr.write(`[winshell-mcp] startup failed: ${e.message}\n`);
  process.exit(1);
}

// background job logs older than 7 days are removed at start (they may hold printed secrets; HOME is outside the repo)
try {
  if (existsSync(JOB_LOG_DIR)) for (const f of readdirSync(JOB_LOG_DIR)) {
    const fp = join(JOB_LOG_DIR, f);
    if (/^[0-9a-f]{12}\.(out|err)\.log$/.test(f) && Date.now() - statSync(fp).mtimeMs > 7 * 86400e3) rmSync(fp, { force: true });
  }
} catch { /* pruning is best effort */ }

let clientName = "unknown";

function audit(entry) {
  const line = { ts: new Date().toISOString(), client: clientName, ...entry };
  if (typeof line.command === "string" && line.command.length > AUDIT_COMMAND_CHARS) {
    line.command = line.command.slice(0, AUDIT_COMMAND_CHARS) + "...[cut]";
  }
  try {
    appendFileSync(AUDIT_PATH, JSON.stringify(line) + "\n");
  } catch (e) {
    process.stderr.write(`[winshell-mcp] audit write failed: ${e.message}\n`);
  }
}

// ---------------------------------------------------------------- process helpers
class Tail {
  constructor() { this.buf = Buffer.alloc(0); this.truncated = false; }
  push(chunk) {
    this.buf = Buffer.concat([this.buf, chunk]);
    if (this.buf.length > LIMITS.output_tail_bytes) {
      this.buf = this.buf.subarray(this.buf.length - LIMITS.output_tail_bytes);
      this.truncated = true;
    }
  }
  text() { return this.buf.toString("utf8"); }
}

function childEnv() {
  const env = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (STRIP_RE.test(k) || k.toUpperCase() === "WINSHELL_MCP_HOME") continue;
    env[k] = v;
  }
  return env;
}

// F3: absolute paths so a poisoned PATH cannot substitute the binaries.
const SYSROOT = process.env.SystemRoot || process.env.SYSTEMROOT || "C:\\Windows";
const PS_EXE = join(SYSROOT, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
const TASKKILL_EXE = join(SYSROOT, "System32", "taskkill.exe");
const KILL_GRACE_MS = 2000;

function killTree(pid) {
  return new Promise((res) => {
    const k = spawn(TASKKILL_EXE, ["/PID", String(pid), "/T", "/F"], { windowsHide: true, stdio: "ignore" });
    k.on("error", () => res(false));
    k.on("close", (c) => res(c === 0));
  });
}

const jobs = new Map();

function newJob(kind) {
  const job = {
    id: randomBytes(6).toString("hex"), kind, state: "running", exit_code: null, pid: null,
    out: new Tail(), err: new Tail(), startedAt: Date.now(), duration_ms: null, timed_out: false, timer: null, exited: false,
  };
  if (jobs.size >= 100) {
    for (const [id, j] of jobs) { if (j.state !== "running") { jobs.delete(id); break; } }
  }
  jobs.set(job.id, job);
  return job;
}

function runShell(command, cwd, timeoutS, kind) {
  const job = newJob(kind);
  job.done = new Promise((resolve) => {
    // F1: completion = `exit` OR forced resolve; `close` alone can hang when a grandchild holds the pipes.
    let settled = false;
    let grace = null;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(job.timer);
      clearTimeout(grace);
      if (job.duration_ms === null) job.duration_ms = Date.now() - job.startedAt;
      if (job.logs) setTimeout(() => { for (const w of job.logs ?? []) if (!w.writableEnded) w.end(); }, 5000).unref(); // fallback only: close normally ends them first
      resolve();
    };
    const armGrace = () => { if (!grace) grace = setTimeout(finish, KILL_GRACE_MS); };
    let child;
    try {
      child = spawn(PS_EXE, ["-NoProfile", "-NonInteractive", "-Command", PS_PREFIX + command], {
        cwd, env: childEnv(), windowsHide: true, stdio: ["ignore", "pipe", "pipe"], shell: false,
      });
    } catch (e) {
      job.spawn_error = e.message;
      job.state = "exited"; job.exited = true;
      finish();
      return;
    }
    job.pid = child.pid ?? null;
    if (kind === "bg") {
      try {
        mkdirSync(JOB_LOG_DIR, { recursive: true });
        job.stdout_log = join(JOB_LOG_DIR, `${job.id}.out.log`);
        job.stderr_log = join(JOB_LOG_DIR, `${job.id}.err.log`);
        const o = createWriteStream(job.stdout_log);
        o.on("error", () => {});
        job.logs = [o];
        const e = createWriteStream(job.stderr_log);
        e.on("error", () => {});
        job.logs.push(e);
        child.stdout.on("data", (d) => o.write(d)); child.stderr.on("data", (d) => e.write(d));
        child.on("close", () => { for (const w of job.logs ?? []) if (!w.writableEnded) w.end(); }); // after stdio closed: no output lost
      } catch { for (const w of job.logs ?? []) w.end(); job.logs = undefined; job.stdout_log = job.stderr_log = undefined; } // best effort; the tail still works
    }
    child.stdout.on("data", (d) => job.out.push(d));
    child.stderr.on("data", (d) => job.err.push(d));
    child.on("error", (e) => {
      job.spawn_error = e.message;
      if (job.state === "running") job.state = "exited";
      job.exited = true;
      finish();
    });
    child.on("exit", (code) => {
      job.exited = true;
      clearTimeout(job.timer);
      if (job.duration_ms === null) job.duration_ms = Date.now() - job.startedAt;
      if (job.state === "running") { job.state = "exited"; job.exit_code = code; }
      armGrace(); // `close` normally follows at once; if it never does, resolve anyway
    });
    child.on("close", () => finish());
    job.timer = setTimeout(() => {
      if (job.state !== "running") return;
      job.timed_out = true;
      job.state = "killed";
      job.duration_ms = Date.now() - job.startedAt;
      killTree(child.pid);
      child.stdout.destroy();
      child.stderr.destroy();
      armGrace();
    }, timeoutS * 1000);
  });
  return job;
}

function startApp(app, args) {
  const job = newJob("app");
  return new Promise((resolve) => {
    let child;
    try {
      child = spawn(app.exe, [...app.args, ...args], {
        cwd: ROOT, env: childEnv(), detached: true, stdio: "ignore", windowsHide: false, shell: false,
      });
    } catch (e) {
      job.state = "exited"; job.spawn_error = e.message; resolve(job); return;
    }
    child.on("spawn", () => { job.pid = child.pid; resolve(job); });
    child.on("error", (e) => { job.state = "exited"; job.spawn_error = e.message; resolve(job); });
    child.on("exit", (code) => { job.exited = true; if (job.state === "running") { job.state = "exited"; job.exit_code = code; } });
    child.unref();
  });
}

function realCwdProblem(cwd) {
  let real;
  try { real = realpathSync.native(cwd); } catch { return "cwd_not_found"; }
  if (!statSync(real).isDirectory()) return "cwd_not_directory";
  if (![ROOT, REAL_ROOT].some((root) => isWithinRoot(real, root))) return "cwd_realpath_outside_roots";
  if (protectedHit(real)) return "protected_path";
  return null;
}

// ---------------------------------------------------------------- tools
const ok = (obj) => ({ obj, isError: false });
const fail = (msg, extra = {}) => ({ obj: { error: msg, ...extra }, isError: true });

async function shellRun(a) {
  const { command } = a;
  const cwd = a.cwd === undefined ? ROOT : a.cwd;
  const timeoutS = a.timeout_s === undefined ? LIMITS.timeout_default_s : a.timeout_s;
  const base = { cwd: typeof cwd === "string" ? cwd : null, command: typeof command === "string" ? command : null };
  const bad = (m) => ({ ...fail(`invalid params: ${m}`), audit: { ...base, verdict: "error", reason: "invalid_params", exit: null, duration_ms: 0 } });
  if (typeof command !== "string" || !command.trim()) return bad("command must be a non-empty string");
  if (command.length > MAX_COMMAND_CHARS || command.includes("\0")) return bad("command too long or contains NUL");
  if (ROOT === null && a.cwd === undefined) return bad("no workspace root is configured", "cwd_outside_roots");
  if (typeof cwd !== "string" || !cwd.trim() || cwd.includes("\0")) return bad("cwd must be a non-empty string");
  if (a.background !== undefined && typeof a.background !== "boolean") return bad("background must be boolean");
  const maxS = a.background === true ? LIMITS.background_timeout_max_s : LIMITS.timeout_max_s;
  if (!Number.isInteger(timeoutS) || timeoutS < 1 || timeoutS > maxS) return bad(`timeout_s must be an integer 1..${maxS}${a.background === true ? "" : " (background allows up to " + LIMITS.background_timeout_max_s + ")"}`);

  const [allowed, reason] = checkCommand(command, cwd);
  if (!allowed) return { ...fail(`denied: ${reason}`, { rule: reason }), audit: { ...base, verdict: "deny", reason, exit: null, duration_ms: 0 } };
  const problem = realCwdProblem(cwd);
  if (problem) return { ...fail(`denied: ${problem}`, { rule: problem }), audit: { ...base, verdict: "deny", reason: problem, exit: null, duration_ms: 0 } };

  if (a.background) {
    let running = 0;
    for (const j of jobs.values()) if (j.kind === "bg" && j.state === "running") running++;
    if (running >= LIMITS.max_background_jobs) {
      return { ...fail("too many background jobs"), audit: { ...base, verdict: "error", reason: "max_background_jobs", exit: null, duration_ms: 0 } };
    }
    const job = runShell(command, cwd, timeoutS, "bg");
    return { ...ok({ job_id: job.id, stdout_log: job.stdout_log, stderr_log: job.stderr_log }), audit: { ...base, verdict: "allow", reason: "ok", exit: null, duration_ms: 0, job_id: job.id } };
  }

  const job = runShell(command, cwd, timeoutS, "fg");
  await job.done;
  const res = {
    exit_code: job.exit_code, stdout_tail: job.out.text(), stderr_tail: job.err.text(),
    duration_ms: job.duration_ms, truncated: job.out.truncated || job.err.truncated, timed_out: job.timed_out,
  };
  if (job.spawn_error) res.spawn_error = job.spawn_error;
  return { ...ok(res), audit: { ...base, verdict: "allow", reason: "ok", exit: job.exit_code, duration_ms: job.duration_ms } };
}

function jobView(job) {
  const v = { state: job.state, stdout_tail: job.out.text(), stderr_tail: job.err.text(), truncated: job.out.truncated || job.err.truncated };
  if (job.state === "exited") v.exit_code = job.exit_code;
  if (job.timed_out) v.timed_out = true;
  if (job.spawn_error) v.spawn_error = job.spawn_error;
  if (job.stdout_log) { v.stdout_log = job.stdout_log; v.stderr_log = job.stderr_log; }
  return v;
}

function findJob(a, tool) {
  const id = a.job_id;
  const base = { cwd: null, command: `${tool} ${typeof id === "string" ? id : ""}` };
  if (typeof id !== "string") return { err: { ...fail("invalid params: job_id must be a string"), audit: { ...base, verdict: "error", reason: "invalid_params", exit: null, duration_ms: 0 } } };
  const job = jobs.get(id);
  if (!job) return { err: { ...fail("unknown job_id"), audit: { ...base, verdict: "error", reason: "unknown_job", exit: null, duration_ms: 0 } } };
  return { job, base };
}

async function jobRead(a) {
  const f = findJob(a, "job_read");
  if (f.err) return f.err;
  return { ...ok(jobView(f.job)), audit: { ...f.base, verdict: "allow", reason: "ok", exit: f.job.exit_code, duration_ms: 0 } };
}

async function jobStop(a) {
  const f = findJob(a, "job_stop");
  if (f.err) return f.err;
  // F2: liveness comes from the `exit` event. Never signal a job whose exit was already seen.
  const job = f.job;
  let stopped = false;
  if (job.exited) {
    stopped = true; // already gone, nothing to signal
  } else if (job.state === "running" && job.pid) {
    job.state = "killed";
    const killed = await killTree(job.pid);
    stopped = killed || job.exited;
    if (!stopped) job.state = "running"; // taskkill failed and the process is alive: do not claim it was stopped
  }
  return { ...ok({ stopped }), audit: { ...f.base, verdict: "allow", reason: "ok", exit: null, duration_ms: 0 } };
}

async function appStart(a) {
  const key = a.app;
  const args = a.args === undefined ? [] : a.args;
  const base = { cwd: ROOT, command: `app_start ${typeof key === "string" ? key : ""} ${Array.isArray(args) ? args.join(" ") : ""}` };
  const bad = (m, reason = "invalid_params") => ({ ...fail(m), audit: { ...base, verdict: "error", reason, exit: null, duration_ms: 0 } });
  if (typeof key !== "string") return bad("invalid params: app must be a string");
  if (!Array.isArray(args) || args.length > 50 || !args.every((x) => typeof x === "string" && x.length <= 2000 && !x.includes("\0"))) {
    return bad("invalid params: args must be a list of up to 50 short strings");
  }
  if (!Object.hasOwn(APPS, key)) return bad(`unknown app key (policy.apps has: ${Object.keys(APPS).join(", ") || "none"})`, "unknown_app");
  const [allowed, reason] = checkCommand(`${key} ${args.join(" ")}`, ROOT);
  if (!allowed) return { ...fail(`denied: ${reason}`, { rule: reason }), audit: { ...base, verdict: "deny", reason, exit: null, duration_ms: 0 } };
  if (!existsSync(APPS[key].exe)) return bad("app exe path does not exist", "app_missing");
  const job = await startApp(APPS[key], args);
  if (job.spawn_error) return bad(`start failed: ${job.spawn_error}`, "spawn_error");
  return { ...ok({ pid: job.pid, job_id: job.id }), audit: { ...base, verdict: "allow", reason: "ok", exit: null, duration_ms: 0, job_id: job.id } };
}

async function policyShow() {
  return {
    ...ok({ roots: ALLOWED_CWD_ROOTS, deny_rules: Object.keys(DENY_RULES).length, apps: Object.keys(APPS), limits: LIMITS }),
    audit: { cwd: null, command: "policy_show", verdict: "allow", reason: "ok", exit: null, duration_ms: 0 },
  };
}

const str = (d) => ({ type: "string", description: d });
export const TOOLS = [
  { name: "shell_run", description: "Run one PowerShell 5.1 command (powershell.exe -NoProfile -NonInteractive -Command). cwd must be inside the configured workspace root. Deny rules apply.",
    inputSchema: { type: "object", additionalProperties: false, required: ["command"], properties: {
      command: str("PowerShell command"), cwd: str("working directory, defaults to the configured root"),
      timeout_s: { type: "integer", minimum: 1, maximum: 1800, description: "default 120; max 600 in the foreground, 1800 with background" },
      background: { type: "boolean", description: "return job_id immediately; full output is also written to stdout_log / stderr_log" } } }, fn: shellRun },
  { name: "job_read", description: "Read status/output of a background job started by this server.",
    inputSchema: { type: "object", additionalProperties: false, required: ["job_id"], properties: { job_id: str("job id") } }, fn: jobRead },
  { name: "job_stop", description: "Kill a background job started by THIS server only (tree kill).",
    inputSchema: { type: "object", additionalProperties: false, required: ["job_id"], properties: { job_id: str("job id") } }, fn: jobStop },
  { name: "app_start", description: "Start an allow-listed app by key, detached.",
    inputSchema: { type: "object", additionalProperties: false, required: ["app"], properties: {
      app: str("key in policy.apps"), args: { type: "array", items: { type: "string" }, description: "extra args" } } }, fn: appStart },
  { name: "policy_show", description: "Read-only: show effective policy (roots, deny rule count, app keys, limits).",
    inputSchema: { type: "object", additionalProperties: false, properties: {} }, fn: policyShow },
];

async function callTool(name, args) {
  const tool = TOOLS.find((t) => t.name === name);
  if (!tool) return null;
  const startedAt = Date.now();
  let r;
  try {
    r = await tool.fn(args && typeof args === "object" && !Array.isArray(args) ? args : {});
  } catch (e) {
    r = { ...fail(`internal error: ${e.message}`), audit: { cwd: null, command: name, verdict: "error", reason: "internal_error", exit: null, duration_ms: Date.now() - startedAt } };
  }
  audit({ tool: name, ...r.audit });
  return { content: [{ type: "text", text: JSON.stringify(r.obj) }], isError: r.isError };
}

// ---------------------------------------------------------------- JSON-RPC over stdio
const send = (m) => process.stdout.write(JSON.stringify({ jsonrpc: "2.0", ...m }) + "\n");

async function handle(msg) {
  if (msg === null || typeof msg !== "object" || Array.isArray(msg) || typeof msg.method !== "string") {
    send({ id: msg && msg.id !== undefined ? msg.id : null, error: { code: -32600, message: "invalid request" } });
    return;
  }
  if (msg.id === undefined || msg.id === null) return; // notification (e.g. notifications/initialized)
  const { id, method, params } = msg;
  if (method === "initialize") {
    const n = params && params.clientInfo && params.clientInfo.name;
    clientName = typeof n === "string" && n ? n.slice(0, 100) : "unknown";
    const want = params && params.protocolVersion;
    send({ id, result: { protocolVersion: PROTOCOLS.includes(want) ? want : PROTOCOLS[0], capabilities: { tools: {} }, serverInfo: SERVER_INFO } });
  } else if (method === "ping") {
    send({ id, result: {} });
  } else if (method === "tools/list") {
    send({ id, result: { tools: TOOLS.map(({ name, description, inputSchema }) => ({ name, description, inputSchema })) } });
  } else if (method === "tools/call") {
    const res = params && typeof params.name === "string" ? await callTool(params.name, params.arguments) : null;
    if (res) send({ id, result: res });
    else send({ id, error: { code: -32602, message: "unknown tool or bad params" } });
  } else {
    send({ id, error: { code: -32601, message: `method not found: ${method}` } });
  }
}

function shutdown() {
  for (const j of jobs.values()) {
    if (j.kind !== "app" && j.state === "running" && j.pid && !j.exited) {
      spawnSync(TASKKILL_EXE, ["/PID", String(j.pid), "/T", "/F"], { windowsHide: true, stdio: "ignore" });
    }
  }
  process.exit(0);
}

const rl = createInterface({ input: process.stdin });
rl.on("line", (line) => {
  if (!line.trim()) return;
  let msg;
  try { msg = JSON.parse(line); } catch { send({ id: null, error: { code: -32700, message: "parse error" } }); return; }
  handle(msg).catch((e) => { process.stderr.write(`[winshell-mcp] handler error: ${e.message}\n`); });
});
rl.on("close", shutdown);
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
