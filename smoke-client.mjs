// smoke-client.mjs — spawns server.mjs over stdio and checks AC A3-A7 (+ cwd_dotdot, timeout, utf8).
// Uses an isolated temporary home and workspace next to the test.
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline";

const DIR = dirname(fileURLToPath(import.meta.url));
const HOME = mkdtempSync(join(DIR, ".smoke-home-"));
const ROOT = HOME;
const FORBIDDEN = ["set_config_value", "policy_set", "policy_write", "config_set"];
const EXPECTED = ["shell_run", "job_read", "job_stop", "app_start", "policy_show"];

writeFileSync(join(HOME, "policy.local.json"), JSON.stringify({ root: ROOT, protectedFolders: ["private-finance", "client-data"] }));

const server = spawn(process.execPath, [join(DIR, "server.mjs")], {
  env: { ...process.env, WINSHELL_MCP_HOME: HOME, SMOKE_FAKE_TOKEN: "leak-canary" },
  stdio: ["pipe", "pipe", "inherit"],
});
const closed = new Promise((resolve) => server.once("close", resolve));
const pending = new Map();
const failPending = (error) => {
  for (const request of pending.values()) request.reject(error);
  pending.clear();
};
server.once("error", failPending);
server.once("exit", (code) => failPending(new Error(`Server exited with code ${code}`)));
let nextId = 1;
createInterface({ input: server.stdout }).on("line", (l) => {
  const m = JSON.parse(l);
  pending.get(m.id)?.resolve(m);
  pending.delete(m.id);
});
const rpc = (method, params) => new Promise((resolve, reject) => {
  const id = nextId++;
  pending.set(id, { resolve, reject });
  server.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
});
let callCount = 0;
const call = async (name, args) => {
  callCount++;
  const r = await rpc("tools/call", { name, arguments: args });
  const res = r.result;
  return { isError: res.isError, text: res.content[0].text, obj: JSON.parse(res.content[0].text) };
};

let failed = 0;
const check = (label, cond, detail = "") => {
  console.log(`${cond ? "PASS" : "FAIL"} ${label}${cond ? "" : " :: " + detail}`);
  if (!cond) failed++;
};
const auditLines = () => (existsSync(join(HOME, "audit.jsonl")) ? readFileSync(join(HOME, "audit.jsonl"), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : []);

try {
  const init = await rpc("initialize", { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "smoke-client", version: "0" } });
  check("initialize echoes requested protocolVersion", init.result.protocolVersion === "2025-03-26", JSON.stringify(init));
  server.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
  check("ping", Object.keys((await rpc("ping")).result).length === 0);

  // A3
  const names = (await rpc("tools/list")).result.tools.map((t) => t.name);
  check("A3 tools/list == spec TOOLS", JSON.stringify([...names].sort()) === JSON.stringify([...EXPECTED].sort()), names.join(","));
  check("A3 no forbidden tool names", !names.some((n) => FORBIDDEN.includes(n)));

  // A4 allowed + denied, audit has exactly 2 lines afterwards
  const loc = await call("shell_run", { command: "Get-Location" });
  check("A4 Get-Location exit 0 and cwd = ROOT", loc.obj.exit_code === 0 && loc.obj.stdout_tail.includes(ROOT), loc.text);
  const marker = "marker.txt";
  const den = await call("shell_run", { command: `Set-Content ${marker} x; rm ${marker}` });
  check("A4 denied call isError with rule name", den.isError && den.text.includes("delete"), den.text);
  check("A4 denied call spawned nothing (marker absent)", !existsSync(join(HOME, "marker.txt")));
  const a4 = auditLines();
  check("A4 audit.jsonl has 2 lines", a4.length === 2, String(a4.length));

  // cwd .. rejection
  const dd = await call("shell_run", { command: "Get-Location", cwd: `${ROOT.replaceAll("\\", "/")}/sample-app/../../Windows` });
  check("cwd with .. denied as cwd_dotdot", dd.isError && dd.obj.rule === "cwd_dotdot", dd.text);

  // A5 background
  const bg = await call("shell_run", { command: "Start-Sleep 3; echo done", background: true });
  check("A5 background returns job_id", typeof bg.obj.job_id === "string", bg.text);
  let jr;
  for (let i = 0; i < 40; i++) {
    jr = await call("job_read", { job_id: bg.obj.job_id });
    if (jr.obj.state !== "running") break;
    await new Promise((r) => setTimeout(r, 500));
  }
  check("A5 job_read exited with done in stdout", jr.obj.state === "exited" && jr.obj.stdout_tail.includes("done"), jr.text);
  await new Promise((r) => setTimeout(r, 300));
  check("L1 background job writes full stdout to stdout_log", typeof jr.obj.stdout_log === "string" && existsSync(jr.obj.stdout_log) && readFileSync(jr.obj.stdout_log, "utf8").includes("done"), jr.text);
  const bgLong = await call("shell_run", { command: "echo ok", background: true, timeout_s: 1800 });
  check("L2 background accepts timeout_s 1800", !bgLong.isError && typeof bgLong.obj.job_id === "string", bgLong.text);
  const bgOver = await call("shell_run", { command: "echo ok", background: true, timeout_s: 1801 });
  check("L3 background refuses timeout_s 1801", bgOver.isError, bgOver.text);
  const fgOver = await call("shell_run", { command: "echo ok", timeout_s: 601 });
  check("L4 foreground still refuses timeout_s 601", fgOver.isError, fgOver.text);
  const long = await call("shell_run", { command: "Start-Sleep 60", background: true });
  const stop = await call("job_stop", { job_id: long.obj.job_id });
  const after = await call("job_read", { job_id: long.obj.job_id });
  check("A5 job_stop kills Start-Sleep 60", stop.obj.stopped === true && after.obj.state === "killed", stop.text + after.text);
  const unk = await call("job_stop", { job_id: "nope" });
  check("job_stop unknown id refused", unk.isError);

  // A7 env stripping (canary var set on the server process must not reach the child)
  const env = await call("shell_run", { command: "Get-ChildItem env: | Select -Expand Name" });
  const envNames = env.obj.stdout_tail.split(/\r?\n/).filter(Boolean);
  check("A7 env listing non-empty (has PATH)", envNames.some((n) => n.toUpperCase() === "PATH"), env.text);
  check("A7 no env name matches strip pattern", !envNames.some((n) => /(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)/i.test(n)), envNames.join(","));

  // timeout + utf8 + policy_show + app_start unknown
  const auditBeforeTo = auditLines().length;
  const tTo = Date.now();
  const to = await call("shell_run", { command: "Start-Sleep 30", timeout_s: 2 });
  const toWall = Date.now() - tTo;
  check("timeout returns timed_out true within 8 s", to.obj.timed_out === true && toWall < 8000, `${toWall}ms ${to.text}`);
  check("timeout wrote exactly one audit line", auditLines().length === auditBeforeTo + 1, String(auditLines().length - auditBeforeTo));
  const u8 = await call("shell_run", { command: "Write-Output '한글'" });
  check("utf8 roundtrip", u8.obj.stdout_tail.includes("한글"), u8.text);
  const ps = await call("policy_show", {});
  check("policy_show shape", Array.isArray(ps.obj.roots) && typeof ps.obj.deny_rules === "number" && Array.isArray(ps.obj.apps), ps.text);
  const app = await call("app_start", { app: "no_such_app" });
  check("app_start unknown key refused", app.isError);

  // A6 every tools/call produced one audit line with required fields
  const all = auditLines();
  const fields = ["ts", "client", "cwd", "command", "verdict", "exit", "duration_ms"];
  check("A6 audit line count == tools/call count", all.length === callCount, `${all.length} vs ${callCount}`);
  check("A6 every line has required fields", all.every((l) => fields.every((f) => f in l)), JSON.stringify(all[0]));
  check("A6 client name from clientInfo", all.every((l) => l.client === "smoke-client"));
  check("A6 verdicts include allow and deny", all.some((l) => l.verdict === "allow") && all.some((l) => l.verdict === "deny"));
} catch (e) {
  console.log(`FAIL exception :: ${e.stack}`);
  failed++;
} finally {
  server.stdin.end();
  server.kill();
  await closed;
  rmSync(HOME, { recursive: true, force: true });
}
console.log(failed ? `smoke FAILED (${failed})` : "smoke OK");
process.exit(failed ? 1 : 0);
