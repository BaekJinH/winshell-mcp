import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const DIR = dirname(fileURLToPath(import.meta.url));
const HOME = join(DIR, ".test-home", "register-merge");
const CFG = join(HOME, "claude_desktop_config.json");
const ENTRY = join(HOME, "entry.json");
const MERGE = join(DIR, "register-merge.mjs");

const fixture = {
  theme: { mode: "dark", nested: { a: [1, 2, { b: 3 }] } },
  mcpServers: {
    alpha: { command: "node", args: ["a.js", "--x", "1"], env: { TOKEN_NAME: "v", DEEP: { k: ["z"] } } },
    beta: { command: "python", args: ["-m", "b"], env: { A: "1", B: { c: { d: [true, null] } } } },
  },
};
const entry = { command: "node", args: ["C:/work/winshell-mcp/server.mjs"] };

const run = (...extra) => spawnSync(process.execPath, [MERGE, CFG, "winshell-mcp", ENTRY, ...extra], { encoding: "utf8" });
const reset = (text = JSON.stringify(fixture, null, 2)) => {
  rmSync(HOME, { recursive: true, force: true });
  mkdirSync(HOME, { recursive: true });
  writeFileSync(CFG, text);
  writeFileSync(ENTRY, JSON.stringify(entry));
};

test("preserves other servers and unrelated keys, adds the entry", () => {
  reset();
  const r = run();
  assert.equal(r.status, 0, r.stderr);
  const after = JSON.parse(readFileSync(CFG, "utf8"));
  assert.deepEqual(after.theme, fixture.theme);
  assert.deepEqual(after.mcpServers.alpha, fixture.mcpServers.alpha);
  assert.deepEqual(after.mcpServers.beta, fixture.mcpServers.beta);
  assert.deepEqual(after.mcpServers["winshell-mcp"], entry);
  assert.equal(readFileSync(CFG)[0], 0x7b, "no BOM"); // '{'
});

test("second run is idempotent (bytes identical)", () => {
  reset();
  run();
  const once = readFileSync(CFG, "utf8");
  const r = run();
  assert.equal(r.status, 0, r.stderr);
  assert.equal(readFileSync(CFG, "utf8"), once);
});

test("dry-run writes nothing", () => {
  reset();
  const before = readFileSync(CFG, "utf8");
  const r = run("--dry-run");
  assert.equal(r.status, 0, r.stderr);
  assert.equal(readFileSync(CFG, "utf8"), before);
  assert.match(r.stdout, /dry-run/);
});

test("invalid JSON config exits 1 and leaves the file unchanged", () => {
  reset("{ not json");
  const r = run();
  assert.equal(r.status, 1);
  assert.equal(readFileSync(CFG, "utf8"), "{ not json");
});

test("non-object mcpServers exits 1 and leaves the file unchanged", () => {
  const bad = JSON.stringify({ mcpServers: [] });
  reset(bad);
  const r = run();
  assert.equal(r.status, 1);
  assert.equal(readFileSync(CFG, "utf8"), bad);
});

test("missing config is created as an object", () => {
  reset();
  rmSync(CFG);
  const r = run();
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(readFileSync(CFG, "utf8")), { mcpServers: { "winshell-mcp": entry } });
});
