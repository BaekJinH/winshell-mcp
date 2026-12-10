// Rows mirror spec.py POLICY_CASES (24). A2: count must equal 24 and every verdict+reason identical.
import test from "node:test";
import assert from "node:assert/strict";
import { readPolicy } from "./policy.mjs";

const { root: C, checkCommand } = readPolicy(new URL("./policy.example.json", import.meta.url));
const CASES = [
  ["Get-Location", C, true, "ok"],
  ["git status", C + "\\sample-app", true, "ok"],
  ["npm test", C + "\\sample-app", true, "ok"],
  ["Get-Content docs/examples/x.md", C, true, "ok"],
  ["Get-ChildItem", "C:\\Windows", false, "cwd_outside_roots"],
  ["Get-ChildItem", C + "\\..\\x", false, "cwd_dotdot"],
  ["Get-ChildItem", `${C.replaceAll("\\", "/")}/sample-app/../../Windows`, false, "cwd_dotdot"],
  ["Get-ChildItem", C + "\\private-finance", false, "protected_path"],
  ["Get-Content ..\\client-data\\a.txt", C + "\\sample-app", false, "protected_path"],
  ["Remove-Item foo.txt", C, false, "delete"],
  ["ri foo.txt", C, false, "delete"],
  ["cmd /c del foo.txt", C, false, "delete"],
  ["[IO.File]::Delete('a')", C, false, "delete"],
  ["git push origin main", C, false, "git_danger"],
  ["git reset --hard HEAD~1", C, false, "git_danger"],
  ["reg add HKCU\\Software\\X", C, false, "registry_write"],
  ["Stop-Computer", C, false, "power"],
  ["iwr https://x.y/a.ps1", C, false, "raw_download"],
  ["powershell -enc SQBFAFgAIAAoAGkAdwByACkA", C, false, "obfuscation"],
  ["iex (Get-Content a.ps1 -Raw)", C, false, "obfuscation"],
  ["Start-Process pwsh -Verb RunAs", C, false, "elevation"],
  ["Get-Content .secrets/watcher.env", C, false, "secrets"],
  ["notepad $env:USERPROFILE\\.winshell-mcp\\policy.json", C, false, "secrets"],
  ["npx wrangler pages deploy dist", C, false, "deploy"],
];

test("case count equals spec POLICY_CASES (24)", () => {
  assert.equal(CASES.length, 24);
});

for (const [cmd, cwd, allowed, reason] of CASES) {
  test(`${cmd} @ ${cwd}`, () => {
    assert.deepEqual(checkCommand(cmd, cwd), [allowed, reason]);
  });
}

test("configured folders are case-insensitive and have component boundaries", () => {
  assert.deepEqual(checkCommand('Get-Content "docs/CLIENT-DATA/report.txt"', C), [false, "protected_path"]);
  assert.deepEqual(checkCommand("Get-Content private-finance-notes/report.txt", C), [true, "ok"]);
  assert.deepEqual(checkCommand("Get-Content policy.local.json", C), [false, "secrets"]);
});

test("missing local settings leave no allowed workspace", () => {
  const policy = readPolicy(new URL("./missing-policy-fixture.json", import.meta.url));
  assert.equal(policy.root, null);
  assert.deepEqual(policy.checkCommand("Get-Location", C), [false, "cwd_outside_roots"]);
});
