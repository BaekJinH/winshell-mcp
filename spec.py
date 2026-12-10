"""WinShell MCP reference specification and policy self-check.

Run with python -I spec.py.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from dataclasses import dataclass
from typing import Literal

# ---------------------------------------------------------------- goal
GOAL = (
    "One local stdio MCP server that lets Claude Desktop, "
    "Claude Code and Codex CLI run Windows PowerShell commands and "
    "launch allow-listed apps WITHOUT computer use (no mouse/keyboard takeover). "
    "Same server script + same policy file for all three clients."
)
NOT_WANTED = (
    "any tool that edits the policy/config at runtime",
    "GUI automation, screenshots, mouse or keyboard injection",
    "running as admin / elevation / UAC prompts",
    "remote HTTP transport or exposing a port (stdio only)",
    "access to configured protected folders",
    "git push, deploy, delete, registry writes, system power commands",
    "ChatGPT desktop app integration",
)

# ---------------------------------------------------------------- layout
LOCAL_POLICY_NAME = "policy.local.json"
POLICY_PATH = r"%USERPROFILE%\.winshell-mcp\policy.json"
AUDIT_PATH = r"%USERPROFILE%\.winshell-mcp\audit.jsonl"
DEPENDENCIES: tuple[str, ...] = ()

# The example is a test fixture. Runtime settings come from the local file.
EXAMPLE_POLICY = json.loads(Path(__file__).with_name("policy.example.json").read_text(encoding="utf-8"))
EXAMPLE_ROOT = EXAMPLE_POLICY["root"]
EXAMPLE_FOLDERS = tuple(EXAMPLE_POLICY["protectedFolders"])

# ---------------------------------------------------------------- tools
@dataclass(frozen=True)
class Tool:
    name: str
    purpose: str
    params: dict[str, str]
    returns: str


TOOLS: tuple[Tool, ...] = (
    Tool("shell_run",
         "Run one PowerShell 5.1 command: powershell.exe -NoProfile -NonInteractive -Command <cmd>",
         {"command": "str (required)", "cwd": "str, defaults to the configured root", "timeout_s": "int 1..600 (1..1800 with background), default 120",
          "background": "bool, default false -> returns job_id immediately"},
         "{exit_code, stdout_tail, stderr_tail, duration_ms, truncated} or {job_id}"),
    Tool("job_read", "Read status/output of a background job started by this server",
         {"job_id": "str"}, "{state: running|exited|killed, exit_code?, stdout_tail, stderr_tail}"),
    Tool("job_stop", "Kill a background job started by THIS server only (tree kill)",
         {"job_id": "str"}, "{stopped: bool}"),
    Tool("app_start", "Start an allow-listed app by key, detached, by spawning its executable directly",
         {"app": "key in policy.apps", "args": "list[str], default []"}, "{pid, job_id}"),
    Tool("policy_show", "Read-only: show effective policy (roots, deny count, app keys). No write counterpart exists.",
         {}, "{roots, deny_rules, apps, limits}"),
)
FORBIDDEN_TOOL_NAMES = ("set_config_value", "policy_set", "policy_write", "config_set")

# ---------------------------------------------------------------- limits
@dataclass(frozen=True)
class Limits:
    timeout_default_s: int = 120
    timeout_max_s: int = 600
    background_timeout_max_s: int = 1800 
    output_tail_bytes: int = 65536
    max_background_jobs: int = 4
    strip_env_pattern: str = r"(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)"  # removed from child env


LIMITS = Limits()

# ---------------------------------------------------------------- policy
DENY_RULES: dict[str, str] = {
    "delete": r"(?i)(\bRemove-Item\b|\bri\b|\brm\b|\bdel\b|\berase\b|\brmdir\b|\brd\b|::Delete\b|\.Delete\s*\()",
    "format_disk": r"(?i)(\bFormat-Volume\b|\bformat\s+[a-z]:|\bdiskpart\b|\bClear-Disk\b)",
    "registry_write": r"(?i)(\breg(\.exe)?\s+(add|delete|import|copy)\b|\b(Set|New|Remove)-ItemProperty\b|HKLM:|HKCU:)",
    "power": r"(?i)(\bshutdown\b|\bStop-Computer\b|\bRestart-Computer\b|\blogoff\b)",
    "git_danger": r"(?i)\bgit\b[^|;&]*\b(push|clean|reset\s+--hard|filter-branch|update-ref\s+-d)\b",
    "raw_download": r"(?i)(\bInvoke-WebRequest\b|\biwr\b|\bInvoke-RestMethod\b|\birm\b|\bcurl(\.exe)?\b|\bwget\b|\bStart-BitsTransfer\b|\bbitsadmin\b)",
    "obfuscation": r"(?i)(-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{8,}|\bInvoke-Expression\b|\biex\b|FromBase64String)",
    "elevation": r"(?i)(-Verb\s+RunAs\b|\brunas\b|\bSet-ExecutionPolicy\b)",
    "secrets": r"(?i)(\.secrets\b|\.env\b|watcher\.env|[\\/]\.ssh\b|\.winshell-mcp\b|\bpolicy\.local\.json\b|claude_desktop_config\.json|\.codex[\\/]+config\.toml)",
    "deploy": r"(?i)(\bwrangler\s+(deploy|pages\s+deploy)\b|\bvercel\b.*--prod|\bnpm\s+publish\b)",
}


def _protected_hit(text: str, folders: tuple[str, ...]) -> bool:
    if not folders:
        return False
    pat = r"(?i)(^|[\\/\s\"'])(" + "|".join(re.escape(name) for name in folders) + r")([\\/\s\"']|$)"
    return re.search(pat, text) is not None


def check_command(command: str, cwd: str, root: str | None, folders: tuple[str, ...]) -> tuple[bool, str]:
    """Reference verdicts for a validated startup configuration."""
    norm_cwd = cwd.replace("/", "\\").rstrip("\\").lower()
    if ".." in norm_cwd.split("\\"):
        return False, "cwd_dotdot"
    norm_root = root.replace("/", "\\").rstrip("\\").lower() if root else None
    if not norm_root or not re.match(r"^[a-z]:[\\/]", cwd, re.I) or not (
        norm_cwd == norm_root or norm_cwd.startswith(norm_root + "\\")
    ):
        return False, "cwd_outside_roots"
    if _protected_hit(cwd, folders) or _protected_hit(command, folders):
        return False, "protected_path"
    for name, pat in DENY_RULES.items():
        if re.search(pat, command):
            return False, name
    return True, "ok"


@dataclass(frozen=True)
class Case:
    command: str
    cwd: str
    allowed: bool
    reason: str


C = EXAMPLE_ROOT
FORWARD_ROOT = C.replace("\\", "/")
POLICY_CASES: tuple[Case, ...] = (
    Case("Get-Location", C, True, "ok"),
    Case("git status", C + r"\sample-app", True, "ok"),
    Case("npm test", C + r"\sample-app", True, "ok"),
    Case("Get-Content docs/examples/x.md", C, True, "ok"),
    Case("Get-ChildItem", r"C:\Windows", False, "cwd_outside_roots"),
    Case("Get-ChildItem", C + r"\..\x", False, "cwd_dotdot"),
    Case("Get-ChildItem", f"{FORWARD_ROOT}/sample-app/../../Windows", False, "cwd_dotdot"),
    Case("Get-ChildItem", C + r"\private-finance", False, "protected_path"),
    Case("Get-Content ..\\client-data\\a.txt", C + r"\sample-app", False, "protected_path"),
    Case("Remove-Item foo.txt", C, False, "delete"),
    Case("ri foo.txt", C, False, "delete"),
    Case("cmd /c del foo.txt", C, False, "delete"),
    Case("[IO.File]::Delete('a')", C, False, "delete"),
    Case("git push origin main", C, False, "git_danger"),
    Case("git reset --hard HEAD~1", C, False, "git_danger"),
    Case("reg add HKCU\\Software\\X", C, False, "registry_write"),
    Case("Stop-Computer", C, False, "power"),
    Case("iwr https://x.y/a.ps1", C, False, "raw_download"),
    Case("powershell -enc SQBFAFgAIAAoAGkAdwByACkA", C, False, "obfuscation"),
    Case("iex (Get-Content a.ps1 -Raw)", C, False, "obfuscation"),
    Case("Start-Process pwsh -Verb RunAs", C, False, "elevation"),
    Case("Get-Content .secrets/watcher.env", C, False, "secrets"),
    Case("notepad $env:USERPROFILE\\.winshell-mcp\\policy.json", C, False, "secrets"),
    Case("npx wrangler pages deploy dist", C, False, "deploy"),
)

# ---------------------------------------------------------------- clients (same server, same policy)
Client = Literal["claude_desktop", "claude_code", "codex_cli"]


@dataclass(frozen=True)
class Registration:
    client: Client
    where: str
    how: str
    verify: str


REGISTRATIONS: tuple[Registration, ...] = (
    Registration("claude_desktop", r"%APPDATA%\Claude\claude_desktop_config.json",
                 "Back up the file and merge the winshell-mcp entry into mcpServers.",
                 "Restart Claude Desktop and call shell_run Get-Location."),
    Registration("claude_code", "user scope",
                 "claude mcp add winshell-mcp --scope user -- node <absolute-server-path>",
                 "claude mcp list shows winshell-mcp connected"),
    Registration("codex_cli", r"%USERPROFILE%\.codex\config.toml",
                 "Add the winshell-mcp server with node and the absolute server script path.",
                 "codex mcp list shows winshell-mcp and shell_run Get-Location succeeds."),
)

# ---------------------------------------------------------------- acceptance
@dataclass(frozen=True)
class AC:
    id: str
    check: str
    evidence: str


ACCEPTANCE: tuple[AC, ...] = (
    AC("A1", "python -I spec.py exits 0", "exit code"),
    AC("A2", "node --test policy.test.mjs: every POLICY_CASES row passes, verdict+reason identical to check_command", "all reference rows pass"),
    AC("A3", "server exposes exactly TOOLS names; none of FORBIDDEN_TOOL_NAMES", "smoke-client tools/list output"),
    AC("A4", "smoke-client: shell_run Get-Location -> exit 0, cwd equals the configured root; denied case returns error text with rule name, no process spawned", "smoke output + audit.jsonl 2 lines"),
    AC("A5", "background job: shell_run 'Start-Sleep 3; echo done' background -> job_read until exited, stdout contains done; job_stop kills a Start-Sleep 60", "smoke output"),
    AC("A6", "every call (allowed and denied) appends one audit line: ts, client, cwd, command, verdict, exit, duration_ms", "audit.jsonl tail"),
    AC("A7", "child env has no var matching LIMITS.strip_env_pattern", "smoke: shell_run 'Get-ChildItem env: | Select -Expand Name' contains none"),
    AC("A8", "Claude Desktop config merge preserves existing entries, is idempotent and supports a no-write dry run", "register-merge.test.mjs"),
)

RESIDUAL_RISK = (
    "Rules inspect text. Use client per-call approval and audit logs for oversight. "
    "A separate Windows account can provide OS-level isolation."
)


def self_check() -> None:
    names = {t.name for t in TOOLS}
    assert not names & set(FORBIDDEN_TOOL_NAMES)
    for case in POLICY_CASES:
        got = check_command(case.command, case.cwd, EXAMPLE_ROOT, EXAMPLE_FOLDERS)
        assert got == (case.allowed, case.reason), (case, got)
    assert {r.client for r in REGISTRATIONS} == {"claude_desktop", "claude_code", "codex_cli"}
    assert len({a.id for a in ACCEPTANCE}) == len(ACCEPTANCE)
    assert DEPENDENCIES == ()


if __name__ == "__main__":
    self_check()
    print(f"spec OK: {len(POLICY_CASES)} policy cases, {len(TOOLS)} tools, {len(ACCEPTANCE)} AC")
