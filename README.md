# winshell-mcp

WinShell MCP is a local stdio server for running Windows PowerShell commands and starting allow-listed apps from MCP clients.

## Why

Three AI coding clients (Claude Desktop, Claude Code and Codex CLI) each needed to run commands on the same Windows machine. Desktop automation that takes over the mouse and keyboard was too slow and too risky for that. This server gives all three clients one shared command path with one policy file, so the same deny rules, workspace root and timeouts apply whichever client is asking.

## What it does

- Runs Windows PowerShell 5.1 commands and starts allow-listed apps for Claude Desktop, Claude Code and Codex CLI over stdio.
- Uses zero npm dependencies and a hand-written JSON-RPC 2.0 implementation over newline-delimited stdio.
- Applies deny rules to commands and checks that working directories stay inside the configured root.
- Runs background jobs with full stdout and stderr logs, readable output tails and process-tree cancellation.
- Enforces timeouts on foreground and background commands.

## Measured

- `node --test`: 33 tests pass. `python -I spec.py`: 24 policy cases pass. The policy lives twice, as an executable spec (`spec.py`) and as code (`policy.mjs`), and the tests keep the two in agreement.
- The reference spec contains 24 policy cases. Existing coverage includes 6 registration merge tests.
- The default timeout is 120 s. The maximum is 600 s for foreground commands and 1800 s for background commands.
- Each output tail holds up to 65,536 bytes. Up to 4 background jobs can run at once.

## How it was built

The owner set the direction and decided at each step whether to accept the result. Planning and spec support came from Claude (Anthropic), the implementation from OpenAI Codex, and an independent review pass checked each change. The agents worked from a written spec, and each change was tested against it before acceptance.

## Limits

- The deny rules inspect text and can be bypassed. Use client per-call approval and review the audit log. Use a separate Windows account if you need OS-level isolation.
- A child process runs under the server's Windows account and can access files that account can access, including its policy and audit files. Environment filtering checks variable names. The child can still read variables stored in the registry.
- App launches spawn executables directly. A GUI app may take focus. Batch wrappers such as `code.cmd` require a shell and are unsupported. Use `Code.exe` for VS Code.
- Apps installed in versioned directories, such as Roblox Studio, may need their allow-list paths updated after upgrades.
- The server supports local stdio and has no GUI automation or remote HTTP transport.

## Setup

Install Node.js on Windows and use Windows PowerShell 5.1. The default server data folder is `%USERPROFILE%\.winshell-mcp`. Set `WINSHELL_MCP_HOME` in the server's environment to use a different folder.

1. Add `policy.local.json` to your local `.gitignore`. Copy `policy.example.json` to `policy.local.json` in the server data folder.
2. Replace the example root `C:\work` with an existing absolute drive path for your workspace. Replace the example `protectedFolders` entries with the folder names you want to deny. Use folder names without path separators. Set an empty array only if you intend to protect no named folders.
3. Register the same absolute path to `server.mjs` in each client you use. The server reads its policy files once at startup. Restart the server after editing them.

A missing local policy leaves the server available for inspection with no allowed workspace. Invalid settings or an unusable root stop startup. App entries come from `policy.json` in the server data folder. Add each app under `apps` using a key and an object with an absolute `exe` path and an optional `args` array of strings. The server creates an empty app allow-list when that file is absent.

### Register a client

Use an absolute server script path in place of `C:/path/to/winshell-mcp/server.mjs`.

- **Claude Desktop.** Back up `%APPDATA%\Claude\claude_desktop_config.json`. Merge the following entry into `mcpServers`, preserving existing entries, and restart Claude Desktop. The included `register-merge.mjs` also supports a no-write `--dry-run`.

  ```json
  {
    "mcpServers": {
      "winshell-mcp": {
        "command": "node",
        "args": ["C:/path/to/winshell-mcp/server.mjs"]
      }
    }
  }
  ```

- **Claude Code.** Run `claude mcp add winshell-mcp --scope user -- node "C:/path/to/winshell-mcp/server.mjs"` and verify with `claude mcp list`.
- **Codex CLI.** Add the following to `%USERPROFILE%\.codex\config.toml` and verify with `codex mcp list`.

  ```toml
  [mcp_servers.winshell-mcp]
  command = "node"
  args = ["C:/path/to/winshell-mcp/server.mjs"]
  ```

## Tools

| Tool | What it does |
| --- | --- |
| `shell_run` | Run one PowerShell command inside the configured root. `background: true` returns a job ID. |
| `job_read` | Read background job status and output tails. |
| `job_stop` | Kill a background job's process tree. |
| `app_start` | Start an app by its allow-list key. |
| `policy_show` | Inspect the configured roots, deny rule count, app keys and limits. |

## Deny rules

The first matching check wins. The policy checks for `cwd_dotdot`, `cwd_outside_roots` and `protected_path` (a configured protected folder in the command or working directory). It then checks `delete`, `format_disk`, `registry_write`, `power`, `git_danger`, `raw_download`, `obfuscation`, `elevation`, `secrets` and `deploy`.

Before running a shell command, the server checks the resolved working directory for missing paths, non-directories, junction escapes and protected folder names. Child processes receive an environment filtered by variable names containing `KEY`, `TOKEN`, `SECRET`, `PASSWORD` or `CREDENTIAL`.

Each tool call appends an entry to `audit.jsonl`. Background logs are stored in the data folder's `jobs` directory. On timeout the server kills the process tree, closes the output streams and returns `timed_out: true`.

## Status

The policy and config merge have automated tests.
A separate Windows smoke client checks stdio, command execution, jobs, timeouts and auditing.
Client registration is performed by the operator.

## Tests

Run `node --test` and `python -I spec.py` from this directory. To exercise the full server on Windows with PowerShell 5.1, run `node smoke-client.mjs`.
