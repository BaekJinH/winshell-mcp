# register.ps1 - register the winshell-mcp MCP server with Claude Desktop, Codex CLI and Claude Code.
# Run by the owner of the machine. -DryRun prints every planned change and writes nothing.
# ASCII only on purpose: Windows PowerShell 5.1 reads BOM-less files as the ANSI code page.
# Idempotent: a second run prints "already registered" / "already present" and changes nothing.
[CmdletBinding()]
param([switch]$DryRun)

$ErrorActionPreference = 'Stop'
$ServerPath = (Join-Path $PSScriptRoot 'server.mjs').Replace('\','/')
$ServerKey = 'winshell-mcp'
$BackupSuffix = '.bak-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$script:Failed = 0

function Say([string]$Message) { Write-Host $Message }
function Plan([string]$Message) {
    if ($DryRun) { Write-Host ('[DRY-RUN] would: ' + $Message) } else { Write-Host ('[DO] ' + $Message) }
}
function Fail([string]$Message) { Write-Host ('[FAIL] ' + $Message); $script:Failed++ }

# Backup once: never overwrite an existing backup. Caller guarantees $Path exists.
function Backup-Once([string]$Path) {
    $bak = $Path + $BackupSuffix
    if (Test-Path -LiteralPath $bak) { Say ('[ok] backup already exists, kept: ' + $bak); return }
    Plan ('back up ' + $Path + ' to ' + $bak)
    if (-not $DryRun) { Copy-Item -LiteralPath $Path -Destination $bak }
}

# Write JSON (UTF-8, no BOM), re-parse, restore the original bytes if the re-parse fails.
function Save-Json([string]$Path, $Obj) {
    $existed = Test-Path -LiteralPath $Path
    $orig = $null
    if ($existed) { $orig = [System.IO.File]::ReadAllBytes($Path) }
    $text = $Obj | ConvertTo-Json -Depth 32
    [System.IO.File]::WriteAllText($Path, $text, $Utf8NoBom)
    try {
        $null = [System.IO.File]::ReadAllText($Path) | ConvertFrom-Json
    } catch {
        if ($existed) { [System.IO.File]::WriteAllBytes($Path, $orig) } else { Remove-Item -LiteralPath $Path -Force }
        throw ('written JSON failed to re-parse, original restored: ' + $_.Exception.Message)
    }
}

function Compact($Obj) { return ($Obj | ConvertTo-Json -Compress -Depth 32) }

# ---------------------------------------------------------------- 1. Claude Desktop
function Register-ClaudeDesktop {
    Say '--- Claude Desktop'
    if (-not $env:APPDATA) { Fail 'APPDATA is not set'; return }
    $cfg = Join-Path $env:APPDATA 'Claude\claude_desktop_config.json'
    # B1: the JSON merge is done by register-merge.mjs (no ConvertTo-Json: PS 5.1 depth limits can truncate nested entries).
    $node = Get-Command node -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $node) { Fail 'node is not on PATH; Claude Desktop step skipped'; return }
    $mergeJs = Join-Path $PSScriptRoot 'register-merge.mjs'
    if (-not (Test-Path -LiteralPath $mergeJs)) { Fail ('missing ' + $mergeJs); return }
    $entryFile = Join-Path ([System.IO.Path]::GetTempPath()) 'winshell-mcp-server-entry.json'
    [System.IO.File]::WriteAllText($entryFile, ('{"command":"node","args":["' + $ServerPath + '"]}'), $Utf8NoBom)
    $existed = Test-Path -LiteralPath $cfg
    if (-not $existed) { Say ('[info] config missing, would create: ' + $cfg) }
    if ($DryRun) {
        Plan ('run node register-merge.mjs on ' + $cfg + ' (existing servers and keys kept)')
        & $node.Source $mergeJs $cfg $ServerKey $entryFile '--dry-run'
        if ($LASTEXITCODE -ne 0) { Fail ('Claude Desktop: register-merge dry-run exited ' + $LASTEXITCODE) }
        return
    }
    if ($existed) { Backup-Once $cfg }
    & $node.Source $mergeJs $cfg $ServerKey $entryFile
    if ($LASTEXITCODE -ne 0) { Fail ('Claude Desktop: register-merge exited ' + $LASTEXITCODE + ' (config left untouched)') }
    else { Say '[ok] Claude Desktop: registered' }
}

# ---------------------------------------------------------------- 2. Codex CLI (text append, no TOML library)
function Register-Codex {
    Say '--- Codex CLI'
    if (-not $env:USERPROFILE) { Fail 'USERPROFILE is not set'; return }
    $cfg = Join-Path $env:USERPROFILE '.codex\config.toml'
    $existed = Test-Path -LiteralPath $cfg
    $text = ''
    if ($existed) { $text = [System.IO.File]::ReadAllText($cfg) }
    if ($text -match '(?m)^\s*\[\s*mcp_servers\s*\.\s*("winshell-mcp"|winshell-mcp)\s*(\]|\.)') {
        Say '[ok] Codex: already present ([mcp_servers.winshell-mcp] exists, left as is)'
        return
    }
    $block = '[mcp_servers.winshell-mcp]' + "`r`n" + 'command = "node"' + "`r`n" + 'args = ["' + $ServerPath + '"]' + "`r`n"
    $lead = ''
    if ($text.Length -gt 0) {
        if (-not $text.EndsWith("`n")) { $lead = "`r`n" }
        $lead = $lead + "`r`n"
    }
    Plan ('append [mcp_servers.winshell-mcp] to ' + $cfg)
    if ($DryRun) { return }
    if ($existed) { Backup-Once $cfg } else { New-Item -ItemType Directory -Force -Path (Split-Path -Parent $cfg) | Out-Null }
    [System.IO.File]::AppendAllText($cfg, $lead + $block, $Utf8NoBom)
    if ([System.IO.File]::ReadAllText($cfg) -match '(?m)^\[mcp_servers\.winshell-mcp\]') { Say '[ok] Codex: registered' } else { Fail 'Codex: table not found after append' }
}

# ---------------------------------------------------------------- 3. Claude Code
function Register-ClaudeCode {
    Say '--- Claude Code'
    $cmd = Get-Command claude -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $cmd) { Write-Host ('[WARN] claude is not on PATH; skipped. Install/open Claude Code and re-run, or run: claude mcp add winshell-mcp --scope user -- node ' + $ServerPath); return }
    if ($DryRun) {
        # F8: a dry run starts no external CLI, it only prints what a real run would do.
        Plan ('run: claude mcp list, then if winshell-mcp is absent: claude mcp add ' + $ServerKey + ' --scope user -- node ' + $ServerPath)
        return
    }
    $listing = ''
    $listOk = $true
    try {
        $listing = (& $cmd.Source mcp list) -join "`n"
        if ($LASTEXITCODE -ne 0) { $listOk = $false }
    } catch { $listOk = $false }
    if (-not $listOk) { Write-Host '[WARN] claude mcp list failed; trying add anyway' }
    elseif ($listing -match '(?m)^\s*winshell-mcp\b') { Say '[ok] Claude Code: already registered (winshell-mcp in claude mcp list)'; return }
    Plan ('run: claude mcp add ' + $ServerKey + ' --scope user -- node ' + $ServerPath)
    if ($DryRun) { return }
    & $cmd.Source mcp add $ServerKey --scope user -- node $ServerPath
    if ($LASTEXITCODE -ne 0) { Fail ('claude mcp add exited ' + $LASTEXITCODE) } else { Say '[ok] Claude Code: registered' }
}

# ---------------------------------------------------------------- 4. apps in policy.json
function Join-Env([string]$Base, [string]$Rel) { if ($Base) { return (Join-Path $Base $Rel) } else { return $null } }

function Find-Exe([string]$Name, [string[]]$Candidates) {
    $c = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($c -and $c.Source -like '*.exe' -and (Test-Path -LiteralPath $c.Source)) { return $c.Source }
    foreach ($p in $Candidates) { if ($p -and (Test-Path -LiteralPath $p)) { return $p } }
    return $null
}

function Register-Apps {
    Say '--- policy.json apps'
    if (-not $env:USERPROFILE) { Fail 'USERPROFILE is not set'; return }
    $pf86 = ${env:ProgramFiles(x86)}
    $found = [ordered]@{}
    $rbx = $null
    $rbxDir = Join-Env $env:LOCALAPPDATA 'Roblox\Versions'
    if ($rbxDir -and (Test-Path -LiteralPath $rbxDir)) {
        $rbx = Get-ChildItem -LiteralPath $rbxDir -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending |
            ForEach-Object { Join-Path $_.FullName 'RobloxStudioBeta.exe' } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    }
    $found['roblox_studio'] = $rbx
    # code.cmd on PATH is a batch file and cannot be spawned without a shell, so only Code.exe counts.
    $found['vscode'] = Find-Exe 'Code.exe' @((Join-Env $env:LOCALAPPDATA 'Programs\Microsoft VS Code\Code.exe'), (Join-Env $env:ProgramFiles 'Microsoft VS Code\Code.exe'))
    $found['chrome'] = Find-Exe 'chrome.exe' @((Join-Env $env:ProgramFiles 'Google\Chrome\Application\chrome.exe'), (Join-Env $pf86 'Google\Chrome\Application\chrome.exe'), (Join-Env $env:LOCALAPPDATA 'Google\Chrome\Application\chrome.exe'))
    $found['obsidian'] = Find-Exe 'Obsidian.exe' @((Join-Env $env:LOCALAPPDATA 'Programs\Obsidian\Obsidian.exe'), (Join-Env $env:ProgramFiles 'Obsidian\Obsidian.exe'))
    foreach ($k in $found.Keys) {
        if ($found[$k]) { Say ('[found]   ' + $k + ' = ' + $found[$k]) } else { Say ('[skipped] ' + $k + ' (no exe found via Get-Command or standard install dir)') }
    }

    $pol = Join-Path $env:USERPROFILE '.winshell-mcp\policy.json'
    $existed = Test-Path -LiteralPath $pol
    if ($existed) {
        try { $policy = [System.IO.File]::ReadAllText($pol) | ConvertFrom-Json }
        catch { Fail ('policy.json does not parse, left untouched: ' + $pol); return }
        if ($null -eq $policy -or $policy -isnot [System.Management.Automation.PSCustomObject]) { Fail 'policy.json root is not a JSON object, left untouched'; return }
    } else {
        $policy = [pscustomobject]@{ version = 1; roots = @(); apps = [pscustomobject]@{} }
    }
    if (-not $policy.PSObject.Properties['apps']) { $policy | Add-Member -NotePropertyName 'apps' -NotePropertyValue ([pscustomobject]@{}) }
    if ($null -eq $policy.apps -or $policy.apps -isnot [System.Management.Automation.PSCustomObject]) { Fail 'policy.apps is not a JSON object, left untouched'; return }

    $changes = 0
    foreach ($k in $found.Keys) {
        $exe = $found[$k]
        if (-not $exe) { continue }
        $cur = $policy.apps.PSObject.Properties[$k]
        $entry = [ordered]@{ exe = $exe; args = @() }
        if ($cur) {
            $curExe = $cur.Value.exe
            if ($curExe -eq $exe) { Say ('[ok] app ' + $k + ': already registered'); continue }
            if ($curExe -and (Test-Path -LiteralPath $curExe)) { Say ('[ok] app ' + $k + ': already registered with a working different path, kept: ' + $curExe); continue }
            Plan ('replace stale app ' + $k + ' (' + $curExe + ') with ' + $exe)
        } else {
            Plan ('add app ' + $k + ' = ' + $exe)
        }
        $policy.apps | Add-Member -NotePropertyName $k -NotePropertyValue $entry -Force
        $changes++
    }
    if ($changes -eq 0) { Say '[ok] policy.json: nothing to change'; return }
    if ($DryRun) { return }
    if ($existed) { Backup-Once $pol } else { New-Item -ItemType Directory -Force -Path (Split-Path -Parent $pol) | Out-Null }
    try { Save-Json $pol $policy; Say ('[ok] policy.json updated: ' + $changes + ' app change(s); the server reads it at start, so restart the clients') }
    catch { Fail ('policy.json: ' + $_.Exception.Message) }
}

# ---------------------------------------------------------------- main
if ($DryRun) { Say '=== register.ps1 DRY RUN: nothing will be written ===' } else { Say '=== register.ps1 ===' }
Register-ClaudeDesktop
Register-Codex
Register-ClaudeCode
Register-Apps

Say ''
Say 'Verify:'
Say '  1) claude mcp list          (winshell-mcp should show Connected)'
Say '  2) codex mcp list           (winshell-mcp should be listed)'
Say '  3) restart Claude Desktop once, then call shell_run Get-Location from chat'
if ($script:Failed -gt 0) { Write-Host ('[FAIL] ' + $script:Failed + ' target(s) failed, see above'); exit 1 }
exit 0
