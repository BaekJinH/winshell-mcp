# lint-register.ps1 - parse-only check of register.ps1. Never executes it. Exit 1 on any parse error.
$target = Join-Path $PSScriptRoot 'register.ps1'
$tokens = $null
$errors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($target, [ref]$tokens, [ref]$errors)
if ($errors -and $errors.Count -gt 0) {
    foreach ($e in $errors) { Write-Host ('PARSE ERROR line ' + $e.Extent.StartLineNumber + ': ' + $e.Message) }
    exit 1
}
Write-Host ('register.ps1 parses clean (' + $tokens.Count + ' tokens)')
exit 0
