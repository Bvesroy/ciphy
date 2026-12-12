<#
.SYNOPSIS
  Ciphy: install the versioned git hooks from scripts\git-hooks\ (PowerShell).

.DESCRIPTION
  PowerShell equivalent of scripts/git/setup-hooks.sh. Idempotent — safe to
  re-run, e.g. after moving the clone:
    1. Marks scripts\git-hooks\pre-commit and pre-push executable where the
       platform supports it (chmod on Unix-like hosts via pwsh; on Windows
       the executable bit is recorded in the git index instead).
    2. git config core.hooksPath scripts/git-hooks
    3. Verifies the config value and that both hook files exist (and are
       executable where applicable).

  The hooks themselves are POSIX sh scripts; on Windows they run through
  Git for Windows' sh. See docs/git-workflow.md.

.EXAMPLE
  pwsh -File scripts\git\setup-hooks.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Fail([string]$Message) {
    Write-Host "ERROR: $Message" -ForegroundColor Red
    exit 1
}

function Invoke-Git {
    param([Parameter(Mandatory)][string[]]$GitArgs)
    $output = & git @GitArgs 2>&1
    if ($LASTEXITCODE -ne 0) {
        Fail "git $($GitArgs -join ' ') failed: $output"
    }
    return ($output | Out-String).Trim()
}

# scripts\git\setup-hooks.ps1 -> repo root is two levels up.
$scriptDir = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($scriptDir)) {
    Fail 'Cannot determine script directory ($PSScriptRoot empty). Run with: pwsh -File scripts\git\setup-hooks.ps1'
}
$root = (Resolve-Path (Join-Path $scriptDir '..\..')).Path
Set-Location $root

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Fail 'git not found on PATH. Install Git for Windows (https://git-scm.com/download/win), then re-run this script.'
}

$inside = Invoke-Git @('rev-parse', '--is-inside-work-tree')
if ($inside -ne 'true') {
    Fail "$root is not inside a git work tree. Run this from a Ciphy clone."
}

$hooksDir = 'scripts/git-hooks'
$hookNames = @('pre-commit', 'pre-push')
foreach ($hook in $hookNames) {
    $hookPath = Join-Path $root ($hooksDir + '/' + $hook)
    if (-not (Test-Path -LiteralPath $hookPath -PathType Leaf)) {
        Fail "Missing hook file: $hooksDir/$hook"
    }
}

# Executable bit: chmod where available (Unix hosts under pwsh, Git Bash).
# On native Windows there is no per-file exec bit the hook runner consults;
# record +x in the index so the bit survives commit/clone.
if (Get-Command chmod -ErrorAction SilentlyContinue) {
    foreach ($hook in $hookNames) {
        & chmod +x (Join-Path $hooksDir $hook)
        if ($LASTEXITCODE -ne 0) { Fail "chmod +x failed for $hooksDir/$hook" }
    }
}
foreach ($hook in $hookNames) {
    & git update-index --chmod=+x "$hooksDir/$hook" 2>$null
    # Best effort only: untracked files have no index entry yet; harmless.
}

Invoke-Git @('config', 'core.hooksPath', $hooksDir) | Out-Null

# --- Verify -------------------------------------------------------------------
$configured = Invoke-Git @('config', '--get', 'core.hooksPath')
if ($configured -ne $hooksDir) {
    Fail "core.hooksPath verification failed (got '$configured', expected '$hooksDir')."
}
foreach ($hook in $hookNames) {
    $hookPath = Join-Path $root ($hooksDir + '/' + $hook)
    if (-not (Test-Path -LiteralPath $hookPath)) {
        Fail "Hook missing after setup: $hooksDir/$hook"
    }
    if (Get-Command chmod -ErrorAction SilentlyContinue) {
        $mode = & stat -c %a $hookPath 2>$null
        if ($LASTEXITCODE -eq 0 -and $mode -match '^[0-9]*$' -and ($mode -band 1) -eq 0) {
            # Owner/other exec bits clear — warn rather than fail hard on
            # filesystems (exFAT etc.) that cannot represent the bit.
            Write-Host "WARNING: $hooksDir/$hook does not look executable (mode $mode). If hooks do not run, re-run this script from Git Bash." -ForegroundColor Yellow
        }
    }
}

Write-Host 'Ciphy git hooks installed:'
Write-Host "  core.hooksPath = $hooksDir"
Write-Host "  present + executable-bit recorded: $hooksDir/pre-commit, $hooksDir/pre-push"
Write-Host 'Hooks are client-side only (per-clone git config, not pushed). Re-run after moving the clone.'
Write-Host 'Emergency bypass (documented, logged): $env:CIPHY_SKIP_HOOKS = "1" — see docs/git-workflow.md'
