# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0
#Requires -Version 5.1
<#
.SYNOPSIS
  Add (or remove) Microsoft Defender exclusions for Freebuff, Claude, Codex,
  Ollama and this project's generated build output.

.DESCRIPTION
  Defender scans these tools' executables, model files and per-session data every
  time they start or load a model, and re-scans every file a compiler writes,
  which costs CPU and disk time. This script adds narrow path and process
  exclusions so Defender skips exactly those generated files. Source code, git
  history and everything else stays scanned.

  Run it from an elevated PowerShell window (right-click -> Run as administrator),
  or run the shortcut at the bottom of this comment:

    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows\defender-exclusions.ps1

  Options:
    -DryRun   Print what would be excluded, change nothing (no admin needed)
    -Remove   Remove the exclusions this script manages

  Re-run it after installing or updating one of the apps in a new location.
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'

$la = [Environment]::GetFolderPath('LocalApplicationData')
$ra = [Environment]::GetFolderPath('ApplicationData')
$up = [Environment]::GetFolderPath('UserProfile')

$paths     = [System.Collections.Generic.List[string]]::new()
$processes = [System.Collections.Generic.List[string]]::new()
$blocked   = [System.Collections.Generic.List[string]]::new()

# -Remove must also clean up exclusions left behind by a moved/deleted folder
$allowMissing = $Remove.IsPresent

function Add-Path {
    param([string[]]$Candidate)
    foreach ($p in $Candidate) {
        if (-not $p) { continue }
        if (Test-Path -LiteralPath $p) {
            $full = (Resolve-Path -LiteralPath $p).Path.TrimEnd('\')
        } elseif ($allowMissing) {
            # keeps -Remove working after the folder itself was deleted or moved
            $full = [System.IO.Path]::GetFullPath($p).TrimEnd('\')
        } else {
            continue
        }
        if ($paths -notcontains $full) { $paths.Add($full) }
    }
}

function Add-Process {
    param([string[]]$Name)
    foreach ($n in $Name) {
        if ($n -and $processes -notcontains $n) { $processes.Add($n) }
    }
}

# --- Ollama: program dir + model store (the multi-GB files it loads each run) --
Add-Path @(
    "$la\Programs\Ollama",
    "$up\.ollama\models"
)
Add-Process @('ollama.exe', 'ollama app.exe')

# --- Codex CLI: install dir (bundles node, rg and helper exes) + CLI state -----
Add-Path @(
    "$la\OpenAI\Codex",
    "$up\.codex"
)
Add-Process @('codex.exe', 'codex-command-runner.exe', 'codex-windows-sandbox-setup.exe')

# --- Claude: Code CLI executable + CLI state + Desktop data --------------------
Add-Path @(
    "$up\.local\bin\claude.exe",
    "$up\.claude",
    "$ra\Claude",
    "$la\AnthropicClaude"
)
Add-Process @('claude.exe')

# --- Olympus build output: compiler artifacts and installed JS packages -------
# These are regenerated on every build, so scanning them only costs CPU.
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Add-Path @(
    (Join-Path $repoRoot 'target'),
    (Join-Path $repoRoot 'node_modules'),
    (Join-Path $repoRoot 'app\public-ui\node_modules'),
    (Join-Path $repoRoot 'app\public-ui\dist'),
    (Join-Path $repoRoot 'verifiers\javascript\node_modules'),
    (Join-Path $repoRoot 'clients\python\.venv'),
    (Join-Path $repoRoot 'clients\cli\target'),
    (Join-Path $repoRoot 'verifiers\rust\target'),
    (Join-Path $repoRoot 'pg-embed-local\target'),
    (Join-Path $repoRoot 'clients\python\native\target'),
    (Join-Path $repoRoot 'fuzz\target'),
    (Join-Path $repoRoot 'proofs\node_modules'),
    (Join-Path $repoRoot '.olympus-logs')
)

# --- Freebuff: install dir + per-user data, discovered at run time ------------
Add-Path @(
    "$la\Freebuff",
    "$ra\Freebuff"
)
Get-ChildItem -LiteralPath "$la\Programs" -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match 'freebuff' } |
    ForEach-Object { Add-Path $_.FullName }

Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match 'freebuff' -and $_.ExecutablePath } |
    ForEach-Object {
        Add-Path $_.ExecutablePath
        Add-Process $_.Name
    }

if ($paths.Count -eq 0 -and $processes.Count -eq 0) {
    Write-Warning 'No install or data paths were found. Nothing to do.'
    return
}

Write-Host ''
Write-Host 'Path exclusions:' -ForegroundColor Cyan
$paths | ForEach-Object { Write-Host "  $_" }
Write-Host 'Process exclusions:' -ForegroundColor Cyan
$processes | ForEach-Object { Write-Host "  $_" }
Write-Host ''

if ($DryRun) {
    Write-Host 'Dry run: nothing was changed.' -ForegroundColor Yellow
    return
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw 'Administrator rights are required. Re-run from an elevated PowerShell window (Run as administrator).'
}

if ($Remove) {
    $current    = Get-MpPreference
    $knownPaths = @($current.ExclusionPath | Where-Object { $_ })
    $knownProcs = @($current.ExclusionProcess | Where-Object { $_ })
    foreach ($p in $paths) {
        if ($knownPaths -notcontains $p) { continue }
        try {
            Remove-MpPreference -ExclusionPath $p -ErrorAction Stop
            Write-Host "removed path     $p"
        } catch {
            $blocked.Add("path: $p")
        }
    }
    foreach ($n in $processes) {
        if ($knownProcs -notcontains $n) { continue }
        try {
            Remove-MpPreference -ExclusionProcess $n -ErrorAction Stop
            Write-Host "removed process  $n"
        } catch {
            $blocked.Add("process: $n")
        }
    }
} else {
    foreach ($p in $paths) {
        try {
            Add-MpPreference -ExclusionPath $p -ErrorAction Stop
            Write-Host "added path       $p"
        } catch {
            $blocked.Add("path: $p")
        }
    }
    foreach ($n in $processes) {
        try {
            Add-MpPreference -ExclusionProcess $n -ErrorAction Stop
            Write-Host "added process    $n"
        } catch {
            $blocked.Add("process: $n")
        }
    }
}

Write-Host ''
if ($blocked.Count -gt 0) {
    Write-Warning 'Defender refused these entries (Tamper Protection or policy):'
    $blocked | ForEach-Object { Write-Warning "  $_" }
}

$pref = Get-MpPreference
Write-Host 'Current Defender exclusion paths:' -ForegroundColor Cyan
$pref.ExclusionPath | ForEach-Object { Write-Host "  $_" }
Write-Host 'Current Defender exclusion processes:' -ForegroundColor Cyan
$pref.ExclusionProcess | ForEach-Object { Write-Host "  $_" }
