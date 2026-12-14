param(
    [string]$Dir = ".",
    [string]$Repo = $env:GITHUB_REPOSITORY,
    [ValidateSet("1", "2", "3", "4")]
    [string]$Level = "1",
    [string]$Checksums = "SHA256SUMS",
    [ValidateSet("release", "preview")]
    [string]$Channel = "release",
    [string]$Tag = ""
)

# Attestations are pinned to the workflow that signs the channel's builds and
# to the ref it ran on, not only to the repository (see verify-release.sh): a
# preview installer or a workflow_dispatch build of tauri-release.yml does not
# verify as a release, whatever its file name says.

if ([string]::IsNullOrWhiteSpace($Repo)) {
    $Repo = "OlympusLedgerOrg/Olympus"
}

$ErrorActionPreference = "Stop"

if ($Repo -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') {
    throw "-Repo must be OWNER/REPO"
}

if ($Channel -eq "release") {
    $SignerWorkflow = ".github/workflows/tauri-release.yml"
    $RefPattern = 'refs/tags/v[^/@]+'
    $TagPrefix = "v"
} else {
    $SignerWorkflow = ".github/workflows/tauri-preview.yml"
    $RefPattern = 'refs/(tags/preview-v[^/@]+|heads/[^@]+)'
    $TagPrefix = "preview-v"
}
$CertIdentityRegex = '^https://github\.com/' + $Repo.Replace('.', '\.') + '/' +
    $SignerWorkflow.Replace('.', '\.') + '@' + $RefPattern + '$'

$SourceRefArgs = @()
if (-not [string]::IsNullOrEmpty($Tag)) {
    if (-not $Tag.StartsWith($TagPrefix, [System.StringComparison]::Ordinal) -or
        ($Channel -eq "release" -and $Tag.StartsWith("preview-", [System.StringComparison]::Ordinal))) {
        throw "-Tag $Tag is not a $Channel tag (expected $TagPrefix...)"
    }
    if ($Tag -notmatch '^[A-Za-z0-9._+-]+$') {
        throw "-Tag contains characters a release tag never has: $Tag"
    }
    $SourceRefArgs = @("--source-ref", "refs/tags/$Tag")
}
Set-Location -LiteralPath $Dir

if (-not (Test-Path -LiteralPath $Checksums -PathType Leaf)) {
    throw "Missing checksum file: $Checksums"
}

$resolved = @()
foreach ($line in Get-Content -LiteralPath $Checksums) {
    if ([string]::IsNullOrWhiteSpace($line) -or $line.TrimStart().StartsWith("#")) {
        continue
    }
    if ($line -notmatch '^(?<hash>[0-9a-fA-F]{64})\s+\*?(?<path>.+)$') {
        throw "Malformed checksum line: $line"
    }

    $expected = $Matches.hash.ToLowerInvariant()
    $path = $Matches.path.Trim()
    $candidate = $path

    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        $candidate = Split-Path -Leaf $path
    }
    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        $foundFiles = Get-ChildItem -Recurse -File -Filter (Split-Path -Leaf $path)
        if ($foundFiles.Count -eq 1) {
            $candidate = $foundFiles[0].FullName
        }
    }
    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        throw "Missing artifact for checksum entry: $path"
    }

    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $candidate).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "Checksum mismatch for $candidate`: expected $expected got $actual"
    }
    $resolved += [pscustomobject]@{ Path = $candidate; Expected = $expected }
}

Write-Host "level 1 ok: checksums verified"

function Get-ArtifactFiles {
    $resolved |
        Where-Object { $_.Path -notmatch '(^|[\\/])(SHA256SUMS|.*\.cdx\.json)$' } |
        Select-Object -ExpandProperty Path -Unique
}

function Verify-Attestations {
    foreach ($artifact in Get-ArtifactFiles) {
        gh attestation verify $artifact --repo $Repo --cert-identity-regex $CertIdentityRegex @SourceRefArgs --deny-self-hosted-runners
        if ($LASTEXITCODE -ne 0) {
            throw "GitHub attestation verification failed for $artifact"
        }
    }
}

if ([int]$Level -ge 2) {
    if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
        throw "Level 2 requires GitHub CLI (gh)"
    }
    Verify-Attestations
    Write-Host "level 2 ok: GitHub attestations verified (signer $SignerWorkflow, $Channel ref)"
}

if ([int]$Level -ge 3) {
    $sboms = Get-ChildItem -Recurse -File -Filter "*.cdx.json"
    if ($sboms.Count -eq 0) {
        throw "Level 3 requires at least one CycloneDX SBOM (*.cdx.json)"
    }
    foreach ($sbom in $sboms) {
        $null = Get-Content -LiteralPath $sbom.FullName -Raw | ConvertFrom-Json
    }
    Verify-Attestations
    Write-Host "level 3 ok: SBOM JSON present and attestations verified"
}

if ([int]$Level -ge 4) {
    if ([string]::IsNullOrWhiteSpace($env:OLYMPUS_RELEASE_PROOF_CMD)) {
        throw "Level 4 requires OLYMPUS_RELEASE_PROOF_CMD"
    }
    pwsh -NoLogo -NoProfile -Command $env:OLYMPUS_RELEASE_PROOF_CMD
    if ($LASTEXITCODE -ne 0) {
        throw "Olympus release commitment check failed"
    }
    Write-Host "level 4 ok: Olympus release commitment check passed"
}
