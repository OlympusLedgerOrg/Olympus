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
    # SHA256SUMS is the only staged file that is not itself an attestation
    # subject. The SBOMs are provenance subjects and must not be excluded.
    $resolved |
        Where-Object { $_.Path -notmatch '(^|[\\/])SHA256SUMS$' } |
        Select-Object -ExpandProperty Path -Unique
}

function Get-InstallerFiles {
    Get-ArtifactFiles |
        Where-Object { $_ -notmatch '(^|[\\/])(RELEASE_ASSETS\.json|.*\.cdx\.json)$' }
}

function ConvertTo-CanonicalJson {
    param($Value)
    if ($null -eq $Value) { return "null" }
    # [pscustomobject] is the [psobject] accelerator, so a PSObject-wrapped
    # scalar passes that test. Match the concrete PSCustomObject type, and keep
    # $Value itself for objects: their properties live on the wrapper.
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $parts = foreach ($property in $Value.PSObject.Properties | Sort-Object Name) {
            (ConvertTo-Json $property.Name -Compress) + ":" +
                (ConvertTo-CanonicalJson $property.Value)
        }
        return "{" + ($parts -join ",") + "}"
    }
    # Plain assignments only: an if-expression would enumerate an array,
    # turning @() into $null and a one-element array into its scalar.
    $base = $Value
    if ($base -is [System.Management.Automation.PSObject]) {
        $base = $base.PSObject.BaseObject
    }
    if ($base -is [System.Array]) {
        $items = foreach ($item in $base) { ConvertTo-CanonicalJson $item }
        return "[" + (@($items) -join ",") + "]"
    }
    return ConvertTo-Json $base -Compress
}

function Verify-SbomAttestations {
    param([string[]]$SbomFiles, [string]$AssetFormat)
    $expected = [hashtable]::new([System.StringComparer]::Ordinal)
    foreach ($sbomFile in $SbomFiles) {
        $sbom = Get-Content -LiteralPath $sbomFile -Raw | ConvertFrom-Json
        $expected[[System.IO.Path]::GetFileName($sbomFile)] = (ConvertTo-CanonicalJson $sbom)
    }
    $checked = 0
    foreach ($artifact in Get-InstallerFiles) {
        $checked++
        # gh defaults to SLSA provenance; CycloneDX needs its predicate type.
        $json = gh attestation verify $artifact --repo $Repo --cert-identity-regex $CertIdentityRegex @SourceRefArgs --deny-self-hosted-runners --predicate-type "https://cyclonedx.org/bom" --format json
        if ($LASTEXITCODE -ne 0) {
            throw "GitHub SBOM attestation verification failed for $artifact"
        }
        $predicates = [hashtable]::new([System.StringComparer]::Ordinal)  # canonical JSON is case-sensitive
        foreach ($entry in @($json | ConvertFrom-Json)) {
            $predicate = $entry.verificationResult.statement.predicate
            if ($null -ne $predicate) {
                $predicates[(ConvertTo-CanonicalJson $predicate)] = $true
            }
        }
        $required = @($expected.Keys)
        if ($AssetFormat -ceq "olympus-release-assets/v2") {
            $target = ([System.IO.Path]::GetFileName($artifact) -split '--', 2)[0]
            $required = @("$target--olympus-desktop.cdx.json", "public-ui.cdx.json")
        }
        foreach ($name in $required) {
            if (-not $expected.ContainsKey($name)) {
                throw "Level 3 has no target-specific SBOM for $artifact"
            }
            if (-not $predicates.ContainsKey($expected[$name])) {
                throw "No verified CycloneDX attestation predicate matches $name for $artifact"
            }
        }
    }
    # A checksum file that lists no installer would otherwise make the loop a
    # no-op and let level 3 report success without checking a single predicate.
    if ($checked -eq 0) {
        throw "Level 3 checked no installer: $Checksums lists no installer to match against the CycloneDX attestations"
    }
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
    function Get-CheckedArtifact([string]$Name) {
        $paths = @(Get-ArtifactFiles | Where-Object { [System.IO.Path]::GetFileName($_) -ceq $Name })
        if ($paths.Count -ne 1) {
            throw "Level 3 requires exactly one checksummed $Name"
        }
        return $paths[0]
    }

    $manifest = Get-Content -LiteralPath (Get-CheckedArtifact "RELEASE_ASSETS.json") -Raw | ConvertFrom-Json
    $assetFormat = $manifest.format
    if ($assetFormat -isnot [string]) {
        throw "Unsupported release manifest format"
    }
    switch -CaseSensitive ($assetFormat) {
        "olympus-release-assets/v1" { $sbomNames = @("olympus-desktop.cdx.json", "public-ui.cdx.json") }
        "olympus-release-assets/v2" {
            $sbomNames = @("public-ui.cdx.json")
            foreach ($target in @("x86_64-pc-windows-msvc", "x86_64-apple-darwin", "aarch64-apple-darwin", "x86_64-unknown-linux-gnu")) {
                $sbomNames += "$target--olympus-desktop.cdx.json"
            }
        }
        default { throw "Unsupported release manifest format: $assetFormat" }
    }
    $sbomFiles = @()
    foreach ($sbomName in $sbomNames) {
        $sbomPath = Get-CheckedArtifact $sbomName
        $sbom = Get-Content -LiteralPath $sbomPath -Raw | ConvertFrom-Json
        if ($sbom.bomFormat -cne "CycloneDX") {
            throw "Level 3 SBOM is not CycloneDX JSON: $sbomPath"
        }
        if ($sbomName.Contains("--")) {
            $target = ($sbomName -split '--', 2)[0]
            $triples = @($sbom.metadata.properties | Where-Object { $_.name -ceq "cdx:rustc:sbom:target:triple" })
            if ($sbom.metadata.component.name -cne "olympus-desktop" -or $triples.Count -ne 1 -or $triples[0].value -cne $target) {
                throw "Level 3 SBOM is invalid for its target: $sbomPath"
            }
        }
        $sbomFiles += $sbomPath
    }
    Verify-SbomAttestations $sbomFiles $assetFormat
    Write-Host "level 3 ok: SBOM provenance and CycloneDX attestations verified"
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
