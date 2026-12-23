<#
.SYNOPSIS
    Create or verify a SHA256 manifest (sha256sum-compatible) for an evidence directory.

.DESCRIPTION
    -Mode Verify (default) reads a manifest of "<sha256>  <relative path>" lines.
    It recomputes each hash and reports OK, FAILED or MISSING. Paths that
    resolve outside -BaseDirectory are rejected, which blocks traversal
    entries such as "..\..\Windows\win.ini".

    -Mode Create writes a manifest for every file under -BaseDirectory, except
    the manifest itself. It uses LF line endings and forward-slash relative
    paths, so `sha256sum -c` / `shasum -a 256 -c` on Linux or macOS verifies
    it unchanged.

    The format matches the SHA256SUMS.txt files in evidence/integrity/.

    PROVENANCE: the original lab used Get-FileHash and sha256sum directly. This
    wrapper was written afterwards.

.EXAMPLE
    .\verify-evidence.ps1 -BaseDirectory C:\SOC-Lab\Sysmon\evidence -Manifest SHA256SUMS.txt

.EXAMPLE
    .\verify-evidence.ps1 -BaseDirectory .\evidence -Manifest SHA256SUMS.txt -Mode Create
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$BaseDirectory,
    [string]$Manifest = 'SHA256SUMS.txt',
    [ValidateSet('Verify', 'Create')][string]$Mode = 'Verify'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$base = (Resolve-Path -LiteralPath $BaseDirectory).ProviderPath.TrimEnd('\', '/')
$manifestPath = if ([IO.Path]::IsPathRooted($Manifest)) { $Manifest } else { Join-Path $base $Manifest }

if ($Mode -eq 'Create') {
    $manifestFull = [IO.Path]::GetFullPath($manifestPath)
    $lines = Get-ChildItem -LiteralPath $base -Recurse -File |
        Where-Object { $_.FullName -ne $manifestFull } |
        Sort-Object FullName |
        ForEach-Object {
            $rel = $_.FullName.Substring($base.Length + 1).Replace('\', '/')
            '{0}  ./{1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower(), $rel
        }
    [IO.File]::WriteAllText($manifestFull, (($lines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
    Write-Output "Wrote $(@($lines).Count) entries to $manifestFull"
    return
}

if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw "Manifest not found: $manifestPath" }

$results = foreach ($line in Get-Content -LiteralPath $manifestPath) {
    if ($line -notmatch '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') { continue }
    $expected = $Matches[1].ToLower()
    $rel = $Matches[2] -replace '^\./', ''
    $full = [IO.Path]::GetFullPath((Join-Path $base $rel))
    $status =
        if (-not $full.StartsWith($base + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { 'REJECTED (outside base)' }
        elseif (-not (Test-Path -LiteralPath $full -PathType Leaf)) { 'MISSING' }
        elseif ((Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLower() -eq $expected) { 'OK' }
        else { 'FAILED' }
    [pscustomobject]@{ File = $rel; Status = $status }
}

$results | Format-Table -AutoSize
$bad = @($results | Where-Object Status -ne 'OK')
Write-Output ("{0} checked, {1} OK, {2} problems" -f @($results).Count, (@($results).Count - $bad.Count), $bad.Count)
# Always set an explicit exit code so callers can rely on $LASTEXITCODE.
if ($bad.Count) { exit 1 } else { exit 0 }
