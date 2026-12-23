<#
.SYNOPSIS
    Preview, then remove, artifacts created by stress-test.ps1 and telemetry-validation.ps1.

.DESCRIPTION
    PREVIEW IS THE DEFAULT. Without -Execute the script only reports what it
    would delete. With -Execute it also asks for ShouldProcess confirmation
    (ConfirmImpact = High) unless you pass -Confirm:$false.

    Strict validation. A directory is eligible only if ALL of these hold:
      * it is a direct child of -AllowedRoot (default C:\SOC-Lab\StressTest)
      * its resolved full path stays inside -AllowedRoot (no '..' escapes)
      * it is not a reparse point (symlink or junction), and contains none
      * it contains the .soc-stress-test marker written by stress-test.ps1
    -AllowedRoot itself is never deleted.

    The only registry key it will remove is exactly
    HKCU:\Software\Policies\SOC-Lab (the key telemetry-validation.ps1 uses),
    and only with -IncludeRegistryTestKey.

    PROVENANCE: the original cleanup (31,001 files, 5 directories and one
    registry test key) was done with manual Remove-Item commands after
    preview listings. This script codifies that procedure afterwards.

.EXAMPLE
    .\cleanup-test-artifacts.ps1                          # preview everything under the default root

.EXAMPLE
    .\cleanup-test-artifacts.ps1 -Execute -IncludeRegistryTestKey -LogPath .\cleanup-log.json
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [ValidateNotNullOrEmpty()][string]$AllowedRoot = 'C:\SOC-Lab\StressTest',
    [string[]]$RunDirectory,
    [switch]$IncludeRegistryTestKey,
    [switch]$Execute,
    [string]$LogPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Marker = '.soc-stress-test'
$RegistryTestKey = 'HKCU:\Software\Policies\SOC-Lab'

$root = [IO.Path]::GetFullPath($AllowedRoot).TrimEnd('\')
if ($root -match '^[A-Za-z]:$' -or $root -match '^[A-Za-z]:\\(Windows|Program Files|Program Files \(x86\)|Users|ProgramData)(\\|$)') {
    throw "Refusing unsafe AllowedRoot: $root"
}
if (-not (Test-Path -LiteralPath $root -PathType Container)) {
    Write-Output "AllowedRoot does not exist; nothing to clean: $root"
    $candidates = @()
} elseif ($RunDirectory) {
    $candidates = @($RunDirectory | ForEach-Object { Get-Item -LiteralPath $_ -Force })
} else {
    $candidates = @(Get-ChildItem -LiteralPath $root -Directory -Force)
}

$plan = New-Object System.Collections.Generic.List[object]
foreach ($dir in $candidates) {
    $full = [IO.Path]::GetFullPath($dir.FullName).TrimEnd('\')
    $reason = $null
    if ((Split-Path -Parent $full) -ne $root) { $reason = 'not a direct child of AllowedRoot' }
    elseif ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { $reason = 'is a reparse point' }
    elseif (-not (Test-Path -LiteralPath (Join-Path $full $Marker) -PathType Leaf)) { $reason = "missing $Marker marker" }
    else {
        $items = @(Get-ChildItem -LiteralPath $full -Recurse -Force)
        if ($items | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }) { $reason = 'contains a reparse point' }
    }
    $fileCount = if ($reason) { $null } else { @($items | Where-Object { -not $_.PSIsContainer }).Count }
    $plan.Add([pscustomobject]@{ Path = $full; Eligible = (-not $reason); Reason = $reason; Files = $fileCount })
}

$regExists = $IncludeRegistryTestKey -and (Test-Path -LiteralPath $RegistryTestKey)
$eligible = @($plan | Where-Object Eligible)
Write-Output ("Mode: {0}" -f $(if ($Execute) { 'EXECUTE' } else { 'PREVIEW (no changes)' }))
$plan | Format-Table -AutoSize | Out-String | Write-Output
Write-Output ("Eligible directories: {0}; files: {1}; registry test key present: {2}" -f `
    $eligible.Count, (($eligible | Measure-Object Files -Sum).Sum), $regExists)

$removed = New-Object System.Collections.Generic.List[string]
if ($Execute) {
    foreach ($p in $eligible) {
        if ($PSCmdlet.ShouldProcess($p.Path, "Remove directory with $($p.Files) files")) {
            Remove-Item -LiteralPath $p.Path -Recurse -Force
            $removed.Add($p.Path)
        }
    }
    if ($regExists -and $PSCmdlet.ShouldProcess($RegistryTestKey, 'Remove registry test key')) {
        Remove-Item -LiteralPath $RegistryTestKey -Recurse -Force
        $removed.Add($RegistryTestKey)
    }
}

if ($LogPath) {
    [ordered]@{
        generated_utc = (Get-Date).ToUniversalTime().ToString('o')
        mode          = $(if ($Execute) { 'execute' } else { 'preview' })
        allowed_root  = $root
        plan          = $plan
        removed       = $removed
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $LogPath -Encoding UTF8
}
