<#
.SYNOPSIS
    Generate one benign, uniquely marked event per security-telemetry category and export the record IDs.

.DESCRIPTION
    Produces controlled, harmless activity for each category below. It then
    finds the resulting local event records by a unique run marker and writes
    an expected-records CSV for server-side reconciliation (reconcile-events.py
    or a per-category check against the Wazuh archive).

      Sysmon  1  Process creation      cmd.exe /c echo <marker>
      Sysmon  3  Network connection    HTTP(S) request to -NetworkTestUri
      Sysmon 11  File creation         file in a marked test directory
      Sysmon 12  Registry key create   HKCU:\Software\Policies\SOC-Lab\<marker>
      Sysmon 13  Registry value set    value under that key
      Sysmon 17  Named pipe created    \\.\pipe\soclab-<marker>
      Sysmon 18  Named pipe connected  client connection to that pipe
      Sysmon 22  DNS query             Resolve-DnsName -DnsTestName
      PS   4104  Script block logged   script block containing the marker

    Whether an event appears depends on the active Sysmon configuration and on
    PowerShell Script Block Logging being enabled. A category with no record
    is reported as NOT_FOUND locally. That shows a coverage gap in the
    configuration, not a delivery failure.

    Raw telemetry delivery is NOT detection coverage. This script confirms that
    events are produced and can be reconciled. It does not test whether any
    Wazuh rule alerts on them.

    Test files and the registry test key are removed at the end unless
    -SkipCleanup is given. Requires ShouldProcess confirmation.

    PROVENANCE: the original validation produced the same nine categories
    (10 records, because Event 11 was captured for both a directory and a file)
    with interactive commands. This script was written afterwards to make that
    procedure repeatable.

.EXAMPLE
    .\telemetry-validation.ps1 -OutputDir C:\SOC-Lab\Sysmon\evidence -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$OutputDir,
    [ValidateNotNullOrEmpty()][string]$TestRoot = 'C:\SOC-Lab\StressTest',
    [uri]$NetworkTestUri = 'https://example.com/',
    [string]$DnsTestName = 'example.com',
    [ValidateRange(1, 120)][int]$SettleSeconds = 10,
    [switch]$SkipCleanup
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $OutputDir -PathType Container)) { throw "OutputDir not found: $OutputDir" }

$marker  = 'SOCVAL' + (Get-Date -Format 'yyyyMMddHHmmss')
$runDir  = Join-Path ([IO.Path]::GetFullPath($TestRoot)) "TV-$marker"
# Under \Policies\ so the lab Sysmon config's RegistryEvent include rule logs it.
$regBase = 'HKCU:\Software\Policies\SOC-Lab'
$regKey  = Join-Path $regBase $marker
$pipe    = "soclab-$marker"

if (-not $PSCmdlet.ShouldProcess("endpoint (marker $marker)", 'Generate one benign event per telemetry category')) { return }

$start = (Get-Date).AddSeconds(-2)
$actions = [ordered]@{}

function Invoke-Step([string]$Name, [scriptblock]$Body) {
    try { & $Body; $actions[$Name] = 'ok' } catch { $actions[$Name] = "error: $($_.Exception.Message)" }
}

Invoke-Step 'file'     { New-Item -ItemType Directory -Path $runDir -Force | Out-Null
                         Set-Content -LiteralPath (Join-Path $runDir '.soc-stress-test') -Value "run_id=$marker" -Encoding ASCII
                         Set-Content -LiteralPath (Join-Path $runDir "$marker.txt") -Value $marker }
Invoke-Step 'process'  { & cmd.exe /c "echo $marker" | Out-Null }
Invoke-Step 'registry' { New-Item -Path $regKey -Force | Out-Null
                         New-ItemProperty -Path $regKey -Name 'Marker' -Value $marker -PropertyType String -Force | Out-Null }
Invoke-Step 'dns'      { Resolve-DnsName -Name $DnsTestName -DnsOnly -ErrorAction Stop | Out-Null }
Invoke-Step 'network'  { Invoke-WebRequest -Uri $NetworkTestUri -UseBasicParsing -TimeoutSec 15 | Out-Null }
Invoke-Step 'pipe'     {
    $server = New-Object System.IO.Pipes.NamedPipeServerStream($pipe, [System.IO.Pipes.PipeDirection]::InOut, 1,
        [System.IO.Pipes.PipeTransmissionMode]::Byte, [System.IO.Pipes.PipeOptions]::Asynchronous)
    $client = New-Object System.IO.Pipes.NamedPipeClientStream('.', $pipe, [System.IO.Pipes.PipeDirection]::InOut)
    try {
        $wait = $server.BeginWaitForConnection($null, $null)
        $client.Connect(5000)
        $server.EndWaitForConnection($wait)
    } finally { $client.Dispose(); $server.Dispose() }
}
Invoke-Step 'scriptblock' { & ([scriptblock]::Create("Write-Verbose 'telemetry-validation $marker'")) }

Start-Sleep -Seconds $SettleSeconds

$checks = @(
    @{ Category = 'Process creation';            Log = 'Microsoft-Windows-Sysmon/Operational';     Id = 1;    Match = $marker }
    @{ Category = 'Network connection';          Log = 'Microsoft-Windows-Sysmon/Operational';     Id = 3;    Match = $NetworkTestUri.Host }
    @{ Category = 'File creation';               Log = 'Microsoft-Windows-Sysmon/Operational';     Id = 11;   Match = $marker }
    @{ Category = 'Registry key creation';       Log = 'Microsoft-Windows-Sysmon/Operational';     Id = 12;   Match = $marker }
    @{ Category = 'Registry value modification'; Log = 'Microsoft-Windows-Sysmon/Operational';     Id = 13;   Match = $marker }
    @{ Category = 'Named pipe creation';         Log = 'Microsoft-Windows-Sysmon/Operational';     Id = 17;   Match = $pipe }
    @{ Category = 'Named pipe connection';       Log = 'Microsoft-Windows-Sysmon/Operational';     Id = 18;   Match = $pipe }
    @{ Category = 'DNS query';                   Log = 'Microsoft-Windows-Sysmon/Operational';     Id = 22;   Match = $DnsTestName }
    @{ Category = 'PowerShell script block';     Log = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; Match = $marker }
)

$rows = foreach ($c in $checks) {
    $found = @()
    try {
        $found = @(Get-WinEvent -FilterHashtable @{ LogName = $c.Log; Id = $c.Id; StartTime = $start } -ErrorAction Stop |
            Where-Object { $_.ToXml() -match [regex]::Escape($c.Match) })
    } catch { if ($_.Exception.Message -notmatch 'No events were found') { throw } }
    if ($found.Count -eq 0) {
        [pscustomobject]@{ Category = $c.Category; Channel = $c.Log; EventId = $c.Id; RecordId = $null; Status = 'NOT_FOUND' }
    } else {
        foreach ($f in $found) {
            [pscustomobject]@{ Category = $c.Category; Channel = $c.Log; EventId = $c.Id; RecordId = $f.RecordId; Status = 'FOUND' }
        }
    }
}
$rows = @($rows)

$csv = Join-Path $OutputDir "$marker-expected-records.csv"
$rows | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
[ordered]@{
    marker              = $marker
    generated_utc       = (Get-Date).ToUniversalTime().ToString('o')
    actions             = $actions
    categories_expected = $checks.Count
    categories_found    = @($rows | Where-Object Status -eq 'FOUND' | Select-Object -ExpandProperty Category -Unique).Count
    records_found       = @($rows | Where-Object Status -eq 'FOUND').Count
    expected_records    = (Split-Path -Leaf $csv)
} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $OutputDir "$marker-summary.json") -Encoding UTF8

if (-not $SkipCleanup) {
    if (Test-Path -LiteralPath $regKey) { Remove-Item -LiteralPath $regKey -Recurse -Force }
    if ((Test-Path -LiteralPath $regBase) -and -not (Get-ChildItem -LiteralPath $regBase)) { Remove-Item -LiteralPath $regBase -Force }
    if (Test-Path -LiteralPath (Join-Path $runDir '.soc-stress-test')) { Remove-Item -LiteralPath $runDir -Recurse -Force }
}

$rows | Format-Table -AutoSize
