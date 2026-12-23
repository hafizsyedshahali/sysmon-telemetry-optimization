<#
.SYNOPSIS
    Generate a bounded, clearly marked file-creation workload to stress Sysmon Event 11 delivery.

.DESCRIPTION
    Creates N small files in a new, uniquely named run directory under
    -TestRoot. Each file produces one Sysmon FileCreate (Event ID 11) event,
    if the active Sysmon configuration logs that path. Afterwards the script
    can export the record-ID manifest (export-event-manifest.ps1) so delivery
    can be reconciled on the Wazuh manager with reconcile-events.py.

    SAFETY CONTROLS
      * Hard cap of 20,000 files per run ($MaxFiles). Larger runs are refused.
      * Requires -AcknowledgeHighVolume AND ShouldProcess confirmation
        (ConfirmImpact = High). -WhatIf shows what would happen.
      * Writes only inside a new run directory below -TestRoot, and drops a
        .soc-stress-test marker file there. cleanup-test-artifacts.ps1 deletes
        nothing that lacks that marker.
      * Checks free disk space before starting.
      * Changes no Sysmon, Wazuh or system configuration.

    Run this only on lab systems you are authorized to test. A high-volume
    run can delay delivery of other telemetry from the same agent while the
    agent buffer drains (in the original Level 3 run, full delivery took
    about 254 s).

    PROVENANCE: a parameterized refactor of the inline loop used in the
    original lab (Level 1 = 3,000, Level 2 = 10,000, Level 3 = 15,000 files).
    This exact script was written afterwards and was not used for the
    original runs.

.EXAMPLE
    .\stress-test.ps1 -Level 1 -AcknowledgeHighVolume -WhatIf

.EXAMPLE
    .\stress-test.ps1 -FileCount 500 -AcknowledgeHighVolume -ExportManifest -OutputDir C:\SOC-Lab\Sysmon\evidence
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'Level')]
param(
    [Parameter(ParameterSetName = 'Level', Mandatory)][ValidateSet(1, 2, 3)][int]$Level,
    [Parameter(ParameterSetName = 'Count', Mandatory)][ValidateRange(1, 20000)][int]$FileCount,
    [ValidateNotNullOrEmpty()][string]$TestRoot = 'C:\SOC-Lab\StressTest',
    [string]$OutputDir = (Get-Location).Path,
    [switch]$AcknowledgeHighVolume,
    [switch]$ExportManifest,
    [ValidateRange(0, 600)][int]$SettleSeconds = 5
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$MaxFiles = 20000
$LevelCounts = @{ 1 = 3000; 2 = 10000; 3 = 15000 }

if ($PSCmdlet.ParameterSetName -eq 'Level') { $FileCount = $LevelCounts[$Level] }
if ($FileCount -gt $MaxFiles) { throw "Refusing to create $FileCount files; cap is $MaxFiles." }
if (-not $AcknowledgeHighVolume) {
    throw "This generates $FileCount Sysmon events. Re-run with -AcknowledgeHighVolume on an authorized lab system."
}

# Validate root: absolute, not a drive root, not a system directory.
$rootFull = [IO.Path]::GetFullPath($TestRoot).TrimEnd('\')
if ($rootFull -match '^[A-Za-z]:$' -or $rootFull -match '^[A-Za-z]:\\(Windows|Program Files|Program Files \(x86\)|Users|ProgramData)(\\|$)') {
    throw "Unsafe TestRoot: $rootFull"
}
if (-not (Test-Path -LiteralPath $OutputDir -PathType Container)) { throw "OutputDir not found: $OutputDir" }

$sysmon = Get-Service -Name 'Sysmon64', 'Sysmon' -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running'
if (-not $sysmon) { Write-Warning "No running Sysmon service found. Events will not be generated." }

$drive = Get-PSDrive -Name $rootFull.Substring(0, 1)
$neededBytes = [int64]$FileCount * 4096 * 2
if ($drive.Free -lt $neededBytes) { throw "Insufficient free space on $($drive.Name): need ~$neededBytes bytes." }

$runId = 'ST-{0}-{1}' -f $FileCount, (Get-Date -Format 'yyyyMMdd-HHmmss')
$runDir = Join-Path $rootFull $runId

if (-not $PSCmdlet.ShouldProcess($runDir, "Create $FileCount test files")) { return }

New-Item -ItemType Directory -Path $runDir -Force | Out-Null
Set-Content -LiteralPath (Join-Path $runDir '.soc-stress-test') -Value "run_id=$runId`ncreated_utc=$((Get-Date).ToUniversalTime().ToString('o'))" -Encoding ASCII

$startUtc = (Get-Date).ToUniversalTime()
$sw = [Diagnostics.Stopwatch]::StartNew()
$perSecond = @{}
for ($i = 1; $i -le $FileCount; $i++) {
    $name = Join-Path $runDir ('stress_{0:D6}.txt' -f $i)
    [IO.File]::WriteAllText($name, "$runId $i")
    $sec = [int][math]::Floor($sw.Elapsed.TotalSeconds)
    if ($perSecond.ContainsKey($sec)) { $perSecond[$sec]++ } else { $perSecond[$sec] = 1 }
}
$sw.Stop()
$endUtc = (Get-Date).ToUniversalTime()

# Peak over whole seconds only; a partial final second would understate it.
$fullSeconds = @($perSecond.Keys | Where-Object { $_ -lt [math]::Floor($sw.Elapsed.TotalSeconds) })
$peak = if ($fullSeconds.Count) { ($fullSeconds | ForEach-Object { $perSecond[$_] } | Measure-Object -Maximum).Maximum } else { $FileCount }

$meta = [ordered]@{
    run_id              = $runId
    file_count          = $FileCount
    run_directory       = $runDir
    start_utc           = $startUtc.ToString('o')
    end_utc             = $endUtc.ToString('o')
    duration_s          = [math]::Round($sw.Elapsed.TotalSeconds, 3)
    average_files_per_s = [math]::Round($FileCount / [math]::Max($sw.Elapsed.TotalSeconds, 0.001), 1)
    peak_files_per_s    = $peak
    note                = 'File-generation rate measures workload creation, not Wazuh delivery throughput.'
}
$metaPath = Join-Path $OutputDir "$runId-run.json"
$meta | ConvertTo-Json | Set-Content -LiteralPath $metaPath -Encoding UTF8

if ($ExportManifest) {
    Start-Sleep -Seconds $SettleSeconds   # allow Sysmon to flush to the event log
    & (Join-Path $PSScriptRoot 'export-event-manifest.ps1') -PathPrefix ($runDir + '\') -EventId 11 `
        -StartTime $startUtc.ToLocalTime().AddSeconds(-5) -OutputPrefix (Join-Path $OutputDir $runId) | Out-Null
}

[pscustomobject]$meta
