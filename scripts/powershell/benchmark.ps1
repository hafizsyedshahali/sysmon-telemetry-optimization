<#
.SYNOPSIS
    Measure local Sysmon event volume over an observation window: total, average/peak EPS, event-ID mix.

.DESCRIPTION
    Read-only. It reads the Sysmon Operational log for a window and writes:
      <OutputPrefix>-events.csv    TimeCreated (UTC ISO 8601), Id, RecordId, Image
      <OutputPrefix>-summary.json  totals, EPS, registry share (IDs 12/13/14)

    Two modes:
      * -DurationSeconds N : record the start time, wait N seconds, then read
                             the window that just elapsed (live observation).
      * -StartTime/-EndTime: analyse a historical window already in the log.

    Interpretation caveat: these are local observational benchmarks. Event
    volume depends on whatever else the endpoint is doing, so windows taken at
    different times are not controlled experiments. Do not credit a change in
    EPS between windows to one configuration change alone.

    The CSV feeds scripts/python/telemetry-profiler.py.

    PROVENANCE: refactored afterwards from the Get-WinEvent / Group-Object
    commands used for the original, post-buffer and final benchmarks.

.EXAMPLE
    .\benchmark.ps1 -DurationSeconds 600 -OutputPrefix .\final-benchmark

.EXAMPLE
    .\benchmark.ps1 -StartTime '2026-12-23 14:00' -EndTime '2026-12-23 14:10' -OutputPrefix .\historical
#>
[CmdletBinding(DefaultParameterSetName = 'Live')]
param(
    [Parameter(ParameterSetName = 'Live', Mandatory)][ValidateRange(10, 7200)][int]$DurationSeconds,
    [Parameter(ParameterSetName = 'Window', Mandatory)][datetime]$StartTime,
    [Parameter(ParameterSetName = 'Window', Mandatory)][datetime]$EndTime,
    [string]$LogName = 'Microsoft-Windows-Sysmon/Operational',
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$OutputPrefix
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$RegistryIds = 12, 13, 14

$outDir = Split-Path -Parent ([IO.Path]::GetFullPath($OutputPrefix))
if (-not (Test-Path -LiteralPath $outDir -PathType Container)) { throw "Output directory does not exist: $outDir" }

if ($PSCmdlet.ParameterSetName -eq 'Live') {
    $StartTime = Get-Date
    Write-Output "Observing $LogName for $DurationSeconds s starting $StartTime ..."
    Start-Sleep -Seconds $DurationSeconds
    $EndTime = Get-Date
} elseif ($EndTime -le $StartTime) {
    throw "EndTime must be later than StartTime."
}
$windowSeconds = ($EndTime - $StartTime).TotalSeconds

try {
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = $LogName; StartTime = $StartTime; EndTime = $EndTime } -ErrorAction Stop)
} catch {
    if ($_.Exception.Message -match 'No events were found') { $events = @() } else { throw }
}

$rows = foreach ($e in $events) {
    $image = $null
    try { $image = (([xml]$e.ToXml()).Event.EventData.Data | Where-Object Name -eq 'Image' | Select-Object -First 1).'#text' }
    catch { Write-Verbose "Could not parse event XML for record $($e.RecordId): $($_.Exception.Message)" }
    [pscustomobject]@{
        TimeCreated = $e.TimeCreated.ToUniversalTime().ToString('o')
        Id          = $e.Id
        RecordId    = $e.RecordId
        Image       = $image
    }
}
$rows = @($rows)
$rows | Sort-Object RecordId | Export-Csv -LiteralPath "$OutputPrefix-events.csv" -NoTypeInformation -Encoding UTF8

$perSecond = $events | Group-Object { $_.TimeCreated.ToString('yyyyMMddHHmmss') }
$byId = $events | Group-Object Id | Sort-Object Count -Descending
$registry = @($events | Where-Object { $RegistryIds -contains $_.Id }).Count
$total = $events.Count

$summary = [ordered]@{
    generated_utc   = (Get-Date).ToUniversalTime().ToString('o')
    window_start    = $StartTime.ToUniversalTime().ToString('o')
    window_end      = $EndTime.ToUniversalTime().ToString('o')
    duration_s      = [math]::Round($windowSeconds, 2)
    total_events    = $total
    average_eps     = [math]::Round($total / [math]::Max($windowSeconds, 1), 2)
    peak_eps        = if ($total) { ($perSecond | Measure-Object Count -Maximum).Maximum } else { 0 }
    registry_events = $registry
    registry_pct    = if ($total) { [math]::Round(100 * $registry / $total, 2) } else { 0 }
    events_by_id    = [ordered]@{}
    caveat          = 'Observational window; background workload is not controlled.'
}
foreach ($g in $byId) { $summary.events_by_id["$($g.Name)"] = $g.Count }
$summary | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath "$OutputPrefix-summary.json" -Encoding UTF8
[pscustomobject]$summary
