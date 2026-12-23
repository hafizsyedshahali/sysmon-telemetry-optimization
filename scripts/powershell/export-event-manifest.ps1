<#
.SYNOPSIS
    Export the sorted Sysmon event record IDs for a test workload and fingerprint them with SHA256.

.DESCRIPTION
    Reads the local Sysmon Operational log (read-only) and selects events of the
    given ID(s) whose TargetFilename (or another EventData field) starts with
    -PathPrefix inside an optional time window. It writes:

      <OutputPrefix>-record-ids.txt   sorted numeric record IDs, LF-separated,
                                      UTF-8 without BOM, no trailing newline
      <OutputPrefix>-manifest.csv     RecordId, EventId, TimeCreated, field value
      <OutputPrefix>-summary.json     counts and the SHA256 of the .txt payload

    The SHA256 covers the record-ID list only, not the event payloads. The
    same convention is used by scripts/python/reconcile-events.py, so
    endpoint and server digests can be compared directly.

    PROVENANCE: refactored afterwards from the inline Get-WinEvent pipelines
    used in the original lab. It was not used to produce the original evidence.

.PARAMETER PathPrefix
    Only events whose -Field value starts with this prefix (case-insensitive).

.PARAMETER EventId
    Sysmon event ID(s). Default 11 (FileCreate).

.EXAMPLE
    .\export-event-manifest.ps1 -PathPrefix 'C:\SOC-Lab\StressTest\L1-' -StartTime (Get-Date).AddHours(-1) -OutputPrefix .\level1
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$PathPrefix,
    [int[]]$EventId = @(11),
    [string]$Field = 'TargetFilename',
    [datetime]$StartTime,
    [datetime]$EndTime,
    [string]$LogName = 'Microsoft-Windows-Sysmon/Operational',
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$OutputPrefix
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($PSBoundParameters.ContainsKey('StartTime') -and $PSBoundParameters.ContainsKey('EndTime') -and $EndTime -le $StartTime) {
    throw "EndTime must be later than StartTime."
}
$outDir = Split-Path -Parent ([IO.Path]::GetFullPath($OutputPrefix))
if (-not (Test-Path -LiteralPath $outDir -PathType Container)) { throw "Output directory does not exist: $outDir" }

$filter = @{ LogName = $LogName; Id = $EventId }
if ($PSBoundParameters.ContainsKey('StartTime')) { $filter.StartTime = $StartTime }
if ($PSBoundParameters.ContainsKey('EndTime'))   { $filter.EndTime   = $EndTime }

Write-Verbose "Querying $LogName for event ID(s) $($EventId -join ',')"
try {
    $events = @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop)
} catch [System.Exception] {
    if ($_.Exception.Message -match 'No events were found') { $events = @() } else { throw }
}

$rows = New-Object System.Collections.Generic.List[object]
foreach ($e in $events) {
    $xml = [xml]$e.ToXml()
    $value = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq $Field } | Select-Object -First 1).'#text'
    if ($value -and $value.StartsWith($PathPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        $rows.Add([pscustomobject]@{
            RecordId    = [int64]$e.RecordId
            EventId     = $e.Id
            TimeCreated = $e.TimeCreated.ToUniversalTime().ToString('o')
            $Field      = $value
        })
    }
}

$sorted = @($rows | Sort-Object RecordId)
$uniqueIds = @($sorted | Select-Object -ExpandProperty RecordId -Unique)
$payload = ($uniqueIds | ForEach-Object { $_.ToString() }) -join "`n"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

$idsPath = "$OutputPrefix-record-ids.txt"
[IO.File]::WriteAllText([IO.Path]::GetFullPath($idsPath), $payload, $utf8NoBom)
$sorted | Export-Csv -LiteralPath "$OutputPrefix-manifest.csv" -NoTypeInformation -Encoding UTF8

$sha = [Security.Cryptography.SHA256]::Create()
try {
    $digest = -join ($sha.ComputeHash($utf8NoBom.GetBytes($payload)) | ForEach-Object { $_.ToString('x2') })
} finally { $sha.Dispose() }

$summary = [ordered]@{
    generated_utc        = (Get-Date).ToUniversalTime().ToString('o')
    log_name             = $LogName
    event_ids            = $EventId
    field                = $Field
    path_prefix          = $PathPrefix
    events_matched       = $sorted.Count
    unique_record_ids    = $uniqueIds.Count
    duplicate_record_ids = $sorted.Count - $uniqueIds.Count
    min_record_id        = if ($uniqueIds.Count) { $uniqueIds[0] } else { $null }
    max_record_id        = if ($uniqueIds.Count) { $uniqueIds[-1] } else { $null }
    sha256_convention    = 'sorted numeric record IDs, LF-separated, UTF-8 no BOM, no trailing newline'
    record_id_sha256     = $digest
}
$summary | ConvertTo-Json | Set-Content -LiteralPath "$OutputPrefix-summary.json" -Encoding UTF8
[pscustomobject]$summary
