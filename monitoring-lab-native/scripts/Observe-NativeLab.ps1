[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Preflight','Prometheus','WebhookAdmission','AlertmanagerAdmission','PrometheusAdmission','GrafanaAdmission','Combined')][string]$Mode,
    [ValidatePattern('^\d{8}-\d{6}-[a-f0-9]{8}$')][string]$RunId,
    [Net.CookieContainer]$GrafanaSession,
    [Security.SecureString]$GrafanaCredential,
    [switch]$Alerting
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/NativeLab.Common.ps1"
. "$PSScriptRoot/NativeLab.Health.ps1"
Assert-LabStandardUser
if (!$RunId -and $Mode -eq 'Preflight') { $RunId = New-LabRun }
if (!$RunId) { throw 'Supply the current project run ID.' }
$evidence = Get-LabPath "runtime/$RunId/evidence"
Assert-LabPrivateAcl $evidence
$key = $Mode + '-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
$csv = Join-Path $evidence "$key.csv"
$proof = Join-Path $evidence "$key.json"
$expected = @{}
$states = @()
$alertingStages = @('WebhookAdmission','AlertmanagerAdmission','PrometheusAdmission')
if ($Mode -in $alertingStages) { $Alerting = $true }
$hasPrometheus = $Mode -in 'Prometheus','GrafanaAdmission','Combined'
if ($hasPrometheus) {
    $states += Get-LabState $RunId prometheus
    $expected[9090] = [int]$states[0].Pid
    if ($states[0].Alerting) { $Alerting = $true }
}
if ($Mode -eq 'Combined') {
    if (!$GrafanaSession) { throw 'Supply an authenticated local Grafana session for end-to-end observation.' }
    $states += Get-LabState $RunId grafana
    $expected[3000] = [int]$states[1].Pid
}
if ($Alerting -and $Mode -notin 'Preflight','WebhookAdmission') {
    $webhook = Get-LabState $RunId webhook
    $states += $webhook
    $expected[19094] = [int]$webhook.Pid
    if ($Mode -ne 'AlertmanagerAdmission') {
        $alertmanager = Get-LabState $RunId alertmanager
        $states += $alertmanager
        $expected[9093] = [int]$alertmanager.Pid
    }
}
$safetyAdmission = $Mode -in (@('Preflight','GrafanaAdmission') + $alertingStages)
$minimumSeconds = if ($safetyAdmission) { 300 } else { 1800 }
$reservation = if ($safetyAdmission) { Get-LabRemainingReservation -Alerting:$Alerting } else { 0 }
$rows = [Collections.Generic.List[object]]::new()
$errors = [Collections.Generic.List[string]]::new()
$started = Get-Date
$timer = [Diagnostics.Stopwatch]::StartNew()
$sessionStarted = 0
$firstElapsed = $null
$lastElapsed = $null
$lastContinuousElapsed = $null
$lowSince = $null
$blocksBefore = @()
if ($Mode -eq 'Prometheus') { $blocksBefore = @($states[0].InitialBlocks) }
$block = $null
$previous = @{}
$healthySeconds = $null
$windowStart = $null
$complete = $false
try {
    do {
        $sample = Get-LabHostSample
        $elapsed = $timer.Elapsed.TotalSeconds
        if ($null -eq $firstElapsed) { $firstElapsed = $elapsed }
        $gap = if ($null -ne $lastElapsed) { $elapsed - $lastElapsed }
        $wallGap = if ($rows.Count) { ([DateTimeOffset]::Parse($sample.Time) - [DateTimeOffset]::Parse($rows[$rows.Count - 1].Time)).TotalSeconds }
        $lastElapsed = $elapsed
        $sample | Add-Member -NotePropertyMembers @{
            RunId = $RunId; Mode = $Mode; ElapsedSeconds = [Math]::Round($elapsed, 3)
            GapSeconds = $gap; WallGapSeconds = $wallGap
            RelevantProcesses = ((Get-LabRelevantProcesses | ForEach-Object { "$($_.ProcessName):$($_.Id)" }) -join ' ')
            Listeners = ((Get-LabListeners | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort):$($_.OwningProcess)" }) -join ' ')
            PrometheusWorkingSet = $null; PrometheusPrivate = $null; PrometheusCpuCores = $null
            GrafanaWorkingSet = $null; GrafanaPrivate = $null; GrafanaCpuCores = $null
            TsdbBytes = $null; GrafanaDataBytes = $null; LogBytes = $null
            Scrape = $null; Ingestion = $null; GrafanaHealth = $null; GrafanaSessionRenewed = $false
        }
        if ($Alerting) {
            $sample | Add-Member -NotePropertyMembers @{
                AlertmanagerWorkingSet=$null; AlertmanagerPrivate=$null; AlertmanagerCpuCores=$null
                WebhookWorkingSet=$null; WebhookPrivate=$null; WebhookCpuCores=$null
                AlertmanagerDataBytes=$null; WebhookDataBytes=$null
                AlertmanagerHealth=$null; WebhookHealth=$null; WebhookRetained=$null; WebhookDuplicates=$null
            }
        }
        $interrupted = $null -ne $gap -and ($gap -gt 60 -or $wallGap -gt 60 -or $wallGap -le 0)
        if ($interrupted -or (Test-LabPowerEvent $started)) {
            $errors.Add('Interrupted observation. Start a fresh continuous window.')
        }
        try {
            Assert-LabPorts $expected
            if ($Mode -eq 'Preflight' -and @(Get-LabRelevantProcesses | Where-Object ProcessName -in 'prometheus','promtool','grafana','grafana-server','alertmanager').Count) {
                throw 'A competing monitoring process is present.'
            }
            if ($safetyAdmission) { Assert-LabResource $sample 3072 -Acquisition -Remaining $reservation }
            if ($Alerting) { Assert-LabNoCluster ([int]$expected[9093]) }
        } catch { $errors.Add($_.Exception.Message) }

        if ($states.Count) {
            if ($sample.AvailableMiB -lt 1536) {
                if ($null -eq $lowSince) { $lowSince = $elapsed }
            } else { $lowSince = $null }
            if ($sample.AvailableMiB -lt 1024 -or ($null -ne $lowSince -and $elapsed - $lowSince -ge 120) -or
                $sample.CFreeBytes -le 11GB -or $sample.ProjectFreeBytes -le 11GB) {
                $errors.Add('Host rollback threshold reached.')
            }
            try {
                foreach ($state in $states) {
                    $p = Get-LabProcess $state
                    $name = $state.Service
                    $sample.($name + 'WorkingSet') = $p.WorkingSet64
                    $sample.($name + 'Private') = $p.PrivateMemorySize64
                    if ($previous.ContainsKey($name)) {
                        $sample.($name + 'CpuCores') = ($p.CPU - $previous[$name]) / $gap
                    }
                    $previous[$name] = $p.CPU
                }
                $sample.TsdbBytes = Get-LabTreeBytes 'data/prometheus'
                $sample.GrafanaDataBytes = Get-LabTreeBytes 'data/grafana'
                $sample.LogBytes = Get-LabTreeBytes "logs/$RunId"
                if ($safetyAdmission -and $sample.TsdbBytes -gt 512MB) { throw 'TSDB expansion pause threshold reached.' }
                if ($hasPrometheus) {
                    $live = Get-LabPrometheusProof
                    $sample.Scrape = $live.Status
                    $sample.Ingestion = $live.Ingestion
                    $live | ConvertTo-Json -Depth 14 | Set-Content -LiteralPath (Join-Path $evidence "$key-$($rows.Count).json") -Encoding UTF8
                    if ($live.Status -eq 'Pending') {
                        if ($Mode -ne 'Prometheus' -or $null -ne $healthySeconds -or $elapsed -gt 600) { throw 'Prometheus failed the scrape or rate checkpoint.' }
                    } elseif ($null -eq $healthySeconds) { $healthySeconds = $elapsed }
                }
                if ($Alerting) {
                    $alertHealth = Get-LabAlertingHealth -WebhookOnly:(!$expected.ContainsKey(9093))
                    $webhookHealth = if ($expected.ContainsKey(9093)) { $alertHealth.Webhook } else { $alertHealth }
                    $sample.WebhookHealth = 'Pass'
                    $sample.WebhookRetained = $webhookHealth.retained
                    $sample.WebhookDuplicates = $webhookHealth.duplicates
                    $sample.WebhookDataBytes = Get-LabTreeBytes 'data/webhook'
                    if ($expected.ContainsKey(9093)) {
                        $sample.AlertmanagerHealth = $alertHealth.Alertmanager
                        $sample.AlertmanagerDataBytes = Get-LabTreeBytes 'data/alertmanager'
                        if ($hasPrometheus) {
                            $alertHealth | Add-Member -NotePropertyName PrometheusDelivery -NotePropertyValue (Get-LabPrometheusAlertingProof)
                        }
                        $alertHealth | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $evidence "$key-alerting-$($rows.Count).json") -Encoding UTF8
                    }
                }
                if ($Mode -eq 'Prometheus') {
                    $block = Get-LabBlocks | Where-Object { $_.Id -notin $blocksBefore.Id } | Select-Object -First 1
                }
                if ($Mode -eq 'Combined') {
                    # Renew the observer's session ahead of Grafana's ten-minute rotation interval.
                    if ($GrafanaCredential -and ($elapsed - $sessionStarted) -ge 480) {
                        $GrafanaSession = Connect-LabGrafana $GrafanaCredential
                        $sessionStarted = $timer.Elapsed.TotalSeconds
                        $sample.GrafanaSessionRenewed = $true
                    }
                    $dashboard = @(Get-LabGrafanaProof $GrafanaSession)
                    ConvertTo-Json -InputObject $dashboard -Depth 8 |
                        Set-Content -LiteralPath (Join-Path $evidence "$key-dashboard-$($rows.Count).json") -Encoding UTF8
                    $sample.GrafanaHealth = 'Pass'
                }
            } catch { $errors.Add($_.Exception.Message) }
        }
        if (!$errors.Count) { $lastContinuousElapsed = $elapsed }
        $rows.Add($sample)
        $sample | Export-Csv -LiteralPath $csv -NoTypeInformation -Append
        $sample
        if ($errors.Count -and $Mode -ne 'Preflight') { break }
        $windowStart = if ($Mode -eq 'Prometheus') { $healthySeconds } else { $firstElapsed }
        $complete = $null -ne $windowStart -and $elapsed - $windowStart -ge $minimumSeconds -and
            ($Mode -ne 'Prometheus' -or $null -ne $block)
        if (!$complete) {
            $wait = [Math]::Max(0, 30 - ($timer.Elapsed.TotalSeconds - $elapsed))
            Start-Sleep -Milliseconds ([int]($wait * 1000))
        }
    } while (!$complete)
} finally {
    $continuousSeconds = if ($null -ne $windowStart -and $null -ne $lastContinuousElapsed) {
        [Math]::Max(0, $lastContinuousElapsed - $windowStart)
    }
    $result = [pscustomobject]@{
        RunId = $RunId; Mode = $Mode; Passed = $complete -and !$errors.Count; Samples = $rows.Count
        ContinuousSeconds = $continuousSeconds
        Started = $started.ToUniversalTime().ToString('o')
        Finished = [datetime]::UtcNow.ToString('o')
        Processes = $states; DurableBlock = $block; Errors = @($errors.ToArray())
        ReservationBytes = $reservation; Alerting = [bool]$Alerting
    }
    try {
        $result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $proof -Encoding UTF8
    } finally {
        if ($states.Count -and (!$result.Passed -or $Mode -eq 'Combined')) {
            Invoke-LabEntry Stop-NativeLab @{RunId=$RunId}
        }
    }
}
$result
if (!$result.Passed) { throw "$Mode did not pass. See $proof" }
