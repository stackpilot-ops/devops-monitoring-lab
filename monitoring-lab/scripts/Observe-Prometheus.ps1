[CmdletBinding()]
param(
    [string]$EvidenceDirectory,
    [string]$ProjectDirectory,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'
$metricName = 'prometheus_tsdb_head_samples_appended_total'
$selector = $metricName + '{job="prometheus"}'
$historyExpression = "count_over_time($selector[5m])"
$rateExpression = "sum(rate($selector[5m]))"
$culture = [Globalization.CultureInfo]::InvariantCulture

function Get-SeriesKey($metric) {
    $labels = $metric.PSObject.Properties | Where-Object Name -ne '__name__' |
        Sort-Object Name | ForEach-Object { [ordered]@{ name = $_.Name; value = $_.Value } }
    ConvertTo-Json -InputObject @($labels) -Compress
}

function Get-SampleValue($sample) {
    $number = 0.0
    if ($sample.value.Count -eq 2 -and
        [double]::TryParse([string]$sample.value[1], [Globalization.NumberStyles]::Float, $culture, [ref]$number) -and
        ![double]::IsNaN($number) -and ![double]::IsInfinity($number) -and $number -ge 0) {
        return $number
    }
    return $null
}

function Get-IngestionCheck($raw, $history, $rate, [double]$elapsedSeconds) {
    $historyBySeries = @{}
    foreach ($series in $history) {
        $count = Get-SampleValue $series
        if ($null -ne $count) { $historyBySeries[(Get-SeriesKey $series.metric)] = $count }
    }

    $valid = @($raw | Where-Object {
        $_.metric.__name__ -eq $metricName -and
        $_.metric.job -eq 'prometheus' -and
        $_.metric.instance -eq '127.0.0.1:9090' -and
        $null -ne (Get-SampleValue $_)
    })
    $usable = @($valid | Where-Object { $historyBySeries[(Get-SeriesKey $_.metric)] -ge 2 })

    $value = $null
    if ($rate.Count -eq 1) { $value = Get-SampleValue $rate[0] }
    $reason = if (!$valid.Count -or $valid.Count -ne $raw.Count) {
        'Expected counter or labels missing or invalid'
    } elseif ($usable.Count -ne $valid.Count) {
        'Fewer than two usable samples for one or more current counter series'
    } elseif ($null -eq $value) {
        'Rate missing or invalid despite sufficient counter history'
    } else {
        return [pscustomobject]@{ State = 'pass'; Value = $value; Reason = ''; UsableSeries = $usable.Count }
    }

    $state = if ($elapsedSeconds -ge 600) { 'failed' } else { 'pending' }
    [pscustomobject]@{ State = $state; Value = $null; Reason = $reason; UsableSeries = $usable.Count }
}

if ($SelfTest) {
    if ($historyExpression -ne ('count_over_time(' + $selector + '[5m])') -or
        $rateExpression -ne ('sum(rate(' + $selector + '[5m]))')) { throw 'PromQL string construction test' }
    $labels = [pscustomobject]@{ __name__ = $metricName; job = 'prometheus'; instance = '127.0.0.1:9090'; type = 'float' }
    $raw = @([pscustomobject]@{ metric = $labels; value = @(1, '120') })
    $histLabels = [pscustomobject]@{ instance = '127.0.0.1:9090'; type = 'float'; job = 'prometheus' }
    $history = @([pscustomobject]@{ metric = $histLabels; value = @(1, '1') })
    $rate = @([pscustomobject]@{ metric = [pscustomobject]@{}; value = @(1, '0') })
    if ((Get-IngestionCheck @() @() @() 0).State -ne 'pending') { throw 'Empty startup test' }
    if ((Get-IngestionCheck $raw $history $rate 90).State -ne 'pending') { throw 'Single sample test' }
    $history[0].value[1] = '2'
    if ((Get-IngestionCheck $raw $history @() 119).State -ne 'pending') { throw 'Rate warm-up test' }
    $failed = Get-IngestionCheck $raw $history @() 600
    if ($failed.State -ne 'failed' -or $failed.UsableSeries -ne 1 -or $failed.Reason -notlike 'Rate missing*') { throw 'Mature counter, empty rate test' }
    if ((Get-IngestionCheck $raw $history $rate 120).Value -ne 0) { throw 'Measured zero rate test' }
    $rate[0].value[1] = '11.25'
    if ((Get-IngestionCheck $raw $history $rate 120).Value -ne 11.25) { throw 'Measured positive rate test' }
    $histLabels.type = 'histogram'
    if ((Get-IngestionCheck $raw $history $rate 600).State -ne 'failed') { throw 'Mismatched counter labels test' }
    $histLabels.type = 'float'
    $rate[0].value[1] = 'NaN'
    if ((Get-IngestionCheck $raw $history $rate 600).State -ne 'failed') { throw 'Invalid numeric rate test' }
    'PASS: eight ingestion cases and PromQL construction. No Docker or network access.'
    return
}

if (!$EvidenceDirectory -or !(Test-Path -LiteralPath $EvidenceDirectory -PathType Container)) {
    throw 'Create a new evidence directory and pass its path.'
}
$evidence = (Resolve-Path -LiteralPath $EvidenceDirectory).Path
if (!$ProjectDirectory -and $PSScriptRoot) { $ProjectDirectory = Split-Path -Parent $PSScriptRoot }
if (!$ProjectDirectory -or !(Test-Path -LiteralPath (Join-Path $ProjectDirectory 'compose.yaml') -PathType Leaf)) {
    throw 'Pass the monitoring-lab project directory.'
}
Set-Location -LiteralPath $ProjectDirectory
$baseUrl = 'http://127.0.0.1:9090'
$pin = 'sha256:7e052f3455cf0490094e968eb89987b36b035a1fb967c9c3847b3f2e25da75f3'
if ($env:DOCKER_CONTEXT -or $env:DOCKER_HOST) { throw 'Unexpected Docker environment override.' }

function Invoke-LocalDocker {
    docker --context desktop-linux @args
    if ($LASTEXITCODE -ne 0) { throw "Local Docker command failed (exit $LASTEXITCODE): $args" }
}

function Invoke-PrometheusQuery([string]$expression) {
    $query = [uri]::EscapeDataString($expression)
    Invoke-RestMethod "$baseUrl/api/v1/query?query=$query" -TimeoutSec 4
}

function Write-EvidenceJson([string]$name, $value) {
    $value | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath (Join-Path $evidence $name)
}

function Get-Blocks {
    Invoke-LocalDocker compose -p monitoring-lab exec -T prometheus find /prometheus -maxdepth 2 -name meta.json |
        Where-Object { $_ -cmatch '^/prometheus/[0-9A-HJKMNP-TV-Z]{26}/meta\.json$' }
}

function Write-StorageCheckpoint {
    $lines = @(Invoke-LocalDocker compose -p monitoring-lab exec -T prometheus sh -c 'du -sk /prometheus; df -k /prometheus')
    $bytes = [long](($lines[0] -split '\s+')[0]) * 1KB
    [pscustomobject]@{ Time = Get-Date -Format o; TSDBBytes = $bytes; Filesystem = $lines -join ' | ' } |
        Export-Csv -LiteralPath (Join-Path $evidence 'tsdb.csv') -NoTypeInformation -Append
    if ($bytes -gt 512MB) {
        Write-Warning 'TSDB crossed the 512 MiB inspection threshold. Review disk usage and cardinality.'
    }
}

function Write-RuntimeProof([switch]$ConfigurationOnly) {
    $hostConfig = $details.HostConfig
    $networkNames = @($details.NetworkSettings.Networks.PSObject.Properties.Name)
    $dataMount = @($details.Mounts | Where-Object { $_.Destination -eq '/prometheus' })
    $configMounts = @($details.Mounts | Where-Object {
        $_.Destination -in '/etc/prometheus/prometheus.yml', '/etc/prometheus/rules' -and !$_.RW -and $_.Type -eq 'bind'
    })
    $published = @(Invoke-LocalDocker port $container 9090/tcp)
    if ($published.Count -ne 1 -or $published[0] -ne '127.0.0.1:9090' -or
        $hostConfig.Memory -ne 192MB -or $hostConfig.NanoCpus -ne 500000000 -or
        $hostConfig.Privileged -or $details.Config.User -ne 'nobody' -or $hostConfig.CapDrop -notcontains 'ALL' -or
        $hostConfig.SecurityOpt -notcontains 'no-new-privileges:true' -or $hostConfig.RestartPolicy.Name -ne 'no' -or
        $hostConfig.LogConfig.Type -ne 'json-file' -or $hostConfig.LogConfig.Config.'max-size' -ne '5242880' -or
        $hostConfig.LogConfig.Config.'max-file' -ne '3' -or $networkNames.Count -ne 1 -or
        $networkNames[0] -ne 'monitoring-lab_monitoring' -or $dataMount.Count -ne 1 -or
        !$dataMount[0].RW -or $dataMount[0].Name -ne 'monitoring-lab_prometheus-data' -or
        $configMounts.Count -ne 2 -or $details.Mounts.Count -ne 3) {
        throw 'Prometheus runtime limits, security, ports, network, or mounts differ from the approved Compose model.'
    }
    if ($ConfigurationOnly) { return }

    $ready = (Invoke-WebRequest -UseBasicParsing "$baseUrl/-/ready" -TimeoutSec 4).StatusCode
    $healthy = (Invoke-WebRequest -UseBasicParsing "$baseUrl/-/healthy" -TimeoutSec 4).StatusCode
    $targets = @((Invoke-RestMethod "$baseUrl/api/v1/targets" -TimeoutSec 4).data.activeTargets)
    if ($ready -ne 200 -or $healthy -ne 200 -or $targets.Count -ne 1 -or
        $targets[0].scrapeUrl -ne "$baseUrl/metrics" -or $targets[0].health -ne 'up' -or $targets[0].lastError) {
        throw 'Prometheus readiness, health, or self-scrape did not verify.'
    }
    Write-EvidenceJson 'runtime-proof.json' @{
        Timestamp = Get-Date -Format o; ReadyHTTP = $ready; HealthyHTTP = $healthy; Targets = $targets
        Image = $details.Image; User = $details.Config.User; MemoryBytes = $hostConfig.Memory
        NanoCpus = $hostConfig.NanoCpus; Privileged = $hostConfig.Privileged; CapDrop = $hostConfig.CapDrop
        SecurityOpt = $hostConfig.SecurityOpt; RestartPolicy = $hostConfig.RestartPolicy.Name
        LogConfig = $hostConfig.LogConfig; Network = $networkNames; Port = $published
        Mounts = @($details.Mounts | Select-Object Name,Destination,Type,RW)
        ProcessCPU = Invoke-PrometheusQuery 'rate(process_cpu_seconds_total{job="prometheus"}[5m])'
        ProcessRSS = Invoke-PrometheusQuery 'process_resident_memory_bytes{job="prometheus"}'
    }
}

$endpoint = Invoke-LocalDocker context inspect desktop-linux --format '{{.Endpoints.docker.Host}}'
if ($endpoint -ne 'npipe:////./pipe/dockerDesktopLinuxEngine') { throw 'Unexpected Docker endpoint.' }
$container = Invoke-LocalDocker compose -p monitoring-lab ps -q prometheus
if (!$container) { throw 'The authorized Prometheus project service must be running.' }
$details = Invoke-LocalDocker inspect --format '{{json .}}' $container | ConvertFrom-Json
if ($details.Config.Labels.'com.docker.compose.project' -ne 'monitoring-lab' -or
    $details.Config.Labels.'com.docker.compose.service' -ne 'prometheus' -or $details.Image -ne $pin) {
    throw 'The service identity does not match the authorized Prometheus pilot.'
}
$container = $details.Id
$clock = [Diagnostics.Stopwatch]::StartNew()
$lowSince = $null
$previousFree = $null
$proofSeen = $false
$runtimeProof = $false
$newBlock = $false

try {
    Write-RuntimeProof -ConfigurationOnly
    $initial = @(Get-Blocks)
    Write-EvidenceJson 'initial-blocks.json' @{ Timestamp = Get-Date -Format o; Blocks = $initial }
    Write-StorageCheckpoint

    for ($i = 0; ; $i++) {
        $sleepSeconds = ($i * 30) - $clock.Elapsed.TotalSeconds
        if ($sleepSeconds -gt 0) { Start-Sleep -Milliseconds ([int]($sleepSeconds * 1000)) }
        $elapsed = $clock.Elapsed.TotalSeconds
        $memory = Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory
        $free = [IO.DriveInfo]::new('C:\').AvailableFreeSpace
        $listeners = @(Get-NetTCPConnection -State Listen | Where-Object LocalPort -eq 9090)
        $publicListener = @($listeners | Where-Object { ![ipaddress]::IsLoopback([ipaddress]::Parse($_.LocalAddress)) })
        $lowSince = if ($memory.AvailableMBytes -ge 1536) { $null } elseif ($null -eq $lowSince) { $elapsed } else { $lowSince }

        $vhd = Get-Item -LiteralPath "$env:LOCALAPPDATA\Docker\wsl\disk\docker_data.vhdx" -ErrorAction SilentlyContinue
        $row = [ordered]@{
            Time = Get-Date -Format o; ElapsedSeconds = [math]::Round($elapsed, 1)
            AvailableMiB = $memory.AvailableMBytes; CFreeBytes = $free
            CommitHeadroomBytes = [long]$memory.CommitLimit - [long]$memory.CommittedBytes
            PagesInputPerSec = $memory.PagesInputPersec; PagesOutputPerSec = $memory.PagesOutputPersec
            DockerDataVhdBytes = $vhd.Length; CPUPercent = $null; MemoryUsage = $null
            Restarts = $null; OOMKilled = $null; Up = $null; ScrapedSamples = $null
            ActiveSeries = $null; SamplesPerSecond = $null; Ingestion = 'pending'
        }
        try {
            if ($publicListener.Count -or !$listeners.Count) { throw 'The intended localhost listener was lost or a non-loopback listener appeared.' }
            if ($free -le 11GB -or ($null -ne $previousFree -and (2 * $free - $previousFree) -le 10GB)) { throw 'C: free-space stop condition.' }
            if ($memory.AvailableMBytes -lt 1024 -or ($null -ne $lowSince -and $elapsed - $lowSince -ge 120)) { throw 'Windows available RAM stop condition.' }
            if ($memory.AvailableMBytes -lt 2048 -or $free -le 12GB) { Write-Warning 'Resource pause threshold reached. Keep the pilot scope fixed.' }
            $previousFree = $free
            $state = Invoke-LocalDocker inspect --format '{{json .}}' $container | ConvertFrom-Json
            $row.Restarts = $state.RestartCount
            $row.OOMKilled = $state.State.OOMKilled
            if ($row.OOMKilled -or !$state.State.Running -or $row.Restarts -gt 0) { throw 'Container stopped, restarted, or was OOM-killed.' }

            $active = @(Invoke-LocalDocker ps -q --no-trunc)
            if ($active.Count -ne 1 -or $active[0] -ne $container) { throw 'Docker workload inventory changed during the pilot.' }
            $stats = Invoke-LocalDocker stats --no-stream --format '{{json .}}' $container | ConvertFrom-Json
            $row.CPUPercent = $stats.CPUPerc
            $row.MemoryUsage = $stats.MemUsage

            try {
                $up = @( (Invoke-PrometheusQuery 'up{job="prometheus"}').data.result | Where-Object { $null -ne $_ } )
                if ($up.Count -eq 1) { $row.Up = Get-SampleValue $up[0] }
                $head = @( (Invoke-PrometheusQuery 'prometheus_tsdb_head_series{job="prometheus"}').data.result | Where-Object { $null -ne $_ } )
                if ($head.Count -eq 1) { $row.ActiveSeries = Get-SampleValue $head[0] }
                $scraped = @((Invoke-PrometheusQuery 'scrape_samples_scraped{job="prometheus"}').data.result | Where-Object { $null -ne $_ })
                if ($scraped.Count -eq 1) { $row.ScrapedSamples = Get-SampleValue $scraped[0] }
                $raw = Invoke-PrometheusQuery $selector
                $history = Invoke-PrometheusQuery $historyExpression
                $rate = Invoke-PrometheusQuery $rateExpression
            } catch {
                $queryError = $_.Exception.Message
                Write-EvidenceJson ("api-error-{0:D5}.json" -f $i) @{ Timestamp = Get-Date -Format o; Error = $queryError }
                if ($elapsed -ge 600 -or $proofSeen) { throw }
                continue
            }
            if ($row.Up -eq 0 -or ($null -eq $row.Up -and $elapsed -ge 120)) { throw 'Self-scrape did not establish up=1.' }
            if ($row.ScrapedSamples -gt 2000) { throw 'Self-scrape exceeded the 2,000-sample pilot limit.' }
            $check = Get-IngestionCheck $raw.data.result $history.data.result $rate.data.result $elapsed
            $row.Ingestion = $check.State
            $row.SamplesPerSecond = $check.Value
            if (!$proofSeen -or $i % 10 -eq 0 -or $check.State -ne 'pass') {
                Write-EvidenceJson ("ingestion-{0:D5}.json" -f $i) @{
                    Timestamp = Get-Date -Format o; RawExpression = $selector; HistoryExpression = $historyExpression
                    RateExpression = $rateExpression; Raw = $raw; History = $history; Rate = $rate; Validation = $check
                }
            }
            if ($check.State -eq 'failed') {
                $exposition = (Invoke-WebRequest -UseBasicParsing "$baseUrl/metrics" -TimeoutSec 4).Content
                $names = Invoke-RestMethod "$baseUrl/api/v1/label/__name__/values" -TimeoutSec 4
                Write-EvidenceJson 'ingestion-diagnostics.json' @{
                    Timestamp = Get-Date -Format o
                    AppendedSampleMetricNames = @($names.data | Where-Object { $_ -match 'tsdb.*(append|ingest).*sample|tsdb.*sample.*(append|ingest)' })
                    ExposedCounterLines = @($exposition -split '\r?\n' | Where-Object { $_ -match ('^(?:# (?:HELP|TYPE) )?' + [regex]::Escape($metricName) + '(?:\{|\s)') })
                    Target = (Invoke-RestMethod "$baseUrl/api/v1/targets" -TimeoutSec 4).data.activeTargets
                    Validation = $check
                }
                throw "Ingestion validation failed after the ten-minute warm-up. $($check.Reason)"
            }
            if ($check.State -eq 'pass') {
                $proofSeen = $true
                if (!$runtimeProof) {
                    Write-RuntimeProof
                    $runtimeProof = $true
                }
            }

            if ($i % 10 -eq 0 -and $i -gt 0) {
                Write-StorageCheckpoint
                foreach ($block in @(Get-Blocks | Where-Object { $_ -notin $initial })) {
                    $meta = Invoke-LocalDocker compose -p monitoring-lab exec -T prometheus cat $block | Out-String | ConvertFrom-Json
                    if ($meta.ulid -eq ($block -split '/')[2] -and $meta.stats.numSamples -gt 0) {
                        Write-EvidenceJson ("block-" + $meta.ulid + ".json") @{ Timestamp = Get-Date -Format o; Metadata = $meta }
                        $newBlock = $true
                    }
                }
            }

            if ($elapsed -ge 1800 -and $newBlock -and $proofSeen -and $runtimeProof -and $check.State -eq 'pass' -and $row.Up -eq 1) {
                'Thirty-minute minimum, live ingestion, and a new durable block verified.' |
                    Set-Content -LiteralPath (Join-Path $evidence 'outcome.txt')
                break
            }
        } finally {
            [pscustomobject]$row | Export-Csv -LiteralPath (Join-Path $evidence 'runtime.csv') -NoTypeInformation -Append
        }
    }
} catch {
    $_.Exception.Message | Set-Content -LiteralPath (Join-Path $evidence 'outcome.txt')
    throw
} finally {
    # Release the service on success, validation failure, or an attended interruption.
    Invoke-LocalDocker stop $container
}
