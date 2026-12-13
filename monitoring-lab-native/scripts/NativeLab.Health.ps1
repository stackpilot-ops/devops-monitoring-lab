function Connect-LabGrafana {
    param([Security.SecureString]$secret)
    $session = [Net.CookieContainer]::new()
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
    try {
        $payload = @{user='admin';password=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)} | ConvertTo-Json -Compress
        $request = [Net.HttpWebRequest]::Create('http://127.0.0.1:3000/login')
        $request.Proxy = $null
        $request.AllowAutoRedirect = $false
        $request.CookieContainer = $session
        $request.Method = 'POST'
        $request.ContentType = 'application/json'
        $request.Timeout = 5000
        $bytes = $Utf8.GetBytes($payload)
        $request.ContentLength = $bytes.Length
        $stream = $request.GetRequestStream()
        try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
        $response = $request.GetResponse()
        try { if ([int]$response.StatusCode -ne 200) { throw 'Grafana login failed.' } } finally { $response.Dispose() }
    } finally {
        if ($bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
        $payload = $null
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
    }
    $session
}

function Invoke-LabHttp {
    param([ValidateSet(3000,9090,9093,19094)][int]$Port, [string]$Path, $Session, [string]$Body, [string]$Authorization)
    if (!$Path.StartsWith('/') -or $Path.StartsWith('//')) { throw 'Expected a local application path.' }
    $request = [Net.HttpWebRequest]::Create("http://127.0.0.1:$Port$Path")
    $request.Proxy = $null
    $request.AllowAutoRedirect = $false
    $request.Timeout = 5000
    $request.ReadWriteTimeout = 5000
    if ($Authorization) { $request.Headers['Authorization'] = $Authorization }
    if ($Session) { $request.CookieContainer = $Session }
    if ($Body) {
        $payload = $Utf8.GetBytes($Body)
        $request.Method = 'POST'
        $request.ContentType = 'application/json'
        $request.ContentLength = $payload.Length
        $writer = $request.GetRequestStream()
        try { $writer.Write($payload, 0, $payload.Length) } finally { $writer.Dispose() }
    }
    $response = $request.GetResponse()
    try {
        if ([int]$response.StatusCode -ne 200) { throw 'Unexpected status from localhost API.' }
        $reader = [IO.StreamReader]::new($response.GetResponseStream(), $Utf8)
        try { $bodyText = $reader.ReadToEnd() } finally { $reader.Dispose() }
        if ($response.ContentType -match 'json') { $bodyText | ConvertFrom-Json }
        else { $bodyText }
    } finally { $response.Dispose() }
}

function Get-LabQuery {
    param([string]$Expression, [long]$At)
    $path = '/api/v1/query?query=' + [uri]::EscapeDataString($Expression)
    if ($At) { $path += "&time=$At" }
    $response = Invoke-LabHttp 9090 $path
    if ($response.status -ne 'success' -or $response.data.resultType -ne 'vector') { throw 'PromQL query did not return a successful vector.' }
    $response.data.result
}

function Read-LabAlertingSecret {
    param([ValidateSet('password','bcrypt','bearer')][string]$Kind)
    $files = @{
        password = 'alertmanager-prometheus-password.txt'
        bcrypt = 'alertmanager-prometheus.htpasswd'
        bearer = 'webhook-bearer.txt'
    }
    $patterns = @{
        password = '^[A-Za-z0-9_-]{32,64}$'
        bcrypt = '^prometheus:\$2[aby]\$12\$[./A-Za-z0-9]{53}$'
        bearer = '^[A-Za-z0-9_-]{32,128}$'
    }
    $path = Get-LabPath "secrets/$($files[$Kind])"
    Assert-LabPrivateAcl (Get-LabPath 'secrets')
    Assert-LabPrivateAcl $path
    if ((Get-Item -LiteralPath $path).Length -gt 256) { throw 'Alerting credential file exceeds its bound.' }
    $value = [IO.File]::ReadAllText($path, [Text.UTF8Encoding]::new($false,$true)) -replace '\r?\n\z',''
    if ($value -cnotmatch $patterns[$Kind]) { throw "Invalid format for the $Kind credential file." }
    $value
}

function Get-LabAlertingAuthorization {
    param([ValidateSet('alertmanager','webhook')][string]$Service)
    if ($Service -eq 'webhook') { return 'Bearer ' + (Read-LabAlertingSecret bearer) }
    $bytes = $Utf8.GetBytes('prometheus:' + (Read-LabAlertingSecret password))
    try { 'Basic ' + [Convert]::ToBase64String($bytes) }
    finally { [Array]::Clear($bytes, 0, $bytes.Length) }
}

function Get-LabAlertingHealth {
    param([switch]$WebhookOnly)
    $webhook = Invoke-LabHttp 19094 '/healthz' -Authorization (Get-LabAlertingAuthorization webhook)
    if ($webhook.status -ne 'ok') { throw 'Webhook health check failed.' }
    if ($WebhookOnly) { return $webhook }
    $auth = Get-LabAlertingAuthorization alertmanager
    $null = Invoke-LabHttp 9093 '/-/ready' -Authorization $auth
    $status = Invoke-LabHttp 9093 '/api/v2/status' -Authorization $auth
    if ($status.versionInfo.version -ne '0.35.1') { throw 'Unexpected Alertmanager version.' }
    $metrics = Invoke-LabHttp 9093 '/metrics' -Authorization $auth
    $delivery = @($metrics -split '\r?\n' | Where-Object {
        $_ -match '^alertmanager_notifications_(total|failed_total)(\{|\s)'
    })
    [pscustomobject]@{Alertmanager='Ready'; Webhook=$webhook; DeliveryCounters=$delivery}
}

function Get-LabPrometheusAlertingProof {
    $destinations = (Invoke-LabHttp 9090 '/api/v1/alertmanagers').data
    $active = @($destinations.activeAlertmanagers)
    if ($active.Count -ne 1 -or $active[0].url -cne 'http://127.0.0.1:9093/api/v2/alerts' -or
        @($destinations.droppedAlertmanagers | Where-Object { $_ }).Count) {
        throw 'Prometheus is missing the expected local API v2 destination.'
    }
    $counters = [ordered]@{}
    foreach ($metric in 'prometheus_notifications_queue_length','prometheus_notifications_errors_total','prometheus_notifications_sent_total') {
        $counters[$metric] = @((Get-LabQuery $metric) | ForEach-Object { Convert-LabFinite $_.value[1] })
    }
    [pscustomobject]@{Destination=$active[0].url; Counters=$counters}
}

function Assert-LabAlertingUnauthorized {
    foreach ($check in @(@{Port=9093; Path='/api/v2/alerts'},@{Port=19094; Path='/healthz'})) {
        try {
            $null = Invoke-LabHttp @check
            throw 'Unexpected unauthenticated alerting access.'
        } catch {
            $httpError = $_.Exception
            while ($httpError -and $httpError -isnot [Net.WebException]) { $httpError = $httpError.InnerException }
            if (!$httpError -or !$httpError.Response -or [int]$httpError.Response.StatusCode -ne 401) { throw }
            $httpError.Response.Dispose()
        }
    }
}

function Write-LabAlertingTemplate {
    param([string]$Source, [string]$Target, [hashtable]$Values)
    $content = [IO.File]::ReadAllText((Get-LabPath $Source))
    foreach ($entry in $Values.GetEnumerator()) {
        if ($entry.Value -match "['\r\n]") { throw 'Unsupported alerting configuration path.' }
        $content = $content.Replace(('@@' + $entry.Key + '@@'), $entry.Value.Replace('\','/'))
    }
    if ($content.Contains('@@')) { throw 'Unresolved alerting configuration marker.' }
    [IO.File]::WriteAllText($Target, $content, $Utf8)
}

function New-LabAlertingProfile {
    param([string]$RunId, [switch]$Offline, [switch]$Synthetic)
    $relative = if ($Offline) { "runtime/$RunId/evidence/alerting-offline" } else { "runtime/$RunId/config/alerting" }
    $directory = New-LabPrivateDirectory $relative
    $rules = New-LabPrivateDirectory "$relative/rules"
    $password = Get-LabPath 'secrets/alertmanager-prometheus-password.txt'
    $bearer = Get-LabPath 'secrets/webhook-bearer.txt'
    if ($Offline) {
        $password = Join-Path $directory 'fixture-password.txt'
        $bearer = Join-Path $directory 'fixture-bearer.txt'
        [IO.File]::WriteAllText($password, ('x' * 40), $Utf8)
        [IO.File]::WriteAllText($bearer, ('y' * 40), $Utf8)
    } else {
        $preparedPassword = Read-LabAlertingSecret password
        $preparedBearer = Read-LabAlertingSecret bearer
        if ($preparedPassword -ceq $preparedBearer) { throw 'Alertmanager and webhook require distinct credentials.' }
        $preparedPassword = $null
        $preparedBearer = $null
        $bcrypt = (Read-LabAlertingSecret bcrypt).Substring('prometheus:'.Length)
        try {
            [IO.File]::WriteAllText((Join-Path $directory 'web.yml'), "basic_auth_users:`n  prometheus: '$bcrypt'`n", $Utf8)
        } finally { $bcrypt = $null }
    }
    $prometheus = Join-Path $directory 'prometheus.yml'
    $alertmanager = Join-Path $directory 'alertmanager.yml'
    [IO.File]::Copy((Get-LabPath 'config/prometheus/rules/alerting/prometheus-self.yml'),
        (Join-Path $rules 'prometheus-self.yml'), $true)
    if ($Synthetic) {
        $expiry = [DateTimeOffset]::UtcNow.AddMinutes(12).ToUnixTimeSeconds().ToString([Globalization.CultureInfo]::InvariantCulture)
        Write-LabAlertingTemplate 'config/prometheus/synthetic-alerts.yml.template' (Join-Path $rules 'synthetic-alerts.yml') @{EXPIRY=$expiry}
    } elseif (Test-Path -LiteralPath (Join-Path $rules 'synthetic-alerts.yml')) {
        throw 'Use a fresh run ID for a profile without synthetic rules.'
    }
    Write-LabAlertingTemplate 'config/prometheus/alerting.yml.template' $prometheus @{RULES=$rules;PASSWORD_FILE=$password}
    Write-LabAlertingTemplate 'config/alertmanager/alertmanager.yml.template' $alertmanager @{WEBHOOK_SECRET_FILE=$bearer}
    [pscustomobject]@{Prometheus=$prometheus; Alertmanager=$alertmanager; Web=(Join-Path $directory 'web.yml')}
}

function Convert-LabFinite {
    param($Value)
    $number = 0.0
    if (![double]::TryParse([string]$Value, [Globalization.NumberStyles]::Float,
            [Globalization.CultureInfo]::InvariantCulture, [ref]$number) -or
        [double]::IsInfinity($number) -or [double]::IsNaN($number) -or $number -lt 0) {
        throw 'Prometheus metric is not a finite nonnegative number.'
    }
    $number
}

function Get-LabBlocks {
    $path = Get-LabPath 'data/prometheus'
    if (!(Test-Path -LiteralPath $path -PathType Container)) { return }
    foreach ($directory in Get-ChildItem -LiteralPath $path -Directory -Force | Where-Object Name -cmatch '^[0-9A-HJKMNP-TV-Z]{26}$') {
        $relative = "data/prometheus/$($directory.Name)"
        $meta = Get-LabPath "$relative/meta.json"
        $index = Get-LabPath "$relative/index"
        $chunks = Get-LabPath "$relative/chunks"
        if (!(Test-Path -LiteralPath $meta -PathType Leaf) -or
            !(Test-Path -LiteralPath $index -PathType Leaf) -or
            !(Test-Path -LiteralPath $chunks -PathType Container) -or
            !(Get-ChildItem -LiteralPath $chunks -File | Where-Object Length -gt 0 | Select-Object -First 1)) { continue }
        $record = Get-Content -LiteralPath $meta -Raw | ConvertFrom-Json
        if ($record.ulid -eq $directory.Name -and $record.maxTime -gt $record.minTime -and $record.stats.numSamples -gt 0) {
            [pscustomobject]@{
                Id=$record.ulid; Samples=$record.stats.numSamples; MinTime=$record.minTime; MaxTime=$record.maxTime
                MetadataSha256=(Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash
            }
        }
    }
}

function Get-LabTargetLabel([string]$Label) {
    if ($Label -cmatch '^[A-Za-z0-9._:\[\]-]{1,80}$') { return $Label }
    if ($Label) { return '[redacted]' }
}

function Get-LabTargetUrl([string]$Value) {
    $uri = $null
    if (![uri]::TryCreate($Value, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -notin 'http','https') {
        return '[redacted]'
    }
    $path = if ($uri.AbsolutePath -ceq '/metrics') { '/metrics' } else { '/[redacted]' }
    '{0}://{1}:{2}{3}' -f $uri.Scheme,$uri.Host,$uri.Port,$path
}

function Get-LabTargetEvidence($Target) {
    $health = if ($Target.health -cin 'up','down','unknown') { [string]$Target.health } else { 'unknown' }
    $errorClass = switch -Regex ([string]$Target.lastError) {
        '^$' { 'None'; break }
        'deadline exceeded|timed out|timeout' { 'Timeout'; break }
        'connection refused|actively refused' { 'ConnectionRefused'; break }
        'server returned HTTP status [1-5][0-9]{2}' { 'HttpError'; break }
        default { 'ScrapeError' }
    }
    $lastScrape = [DateTimeOffset]::MinValue
    $stamp = [string]$Target.lastScrape -replace '(\.\d{7})\d+(?=Z|[+-]\d{2}:\d{2}$)','$1'
    $null = [DateTimeOffset]::TryParse($stamp, [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::None, [ref]$lastScrape)
    [pscustomobject]@{
        Job=(Get-LabTargetLabel $Target.labels.job); Instance=(Get-LabTargetLabel $Target.labels.instance)
        Address=(Get-LabTargetLabel $Target.discoveredLabels.__address__)
        ScrapePool=(Get-LabTargetLabel $Target.scrapePool); ScrapeUrl=(Get-LabTargetUrl $Target.scrapeUrl)
        Health=$health; LastErrorClass=$errorClass
        LastScrape=$(if ($lastScrape -gt [DateTimeOffset]::MinValue) { $lastScrape.ToUniversalTime().ToString('o') })
        ScrapeInterval=(Get-LabTargetLabel $Target.scrapeInterval); ScrapeTimeout=(Get-LabTargetLabel $Target.scrapeTimeout)
    }
}

function Get-LabPrometheusProof {
    param([hashtable]$Startup, [hashtable]$Diagnostic)
    try { $null = Invoke-LabHttp 9090 '/-/ready' }
    catch {
        $cause = $_.Exception
        while ($cause -and $cause -isnot [Net.WebException]) { $cause = $cause.InnerException }
        if ($Startup -and !$Startup.ReadyAt -and $cause -and $cause.Response -and [int]$cause.Response.StatusCode -eq 503) {
            $cause.Response.Dispose()
            $Diagnostic.Status = 'HttpNotReady'
            return [pscustomobject]@{Status='Pending'}
        }
        throw
    }
    if ($Startup -and !$Startup.ReadyAt) { $Startup.ReadyAt = (Get-Date).ToUniversalTime() }
    $null = Invoke-LabHttp 9090 '/-/healthy'
    $inventory = (Invoke-LabHttp 9090 '/api/v1/targets').data
    if (!$inventory -or $null -eq $inventory.activeTargets) { throw 'Prometheus target inventory response was incomplete.' }
    $targets = @($inventory.activeTargets)
    $dropped = @($inventory.droppedTargets | Where-Object { $null -ne $_ })
    $expectedInstance = '127.0.0.1:9090'
    $expectedUrl = "http://$expectedInstance/metrics"
    $targetEvidence = @(foreach ($target in $targets) { Get-LabTargetEvidence $target })
    if ($Diagnostic) {
        $Diagnostic.ActiveCount = $targets.Count
        $Diagnostic.DroppedCount = $dropped.Count
        $Diagnostic.Active = $targetEvidence
        $Diagnostic.Dropped = @(foreach ($target in ($dropped | Select-Object -First 10)) { Get-LabTargetEvidence $target })
        $Diagnostic.Status = 'InventoryObserved'
    }
    if ($Startup -and !$Startup.DiscoveredAt -and !$targets.Count -and !$dropped.Count) {
        $Diagnostic.Status = 'DiscoveryPending'
        return [pscustomobject]@{Status='Pending'; Targets=$targetEvidence}
    }
    if ($targets.Count -ne 1 -or $dropped.Count -or $targets[0].scrapeUrl -cne $expectedUrl -or
        $targets[0].labels.job -cne 'prometheus' -or $targets[0].labels.instance -cne $expectedInstance -or
        $targets[0].scrapePool -cne 'prometheus' -or $targets[0].discoveredLabels.__address__ -cne $expectedInstance) {
        throw 'Unexpected Prometheus target inventory or identity.'
    }
    if ($Startup) {
        if (!$Startup.DiscoveredAt) { $Startup.DiscoveredAt = (Get-Date).ToUniversalTime() }
        $lastScrape = $targetEvidence[0].LastScrape
        if (!$lastScrape -or [DateTimeOffset]::Parse($lastScrape).UtcDateTime -lt $Startup.ProcessStarted) {
            if ($Startup.FirstScrapeAt -or $targets[0].health -ne 'unknown' -or $targets[0].lastError) {
                throw 'Expected a fresh scrape from the verified Prometheus process.'
            }
            $Diagnostic.Status = 'FirstScrapePending'
            return [pscustomobject]@{Status='Pending'; Targets=$targetEvidence}
        }
        if (!$Startup.FirstScrapeAt) { $Startup.FirstScrapeAt = [DateTimeOffset]::Parse($lastScrape).UtcDateTime }
        if ($targets[0].health -ne 'up' -or $targets[0].lastError) { throw 'Prometheus self-scrape failed during startup.' }
    }
    $up = @(Get-LabQuery 'up{job="prometheus"}')
    $counter = 'prometheus_tsdb_head_samples_appended_total{job="prometheus"}'
    $raw = @(Get-LabQuery $counter)
    $history = @(Get-LabQuery "count_over_time($counter[5m])")
    $rate = @(Get-LabQuery "sum(rate($counter[5m]))")
    $cpu = @(Get-LabQuery 'rate(process_cpu_seconds_total{job="prometheus"}[5m])')
    $rss = @(Get-LabQuery 'process_resident_memory_bytes{job="prometheus"}')
    $completeHistory = $raw.Count -gt 0
    foreach ($r in $raw) {
        $null = Convert-LabFinite $r.value[1]
        $matches = @($history | Where-Object {
            $_.metric.job -eq $r.metric.job -and $_.metric.instance -eq $r.metric.instance -and $_.metric.type -eq $r.metric.type
        })
        if ($matches.Count -ne 1 -or (Convert-LabFinite $matches[0].value[1]) -lt 2) { $completeHistory = $false }
    }
    $healthy = $targets[0].health -eq 'up' -and !$targets[0].lastError -and $up.Count -eq 1 -and
        $up[0].metric.instance -ceq $expectedInstance -and $up[0].value[1] -eq '1'
    $state = 'Pending'
    $ingestion = $null
    if ($healthy -and $completeHistory -and $rate.Count -eq 1 -and $cpu.Count -eq 1 -and $rss.Count -eq 1) {
        $ingestion = Convert-LabFinite $rate[0].value[1]
        $null = Convert-LabFinite $cpu[0].value[1]
        if ((Convert-LabFinite $rss[0].value[1]) -le 0) { throw 'Invalid process resident memory.' }
        if ($ingestion -gt 0) { $state = 'Pass' }
    }
    if ($Diagnostic) { $Diagnostic.Status = if ($state -eq 'Pass') { 'Pass' } else { 'IngestionPending' } }
    [pscustomobject]@{Status=$state;Targets=$targetEvidence;Up=$up;Raw=$raw;History=$history;Rate=$rate;Ingestion=$ingestion;Cpu=$cpu;Rss=$rss}
}

function Wait-LabPrometheusStartup {
    param([string]$RunId, $State, [string[]]$Services, [string]$EvidencePath)
    $started = [DateTime]::new([long]$State.StartTicks, [DateTimeKind]::Utc)
    $startup = @{ProcessStarted=$started; ReadyAt=$null; DiscoveredAt=$null; FirstScrapeAt=$null}
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $observedAt = Get-Date
    $budget = 240 - ($observedAt.ToUniversalTime() - $started).TotalSeconds
    $passed = $false
    try {
        while ($true) {
            $sampleTime = (Get-Date).ToUniversalTime()
            $sample = [ordered]@{
                SampleTime=$sampleTime.ToString('o'); ProcessStarted=$started.ToString('o')
                Expected=@{Job='prometheus';Instance='127.0.0.1:9090';ScrapePool='prometheus';ScrapeUrl='http://127.0.0.1:9090/metrics'}
                Status='Checking'; Error=$null
            }
            $diagnostic = @{}
            try {
                if ($clock.Elapsed.TotalSeconds -ge $budget -or ($sampleTime - $started).TotalSeconds -ge 240) {
                    $diagnostic.Status = 'StartupTimeout'
                    throw 'Prometheus did not reach discovery, first scrape, and positive ingestion within 240 seconds of process start.'
                }
                if (Test-LabPowerEvent $started.ToLocalTime()) { throw 'Power transition interrupted Prometheus startup validation.' }
                $expected = Get-LabOwnedPorts $RunId $Services
                if ($expected[9090] -ne [int]$State.Pid) { throw 'Prometheus identity changed during startup validation.' }
                Assert-LabPorts $expected
                if ($State.Alerting) { Assert-LabNoCluster $expected[9093] }
                $proof = Get-LabPrometheusProof -Startup $startup -Diagnostic $diagnostic
                if ($clock.Elapsed.TotalSeconds -ge $budget -or ((Get-Date).ToUniversalTime() - $started).TotalSeconds -ge 240) {
                    $diagnostic.Status = 'StartupTimeout'
                    throw 'Prometheus startup validation exceeded its 240-second deadline.'
                }
            } catch {
                $sample.Error = $_.Exception.GetType().Name
                throw
            } finally {
                foreach ($entry in $diagnostic.GetEnumerator()) { $sample[$entry.Key] = $entry.Value }
                $sample.HttpReadyAt = $startup.ReadyAt
                $sample.FirstTargetObservedAt = $startup.DiscoveredAt
                $sample.FirstScrapeAt = $startup.FirstScrapeAt
                $line = [pscustomobject]$sample | ConvertTo-Json -Depth 7 -Compress
                [IO.File]::AppendAllText($EvidencePath, ($line + [Environment]::NewLine), $Utf8)
            }
            if ($proof.Status -eq 'Pass') { $passed = $true; return $proof }
            Start-Sleep -Seconds 2
        }
    } finally {
        if (!$passed) { Invoke-LabEntry Stop-NativeLab @{RunId=$RunId} | Out-Null }
    }
}

function Assert-LabPrometheusSettings {
    $flags = (Invoke-LabHttp 9090 '/api/v1/status/flags').data
    foreach ($setting in @{
        'web.listen-address'='127.0.0.1:9090'; 'web.enable-admin-api'='false'; 'web.enable-lifecycle'='false'
        'query.max-concurrency'='5'; 'query.max-samples'='2000000'; 'query.timeout'='15s'
    }.GetEnumerator()) {
        if ($flags.($setting.Key) -ne $setting.Value) { throw "Unexpected Prometheus flag $($setting.Key)." }
    }
    $config = (Invoke-LabHttp 9090 '/api/v1/status/config').data.yaml
    foreach ($pattern in 'scrape_interval:\s+1m|scrape_interval:\s+60s','evaluation_interval:\s+1m|evaluation_interval:\s+60s',
        'scrape_timeout:\s+5s','sample_limit:\s+2000','time:\s+1d|time:\s+24h','size:\s+(256MiB|256MB|268435456)') {
        if ($config -notmatch $pattern) { throw 'Prometheus effective configuration did not match the reviewed template.' }
    }
}

function Get-LabGrafanaProof {
    param([Parameter(Mandatory)]$Session)
    $health = Invoke-LabHttp 3000 '/api/health'
    if ($health.database -ne 'ok') { throw 'Grafana SQLite health check failed.' }
    $user = Invoke-LabHttp 3000 '/api/user' $Session
    if (!$user.isGrafanaAdmin) { throw 'Expected an authenticated Grafana administrator session.' }
    try {
        $null = Invoke-LabHttp 3000 '/api/dashboards/uid/prometheus-self-monitoring'
        throw 'Unauthenticated dashboard access was allowed.'
    } catch {
        $httpError = $_.Exception
        while ($httpError -and $httpError -isnot [Net.WebException]) { $httpError = $httpError.InnerException }
        if (!$httpError -or !$httpError.Response -or [int]$httpError.Response.StatusCode -notin 401,403) { throw }
        $httpError.Response.Dispose()
    }
    $datasource = Invoke-LabHttp 3000 '/api/datasources/uid/prometheus-self' $Session
    $dsHealth = Invoke-LabHttp 3000 '/api/datasources/uid/prometheus-self/health' $Session
    if ($datasource.url -ne 'http://127.0.0.1:9090' -or $dsHealth.status -ne 'OK') { throw 'Grafana datasource health failed.' }
    $dashboard = (Invoke-LabHttp 3000 '/api/dashboards/uid/prometheus-self-monitoring' $Session).dashboard
    $source = Get-Content -LiteralPath (Join-Path (Split-Path -Parent $NativeRoot) 'monitoring-lab/grafana/dashboards/prometheus-self-monitoring.json') -Raw | ConvertFrom-Json
    if ($dashboard.uid -ne $source.uid -or $dashboard.panels.Count -ne 7) { throw 'Unexpected provisioned dashboard.' }
    $at = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - 3
    $queries = @(foreach ($panel in $source.panels) {
        $actual = @($dashboard.panels | Where-Object id -eq $panel.id)
        if ($actual.Count -ne 1 -or $actual[0].targets.Count -ne 1 -or
            $actual[0].targets[0].expr -ne $panel.targets[0].expr -or
            $actual[0].targets[0].datasource.uid -ne 'prometheus-self') { throw 'Panel provisioning mismatch.' }
        @{
            refId='P' + $panel.id; expr=$panel.targets[0].expr; instant=$true; range=$false
            datasource=@{uid='prometheus-self';type='prometheus'}; intervalMs=60000; maxDataPoints=100
        }
    })
    $body = @{from=[string](($at - 300) * 1000); to=[string]($at * 1000); queries=$queries} | ConvertTo-Json -Depth 7 -Compress
    $proxy = Invoke-LabHttp 3000 '/api/ds/query' $Session $body
    foreach ($query in $queries) {
        $answer = $proxy.results.($query.refId)
        $direct = @(Get-LabQuery $query.expr $at)
        if (!$answer -or $answer.error -or ($null -ne $answer.status -and $answer.status -ne 200) -or $direct.Count -ne 1) {
            throw "Grafana query failed for panel $($query.refId)."
        }
        $values = @(foreach ($frame in $answer.frames) {
            for ($n=0; $n -lt $frame.schema.fields.Count; $n++) {
                if ($frame.schema.fields[$n].type -eq 'number') { $frame.data.values[$n] }
            }
        })
        if ($values.Count -ne 1) { throw 'Expected one instant numeric value from Grafana.' }
        $expected = Convert-LabFinite $direct[0].value[1]
        $actual = Convert-LabFinite $values[0]
        if ([Math]::Abs($actual - $expected) -gt [Math]::Max(1e-8, [Math]::Abs($expected) * 1e-6)) {
            throw "Grafana value differs from direct Prometheus for panel $($query.refId)."
        }
        [pscustomobject]@{Panel=$query.refId;Query=$query.expr;At=$at;Grafana=$actual;Prometheus=$expected}
    }
}

function Assert-LabGrafanaSettings {
    param([Parameter(Mandatory)]$Session)
    $current = Invoke-LabHttp 3000 '/api/admin/settings' $Session
    foreach ($section in @{
        'auth.anonymous'=@{enabled='false'}
        users=@{allow_sign_up='false'}
        analytics=@{reporting_enabled='false';check_for_updates='false';check_for_plugin_updates='false'}
        plugins=@{preinstall_disabled='true'}
        server=@{http_addr='127.0.0.1';http_port='3000'}
        database=@{type='sqlite3'}
    }.GetEnumerator()) {
        foreach ($pair in $section.Value.GetEnumerator()) {
            if ($current.($section.Key).($pair.Key) -ne $pair.Value) {
                throw "Unexpected Grafana setting $($section.Key).$($pair.Key)."
            }
        }
    }
}
