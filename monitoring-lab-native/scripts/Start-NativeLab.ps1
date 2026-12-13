[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Prometheus','Grafana','Alertmanager','Webhook')][string]$Service,
    [Parameter(Mandatory)][ValidatePattern('^\d{8}-\d{6}-[a-f0-9]{8}$')][string]$RunId,
    [ValidateSet('Baseline','Alerting')][string]$Profile='Baseline',
    [switch]$Synthetic
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/NativeLab.Common.ps1"
. "$PSScriptRoot/NativeLab.Packages.ps1"
. "$PSScriptRoot/NativeLab.Health.ps1"
Assert-LabStandardUser

$name = $Service.ToLowerInvariant()
$alerting = $Profile -eq 'Alerting' -or $name -in 'alertmanager','webhook'
if ($Synthetic -and (!$alerting -or $name -ne 'prometheus')) { throw 'Synthetic rules require the Prometheus alerting profile.' }
$stateDir = Get-LabPath "runtime/$RunId/process-state"
Assert-LabPrivateAcl $stateDir
if (Test-Path -LiteralPath (Join-Path $stateDir "$name.json")) { throw 'Use a fresh run ID for a new process.' }
$null = New-LabPrivateDirectory data
$null = New-LabPrivateDirectory "data/$name"
$null = New-LabPrivateDirectory logs
$null = New-LabPrivateDirectory "logs/$RunId"
$logDir = New-LabPrivateDirectory "logs/$RunId/$name"
$package = if ($name -eq 'webhook') {
    $node = (Get-Command node.exe -CommandType Application).Source
    [pscustomobject]@{Executable=$node; Home=$NativeRoot; Pin=$null}
} else { Get-LabPackage $name }
$expected = @{}
$prom = $null
$initialBlocks = @()
$versionPattern = if ($package.Pin) { '\b' + [regex]::Escape($package.Pin.version) + '\b' }
$dependencies = @()
$receiverScript = $null
$scriptHash = $null
if ($alerting) {
    Assert-LabNoCluster
    Assert-LabAlertingOffline $RunId
}

if ($name -eq 'prometheus') {
    $null = Get-LabCheckpoint $RunId Preflight
    Assert-LabResource (Get-LabHostSample) 2560 -Remaining (Get-LabRemainingReservation -Alerting:$alerting)
    if (@(Get-LabRelevantProcesses | Where-Object ProcessName -in 'prometheus','promtool','grafana','grafana-server').Count) {
        throw 'Competing monitoring process present.'
    }
    if ($alerting) {
        $dependencies = @('webhook','alertmanager')
        Assert-LabAlertingAdmission $RunId PrometheusAdmission $dependencies
        $expected = Get-LabOwnedPorts $RunId $dependencies
    }
    Assert-LabPorts $expected
    $tool = Get-LabPath "bin/$($package.Pin.directory)/promtool.exe"
    $config = if ($alerting) { Get-LabPath "runtime/$RunId/config/alerting/prometheus.yml" } else { Get-LabPath 'config/prometheus/prometheus.yml' }
    if ($Synthetic) {
        $expiry = [DateTimeOffset]::UtcNow.AddMinutes(12).ToUnixTimeSeconds().ToString([Globalization.CultureInfo]::InvariantCulture)
        Write-LabAlertingTemplate 'config/prometheus/synthetic-alerts.yml.template' (Get-LabPath "runtime/$RunId/config/alerting/rules/synthetic-alerts.yml") @{EXPIRY=$expiry}
    }
    $data = Get-LabPath 'data/prometheus'
    foreach ($exe in $package.Executable, $tool) {
        $version = Invoke-LabBinaryCheck $exe @('--version')
        if ($version -notmatch $versionPattern) { throw 'Prometheus or Promtool version mismatch.' }
        $version.Trim()
    }
    Invoke-LabBinaryCheck $tool @('check','config',$config)
    $initialBlocks = @(Get-LabBlocks)
    $arguments = @(
        "--config.file=$config", "--storage.tsdb.path=$data", '--web.listen-address=127.0.0.1:9090',
        '--query.max-concurrency=5', '--query.max-samples=2000000', '--query.timeout=15s'
    )
    $minimum = 2560
} elseif ($name -eq 'grafana') {
    $prom = Assert-LabPrometheusCheckpoint $RunId -Admission
    if ([bool]$prom.Alerting -ne $alerting) { throw 'Grafana must use the live Prometheus profile.' }
    if ($alerting) {
        $dependencies = @('webhook','alertmanager','prometheus')
        Assert-LabAlertingAdmission $RunId GrafanaAdmission $dependencies
        $expected = Get-LabOwnedPorts $RunId $dependencies
    }
    $expected[9090] = [int]$prom.Pid
    Assert-LabPorts $expected
    Assert-LabResource (Get-LabHostSample) 3072 -Remaining (Get-LabRemainingReservation -Alerting:$alerting)
    if (@(Get-LabRelevantProcesses | Where-Object ProcessName -in 'grafana','grafana-server').Count) { throw 'Competing Grafana process present.' }
    $pluginTree = Get-LabPath "bin/$($package.Pin.directory)/data/plugins-bundled"
    $null = Get-LabTreeBytes "bin/$($package.Pin.directory)/data/plugins-bundled"
    if (!(Test-Path -LiteralPath $pluginTree -PathType Container)) { throw 'No bundled-plugin directory in the approved archive.' }
    $metadata = @(foreach ($manifest in Get-ChildItem -LiteralPath $pluginTree -Recurse -File -Filter 'plugin.json') {
        $plugin = Get-Content -LiteralPath $manifest.FullName -Raw | ConvertFrom-Json
        if ($plugin.id -eq 'prometheus') { $plugin }
    })
    if ($metadata.Count -ne 1 -or $metadata[0].info.version -cnotmatch '^\d+\.\d+\.\d+$' -or
        [version]$metadata[0].info.version -lt [version]'13.2.6') {
        throw 'Bundled Prometheus datasource version is missing, ambiguous or below the vendor security fix.'
    }
    $version = Invoke-LabBinaryCheck $package.Executable @('--version')
    if ($version -notmatch $versionPattern) { throw 'Grafana version mismatch.' }
    $version.Trim()
    $secretDir = Get-LabPath 'secrets'
    Assert-LabPrivateAcl $secretDir
    $adminFile = Get-LabPath 'secrets/grafana-admin-password.txt'
    $keyFile = Get-LabPath 'secrets/grafana-secret-key.txt'
    foreach ($file in $adminFile, $keyFile) { Assert-LabPrivateAcl $file }
    $password = [IO.File]::ReadAllText($adminFile, [Text.UTF8Encoding]::new($false,$true)).Trim()
    $secretKey = [IO.File]::ReadAllText($keyFile, [Text.UTF8Encoding]::new($false,$true)).Trim()
    try {
        if ($password.Length -lt 20 -or $secretKey.Length -lt 32 -or $password -ceq $secretKey -or
            $password -match '[\r\n]' -or $secretKey -match '[\r\n]') { throw 'Credential files did not meet the local format requirements.' }
    } finally { $password = $null; $secretKey = $null }
    $null = New-LabPrivateDirectory 'data/grafana/plugins'
    foreach ($sub in 'provisioning','provisioning/datasources','provisioning/dashboards') {
        $null = New-LabPrivateDirectory "runtime/$RunId/config/$sub"
    }
    $dashboardDir = Get-LabPath "runtime/$RunId/dashboards"
    $sourceDashboard = Join-Path (Split-Path -Parent $NativeRoot) 'monitoring-lab/grafana/dashboards/prometheus-self-monitoring.json'
    [IO.File]::Copy($sourceDashboard, (Join-Path $dashboardDir 'prometheus-self-monitoring.json'), $false)
    $provision = Get-LabPath "runtime/$RunId/config/provisioning"
    [IO.File]::Copy((Get-LabPath 'config/grafana/provisioning/datasources/prometheus.yml'),
        (Join-Path $provision 'datasources/prometheus.yml'), $false)
    $templates = @(
        @{Source='config/grafana/custom.ini.template';Target="runtime/$RunId/config/custom.ini";Values=@{
            DATA=(Get-LabPath 'data/grafana'); LOGS=$logDir; PLUGINS=(Get-LabPath 'data/grafana/plugins')
            PROVISIONING=$provision; BUNDLED_PLUGINS=$pluginTree; ADMIN_FILE=$adminFile; KEY_FILE=$keyFile}}
        @{Source='config/grafana/provisioning/dashboards/self-monitoring.yml.template'
            Target="runtime/$RunId/config/provisioning/dashboards/self-monitoring.yml"
            Values=@{DASHBOARDS=$dashboardDir}}
    )
    foreach ($template in $templates) {
        $text = [IO.File]::ReadAllText((Get-LabPath $template.Source))
        foreach ($entry in $template.Values.GetEnumerator()) {
            if ($entry.Value -match '[\r\n''{}#;]') { throw 'Unsupported character in native configuration path.' }
            $text = $text.Replace(('@@' + $entry.Key + '@@'), $entry.Value.Replace('\','/'))
        }
        if ($text.Contains('@@')) { throw 'Unresolved Grafana template token.' }
        $file = [IO.File]::Open((Get-LabPath $template.Target), 'CreateNew', 'Write', 'None')
        try { $bytes = $Utf8.GetBytes($text); $file.Write($bytes, 0, $bytes.Length) } finally { $file.Dispose() }
    }
    $arguments = @('server', '--homepath', $package.Home, '--config',
        (Get-LabPath "runtime/$RunId/config/custom.ini"), "cfg:default.paths.logs=$logDir")
    $minimum = 3072
} elseif ($name -eq 'alertmanager') {
    $dependencies = @('webhook')
    Assert-LabAlertingAdmission $RunId AlertmanagerAdmission $dependencies
    $expected = Get-LabOwnedPorts $RunId $dependencies
    $profileFiles = New-LabAlertingProfile $RunId
    $null = Invoke-LabBinaryCheck (Join-Path $package.Home 'amtool.exe') @('check-config',$profileFiles.Alertmanager)
    $arguments = @('--web.listen-address=127.0.0.1:9093', '--cluster.listen-address=',
        "--config.file=$($profileFiles.Alertmanager)", "--web.config.file=$($profileFiles.Web)",
        "--storage.path=$(Get-LabPath 'data/alertmanager')", '--data.retention=24h')
    $minimum = 3072
} else {
    Assert-LabAlertingAdmission $RunId WebhookAdmission @()
    foreach ($credential in 'password','bcrypt','bearer') { $null = Read-LabAlertingSecret $credential }
    $receiverScript = Get-LabPath 'scripts/alert-webhook.mjs'
    $scriptHash = (Get-FileHash -LiteralPath $receiverScript -Algorithm SHA256).Hash
    $arguments = @($receiverScript, (Get-LabPath 'secrets/webhook-bearer.txt'), (Get-LabPath 'data/webhook'))
    $minimum = 3072
}

if (!('NativeLabSupervisor' -as [type])) { Add-Type -Path (Get-LabPath 'scripts/NativeLab.Supervisor.cs') }
$settings = [Diagnostics.ProcessStartInfo]::new()
$settings.FileName = $package.Executable
$settings.WorkingDirectory = $package.Home
$settings.UseShellExecute = $false
$settings.RedirectStandardOutput = $true
$settings.RedirectStandardError = $true
$settings.Arguments = ($arguments | ForEach-Object {
    if ($_ -match '["\r\n]' -or $_.EndsWith('\')) { throw 'Unsupported native process argument.' }
    '"' + $_ + '"'
}) -join ' '
foreach ($variable in @($settings.EnvironmentVariables.Keys)) {
    if ($variable -match '^(GF_|HTTP_PROXY$|HTTPS_PROXY$|ALL_PROXY$)' -or
        ($name -eq 'webhook' -and $variable -match '^(NODE_OPTIONS|NODE_PATH|NODE_V8_COVERAGE|NODE_DEBUG)$')) {
        $settings.EnvironmentVariables.Remove($variable)
    }
}
$reservation = Get-LabRemainingReservation -Alerting:$alerting
Assert-LabResource (Get-LabHostSample) $minimum -Remaining $reservation
if ($name -eq 'grafana') { $null = Assert-LabPrometheusCheckpoint $RunId -Admission }
Assert-LabPorts $expected
$watch = [Diagnostics.Stopwatch]::StartNew()
$supervisor = [NativeLabSupervisor]::new($settings, $logDir)
$why = 'Process exited'
try {
    $child = $supervisor.Child
    $state = [pscustomobject]@{ RunId=$RunId;Service=$name;Pid=$child.Id;Executable=$settings.FileName
        StartTicks=$child.StartTime.ToUniversalTime().Ticks.ToString(); InitialBlocks=$initialBlocks
        Alerting=$alerting; Script=$receiverScript; ScriptSha256=$scriptHash }
    $null = Get-LabProcess $state
    $temp = Join-Path $stateDir "$name.json.partial"
    [IO.File]::WriteAllText($temp, ($state | ConvertTo-Json), $Utf8)
    [IO.File]::Move($temp, (Join-Path $stateDir "$name.json"))
    $state
    $lowSince = $null
    $checked = -10
    $startupChecked = $false
    while (!$child.HasExited) {
        if (Test-Path -LiteralPath (Join-Path $stateDir "$name.stop") -PathType Leaf) { $why = 'Stop requested'; break }
        if ($supervisor.LogFailed) { throw 'Bounded log capacity reached or a log stream failed.' }
        $own = @(Get-LabListeners | Where-Object LocalPort -eq $LabPorts[$name])
        if (@($own | Where-Object { $_.LocalAddress -ne '127.0.0.1' -or $_.OwningProcess -ne $child.Id }).Count) {
            throw 'Unexpected listener on the project service port.'
        }
        if ($watch.Elapsed.TotalSeconds -gt 75 -and $own.Count -ne 1) { throw 'Expected localhost listener did not become available.' }
        if ($alerting -and !$startupChecked -and $own.Count -eq 1) {
            $startedPorts = Get-LabOwnedPorts $RunId $dependencies
            $startedPorts[$LabPorts[$name]] = $child.Id
            Assert-LabPorts $startedPorts
            $startupSample = Get-LabHostSample
            Assert-LabResource $startupSample $minimum -Remaining $reservation
            $startupSample | ConvertTo-Json | Set-Content -LiteralPath (Get-LabPath "runtime/$RunId/evidence/$name-startup-host.json") -Encoding UTF8
            $startupChecked = $true
        }
        if ($watch.Elapsed.TotalSeconds - $checked -ge 5) {
            $checked = $watch.Elapsed.TotalSeconds
            $sample = Get-LabHostSample
            if ($sample.AvailableMiB -lt 1536) { if ($null -eq $lowSince) { $lowSince = $checked } }
            else { $lowSince = $null }
            if ($sample.AvailableMiB -lt 1024 -or ($null -ne $lowSince -and $checked - $lowSince -ge 120) -or
                $sample.CFreeBytes -le 11GB -or $sample.ProjectFreeBytes -le 11GB) { throw 'Host rollback threshold reached.' }
            if ($prom) { $null = Get-LabProcess $prom }
            if ($name -eq 'alertmanager') { Assert-LabNoCluster $child.Id }
        }
        Start-Sleep -Seconds 1
    }
} catch {
    $why = $_.Exception.Message
    throw
} finally {
    try {
        if ($name -eq 'prometheus' -and (Test-Path -LiteralPath (Join-Path $stateDir 'grafana.json'))) {
            Invoke-LabEntry Stop-NativeLab @{RunId=$RunId;Service='Grafana'}
        }
    } finally {
        try {
            $method = $supervisor.Stop()
            $exitCode = $supervisor.Child.ExitCode
            [pscustomobject]@{Service=$name;Reason=$why;Shutdown=$method;ExitCode=$exitCode;Finished=[datetime]::UtcNow.ToString('o')} |
                ConvertTo-Json | Set-Content -LiteralPath (Join-Path $stateDir "$name.exit.json") -Encoding UTF8
        } finally { $supervisor.Dispose() }
    }
}
