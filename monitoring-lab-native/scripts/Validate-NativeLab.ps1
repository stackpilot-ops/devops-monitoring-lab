[CmdletBinding()]
param(
    [ValidateSet('Offline','AcquirePrometheus','AcquireGrafana','AcquireAlertmanager','AlertingOffline','PrepareAlertingSecrets','AlertingLive','Prometheus','RevalidatePrometheus','PrepareSecrets','Grafana')][string]$Mode='Offline',
    [ValidatePattern('^\d{8}-\d{6}-[a-f0-9]{8}$')][string]$RunId,
    [ValidatePattern('^\d{8}-\d{6}-[a-f0-9]{8}$')][string]$PriorRunId,
    [switch]$ObserveCombined,
    [switch]$UsePreparedCredential,
    [switch]$WaitForPrometheusStartup
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/NativeLab.Common.ps1"
. "$PSScriptRoot/NativeLab.Packages.ps1"
. "$PSScriptRoot/NativeLab.Health.ps1"

if ($Mode -eq 'Offline') {
    foreach ($file in Get-ChildItem -LiteralPath $NativeScripts -Filter '*.ps1' -File) {
        $tokens = $null; $errors = $null
        $null = [Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
        if ($errors) { throw "PowerShell syntax error in $($file.Name): $($errors[0].Message)" }
    }
    $pins = Get-Content -LiteralPath (Get-LabPath 'packages.lock.json') -Raw | ConvertFrom-Json
    foreach ($pin in $pins.prometheus,$pins.grafana,$pins.alertmanager) {
        $null = Confirm-LabArchivePath $pin.archive
        if ($pin.bytes -le 0 -or $pin.sha256 -cnotmatch '^[a-f0-9]{64}$' -or
            ([uri]$pin.url).Scheme -ne 'https' -or !([uri]$pin.url).AbsolutePath.EndsWith('/' + $pin.archive)) {
            throw 'Invalid package lock entry.'
        }
    }
    $json = Join-Path (Split-Path -Parent $NativeRoot) 'monitoring-lab/grafana/dashboards/prometheus-self-monitoring.json'
    $dash = Get-Content -LiteralPath $json -Raw | ConvertFrom-Json
    if ($dash.uid -ne 'prometheus-self-monitoring' -or $dash.panels.Count -ne 7 -or
        @($dash.panels | Where-Object { $_.targets.Count -ne 1 -or $_.targets[0].datasource.uid -ne 'prometheus-self' }).Count) {
        throw 'Dashboard contract did not match the shared source.'
    }
    foreach ($excluded in 'downloads/check.zip','bin/check.exe','data/grafana/grafana.db','secrets/check.txt','logs/check.log','runtime/check.csv','runtime/check.png') {
        & git -C $NativeRoot check-ignore -q -- $excluded
        if ($LASTEXITCODE -ne 0) { throw "Git ignore failed: $excluded" }
    }
    foreach ($unsafe in '../escape','folder/../../escape','/root','C:/drive','ads:stream','folder\escape','folder/COM1.log','a/trailing.','a//child') {
        $rejected = $false
        try { $null = Confirm-LabArchivePath $unsafe } catch { $rejected = $true }
        if (!$rejected) { throw 'Archive path self-check failed.' }
    }
    Assert-LabArchiveEntries @([pscustomobject]@{Name='folder/';Directory=$true},
        [pscustomobject]@{Name='folder/program.exe';Directory=$false})
    foreach ($collision in @(@('Folder/A','folder/a'), @('file','file/child'))) {
        $rejected = $false
        try { Assert-LabArchiveEntries @($collision | ForEach-Object { [pscustomobject]@{Name=$_;Directory=$false} }) }
        catch { $rejected = $true }
        if (!$rejected) { throw 'Archive collision self-check failed.' }
    }
    if (!('NativeLabSupervisor' -as [type])) { Add-Type -Path (Get-LabPath 'scripts/NativeLab.Supervisor.cs') }
    $id = New-LabRun
    $directory = New-LabPrivateDirectory "runtime/$id/evidence/log-cap-test"
    $log = [NativeLabLog]::new($directory, 8, 3)
        $fixtureInput = [IO.MemoryStream]::new([byte[]]::new(29))
        try { $log.Drain($fixtureInput); if (!$log.Exhausted) { throw 'Log cap was not applied.' } }
        finally { $fixtureInput.Dispose(); $log.Dispose() }
    $logs = @(Get-ChildItem -LiteralPath $directory -File)
    if ($logs.Count -ne 3 -or @($logs | Where-Object Length -ne 8).Count) { throw 'Log segmentation self-check failed.' }
    $job = [NativeLabJob]::new()
    $job.Dispose()
    [pscustomobject]@{Offline='Pass';RunId=$id;DashboardSha256=(Get-FileHash -LiteralPath $json -Algorithm SHA256).Hash;
        Checks='PowerShell AST, package lock, dashboard contract, Git ignores, archive paths and collisions, C# compilation, log cap, Job Object creation'}
    return
}

Assert-LabStandardUser
if (!$RunId) { throw 'Supply the current project run ID.' }
switch ($Mode) {
    'AcquirePrometheus' { Install-LabArchive prometheus $RunId }
    'AcquireGrafana' { Install-LabArchive grafana $RunId }
    'AcquireAlertmanager' {
        Assert-LabNoCluster
        $pins = Get-Content -LiteralPath (Get-LabPath 'packages.lock.json') -Raw | ConvertFrom-Json
        $pin = $pins.alertmanager
        $release = Invoke-RestMethod -Uri 'https://api.github.com/repos/prometheus/alertmanager/releases/tags/v0.35.1' -TimeoutSec 15
        $assets = @($release.assets | Where-Object name -ceq $pin.archive)
        if ($release.tag_name -cne ('v' + $pin.version) -or $release.draft -or $release.prerelease -or
            $assets.Count -ne 1 -or $assets[0].size -ne $pin.bytes -or
            $assets[0].digest -cne ('sha256:' + $pin.sha256) -or $assets[0].browser_download_url -cne $pin.url) {
            throw 'Official Alertmanager release metadata differs from the locked archive.'
        }
        $asset = $assets[0] | Select-Object name,size,digest,browser_download_url
        $asset | ConvertTo-Json | Set-Content -LiteralPath (Get-LabPath "runtime/$RunId/evidence/AlertmanagerPublisher.json") -Encoding UTF8
        $asset
        Install-LabArchive alertmanager $RunId
    }
    'AlertingOffline' {
        $alertmanager = Get-LabPackage alertmanager
        $prometheus = Get-LabPackage prometheus
        $root = Get-LabPath "runtime/$RunId/evidence"
        Assert-LabPrivateAcl $root
        $sourceStamp = Get-LabAlertingBuildStamp
        $proofPath = Join-Path $root 'AlertingOffline.json'
        [pscustomobject]@{RunId=$RunId; Mode='AlertingOffline'; Passed=$false; SourceSha256=$sourceStamp} |
            ConvertTo-Json | Set-Content -LiteralPath $proofPath -Encoding UTF8
        $profile = New-LabAlertingProfile $RunId -Offline -Synthetic
        $amtool = Join-Path $alertmanager.Home 'amtool.exe'
        $promtool = Join-Path $prometheus.Home 'promtool.exe'
        $reports = @(foreach ($binary in $alertmanager.Executable,$amtool) {
            $version = Invoke-LabBinaryCheck $binary @('--version')
            if ($version -notmatch ('\b' + [regex]::Escape($alertmanager.Pin.version) + '\b')) {
                throw 'Alertmanager or amtool version mismatch.'
            }
            $version
        }
        Invoke-LabBinaryCheck $promtool @('check','config',(Get-LabPath 'config/prometheus/prometheus.yml'))
        Invoke-LabBinaryCheck $promtool @('check','config',$profile.Prometheus)
        Invoke-LabBinaryCheck $promtool @('test','rules',(Get-LabPath 'tests/prometheus-alerts.test.yml'))
        Invoke-LabBinaryCheck $amtool @('check-config',$profile.Alertmanager)
        foreach ($route in 'warning','critical','unclassified') {
            $severity = if ($route -eq 'unclassified') { 'lab=native-windows' } else { "severity=$route" }
            Invoke-LabBinaryCheck $amtool @('config','routes','test',"--config.file=$($profile.Alertmanager)",
                "--verify.receivers=$route",$severity)
        }
        $node = (Get-Command node.exe -CommandType Application).Source
        Invoke-LabBinaryCheck $node @('--test',(Get-LabPath 'tests/alert-webhook.test.mjs'),(Get-LabPath 'tests/alerting-lifecycle.test.mjs'))
        foreach ($ignored in 'runtime/fixture/config/alerting/web.yml','secrets/webhook-bearer.txt',
            'secrets/alertmanager-prometheus.htpasswd','secrets/alertmanager-prometheus-password.txt',
            'data/alertmanager/nflog','data/webhook/notifications.json','bin/alertmanager-fixture/amtool.exe') {
            & git -C $NativeRoot check-ignore -q -- $ignored
            if ($LASTEXITCODE -ne 0) { throw 'An alerting runtime path is missing from Git exclusions.' }
        }
        'Git exclusions passed.')
        if ($sourceStamp -ne (Get-LabAlertingBuildStamp)) { throw 'Alerting sources changed during offline validation.' }
        $reports | Set-Content -LiteralPath (Join-Path $root 'AlertingOffline.txt') -Encoding UTF8
        $reports
        $proof = [pscustomobject]@{RunId=$RunId; Mode='AlertingOffline'; Passed=$true; SourceSha256=$sourceStamp; Finished=[DateTime]::UtcNow.ToString('o')}
        $proof | ConvertTo-Json | Set-Content -LiteralPath $proofPath -Encoding UTF8
        $proof
    }
    'PrepareAlertingSecrets' {
        Assert-LabAlertingOffline $RunId
        $directory = New-LabPrivateDirectory secrets
        "Prepare the three Alertmanager and webhook credential files in $directory using docs/alerting.md."
    }
    'AlertingLive' {
        $expected = Get-LabOwnedPorts $RunId @('prometheus','alertmanager','webhook')
        if (Test-Path -LiteralPath (Get-LabPath "runtime/$RunId/process-state/grafana.json")) {
            $grafanaPorts = Get-LabOwnedPorts $RunId @('grafana')
            $expected[3000] = $grafanaPorts[3000]
        }
        Assert-LabPorts $expected
        Assert-LabNoCluster $expected[9093]
        Assert-LabAlertingUnauthorized
        $state = Get-LabAlertingHealth
        $delivery = Get-LabPrometheusAlertingProof
        $groups = (Invoke-LabHttp 9090 '/api/v1/rules?type=alert').data.groups
        $synthetic = @(foreach ($group in $groups | Where-Object name -eq 'phase4b-synthetic') {
            foreach ($rule in $group.rules) { $rule | Select-Object Name,State,Health }
        })
        $active = @(Invoke-LabHttp 9093 '/api/v2/alerts' -Authorization (Get-LabAlertingAuthorization alertmanager) |
            Where-Object { $_.labels.synthetic -eq 'phase4b' } | ForEach-Object {
                [pscustomobject]@{Name=$_.labels.alertname; Severity=$_.labels.severity
                    Fingerprint=$_.fingerprint; State=$_.status.state; StartsAt=$_.startsAt; EndsAt=$_.endsAt}
            })
        $report = [pscustomobject]@{
            Time=[DateTimeOffset]::Now.ToString('o'); Unauthorized='401 on both endpoints'
            Services=$state; PrometheusDelivery=$delivery; SyntheticRules=$synthetic; AlertmanagerSyntheticAlerts=$active
        }
        $file = 'AlertingLive-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '.json'
        $report | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath (Get-LabPath "runtime/$RunId/evidence/$file") -Encoding UTF8
        $report
    }
    'PrepareSecrets' {
        $null = Assert-LabPrometheusCheckpoint $RunId -Admission
        $directory = New-LabPrivateDirectory secrets
        "Prepare grafana-admin-password.txt and grafana-secret-key.txt directly in $directory."
    }
    'Prometheus' {
        $state = Get-LabState $RunId prometheus
        $null = Get-LabProcess $state
        $services = if ($state.Alerting) { @('prometheus','alertmanager','webhook') } else { @('prometheus') }
        Assert-LabPorts (Get-LabOwnedPorts $RunId $services)
        Assert-LabPrometheusSettings
        Get-LabPrometheusProof
    }
    'RevalidatePrometheus' {
        if (!$PriorRunId -or $PriorRunId -eq $RunId) { throw 'Supply the previous successful native Prometheus run ID.' }
        $prior = Get-LabCheckpoint $PriorRunId Prometheus
        $state = Get-LabState $RunId prometheus
        $null = Get-LabProcess $state
        $package = Get-LabPackage prometheus
        if ($prior.ContinuousSeconds -lt 1800 -or !$prior.DurableBlock -or
            $package.Executable -ne $prior.Processes[0].Executable) { throw 'Prior validation does not match the retained package.' }
        $blocks = @(Get-LabBlocks | Where-Object {
            $_.Id -eq $prior.DurableBlock.Id -and $_.MetadataSha256 -eq $prior.DurableBlock.MetadataSha256
        })
        $durability = 'Retained block reverified'
        if ($blocks.Count -ne 1) {
            # Size retention can remove a previously validated block while the pilot runs.
            $logDirectory = Get-LabPath "logs/$PriorRunId/prometheus"
            $blockId = [regex]::Escape($prior.DurableBlock.Id)
            $lines = @(Get-ChildItem -LiteralPath $logDirectory -File -Filter '*.log' |
                Sort-Object Name | ForEach-Object { Get-Content -LiteralPath $_.FullName })
            $writes = @($lines | Where-Object { $_ -match ('msg="write block completed".*\bulid=' + $blockId + '\b') })
            $expiries = @($lines | Where-Object { $_ -match ('msg="Deleting obsolete block".*\bblock=' + $blockId + '\b') })
            if ($writes.Count -ne 1 -or $expiries.Count -ne 1 -or
                [Array]::IndexOf($lines, $writes[0]) -ge [Array]::IndexOf($lines, $expiries[0])) {
                throw 'Prior block could not be verified and no matching retention history was available.'
            }
            $durability = 'Prior block creation and subsequent retention removal confirmed'
        }
        Assert-LabResource (Get-LabHostSample) 2560 -Remaining (Get-LabRemainingReservation -Alerting:([bool]$state.Alerting))
        $services = if ($state.Alerting) { @('prometheus','alertmanager','webhook') } else { @('prometheus') }
        Assert-LabPorts (Get-LabOwnedPorts $RunId $services)
        $live = if ($WaitForPrometheusStartup) {
            $startupTrace = 'PrometheusStartup-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '.ndjson'
            Wait-LabPrometheusStartup -RunId $RunId -State $state -Services $services -EvidencePath (Get-LabPath "runtime/$RunId/evidence/$startupTrace")
        } else { Get-LabPrometheusProof }
        Assert-LabPrometheusSettings
        if ($live.Status -ne 'Pass') { throw 'Current Prometheus has not passed readiness, scrape and counter-history checks.' }
        $time = [DateTime]::UtcNow
        $proof = [pscustomobject]@{
            RunId=$RunId; Mode='Prometheus'; Passed=$true; Processes=@($state); DurableBlock=$prior.DurableBlock
            ContinuousSeconds=$prior.ContinuousSeconds; PriorRunId=$PriorRunId
            PriorHealthyWindowSeconds=$prior.ContinuousSeconds; Started=$time.ToString('o'); Finished=$time.ToString('o')
            Revalidation=$live; Durability=$durability
        }
        $path = Get-LabPath ("runtime/$RunId/evidence/Prometheus-" + $time.ToString('yyyyMMddTHHmmssfffZ') + '.json')
        [IO.File]::WriteAllText($path, ($proof | ConvertTo-Json -Depth 14), $Utf8)
        $proof
    }
    'Grafana' {
        $prom = Get-LabState $RunId prometheus
        $grafana = Get-LabState $RunId grafana
        $null = Get-LabProcess $prom
        $null = Get-LabProcess $grafana
        $services = if ($prom.Alerting) { @('prometheus','grafana','alertmanager','webhook') } else { @('prometheus','grafana') }
        Assert-LabPorts (Get-LabOwnedPorts $RunId $services)
        if ($UsePreparedCredential) {
            $credentialFile = Get-LabPath 'secrets/grafana-admin-password.txt'
            Assert-LabPrivateAcl $credentialFile
            $secret = ConvertTo-SecureString ([IO.File]::ReadAllText($credentialFile).Trim()) -AsPlainText -Force
        } else {
            $secret = Read-Host 'Enter the Grafana administrator password' -AsSecureString
        }
        try {
            $session = Connect-LabGrafana $secret
            Assert-LabGrafanaSettings $session
            Get-LabGrafanaProof $session
            if ($ObserveCombined) {
                Invoke-LabEntry Observe-NativeLab @{
                    Mode='Combined';RunId=$RunId;GrafanaSession=$session;GrafanaCredential=$secret;Alerting=[bool]$prom.Alerting
                }
            }
        } finally { $secret.Dispose() }
    }
}
