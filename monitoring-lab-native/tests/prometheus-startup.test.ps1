$ErrorActionPreference = 'Stop'
$NativeLabSourceDirectory = (Resolve-Path 'monitoring-lab-native/scripts').Path
. ([scriptblock]::Create([IO.File]::ReadAllText((Join-Path $NativeLabSourceDirectory 'NativeLab.Health.ps1'))))
$Utf8 = [Text.UTF8Encoding]::new($false)
$run = '20261209-000000-00000000'
$epoch = [DateTime]::new(2026, 12, 9, 12, 0, 0, [DateTimeKind]::Utc)
$state = [pscustomobject]@{Pid=25; StartTicks=$epoch.AddSeconds(-1).Ticks.ToString(); Alerting=$true}
$output = Join-Path ([IO.Path]::GetTempPath()) ('native-startup-test-' + [guid]::NewGuid().ToString('N') + '.ndjson')

function Get-Date { $script:sampleClock }
function Start-Sleep { param([int]$Seconds) $script:sampleClock = $script:sampleClock.AddSeconds($script:step) }
function Test-LabPowerEvent { param($Since) $false }
function Get-LabOwnedPorts { param($RunId,$Services) @{9090=25; 9093=26; 19094=27} }
function Assert-LabPorts { param($Expected) if ($script:wrongListener) { throw 'Fixture owner mismatch.' } }
function Assert-LabNoCluster { param($AlertmanagerPid) }
function Invoke-LabEntry {
    param($Name,$Parameters)
    if ($Name -ne 'Stop-NativeLab' -or $Parameters.RunId -ne $run) { throw 'Wrong rollback entry point or identity.' }
    $script:stops++
}

function New-TestTarget {
    param([string]$Address='127.0.0.1:9090',[switch]$Unseen,[switch]$Down)
    [pscustomobject]@{
        scrapeUrl="http://$Address/metrics"; scrapePool='prometheus'
        labels=[pscustomobject]@{job='prometheus';instance=$Address}
        discoveredLabels=[pscustomobject]@{__address__=$Address}
        health=if ($Unseen) { 'unknown' } elseif ($Down) { 'down' } else { 'up' }
        lastError=if ($Down) { 'fixture secret text: connection timeout' } else { '' }
        lastScrape=if ($Unseen) { '0001-01-01T00:00:00Z' } else { '2026-12-09T12:00:00.123456789Z' }
        scrapeInterval='1m'; scrapeTimeout='5s'
    }
}

function New-TestFrame {
    param([object[]]$Active=@(), [object[]]$Dropped=@(), [switch]$WarmIngestion)
    [pscustomobject]@{ Active=$Active; Dropped=$Dropped; WarmIngestion=[bool]$WarmIngestion }
}

function Invoke-LabHttp {
    param($Port,$Path)
    if ($Path -in '/-/ready','/-/healthy') { return 'OK' }
    if ($Path -ne '/api/v1/targets') { throw 'Unexpected fixture HTTP path.' }
    $script:current = $script:frames[[Math]::Min($script:index++, $script:frames.Count - 1)]
    [pscustomobject]@{data=[pscustomobject]@{activeTargets=$script:current.Active;droppedTargets=$script:current.Dropped}}
}

function Get-LabQuery {
    param($Expression)
    $metric = [pscustomobject]@{job='prometheus';instance='127.0.0.1:9090';type='float'}
    $value = switch -Wildcard ($Expression) {
        'up*' { '1' }
        'count_over_time*' { if ($script:current.WarmIngestion) { '1' } else { '2' } }
        'sum(rate*' { if (!$script:current.WarmIngestion) { '12.8' } }
        'rate(process_cpu*' { '0.002' }
        'process_resident*' { '80000000' }
        default { '1234' }
    }
    if ($null -ne $value) { [pscustomobject]@{metric=$metric;value=@(0,$value)} }
}

function Test-StartupCase {
    param([string]$Name,[object[]]$Frames,[string[]]$Expected,[string]$ErrorPattern,[int]$Step=2,[switch]$WrongListener)
    $script:frames=$Frames
    $script:index=0
    $script:sampleClock=$epoch
    $script:step=$Step
    $script:wrongListener=[bool]$WrongListener
    $script:stops=0
    [IO.File]::WriteAllText($output,'',$Utf8)
    $failure=$null
    try { $proof=Wait-LabPrometheusStartup -RunId $run -State $state -Services @('prometheus','alertmanager','webhook') -EvidencePath $output }
    catch { $failure=$_.Exception.Message }
    $samples=@(Get-Content -LiteralPath $output | ForEach-Object {ConvertFrom-Json $_})
    if (($samples.Status -join ',') -cne ($Expected -join ',')) { throw "$Name observed unexpected diagnostic states." }
    if ($ErrorPattern) {
        if ($failure -notmatch $ErrorPattern -or $script:stops -ne 1) { throw "$Name did not fail closed and request one project stop." }
    } elseif ($failure -or $script:stops -or $proof.Status -ne 'Pass' -or
        !$samples[-1].HttpReadyAt -or !$samples[-1].FirstTargetObservedAt -or !$samples[-1].FirstScrapeAt) {
        throw "$Name did not prove startup successfully."
    }
    if ([IO.File]::ReadAllText($output) -match 'fixture secret text|fixture-password') { throw 'Unsanitized diagnostic content.' }
    "PASS $Name"
}

try {
    $expected=New-TestFrame -Active @(New-TestTarget)
    $empty=New-TestFrame
    Test-StartupCase 'initially empty then expected target' @($empty,$expected) @('DiscoveryPending','Pass')
    Test-StartupCase 'immediately available expected target' @($expected) @('Pass')
    $unexpected=New-TestTarget -Address '127.0.0.1:9111'
    $unexpected.scrapeUrl='http://user:fixture-password@127.0.0.1:9111/metrics?test=fixture-password'
    Test-StartupCase 'unexpected target identity and URL sanitization' @((New-TestFrame -Active @($unexpected))) @('InventoryObserved') 'Unexpected Prometheus target'
    Test-StartupCase 'multiple unexpected targets' @((New-TestFrame -Active @($unexpected,(New-TestTarget -Address '127.0.0.1:9112')))) @('InventoryObserved') 'Unexpected Prometheus target'
    Test-StartupCase 'persistent empty inventory' @($empty) @('DiscoveryPending','DiscoveryPending','DiscoveryPending','StartupTimeout') 'within 240 seconds' -Step 100
    $unseen=New-TestFrame -Active @(New-TestTarget -Unseen)
    $counters=New-TestFrame -Active @(New-TestTarget) -WarmIngestion
    Test-StartupCase 'first-scrape and ingestion warm-up' @($unseen,$counters,$expected) @('FirstScrapePending','IngestionPending','Pass')
    Test-StartupCase 'startup timeout with no fresh scrape' @($unseen) @('FirstScrapePending','FirstScrapePending','FirstScrapePending','StartupTimeout') 'within 240 seconds' -Step 100
    Test-StartupCase 'target disappears after discovery' @($unseen,$empty) @('FirstScrapePending','InventoryObserved') 'Unexpected Prometheus target'
    Test-StartupCase 'safe shutdown after a failed first scrape' @((New-TestFrame -Active @(New-TestTarget -Down))) @('InventoryObserved') 'self-scrape failed'
    Test-StartupCase 'safe shutdown after a listener violation' @($expected) @('Checking') 'owner mismatch' -WrongListener
    Test-StartupCase 'unexpected dropped target fails immediately' @((New-TestFrame -Dropped @($unexpected))) @('InventoryObserved') 'Unexpected Prometheus target'

    $script:frames=@($empty)
    $script:index=0
    $failed=$false
    try { $null=Get-LabPrometheusProof } catch { $failed=$_.Exception.Message -match 'Unexpected Prometheus target' }
    if (!$failed) { throw 'Runtime target disappearance no longer fails immediately.' }
    'PASS runtime target disappearance fails immediately'
} finally {
    if (Test-Path -LiteralPath $output -PathType Leaf) { [IO.File]::Delete($output) }
}
