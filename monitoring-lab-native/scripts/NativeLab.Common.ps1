$script:NativeScripts = if ($PSScriptRoot) { $PSScriptRoot } else { $NativeLabSourceDirectory }
if (!$NativeScripts) { throw 'Native lab script directory is required.' }
$script:NativeRoot = [IO.Path]::GetFullPath((Split-Path -Parent $NativeScripts))
$script:LabPorts = @{ prometheus = 9090; grafana = 3000; alertmanager = 9093; webhook = 19094 }
$script:LabAlertingDiskAllowance = 512MB
$script:Utf8 = [Text.UTF8Encoding]::new($false)

function Get-LabPath {
    param([Parameter(Mandatory)][string]$Relative)
    $path = [IO.Path]::GetFullPath((Join-Path $NativeRoot $Relative))
    if (!$path.StartsWith($NativeRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Path escapes the native project.'
    }
    for ($cursor = $path; $cursor; $cursor = [IO.Path]::GetDirectoryName($cursor)) {
        $entry = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if ($entry -and ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Reparse point in project path: $cursor"
        }
    }
    $path
}

function Invoke-LabEntry {
    param([ValidateSet('Start-NativeLab','Stop-NativeLab','Observe-NativeLab','Validate-NativeLab')][string]$Name, [hashtable]$Parameters)
    $file = Get-LabPath "scripts/$Name.ps1"
    if (!$NativeLabSourceDirectory) { & $file @Parameters; return }
    # An explicitly reviewed inline invocation already loaded the shared helpers.
    $source = [IO.File]::ReadAllText($file) -replace '(?m)^\. "\$PSScriptRoot/NativeLab\.[A-Za-z]+\.ps1"\r?\n',''
    & ([scriptblock]::Create($source)) @Parameters
}

function Assert-LabStandardUser {
    $who = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($who)
    if ($who.IsSystem -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this pilot from a non-elevated Windows account.'
    }
}

function Assert-LabPrivateAcl {
    param([string]$Path)
    $own = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $allowed = @($own.Value, 'S-1-5-18', 'S-1-5-32-544')
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $own.Value) {
        throw 'Expected an operator-owned project directory or secret.'
    }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $allowed) {
            throw 'Unexpected access grant on a private native lab path.'
        }
    }
}

function New-LabPrivateDirectory {
    param([string]$Relative)
    $path = Get-LabPath $Relative
    if (!(Test-Path -LiteralPath $path -PathType Container)) {
        if (!(Test-Path -LiteralPath (Split-Path -Parent $path) -PathType Container)) {
            throw 'Create the parent private directory first.'
        }
        $security = [Security.AccessControl.DirectorySecurity]::new()
        $security.SetAccessRuleProtection($true, $false)
        $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $security.SetOwner($owner)
        foreach ($sid in @($owner.Value, 'S-1-5-18', 'S-1-5-32-544')) {
            $rule = [Security.AccessControl.FileSystemAccessRule]::new(
                [Security.Principal.SecurityIdentifier]::new($sid), 'FullControl',
                'ContainerInherit, ObjectInherit', 'None', 'Allow')
            $security.AddAccessRule($rule)
        }
        [void][IO.Directory]::CreateDirectory($path, $security)
    }
    Assert-LabPrivateAcl $path
    $path
}

function New-LabRun {
    $null = New-LabPrivateDirectory runtime
    $id = (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $null = New-LabPrivateDirectory "runtime/$id"
    foreach ($name in 'config', 'dashboards', 'process-state', 'evidence') {
        $null = New-LabPrivateDirectory "runtime/$id/$name"
    }
    $id
}

function Get-LabTreeBytes {
    param([string]$Relative)
    $path = Get-LabPath $Relative
    if (!(Test-Path -LiteralPath $path -PathType Container)) { return [long]0 }
    $pending = [Collections.Generic.Stack[string]]::new()
    $pending.Push($path)
    $total = [long]0
    while ($pending.Count) {
        foreach ($item in Get-ChildItem -LiteralPath $pending.Pop() -Force -ErrorAction Stop) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw 'Unexpected reparse point in native storage.'
            }
            if ($item.PSIsContainer) { $pending.Push($item.FullName) }
            else { $total += $item.Length }
        }
    }
    $total
}

function Get-LabListeners {
    @(Get-NetTCPConnection -State Listen -ErrorAction Stop |
        Where-Object { $_.LocalPort -in $LabPorts.Values })
}

function Get-LabRelevantProcesses {
    @(Get-Process -Name 'prometheus','promtool','grafana','grafana-server','alertmanager',
        'Docker Desktop','com.docker.backend','vmmemWSL','VirtualBoxVM','VBoxHeadless' -ErrorAction SilentlyContinue)
}

function Get-LabHostSample {
    $m = Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory -ErrorAction Stop
    $projectDrive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($NativeRoot))
    [pscustomobject]@{
        Time = [DateTimeOffset]::Now.ToString('o')
        AvailableMiB = [int]$m.AvailableMBytes
        CommittedBytes = [long]$m.CommittedBytes
        CommitLimitBytes = [long]$m.CommitLimit
        PagesInputPerSec = [long]$m.PagesInputPersec
        PagesOutputPerSec = [long]$m.PagesOutputPersec
        PageReadsPerSec = [long]$m.PageReadsPersec
        PageWritesPerSec = [long]$m.PageWritesPersec
        CFreeBytes = [IO.DriveInfo]::new('C:\').AvailableFreeSpace
        ProjectFreeBytes = $projectDrive.AvailableFreeSpace
    }
}

function Get-LabRemainingReservation {
    param([switch]$Alerting)
    # Credit named, verified allocations on the project volume only.
    $verified = 0L
    $pins = Get-Content -LiteralPath (Get-LabPath 'packages.lock.json') -Raw | ConvertFrom-Json
    foreach ($pin in $pins.prometheus, $pins.grafana) {
        $archive = Get-LabPath "downloads/$($pin.archive)"
        if ((Test-Path -LiteralPath $archive -PathType Leaf) -and
            ((Get-Item -LiteralPath $archive).Length -eq $pin.bytes) -and
            ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -eq $pin.sha256)) {
            $verified += $pin.bytes
            $manifest = Get-LabPath "bin/$($pin.directory)/native-integrity.json"
            if (Test-Path -LiteralPath $manifest -PathType Leaf) {
                $installed = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
                if ($installed.ArchiveSha256 -eq $pin.sha256 -and $installed.ExpandedBytes -gt 0) {
                    $verified += [Math]::Min([long]$installed.ExpandedBytes, (Get-LabTreeBytes "bin/$($pin.directory)"))
                }
            }
        }
    }
    # Leave data and runtime allowances reserved until allocation is measured.
    $remaining = [Math]::Max(0L, 4GB - $verified)
    if ($Alerting) {
        $pin = $pins.alertmanager
        $credit = 0L
        $archive = Get-LabPath "downloads/$($pin.archive)"
        if ((Test-Path -LiteralPath $archive -PathType Leaf) -and
            ((Get-Item -LiteralPath $archive).Length -eq $pin.bytes) -and
            ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -eq $pin.sha256)) {
            $credit = [long]$pin.bytes
            $directory = "bin/$($pin.directory)"
            $manifest = Get-LabPath "$directory/native-integrity.json"
            if (Test-Path -LiteralPath $manifest -PathType Leaf) {
                $installed = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
                if ($installed.ArchiveSha256 -eq $pin.sha256 -and $installed.ExpandedBytes -gt 0) {
                    $credit += [Math]::Min([long]$installed.ExpandedBytes, (Get-LabTreeBytes $directory))
                }
            }
        }
        $remaining += $LabAlertingDiskAllowance - [Math]::Min($credit, 256MB)
    }
    $remaining
}

function Assert-LabResource {
    param($Sample, [int]$MinimumMiB, [switch]$Acquisition, [long]$Remaining = 4GB)
    if ($Sample.AvailableMiB -lt $MinimumMiB) { throw "RAM gate failed ($($Sample.AvailableMiB) MiB, required $MinimumMiB MiB)." }
    if ($Acquisition -and $Sample.CFreeBytes -lt 15GB) { throw 'C: is below the acquisition floor of 15 GiB.' }
    $cReservation = if ([IO.Path]::GetPathRoot($NativeRoot) -eq 'C:\') { $Remaining } else { 0 }
    if ($Sample.CFreeBytes - $cReservation -le 12GB -or $Sample.ProjectFreeBytes - $Remaining -le 12GB) {
        throw 'Projected free disk space must remain strictly above 12 GiB.'
    }
}

function Get-LabState {
    param([ValidatePattern('^\d{8}-\d{6}-[a-f0-9]{8}$')][string]$RunId, [ValidateSet('prometheus','grafana','alertmanager','webhook')][string]$Service)
    $path = Get-LabPath "runtime/$RunId/process-state/$Service.json"
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "$Service has no project process record." }
    $state = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    $pins = Get-Content -LiteralPath (Get-LabPath 'packages.lock.json') -Raw | ConvertFrom-Json
    if ($Service -eq 'webhook') {
        $expected = (Get-Command node.exe -CommandType Application -ErrorAction Stop).Source
        $scriptPath = Get-LabPath 'scripts/alert-webhook.mjs'
        if ($state.Script -ne $scriptPath -or
            $state.ScriptSha256 -ne (Get-FileHash -LiteralPath $scriptPath -Algorithm SHA256).Hash) {
            throw 'Webhook record does not match the project script.'
        }
    } else {
        $pin = $pins.$Service
        $expected = Get-LabPath "bin/$($pin.directory)/$($pin.executables[0])"
    }
    if ($state.Service -ne $Service -or $state.RunId -ne $RunId -or $state.Executable -ne $expected) {
        throw 'Process record does not match the pinned project executable.'
    }
    $state
}

function Get-LabProcess {
    param($State)
    $process = Get-Process -Id $State.Pid -ErrorAction Stop
    if ($process.Path -ne $State.Executable -or $process.StartTime.ToUniversalTime().Ticks.ToString() -ne $State.StartTicks) {
        throw 'PID, path or creation time did not match the project process record.'
    }
    if ($State.Service -eq 'webhook') {
        $actual = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$State.Pid)" -ErrorAction Stop
        $command = ('"{0}" "{1}" "{2}" "{3}"' -f $State.Executable, $State.Script,
            (Get-LabPath 'secrets/webhook-bearer.txt'), (Get-LabPath 'data/webhook'))
        if ($actual.CommandLine -cne $command) { throw 'Webhook command line differs from its project launch contract.' }
    }
    $process
}

function Assert-LabPorts {
    param([hashtable]$Expected = @{})
    $listeners = @(Get-LabListeners)
    foreach ($l in $listeners) {
        if (!$Expected.ContainsKey([int]$l.LocalPort) -or $l.LocalAddress -ne '127.0.0.1' -or
            $l.OwningProcess -ne $Expected[[int]$l.LocalPort]) {
            throw "Unexpected listener on monitoring port $($l.LocalPort)."
        }
    }
    foreach ($port in $Expected.Keys) {
        if (@($listeners | Where-Object LocalPort -eq $port).Count -ne 1) {
            throw "Expected a single project listener on port $port."
        }
    }
}

function Get-LabOwnedPorts {
    param([string]$RunId, [string[]]$Services)
    $ports = @{}
    foreach ($service in $Services) {
        $state = Get-LabState $RunId $service
        $null = Get-LabProcess $state
        $ports[$LabPorts[$service]] = [int]$state.Pid
    }
    $ports
}

function Assert-LabNoCluster {
    param([int]$AlertmanagerPid)
    $tcp = @(Get-NetTCPConnection -State Listen | Where-Object {
        $_.LocalPort -eq 9094 -or ($AlertmanagerPid -gt 0 -and $_.OwningProcess -eq $AlertmanagerPid -and $_.LocalPort -ne 9093)
    })
    $udp = @(Get-NetUDPEndpoint | Where-Object {
        $_.LocalPort -eq 9094 -or ($AlertmanagerPid -gt 0 -and $_.OwningProcess -eq $AlertmanagerPid)
    })
    if ($tcp.Count -or $udp.Count) { throw 'A clustering port or an unexpected Alertmanager endpoint is present.' }
}

function Get-LabAlertingBuildStamp {
    $sources = @(
        'packages.lock.json', '.gitignore', 'config/prometheus/prometheus.yml',
        'config/prometheus/alerting.yml.template', 'config/prometheus/synthetic-alerts.yml.template',
        'config/prometheus/rules/alerting/prometheus-self.yml', 'config/alertmanager/alertmanager.yml.template',
        'scripts/NativeLab.Common.ps1', 'scripts/NativeLab.Health.ps1', 'scripts/NativeLab.Packages.ps1',
        'scripts/NativeLab.Supervisor.cs', 'scripts/Start-NativeLab.ps1', 'scripts/Stop-NativeLab.ps1',
        'scripts/Observe-NativeLab.ps1', 'scripts/Validate-NativeLab.ps1', 'scripts/alert-webhook.mjs',
        'tests/prometheus-alerts.test.yml', 'tests/alert-webhook.test.mjs', 'tests/alerting-lifecycle.test.mjs',
        'tests/prometheus-startup.test.ps1'
    )
    $hashes = @(foreach ($source in $sources) { (Get-FileHash -LiteralPath (Get-LabPath $source) -Algorithm SHA256).Hash })
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($hasher.ComputeHash($Utf8.GetBytes(($hashes -join '\n')))).Replace('-','') }
    finally { $hasher.Dispose() }
}

function Assert-LabAlertingOffline {
    param([string]$RunId)
    $proof = Get-Content -LiteralPath (Get-LabPath "runtime/$RunId/evidence/AlertingOffline.json") -Raw | ConvertFrom-Json
    if (!$proof.Passed -or $proof.RunId -ne $RunId -or $proof.SourceSha256 -ne (Get-LabAlertingBuildStamp)) {
        throw 'A passing offline checkpoint for the current alerting sources is required.'
    }
}

function Test-LabPowerEvent {
    param([datetime]$Since)
    foreach ($filter in @(
        @{LogName='System'; ProviderName='Microsoft-Windows-Kernel-Power'; Id=42,107,506,507; StartTime=$Since},
        @{LogName='System'; ProviderName='Microsoft-Windows-Power-Troubleshooter'; Id=1; StartTime=$Since}
    )) {
        try {
            if (Get-WinEvent -FilterHashtable $filter -MaxEvents 1 -ErrorAction Stop) { return $true }
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
        }
    }
    $false
}
