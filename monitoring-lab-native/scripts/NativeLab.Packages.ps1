function Get-LabCheckpoint {
    param([string]$RunId, [string]$Mode, [switch]$Current)
    $files = Get-ChildItem -LiteralPath (Get-LabPath "runtime/$RunId/evidence") -File -Filter "$Mode-*.json" |
        Where-Object BaseName -match ('^' + [regex]::Escape($Mode) + '-\d{8}T\d{9}Z$') |
        Sort-Object Name -Descending
    $latest = $files | Select-Object -First 1
    if (!$latest) { throw "Missing $Mode checkpoint." }
    $proof = Get-Content -LiteralPath $latest.FullName -Raw | ConvertFrom-Json
    if (!$proof.Passed -or $proof.Mode -ne $Mode -or $proof.RunId -ne $RunId) {
        throw "Latest $Mode checkpoint did not pass."
    }
    if ($Current) {
        $finished = [datetime]::Parse($proof.Finished).ToUniversalTime()
        if (Test-LabPowerEvent $finished.ToLocalTime()) { throw "Power transition after $Mode checkpoint." }
        # Fresh point measurements are required even when a historical baseline is still usable.
        if (([datetime]::UtcNow - $finished).TotalMinutes -gt 30) { throw "$Mode checkpoint needs a fresh baseline." }
    }
    $proof
}

function Assert-LabAlertingAdmission {
    param([string]$RunId, [string]$Mode, [string[]]$Services)
    $gate = Get-LabCheckpoint $RunId $Mode -Current
    if (!$gate.Alerting -or $gate.ContinuousSeconds -lt 300 -or @($gate.Processes | Where-Object { $_ }).Count -ne @($Services).Count) {
        throw 'A matching five-minute alerting admission checkpoint is required.'
    }
    foreach ($service in $Services) {
        $state = Get-LabState $RunId $service
        $null = Get-LabProcess $state
        $matches = @($gate.Processes | Where-Object { $_.Service -eq $service -and $_.StartTicks -eq $state.StartTicks -and $_.Pid -eq $state.Pid })
        if ($matches.Count -ne 1) { throw 'Alerting admission process identity changed.' }
    }
}

function Assert-LabPrometheusCheckpoint {
    param([string]$RunId, [switch]$Admission)
    $prom = Get-LabState $RunId prometheus
    $null = Get-LabProcess $prom
    $runtime = Get-LabCheckpoint $RunId Prometheus
    if (!$runtime.DurableBlock -or $runtime.ContinuousSeconds -lt 1800 -or
        $runtime.Processes[0].StartTicks -ne $prom.StartTicks) {
        throw 'Prometheus runtime and durable block evidence does not match the live process.'
    }
    if ($Admission) {
        $gate = Get-LabCheckpoint $RunId GrafanaAdmission -Current
        if ($gate.ContinuousSeconds -lt 300 -or $gate.Processes[0].StartTicks -ne $prom.StartTicks) {
            throw 'Grafana admission does not match the live Prometheus process.'
        }
    }
    $prom
}

function Confirm-LabArchivePath {
    param([string]$Name)
    $path = $Name.TrimEnd('/')
    if (!$path -or $Name -match '[\x00-\x1f\x7f\\:*?"<>|]' -or $Name.StartsWith('/')) {
        throw 'Unsafe archive member path.'
    }
    foreach ($part in $path.Split('/')) {
        if (!$part -or $part.EndsWith(' ') -or $part.EndsWith('.') -or
            $part -match '^(CON|PRN|AUX|NUL|COM[1-9\u00B9\u00B2\u00B3]|LPT[1-9\u00B9\u00B2\u00B3]|CONIN\$|CONOUT\$)(\.|$)') {
            throw 'Unsafe Windows archive member name.'
        }
    }
    $path
}

function Assert-LabArchiveEntries {
    param([object[]]$Entries)
    if (!$Entries.Count) { throw 'Archive is empty.' }
    $seen = [Collections.Generic.Dictionary[string,bool]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $Entries) {
        $name = Confirm-LabArchivePath $entry.Name
        if ($seen.ContainsKey($name)) { throw 'Archive member would overwrite another entry.' }
        $seen.Add($name, $entry.Directory)
    }
    foreach ($name in $seen.Keys) {
        $parent = [IO.Path]::GetDirectoryName($name)
        while ($parent) {
            $normalized = $parent.Replace('\','/')
            if ($seen.ContainsKey($normalized) -and !$seen[$normalized]) { throw 'Archive entry is nested below a file.' }
            $parent = [IO.Path]::GetDirectoryName($parent)
        }
    }
}

function Assert-LabAmd64 {
    param([string]$Executable)
    $stream = [IO.File]::OpenRead($Executable)
    $reader = [IO.BinaryReader]::new($stream)
    try {
        if ($reader.ReadUInt16() -ne 0x5A4D -or $stream.Length -lt 64) { throw 'Missing DOS signature.' }
        $stream.Position = 60
        $offset = $reader.ReadUInt32()
        if ($offset -gt $stream.Length - 6) { throw 'Invalid PE offset.' }
        $stream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne 0x8664) {
            throw 'Executable is not Windows AMD64 PE.'
        }
    } finally { $reader.Dispose() }
}

function Assert-LabArchiveIdentity {
    param($Pin, [string]$Path)
    if (!(Test-Path -LiteralPath $Path -PathType Leaf) -or (Get-Item -LiteralPath $Path).Length -ne $Pin.bytes -or
        (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $Pin.sha256) {
        throw 'Archive size or SHA-256 does not match the approved pin.'
    }
}

function Get-LabPackage {
    param([ValidateSet('prometheus','grafana','alertmanager')][string]$Service)
    $pins = Get-Content -LiteralPath (Get-LabPath 'packages.lock.json') -Raw | ConvertFrom-Json
    $pin = $pins.$Service
    Assert-LabArchiveIdentity $pin (Get-LabPath "downloads/$($pin.archive)")
    $distribution = Get-LabPath "bin/$($pin.directory)"
    Assert-LabPrivateAcl $distribution
    $proof = Get-Content -LiteralPath (Join-Path $distribution 'native-integrity.json') -Raw | ConvertFrom-Json
    if ($proof.ArchiveSha256 -ne $pin.sha256) { throw 'Invalid extraction record.' }
    foreach ($name in $pin.executables) {
        $file = Get-LabPath "bin/$($pin.directory)/$name"
        Assert-LabAmd64 $file
        $matches = @($proof.Executables | Where-Object Name -eq $name)
        if ($matches.Count -ne 1 -or (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $matches[0].Sha256) {
            throw 'Executable changed after extraction.'
        }
    }
    [pscustomobject]@{ Pin = $pin; Home = $distribution; Executable = Get-LabPath "bin/$($pin.directory)/$($pin.executables[0])" }
}

function Invoke-LabBinaryCheck {
    param([string]$Executable, [string[]]$Arguments)
    $settings = [Diagnostics.ProcessStartInfo]::new($Executable)
    $settings.UseShellExecute = $false
    $settings.RedirectStandardOutput = $true
    $settings.RedirectStandardError = $true
    $settings.CreateNoWindow = $true
    $settings.Arguments = ($Arguments | ForEach-Object {
        if ($_ -match '["\r\n]' -or $_.EndsWith('\')) { throw 'Unsupported native validation argument.' }
        '"' + $_ + '"'
    }) -join ' '
    $process = [Diagnostics.Process]::Start($settings)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(15000)) { $process.Kill(); throw 'Native binary validation timed out.' }
        $output = ($stdout.GetAwaiter().GetResult() + $stderr.GetAwaiter().GetResult()).Trim()
        if ($process.ExitCode) { throw "Native binary validation failed: $output" }
        $output
    } finally { $process.Dispose() }
}

function Install-LabArchive {
    param([ValidateSet('prometheus','grafana','alertmanager')][string]$Service, [string]$RunId)
    Assert-LabStandardUser
    $alerting = $Service -eq 'alertmanager'
    if ($Service -eq 'grafana') {
        $prom = Assert-LabPrometheusCheckpoint $RunId -Admission
        Assert-LabPorts @{9090=[int]$prom.Pid}
    } else {
        $gate = Get-LabCheckpoint $RunId Preflight -Current
        if ($gate.ContinuousSeconds -lt 300) { throw 'Preflight must span five continuous minutes.' }
        if ($alerting -and !$gate.Alerting) { throw 'Alertmanager acquisition requires an alerting preflight.' }
        Assert-LabPorts
        if (@(Get-LabRelevantProcesses | Where-Object ProcessName -in 'prometheus','promtool','grafana','grafana-server','alertmanager').Count) {
            throw 'Competing monitoring process present.'
        }
    }
    $null = New-LabPrivateDirectory downloads
    $null = New-LabPrivateDirectory bin
    $pins = Get-Content -LiteralPath (Get-LabPath 'packages.lock.json') -Raw | ConvertFrom-Json
    $pin = $pins.$Service
    $archive = Get-LabPath "downloads/$($pin.archive)"
    $destination = Get-LabPath "bin/$($pin.directory)"
    if (Test-Path -LiteralPath $destination) { throw 'Version destination already exists. Verify the retained package instead.' }
    $before = Get-LabHostSample
    $remaining = Get-LabRemainingReservation -Alerting:$alerting
    Assert-LabResource $before 3072 -Acquisition -Remaining $remaining
    if (!(Test-Path -LiteralPath $archive)) {
        $partial = Get-LabPath ("downloads/" + [guid]::NewGuid().ToString('N') + '.partial')
        # Retain interrupted or mismatched downloads under the unique partial name.
        Invoke-WebRequest -UseBasicParsing -Uri $pin.url -OutFile $partial -ErrorAction Stop
        Assert-LabArchiveIdentity $pin $partial
        [IO.File]::Move($partial, $archive)
    }
    Assert-LabArchiveIdentity $pin $archive
    $afterDownload = Get-LabHostSample
    $remainingAfterDownload = Get-LabRemainingReservation -Alerting:$alerting
    Assert-LabResource $afterDownload 3072 -Acquisition:$alerting -Remaining $remainingAfterDownload
    $stagingName = 'downloads/staging-' + [guid]::NewGuid().ToString('N')
    $staging = New-LabPrivateDirectory $stagingName
    $archiveLock = [IO.File]::Open($archive, 'Open', 'Read', 'Read')
    try {
        Assert-LabArchiveIdentity $pin $archive
        if ($pin.archive.EndsWith('.zip')) {
            Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem
            $zip = [IO.Compression.ZipFile]::OpenRead($archive)
            try {
                $entries = @(foreach ($entry in $zip.Entries) {
                    $attributes = $entry.ExternalAttributes
                    $type = ($attributes -shr 16) -band 0xF000
                    $directory = $entry.FullName.EndsWith('/')
                    if (($attributes -band 0x400) -or ($type -notin 0,0x8000,0x4000) -or
                        ($type -eq 0x4000 -and !$directory) -or ($type -eq 0x8000 -and $directory)) {
                        throw 'Archive contains a link, reparse point, or unsupported member.'
                    }
                    [pscustomobject]@{Name=$entry.FullName;Directory=$directory}
                })
                Assert-LabArchiveEntries $entries
                if ($alerting -and (($zip.Entries | Measure-Object Length -Sum).Sum + $pin.bytes -gt 256MB)) {
                    throw 'Alertmanager archive and expansion exceed their 256 MiB reservation.'
                }
                [IO.Compression.ZipFileExtensions]::ExtractToDirectory($zip, $staging)
            } finally { $zip.Dispose() }
        } else {
            $tar = Join-Path $env:SystemRoot 'System32/tar.exe'
            $names = @(& $tar -tf $archive)
            if ($LASTEXITCODE) { throw 'Unable to list gzip tar members.' }
            $details = @(& $tar -tvf $archive)
            if ($LASTEXITCODE -or $names.Count -ne $details.Count) { throw 'Tar member listing mismatch.' }
            $entries = @(for ($i=0; $i -lt $names.Count; $i++) {
                if ($details[$i] -notmatch '^[d-][rwxstST-]{9}\s' -or
                    !$details[$i].EndsWith(' ' + $names[$i], [StringComparison]::Ordinal)) {
                    throw 'Tar link, special member, or ambiguous member listing.'
                }
                [pscustomobject]@{Name=$names[$i];Directory=$details[$i][0] -eq 'd'}
            })
            Assert-LabArchiveEntries $entries
            & $tar -xkf $archive -C $staging
            if ($LASTEXITCODE) { throw 'Tar extraction failed. Staging was retained.' }
        }
    } finally { $archiveLock.Dispose() }
    $expandedBytes = Get-LabTreeBytes $stagingName
    $top = @(Get-ChildItem -LiteralPath $staging -Force)
    if ($top.Count -ne 1 -or !$top[0].PSIsContainer) { throw 'Expected one top-level distribution directory.' }
    $source = $top[0].FullName
    $manifest = @(foreach ($name in $pin.executables) {
        $file = Join-Path $source $name
        Assert-LabAmd64 $file
        [pscustomobject]@{Name=$name;Sha256=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash}
    })
    $afterExtraction = Get-LabHostSample
    Assert-LabResource $afterExtraction 3072 -Acquisition:$alerting -Remaining ([Math]::Max(0L, $remainingAfterDownload - $expandedBytes))
    $proof = [pscustomobject]@{
        ArchiveSha256=$pin.sha256; ArchiveBytes=$pin.bytes; ExpandedBytes=$expandedBytes; Executables=$manifest
        Before=$before; AfterDownload=$afterDownload; AfterExtraction=$afterExtraction
    }
    $record = Join-Path $source 'native-integrity.json'
    if (Test-Path -LiteralPath $record) { throw 'Unexpected extraction metadata collision.' }
    [IO.File]::WriteAllText($record, ($proof | ConvertTo-Json -Depth 7), $Utf8)
    if (Test-Path -LiteralPath $destination) { throw 'Version destination appeared during extraction.' }
    Move-Item -LiteralPath $source -Destination $destination -ErrorAction Stop
    $proof
}
