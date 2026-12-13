[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('^\d{8}-\d{6}-[a-f0-9]{8}$')][string]$RunId,
    [ValidateSet('All','Grafana')][string]$Service='All')
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/NativeLab.Common.ps1"
Assert-LabStandardUser
$directory = Get-LabPath "runtime/$RunId/process-state"
Assert-LabPrivateAcl $directory
foreach ($name in 'grafana','prometheus','alertmanager','webhook') {
    if ($Service -eq 'Grafana' -and $name -ne 'grafana') { continue }
    if (!(Test-Path -LiteralPath (Join-Path $directory "$name.json") -PathType Leaf)) { continue }
    $state = Get-LabState $RunId $name
    if (!(Get-Process -Id $state.Pid -ErrorAction SilentlyContinue)) { continue }
    $p = Get-LabProcess $state
    $request = Join-Path $directory "$name.stop"
    if (!(Test-Path -LiteralPath $request -PathType Leaf)) {
        try {
            $stream = [IO.File]::Open($request, 'CreateNew', 'Write', 'Read')
            $stream.Dispose()
        } catch [IO.IOException] {
            if (!(Test-Path -LiteralPath $request -PathType Leaf)) { throw }
        }
    }
    if (!$p.WaitForExit(25000)) { throw "Verified $name process has not exited. Check its dedicated console." }
    [pscustomobject]@{Service=$name;ProcessId=$state.Pid;Exited=$true}
}
if ($Service -eq 'All') {
    Assert-LabPorts
    if (Test-Path -LiteralPath (Join-Path $directory 'alertmanager.json')) { Assert-LabNoCluster }
}
else {
    if (@(Get-LabListeners | Where-Object LocalPort -eq 3000).Count) { throw 'Port 3000 still has a listener.' }
}
