import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, rmdirSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const common = fileURLToPath(new URL('../scripts/NativeLab.Common.ps1', import.meta.url));
const shutdown = fileURLToPath(new URL('../scripts/Stop-NativeLab.ps1', import.meta.url));
const literal = value => "'" + value.replaceAll("'", "''") + "'";

test('validates identity and stops the four verified fixtures in dependency order', t => {
    const directory = mkdtempSync(join(tmpdir(), 'native-lifecycle-test-'));
    t.after(() => {
        for (const name of readdirSync(directory)) unlinkSync(join(directory, name));
        rmdirSync(directory);
    });
    const script = `
        $ErrorActionPreference='Stop'
        $ProgressPreference='SilentlyContinue'
        $NativeLabSourceDirectory=Split-Path -Parent ${literal(common)}
        . ([scriptblock]::Create([IO.File]::ReadAllText(${literal(common)})))
        $start=[DateTime]::UtcNow
        $state=[pscustomobject]@{Pid=11;Executable='C:\\fixture\\prometheus.exe';StartTicks=$start.Ticks.ToString();Service='prometheus'}
        $global:mockProcess=[pscustomobject]@{Path=$state.Executable;StartTime=$start}
        function Get-Process { param($Id,$ErrorAction) $global:mockProcess }
        $null=Get-LabProcess $state
        $global:mockProcess.Path='C:\\fixture\\other.exe'
        $rejected=$false
        try { $null=Get-LabProcess $state } catch { $rejected=$true }
        if (!$rejected) { throw 'Wrong process executable was accepted.' }
        $global:mockProcess.Path=$state.Executable
        $global:mockProcess.StartTime=$start.AddSeconds(1)
        $rejected=$false
        try { $null=Get-LabProcess $state } catch { $rejected=$true }
        if (!$rejected) { throw 'Reused process ID was accepted.' }
        $global:fixtureDir=${literal(directory)}
        $global:shutdownOrder=[Collections.Generic.List[string]]::new()
        foreach($service in 'grafana','prometheus','alertmanager','webhook') {
            [IO.File]::WriteAllText((Join-Path $global:fixtureDir "$service.json"), '{}')
        }
        function Get-LabPath { param($Path) $global:fixtureDir }
        function Assert-LabStandardUser {}
        function Assert-LabPrivateAcl {}
        function Assert-LabPorts {}
        function Assert-LabNoCluster {}
        function Get-LabState { param($RunId,$Service) [pscustomobject]@{Service=$Service;Pid=1} }
        function Get-LabProcess {
            param($State)
            $process=[pscustomobject]@{Name=$State.Service}
            $process | Add-Member ScriptMethod WaitForExit {
                if (!(Test-Path -LiteralPath (Join-Path $global:fixtureDir "$($this.Name).stop"))) { throw 'Stop marker missing.' }
                $global:shutdownOrder.Add($this.Name)
                $true
            }
            $process
        }
        $body=[IO.File]::ReadAllText(${literal(shutdown)}) -replace '(?m)^\\. "\\$PSScriptRoot/NativeLab\\.Common\\.ps1"\\r?\\n',''
        $null=& ([scriptblock]::Create($body)) -RunId '20261209-000000-00000000'
        if (($global:shutdownOrder -join ',') -cne 'grafana,prometheus,alertmanager,webhook') {
            throw 'Ordered shutdown did not follow dependency order.'
        }
    `;
    const result = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand',
        Buffer.from(script, 'utf16le').toString('base64')], { windowsHide: true, encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr || result.error?.message);
});
