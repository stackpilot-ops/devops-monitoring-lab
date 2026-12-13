<#
.SYNOPSIS
Verifies the three private alerting credentials, or creates them with -Generate.
.DESCRIPTION
Run as the lab's standard Windows user under the current execution policy.
Use an existing, trusted local bcryptjs installation. Creation refuses to replace
any of the three target files. The command reports only a readiness status.
#>
[CmdletBinding()]
param(
    [switch]$Generate,
    [string]$BcryptModule = (Join-Path $env:USERPROFILE '.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/bcryptjs')
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/NativeLab.Common.ps1"
Assert-LabStandardUser

$secrets = Get-LabPath 'secrets'
Assert-LabPrivateAcl $secrets
$names = @('alertmanager-prometheus-password.txt', 'alertmanager-prometheus.htpasswd', 'webhook-bearer.txt')
foreach ($name in $names) {
    & git -C $NativeRoot check-ignore -q -- "secrets/$name"
    if ($LASTEXITCODE -ne 0) { throw 'An alerting credential path is missing from Git exclusions.' }
    $tracked = @(& git -C $NativeRoot ls-files -- "secrets/$name")
    if ($LASTEXITCODE -ne 0 -or $tracked.Count) { throw 'An alerting credential path is tracked or Git could not check it.' }
}
$paths = @($names | ForEach-Object { Get-LabPath "secrets/$_" })
$existing = @($paths | Where-Object { Test-Path -LiteralPath $_ })
if ($Generate -and $existing.Count) { throw 'Creation stopped because at least one alerting credential already exists.' }
if (!$Generate -and $existing.Count -ne $names.Count) { throw 'At least one required alerting credential is missing.' }

$module = (Resolve-Path -LiteralPath $BcryptModule).Path
$metadata = Get-Content -LiteralPath (Join-Path $module 'package.json') -Raw | ConvertFrom-Json
if ($metadata.name -cne 'bcryptjs') { throw 'The supplied path is not a local bcryptjs package.' }
$node = (Get-Command node.exe -CommandType Application -ErrorAction Stop).Source
$program = @'
'use strict';
const { randomBytes } = require('node:crypto');
const { readFileSync, writeFileSync } = require('node:fs');
const { join } = require('node:path');
const [modulePath, directory, operation] = process.argv.slice(2);
const paths = [
    'alertmanager-prometheus-password.txt',
    'alertmanager-prometheus.htpasswd',
    'webhook-bearer.txt',
].map(name => join(directory, name));

try {
    const bcrypt = require(modulePath);
    if (operation === 'generate') {
        const password = randomBytes(48).toString('base64url');
        const bearer = randomBytes(48).toString('base64url');
        const hash = bcrypt.hashSync(password, 12);
        const values = [password, 'prometheus:' + hash, bearer];
        paths.forEach((path, index) => {
            writeFileSync(path, values[index], { encoding: 'utf8', flag: 'wx', mode: 0o600, flush: true });
        });
    }

    const [password, entry, bearer] = paths.map(path => readFileSync(path, 'utf8'));
    const token = /^[A-Za-z0-9_-]{64}(?![\s\S])/;
    const record = /^prometheus:(\$2[aby]\$12\$[./A-Za-z0-9]{53})(?![\s\S])/;
    const hash = record.exec(entry)?.[1];
    if (!token.test(password) || !token.test(bearer) || password === bearer ||
        !hash || bcrypt.getRounds(hash) !== 12 || !bcrypt.compareSync(password, hash)) {
        process.exitCode = 1;
    }
} catch {
    process.exitCode = 1;
}
'@

function Invoke-PrivateCredentialCheck {
    param([string]$Directory, [ValidateSet('generate','verify')][string]$Operation)
    $settings = [Diagnostics.ProcessStartInfo]::new()
    $settings.FileName = $node
    $settings.UseShellExecute = $false
    $settings.CreateNoWindow = $true
    $settings.RedirectStandardInput = $true
    $settings.RedirectStandardOutput = $true
    $settings.RedirectStandardError = $true
    $arguments = foreach ($argument in $module, $Directory, $Operation) {
        if ($argument -match '["\r\n]' -or $argument.EndsWith('\')) { throw 'Unsupported local credential helper path.' }
        '"' + $argument + '"'
    }
    $settings.Arguments = '- ' + ($arguments -join ' ')
    foreach ($variable in @($settings.EnvironmentVariables.Keys)) {
        if ($variable -match '^(NODE_|HTTP_PROXY$|HTTPS_PROXY$|ALL_PROXY$)') { $settings.EnvironmentVariables.Remove($variable) }
    }
    $process = [Diagnostics.Process]::Start($settings)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        $process.StandardInput.Write($program)
        $process.StandardInput.Close()
        if (!$process.WaitForExit(30000)) {
            $process.Kill()
            $null = $process.WaitForExit(5000)
            throw 'The private credential helper timed out.'
        }
        if ($process.ExitCode -ne 0 -or $stdout.GetAwaiter().GetResult().Length -or $stderr.GetAwaiter().GetResult().Length) {
            throw 'The private credential helper failed. Its output was withheld.'
        }
    } finally { $process.Dispose() }
}

if ($Generate) {
    $stage = New-LabPrivateDirectory ('secrets/credential-stage-' + [guid]::NewGuid().ToString('N'))
    Invoke-PrivateCredentialCheck $stage generate
    foreach ($name in $names) { Assert-LabPrivateAcl (Join-Path $stage $name) }
    if (@($paths | Where-Object { Test-Path -LiteralPath $_ }).Count) {
        throw 'Creation stopped because a target appeared while credentials were staged.'
    }
    for ($index = 0; $index -lt $paths.Count; $index++) {
        [IO.File]::Move((Join-Path $stage $names[$index]), $paths[$index])
    }
    [IO.Directory]::Delete($stage)
}
foreach ($path in $paths) { Assert-LabPrivateAcl $path }
Invoke-PrivateCredentialCheck $secrets verify
'Ready. Credential formats, Windows ACLs, bcrypt pairing, and Git exclusions verified.'
