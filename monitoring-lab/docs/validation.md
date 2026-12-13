# Validation runbook

Phase 2 ends after offline validation. The runtime steps below require explicit approval for Docker Desktop startup, the Prometheus image pull, and the pilot containers. Run blocks in order from the project directory in Windows PowerShell. Stop on any nonzero Docker exit code or failed checkpoint. Keep the rollback commands available in a second terminal.

## Resource gates

| Stage | Gate or stop condition |
|---|---|
| Docker startup and first pull | At least 3 GiB available RAM before Desktop starts and at least 15 GiB free on C: before Desktop and before the first pull. Repeat the measurements when Desktop is idle. Before any pull, confirm projected C: free space after extraction and temporary growth stays above 12 GiB. Phase 1 allowed 3 GiB for incremental images, data, logs, and extraction, excluding WSL swap and unrelated growth. |
| Add a service after stabilization | At least 2.5 GiB available RAM and 12 GiB free on C:, plus free space in the Docker filesystem. Apply the pause gate if C: is at 12 GiB. |
| Pause expansion | Available RAM below 2 GiB, C: free space at or below 12 GiB, or TSDB above 512 MiB. Check sustained paging, cardinality, VHDX growth, swap, and logs. |
| Stop or roll back | Available RAM below 1.5 GiB for two minutes or below 1 GiB at any sample, paging that degrades responsiveness, a lab OOM kill or repeated crash, or C: reaching 11 GiB free or trending toward its 10 GiB floor. Stop immediately for any unintended non-loopback listener. |

## Baseline and engine checkpoint

Define the observation functions and take a five-minute baseline. Eleven samples at 30-second intervals span approximately five minutes. Committed memory, commit limit, and pages input per second give context for the available memory reading.

```powershell
# Run from the monitoring-lab directory.

function Get-LabHostSample {
    $memory = Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory -ErrorAction Stop
    [pscustomobject]@{
        Time = Get-Date -Format o
        AvailableMiB = $memory.AvailableMBytes
        CommittedMiB = [math]::Round($memory.CommittedBytes / 1MB)
        CommitLimitMiB = [math]::Round($memory.CommitLimit / 1MB)
        PagesInputPerSec = $memory.PagesInputPersec
        CFreeGiB = [IO.DriveInfo]::new('C:\').AvailableFreeSpace / 1GB
    }
}

function Watch-LabResources([int]$Minutes, [string]$ContainerId) {
    $end = (Get-Date).AddMinutes($Minutes)
    do {
        Get-LabHostSample | Format-List
        if ($ContainerId) {
            docker stats --no-stream --format 'table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.PIDs}}' $ContainerId
            docker inspect --format 'status={{.State.Status}} oom={{.State.OOMKilled}} restarts={{.RestartCount}}' $ContainerId
        }
        $remaining = ($end - (Get-Date)).TotalSeconds
        if ($remaining -le 0) { break }
        Start-Sleep -Seconds ([math]::Ceiling([math]::Min(30, $remaining)))
    } while ($true)
}

docker compose -p monitoring-lab config --quiet
Get-NetTCPConnection -State Listen | Where-Object LocalPort -in 3000,9090
Watch-LabResources -Minutes 5
```

If either port is in use, pause. Check the baseline against the gates and obtain approval before running the start block. In the engine check, confirm the active context is the local Desktop Linux context, the endpoint is a Windows named pipe for that engine, and the server is Linux amd64 (or `x86_64`). Require Docker Engine 28 or newer for the loopback publishing behavior described in the Docker documentation. Use a shell without a `DOCKER_HOST` or `DOCKER_CONTEXT` override. Inspect the output before pulling anything. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/)

```powershell
docker desktop start
docker desktop status
docker context show
docker context inspect desktop-linux --format '{{.Endpoints.docker.Host}}'
docker version
docker info --format 'OS={{.OSType}} arch={{.Architecture}} server={{.ServerVersion}} memory={{.MemTotal}} cpus={{.NCPU}}'
docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}'
docker system df
docker ps -a --filter 'label=com.docker.compose.project=monitoring-lab'
docker network ls --filter 'label=com.docker.compose.project=monitoring-lab'
docker volume ls --filter 'label=com.docker.compose.project=monitoring-lab'
Watch-LabResources -Minutes 5
```

Pause if unrelated workloads start, another project already uses these resource names, the local engine cannot be verified, or the resource readings fail a gate. Leave unrelated workloads to their owner. Inspect available Docker filesystem capacity after the first launch, when the Linux data volume can be inspected with the local Prometheus image.

## Prometheus pull, config check, and startup

With the pull authorized and the first-pull disk gate satisfied, pull only Prometheus. Confirm the image appears locally and recheck host headroom. The next command runs the selected image's `promtool` with the project config and rules mounted. The disposable container is scoped to this project, has no published ports, and is automatically removed when it exits. The file check does not exercise the server flags, so startup and the flags API are separate checks.

```powershell
docker compose -p monitoring-lab pull prometheus
if ($LASTEXITCODE -ne 0) { throw 'Prometheus image pull failed.' }
$promImage = docker compose -p monitoring-lab config --images prometheus
docker image inspect --format 'image={{.Id}} platform={{.Os}}/{{.Architecture}} size={{.Size}}' $promImage
Get-LabHostSample | Format-List

docker compose -p monitoring-lab run --rm --no-deps --pull never --entrypoint /bin/promtool prometheus check config /etc/prometheus/prometheus.yml
if ($LASTEXITCODE -ne 0) { throw 'Runtime promtool check failed.' }

docker compose -p monitoring-lab up -d --no-deps --pull never prometheus
if ($LASTEXITCODE -ne 0) { throw 'Prometheus failed to start.' }
$promId = docker compose -p monitoring-lab ps -q prometheus
if (!$promId) { throw 'No running Prometheus container.' }
docker compose -p monitoring-lab ps
docker inspect --format 'mem={{.HostConfig.Memory}} nanos={{.HostConfig.NanoCpus}} restart={{.HostConfig.RestartPolicy.Name}} logs={{json .HostConfig.LogConfig}}' $promId
docker port $promId 9090/tcp
Get-NetTCPConnection -State Listen | Where-Object LocalPort -eq 9090
docker compose -p monitoring-lab exec -T prometheus sh -c 'du -sk /prometheus; df -k /prometheus'
```

Expect 201,326,592 bytes, 500,000,000 NanoCPUs, restart policy `no`, and the configured log rotation. Confirm the Docker mapping is `127.0.0.1:9090` and investigate any non-loopback listener immediately under the rollback rules. `du -sk` reports TSDB usage in KiB and `df -k` shows the backing filesystem's free space. Pause if the filesystem cannot be measured or lacks the planned storage headroom.

## Readiness, scrape, and observations

Use these commands after the service starts. Readiness can precede the first scrape. Retry the targets and query commands after one 60-second interval if the first scrape has not happened yet.

```powershell
$promUrl = 'http://127.0.0.1:9090'
(Invoke-WebRequest -UseBasicParsing "$promUrl/-/ready" -TimeoutSec 5).StatusCode
(Invoke-RestMethod "$promUrl/api/v1/targets" -TimeoutSec 5).data.activeTargets |
    Select-Object scrapeUrl, health, lastError
$up = [uri]::EscapeDataString('up{job="prometheus"}')
(Invoke-RestMethod "$promUrl/api/v1/query?query=$up" -TimeoutSec 5).data.result |
    ConvertTo-Json -Depth 6
$flags = (Invoke-RestMethod "$promUrl/api/v1/status/flags" -TimeoutSec 5).data
$flags | Select-Object 'query.max-concurrency','query.max-samples','query.timeout'
(Invoke-RestMethod "$promUrl/api/v1/status/config" -TimeoutSec 5).data.yaml

Watch-LabResources -Minutes 30 -ContainerId $promId
docker compose -p monitoring-lab logs --tail 100 prometheus
docker compose -p monitoring-lab exec -T prometheus sh -c 'du -sk /prometheus; df -k /prometheus'
Watch-LabResources -Minutes 100 -ContainerId $promId
docker compose -p monitoring-lab logs --tail 100 prometheus
docker compose -p monitoring-lab exec -T prometheus sh -c 'du -sk /prometheus; df -k /prometheus'
(Invoke-RestMethod "$promUrl/api/v1/status/tsdb" -TimeoutSec 5).data.headStats
```

Expect HTTP 200, one healthy self-target, one `up` series with sample value `1`, and the configured query flags. Review resource samples as they appear and interrupt observation to roll back when a stop condition fires. Check TSDB size and guest free space at the initial and later checkpoints. Observe through the first approximately two-hour TSDB cycle. If logs and storage do not yet show a successful head compaction or block write, extend observation while the gates hold. Recheck readiness and the self-scrape after that cycle. Record OOM state, restarts, paging trends, host disk growth, and TSDB growth before proposing the next stage.

## Separate Grafana checkpoint

Require a successful Prometheus pilot and separate Grafana approval. Reapply the service-addition and pull gates and recheck port 3000. Create the local secret according to the [credential instructions](../README.md#grafana-credentials) before the approved Grafana startup. At that later checkpoint, verify the mounted password file is readable by Grafana, administrator login works, anonymous requests cannot access dashboards, all seven panels render, and the Windows mapping is loopback-only. Check limits, resource use, and stability under a representative dashboard session for at least 30 minutes and recheck retention and storage growth after a 24-hour soak.
