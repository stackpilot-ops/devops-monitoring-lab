# Rollback

Run from the project directory, with the local Docker Desktop Linux context verified.

## Stop the latest stage

For the initial Prometheus pilot:

```powershell
docker compose -p monitoring-lab stop prometheus
```

If Grafana was the last approved addition:

```powershell
docker compose -p monitoring-lab --profile grafana stop grafana
```

If pressure persists, stop the entire project. Restore the last reviewed project configuration and rerun `docker compose -p monitoring-lab --profile grafana config --quiet` before restarting any service after approval.

```powershell
docker compose -p monitoring-lab --profile grafana stop
docker compose -p monitoring-lab --profile grafana ps -a
Get-NetTCPConnection -State Listen | Where-Object LocalPort -in 3000,9090
Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory |
    Select-Object AvailableMBytes, CommittedBytes, CommitLimit, PagesInputPersec
[IO.DriveInfo]::new('C:\').AvailableFreeSpace / 1GB
```

## Optional project teardown

If removal of the lab's containers and bridge is needed, use `docker compose -p monitoring-lab --profile grafana down` with no volume, image, or orphan-removal flags. The default operation preserves named volumes and images. Confirm the lab's container and listener state after teardown. Report any existing unrelated listener separately.

If Desktop was started solely for the approved pilot and no unrelated workload depends on it, `docker desktop stop` returns Desktop to its previous stopped state. Preserve the existing Docker and WSL data, and leave the existing VMs alone. Virtual disk allocation can persist after the project stops. Remeasure C: free space instead of assuming it was reclaimed.
