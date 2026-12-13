# Native lab validation

Use this procedure in an attended, authorized pilot. Commands below are run from the native project directory in separate standard-user Windows PowerShell consoles. Respect the current PowerShell execution policy. If direct script invocation is unavailable, have the operator provide an approved invocation path under the existing policy before a live test. Verified inline read-only commands can collect evidence with the policy in place.

Phase 3D used an explicitly reviewed interactive invocation in the tool's Windows terminal, with the installed execution policy in place. If that path is authorized in a future dedicated console, load the three reviewed helper files and use the explicit entry-point dispatcher for the corresponding command.

    $NativeLabSourceDirectory = (Resolve-Path .\scripts).Path
    foreach ($helper in 'NativeLab.Common.ps1','NativeLab.Packages.ps1','NativeLab.Health.ps1') {
        $helperPath = Join-Path $NativeLabSourceDirectory $helper
        . ([scriptblock]::Create([IO.File]::ReadAllText($helperPath)))
    }
    Invoke-LabEntry Validate-NativeLab @{ Mode='Offline' }
    Invoke-LabEntry Observe-NativeLab @{ Mode='Preflight' }

Use the fresh run ID in each later console. For example, the foreground Prometheus command becomes `Invoke-LabEntry Start-NativeLab @{ Service='Prometheus'; RunId=$run }`. Use `Invoke-LabEntry Stop-NativeLab @{ RunId=$run }` for a project stop from a separate console. Review the project scripts before loading them.

## Resource gates

| Checkpoint | Gate |
|---|---|
| Before acquisition | Five continuous minutes with at least 3,072 MiB available RAM, C: at least 15 GiB, and C: and the project volume projected strictly above 12 GiB after the remaining 4 GiB peak allocation reservation. Credit only verified native archive and expansion allocations already present on the project volume. Check ports and competing workloads. |
| Prometheus start | At least 2,560 MiB available RAM, strictly above 12 GiB projected disk headroom, clear ports, standard-user token and verified package. |
| Grafana independent checkpoint | At least 3,072 MiB available RAM throughout a fresh five-minute Prometheus baseline, after 30 continuous minutes of Prometheus validation and a new durable block. Repeat resource checks before acquisition, after extraction, and immediately before startup. The 15 GiB acquisition floor still applies. |
| Pause expansion | Available RAM below 2 GiB, C: at or below 12 GiB, or TSDB above 512 MiB. |
| Roll back | RAM below 1.5 GiB for two minutes or below 1 GiB at a sample, paging that degrades responsiveness, a lab OOM or repeated crash, C: at 11 GiB or trending toward its 10 GiB floor, or any unintended non-loopback listener. Grafana stops first when it contributes to pressure. |

The 6 GiB RAM and 25 GiB C: preparation targets are preferred. Check system power events and sample gaps. Any confirmed sleep, resume, or gap greater than 60 seconds invalidates the continuous window. Restore health and host resources before starting a fresh window. Keep observations attended, including while waiting for TSDB block creation.

## Prometheus

    .\scripts\Validate-NativeLab.ps1 -Mode Offline
    .\scripts\Observe-NativeLab.ps1 -Mode Preflight
    $run = '<RunId returned by the successful preflight>'
    .\scripts\Validate-NativeLab.ps1 -Mode AcquirePrometheus -RunId $run

Before acquisition, recheck publisher metadata and advisories and reconcile any change before using the locked artifact. Confirm the preflight proof and disk snapshots under the run's evidence directory. If a valid version has already been extracted, preserve it and let the launcher revalidate the archive and extracted binary hashes. An interrupted or invalid acquisition is preserved under its unique staging path.

In Prometheus's dedicated console, pass the same run ID and start the foreground supervisor.

    .\scripts\Start-NativeLab.ps1 -Service Prometheus -RunId $run

In the observation console, validate effective settings and run the observation.

    .\scripts\Validate-NativeLab.ps1 -Mode Prometheus -RunId $run
    .\scripts\Observe-NativeLab.ps1 -Mode Prometheus -RunId $run

Observe readiness, loopback and owning PID, a healthy target, raw ingestion counters, history and rate, Windows process CPU and resident bytes, and on-disk TSDB state. The rate checks can be pending during a ten-minute warm-up. The Prometheus runtime checkpoint requires at least 30 continuous healthy minutes and a new on-disk block with positive sample metadata, an index, and populated chunk files. Check the compaction and block-write log against the recorded block ID. The first block can require roughly two hours or longer at original TSDB settings. If the run must end, stop the pilot and preserve evidence. On a new approved attempt, use a fresh run ID and measure a new uninterrupted window. A retained block cannot satisfy the new-block test by itself.

## Grafana

Only proceed after Prometheus passes.

After an approved retry of a run that already passed native Prometheus and durable-block validation, take a fresh preflight and start the retained verified Prometheus build. After health and rate warm-up, run `Validate-NativeLab.ps1 -Mode RevalidatePrometheus -RunId $run -PriorRunId $prior`. This checks the current settings and queries and verifies either the retained block against the prior metadata hash or the matching write and retention events in the original run's logs. The resulting evidence references the earlier continuous window. If neither source can be confirmed, collect a new continuous observation and block proof. Then take the fresh Grafana admission window below and reverify the installed Grafana package before using it.

    .\scripts\Observe-NativeLab.ps1 -Mode GrafanaAdmission -RunId $run
    .\scripts\Validate-NativeLab.ps1 -Mode AcquireGrafana -RunId $run
    .\scripts\Validate-NativeLab.ps1 -Mode PrepareSecrets -RunId $run

Use the [credential instructions](../README.md#credentials) and a separate dedicated supervisor console for Grafana.

    .\scripts\Start-NativeLab.ps1 -Service Grafana -RunId $run

In the observation console, validate loopback ownership and inspect the effective Grafana settings with an authenticated local session. Confirm registration is disabled in the effective settings. Use a private browser to confirm protected dashboards require login and that the administrator can open Prometheus Self-Monitoring. In a separate validation console, enter the administrator credential at the secure prompt.

    .\scripts\Validate-NativeLab.ps1 -Mode Grafana -RunId $run -ObserveCombined

This checks SQLite, the provisioned datasource and actual dashboard, and compares all seven Grafana results with direct Prometheus queries at a common evaluation timestamp. It records per-process working set, private bytes, CPU, host memory, paging and disk, TSDB, SQLite and log growth at approximately 30-second intervals. Keep the actual dashboard open during the 30-minute continuous observation for representative refresh traffic. If the full archive does not contain a compatible Prometheus plugin, stop at validation and preserve evidence. Installing a separate plugin requires separate approval.

For an explicitly operator-prepared bootstrap credential that still matches the database, add `-UsePreparedCredential` to perform the same localhost sign-in directly from the ACL-checked file. The script keeps the password out of its arguments and output.

For screenshots, open the authenticated local dashboard, select a range that includes the validated traffic, and use Windows Snipping Tool once all panels populate. Capture the dashboard title and time range plus all seven panels, in overlapping captures if needed. Crop to Grafana content and redact any account, secret, identifier, or unrelated window before saving to the ignored run evidence directory.

The lifecycle Job Object is used only for ownership and close-time process cleanup. CPU and committed-memory Job Object limits are separate experiments. No such resource caps are configured by this implementation.
