# Native Alertmanager validation

The alerting profile adds Alertmanager at `127.0.0.1:9093` and the local webhook receiver at `127.0.0.1:19094`. Alertmanager clustering is disabled. Prometheus continues to use its existing TSDB and retention policy. The baseline profile remains `config/prometheus/prometheus.yml`. Use the standard-user supervisor and the existing [validation gates](validation.md#resource-gates).

## Acquisition and offline checks

Run the alerting preflight in a dedicated, attended PowerShell session under the installed execution policy. The [native validation guide](validation.md) describes the reviewed invocation route if direct script invocation is unavailable.

```powershell
.\scripts\Observe-NativeLab.ps1 -Mode Preflight -Alerting
# Set $run to the passing run ID printed by the observer.
.\scripts\Validate-NativeLab.ps1 -Mode AcquireAlertmanager -RunId $run
.\scripts\Validate-NativeLab.ps1 -Mode AlertingOffline -RunId $run
.\scripts\Validate-NativeLab.ps1 -Mode PrepareAlertingSecrets -RunId $run
```

Check the current publisher advisories before acquisition. The acquisition command checks stable release metadata against the lock before fetching the archive. It verifies the archive before extraction, checks the extracted executable identities, and leaves incomplete artifacts under unique staging paths. Reuse an already verified distribution by skipping acquisition and running the offline check with the current run ID.

The additional reservation is **512 MiB** before package credit. The ZIP and expanded distribution have a joint **256 MiB** envelope. The other **256 MiB** covers alerting state, event evidence, logs, configuration, and test evidence. The existing base reservation and runtime gates still apply. The webhook retains up to 256 sanitized events, including recent retry matches, in an atomically replaced file. The webhook caps the store at 1 MiB and retains only one staging file for the next snapshot. Alertmanager snapshots and logs stay project-local. Measure and report their growth during the live run.

## Operator credential checkpoint

Prepare these files in the private `monitoring-lab-native/secrets/` directory after the offline checks pass. Use the same non-elevated Windows account that runs the lab. The directory and files must be owned by that account and allow access only to that account, SYSTEM, and Administrators. Use single-line UTF-8 without a BOM. Keep permissions from the private directory when creating the files.

| File | Contents |
|---|---|
| `alertmanager-prometheus-password.txt` | A new randomly generated **32–64 character** password using letters, digits, underscore, or hyphen. |
| `alertmanager-prometheus.htpasswd` | One bcrypt entry for username **`prometheus`**, using the same password and bcrypt cost **12**. |
| `webhook-bearer.txt` | A separately generated **32–128 character** secret using letters, digits, underscore, or hyphen. |

Use your password manager or another trusted offline generator. Save the two secret files using a local editor or secure file-writing tool inside the private directory. Use an already trusted local bcrypt tool to write the htpasswd entry directly to its file. For example, if Apache's `htpasswd` is available, this command prompts for the password interactively and writes the entry without printing it. Run it from the native project directory and use `-c` only when creating the file for the first time.

```powershell
htpasswd -B -C 12 -c .\secrets\alertmanager-prometheus.htpasswd prometheus
```

Keep the password and token out of command arguments, chat, shell history, screenshots, and reports. The launcher checks ownership, ACLs, syntax, and distinct credential values, then generates a private Alertmanager web configuration from the bcrypt entry. Verify the bcrypt and password pairing through the authenticated API during startup. The existing Grafana credentials continue to apply. Stop at this checkpoint and obtain operator authorization before starting any services.

## Staged startup

Use a fresh passing acquisition preflight and the passing offline result for the chosen run ID. When resuming after a delay, take fresh resource measurements and rerun the standalone admission checkpoints. Launch each service in its own dedicated console using the same run ID. Perform each observation from a separate console.

| Before starting | Five-minute observe mode | Start parameters |
|---|---|---|
| Webhook | `WebhookAdmission` | `-Service Webhook` |
| Alertmanager | `AlertmanagerAdmission` | `-Service Alertmanager` |
| Prometheus | `PrometheusAdmission` | `-Service Prometheus -Profile Alerting` |
| Grafana | `GrafanaAdmission` | `-Service Grafana -Profile Alerting` |

Pass `-RunId $run` to each entry point. The supervisor checks resource availability before launch and again when the new listener is present. The staged observer verifies identity and health of each already admitted service. Before `GrafanaAdmission`, run `Validate-NativeLab.ps1 -Mode RevalidatePrometheus -RunId $run -PriorRunId 20261208-152104-6d381530` after Prometheus ingestion warms up. A fresh five-minute admission still applies to Grafana.

## Synthetic delivery tests

Use `-Synthetic` only for the test Prometheus start. The generated run-local group has two warning alerts sharing one group key, one critical alert, and one unclassified alert. It becomes pending, fires after one minute, and expires approximately twelve minutes after rendering. Its labels identify it as Phase 4B synthetic traffic.

1. Run `Validate-NativeLab.ps1 -Mode AlertingLive -RunId $run` during pending, firing, and resolution. It saves sanitized rule states, Alertmanager alert fingerprints, active API v2 destination, and delivery counters. Confirm it recorded HTTP 401 on unauthenticated Alertmanager API and receiver health requests. Use the receiver's persisted event store to establish firing and resolved delivery on each route.
2. Verify that one warning POST contains both warning fingerprints. Compare the receiver's stored events and Alertmanager delivery counters over unchanged group intervals. Receiver retry de-duplication is separate. Its offline suite submits the same notification directly twice, including after a receiver restart, and checks that a later scheduled repeat is accepted.
3. Use a separate supervised restart to check persisted notification state. Preserve `data/alertmanager`, record the notification log and state inventory on both sides, and use an identical local synthetic warning with the same labels inside the one-hour repeat interval to test suppression of an immediate repeat. Record whether state was recovered and whether the receiver accepted a new notification. Leave production alert payloads and unrelated services alone.
4. Finish the synthetic run with the ordered stop, preserve its generated rule and event evidence, and start a fresh run without `-Synthetic`. Confirm that active rules no longer include the temporary group. Verify the clean profile and run Grafana validation with `-ObserveCombined -UsePreparedCredential` for the continuous four-component window. Keep the authenticated dashboard on its one-minute refresh and capture sanitized Alertmanager UI evidence only after authentication.

Stop with `Stop-NativeLab.ps1 -RunId $run`. Shutdown order is Grafana, Prometheus, Alertmanager, and webhook. Check the exit records and confirm TCP 3000, 9090, 9093, and 19094 are clear and no TCP or UDP clustering endpoint remains. Treat any sleep or observation interruption as a new-window requirement.

## Investigating alerts

- **Self-target unavailable or slow.** Check the target API, owning PID, and scrape error. Compare the duration with the five-second timeout.
- **Missing or stalled ingestion.** Compare the float append counter, its range history, the current scrape result, and the TSDB logs.
- **Process memory.** Compare Prometheus RSS, Windows working set and private bytes, active series, and query activity. Use the Windows supervisor thresholds for host safety decisions.
- **Failed compaction.** Inspect the TSDB logs and free disk space. Confirm successful later compaction independently of the alert clearing.

Alertmanager receives notifications from the Prometheus process. A complete Prometheus outage requires independent detection and its own notification path.
