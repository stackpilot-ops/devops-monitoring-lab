# Native lab rollback

From a separate standard-user Windows PowerShell console at the native project root, request shutdown with the current run ID.

    .\scripts\Stop-NativeLab.ps1 -RunId $run

To halt only the latest Grafana addition during troubleshooting, add `-Service Grafana`. In a full stop the script verifies Grafana's recorded executable path and process creation time before signaling its supervisor, waits for exit, and then repeats the protocol for Prometheus. A process may be stopped only when its identity matches the project record.

The foreground supervisor attempts console Ctrl+C only when the attached console contains its own process and its verified child. It otherwise closes the private lifecycle Job Object if graceful shutdown is unavailable or times out. Review the service exit evidence for a forced stop, keep the TSDB and SQLite files and sidecars together, and verify recovery on a later approved restart. If a request cannot be serviced, use the identified dedicated console and verify the executable path and creation time before any further action. Avoid name-based termination and shared-console broadcasts.

Confirm both TCP listeners are clear and record Windows available memory, commit, paging, and free space. Retain the package versions, hashes, databases, configs, supervisor logs, and run evidence. Reassess the gate before a retry. The native pilot requires no Docker Desktop, WSL, service, or virtual-machine lifecycle action.
