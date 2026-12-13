# monitoring_lifecycle

Owns target assertions, planning and transaction invocation. Service handlers are synchronous in the transaction module so the host lock, activation journal and health gates cover each action, including compensation. Deferred Ansible notifications are inappropriate for this transaction boundary.
