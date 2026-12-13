# monitoring_alertmanager

Contributes the alertmanager service definition to the guarded monitoring transaction. The configuration role renders the unit, and the lifecycle role validates inputs and activates the unit under the host lock. The reusable role has no standalone service-start task. The package is selected by the Linux artifact lock.
