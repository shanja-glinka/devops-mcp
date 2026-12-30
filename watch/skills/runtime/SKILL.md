---
name: runtime-incident
description: Process owners, application failures, resource pressure and dependencies.
---
# Runtime

Match exact process identity, Unix owner and supervisor before drawing conclusions. Check restart counters, kernel OOM evidence, memory and CPU pressure, I/O waits, rollout changes, dependencies and backlogs. Distinguish application faults from a telemetry outage. Never restart an entire supervisor or stateful resource as a diagnostic step. Compare before and after the same application request.
