---
name: guarded-recovery
description: Run an approved recovery and establish the actual outcome.
---
# Recovery

Read watch.status and verify enabled, preapproved, matching kind and resource. Use remediation.execute(actionId, reason). The operator chooses arguments. The broker owns generation checks, locking, prechecks, the durable ledger, one attempt, cooldown and daily budgets. Check remediation.status after a timeout. UNKNOWN requires operator reconciliation with new checks. FAILED may include partial effects. Never try another action to bypass that result or invent a rollback. A restart cannot be undone. Check three samples over verifySeconds and the original user scenario before incident.report.
