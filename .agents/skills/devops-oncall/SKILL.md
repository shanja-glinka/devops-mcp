---
name: devops-oncall
description: Set up and operate the scoped on-call runner for an authorized host.
---

Follow the operator guide in watch/AGENTS.md. Run from the checkout with the operator's configuration.
Use `node watch/cli.mjs onboard`, `node watch/cli.mjs preflight` and `node watch/cli.mjs evaluate`.
With permission for a real test notification run `node watch/cli.mjs notify-test` and verify delivery.
After successful checks and a request to begin duty run `node watch/cli.mjs start`, then `node watch/cli.mjs status`.
Report any missing checks. A successful configuration parse does not establish readiness.
