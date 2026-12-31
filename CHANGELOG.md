# Changelog

## 1.1.0

- Search file logs on the target, page in either direction and wait for appended data. Read bounded journal and container snapshots.
- Keep the start and end of long synchronous output, with measured omission counts. Select a head-only preview when needed.
- Wait for jobs, request compact status, search or tail stored output and remove finished streams explicitly while keeping the operation ID.
- [Reproduce the synthetic log measurements](benchmarks/README.md) without a remote account or private data.

## 1.0.0

First stable release.

- Install the controller, connect an SSH alias, configure clients and verify prerequisites in one command.
- Protect project-local profiles and agent instructions with Git ignore rules and checks for tracked files, links and conflicting configuration.
- Start directly on a named machine. The generated Claude guide no longer imports private settings or requires a diagnostic sequence for every task.
- Update or roll back from the installed CLI. An interrupted update can recover its lock.
- Keep terminals and long jobs on the SSH target without installing an AI agent there.

### Upgrading from a preview

Run the public updater on your controller using the same installation prefix. Keep existing stand profiles. Check older Claude instructions for imports of private configuration or mandatory discovery steps. Review those manually before removing custom rules. New clients use the active release.
