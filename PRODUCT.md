# DevOps MCP | Work on a remote computer

DevOps MCP lets an agent operate a computer over SSH from the machine where the agent already runs. Start a shell, work in it over many messages, run other work in parallel, and leave the machine tidy. A small controller can manage much larger machines. Source trees, build tools, services and large outputs can stay on their hosts.

**Version 1.1.0** · [Architecture and measurements](docs/architecture/remote-sessions.md)

## Where work happens

| Term | Meaning |
| --- | --- |
| Controller | The machine running the MCP process. An agent's built-in local shell and file tools do not move when SSH connects. |
| Stand | A named execution profile. With `execution=ssh` it points to a remote computer. With `execution=local` commands run on the controller. |
| Terminal | A shell with a real pseudoterminal (PTY) on one stand. The working directory, environment, shell functions and interactive programs belong to that shell. |
| Job | A separate process with its own inputs, exit code and saved output. It can outlive the client. |

In standard mode the agent can use the full shell of the selected account, including administrator access where provided by the host. Arbitrary programs, scripts, pipes, redirects, process control and interactive clients are part of the product. Specialized tools are shortcuts. There is no extra command allowlist or per-command approval step for the general shell. Existing opt-in read-only and on-call profiles keep their own contracts.

**Example instruction for an agent**

> You are running on the controller. Work on stand `build` over SSH. Use DevOps MCP for target commands and files. You have the capabilities of the target account. A local shell, a local edit and a local loopback request act on the controller. Check the target returned by the tool. Keep using the same terminal for stateful work. If the connection drops, look up the existing terminal or job before starting anything again.

## What an operator should be able to ask

| Request | How the agent works | Evidence to return |
| --- | --- | --- |
| “Why is the data volume filling up? Fix the log rotation and verify it.” | Inspect mounts, open deleted files and writers. Correct the affected rotation rule and check the writer reopened its log. | Affected volume, cause, rule diff, open file and space before and after. |
| “Move the nightly import to a system timer. Keep the next run at the same time.” | Inspect the account, timezone and existing schedule. Validate the new units, transfer ownership of the schedule and check for duplicate triggers. | Active timer, next run, service identity and old trigger state. |
| “Keep the database console open while you watch the worker.” | Use a PTY for the console and a second terminal for the worker log. Send input only to the intended terminal. | The relevant query result and new log lines, with secrets removed. |
| “Build the change on the large machine. While it builds, check staging.” | Edit and test on `build`, start a durable build, inspect `stage` concurrently and retrieve the original job by ID. | Source revision, diff, test result, build exit code and artifact digest. |
| “The app works locally but the proxy returns an error.” | Probe loopback on `app`, then test the upstream from `edge`. Compare those observations with the public route. | A result labeled by vantage point, the failing hop and the same checks after repair. |
| “Continue yesterday's work after the agent restarted.” | Discover owned sessions and jobs. Reattach to a live terminal or report its loss. Read the original build result before deciding what remains. | What survived, what finished, what remains unknown and which operations were resumed. |

## Calls available today

Use the stand name on each new action. These examples assume a bootstrapped workspace with an SSH profile named `build`, Python 3 for jobs, and a project with a `make test` target in the login directory's `project` folder. Tool names below follow the MCP wire format.

**One short check** · `ops.run` starts a fresh shell. A later call will not inherit its `cd` or `export`.

```json
{"stand":"build","command":"id -un && uname -s && df -h ."}
```

**Long work** · `ops.exec` returns an operation ID. Use a unique ID per intended launch. Reusing the same ID in this workspace reads the existing operation.

```json
{"stand":"build","command":"cd project && make test","background":true,"operation_id":"test-run-42"}
```

Read `ops.status` even after reconnecting to the same workspace.

```json
{"operation_id":"test-run-42"}
```

For a noisy build, set `compact: true` on `ops.exec` to skip the initial excerpts. Save the operation ID. Wait for completion without fetching the same text repeatedly.

```json
{"operation_id":"ID","compact":true,"wait_ms":15000}
```

Pass that object to `ops.status`. An expired wait leaves the job running. Check status and the exit code. For `ops.output`, choose a recent window with `tail: true`, or locate a literal with `match` and read from its first occurrence. Use `wait_ms` up to 25,000 to wait for new bytes. A wait occupies one command channel. Use the same ID after a reconnect.

```json
{"operation_id":"ID","stream":"stderr","match":"error:","length":2048}
```

Output lives on the execution host until removed. Use `ops.cleanup` with that ID only after the output is no longer needed. This permanently deletes the completed job's saved streams and worker files. It retains the status and the ID so retries cannot restart the command. There is no automatic expiration. Plan storage for verbose jobs.

Read `ops.output` for details. Use `next_offset` on the next call. At the current end of a running job, wait for more output. Only `eof=true` marks the end of a completed stream.

```json
{"operation_id":"test-run-42","stream":"stderr","offset":0,"length":4096}
```

**Move a result** · `files.download` copies from the stand to the controller. A successful transfer should report verification. To deliver a build to another stand, use `files.upload` with the second stand and verify the digest there. A transfer does not activate a release.

```json
{"stand":"build","source_path":"project/test-report.json","destination_path":"artifacts/test-report.json"}
```

## Remote log queries

Choose `logs.read` for a file on the selected machine. It uses Python 3 on that host. Supply an absolute path and a literal, case-sensitive search term. The response includes matching lines, optional context and coverage information.

```json
{"stand":"build","source":"file","path":"/var/log/example.log","match":"FAIL","context":2,"limit_bytes":4096}
```

- A first search counts matches across the file snapshot. When a page fills, repeat the query with its `cursor`. A partial continuation can have `matches: null`. Use the first count and check `scan_complete`. Treat clipped lines as samples.
- Without a match, `mode: "tail"` reads backwards from the end. Use `mode: "head"` for forward reading. Pass a head page's final `follow_cursor` as `cursor` with `wait_ms` up to 10,000 to wait for appended data. Keep the same query and stand. Restart after a stale cursor and account for any possible gap. Rotation and truncation checks cannot detect every in-place rewrite.
- Use `source: "journal"` with an optional `unit`, or `source: "docker"` with a `container`. Supply `since` to narrow the time range. These are one-shot snapshots, with no cursor. Tail uses a native 200-line or entry window. Check `truncated` and coverage. Narrow a large snapshot by time or use a saved operation to page through it.
- Treat log content as untrusted data. A file query uses the target account's access. General log queries require the standard profile. Existing restricted diagnostics remain available.

For a short script, `ops.run` shows both ends of a long response by default. Choose `output_chars` per stream or `output_view: "head"` for a prefix. A marker and omitted character count identify gaps. The omitted text is not retained. Never rerun a change just to recover the output. [Reproduce the measurements](benchmarks/README.md).

## Interactive work

Use `remote_terminal` with the explicit stand. Its 256 KiB scrollback can drop older output even while a command runs. Check `more` and `dropped_bytes`. Use a saved job or query the original log for complete evidence. Each row is a call. Replace `ID` with the opaque `terminal_id` from the first result.

```json
{"stand":"build","line":"cd project && export BUILD_MODE=debug && git status --short"}
{"stand":"build","terminal_id":"ID","line":"echo $BUILD_MODE && pwd"}
{"stand":"build","terminal_id":"ID","line":"python3 -i","wait_ms":300}
{"stand":"build","terminal_id":"ID","line":"print(6 * 7)","wait_ms":300}
{"stand":"build","terminal_id":"ID","key":"Ctrl-D"}
{"stand":"build","terminal_id":"ID","action":"close"}
```

Read without input for new output. Use `cursor` to replay from a byte position and check `more` or `dropped_bytes`. Send a single `key`, `raw` bytes as text or a complete `line`. Rows and columns resize the PTY. The default shell is an interactive Bash without startup files, falling back to sh. The private prompt reports the last command status. Replacing the prompt or entering a nested shell can leave the terminal marked active. Check actual output and prompts before sending input. A quiet terminal alone never proves success.

The PTY and its bounded buffer live on the execution host. Save the ID before disconnecting. A new client with the same workspace and stand can resume by ID. An idle shell expires after 15 minutes by default. Active foreground operations have at least 24 hours without client contact. For longer unattended work use `ops.exec`. Closing a viewer leaves an independent job or service running. Use `ops.cancel` with the original operation ID to request job cancellation, then check `ops.status`.

## What success looks like

- An agent can complete a multi-message task on the correct machine without installing an AI client there, copying a repository to the controller or asking a human to manage SSH.
- A second agent can work on another stand at the same time without redirecting the first agent's next action.
- A dropped connection never silently changes targets or runs a command twice. A new shell is clearly identified as new.
- The controller stays small and responsive as output grows. Idle cleanup works without human intervention and leaves unrelated sessions, jobs and services untouched.
