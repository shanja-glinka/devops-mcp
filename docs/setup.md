# Connecting existing projects

Use one controller installation for any number of projects. A workspace holds the private mapping between a stand name and an SSH endpoint. Pin the workspace in each client so parallel sessions use the correct connection pool.

## Stand profiles

For a project with an existing configuration, add a unique name under `.devops-mcp/config.toml`. The sample uses an SSH agent.

```toml
[stands.build]
execution = "ssh"
host = "build.example.org"
port = 22
user = "builder"
auth = "agent"
# hostFingerprint = "SHA256:REPLACE_WITH_A_VERIFIED_FINGERPRINT"
```

An explicit `key:/absolute/path` selects a key. An `env:VARIABLE` reference reads a password. For shared mode, place custom variables in the private project file `.env.devops-mcp`. Avoid credentials in command arguments and client configuration. See the [complete configuration example](../templates/config.example.toml).

## Bootstrap and register manually

Use this route if the project already tracks client config files. Review private files and Git ignores first. Bootstrap runs on the controller. A connection is opened when an operation needs the target.

```sh
app="$HOME/.local/share/devops-mcp/current"
node "$app/dist/cli.js" call devops.install --workspace "$PWD" --allow-write
node "$app/dist/cli.js" tools --workspace "$PWD"
```

Bootstrap writes local guide blocks, checks Git ignores and can add shared guidance to `CLAUDE.md`. Review any changes before committing. Use `init` without a client flag to create a fresh stand profile without changing shared instructions.

If you register the server through your client's own UI, use `node` as the command and the absolute path to the installation's `current/dist/index.js` as its single argument. Set `DEVOPS_WORKSPACE_ROOT` to the absolute project directory. Allow the SSH agent socket through the client's environment if you use agent authentication.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Missing server | Start a new session, check project trust and inspect `codex mcp list` or `claude mcp list`. |
| CLI reports a tracked private file | Check `git ls-files` and review any exposed history. Remove private files from the index only after preserving local copies. |
| Connection fails | Check user, port, account permissions and the independent host fingerprint. Confirm the SSH agent has the intended key. |
| Simple commands work but terminals fail | Check Python 3, Unix sockets, PTY support, writable temporary storage and an interactive shell on the target. No remote package manager runs automatically. |
| A terminal ID no longer works | Verify stand, identity and workspace. An expired ID cannot be resumed. Inspect the effects of earlier commands before retrying. |
| Multiple pools | Check the pinned workspace, version, Unix account and environment. Unpinned workspaces, dedicated on-call processes and unsupported platforms use independent servers. |

## Upgrading a custom installation

Run `node /opt/devops-mcp/current/dist/cli.js update --check` and then `node /opt/devops-mcp/current/dist/cli.js update` as the installation owner on that controller. The CLI infers the prefix from the release directory. For a first install, pass `--prefix /opt/devops-mcp` to the downloaded updater. The prefix must be private to trusted installers.

A stale legacy empty update lock requires manual inspection. Check that no updater is active before removing an empty lock directory. New locks record their owner and are reclaimed after a crash.
