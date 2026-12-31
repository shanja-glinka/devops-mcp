# DevOps MCP

[![CI](https://github.com/shanja-glinka/devops-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/shanja-glinka/devops-mcp/actions/workflows/ci.yml)
[![CLI compatibility](https://github.com/shanja-glinka/devops-mcp/actions/workflows/watch-compatibility.yml/badge.svg)](https://github.com/shanja-glinka/devops-mcp/actions/workflows/watch-compatibility.yml)
[![Release](https://img.shields.io/github/v/release/shanja-glinka/devops-mcp)](https://github.com/shanja-glinka/devops-mcp/releases/latest)
[![MIT](https://img.shields.io/badge/license-MIT-15803d)](LICENSE)

**Run your AI agent on a small computer. Build, debug and operate services on a bigger one over SSH.**

Keep Codex or Claude Code on the controller. Give it a named SSH target and ask it to work there. A real terminal keeps the working directory, environment and interactive programs alive across calls. Multiple clients can share one SSH connection. A long build can outlive the client.

```text
Controller                                 Remote computer
┌───────────────────────────────┐          ┌────────────────────────┐
│ Codex  ──┐                    │          │ project, Git, compiler │
│ Claude ──┼─► DevOps MCP       ├── SSH ──►│ services, logs, tests  │
│ CLI    ──┘   shared transport │          │ shell and job processes│
└───────────────────────────────┘          └────────────────────────┘
```

[Quick start](#quick-start) · [Examples](PRODUCT.md) · [How it works](docs/architecture/remote-sessions.md) · [Security](SECURITY.md) · [Changes](CHANGELOG.md) · [Discussions](https://github.com/shanja-glinka/devops-mcp/discussions)

## See it work

> On build, start Python in the project directory. Set m to the median of 7, 3, 5 and 9. On the next line, print m and m times seven. Exit and close the terminal.

| Agent action | Result |
| --- | --- |
| Open `remote_terminal` with `stand="build"` and `line="python3 -q"` | A terminal ID and Python prompt |
| Send `from statistics import median; m = median([7,3,5,9])` with that ID | The interpreter waits for input |
| Send `print(m, m*7)` | `6.0 42.0` |
| Send `exit()`, then `action="close"` | Shell and terminal closed |

For a short task such as “Run the tests and show the Git diff on build”, a single `ops.run` call can run both commands. For a build that may take hours use `ops.exec`. Keep the operation ID for `ops.status`, `ops.output` and `ops.cancel`.

## Find a failure without loading the entire log

> On build, count lines containing FAIL in the test log. Show the matching lines and check whether the scan covered the whole file.

In a reproducible 18,000-line fixture, a head-only command preview showed one of three failures in 4,393 output tokens. A single `logs.read` search returned all three in **57 output tokens**. A compact job status check skipped 12,000 bytes of repeated stdout.

These measurements cover returned text on synthetic data. Actual model usage depends on the client and workload. [Inspect the evidence and reproduce it locally](benchmarks/README.md) · [Raw numbers](benchmarks/logs.json)

## Quick start

Run these commands **on the controller** in the project where the agent works. Use Node.js 24, Git, curl and tar. The target needs an SSH account and a Unix shell. Python 3 with PTY support and writable temporary storage enable terminals and jobs. DevOps MCP installs no packages, agent CLI or permanent daemon on the target.

The normal shell has the authority of the SSH account. Start with a trusted project and the account you intend the agent to use. Check the [trust model](SECURITY.md) before granting access.

### 1. Download and inspect

```sh
mkdir -p "$HOME/.local/share/devops-mcp"
updater="$HOME/.local/share/devops-mcp/update.mjs"
curl -fLsS https://github.com/shanja-glinka/devops-mcp/releases/latest/download/update.mjs -o "$updater"
less "$updater"
node "$updater" --check
```

`--check` prints the release, commit, SHA-256 and update status. Review the updater and verify its digest before executing it. For an independently approved archive use `--version v1.1.0 --sha256 HEX` before `--init`.

### 2. Connect an existing SSH host

Replace `build` with a direct SSH alias you trust. Use `--client codex`, `--client claude` or `--client both`.

```sh
node "$updater" --init --ssh build --client both --verify
```

The initializer reads the hostname, port and user via `ssh -G`. It defaults to your SSH agent. Use `--identity FILE` for a key or `--password-env NAME` for a password reference. ProxyJump and ProxyCommand aliases require a directly reachable endpoint. For an alias containing dots, add a short `--stand NAME`.

**Host verification** · Supply `--fingerprint SHA256:…` from a trusted source on the first run. Omit it only if you accept trust on first use. A changed key is rejected.

Already installed? Add another machine without downloading anything.

```sh
app="$HOME/.local/share/devops-mcp/current"
node "$app/dist/cli.js" init --stand staging --host staging.example.org --user deploy --verify
```

A successful check returns `"configured":true` and `"verified":true`. It opens SSH and checks prerequisites without altering services. Skip `--verify` for offline setup. The first terminal opens its private temporary socket on demand and cleans it up on close or idle expiry.

### 3. Start your agent

Open a new client session in the project. Trust the project and approve its MCP server in the client when prompted. Ask for work on the stand by name. No custom system prompt is required.

- The project keeps stand profiles in `.devops-mcp/config.toml`, local guidance in `AGENTS.local.md` and optional secrets in `.env.devops-mcp`. Use mode `0600`.
- `--client` adds local entries to `.codex/config.toml` or `.mcp.json`. Existing conflicting entries and tracked private files stop setup. Omit `--client` if registration is already managed elsewhere.
- Review and commit the new `.gitignore` rules. Keep the private files out of Git. [Manual setup and troubleshooting](docs/setup.md) covers existing projects and shared configurations.

## Resource use

Clients with the same Unix identity, release, environment and pinned workspace use a small Rust relay and a shared Node.js server. The release includes Linux x64 and arm64 and macOS arm64 relays. Other installations use standalone Node. Set `DEVOPS_SHARED=0` for custom inherited environments or workspace switching.

| Resource | Lifetime |
| --- | --- |
| SSH connection | Reused across compatible calls, idle connections expire |
| Shared server | Exits 60 seconds after the last client leaves |
| Interactive shell | 15 minutes idle by default, configurable per terminal |
| Terminal output | 256 KiB scrollback with byte cursors and visible gaps |
| Durable job | Runs through disconnects, keeps output on the execution host |

Measure your own controller and target. This checks eight clients, connection reuse, policy isolation and a shell surviving a client restart.

```sh
node "$app/scripts/check-pool.mjs" "$PWD" build
```

## Updates and rollback

Run updates on each controller. GitHub Actions builds and tests artifacts on hosted runners. It has no deployment role on your machines.

```sh
node "$app/dist/cli.js" update --check
node "$app/dist/cli.js" update
# To roll back, supply the saved 40-character commit of an installed release.
node "$app/dist/cli.js" update --rollback PREVIOUS_COMMIT
```

An update verifies and tests the new release, then switches `current` atomically. Restart the client to pick it up. Existing sessions keep their original code.

## Contribute

See [CONTRIBUTING.md](CONTRIBUTING.md) to build locally, add a tool or reproduce a bug without access to a real server. [Report vulnerabilities privately](https://github.com/shanja-glinka/devops-mcp/security/advisories/new).

Released under the [MIT license](LICENSE).
