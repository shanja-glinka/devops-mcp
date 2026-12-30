# Remote sessions for agents

See [product scenarios](../../PRODUCT.md). The runtime combines a small Rust relay, the TypeScript MCP server and an on-demand Python PTY on the target.

## Lifetimes

1. A launcher keeps the existing Node entry point. With a pinned workspace on a supported platform it replaces itself with the Rust relay. An exclusive file lock serializes cold starts. The relay binds a Unix socket in a private directory, queues its first connection and passes the listener to Node. Clients proxy stdio bytes only. No listener is exposed over the network.
2. Each connection gets a separate MCP server and safety policy. A broker shares the SSH manager across the same trusted workspace and environment. One SSH connection serves concurrent operations, with six simultaneous command slots per executor and a queue for bursts. Short commands stream through bounded UTF-8 decoders. Unused connections expire. The broker stops after the last client leaves and the idle period ends.
3. An interactive target helper owns one PTY, a 256 KiB output ring and a local Unix socket. It is started on demand with the target's Python standard library. The controller derives the endpoint from a random handle, workspace, stand and connection identity. Idle cleanup takes place on the target even when the controller exits. No transcript is written by the helper. The same OS account remains a single trust boundary. A reboot or missing socket is reported as loss, never silently replaced.
4. Durable jobs have independent process groups and receipts. Only the original supervisor signals its own process group in response to cancellation. The worker discards transient inputs and retains status and output. A lost response must be reconciled by ID. Never automatically replay input.

## Discovery

The initialize response explains locality and when to search for remote tools. A known target can be used immediately. This matters for clients using deferred tool loading. See [MCP tools](https://modelcontextprotocol.io/specification/latest/server/tools), [Claude Code tool search](https://code.claude.com/docs/en/mcp#scale-with-mcp-tool-search) and [tool design guidance](https://www.anthropic.com/engineering/writing-tools-for-agents).

## Reference implementations

| Reference | Lesson for this project |
| --- | --- |
| [SSH Terminal MCP](https://github.com/artofscripting/ssh-terminal-mcp) | PTY input, resize, interrupt, offset reads and waiting for output complement one-shot execution. |
| [SSH MCP Server](https://github.com/hypnosis/ssh-mcp-server) | Reuse existing OpenSSH configuration, batch diagnostics and follow detached work. |
| [R-Shell](https://github.com/MageGojo/conch) | A Rust CLI and MCP can share connection primitives. In-memory sessions have the server's lifetime. |
| [OpenSSH](https://man.openbsd.org/ssh_config) | ControlMaster and ControlPersist reuse a transport and release idle masters. An interactive shell needs a separate lifetime. |
| [tmux](https://github.com/tmux/tmux/wiki/Getting-Started) and [control mode](https://github.com/tmux/tmux/wiki/Control-Mode) | A detached terminal can survive disconnection. Control mode exposes pane events while attached. Plan separately for output missed while detached. |
| [VS Code Remote SSH](https://code.visualstudio.com/docs/remote/ssh) | Put the workspace and execution on the remote host. Keep a server installation optional for this product. |

A two-call experiment on a test host confirmed that a variable exported by a plain command disappeared on the next call. The same test with an isolated tmux session retained the shell PID, working directory, variable and TTY. The session and temporary files were removed. This establishes feasibility across calls. It does not test native MCP terminal tools, network loss, automated expiry or restart recovery.

## Baseline and technology choice

Run `npm ci`, `npm run build` and `npm run benchmark` on a Unix host with `ps` and Python 3. The benchmark uses the MCP SDK against a temporary local profile. It creates a separate home and operation directory and removes them on exit. Seven fresh server processes share one bootstrapped fixture. Each process runs ten synchronous commands and three durable jobs. Both print the same short text.

For the packaged server, run `node scripts/check-pool.mjs WORKSPACE STAND` on the controller. It verifies connection reuse from the target's observed SSH connection, safety isolation and PTY recovery. It also reports client initialization and elapsed times for two batches of commands. The first batch can reuse an existing pool. For cold measurements, wait for the broker to exit between runs.

Measure the shared broker separately. Summing RSS across processes overcounts shared pages. Linux proportional set size (PSS) is more useful for an estimate of the aggregate footprint. Include the controller's Node runtime and the short-lived launcher in capacity planning.

## Acceptance exercises

1. Open two terminals on one host. Change directory and environment in one, interrupt a log stream in the other, and verify independent state. Run the same exercise with two different hosts.
2. Restart the MCP client and process during a job and a resumable shell. Recover both from the same authorized workspace. Verify the original shell PID and exactly one job launch. Verify a missing target reports loss.
3. Drop the transport after sending input. Verify the result is explicitly uncertain, with no automatic repeat. Change the selected stand and verify the old ID still resolves to its original target or fails closed.
4. Abandon an idle shell and stop the controller. Check cleanup on the target, survival of a silent build and preservation of unrelated user sessions. Exercise a stale timer racing a new attachment.
5. Produce large, multibyte output. Verify bounded memory, cursor continuity, visible gaps after rollover and byte-exact durable output. Verify fixture secrets stay out of logs.
6. Give Codex and Claude the same operator requests from the product brief. Record completion, wrong-host actions, retries, tool calls, output volume and leftovers. Require zero unintended target switches and duplicate launches.
