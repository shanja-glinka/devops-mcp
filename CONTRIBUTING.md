# Contributing to DevOps MCP

Open a [discussion](https://github.com/shanja-glinka/devops-mcp/discussions) for design questions. Use a minimal synthetic workspace in bug reports. Never share credentials, private hostnames, raw diagnostic bundles or unredacted command output.

## Build and test

Use Node.js 24, npm, Git, Bash and Python 3 on a Unix-like system. A Rust compiler is optional for the shared relay.

```sh
npm ci
npm run check
npm run build:relay
npm run benchmark
```

The regular tests use local fixtures. The real-service suite can use a disposable nginx process when `WATCH_TEST_NGINX` points at an executable. Optional external integrations report skips when prerequisites are missing. Run `node scripts/check-pool.mjs WORKSPACE STAND` only against an SSH account you control.

## Change a tool

1. Define its input schema and explain when an agent should choose it.
2. Register the tool, check policy in both ordinary and restricted profiles and return a structured result with explicit execution context.
3. Add a test for success and for ambiguous failure after input may have reached the target. Avoid automatic replay of mutations.
4. Keep secrets and command bodies out of logs. Update the example in the product guide and run the complete checks.

## Releases

A stable tag must match the package version and point to a commit on main. The release workflow builds platform relays, runtime and npm archives, a dependency inventory and checksums. Operators pull updates from GitHub Releases on each controller. Never add deployment credentials or remote installation steps to CI.
