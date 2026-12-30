#!/usr/bin/env node
import { createHash } from "node:crypto";
import { existsSync, realpathSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

// Keep the Node entry point for existing clients. execve replaces this process
// entirely. Unpinned workspaces, on-call environments and source builds retain
// the independent server and can still use workspace.select.
const root = process.env.DEVOPS_WORKSPACE_ROOT;
const relay = fileURLToPath(new URL(`../native/relay-${process.platform}-${process.arch}`, import.meta.url));
if (
  import.meta.url.endsWith(".js") &&
  root &&
  process.argv.length === 2 &&
  process.execve &&
  process.getuid &&
  process.env.DEVOPS_SHARED !== "0" &&
  process.env.DEVOPS_ONCALL !== "true" &&
  existsSync(relay)
) {
  const workspace = realpathSync(root);
  const server = fileURLToPath(new URL("./server.js", import.meta.url));
  const env = Object.fromEntries(
    Object.entries(process.env)
      .filter(
        ([key, value]) =>
          value !== undefined &&
          /^(DEVOPS_.*|HOME|PATH|SHELL|USER|LOGNAME|TMPDIR|LANG|LC_.*|XDG_.*|SSH_AUTH_SOCK|TZ|NODE_EXTRA_CA_CERTS)$/.test(
            key,
          ),
      )
      .sort(([a], [b]) => a.localeCompare(b)),
  ) as Record<string, string>;
  env.DEVOPS_WORKSPACE_ROOT = workspace;
  const digest = createHash("sha256").update(JSON.stringify([server, process.execPath, env]));
  for (const file of [server, join(workspace, ".env.devops-mcp"), join(workspace, ".devops-mcp", "config.toml")]) {
    const stat = statSync(file, { throwIfNoEntry: false });
    digest.update(JSON.stringify([stat?.ino, stat?.mtimeMs, stat?.size]));
  }
  const dir = `/tmp/devops-${process.getuid()}-${digest.digest("hex").slice(0, 32)}`;
  process.chdir(workspace);
  process.execve(relay, [relay, dir, process.execPath, server], env);
}
await import("./server.js");
