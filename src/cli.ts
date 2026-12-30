#!/usr/bin/env node
import { initProject, SetupError } from "./project.js";
import { spawnSync } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const HELP = `devops init --stand NAME (--ssh ALIAS | --host HOST --user USER [--port PORT])
    [--identity FILE | --password-env NAME] [--fingerprint SHA256:...]
    [--workspace DIR] [--client codex|claude|both] [--verify]
devops update [--check | --version vX.Y.Z | --rollback COMMIT]
devops tools --workspace /project
devops call TOOL --workspace /project [--args-file /private/arguments.json] [--allow-write]
devops doctor --workspace /project [--stand production]

Uses the same MCP server, validation, bootstrap, safety policy and audit as agents.
Init configures the controller only. Verify checks remote capabilities without installing packages.\nTool calls are read-only by default. --allow-write permits the server's standard safety mode;
mutating tool arguments must still contain their required explicit confirmation.
Arguments and credentials are never placed in the child command line.
`;

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const command = argv.shift();
  if (!command || command === "help" || command === "--help") {
    process.stdout.write(HELP);
    return;
  }
  if (command === "update") {
    const dir = fileURLToPath(new URL("../", import.meta.url));
    const base = path.resolve(dir, "../..");
    if (
      !argv.includes("--prefix") &&
      path.basename(path.dirname(path.resolve(dir))) === "releases" &&
      /^[0-9a-f]{40}$/.test(path.basename(dir))
    )
      argv.unshift("--prefix", base);
    const child = spawnSync(
      process.execPath,
      [path.join(dir, "scripts/update.mjs"), ...argv],
      { stdio: "inherit" },
    );
    process.exitCode = child.status ?? 1;
    return;
  }
  const init = command === "init";
  const allowed = init
    ? [
        "--workspace",
        "--stand",
        "--ssh",
        "--host",
        "--port",
        "--user",
        "--identity",
        "--password-env",
        "--fingerprint",
        "--client",
        "--verify",
      ]
    : [
        "--workspace",
        "--args-file",
        "--stand",
        "--allow-write",
        "--timeout-ms",
      ];
  if (!["init", "tools", "call", "doctor"].includes(command))
    throw new Error("Unknown command; use devops --help");
  const tool =
    command === "call"
      ? argv.shift()
      : command === "doctor"
        ? "devops.doctor"
        : undefined;
  if (command === "call" && (!tool || tool.startsWith("--")))
    throw new Error("A tool name is required");
  const flags = new Map<string, string | boolean>();
  while (argv.length) {
    const key = argv.shift()!;
    if (!allowed.includes(key) || flags.has(key))
      throw new Error("Unknown or repeated CLI option");
    if (key === "--allow-write" || key === "--verify") {
      flags.set(key, true);
      continue;
    }
    const value = argv.shift();
    if (!value || value.startsWith("--"))
      throw new Error(`Missing value for ${key}`);
    flags.set(key, value);
  }
  const workspace = await fs.realpath(
    path.resolve(String(flags.get("--workspace") ?? process.cwd())),
  );
  if (!(await fs.stat(workspace)).isDirectory())
    throw new Error("Workspace must be a directory");
  const timeout = Number(flags.get("--timeout-ms") ?? 180000);
  if (!Number.isInteger(timeout) || timeout < 1000 || timeout > 900000)
    throw new Error("Invalid timeout; expected 1000..900000 milliseconds");
  let args: Record<string, unknown> = {};
  if (flags.has("--args-file")) {
    const file = String(flags.get("--args-file"));
    if ((await fs.stat(file)).size > 128 * 1024)
      throw new Error("Arguments file is too large");
    const value: unknown = JSON.parse(await fs.readFile(file, "utf8"));
    if (!value || typeof value !== "object" || Array.isArray(value))
      throw new Error("Arguments must be a JSON object");
    args = value as Record<string, unknown>;
  }
  if (flags.has("--stand")) {
    if (args.stand !== undefined && args.stand !== flags.get("--stand"))
      throw new Error("Conflicting stand arguments");
    args.stand = flags.get("--stand");
  }
  const direct = fileURLToPath(new URL("./index.js", import.meta.url));
  const invoked = path.resolve(path.dirname(process.argv[1]), "index.js");
  const entry =
    (await fs.realpath(invoked).catch(() => null)) === direct
      ? invoked
      : direct;
  const setup = init ? await initProject(workspace, entry, flags) : null;
  const env = Object.fromEntries(
    Object.entries(process.env).filter(
      (entry): entry is [string, string] => entry[1] !== undefined,
    ),
  );
  env.DEVOPS_WORKSPACE_ROOT = workspace;
  env.DEVOPS_SAFE_MODE =
    init || flags.get("--allow-write") === true ? "0" : "1";
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [fileURLToPath(new URL("./index.js", import.meta.url))],
    cwd: workspace,
    env,
    stderr: "pipe",
  });
  // The server can log environment/config errors; never echo raw stderr/credentials.
  transport.stderr?.on("data", () => {});
  const client = new Client({ name: "devops-cli", version: "1.0.0" });
  try {
    await client.connect(transport, { timeout });
    if (setup) {
      const install = await client.callTool(
        { name: "devops.install", arguments: { private_only: true } },
        undefined,
        { timeout },
      );
      if (install.isError)
        throw new SetupError(
          "Project bootstrap failed. Check local files and Git ignore rules.",
        );
      let verified = false;
      if (flags.has("--verify")) {
        const check = await client.callTool(
          {
            name: "ops.run",
            arguments: {
              stand: setup.stand,
              command:
                'test -x /bin/sh && python3 -c \'import os, pty, socket; assert hasattr(pty, "fork") and hasattr(socket, "AF_UNIX") and os.access("/tmp", os.W_OK)\'',
            },
          },
          undefined,
          { timeout },
        );
        if (
          check.isError ||
          (check.structuredContent as { data?: { execution?: string } })?.data
            ?.execution !== "ssh"
        )
          throw new SetupError(
            "Project configured. SSH, host key or remote PTY check failed. Verify the profile, Python 3 and writable /tmp. No packages installed.",
          );
        verified = true;
      }
      console.log(JSON.stringify({ configured: true, ...setup, verified }));
      return;
    }
    const result =
      command === "tools"
        ? await client.listTools({}, { timeout })
        : await client.callTool({ name: tool!, arguments: args }, undefined, {
            timeout,
          });
    process.stdout.write(JSON.stringify(result, null, 2) + "\n");
    if ("isError" in result && result.isError) process.exitCode = 2;
  } finally {
    await client.close();
  }
}

main().catch((error) => {
  if (error instanceof SetupError) {
    console.error(error.message);
    process.exitCode = 1;
    return;
  }
  // Parse/filesystem errors may contain input data; expose only safe error categories.
  const code =
    error && typeof error === "object" && "code" in error
      ? String(error.code)
      : "CLI_FAILED";
  process.stderr.write(
    `devops: ${code}; check command syntax, workspace, MCP bootstrap and tool result.\n`,
  );
  process.exitCode = 1;
});
