import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import type { AppConfig } from "../src/config.js";
import { DevopsService } from "../src/devops-service.js";
import type { CommandExecutor, ConnectionInfo, RemoteCommandResult } from "../src/types.js";

function ok(command: string): RemoteCommandResult {
  return { ok: true, command, stdout: "", stderr: "", code: 0, durationMs: 1, timedOut: false };
}

test("cron read-modify-write is protected by a host-side per-user lock", async () => {
  const commands: string[] = [];
  const ssh = {
    async exec(command: string): Promise<RemoteCommandResult> {
      commands.push(command);
      return ok(command);
    },
    async execWithSudoFallback(command: string): Promise<RemoteCommandResult> {
      commands.push(command);
      return ok(command);
    }
  } as CommandExecutor;
  const service = new DevopsService({ safeMode: false } as AppConfig, {} as never, {} as never) as unknown as {
    cronUpsert(args: Record<string, unknown>): Promise<unknown>;
    withSsh<T>(stand: string | undefined, fn: (ssh: CommandExecutor, connection: ConnectionInfo) => Promise<T>): Promise<T>;
  };
  service.withSsh = async (_stand, fn) => fn(ssh, { host: "example", user: "deploy", port: 22 });

  await service.cronUpsert({ id: "health", schedule: "*/5 * * * *", command: "/usr/bin/true", confirm: true });
  assert.equal(commands.length, 1);
  assert.match(commands[0]!, /devops-mcp-cron-deploy\.lock\.d/);
  assert.match(commands[0]!, /while ! mkdir/);
  assert.match(commands[0]!, /rmdir/);
  await assert.rejects(
    service.cronUpsert({ id: "destroy", schedule: "* * * * *", command: "rm -rf /", confirm: true }),
    /recursive forced deletion of a system root/
  );
  assert.equal(commands.length, 1, "catastrophic cron command must be rejected before opening a target session");
});

test("runbook operations reject a symlinked runbooks root", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-runbook-root-"));
  const outside = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-runbook-outside-"));
  const runbooksDir = path.join(root, "runbooks");
  await fs.symlink(outside, runbooksDir);
  const service = new DevopsService(
    { rootDir: root, runbooksDir, safeMode: false } as AppConfig,
    {} as never,
    {} as never
  );
  try {
    await assert.rejects(
      service.runbookCreate({ name: "safe.sh", command: "id", read_only: true }),
      /Runbooks root must be a real directory/
    );
    assert.deepEqual(await fs.readdir(outside), []);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
    await fs.rm(outside, { recursive: true, force: true });
  }
});
