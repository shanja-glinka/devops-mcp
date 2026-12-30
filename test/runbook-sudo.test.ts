import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import type { AppConfig } from "../src/config.js";
import { DevopsService } from "../src/devops-service.js";
import type { CommandExecutor, RemoteCommandResult } from "../src/types.js";

test("runbook sudo uses configured transport once and retains confirmation, safety and cleanup", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "runbook-sudo-"));
  const runbooksDir = path.join(root, "runbooks");
  const calls: Array<{ kind: string; command: string }> = [];
  let fail = false;
  const result = (command: string, stdout = "", success = true): RemoteCommandResult => ({ command, stdout, stderr: "", ok: success, code: success ? 0 : 1, durationMs: 1, timedOut: false });
  const executor = {
    async exec(command: string) {
      calls.push({ kind: "plain", command });
      return result(command, command.includes("mktemp") ? "/tmp/devops-mcp-runbook.ABC123" : "");
    },
    async execWithSudoFallback(command: string) {
      calls.push({ kind: "sudo", command });
      return result(command, "", !fail);
    },
    async putContent(content: string) { calls.push({ kind: "upload", command: content }); },
    async dispose() {}
  } satisfies CommandExecutor;
  const config = { rootDir: root, runbooksDir, safeMode: false } as AppConfig;
  const service = new DevopsService(config, {} as never, {} as never) as unknown as {
    runbookRun(args: Record<string, unknown>): Promise<{ ok: boolean; data?: unknown }>;
    withSsh(stand: unknown, fn: (ssh: CommandExecutor) => Promise<unknown>): Promise<unknown>;
  };
  service.withSsh = async (_stand, fn) => fn(executor);
  try {
    await fs.mkdir(runbooksDir);
    await fs.writeFile(path.join(runbooksDir, "safe.sh"), "#!/bin/sh\nprintf done\n");
    await assert.rejects(service.runbookRun({ name: "safe.sh", sudo: true }), /confirm/);
    assert.equal(calls.length, 0);
    config.safeMode = true;
    assert.equal((await service.runbookRun({ name: "safe.sh", sudo: true, confirm: true })).ok, false);
    assert.equal(calls.length, 0);
    config.safeMode = false;
    await fs.writeFile(path.join(runbooksDir, "bad.sh"), "rm -rf /\n");
    await assert.rejects(service.runbookRun({ name: "bad.sh", sudo: true, confirm: true }), /system root/);
    assert.equal(calls.length, 0);
    assert.equal((await service.runbookRun({ name: "safe.sh", args: ["a'b"], sudo: true, confirm: true })).ok, true);
    assert.equal(calls.filter(call => call.kind === "sudo").length, 1);
    assert.match(calls.find(call => call.kind === "sudo")!.command, /runbook\.sh/);
    assert.match(calls.at(-1)!.command, /^rm -rf -- '\/tmp\/devops-mcp-runbook\.ABC123'$/);
    calls.length = 0;
    fail = true;
    assert.equal((await service.runbookRun({ name: "safe.sh", sudo: true, confirm: true })).ok, false);
    assert.equal(calls.filter(call => call.kind === "sudo").length, 1);
    assert.match(calls.at(-1)!.command, /^rm -rf -- /);
    calls.length = 0;
    assert.equal((await service.runbookRun({ name: "safe.sh", confirm: true })).ok, true);
    assert.equal(calls.filter(call => call.kind === "sudo").length, 0);
    assert.equal(calls.filter(call => call.kind === "plain" && call.command === "'/tmp/devops-mcp-runbook.ABC123/runbook.sh'").length, 1);
  } finally { await fs.rm(root, { recursive: true, force: true }); }
});
