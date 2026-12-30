import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import type { AppConfig } from "../src/config.js";
import { DevopsService } from "../src/devops-service.js";
import { LocalExecutor } from "../src/local-executor.js";
import type { CommandExecutor, ConnectionInfo, RemoteCommandResult } from "../src/types.js";

function result(command: string, stdout: string, ok = true): RemoteCommandResult {
  return {
    ok,
    command,
    stdout,
    stderr: ok ? "" : "inspection failed",
    code: ok ? 0 : 1,
    durationMs: 1,
    timedOut: false
  };
}

test("enabled nginx entries are classified before reuse", async () => {
  const service = new DevopsService({} as AppConfig, {} as never, {} as never) as unknown as {
    inspectNginxEnabledTarget(
      ssh: CommandExecutor,
      enabledPath: string,
      targetPath: string
    ): Promise<string>;
  };

  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-nginx-links-"));
  const available = path.join(root, "sites-available");
  const enabled = path.join(root, "sites-enabled");
  const target = path.join(available, "example.test.conf");
  const otherTarget = path.join(available, "other.test.conf");
  const correctLink = path.join(enabled, "correct.conf");
  const wrongLink = path.join(enabled, "wrong.conf");
  const regularEntry = path.join(enabled, "regular.conf");
  const missingTarget = path.join(available, "missing.test.conf");
  const danglingLink = path.join(enabled, "dangling.conf");
  const local = new LocalExecutor(2_000, 10_000);

  try {
    await fs.mkdir(available);
    await fs.mkdir(enabled);
    await fs.writeFile(target, "server {}\n");
    await fs.writeFile(otherTarget, "server {}\n");
    await fs.symlink("../sites-available/example.test.conf", correctLink);
    await fs.symlink("../sites-available/other.test.conf", wrongLink);
    await fs.writeFile(regularEntry, "server {}\n");
    await fs.symlink("../sites-available/missing.test.conf", danglingLink);

    assert.equal(await service.inspectNginxEnabledTarget(local, correctLink, target), "correct");
    assert.equal(await service.inspectNginxEnabledTarget(local, wrongLink, target), "wrong-target");
    assert.equal(await service.inspectNginxEnabledTarget(local, regularEntry, target), "not-symlink");
    assert.equal(await service.inspectNginxEnabledTarget(local, danglingLink, missingTarget), "target-missing");
  } finally {
    await local.dispose();
    await fs.rm(root, { recursive: true, force: true });
  }

  const failed = {
    execWithSudoFallback: async (command: string) => result(command, "", false)
  } as CommandExecutor;
  await assert.rejects(
    service.inspectNginxEnabledTarget(
      failed,
      "/etc/nginx/sites-enabled/example.test.conf",
      "/etc/nginx/sites-available/example.test.conf"
    ),
    /Unable to verify enabled nginx entry/
  );
});

test("nginx.add_domain fails closed when an enabled entry points elsewhere", async () => {
  const sudoCommands: string[] = [];
  const plainCommands: string[] = [];
  const ssh = {
    async exec(command: string): Promise<RemoteCommandResult> {
      plainCommands.push(command);
      return result(command, "");
    },
    async execWithSudoFallback(command: string): Promise<RemoteCommandResult> {
      sudoCommands.push(command);
      return result(command, "");
    },
    async putContent(): Promise<void> {}
  } as CommandExecutor;

  const service = new DevopsService(
    { safeMode: false, templatesDir: "/missing" } as AppConfig,
    {} as never,
    {} as never
  ) as unknown as {
    nginxAddDomain(args: Record<string, unknown>): Promise<{ ok: boolean; changed: boolean; data?: unknown }>;
    resolveStandName(stand?: string): Promise<string>;
    withSsh<T>(stand: string | undefined, fn: (executor: CommandExecutor, connection: ConnectionInfo) => Promise<T>): Promise<T>;
    acquireRemoteDirectoryLock(): Promise<void>;
    discoverNginxLayout(): Promise<Record<string, string>>;
    loadNginxTemplate(): Promise<string>;
    remoteEntryExists(_executor: CommandExecutor, entryPath: string): Promise<boolean>;
    inspectNginxEnabledTarget(): Promise<string>;
  };
  service.resolveStandName = async () => "default";
  service.withSsh = async (_stand, fn) => fn(ssh, { host: "example", user: "deploy", port: 22 });
  service.acquireRemoteDirectoryLock = async () => undefined;
  service.discoverNginxLayout = async () => ({
    configRoot: "/etc/nginx",
    sitesAvailableDir: "/etc/nginx/sites-available",
    sitesEnabledDir: "/etc/nginx/sites-enabled",
    confDDir: "/etc/nginx/conf.d",
    errorLogPath: "/var/log/nginx/error.log",
    accessLogPath: "/var/log/nginx/access.log"
  });
  service.loadNginxTemplate = async () => "server {}\n";
  service.remoteEntryExists = async (_executor, entryPath) => entryPath.includes("sites-enabled");
  service.inspectNginxEnabledTarget = async () => "wrong-target";

  const response = await service.nginxAddDomain({
    domain: "example.test",
    upstream_port: 3000,
    confirm: true
  });

  assert.equal(response.ok, false);
  assert.equal(response.changed, false);
  assert.deepEqual(sudoCommands, [], "no nginx config may be overwritten after a target mismatch");
  assert.ok(plainCommands.some((command) => command.includes("devops-mcp-example.test.conf")), "temporary upload must be cleaned up");
});
