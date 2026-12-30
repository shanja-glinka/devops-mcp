import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { parseServerReadAuth, withServerReadAuth } from "../src/server-read-auth.js";
import { quoteShellArg } from "../src/utils.js";
import { DevopsService } from "../src/devops-service.js";
import { AgentsFileManager } from "../src/agents-file.js";
import type { AppConfig } from "../src/config.js";
import type { CommandExecutor } from "../src/types.js";

const digest = (value: string) => createHash("sha256").update(value).digest("hex");

test("host credential loading preserves literal dotenv values and never executes their contents", async () => {
  const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "host-read-auth-")));
  try {
    const base = path.join(root, "all.env"), override = path.join(root, "service.env");
    const marker = path.join(root, "must-not-exist");
    const password = "test-#literal-$(touch " + marker + ")-$HOME";
    await fs.writeFile(base, "DB_PASSWORD=old\n", { mode: 0o600 });
    await fs.writeFile(override, "export DB_PASSWORD='" + password + "' # keep # inside quotes\n", { mode: 0o600 });
    const child = "import hashlib,os; print('AUTH_OK' if hashlib.sha256(os.environ['PGPASSWORD'].encode()).hexdigest() == '" + digest(password) + "' else 'AUTH_BAD')";
    const command = withServerReadAuth({ files: [base, override], key: "DB_PASSWORD" }, "PGPASSWORD", "python3 -c " + quoteShellArg(child));
    const result = spawnSync("/bin/sh", ["-c", command], { encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout.trim(), "AUTH_OK");
    assert.ok(!command.includes(password));
    assert.ok(!result.stdout.includes(password) && !result.stderr.includes(password));
    await assert.rejects(fs.access(marker));
  } finally { await fs.rm(root, { recursive: true, force: true }); }
});

test("SQL reaches the client independently of sudo-owned transport stdin", async () => {
  const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "host-read-sql-")));
  try {
    const file = path.join(root, "app.env");
    await fs.writeFile(file, 'PG_PASSWORD="literal#password" # comment\n', { mode: 0o600 });
    const child = "import sys,os; print('QUERY_OK' if sys.stdin.read() == 'SELECT 42\\n' and os.environ['PGPASSWORD'] == 'literal#password' else 'BAD')";
    const command = withServerReadAuth({ files: [file], key: "PG_PASSWORD" }, "PGPASSWORD", "python3 -c " + quoteShellArg(child), "SELECT 42\n");
    const result = spawnSync("/bin/sh", ["-c", command], { encoding: "utf8", input: "transport-sudo-input\n" });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout.trim(), "QUERY_OK");
    assert.ok(!command.includes("literal#password"));
  } finally { await fs.rm(root, { recursive: true, force: true }); }
});

test("missing, empty, malformed and symlinked sources fail without printing source values", async () => {
  const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "host-read-denied-")));
  try {
    const file = path.join(root, "app.env"), link = path.join(root, "link.env");
    await fs.writeFile(file, "KEY='do-not-print\n", { mode: 0o600 });
    await fs.symlink(file, link);
    for (const selected of [file, link, path.join(root, "missing")]) {
      const command = withServerReadAuth({ files: [selected], key: "KEY" }, "REDISCLI_AUTH", "echo CLIENT_MUST_NOT_RUN");
      const result = spawnSync("/bin/sh", ["-c", command], { encoding: "utf8" });
      assert.equal(result.status, 65);
      assert.equal(result.stdout, "");
      assert.equal(result.stderr, "Configured server-side read authentication unavailable.\n");
    }
    await fs.writeFile(file, "KEY=\n");
    assert.equal(spawnSync("/bin/sh", ["-c", withServerReadAuth({ files: [file], key: "KEY" }, "PGPASSWORD", "true")]).status, 65);
  } finally { await fs.rm(root, { recursive: true, force: true }); }
});

test("configuration rejects ambiguous local/host auth and invalid host references", () => {
  assert.throws(() => parseServerReadAuth({ files: ["/app/env"], key: "KEY" }, "env:LOCAL"), /either auth or/);
  for (const value of [
    { files: ["relative.env"], key: "KEY" },
    { files: ["/app/../env"], key: "KEY" },
    { files: ["/app/env"], key: "KEY; echo bad" },
    { files: ["/app/env"], key: "KEY", sudo: "true" },
    { files: ["/app/env"], key: "KEY", command: "arbitrary" },
  ]) assert.throws(() => parseServerReadAuth(value, ""), /Invalid serverReadAuth/);
});

test("native DB reads use only the configured host source; writes cannot reuse it", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "host-read-service-"));
  try {
    const agents = path.join(root, "AGENTS.md");
    await fs.writeFile(agents, "# isolated test\n");
    const calls: Array<{ command: string; sudo: boolean; stdin?: string }> = [];
    const exec = async (command: string, sudo: boolean, options?: { stdin?: string }) => {
      calls.push({ command, sudo, stdin: options?.stdin });
      return { ok: true, command, stdout: "[]", stderr: "", code: 0, durationMs: 1, timedOut: false };
    };
    const executor: CommandExecutor = {
      exec: (command, options) => exec(command, false, options),
      execWithSudoFallback: (command) => exec(command, true),
      putContent: async () => {}, dispose: async () => {}
    };
    const source = { files: ["/approved/app.env"], key: "APP_PASSWORD", sudo: true };
    const config: AppConfig = {
      rootDir: root, agentsFilePath: agents, logDir: root, reportsDir: root,
      runbooksDir: root, templatesDir: root, safeMode: false, permissions: { dbWrite: true },
      commandTimeoutMs: 1000, maxOutputChars: 10000, sshIdleMs: 5000,
      localConfig: { databases: {
        postgres: { training: { host: "127.0.0.1", user: "app", database: "app", serverReadAuth: source } },
        redis: { training: { host: "127.0.0.1", serverReadAuth: source } }
      } }
    };
    const service = new DevopsService(config, new AgentsFileManager(agents), {} as never);
    (service as unknown as { withSsh: unknown }).withSsh = async (_stand: string, fn: (executor: CommandExecutor) => unknown) => fn(executor);
    await service.postgresQuery({ stand: "training", query: "SELECT 42", serverReadAuth: { files: ["/untrusted"], key: "OTHER" } });
    await service.redisGet({ stand: "training", key: "assigned:key" });
    assert.equal(calls.length, 2);
    assert.ok(calls.every(call => call.sudo && call.stdin === undefined));
    for (const call of calls) {
      const encoded = call.command.match(/'([A-Za-z0-9+/=]+)'$/)?.[1];
      assert.ok(encoded);
      const payload = JSON.parse(Buffer.from(encoded!, "base64").toString("utf8"));
      assert.deepEqual(payload.files, source.files);
      assert.equal(payload.key, source.key);
      assert.ok(!JSON.stringify(payload).includes("/untrusted"));
      if (payload.target === "PGPASSWORD") {
        assert.match(payload.command, /default_transaction_read_only=on/);
        assert.match(payload.command, /statement_timeout=5000/);
        assert.match(payload.stdin, /SELECT 42/);
      }
    }
    await assert.rejects(service.postgresCreateDatabase({ stand: "training", database: "newdb", confirm: true }), /only for built-in Postgres read/);
    await assert.rejects(service.redisSet({ stand: "training", key: "key", value: "value", confirm: true }), /only for built-in Redis read/);
    assert.equal(calls.length, 2);
    await assert.rejects(service.postgresQuery({ stand: "production", query: "SELECT 42" }), /No Postgres profile configured for stand production/);
  } finally { await fs.rm(root, { recursive: true, force: true }); }
});
