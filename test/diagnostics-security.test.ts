import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import type { AppConfig } from "../src/config.js";
import { DevopsService } from "../src/devops-service.js";
import type { CommandExecutor, RemoteCommandResult } from "../src/types.js";
import { redactDiagnosticText } from "../src/utils.js";

function result(command: string): RemoteCommandResult {
  return { ok: true, command, stdout: "OK\n", stderr: "", code: 0, durationMs: 1, timedOut: false };
}

test("diagnostic output removes PM2 environments and common unstructured secrets", () => {
  const service = new DevopsService({} as never, {} as never, {} as never) as unknown as {
    sanitizeDiagnosticOutput(name: string, value: string): string;
  };
  const raw = JSON.stringify([
    {
      name: "api",
      pid: 42,
      pm_id: 1,
      pm2_env: {
        status: "online",
        restart_time: 3,
        API_TOKEN: "pm2-token-canary",
        DATABASE_PASSWORD: "pm2-password-canary"
      },
      monit: { cpu: 2, memory: 1024 }
    }
  ]);
  const safe = service.sanitizeDiagnosticOutput("pm2 jlist json", raw);
  assert.match(safe, /"name": "api"/);
  assert.match(safe, /"status": "online"/);
  assert.doesNotMatch(safe, /pm2-token-canary|pm2-password-canary|API_TOKEN|DATABASE_PASSWORD/);

  const text = [
    "API_TOKEN=plain-token-canary",
    "authorization: Bearer header-token-canary",
    "node app.js --api-token cli-token-canary",
    "url=https://user:url-password-canary@example.test/path",
    "{\"password\":\"json-password-canary\"}"
  ].join("\n");
  const redacted = redactDiagnosticText(text);
  assert.doesNotMatch(redacted, /plain-token-canary|header-token-canary|cli-token-canary|url-password-canary|json-password-canary/);
  assert.match(redacted, /\*\*\*/);
});

test("saved diagnostic bundles use private directories and files", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-private-report-"));
  const reportsDir = path.join(root, "reports");
  const service = new DevopsService(
    { rootDir: root, reportsDir, maxOutputChars: 12_000 } as AppConfig,
    {} as never,
    {} as never
  ) as unknown as {
    saveDiagnosticsBundle(bundle: unknown): Promise<{ json_path: string; markdown_path: string }>;
  };
  try {
    const saved = await service.saveDiagnosticsBundle({
      id: "security-test",
      kind: "test",
      generatedAt: new Date(0).toISOString(),
      host: "example.test",
      sections: [],
      analysis: { confidence: "low", findings: [], probableCauses: [], recommendedActions: [], missingPackages: [] }
    });
    assert.equal((await fs.stat(reportsDir)).mode & 0o777, 0o700);
    assert.equal((await fs.stat(path.dirname(saved.json_path))).mode & 0o777, 0o700);
    assert.equal((await fs.stat(saved.json_path)).mode & 0o777, 0o600);
    assert.equal((await fs.stat(saved.markdown_path)).mode & 0o777, 0o600);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("database secrets and payloads are delivered over stdin, not command text", async () => {
  const calls: Array<{ command: string; stdin?: string }> = [];
  const ssh = {
    async exec(command: string, options?: { stdin?: string }): Promise<RemoteCommandResult> {
      calls.push({ command, stdin: options?.stdin });
      return result(command);
    }
  } as CommandExecutor;
  const service = new DevopsService({} as never, {} as never, {} as never) as unknown as {
    execPsql(
      ssh: CommandExecutor,
      profile: { host: string; port: number; user: string; database: string; password: string },
      sql: string
    ): Promise<RemoteCommandResult>;
    execRedisCli(
      ssh: CommandExecutor,
      profile: { host: string; port: number; db: number; password: string },
      command: string[],
      options: { raw: boolean; stdinValue: string }
    ): Promise<RemoteCommandResult>;
    execMongosh(
      ssh: CommandExecutor,
      profile: { host: string; port: number; user: string; authDb: string; database: string; tls: boolean; password: string },
      js: string
    ): Promise<RemoteCommandResult>;
  };

  await service.execPsql(
    ssh,
    { host: "127.0.0.1", port: 5432, user: "postgres", database: "app", password: "pg-password-canary" },
    "SELECT 'sql-canary'"
  );
  await service.execRedisCli(
    ssh,
    { host: "127.0.0.1", port: 6379, db: 0, password: "redis-password-canary" },
    ["SET", "safe-key"],
    { raw: true, stdinValue: "redis-value-canary" }
  );
  await service.execMongosh(
    ssh,
    {
      host: "127.0.0.1",
      port: 27017,
      user: "mongo-user",
      authDb: "admin",
      database: "app",
      tls: false,
      password: "mongo-password-canary"
    },
    "print('mongo-script-canary')"
  );

  assert.equal(calls.length, 3);
  assert.doesNotMatch(calls[0]!.command, /pg-password-canary|sql-canary/);
  assert.match(calls[0]!.stdin ?? "", /^pg-password-canary\nSELECT 'sql-canary'/);
  assert.doesNotMatch(calls[1]!.command, /redis-password-canary|redis-value-canary/);
  assert.match(calls[1]!.command, /redis-cli[\s\S]*-x/);
  assert.equal(calls[1]!.stdin, "redis-password-canary\nredis-value-canary");
  assert.doesNotMatch(calls[2]!.command, /mongo-password-canary|mongo-script-canary|mongo-user/);
  assert.match(calls[2]!.command, /mongosh --quiet --norc --nodb --file \/dev\/stdin/);
  assert.match(calls[2]!.stdin ?? "", /^mongodb:\/\/mongo-user:mongo-password-canary@127\.0\.0\.1:27017\/app\?authSource=admin\n/);
  assert.match(calls[2]!.stdin ?? "", /mongo-script-canary/);
});
