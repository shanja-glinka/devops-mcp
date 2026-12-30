import assert from "node:assert/strict";
import test from "node:test";

import type { AppConfig } from "../src/config.js";
import { SshSessionManager } from "../src/ssh-manager.js";
import type { CommandExecutor, ConnectionConfig, RemoteCommandResult } from "../src/types.js";

const delay = (milliseconds: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, milliseconds));

function unusedResult(command: string): RemoteCommandResult {
  return {
    ok: true,
    command,
    stdout: "",
    stderr: "",
    code: 0,
    durationMs: 0,
    timedOut: false
  };
}

test("SSH idle timer never disposes an executor while its callback is active", async () => {
  let disposeCount = 0;
  const executor: CommandExecutor = {
    exec: async (command) => unusedResult(command),
    execWithSudoFallback: async (command) => unusedResult(command),
    putContent: async () => undefined,
    dispose: async () => {
      disposeCount += 1;
    }
  };
  const config: AppConfig = {
    rootDir: "/tmp",
    agentsFilePath: "/tmp/AGENTS.md",
    logDir: "/tmp/logs",
    reportsDir: "/tmp/reports",
    runbooksDir: "/tmp/runbooks",
    templatesDir: "/tmp/templates",
    safeMode: true,
    permissions: { dbWrite: false },
    commandTimeoutMs: 1_000,
    maxOutputChars: 1_000,
    sshIdleMs: 25,
    localConfig: {}
  };
  const connection: ConnectionConfig = {
    mode: "local",
    connection: { host: "localhost", user: "test", port: 22 },
    auth: { kind: "agent" }
  };
  const manager = new SshSessionManager(config);
  type ManagerInternals = {
    createExecutor: (value: ConnectionConfig) => Promise<CommandExecutor>;
  };
  const internals = manager as unknown as ManagerInternals;
  internals.createExecutor = async () => executor;

  try {
    await manager.withSsh(connection, async (activeExecutor) => {
      assert.equal(activeExecutor, executor);
      await delay(75);
      assert.equal(disposeCount, 0, "executor was disposed before the active callback returned");
    });

    assert.equal(disposeCount, 0, "idle timeout should start only after the callback returns");
    await delay(60);
    assert.equal(disposeCount, 1, "executor should still be disposed after it becomes idle");
  } finally {
    await manager.dispose();
  }
});

test("independent callbacks sharing one executor can run concurrently", async () => {
  let active = 0;
  let maxActive = 0;
  let disposeCount = 0;
  const executor: CommandExecutor = {
    exec: async (command) => unusedResult(command),
    execWithSudoFallback: async (command) => unusedResult(command),
    putContent: async () => undefined,
    dispose: async () => {
      disposeCount += 1;
    }
  };
  const manager = new SshSessionManager({
    rootDir: "/tmp",
    commandTimeoutMs: 1_000,
    maxOutputChars: 1_000,
    sshIdleMs: 1_000,
    localConfig: {}
  } as AppConfig) as unknown as SshSessionManager & {
    createExecutor(value: ConnectionConfig): Promise<CommandExecutor>;
  };
  manager.createExecutor = async () => executor;
  const connection: ConnectionConfig = {
    mode: "local",
    connection: { host: "localhost", user: "test", port: 22 },
    auth: { kind: "agent" }
  };

  const callback = async (activeExecutor: CommandExecutor): Promise<void> => {
    assert.equal(activeExecutor, executor);
    active += 1;
    maxActive = Math.max(maxActive, active);
    await delay(40);
    active -= 1;
  };
  await Promise.all([manager.withSsh(connection, callback), manager.withSsh(connection, callback)]);
  assert.equal(maxActive, 2);
  assert.equal(disposeCount, 0);
  await manager.dispose();
  assert.equal(disposeCount, 1);
});

test("SSH cache keys include the actual authentication identity", () => {
  const config = {
    rootDir: "/workspace",
    localConfig: {}
  } as AppConfig;
  const manager = new SshSessionManager(config) as unknown as {
    connectionKey(value: ConnectionConfig): string;
  };
  const base = { mode: "ssh" as const, connection: { host: "same.example", user: "deploy", port: 22 } };
  const keyOne = manager.connectionKey({ ...base, auth: { kind: "key", path: "keys/one" } });
  const keyTwo = manager.connectionKey({ ...base, auth: { kind: "key", path: "keys/two" } });
  const passwordOne = manager.connectionKey({ ...base, auth: { kind: "password", value: "first" } });
  const passwordTwo = manager.connectionKey({ ...base, auth: { kind: "password", value: "second" } });
  const pinnedOne = manager.connectionKey({ ...base, auth: { kind: "agent" }, hostFingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" });
  const pinnedTwo = manager.connectionKey({ ...base, auth: { kind: "agent" }, hostFingerprint: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB" });
  const envName = "DEVOPS_MCP_CACHE_IDENTITY_TEST";
  const previousEnv = process.env[envName];
  process.env[envName] = "rotated-secret-one";
  const envOne = manager.connectionKey({ ...base, auth: { kind: "env", name: envName } });
  process.env[envName] = "rotated-secret-two";
  const envTwo = manager.connectionKey({ ...base, auth: { kind: "env", name: envName } });
  if (previousEnv === undefined) {
    delete process.env[envName];
  } else {
    process.env[envName] = previousEnv;
  }
  assert.notEqual(keyOne, keyTwo);
  assert.notEqual(passwordOne, passwordTwo);
  assert.notEqual(pinnedOne, pinnedTwo);
  assert.notEqual(envOne, envTwo);
  assert.doesNotMatch(envOne, /rotated-secret-one/);
  assert.doesNotMatch(passwordOne, /first/);
});

test("an explicit SSH env auth fails closed instead of borrowing a global password", async () => {
  const explicitEnv = "DEVOPS_MCP_TEST_STAGING_PASSWORD";
  const globalEnv = "DEVOPS_MCP_TEST_GLOBAL_PASSWORD";
  const previousExplicit = process.env[explicitEnv];
  const previousGlobal = process.env[globalEnv];

  delete process.env[explicitEnv];
  process.env[globalEnv] = "production-canary";

  const manager = new SshSessionManager({
    rootDir: "/workspace",
    localConfig: {
      ssh: {
        passwordEnv: globalEnv,
        password: "raw-global-canary"
      }
    }
  } as AppConfig) as unknown as {
    resolvePassword(auth: ConnectionConfig["auth"]): Promise<string>;
  };

  try {
    await assert.rejects(
      manager.resolvePassword({ kind: "env", name: explicitEnv }),
      new RegExp(`Missing SSH password\\. Set env var ${explicitEnv}\\.`)
    );
  } finally {
    if (previousExplicit === undefined) {
      delete process.env[explicitEnv];
    } else {
      process.env[explicitEnv] = previousExplicit;
    }
    if (previousGlobal === undefined) {
      delete process.env[globalEnv];
    } else {
      process.env[globalEnv] = previousGlobal;
    }
  }
});
