import assert from "node:assert/strict";
import test from "node:test";

import { SshExecutor } from "../src/ssh.js";
import { sshHostFingerprint } from "../src/ssh-host-key.js";

test("concurrent commands share one in-flight SSH connection", async () => {
  let connects = 0;
  let commands = 0;
  let connected = false;
  const fake = {
    async connect(): Promise<void> {
      connects += 1;
      await new Promise((resolve) => setTimeout(resolve, 25));
      connected = true;
    },
    isConnected(): boolean { return connected; },
    async execCommand(): Promise<{ stdout: string; stderr: string; code: number }> {
      commands += 1;
      return { stdout: "ok", stderr: "", code: 0 };
    },
    dispose(): void { connected = false; },
    async putFile(): Promise<void> {}
  };
  const executor = new SshExecutor(
    { host: "example.test", user: "deploy", port: 22 },
    "password",
    1_000,
    10_000
  );
  (executor as unknown as { ssh: typeof fake }).ssh = fake;

  const results = await Promise.all([
    executor.exec("printf one"),
    executor.exec("printf two"),
    executor.exec("printf three"),
    executor.exec("printf four")
  ]);

  assert.equal(connects, 1);
  assert.equal(commands, 4);
  assert.ok(results.every((result) => result.ok));

  connected = false;
  const afterDisconnect = await executor.exec("printf reconnected");
  assert.equal(connects, 2);
  assert.equal(afterDisconnect.ok, true);
  await executor.dispose();
});

test("a configured SSH host-key pin is enforced during connect", async () => {
  let connected = false;
  let connectConfig: { hostVerifier?: (key: Buffer | string) => boolean } = {};
  const fake = {
    async connect(config: typeof connectConfig): Promise<void> {
      connectConfig = config;
      connected = true;
    },
    isConnected(): boolean { return connected; },
    async execCommand(): Promise<{ stdout: string; stderr: string; code: number }> {
      return { stdout: "ok", stderr: "", code: 0 };
    },
    dispose(): void { connected = false; },
    async putFile(): Promise<void> {}
  };
  const trustedKey = Buffer.from("trusted ssh host key");
  const executor = new SshExecutor(
    { host: "pinned.example.test", user: "deploy", port: 22 },
    "password",
    1_000,
    10_000,
    undefined,
    undefined,
    undefined,
    sshHostFingerprint(trustedKey)
  );
  (executor as unknown as { ssh: typeof fake }).ssh = fake;

  assert.equal((await executor.exec("true")).ok, true);
  assert.equal(connectConfig.hostVerifier?.(trustedKey), true);
  assert.equal(connectConfig.hostVerifier?.(Buffer.from("attacker key")), false);
  assert.equal(connectConfig.hostVerifier?.("unexpected pre-hashed value"), false);
  await executor.dispose();
});

test("a missing SSH exit status fails closed", async () => {
  for (const missingCode of [null, undefined]) {
    let connected = false;
    const fake = {
      async connect(): Promise<void> { connected = true; },
      isConnected(): boolean { return connected; },
      async execCommand(): Promise<{ stdout: string; stderr: string; code?: number | null }> {
        return { stdout: "partial output", stderr: "", code: missingCode };
      },
      dispose(): void { connected = false; },
      async putFile(): Promise<void> {}
    };
    const executor = new SshExecutor(
      { host: "interrupted.example.test", user: "deploy", port: 22 },
      "password",
      1_000,
      10_000
    );
    (executor as unknown as { ssh: typeof fake }).ssh = fake;

    const result = await executor.exec("systemctl restart example");
    assert.equal(result.ok, false);
    assert.equal(result.code, null);
    assert.equal(result.timedOut, false);
    assert.match(result.stderr, /without a remote exit status/);
    await executor.dispose();
  }
});

test("password sudo forwards application stdin after the password", async () => {
  const executor = new SshExecutor({ host: "example.test", user: "deploy", port: 22 }, "ssh-password", 1000, 12000, undefined, undefined, "sudo-password");
  (executor as any).sudoModePromise = Promise.resolve("password");
  let input: string | undefined;
  executor.exec = async (command, options) => {
    input = options?.stdin;
    return { ok: true, command, stdout: "", stderr: "", code: 0, durationMs: 0, timedOut: false };
  };
  await executor.execWithSudoFallback("python3 -c 'import sys; print(sys.stdin.read())'", { stdin: "application-input" });
  assert.equal(input, "sudo-password\napplication-input");
});
