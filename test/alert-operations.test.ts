import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { alertOperation, alertTarget, resolveAlertSecrets, safeAlertResult, ALERT_TOOL_DEFINITIONS } from "../src/alert-operations.js";
import { LocalExecutor } from "../src/local-executor.js";
import { isRemoteMutationRequest, oncallBlockReason, safetyBlockReason } from "../src/safety-policy.js";
import type { CommandExecutor, RemoteCommandResult } from "../src/types.js";
import { quoteShellArg } from "../src/utils.js";

function receipt(command: string, stdout: string, ok = true): RemoteCommandResult {
  return { command, stdout, ok, stderr: ok ? "" : "private-provider-output", code: ok ? 0 : 2, durationMs: 0, timedOut: false };
}

function fixture(stdout = '{"settings":{"revision":1}}', ok = true) {
  const commands: string[] = [];
  const uploads = new Map<string, string>();
  const ssh: CommandExecutor = {
    async exec(command) {
      commands.push(command);
      return receipt(command, command.includes("mktemp") ? "/tmp/devops-mcp-alert.ABC123\n" : stdout, ok);
    },
    async execWithSudoFallback(command) { return ssh.exec(command); },
    async putContent(content, name) { uploads.set(name, content); },
    async dispose() {}
  };
  let connections = 0;
  const dependencies = {
    workspaceRoot: "/workspace/project",
    environment: { APPROVED_ALERT_TOKEN: "private-token-fixture", ALERT_AGENT_SECRET_REFS: "APPROVED_ALERT_TOKEN" },
    async withStand<T>(stand: string, run: (transport: CommandExecutor) => Promise<T>): Promise<T> {
      assert.equal(stand, "test");
      connections += 1;
      return run(ssh);
    }
  };
  return { commands, uploads, dependencies, connections: () => connections };
}

test("alerts require explicit stand, safe paths, and state outside releases", () => {
  assert.equal(alertTarget({ stand: "test" }).prefix, "/opt/alert-agent/default");
  for (const args of [{}, { stand: "test;whoami" }, { stand: "test", instance: "../x" },
    { stand: "test", prefix: "/opt/x/../y" }, { stand: "test", prefix: "/opt/x", state_dir: "/opt/x/state" }]) {
    assert.throws(() => alertTarget(args));
  }
});

test("mutation and unknown-operation rejection happen before connecting", async () => {
  const f = fixture();
  await assert.rejects(alertOperation("configure", { stand: "test", operation: "settings.update" }, f.dependencies), /confirm/);
  await assert.rejects(alertOperation("inspect", { stand: "test", operation: "samples.ingest" }, f.dependencies), /Unsupported/);
  await assert.rejects(alertOperation("service", { stand: "test", action: "start;whoami", confirm: true }, f.dependencies), /Invalid/);
  assert.equal(f.connections(), 0);
});

test("read-only and automatic on-call keep all alert writes gated", () => {
  for (const suffix of ["configure", "install", "secrets", "service", "panel"]) {
    const name = `alerts.${suffix}`;
    assert.equal(isRemoteMutationRequest(name), true);
    assert.ok(safetyBlockReason("read-only", name));
    assert.ok(oncallBlockReason(name, {}, true));
  }
  assert.equal(safetyBlockReason("read-only", "alerts.inspect"), null);
  assert.equal(oncallBlockReason("alerts.inspect", {}, true), null);
  assert.ok(ALERT_TOOL_DEFINITIONS.find(tool => tool.name === "alerts.panel")?.annotations.destructiveHint);
});

test("configuration uses a fixed operation and inert base64 arguments", async () => {
  const f = fixture();
  const literal = "$(touch /tmp/not-executed) `id`";
  const result = await alertOperation("configure", { stand: "test", confirm: true, operation: "settings.update",
    arguments: { expected_revision: 1, changes: { project: literal } } }, f.dependencies);
  assert.equal(result.ok, true);
  assert.equal(f.commands.length, 1);
  assert.equal(f.commands[0].includes(literal), false);
  assert.match(f.commands[0], /call 'settings.update' --json-base64 '[A-Za-z0-9+/=]+'/);
});

test("only approved secret references cross the private transfer, never command or result", async () => {
  assert.throws(() => resolveAlertSecrets({ ALERT_AGENT_TELEGRAM_TOKEN: "raw:secret" }, {}));
  assert.throws(() => resolveAlertSecrets({ DATABASE_URL: "DATABASE_URL" }, { DATABASE_URL: "private" }));
  assert.throws(() => resolveAlertSecrets({ ALERT_AGENT_TELEGRAM_TOKEN: "DEVOPS_SSH_PASSWORD" }, { DEVOPS_SSH_PASSWORD: "private" }));
  const f = fixture('{"provisioned":true,"keys":["ALERT_AGENT_TELEGRAM_TOKEN"]}');
  const result = await alertOperation("secrets", { stand: "test", confirm: true,
    bindings: { ALERT_AGENT_TELEGRAM_TOKEN: "APPROVED_ALERT_TOKEN" } }, f.dependencies);
  assert.equal(result.ok, true);
  assert.equal(JSON.stringify([result, f.commands]).includes("private-token-fixture"), false);
  assert.equal(JSON.parse(f.uploads.get("/tmp/devops-mcp-alert.ABC123/input.json") ?? "{}").ALERT_AGENT_TELEGRAM_TOKEN, "private-token-fixture");
  assert.match(f.commands.at(-1) ?? "", /rm -rf -- '\/tmp\/devops-mcp-alert\.ABC123'/);
});

test("failed and malformed remote receipts never claim acceptance or echo raw output", async () => {
  for (const [stdout, ok] of [["sensitive-not-json", true], ["sensitive-stdout", false]] as const) {
    const f = fixture(stdout, ok);
    const result = await alertOperation("inspect", { stand: "test" }, f.dependencies);
    assert.equal(result.ok, false);
    assert.equal(JSON.stringify(result).includes("sensitive"), false);
    assert.equal(JSON.stringify(result).includes("private-provider"), false);
  }
});

test("valid JSON cannot return undeclared fields or named and provisioned secrets", () => {
  assert.throws(() => safeAlertResult("inspect", "status", { token: "private" }, {}));
  const safe = safeAlertResult("inspect", "settings.get", { settings: { password: "hidden", project: "runtime private-token-fixture" } },
    { APPROVED_ALERT_TOKEN: "private-token-fixture" });
  assert.equal(JSON.stringify(safe).includes("private-token-fixture"), false);
  assert.equal(JSON.stringify(safe).includes("hidden"), false);
  const approved = safeAlertResult("inspect", "settings.get", { settings: { project: "some opaque-fixture-credential" } },
    { ALERT_AGENT_SECRET_REFS: "ELASTIC_CRED", ELASTIC_CRED: "opaque-fixture-credential" });
  assert.equal(JSON.stringify(approved).includes("opaque-fixture-credential"), false);
});

test("panel publication has exact operator/topic parameters and no poller command", async () => {
  const f = fixture('{"opened":true,"actor_id":"123","chat_id":"-1001","thread_id":7}');
  assert.equal((await alertOperation("panel", { stand: "test", actor_id: "123", chat_id: "-1001", thread_id: 7, confirm: true }, f.dependencies)).ok, true);
  assert.match(f.commands[0], /panel --actor '123' --chat '-1001' --topic '7'/);
  assert.equal(f.commands[0].includes("getUpdates"), false);
});

test("real standalone install, secrets, revisions and repeat via the MCP transport", { skip: !process.env.ALERT_AGENT_TEST_SOURCE }, async () => {
  const temporary = await fs.mkdtemp(path.join(os.tmpdir(), "devops-alert-install-"));
  const root = await fs.realpath(temporary);
  const fakeBin = path.join(root, "fake-bin");
  const serviceMarker = path.join(root, "systemctl-called");
  await fs.mkdir(fakeBin);
  await fs.writeFile(path.join(fakeBin, "systemctl"), `#!/bin/sh\nprintf called >> ${quoteShellArg(serviceMarker)}\nexit 0\n`, { mode: 0o700 });
  const transport = new LocalExecutor(30_000, 100_000);
  let failedCommand = "";
  const checked: CommandExecutor = {
    async exec(command, options) {
      const result = await transport.exec(`PATH=${quoteShellArg(fakeBin)}:$PATH ${command}`, options);
      if (!result.ok) failedCommand = result.stderr;
      return result;
    },
    async execWithSudoFallback(command, options) { return transport.execWithSudoFallback(command, options); },
    async putContent(content, remotePath) { await transport.putContent(content, remotePath); },
    async dispose() { await transport.dispose(); }
  };
  const dependencies = {
    workspaceRoot: root,
    environment: { APPROVED_ALERT_TOKEN: "test-only-not-a-live-token", ALERT_AGENT_SECRET_REFS: "APPROVED_ALERT_TOKEN" },
    async withStand<T>(stand: string, run: (ssh: CommandExecutor) => Promise<T>): Promise<T> {
      assert.equal(stand, "test");
      return run(checked);
    }
  };
  const common = { stand: "test", prefix: path.join(root, "runtime"), state_dir: path.join(root, "state"), instance: "proof", python: process.env.ALERT_AGENT_TEST_PYTHON ?? "python3" };
  try {
    const installed = await alertOperation("install", { ...common, source_dir: process.env.ALERT_AGENT_TEST_SOURCE,
      profile: "empty", environment: "isolated", project: "Proof", confirm: true }, dependencies);
    assert.equal(installed.ok, true, JSON.stringify(installed) + failedCommand);
    assert.equal((await alertOperation("service", { ...common, action: "restart", confirm: true }, dependencies)).ok, false);
    assert.equal(await fs.stat(serviceMarker).then(() => true, () => false), false);
    const read = await alertOperation("inspect", { ...common, operation: "settings.get" }, dependencies);
    const data = read.data as { settings: { revision: number; project: string } };
    assert.equal(data.settings.project, "Proof");
    const changed = await alertOperation("configure", { ...common, confirm: true, operation: "settings.update",
      arguments: { expected_revision: data.settings.revision, changes: { project: "Kept" } } }, dependencies);
    assert.equal(changed.ok, true);
    assert.equal((await alertOperation("secrets", { ...common, confirm: true,
      bindings: { ALERT_AGENT_TELEGRAM_TOKEN: "APPROVED_ALERT_TOKEN" } }, dependencies)).ok, true);
    assert.equal((await fs.stat(path.join(common.state_dir, "runtime.env.json"))).mode & 0o077, 0);
    assert.equal((await alertOperation("install", { ...common, source_dir: process.env.ALERT_AGENT_TEST_SOURCE,
      profile: "empty", confirm: true }, dependencies)).ok, true);
    const after = await alertOperation("inspect", { ...common, operation: "settings.get" }, dependencies);
    assert.equal((after.data as typeof data).settings.project, "Kept");
    assert.equal(JSON.stringify(after).includes("test-only-not-a-live-token"), false);
    assert.equal(await fs.stat(path.join(common.prefix, "current", "node_modules")).then(() => true, () => false), false);
  } finally {
    await transport.dispose();
    await fs.rm(root, { recursive: true, force: true });
  }
});
