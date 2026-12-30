import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { LocalExecutor } from "../src/local-executor.js";
import { quoteShellArg } from "../src/utils.js";

test("local timeout terminates the whole process group", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-timeout-"));
  const marker = path.join(root, "late-write");
  const executor = new LocalExecutor(100, 2_000);

  try {
    const started = Date.now();
    const result = await executor.exec(`sleep 2; printf late > ${quoteShellArg(marker)}`);
    assert.equal(result.timedOut, true);
    assert.equal(result.ok, false);
    assert.ok(Date.now() - started < 1_500, `timeout took ${Date.now() - started} ms`);
    await new Promise((resolve) => setTimeout(resolve, 250));
    assert.equal(await fs.stat(marker).then(() => true, () => false), false);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("local timeout force-kills a TERM-ignoring descendant after its parent exits", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-stubborn-timeout-"));
  const pidFile = path.join(root, "child.pid");
  // Hosted CI can take longer than 100 ms merely to schedule bash, fork the
  // descendant and persist its PID. Keep the test focused on the one-second
  // TERM→KILL grace period instead of racing process startup.
  const executor = new LocalExecutor(500, 2_000);
  let descendantPid: number | undefined;

  try {
    const command = [
      "(trap '' TERM HUP; exec </dev/null >/dev/null 2>&1; while :; do sleep 1; done) &",
      `descendant=$!; printf '%s' \"$descendant\" > ${quoteShellArg(pidFile)}; wait`
    ].join(" ");
    const result = await executor.exec(command);
    descendantPid = Number((await fs.readFile(pidFile, "utf8")).trim());
    assert.equal(result.timedOut, true);
    assert.ok(result.durationMs >= 1_000, `force-kill grace was skipped (${result.durationMs} ms)`);
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.throws(() => process.kill(descendantPid, 0), /ESRCH/);
  } finally {
    if (descendantPid) {
      try {
        process.kill(descendantPid, "SIGKILL");
      } catch {
        // Already terminated as expected.
      }
    }
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("sudo fallback never repeats a failed command with side effects", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-sudo-"));
  const marker = path.join(root, "attempts");
  const executor = new LocalExecutor(5_000, 2_000);

  try {
    const result = await executor.execWithSudoFallback(`printf x >> ${quoteShellArg(marker)}; false`);
    assert.equal(result.ok, false);
    assert.equal(await fs.readFile(marker, "utf8"), "x");
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("local command output is bounded while the process is running", async () => {
  const executor = new LocalExecutor(5_000, 100);
  const result = await executor.exec("printf '%01000d' 0");
  assert.equal(result.ok, true);
  assert.match(result.stdout, /truncated 900 chars/);
  assert.ok(result.stdout.length < 160);
});

test("local executor can explicitly fall back to POSIX sh", async () => {
  const executor = new LocalExecutor(5_000, 2_000, undefined, "/bin/sh");
  const result = await executor.exec("printf '%s' \"$0\"");
  assert.equal(result.ok, true);
  assert.equal(result.stdout, "/bin/sh");
});
