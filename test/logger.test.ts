import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { ToolLogger } from "../src/logger.js";

test("audit logs use private directory and file modes", {
  skip: process.platform === "win32"
}, async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-logger-"));
  const logDir = path.join(root, "logs");
  try {
    const logger = new ToolLogger(logDir);
    await logger.log({
      timestamp: "2026-07-13T10:00:00.000Z",
      tool: "redis.set",
      params: { value: "***" },
      ok: true,
      changed: true,
      durationMs: 1
    });

    const dirStat = await fs.stat(logDir);
    const fileStat = await fs.stat(path.join(logDir, "devops-mcp-2026-07-13.jsonl"));
    assert.equal(dirStat.mode & 0o777, 0o700);
    assert.equal(fileStat.mode & 0o777, 0o600);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("an existing log directory keeps its operator-managed mode", {
  skip: process.platform === "win32"
}, async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-existing-logger-"));
  const logDir = path.join(root, "logs");
  try {
    await fs.mkdir(logDir, { mode: 0o755 });
    await fs.chmod(logDir, 0o755);

    const logger = new ToolLogger(logDir);
    await logger.log({
      timestamp: "2026-07-13T10:00:00.000Z",
      tool: "system.health",
      params: {},
      ok: true,
      changed: false,
      durationMs: 1
    });

    const dirStat = await fs.stat(logDir);
    const fileStat = await fs.stat(path.join(logDir, "devops-mcp-2026-07-13.jsonl"));
    assert.equal(dirStat.mode & 0o777, 0o755);
    assert.equal(fileStat.mode & 0o777, 0o600);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("a symbolic-link log directory is rejected without writing through it", {
  skip: process.platform === "win32"
}, async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-symlink-logger-"));
  const external = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-symlink-target-"));
  const logDir = path.join(root, "logs");
  try {
    await fs.symlink(external, logDir, "dir");
    const logger = new ToolLogger(logDir);
    await assert.rejects(
      logger.log({
        timestamp: "2026-07-13T10:00:00.000Z",
        tool: "system.health",
        params: {},
        ok: true,
        changed: false,
        durationMs: 1
      }),
      /refusing to use symbolic link as log directory/i
    );
    assert.deepEqual(await fs.readdir(external), []);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
    await fs.rm(external, { recursive: true, force: true });
  }
});
