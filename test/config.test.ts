import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { loadConfig } from "../src/config.js";

test("project logging.dir is restricted to a relative workspace path", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-config-log-"));
  const previous = process.env.DEVOPS_LOG_DIR;
  try {
    delete process.env.DEVOPS_LOG_DIR;

    assert.equal(loadConfig(root, { logging: { dir: "var/audit" } }).logDir, path.join(root, "var", "audit"));
    assert.throws(
      () => loadConfig(root, { logging: { dir: path.join(root, "audit") } }),
      /relative path inside the workspace/i
    );
    assert.throws(
      () => loadConfig(root, { logging: { dir: "../outside" } }),
      /must not contain '\.\.' path segments/i
    );
    assert.throws(
      () => loadConfig(root, { logging: { dir: "logs/../audit" } }),
      /must not contain '\.\.' path segments/i
    );
  } finally {
    if (previous === undefined) {
      delete process.env.DEVOPS_LOG_DIR;
    } else {
      process.env.DEVOPS_LOG_DIR = previous;
    }
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("DEVOPS_LOG_DIR is a trusted override and may point outside the workspace", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-config-env-log-"));
  const external = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-external-log-"));
  const previous = process.env.DEVOPS_LOG_DIR;
  try {
    process.env.DEVOPS_LOG_DIR = external;
    assert.equal(loadConfig(root, { logging: { dir: "../untrusted" } }).logDir, external);
  } finally {
    if (previous === undefined) {
      delete process.env.DEVOPS_LOG_DIR;
    } else {
      process.env.DEVOPS_LOG_DIR = previous;
    }
    await fs.rm(root, { recursive: true, force: true });
    await fs.rm(external, { recursive: true, force: true });
  }
});
