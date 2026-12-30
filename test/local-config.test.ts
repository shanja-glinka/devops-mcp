import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { loadLocalConfig, saveActiveStand, saveActiveWorkspaceRoot, saveToolsConfig } from "../src/local-config.js";

test("concurrent local-config updates are locked, atomic, and preserve neighboring sections", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-local-config-"));
  try {
    await Promise.all([
      saveActiveStand(root, "production"),
      saveToolsConfig(root, { mode: "minimal", disabledTools: ["ops.apply"] })
    ]);

    const config = await loadLocalConfig(root);
    assert.equal(config.ssh?.activeStand, "production");
    assert.equal(config.tools?.mode, "minimal");
    assert.deepEqual(config.tools?.disabledTools, ["ops.apply"]);
    const stat = await fs.stat(path.join(root, ".devops-mcp", "config.toml"));
    assert.equal(stat.mode & 0o777, 0o600);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("an explicit missing DEVOPS_CONFIG_PATH fails closed instead of falling back", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-explicit-config-"));
  const previous = process.env.DEVOPS_CONFIG_PATH;
  try {
    process.env.DEVOPS_CONFIG_PATH = "missing.toml";
    await assert.rejects(loadLocalConfig(root), /DEVOPS_CONFIG_PATH does not exist/i);
  } finally {
    if (previous === undefined) {
      delete process.env.DEVOPS_CONFIG_PATH;
    } else {
      process.env.DEVOPS_CONFIG_PATH = previous;
    }
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("updates the repo-root config in place without creating a shadow override", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-root-config-"));
  const configPath = path.join(root, "config.toml");
  try {
    await fs.writeFile(configPath, [
      "[runtime]",
      "commandTimeoutMs = 4321",
      "",
      "[stands.production]",
      'execution = "ssh"',
      'host = "prod.example.test"',
      'user = "deploy"',
      ""
    ].join("\n"));

    const writtenPath = await saveActiveStand(root, "production");
    assert.equal(writtenPath, configPath);
    const config = await loadLocalConfig(root);
    assert.equal(config.runtime?.commandTimeoutMs, 4321);
    assert.equal(config.stands?.production?.host, "prod.example.test");
    assert.equal(config.ssh?.activeStand, "production");
    await assert.rejects(fs.stat(path.join(root, ".devops-mcp", "config.toml")), /ENOENT/);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("updates an explicit config in place and preserves all other sections", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-explicit-save-"));
  const configPath = path.join(root, "private", "stand.toml");
  const previous = process.env.DEVOPS_CONFIG_PATH;
  try {
    await fs.mkdir(path.dirname(configPath), { recursive: true });
    await fs.writeFile(configPath, "[permissions]\ndbWrite = true\n");
    process.env.DEVOPS_CONFIG_PATH = path.relative(root, configPath);

    const writtenPath = await saveToolsConfig(root, { mode: "minimal" });
    assert.equal(writtenPath, configPath);
    const config = await loadLocalConfig(root);
    assert.equal(config.permissions?.dbWrite, true);
    assert.equal(config.tools?.mode, "minimal");
    await assert.rejects(fs.stat(path.join(root, ".devops-mcp", "config.toml")), /ENOENT/);
  } finally {
    if (previous === undefined) {
      delete process.env.DEVOPS_CONFIG_PATH;
    } else {
      process.env.DEVOPS_CONFIG_PATH = previous;
    }
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("active workspace persistence updates the effective XDG home config", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-xdg-workspace-"));
  const xdgRoot = path.join(root, "xdg");
  const configPath = path.join(xdgRoot, "devops-mcp", "config.toml");
  const previous = process.env.XDG_CONFIG_HOME;
  try {
    process.env.XDG_CONFIG_HOME = xdgRoot;
    await fs.mkdir(path.dirname(configPath), { recursive: true });
    await fs.writeFile(configPath, "[runtime]\ncommandTimeoutMs = 7654\n", "utf8");

    const writtenPath = await saveActiveWorkspaceRoot("/srv/selected-workspace");
    assert.equal(writtenPath, configPath);
    const config = await loadLocalConfig(path.join(root, "empty-project"));
    assert.equal(config.workspace?.activeRoot, "/srv/selected-workspace");
    assert.equal(config.runtime?.commandTimeoutMs, 7654);
  } finally {
    if (previous === undefined) {
      delete process.env.XDG_CONFIG_HOME;
    } else {
      process.env.XDG_CONFIG_HOME = previous;
    }
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("active workspace persistence honors an absolute DEVOPS_CONFIG_PATH", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-explicit-workspace-"));
  const configPath = path.join(root, "explicit.toml");
  const previous = process.env.DEVOPS_CONFIG_PATH;
  try {
    await fs.writeFile(configPath, "[tools]\nmode = \"minimal\"\n", "utf8");
    process.env.DEVOPS_CONFIG_PATH = configPath;
    assert.equal(await saveActiveWorkspaceRoot("/srv/explicit-workspace"), configPath);
    const config = await loadLocalConfig("/unrelated/cwd");
    assert.equal(config.workspace?.activeRoot, "/srv/explicit-workspace");
    assert.equal(config.tools?.mode, "minimal");
  } finally {
    if (previous === undefined) {
      delete process.env.DEVOPS_CONFIG_PATH;
    } else {
      process.env.DEVOPS_CONFIG_PATH = previous;
    }
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("an unreadable workspace config is not skipped", {
  skip: process.platform === "win32" || (typeof process.getuid === "function" && process.getuid() === 0)
}, async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-unreadable-config-"));
  const configPath = path.join(root, ".devops-mcp", "config.toml");
  try {
    await fs.mkdir(path.dirname(configPath), { recursive: true });
    await fs.writeFile(configPath, "[ssh]\nactiveStand = \"production\"\n", { mode: 0o000 });
    await fs.chmod(configPath, 0o000);
    await assert.rejects(loadLocalConfig(root), /EACCES|permission denied/i);
  } finally {
    await fs.chmod(configPath, 0o600).catch(() => undefined);
    await fs.rm(root, { recursive: true, force: true });
  }
});
