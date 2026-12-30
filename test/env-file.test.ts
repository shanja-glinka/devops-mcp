import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { loadEnvFile, type EnvFileLoadResult } from "../src/env-file.js";

async function createWorkspace(content?: string): Promise<string> {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-env-"));
  if (content !== undefined) {
    await fs.writeFile(path.join(root, ".env.devops-mcp"), content, "utf8");
  }
  return root;
}

function restoreProcessEnv(key: string, value: string | undefined): void {
  if (value === undefined) {
    delete process.env[key];
  } else {
    process.env[key] = value;
  }
}

test("workspace env values are replaced and absent files clear the previous workspace", async () => {
  const key = "DEVOPS_MCP_TEST_WORKSPACE_ENV";
  const original = process.env[key];
  const roots: string[] = [];
  const loads: EnvFileLoadResult[] = [];
  delete process.env[key];

  try {
    roots.push(
      await createWorkspace(`${key}=workspace-a\n`),
      await createWorkspace(`${key}=workspace-b\n`),
      await createWorkspace()
    );

    loads.push(await loadEnvFile(roots[0]));
    assert.equal(process.env[key], "workspace-a");

    loads.push(await loadEnvFile(roots[1]));
    assert.equal(process.env[key], "workspace-b");

    loads.push(await loadEnvFile(roots[2]));
    assert.equal(loads[2].loaded, false);
    assert.equal(process.env[key], undefined);
  } finally {
    for (const load of loads.reverse()) {
      load.rollback();
    }
    restoreProcessEnv(key, original);
    await Promise.all(roots.map((root) => fs.rm(root, { recursive: true, force: true })));
  }
});

test("an inherited process environment value has priority over every workspace file", async () => {
  const key = "DEVOPS_MCP_TEST_EXTERNAL_ENV";
  const original = process.env[key];
  const roots: string[] = [];
  const loads: EnvFileLoadResult[] = [];
  process.env[key] = "external";

  try {
    roots.push(
      await createWorkspace(`${key}=workspace-a\n`),
      await createWorkspace(`${key}=workspace-b\n`)
    );
    loads.push(await loadEnvFile(roots[0]));
    assert.equal(process.env[key], "external");
    loads.push(await loadEnvFile(roots[1]));
    assert.equal(process.env[key], "external");
  } finally {
    for (const load of loads.reverse()) {
      load.rollback();
    }
    restoreProcessEnv(key, original);
    await Promise.all(roots.map((root) => fs.rm(root, { recursive: true, force: true })));
  }
});

test("non-ENOENT read failures are propagated without changing the active environment", async () => {
  const key = "DEVOPS_MCP_TEST_ENV_READ_FAILURE";
  const original = process.env[key];
  const goodRoot = await createWorkspace(`${key}=active\n`);
  const badRoot = await createWorkspace();
  let activeLoad: EnvFileLoadResult | undefined;
  delete process.env[key];

  try {
    activeLoad = await loadEnvFile(goodRoot);
    assert.equal(process.env[key], "active");
    await fs.mkdir(path.join(badRoot, ".env.devops-mcp"));

    await assert.rejects(loadEnvFile(badRoot), (error: unknown) => {
      return error instanceof Error && "code" in error && (error as NodeJS.ErrnoException).code !== "ENOENT";
    });
    assert.equal(process.env[key], "active");
  } finally {
    activeLoad?.rollback();
    restoreProcessEnv(key, original);
    await Promise.all([goodRoot, badRoot].map((root) => fs.rm(root, { recursive: true, force: true })));
  }
});

test("a failed runtime build can roll back to the previous workspace environment", async () => {
  const key = "DEVOPS_MCP_TEST_ENV_ROLLBACK";
  const original = process.env[key];
  const roots: string[] = [];
  let previousLoad: EnvFileLoadResult | undefined;
  let attemptedLoad: EnvFileLoadResult | undefined;
  delete process.env[key];

  try {
    roots.push(
      await createWorkspace(`${key}=workspace-a\n`),
      await createWorkspace(`${key}=workspace-b\n`)
    );
    previousLoad = await loadEnvFile(roots[0]);
    attemptedLoad = await loadEnvFile(roots[1]);
    assert.equal(process.env[key], "workspace-b");

    // Mirrors buildRuntime's error path: undo the latest env transaction.
    assert.equal(attemptedLoad.rollback(), true);
    assert.equal(process.env[key], "workspace-a");
    assert.equal(attemptedLoad.rollback(), false);

    const indexSource = await fs.readFile(new URL("../src/server.ts", import.meta.url), "utf8");
    assert.match(indexSource, /catch \(error\) \{\s*envFile\.rollback\(\);\s*throw error;/);
  } finally {
    attemptedLoad?.rollback();
    previousLoad?.rollback();
    restoreProcessEnv(key, original);
    await Promise.all(roots.map((root) => fs.rm(root, { recursive: true, force: true })));
  }
});

test("a failed workspace persistence after a successful build rolls back the new environment", async () => {
  const key = "DEVOPS_MCP_TEST_ENV_POST_BUILD_ROLLBACK";
  const original = process.env[key];
  const roots: string[] = [];
  let previousLoad: EnvFileLoadResult | undefined;
  let builtRuntimeLoad: EnvFileLoadResult | undefined;
  delete process.env[key];

  try {
    roots.push(
      await createWorkspace(`${key}=workspace-a\n`),
      await createWorkspace(`${key}=workspace-b\n`)
    );
    previousLoad = await loadEnvFile(roots[0]);
    builtRuntimeLoad = await loadEnvFile(roots[1]);
    assert.equal(process.env[key], "workspace-b");

    // buildRuntime succeeded, but persisting the selected root failed.
    builtRuntimeLoad.rollback();
    assert.equal(process.env[key], "workspace-a");

    const indexSource = await fs.readFile(new URL("../src/server.ts", import.meta.url), "utf8");
    assert.match(
      indexSource,
      /configPath = await saveActiveWorkspaceRoot\(resolvedRoot\);[\s\S]*?catch \(error\) \{\s*nextRuntime\.envFile\.rollback\(\);/
    );
  } finally {
    builtRuntimeLoad?.rollback();
    previousLoad?.rollback();
    restoreProcessEnv(key, original);
    await Promise.all(roots.map((root) => fs.rm(root, { recursive: true, force: true })));
  }
});
