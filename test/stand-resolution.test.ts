import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { AgentsFileManager } from "../src/agents-file.js";
import type { AppConfig } from "../src/config.js";
import { DevopsService } from "../src/devops-service.js";
import type { ConnectionConfig } from "../src/types.js";

type StandResolver = {
  resolveStandName(stand?: string): Promise<string>;
  resolveConnectionConfig(stand?: string): Promise<ConnectionConfig>;
};

test("a sole local-config stand is the same effective stand reported to agents", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-stand-resolution-"));
  const agentsPath = path.join(root, "AGENTS.md");
  await fs.writeFile(
    agentsPath,
    "<!-- mcp:begin connection -->\nEXECUTION=ssh\nSSH_HOST=legacy.example\nSSH_PORT=22\nSSH_USER=legacy\nAUTH=agent\n<!-- mcp:end connection -->\n",
    "utf8"
  );

  const config = {
    rootDir: root,
    localConfig: {
      stands: {
        production: {
          execution: "ssh",
          host: "prod.example",
          user: "deploy",
          port: 2222,
          auth: "agent"
        }
      }
    }
  } as AppConfig;
  const service = new DevopsService(config, new AgentsFileManager(agentsPath), {} as never) as unknown as StandResolver;

  try {
    assert.equal(await service.resolveStandName(), "production");
    assert.deepEqual(await service.resolveConnectionConfig(), {
      mode: "ssh",
      connection: { host: "prod.example", user: "deploy", port: 2222 },
      auth: { kind: "agent" }
    });
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("sole named stands from local config and AGENTS remain ambiguous without an active pointer", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-stand-conflict-"));
  const agentsPath = path.join(root, "AGENTS.md");
  await fs.writeFile(
    agentsPath,
    [
      "<!-- mcp:begin connection -->",
      "EXECUTION__staging=ssh",
      "SSH_HOST__staging=staging.example",
      "SSH_PORT__staging=22",
      "SSH_USER__staging=deploy",
      "AUTH__staging=agent",
      "<!-- mcp:end connection -->"
    ].join("\n"),
    "utf8"
  );
  const config = {
    rootDir: root,
    localConfig: {
      stands: {
        production: { execution: "ssh", host: "prod.example", user: "deploy", port: 22, auth: "agent" }
      }
    }
  } as AppConfig;
  const service = new DevopsService(config, new AgentsFileManager(agentsPath), {} as never) as unknown as StandResolver;

  try {
    await assert.rejects(service.resolveStandName(), /No active stand is selected/i);
    await assert.rejects(service.resolveConnectionConfig(), /No active stand is selected/i);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});
