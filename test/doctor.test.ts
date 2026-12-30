import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { AgentsFileManager } from "../src/agents-file.js";
import type { AppConfig } from "../src/config.js";
import { DevopsService } from "../src/devops-service.js";
import type { CommandExecutor, RemoteCommandResult } from "../src/types.js";

function commandResult(command: string, stdout = "", ok = true): RemoteCommandResult {
  return { ok, command, stdout, stderr: "", code: ok ? 0 : 1, durationMs: 1, timedOut: false };
}

test("doctor uses the selected inventory section and does not require SSH secrets for local execution", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-doctor-"));
  const agentsPath = path.join(root, "AGENTS.md");
  const runbooksDir = path.join(root, "runbooks");
  const now = new Date().toISOString();
  try {
    await fs.mkdir(runbooksDir);
    await fs.writeFile(agentsPath, [
      "<!-- mcp:begin devops-bootstrap -->",
      "status=installed",
      "version=1",
      "<!-- mcp:end devops-bootstrap -->",
      "<!-- mcp:begin inventory -->",
      "## staging",
      "_last_refresh_: 2000-01-01T00:00:00.000Z",
      "## production",
      `_last_refresh_: ${now}`,
      "<!-- mcp:end inventory -->",
      ""
    ].join("\n"), "utf8");

    const config: AppConfig = {
      rootDir: root,
      agentsFilePath: agentsPath,
      logDir: path.join(root, ".logs"),
      reportsDir: path.join(root, "reports"),
      runbooksDir,
      templatesDir: path.join(root, "templates"),
      safeMode: false,
      permissions: { dbWrite: true },
      commandTimeoutMs: 1_000,
      maxOutputChars: 10_000,
      sshIdleMs: 5_000,
      localConfig: {
        stands: {
          production: { execution: "local", host: "localhost", user: "runner", auth: "env:UNSET_AND_UNUSED" }
        }
      }
    };
    const executor: CommandExecutor = {
      async exec(command) {
        return commandResult(command, command.includes("printf devops-mcp-ok") ? "devops-mcp-ok" : "", true);
      },
      async execWithSudoFallback(command) { return commandResult(command, "", true); },
      async putContent() {},
      async dispose() {}
    };
    const manager = {
      async withSsh(_connection: unknown, fn: (value: CommandExecutor) => Promise<unknown>) {
        return fn(executor);
      }
    };
    const service = new DevopsService(config, new AgentsFileManager(agentsPath), manager as never);
    const result = await service.doctor({ stand: "production" });
    const checks = (result.data as { checks: Array<{ name: string; detail: string; status: string }> }).checks;
    const inventory = checks.find((check) => check.name === "inventory");
    const secret = checks.find((check) => check.name === "ssh_secret");
    assert.equal(inventory?.status, "ok");
    assert.match(inventory?.detail ?? "", /stand=production/);
    assert.doesNotMatch(inventory?.detail ?? "", /2000-01-01/);
    assert.equal(secret?.status, "ok");
    assert.match(secret?.detail ?? "", /not applicable for local execution/);
    const bridge = checks.find((check) => check.name === "claude_bridge");
    assert.equal(bridge?.status, "warn");
    assert.match(bridge?.detail ?? "", /CLAUDE\.md is missing/);

    await fs.writeFile(path.join(root, "CLAUDE.md"), "@AGENTS.md\n@AGENTS.local.md\n@AGENTS.devops.md\n", "utf8");
    const healthy = (await service.doctor({ stand: "production" })).data as { checks: Array<{ name: string; status: string }> };
    assert.equal(healthy.checks.find((check) => check.name === "claude_bridge")?.status, "ok");
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});
