import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import type { AppConfig } from "../src/config.js";
import { DevopsService } from "../src/devops-service.js";

test("local report readers cannot escape diagnostics directories or follow symlinks", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-report-path-"));
  const reportsDir = path.join(root, "reports");
  const diagnosticsDir = path.join(reportsDir, "diagnostics");
  const baselinesDir = path.join(diagnosticsDir, "baselines");
  const outside = path.join(root, "secret.json");
  const link = path.join(diagnosticsDir, "linked.json");
  try {
    await fs.mkdir(baselinesDir, { recursive: true });
    await fs.writeFile(outside, '{"secret":"do-not-read"}\n', "utf8");
    await fs.symlink(outside, link);
    const config = {
      rootDir: root,
      reportsDir,
      localConfig: {}
    } as AppConfig;
    const service = new DevopsService(config, {} as never, {} as never);

    await assert.rejects(service.diagnosticsAnalyze({ report_path: outside }), /inside .*diagnostics/);
    await assert.rejects(service.diagnosticsAnalyze({ report_path: "../secret.json" }), /inside .*diagnostics/);
    await assert.rejects(service.diagnosticsAnalyze({ report_path: link }), /symbolic link/);
    await assert.rejects(service.baselineCompare({ before_path: outside, after_path: outside }), /inside .*baselines/);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});
