import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

// Always use a new local fixture. No operator credentials, SSH or installed profiles.
const root = await mkdtemp(join(tmpdir(), "devops-bench-"));
const entry = fileURLToPath(new URL("../dist/index.js", import.meta.url));
const samples = { initialize_ms: [], discovery_ms: [], client_rss_mib: [], local_run_ms: [], local_exec_ms: [] };
const metadata = {
  rss_scope: "stdio process only, excluding shared broker",
  node: process.version,
  platform: process.platform,
  arch: process.arch,
};

async function measure(series, action) {
  const started = performance.now();
  const result = await action();
  series.push(performance.now() - started);
  return result;
}

function stats(series) {
  const sorted = series.toSorted((a, b) => a - b);
  const percentile = (p) => Number(sorted[Math.ceil(sorted.length * p) - 1].toFixed(2));
  return { n: sorted.length, p50: percentile(0.5), p95: percentile(0.95) };
}

async function sample(bootstrap = false) {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [entry],
    cwd: root,
    env: {
      HOME: root,
      XDG_CONFIG_HOME: root,
      DEVOPS_WORKSPACE_ROOT: root,
      DEVOPS_CONFIG_PATH: join(root, "config.toml"),
      DEVOPS_MCP_OPERATION_DIR: join(root, "operations"),
      DEVOPS_SAFE_MODE: "0",
      DEVOPS_ONCALL: "false",
    },
  });
  const client = new Client({ name: "devops-benchmark", version: "1.0.0" });
  try {
    if (bootstrap) {
      await client.connect(transport);
      const result = await client.callTool({ name: "devops.install", arguments: {} });
      assert.equal(result.isError, false, "bootstrap failed");
      return;
    }
    await measure(samples.initialize_ms, () => client.connect(transport));
    const { tools } = await measure(samples.discovery_ms, () => client.listTools());
    metadata.tools = tools.length;
    metadata.catalog_bytes = Buffer.byteLength(JSON.stringify(tools));
    await sleep(250);
    const rss = Number(execFileSync("ps", ["-o", "rss=", "-p", String(transport.pid)], { encoding: "utf8" }));
    assert.ok(rss > 0, "could not sample the MCP server");
    samples.client_rss_mib.push(rss / 1024);
    for (const [name, series, count] of [
      ["ops.run", samples.local_run_ms, 10],
      ["ops.exec", samples.local_exec_ms, 3],
    ]) {
      for (let i = 0; i < count; i++) {
        const response = await measure(series, () =>
          client.callTool({
            name,
            arguments: { stand: "fixture", command: "printf ok", ...(name === "ops.exec" && { wait_ms: 5000 }) },
          }),
        );
        assert.equal(response.isError, false, name);
        assert.equal(response.structuredContent.data.stdout, "ok", name);
        assert.equal(response.structuredContent.data.code, 0, name);
      }
    }
  } finally {
    await client.close();
  }
}

try {
  await writeFile(join(root, "config.toml"), '[stands.fixture]\nexecution = "local"\n');
  await writeFile(join(root, "AGENTS.local.md"), "");
  await sample(true);
  for (let i = 0; i < 7; i++) await sample();
  const measurements = Object.fromEntries(Object.entries(samples).map(([name, series]) => [name, stats(series)]));
  console.log(JSON.stringify({ ...metadata, ...measurements }, null, 2));
} finally {
  await rm(root, { recursive: true, force: true });
}
