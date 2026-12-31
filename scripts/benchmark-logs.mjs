#!/usr/bin/env node
// Reproducible, local-only MCP workload. Never serialize MCP envelopes, paths,
// process metadata or real log content into the public evidence.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const args = new Set(process.argv.slice(2));
if ([...args].some(arg => !["--verify", "--tokens"].includes(arg))) {
  throw Error("Run benchmark:logs with optional --verify and --tokens");
}
const stand = "fixture";
const rows = 18000;
const failures = [2, 9000, 17999];
const record = i => String(i).padStart(5, "0") + (failures.includes(i) ? " FAIL " : " GOOD ") + String(i).padStart(40, "0") + "\n";
const fixture = Array.from({ length: rows }, (_, i) => record(i + 1)).join("");
const selected = failures.map(record).join("");
const root = await realpath(await mkdtemp(join(tmpdir(), "devops-log-benchmark-")));
const entry = fileURLToPath(new URL("../dist/index.js", import.meta.url));
const client = new Client({ name: "devops-log-benchmark", version: "1" });
const call = async (name, params = {}) => {
  const result = await client.callTool({ name, arguments: params });
  assert.equal(result.isError, false, name + " failed");
  return result.structuredContent.data;
};

async function run() {
  const path = join(root, "fixture.log");
  const config = join(root, "config.toml");
  await writeFile(config, '[stands.fixture]\nexecution = "local"\n');
  await writeFile(join(root, "AGENTS.local.md"), "");
  await writeFile(path, fixture);
  await client.connect(new StdioClientTransport({
    command: process.execPath, args: [entry], cwd: root, stderr: "ignore",
    env: {
      HOME: root, XDG_CONFIG_HOME: root, DEVOPS_CONFIG_PATH: config, DEVOPS_SHARED: "0",
      DEVOPS_WORKSPACE_ROOT: root, DEVOPS_SAFE_MODE: "0", DEVOPS_ONCALL: "false",
      DEVOPS_MCP_OPERATION_DIR: join(root, "jobs"), DEVOPS_MAX_OUTPUT_CHARS: "12000",
    },
  }));
  await call("devops.install");
  await call("tools.configure", { mode: "all" });
  const cmd = { stand, cwd: root, command: "cat fixture.log" };
  const head = await call("ops.run", { ...cmd, output_view: "head" });
  const both = await call("ops.run", cmd);
  const search = await call("logs.read", { stand, source: "file", path, match: "FAIL" });
  const job = await call("ops.exec", { ...cmd, wait_ms: 5000 });
  const id = { operation_id: job.operation_id };
  const status = await call("ops.status", id);
  const compact = await call("ops.status", { ...id, compact: true });
  const end = await call("ops.output", { ...id, tail: true, length: 104 });
  const cleaned = await call("ops.cleanup", id);
  assert.ok(head.stdout_truncated && both.stdout_truncated);
  assert.equal(both.stdout_omitted_chars, fixture.length - 12000);
  assert.equal(search.matches, failures.length);
  assert.ok(search.eof && search.scan_complete && search.output === selected);
  assert.ok(status.stdout === fixture.slice(0, 12000) && !("stdout" in compact) && !("stderr" in compact));
  assert.equal(compact.stdout_bytes, fixture.length);
  assert.ok(end.eof && end.content === fixture.slice(-104));
  assert.equal(cleaned.output_removed, true);

  const samples = { full_fixture: fixture, head: head.stdout, head_tail: both.stdout, target_search: search.output };
  let counts;
  if (args.has("--tokens")) {
    const script = `import sys,json,tiktoken
enc=tiktoken.get_encoding("o200k_base")
print(json.dumps({k:len(enc.encode_ordinary(v)) for k,v in json.load(sys.stdin).items()}))`;
    counts = JSON.parse(execFileSync("python3", ["-c", script], {
      input: JSON.stringify(samples), encoding: "utf8", stdio: ["pipe", "pipe", "ignore"],
    }));
  }
  const metrics = Object.fromEntries(Object.entries(samples).map(([name, text]) => {
    const ids = [...text.matchAll(/^(\d{5}) FAIL /gm)].map(match => Number(match[1]));
    return [name, {
      bytes: Buffer.byteLength(text), visible_failures: ids,
      ...(counts && { o200k_base_tokens: counts[name] }),
    }];
  }));
  assert.deepEqual(metrics.head.visible_failures, [2]);
  assert.deepEqual(metrics.head_tail.visible_failures, [2, 17999]);
  assert.deepEqual(metrics.target_search.visible_failures, failures);
  return {
    schema: 1, rows, preview_chars: 12000, fixture_sha256: createHash("sha256").update(fixture).digest("hex"),
    samples: metrics, status_stdout_bytes: { default: Buffer.byteLength(status.stdout), compact: 0 },
  };
}

try {
  const result = await run();
  if (args.has("--verify")) {
    const expected = JSON.parse(await readFile(new URL("../benchmarks/logs.json", import.meta.url), "utf8"));
    if (!args.has("--tokens")) for (const sample of Object.values(expected.samples)) delete sample.o200k_base_tokens;
    assert.deepEqual(result, expected);
  }
  console.log(JSON.stringify(result, null, 2));
} catch (error) {
  // Avoid echoing environment-dependent exceptions or data into public CI logs.
  console.error("Synthetic log benchmark failed. Check the build, Python 3, optional tiktoken and expected metrics.");
  if (error instanceof assert.AssertionError) console.error("Check failed at", error.stack?.match(/benchmark-logs\.mjs:\d+:\d+/)?.[0]);
  process.exitCode = 1;
} finally {
  try { await client.close(); } finally { await rm(root, { recursive: true, force: true }); }
}
