import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
const entry = fileURLToPath(new URL("../src/index.ts", import.meta.url));
async function connect(root: string, oncall = false) {
  const env = Object.fromEntries(Object.entries(process.env).filter((x): x is [
    string,
    string
  ] => x[1] !== undefined));
  Object.assign(env, { DEVOPS_WORKSPACE_ROOT: root, DEVOPS_MCP_OPERATION_DIR: path.join(root, "host-operations"), DEVOPS_SAFE_MODE: "0", DEVOPS_ONCALL: oncall ? "true" : "false" });
  const transport = new StdioClientTransport({ command: process.execPath, args: ["--import", import.meta.resolve("tsx"), entry], cwd: root, env, stderr: "pipe" });
  transport.stderr?.on("data", () => { });
  const client = new Client({ name: "upgrade-protocol-test", version: "1.0.0" });
  await client.connect(transport);
  return client;
}
const payload = (result: any) => result.structuredContent as any;
test("native MCP exposes full commands/files, useful errors, correlated audit and reconnectable operations", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-protocol-"));
  let client: Client | undefined;
  try {
    await fs.writeFile(path.join(root, "AGENTS.local.md"), "<!-- mcp:begin connection -->\nEXECUTION=local\n<!-- mcp:end connection -->\n");
    client = await connect(root);
    assert.equal((await client.callTool({ name: "devops.install", arguments: {} })).isError, false);
    const tools = (await client.listTools()).tools;
    for (const name of ["ops.exec", "ops.status", "ops.output", "ops.cleanup", "logs.read", "files.upload", "files.download", "files.sync"])
      assert.ok(tools.some(t => t.name === name), name);
    assert.deepEqual(tools.find(t => t.name === "ops.apply")!.inputSchema.required, ["command"]);
    for (const stand of [42, null, " "]) {
      const bad = await client.callTool({ name: "logs.read", arguments: { source: "file", path: path.join(root, "AGENTS.local.md"), stand } });
      assert.equal(bad.isError, true);
    }
    const literal = await client.callTool({ name: "ops.run", arguments: { command: "printf '...[truncated 100 chars]'" } });
    assert.equal(payload(literal).data.stdout_truncated, false);
    const normal = await client.callTool({ name: "ops.run", arguments: { command: `cat > '${path.join(root, "input")}'; printf '%s\\n' \"$(printf good)\" | sed s/good/complete/`, stdin: "audit-must-hide-stdin", env: { TEST_SECRET: "audit-must-hide-env" }, wait_ms: 5000 } });
    assert.equal(normal.isError, false);
    assert.equal(payload(normal).data.stdout, "complete\n");
    const failure = await client.callTool({ name: "ops.exec", arguments: { command: "printf detail-of-failure >&2; exit 23", wait_ms: 5000 } });
    assert.equal(failure.isError, true);
    const text = JSON.parse((failure.content as any)[0].text);
    assert.deepEqual(text, payload(failure));
    assert.equal(text.error.exit_code, 23);
    assert.equal(text.error.stderr, "detail-of-failure");
    const input = path.join(root, "binary"), target = path.join(root, "deployed", "binary");
    const bytes = Buffer.from([0, 255, 128, 10, 0, 1]);
    await fs.writeFile(input, bytes);
    const uploaded = await client.callTool({ name: "files.upload", arguments: { source_path: input, destination_path: target } });
    assert.equal(uploaded.isError, false);
    assert.deepEqual(await fs.readFile(target), bytes);
    const launched = await client.callTool({ name: "ops.exec", arguments: { command: "sleep .5; printf survived-client", background: true } });
    const id = payload(launched).data.operation_id;
    await client.close();
    client = await connect(root);
    let status: any;
    for (let i = 0; i < 30; i++) {
      status = payload(await client.callTool({ name: "ops.status", arguments: { operation_id: id } }));
      if (status.data.status === "succeeded")
        break;
      await new Promise(r => setTimeout(r, 50));
    }
    assert.equal(status.data.status, "succeeded");
    assert.equal(status.data.stdout, "survived-client");
    const logFiles = await fs.readdir(path.join(root, ".devops-logs"));
    const raw = (await Promise.all(logFiles.map(f => fs.readFile(path.join(root, ".devops-logs", f), "utf8")))).join("");
    assert.doesNotMatch(raw, /audit-must-hide-(stdin|env)/);
    const records = raw.trim().split("\n").map(line => JSON.parse(line));
    const failed = records.find(r => r.requestId === text.request_id && r.phase === "completed");
    assert.equal(failed.errorCode, "COMMAND_FAILED");
    assert.doesNotMatch(failed.error, /detail-of-failure/);
    assert.equal(failed.exitCode, 23);
    assert.equal(failed.serverVersion, JSON.parse(await fs.readFile(new URL("../package.json", import.meta.url), "utf8")).version);
    assert.ok(records.some(r => r.requestId === text.request_id && r.phase === "started"));
    assert.ok(failed.sessionId);
    await client.close();
    client = await connect(root, true);
    const blocked = await client.callTool({ name: "ops.exec", arguments: { command: "printf oncall-should-not-execute" } });
    assert.equal(blocked.isError, true);
    assert.match(payload(blocked).summary, /On-call/);
  }
  finally {
    await client?.close();
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("reconnection upgrades the installed guide and damaged blocks retain discovery", async () => {
  const root=await fs.mkdtemp(path.join(os.tmpdir(),"devops-guide-upgrade-"));let client:Client|undefined;
  try {
    await fs.writeFile(path.join(root,"AGENTS.local.md"),"<!-- mcp:begin connection -->\nEXECUTION=local\n<!-- mcp:end connection -->\n");
    client=await connect(root);await client.callTool({name:"devops.install",arguments:{}});await client.close();client=undefined;
    const local=path.join(root,"AGENTS.local.md");let text=await fs.readFile(local,"utf8");text=text.replace(/server_version=[0-9.]+/g,"server_version=0.2.0").replace("full shell scripts","OLD GUIDE");await fs.writeFile(local,text);
    client=await connect(root);const guide=payload(await client.callTool({name:"devops.guide",arguments:{}}));assert.match(guide.data.guide,/full shell scripts/);assert.doesNotMatch(guide.data.guide,/OLD GUIDE/);assert.doesNotMatch(await fs.readFile(local,"utf8"),/OLD GUIDE/);
    await client.close();client=undefined;
    await fs.appendFile(local,"\n<!-- mcp:begin inventory -->\nfirst\n<!-- mcp:end inventory -->\n<!-- mcp:begin inventory -->\nsecond\n<!-- mcp:end inventory -->\n");
    client=await connect(root);const tools=(await client.listTools()).tools;assert.ok(tools.some(t=>t.name==="devops.guide"));
    const invalid=payload(await client.callTool({name:"devops.guide",arguments:{}}));assert.equal(invalid.data.bootstrap.status,"invalid");assert.match(invalid.data.bootstrap.error,/Duplicate/);
  } finally {await client?.close();await fs.rm(root,{recursive:true,force:true});}
});
