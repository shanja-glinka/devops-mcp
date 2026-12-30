import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile, readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

test("remote terminal survives process restart, separates targets, preserves shell state and expires", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "pty-test-"));
  await writeFile(
    join(root, "config.toml"),
    '[stands.lab]\nexecution="local"\n[stands.other]\nexecution="local"\n',
  );
  await writeFile(join(root, "AGENTS.local.md"), "");
  const connect = async () => {
    const client = new Client({ name: "terminal-test", version: "1" });
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: ["--import", import.meta.resolve("tsx"), fileURLToPath(new URL("../src/index.ts", import.meta.url))],
      cwd: root,
      env: { HOME: root, DEVOPS_WORKSPACE_ROOT: root, DEVOPS_SHARED: "0" },
    });
    await client.connect(transport);
    return client;
  };
  let client = await connect();
  const call = async (args: Record<string, unknown>) =>
    (await client.callTool({ name: "remote_terminal", arguments: { stand: "lab", ...args } }))
      .structuredContent as any;
  let id: string | undefined;
  t.after(async () => {
    if (id) await call({ terminal_id: id, action: "close" }).catch(() => {});
    await client.close();
    await rm(root, { recursive: true, force: true });
  });
  assert.match(client.getInstructions()!, /remote_terminal/);
  await client.callTool({ name: "devops.install", arguments: {} });
  const first = await call({
    line: "test -t 0 && mkdir work && cd work && export FLAG=secret-fixture && echo $$",
    idle_seconds: 20,
  });
  assert.equal(first.data?.state, "ready", JSON.stringify(first));
  id = first.data.terminal_id;
  assert.equal(first.data.code, 0);
  assert.match(first.data.output, /^\d+\n$/);
  await client.close();
  client = await connect();
  const next = await call({ terminal_id: id, line: 'echo $$\nprintf "%s %s\\n" "$FLAG" "\${PWD##*/}"\nfalse' });
  assert.equal(next.data.output, first.data.output + "secret-fixture work\n");
  assert.equal(next.data.code, 1);
  assert.equal((await call({ terminal_id: id, stand: "other", line: "exit" })).data.state, "lost");
  const busy = await call({ terminal_id: id, line: "sleep 15", wait_ms: 50 });
  assert.equal(busy.data.state, "active");
  const stopped = await call({ terminal_id: id, key: "Ctrl-C" });
  assert.equal(stopped.data.state, "ready");
  const paged = await call({ terminal_id: id, line: "printf '🐈cat'", limit: 4 });
  assert.equal(paged.data.output, "🐈");
  assert.equal((await call({ terminal_id: id, cursor: paged.data.cursor })).data.output, "cat");
  assert.equal((await call({ terminal_id: id, action: "close" })).data.state, "closed");
  id = (await call({ idle_seconds: 1 })).data.terminal_id;
  await sleep(1450);
  assert.equal((await call({ terminal_id: id })).data.state, "lost");
  const logs = join(root, ".devops-logs");
  for (const name of await readdir(logs))
    assert.doesNotMatch(await readFile(join(logs, name), "utf8"), /secret-fixture/);
});
