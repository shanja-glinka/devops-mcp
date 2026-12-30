// Read-only exercise against an explicitly supplied, bootstrapped test profile.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { realpathSync } from "node:fs";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const [root, stand] = process.argv.slice(2);
assert.ok(root && stand, "Supply the workspace and SSH profile");
const entry = fileURLToPath(new URL("../dist/index.js", import.meta.url));
const clients = Array.from({ length: 8 }, (_, i) => ({
  client: new Client({ name: "pool-test-" + i, version: "1" }),
  transport: new StdioClientTransport({
    command: process.execPath,
    args: [entry],
    cwd: root,
    env: { DEVOPS_WORKSPACE_ROOT: realpathSync(root), DEVOPS_SHARED: "1", DEVOPS_SAFE_MODE: "0" },
  }),
}));
const call = async (item, name, args) => {
  const res = await item.client.callTool({ name, arguments: args });
  assert.equal(res.isError, false, name + " failed");
  return res.structuredContent.data;
};
try {
  const started = performance.now();
  await Promise.all(clients.map(({ client, transport }) => client.connect(transport)));
  const init = Math.round(performance.now() - started);
  const a = clients[0],
    b = clients[1];
  await call(a, "safety.configure", { mode: "read-only" });
  assert.equal((await call(b, "safety.get", {})).read_only, false);
  assert.equal(
    (await a.client.callTool({ name: "remote_terminal", arguments: { stand, line: "true" } })).isError,
    true,
  );
  await call(a, "safety.configure", { mode: "standard", confirm: true });
  // SSH_CONNECTION and the socket tuple stay inside the client. Only report
  // cardinality. A shared connection has one source port for all 8 channels.
  const burst = async () => {
    const begin = performance.now();
    const results = await Promise.all(
      clients.map((c) =>
        call(c, "ops.run", { stand, command: 'test -n "$SSH_CONNECTION" && printf %s "$SSH_CONNECTION"' }),
      ),
    );
    assert.ok(results.every((x) => x.execution === "ssh" && x.stand === stand && x.stdout));
    const connections = new Set(results.map((x) => x.stdout)).size;
    assert.equal(connections, 1);
    return { connections, ms: Math.round(performance.now() - begin) };
  };
  const cold = await burst(),
    warm = await burst();
  const rss = clients.map(({ transport }) =>
    Number(execFileSync("ps", ["-o", "rss=", "-p", String(transport.pid)], { encoding: "utf8" })),
  );
  const opened = await call(a, "remote_terminal", { stand, line: "export COUNT=41 && test -t 0 && echo $$" });
  const terminal_id = opened.terminal_id;
  try {
    assert.equal(opened.state, "ready");
    assert.equal(opened.code, 0);
    await a.client.close();
    const resumed = await call(b, "remote_terminal", {
      stand,
      terminal_id,
      line: 'echo $$ && echo "$((COUNT+1))"',
    });
    assert.equal(resumed.output, opened.output + "42\n");
  } finally {
    await call(b, "remote_terminal", { stand, terminal_id, action: "close" });
  }
  console.log(
    JSON.stringify({
      clients: clients.length,
      init_ms: init,
      cold,
      warm,
      relay_rss_kib: rss,
      isolated: true,
      pty_reconnected: true,
    }),
  );
} finally {
  await Promise.allSettled(clients.map((x) => x.client.close()));
}
