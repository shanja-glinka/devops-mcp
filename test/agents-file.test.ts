import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { AgentsFileManager } from "../src/agents-file.js";
import { extractBlock, upsertBlock } from "../src/utils.js";

const MAIN_TEMPLATE = `# AGENTS

Human content must survive.

<!-- mcp:begin connection -->
EXECUTION=ssh
SSH_HOST=default.example
SSH_PORT=22
SSH_USER=root
AUTH=env:DEFAULT_PASSWORD
<!-- mcp:end connection -->

<!-- mcp:begin inventory -->
_empty_
<!-- mcp:end inventory -->

<!-- mcp:begin routing -->
_empty_
<!-- mcp:end routing -->
`;

async function withTempAgents(
  callback: (context: {
    manager: AgentsFileManager;
    mainPath: string;
    localPath: string;
    root: string;
  }) => Promise<void>,
  options: { local?: string } = {}
): Promise<void> {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-agents-"));
  const mainPath = path.join(root, "AGENTS.md");
  const localPath = path.join(root, "AGENTS.local.md");
  await fs.writeFile(mainPath, MAIN_TEMPLATE, "utf8");
  if (options.local !== undefined) {
    await fs.writeFile(localPath, options.local, { encoding: "utf8", mode: 0o600 });
    await fs.chmod(localPath, 0o600);
  }

  try {
    await callback({ manager: new AgentsFileManager(mainPath, localPath), mainPath, localPath, root });
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
}

test("named connection profile updates preserve every previously configured stand", async () => {
  await withTempAgents(async ({ manager, mainPath }) => {
    await manager.upsertConnectionProfile({
      name: "production",
      execution: "ssh",
      host: "prod.example",
      port: 2201,
      user: "deploy",
      auth: "env:PROD_PASSWORD",
      hostFingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    });
    await manager.upsertConnectionProfile({
      name: "staging",
      execution: "ssh",
      host: "staging.example",
      port: 2202,
      user: "staging",
      auth: "agent"
    });

    assert.deepEqual(await manager.listStands(), ["default", "production", "staging"]);
    assert.equal(await manager.getActiveStand(), "staging");
    assert.deepEqual(await manager.parseConnectionConfig("production"), {
      mode: "ssh",
      connection: { host: "prod.example", user: "deploy", port: 2201 },
      auth: { kind: "env", name: "PROD_PASSWORD" },
      hostFingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    });
    assert.deepEqual(await manager.parseConnectionConfig("staging"), {
      mode: "ssh",
      connection: { host: "staging.example", user: "staging", port: 2202 },
      auth: { kind: "agent" }
    });

    const content = await fs.readFile(mainPath, "utf8");
    const connection = extractBlock(content, "connection") ?? "";
    assert.match(connection, /^SSH_HOST__production=prod\.example$/m);
    assert.match(connection, /^SSH_FINGERPRINT__production=SHA256:A{43}$/m);
    assert.match(connection, /^SSH_HOST__staging=staging\.example$/m);
    assert.match(content, /Human content must survive\./);
  });
});

test("updating the unnamed default selects it without deleting named stands", async () => {
  await withTempAgents(async ({ manager, mainPath }) => {
    await manager.upsertConnectionProfile({
      name: "production",
      execution: "ssh",
      host: "prod.example",
      port: 22,
      user: "deploy",
      auth: "agent"
    });
    await manager.upsertConnectionProfile({
      execution: "local",
      host: "localhost",
      port: 22,
      user: "local-user",
      auth: "agent"
    });

    assert.deepEqual(await manager.listStands(), ["default", "production"]);
    assert.equal(await manager.getActiveStand(), "default");
    assert.deepEqual(await manager.parseConnectionConfig(), {
      mode: "local",
      connection: { host: "localhost", user: "local-user", port: 22 },
      auth: { kind: "agent" }
    });
    const connection = extractBlock(await fs.readFile(mainPath, "utf8"), "connection") ?? "";
    assert.match(connection, /^SSH_ACTIVE=default$/m);
    assert.match(connection, /^SSH_HOST__production=prod\.example$/m);
  });
});

test("a minimal local default is listed and selectable", async () => {
  await withTempAgents(async ({ manager, mainPath }) => {
    const content = await fs.readFile(mainPath, "utf8");
    await fs.writeFile(mainPath, upsertBlock(content, "connection", "EXECUTION=local"), "utf8");

    assert.deepEqual(await manager.listStands(), ["default"]);
    assert.deepEqual(await manager.parseConnectionConfig(), {
      mode: "local",
      connection: { host: "localhost", user: process.env.USER || "local", port: 22 },
      auth: { kind: "agent" }
    });
    await manager.setActiveStand("default");
    assert.equal(await manager.getActiveStand(), "default");
  });
});

test("connection profile writer never persists raw passwords", async () => {
  await withTempAgents(async ({ manager, mainPath }) => {
    const before = await fs.readFile(mainPath, "utf8");
    await assert.rejects(
      manager.upsertConnectionProfile({
        name: "production",
        execution: "ssh",
        host: "prod.example",
        port: 22,
        user: "deploy",
        auth: "password:do-not-write"
      }),
      /raw password values are never written/i
    );
    assert.equal(await fs.readFile(mainPath, "utf8"), before);

    for (const auth of ["", "env:", "env:INVALID-NAME"]) {
      await assert.rejects(
        manager.upsertConnectionProfile({
          name: "production",
          execution: "ssh",
          host: "prod.example",
          port: 22,
          user: "deploy",
          auth
        }),
        /non-empty|environment name/i
      );
      assert.equal(await fs.readFile(mainPath, "utf8"), before);
    }
  });
});

test("partial named profiles and suffixed SSH_ACTIVE fail closed", async () => {
  await withTempAgents(async ({ manager, mainPath }) => {
    const partial = MAIN_TEMPLATE.replace(
      "AUTH=env:DEFAULT_PASSWORD",
      "AUTH=env:DEFAULT_PASSWORD\nAUTH__staging=agent"
    );
    await fs.writeFile(mainPath, partial, "utf8");
    await assert.rejects(manager.listStands(), /stand "staging" is incomplete/i);
    await assert.rejects(manager.parseConnectionConfig("staging"), /incomplete/i);

    const invalidActive = MAIN_TEMPLATE.replace("EXECUTION=ssh", "SSH_ACTIVE__staging=staging\nEXECUTION=ssh");
    await fs.writeFile(mainPath, invalidActive, "utf8");
    await assert.rejects(manager.listStands(), /unsupported key "SSH_ACTIVE__staging"/i);
  });
});

test("connection parsing rejects invalid lines, unsafe default auth, and a named default", async () => {
  await withTempAgents(async ({ manager, mainPath }) => {
    const original = await fs.readFile(mainPath, "utf8");
    const invalidBodies = [
      "EXECUTION=ssh\nSSH_HOST prod.example\nSSH_PORT=22\nSSH_USER=deploy\nAUTH=agent",
      "EXECUTION=ssh\nSSH_HOST=prod.example\nSSH_PORT=22\nSSH_USER=deploy\nAUTH=",
      "EXECUTION=ssh\nSSH_HOST=prod.example\nSSH_PORT=22\nSSH_USER=deploy\nAUTH=password:secret",
      "EXECUTION__default=ssh\nSSH_HOST__default=prod.example\nSSH_PORT__default=22\nSSH_USER__default=deploy\nAUTH__default=agent"
    ];

    for (const body of invalidBodies) {
      await fs.writeFile(mainPath, upsertBlock(original, "connection", body), "utf8");
      await assert.rejects(manager.parseConnectionConfig(), /invalid line|empty AUTH|raw password|reserved/i);
    }
  });
});

test("legacy named profiles without EXECUTION migrate safely to ssh semantics", async () => {
  await withTempAgents(async ({ manager, mainPath }) => {
    const legacy = MAIN_TEMPLATE.replace(
      "AUTH=env:DEFAULT_PASSWORD",
      [
        "AUTH=env:DEFAULT_PASSWORD",
        "SSH_ACTIVE=staging",
        "SSH_HOST__staging=legacy-staging.example",
        "SSH_PORT__staging=2222",
        "SSH_USER__staging=deploy",
        "AUTH__staging=agent"
      ].join("\n")
    );
    await fs.writeFile(mainPath, legacy, "utf8");

    assert.deepEqual(await manager.listStands(), ["default", "staging"]);
    assert.deepEqual(await manager.parseConnectionConfig("staging"), {
      mode: "ssh",
      connection: { host: "legacy-staging.example", user: "deploy", port: 2222 },
      auth: { kind: "agent" }
    });
  });
});

test("connection writes prefer an existing local file while inventory and routing stay shared", async () => {
  await withTempAgents(
    async ({ manager, mainPath, localPath }) => {
      const mainBefore = await fs.readFile(mainPath, "utf8");
      const mainConnectionBefore = extractBlock(mainBefore, "connection");
      await fs.chmod(localPath, 0o644);

      await manager.upsertConnectionProfile({
        name: "private",
        execution: "ssh",
        host: "private.example",
        port: 22,
        user: "ops",
        auth: "env:PRIVATE_PASSWORD"
      });
      await manager.upsertInventorySection("private", "_last_refresh_: now\n- os: linux");
      await manager.upsertRoutingEntry("api.example -> 127.0.0.1:3000", "private");

      const main = await fs.readFile(mainPath, "utf8");
      const local = await fs.readFile(localPath, "utf8");
      assert.equal(extractBlock(main, "connection"), mainConnectionBefore);
      assert.match(extractBlock(local, "connection") ?? "", /^SSH_HOST__private=private\.example$/m);
      assert.match(extractBlock(main, "inventory") ?? "", /^## private$/m);
      assert.match(extractBlock(main, "routing") ?? "", /^\[stand:private\] api\.example -> 127\.0\.0\.1:3000$/m);
      assert.equal(extractBlock(local, "inventory"), null);
      assert.equal(extractBlock(local, "routing"), null);
      assert.equal((await fs.stat(localPath)).mode & 0o777, 0o600);
    },
    { local: "# Private overrides\n" }
  );
});

test("connection reads and writes fenced local managed block without appending a duplicate", async () => {
  const fencedLocal = [
    "# Private overrides",
    "```php-template",
    "<!-- mcp:begin connection -->",
    "SSH_ACTIVE=staging",
    "EXECUTION__staging=ssh",
    "SSH_HOST__staging=old.example",
    "SSH_PORT__staging=22",
    "SSH_USER__staging=deploy",
    "AUTH__staging=agent",
    "<!-- mcp:end connection -->",
    "```",
    ""
  ].join("\n");

  await withTempAgents(
    async ({ manager, localPath }) => {
      assert.deepEqual(await manager.parseConnectionConfig("staging"), {
        mode: "ssh",
        connection: { host: "old.example", user: "deploy", port: 22 },
        auth: { kind: "agent" }
      });

      await manager.upsertConnectionProfile({
        name: "staging",
        execution: "ssh",
        host: "new.example",
        port: 2222,
        user: "ops",
        auth: "env:STAGING_PASSWORD"
      });

      const local = await fs.readFile(localPath, "utf8");
      const connection = extractBlock(local, "connection", { includeFencedBlocks: true }) ?? "";
      assert.equal((local.match(/<!-- mcp:begin connection -->/g) ?? []).length, 1);
      assert.doesNotMatch(local, /## Connection \(managed by MCP\)/);
      assert.match(local, /^```php-template\n<!-- mcp:begin connection -->/m);
      assert.match(connection, /^SSH_HOST__staging=new\.example$/m);
      assert.match(connection, /^SSH_PORT__staging=2222$/m);
      assert.match(connection, /^SSH_USER__staging=ops$/m);
      assert.match(connection, /^AUTH__staging=env:STAGING_PASSWORD$/m);
      assert.deepEqual(await manager.parseConnectionConfig("staging"), {
        mode: "ssh",
        connection: { host: "new.example", user: "ops", port: 2222 },
        auth: { kind: "env", name: "STAGING_PASSWORD" }
      });
    },
    { local: fencedLocal }
  );
});

test("an unreadable AGENTS.local.md fails closed instead of writing private config to AGENTS.md", {
  skip: process.platform === "win32" || (typeof process.getuid === "function" && process.getuid() === 0)
}, async () => {
  await withTempAgents(
    async ({ manager, mainPath, localPath }) => {
      const mainBefore = await fs.readFile(mainPath, "utf8");
      await fs.chmod(localPath, 0o000);
      await assert.rejects(
        manager.upsertConnectionProfile({
          name: "private",
          execution: "ssh",
          host: "private.example",
          port: 22,
          user: "deploy",
          auth: "agent"
        }),
        /EACCES|permission denied/i
      );
      assert.equal(await fs.readFile(mainPath, "utf8"), mainBefore);
    },
    { local: "# unreadable private config\n" }
  );
});

test("concurrent managed-state updates are serialized and routing removal is stand-scoped", async () => {
  await withTempAgents(async ({ manager, mainPath }) => {
    await Promise.all([
      manager.upsertConnectionProfile({
        name: "alpha",
        execution: "ssh",
        host: "alpha.example",
        port: 22,
        user: "ops",
        auth: "agent"
      }),
      manager.upsertConnectionProfile({
        name: "beta",
        execution: "ssh",
        host: "beta.example",
        port: 22,
        user: "ops",
        auth: "agent"
      }),
      manager.upsertInventorySection("alpha", "- os: linux"),
      manager.upsertInventorySection("beta", "- os: freebsd"),
      manager.upsertRoutingEntry("same.example -> 127.0.0.1:3001", "alpha"),
      manager.upsertRoutingEntry("same.example -> 127.0.0.1:3002", "beta")
    ]);

    assert.deepEqual(await manager.listStands(), ["alpha", "beta", "default"]);
    let main = await fs.readFile(mainPath, "utf8");
    let inventory = extractBlock(main, "inventory") ?? "";
    let routing = extractBlock(main, "routing") ?? "";
    assert.match(inventory, /^## alpha\n- os: linux$/m);
    assert.match(inventory, /^## beta\n- os: freebsd$/m);
    assert.match(routing, /^\[stand:alpha\] same\.example -> 127\.0\.0\.1:3001$/m);
    assert.match(routing, /^\[stand:beta\] same\.example -> 127\.0\.0\.1:3002$/m);

    await manager.removeRoutingEntry("same.example", "alpha");
    main = await fs.readFile(mainPath, "utf8");
    routing = extractBlock(main, "routing") ?? "";
    assert.doesNotMatch(routing, /stand:alpha/);
    assert.match(routing, /^\[stand:beta\] same\.example -> 127\.0\.0\.1:3002$/m);
  });
});

test("separate manager instances cannot lose concurrent agent updates", async () => {
  await withTempAgents(async ({ manager, mainPath, localPath }) => {
    const secondManager = new AgentsFileManager(mainPath, localPath);
    const ownerBefore = await fs.stat(mainPath);
    await Promise.all([
      manager.upsertConnectionProfile({
        name: "agent_one",
        execution: "ssh",
        host: "one.example",
        port: 22,
        user: "ops",
        auth: "agent"
      }),
      secondManager.upsertConnectionProfile({
        name: "agent_two",
        execution: "ssh",
        host: "two.example",
        port: 22,
        user: "ops",
        auth: "agent"
      })
    ]);

    assert.deepEqual(await manager.listStands(), ["agent_one", "agent_two", "default"]);
    const ownerAfter = await fs.stat(mainPath);
    assert.equal(ownerAfter.uid, ownerBefore.uid);
    assert.equal(ownerAfter.gid, ownerBefore.gid);
  });
});

test("raw database passwords are accepted only from gitignored AGENTS.local.md", async () => {
  await withTempAgents(async ({ manager, mainPath }) => {
    await fs.appendFile(mainPath, "\nPOSTGRES_AUTH=password:tracked-secret\n", "utf8");
    await assert.rejects(manager.readGlobalKeyValues(), /not allowed in shared AGENTS\.md/);
  });

  await withTempAgents(async ({ manager }) => {
    const values = await manager.readGlobalKeyValues();
    assert.equal(values.POSTGRES_AUTH, "password:local-secret");
  }, { local: "POSTGRES_AUTH=password:local-secret\n" });
});
