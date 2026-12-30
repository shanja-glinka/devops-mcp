import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";
import TOML from "@iarna/toml";

const exec = promisify(execFile);
const cli = resolve("dist/cli.js");
async function setup(t) {
  const root = await fs.mkdtemp(
    join(os.tmpdir(), "devops-project with spaces-"),
  );
  t.after(() => fs.rm(root, { force: true, recursive: true }));
  const file = (name) => join(root, name);
  const git = (...args) =>
    exec("git", args, { cwd: root }).then((r) => r.stdout.trim());
  await git("init", "-q");
  const env = {
    ...process.env,
    HOME: root,
    XDG_CONFIG_HOME: root,
    PATH: root + ":" + process.env.PATH,
  };
  const run = (args = []) =>
    exec(process.execPath, [cli, "init", "--workspace", root, ...args], {
      env,
      cwd: root,
    });
  return { root, file, git, run, env };
}
const args = [
  "--stand",
  "build",
  "--host",
  "build.example.org",
  "--user",
  "builder",
  "--client",
  "both",
];
test("project setup is idempotent and only Git ignores appear in status", async (t) => {
  const { root, run, file, git } = await setup(t);
  await fs.writeFile(file(".gitignore"), "coverage/");
  await fs.writeFile(file("AGENTS.md"), "Original project instructions\n");
  await git("add", "AGENTS.md");
  const before = await git("status", "--short");
  for (let i = 0; i < 2; ++i) {
    const res = JSON.parse((await run(args)).stdout);
    assert.deepEqual(res, {
      configured: true,
      client: "both",
      stand: "build",
      auth: "agent",
      verified: false,
      pinned: false,
    });
  }
  assert.equal(await git("status", "--short"), before);
  const rules = await fs.readFile(file(".gitignore"), "utf8");
  assert.ok(rules.startsWith("coverage/\n"));
  assert.equal(rules.match(/\/AGENTS\.local\.md$/gm).length, 1);
  for (const name of [
    "AGENTS.local.md",
    ".devops-mcp/config.toml",
    ".codex/config.toml",
    ".mcp.json",
  ]) {
    assert.equal((await fs.stat(file(name))).mode & 0o777, 0o600);
  }
  assert.equal(
    await fs.readFile(file("AGENTS.md"), "utf8"),
    "Original project instructions\n",
  );
  assert.equal(
    TOML.parse(await fs.readFile(file(".codex/config.toml"), "utf8"))
      .mcp_servers["devops-mcp"].env.DEVOPS_WORKSPACE_ROOT,
    await fs.realpath(root),
  );
  assert.equal(
    JSON.parse(await fs.readFile(file(".mcp.json"), "utf8")).mcpServers[
      "devops-mcp"
    ].env.DEVOPS_WORKSPACE_ROOT,
    await fs.realpath(root),
  );
  await assert.rejects(run(args.map((x) => (x === "builder" ? "someone" : x))));
  assert.equal(
    TOML.parse(await fs.readFile(file(".devops-mcp/config.toml"), "utf8"))
      .stands.build.user,
    "builder",
  );
});
test("private files cannot already be tracked or redirected through symlinks", async (t) => {
  const { run, file, git } = await setup(t);
  await fs.writeFile(file("AGENTS.local.md"), "original");
  await git("add", "-f", "AGENTS.local.md");
  await assert.rejects(run(args));
  assert.equal(await fs.readFile(file("AGENTS.local.md"), "utf8"), "original");
  await git("rm", "-q", "--cached", "AGENTS.local.md");
  await fs.symlink(file("AGENTS.local.md"), file(".gitignore"));
  await assert.rejects(run(args));
  assert.equal(await fs.readFile(file("AGENTS.local.md"), "utf8"), "original");
  await fs.unlink(file(".gitignore"));
  await fs.symlink(file(".git"), file(".codex"));
  await assert.rejects(run(args));
  await assert.rejects(fs.access(file(".git/config.toml")));
});
test("SSH alias setup resolves configuration only and rejects unsupported proxy routes", async (t) => {
  const { run, file } = await setup(t);
  const script =
    '#!/bin/sh\n[ "$1:$2:$3" = "-G:--:fixture" ] || exit 1\nprintf "hostname test.example.org\\\\nuser builder\\\\nport 2222\\\\n"\n';
  await fs.writeFile(file("ssh"), script + "echo proxyjump jump\n", {
    mode: 0o700,
  });
  await assert.rejects(run(["--ssh", "fixture"]));
  await fs.writeFile(file("ssh"), script);
  const result = await run(["--ssh", "fixture"]);
  assert.equal(JSON.parse(result.stdout).stand, "fixture");
  const profile = TOML.parse(
    await fs.readFile(file(".devops-mcp/config.toml"), "utf8"),
  ).stands.fixture;
  assert.equal(profile.port, 2222);
  assert.equal(profile.host, "test.example.org");
  await assert.rejects(fs.access(file("AGENTS.md")));
  await assert.rejects(fs.access(file("CLAUDE.md")));
});
test("unrelated client configuration survives and existing server definitions are not replaced", async (t) => {
  const { run, file } = await setup(t);
  const custom = { mcpServers: { other: { command: "node" } }, custom: true };
  await fs.writeFile(file(".mcp.json"), JSON.stringify(custom));
  await fs.mkdir(file(".codex"));
  await fs.writeFile(
    file(".codex/config.toml"),
    "# keep me\n[features]\nkeep = true\n",
  );
  await run(args);
  assert.match(
    await fs.readFile(file(".codex/config.toml"), "utf8"),
    /^# keep me/,
  );
  const stored = JSON.parse(await fs.readFile(file(".mcp.json"), "utf8"));
  assert.deepEqual(stored.mcpServers.other, custom.mcpServers.other);
  stored.mcpServers["devops-mcp"].command = "other";
  await fs.writeFile(file(".mcp.json"), JSON.stringify(stored));
  await assert.rejects(run(args));
  assert.equal(
    JSON.parse(await fs.readFile(file(".mcp.json"), "utf8")).mcpServers[
      "devops-mcp"
    ].command,
    "other",
  );
});
test("rollback reclaims a dead updater lock but refuses a live one", async (t) => {
  const { root, file } = await setup(t);
  const id = "a".repeat(40);
  const dir = file("releases/" + id);
  await fs.mkdir(join(dir, "dist"), { recursive: true });
  await fs.writeFile(join(dir, "RELEASE_SHA"), id);
  await fs.writeFile(join(dir, "dist", "index.js"), 'console.log("1.0.0")');
  const run = () =>
    exec(process.execPath, [cli, "update", "--prefix", root, "--rollback", id]);
  const lock = file(".update.lock");
  await fs.mkdir(lock);
  const marker = "-12345678-1234-1234-1234-123456789012";
  await fs.writeFile(join(lock, process.pid + marker), "");
  await assert.rejects(run());
  await fs.rename(
    join(lock, process.pid + marker),
    join(lock, "99999999" + marker),
  );
  await run();
  assert.equal(await fs.realpath(file("current")), await fs.realpath(dir));
  await assert.rejects(fs.access(lock));
});
