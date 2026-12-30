import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { CLAUDE_BRIDGE_IMPORTS, CLAUDE_BRIDGE_RULES, ensureClaudeBridge, listClaudeImports } from "../src/claude-bridge.js";

async function withTempRoot(fn: (root: string) => Promise<void>): Promise<void> {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-claude-bridge-"));
  try {
    await fn(root);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
}

test("ensureClaudeBridge creates CLAUDE.md with the AGENTS imports when it is missing", async () => {
  await withTempRoot(async (root) => {
    const result = await ensureClaudeBridge(root);
    assert.equal(result.action, "created");
    assert.equal(result.filePath, path.join(root, "CLAUDE.md"));
    const content = await fs.readFile(result.filePath, "utf8");
    for (const entry of CLAUDE_BRIDGE_IMPORTS) {
      assert.ok(listClaudeImports(content).has(entry), `missing ${entry}`);
    }
    assert.ok(content.startsWith("<!-- devops-mcp:"));
    assert.ok(!content.includes("@AGENTS.local.md"));
    assert.ok(content.includes(CLAUDE_BRIDGE_RULES));
  });
});

test("ensureClaudeBridge prepends only missing imports and keeps existing content byte-for-byte", async () => {
  await withTempRoot(async (root) => {
    const original = "# My project\n\n@AGENTS.md\n\nUse `@AGENTS.local.md` literally here.\n";
    const filePath = path.join(root, "CLAUDE.md");
    await fs.writeFile(filePath, original, "utf8");

    const result = await ensureClaudeBridge(root);
    assert.equal(result.action, "updated");
    const content = await fs.readFile(filePath, "utf8");
    assert.equal(content, `@AGENTS.devops.md\n\n${original}\n${CLAUDE_BRIDGE_RULES}\n`);
    assert.equal(content.split("@AGENTS.md\n").length, 2, "@AGENTS.md must not be duplicated");

    const again = await ensureClaudeBridge(root);
    assert.equal(again.action, "unchanged");
    assert.equal(await fs.readFile(filePath, "utf8"), content);
  });
});

test("listClaudeImports ignores imports inside fenced code blocks and inline code", () => {
  const content = [
    "```md",
    "@AGENTS.md",
    "```",
    "See `@AGENTS.local.md` for details.",
    "- @AGENTS.devops.md",
    ""
  ].join("\n");
  const imports = listClaudeImports(content);
  assert.deepEqual([...imports], ["@AGENTS.devops.md"]);
});
