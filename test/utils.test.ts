import assert from "node:assert/strict";
import test from "node:test";

import { extractBlock, parseDatabaseKeyValueLines, redactToolArguments, upsertBlock } from "../src/utils.js";

test("upsertBlock preserves replacement-like dollar sequences literally", () => {
  const original = [
    "# Human notes",
    "before=$&",
    "<!-- mcp:begin connection -->",
    "old=value",
    "<!-- mcp:end connection -->",
    "after=$`/$'"
  ].join("\n");
  const body = "AUTH=password:$&-$`-$'-$$\nSSH_HOST=example.internal";

  const updated = upsertBlock(original, "connection", body);

  assert.equal(extractBlock(updated, "connection"), body);
  assert.match(updated, /^# Human notes\nbefore=\$&\n/);
  assert.match(updated, /\nafter=\$`\/\$'$/);
});

test("managed-marker examples inside Markdown fences are ignored", () => {
  const content = [
    "# Format examples",
    "```markdown",
    "<!-- mcp:begin connection -->",
    "EXAMPLE=not-live",
    "<!-- mcp:end connection -->",
    "```",
    "~~~text",
    "<!-- mcp:begin inventory -->",
    "also-not-live",
    "<!-- mcp:end inventory -->",
    "~~~",
    "<!-- mcp:begin connection -->",
    "SSH_HOST=live.example",
    "<!-- mcp:end connection -->"
  ].join("\n");

  assert.equal(extractBlock(content, "connection"), "SSH_HOST=live.example");
  assert.equal(extractBlock(content, "inventory"), null);

  const updated = upsertBlock(content, "inventory", "_last_refresh_: now");
  assert.equal(extractBlock(updated, "inventory"), "_last_refresh_: now");
  assert.match(updated, /```markdown\n<!-- mcp:begin connection -->\nEXAMPLE=not-live/);
});

test("root fenced managed blocks with language tags can be treated as live by explicit option", () => {
  const content = [
    "# Local formatter output",
    "```php-template",
    "<!-- mcp:begin connection -->",
    "SSH_HOST=fenced.example",
    "<!-- mcp:end connection -->",
    "```"
  ].join("\n");

  assert.equal(extractBlock(content, "connection"), null);
  assert.equal(
    extractBlock(content, "connection", { includeFencedBlocks: true }),
    "SSH_HOST=fenced.example"
  );

  const updated = upsertBlock(content, "connection", "SSH_HOST=updated.example", { includeFencedBlocks: true });
  assert.equal(
    extractBlock(updated, "connection", { includeFencedBlocks: true }),
    "SSH_HOST=updated.example"
  );
  assert.match(updated, /^# Local formatter output\n```php-template\n<!-- mcp:begin connection -->/);
  assert.doesNotMatch(updated, /## Connection \(managed by MCP\)/);
});

test("upsertBlock removes stale generated duplicates when a fenced live block exists", () => {
  const content = [
    "```php-template",
    "<!-- mcp:begin connection -->",
    "SSH_HOST=fenced.example",
    "<!-- mcp:end connection -->",
    "```",
    "",
    "## Connection (managed by MCP)",
    "<!-- mcp:begin connection -->",
    "SSH_HOST=duplicate.example",
    "<!-- mcp:end connection -->"
  ].join("\n");

  const updated = upsertBlock(content, "connection", "SSH_HOST=updated.example", { includeFencedBlocks: true });

  assert.equal((updated.match(/<!-- mcp:begin connection -->/g) ?? []).length, 1);
  assert.doesNotMatch(updated, /duplicate\.example/);
  assert.doesNotMatch(updated, /## Connection \(managed by MCP\)/);
  assert.equal(
    extractBlock(updated, "connection", { includeFencedBlocks: true }),
    "SSH_HOST=updated.example"
  );
});

test("a managed-marker fence only closes in its opening CommonMark container", () => {
  const content = [
    "# A quoted fence cannot close this root fence",
    "```markdown",
    "> ````",
    "<!-- mcp:begin connection -->",
    "SSH_HOST=fenced.example",
    "<!-- mcp:end connection -->",
    "```",
    "<!-- mcp:begin connection -->",
    "SSH_HOST=live.example",
    "<!-- mcp:end connection -->"
  ].join("\n");

  assert.equal(extractBlock(content, "connection"), "SSH_HOST=live.example");

  const updated = upsertBlock(content, "connection", "SSH_HOST=updated.example");
  assert.equal(extractBlock(updated, "connection"), "SSH_HOST=updated.example");
  assert.match(updated, /```markdown\n> ````\n<!-- mcp:begin connection -->\nSSH_HOST=fenced\.example/);
});

test("managed-marker examples in CommonMark containers and indented code are ignored", () => {
  const content = [
    "# More format examples",
    "    <!-- mcp:begin connection -->",
    "    INDENTED=not-live",
    "    <!-- mcp:end connection -->",
    "> ```markdown",
    "> <!-- mcp:begin inventory -->",
    "> BLOCKQUOTE=not-live",
    "> <!-- mcp:end inventory -->",
    "> ```",
    "- ```markdown",
    "  <!-- mcp:begin routing -->",
    "  LIST=not-live",
    "  <!-- mcp:end routing -->",
    "  ```",
    "- <!-- mcp:begin guide -->",
    "  marker-like documentation, not a live block",
    "- <!-- mcp:end guide -->"
  ].join("\n");

  for (const name of ["connection", "inventory", "routing", "guide"]) {
    assert.equal(extractBlock(content, name), null);
  }

  const updated = upsertBlock(content, "connection", "EXECUTION=local");
  assert.equal(extractBlock(updated, "connection"), "EXECUTION=local");
  assert.ok(updated.startsWith(content));
});

test("managed-marker examples in a CommonMark list continuation are not live blocks", () => {
  const content = [
    "- Configuration example:",
    "",
    "  <!-- mcp:begin connection -->",
    "  EXAMPLE=not-live",
    "  <!-- mcp:end connection -->",
    "",
    "<!-- mcp:begin connection -->",
    "SSH_HOST=live.example",
    "<!-- mcp:end connection -->"
  ].join("\n");

  assert.equal(extractBlock(content, "connection"), "SSH_HOST=live.example");
  const updated = upsertBlock(content, "connection", "SSH_HOST=updated.example");
  assert.equal(extractBlock(updated, "connection"), "SSH_HOST=updated.example");
  assert.match(updated, /  EXAMPLE=not-live/);
});

test("managed block scanner rejects malformed, nested, mismatched, and duplicate markers", () => {
  const invalidDocuments = [
    "<!-- mcp:end connection -->",
    "<!-- mcp:begin connection -->\nmissing end",
    [
      "<!-- mcp:begin connection -->",
      "<!-- mcp:begin inventory -->",
      "<!-- mcp:end inventory -->",
      "<!-- mcp:end connection -->"
    ].join("\n"),
    "<!-- mcp:begin connection -->\nvalue\n<!-- mcp:end inventory -->",
    [
      "<!-- mcp:begin connection -->",
      "one",
      "<!-- mcp:end connection -->",
      "<!-- mcp:begin connection -->",
      "two",
      "<!-- mcp:end connection -->"
    ].join("\n"),
    "prefix <!-- mcp:begin connection --> suffix",
    "```markdown\n<!-- mcp:begin connection -->\nexample without a closing fence"
  ];

  for (const document of invalidDocuments) {
    assert.throws(() => extractBlock(document, "connection"), /managed block/i);
    assert.throws(() => upsertBlock(document, "connection", "new=value"), /managed block/i);
  }
});

test("upsertBlock preserves CRLF and all bytes outside the managed block", () => {
  const prefix = "\uFEFF# Team notes\r\nmanual=$&\r\n";
  const suffix = "\r\nmanual tail with $' and $`\r\n";
  const original = `${prefix}<!-- mcp:begin inventory -->\r\nold\r\n<!-- mcp:end inventory -->${suffix}`;

  const updated = upsertBlock(original, "inventory", "## production\n- os: linux");

  assert.ok(updated.startsWith(prefix));
  assert.ok(updated.endsWith(suffix));
  assert.equal(extractBlock(updated, "inventory"), "## production\n- os: linux");
  assert.doesNotMatch(updated, /(^|[^\r])\n/);
});

test("upsertBlock preserves a BOM directly before a first-line marker", () => {
  const original = "\uFEFF<!-- mcp:begin connection -->\nold=value\n<!-- mcp:end connection -->\n";
  const updated = upsertBlock(original, "connection", "new=value");
  assert.ok(updated.startsWith("\uFEFF<!-- mcp:begin connection -->"));
  assert.equal(extractBlock(updated, "connection"), "new=value");
});

test("legacy database settings ignore Markdown examples and reject live duplicates", () => {
  const content = [
    "# Database examples",
    "```dotenv",
    "POSTGRES_HOST=example.invalid",
    "```",
    "> REDIS_HOST=blockquote.invalid",
    "- MONGO_HOST=list.invalid",
    "  REDIS_PORT=9999",
    "POSTGRES_HOST=live.internal",
    "REDIS_PORT=6379",
    "REDIS_HOST__staging=redis.staging"
  ].join("\n");

  assert.deepEqual(parseDatabaseKeyValueLines(content), {
    POSTGRES_HOST: "live.internal",
    REDIS_PORT: "6379",
    REDIS_HOST__staging: "redis.staging"
  });
  assert.throws(
    () => parseDatabaseKeyValueLines("REDIS_HOST=one\nREDIS_HOST=two\n"),
    /Duplicate live database setting REDIS_HOST/
  );
});

test("legacy database fences only close in their opening CommonMark container", () => {
  const content = [
    "```dotenv",
    "> ````",
    "POSTGRES_HOST=fenced.invalid",
    "```",
    "POSTGRES_HOST=live.internal"
  ].join("\n");

  assert.deepEqual(parseDatabaseKeyValueLines(content), {
    POSTGRES_HOST: "live.internal"
  });
});

test("audit argument redaction understands tool payload semantics", () => {
  assert.deepEqual(redactToolArguments("redis.set", {
    key: "session",
    value: "bearer-token",
    password_auth: "env:REDIS_PASSWORD"
  }), {
    key: "session",
    value: "***",
    password_auth: "***"
  });
  assert.deepEqual(redactToolArguments("ops.apply", { command: "curl -H 'token: literal' example" }), {
    command: "***"
  });
  assert.deepEqual(redactToolArguments("ops.run", { command: "grep 'private-token' /var/log/app" }), {
    command: "***"
  });
  assert.deepEqual(redactToolArguments("mongo.find", { filter_json: '{"email":"person@example.test"}' }), {
    filter_json: "***"
  });
  assert.deepEqual(redactToolArguments("postgres.query", { query: "select * from customers" }), {
    query: "***"
  });
  assert.deepEqual(redactToolArguments("runbook.create", { name: "x", command: "secret command" }), {
    name: "x",
    command: "***"
  });
  assert.deepEqual(redactToolArguments("runbook.run", { name: "deploy", args: ["--token", "secret"] }), {
    name: "deploy",
    args: "***"
  });
  assert.deepEqual(redactToolArguments("cron.upsert", { id: "job", command: "curl https://user:token@example" }), {
    id: "job",
    command: "***"
  });
});
