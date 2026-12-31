import assert from "node:assert/strict";
import test from "node:test";
import { OutputExcerpt } from "../src/output-excerpt.js";
import { LocalExecutor } from "../src/local-executor.js";
import { oncallBlockReason, safetyBlockReason } from "../src/safety-policy.js";
import { redactToolArguments } from "../src/utils.js";

test("the omission count comes from the stream, never the printed text", () => {
  const marker = "...[truncated 100 chars]";
  const stream = new OutputExcerpt(marker.length, "head_tail");
  stream.push(Buffer.from(marker));
  assert.equal(stream.finish(), marker);
  assert.equal(stream.omitted, 0);
});

test("split UTF-8 input and preview boundaries preserve complete characters", () => {
  for (const [value, limit, missing] of [["a😀x😀z", 4, 5], ["a😀z", 4, 0], ["🙂abc🙂", 6, 1]] as const) {
    const stream = new OutputExcerpt(limit, "head_tail");
    for (const byte of Buffer.from(value)) stream.push(Buffer.from([byte]));
    const out = stream.finish();
    assert.equal(stream.omitted, missing);
    assert.ok(out.isWellFormed());
    assert.ok(!out.includes("�"));
    if (!missing) assert.equal(out, value);
  }
});

test("a bounded preview keeps the last error and drains both pipes", async () => {
  const r = await new LocalExecutor(5000, 8).exec("printf 'HEAD%0200000dTAIL' 0; printf '123456789' >&2", { outputView: "head_tail" });
  assert.equal(r.code, 0);
  assert.equal(r.stdout, "HEAD\n...[truncated 200000 chars]\nTAIL");
  assert.equal(r.stderr, "1234\n...[truncated 1 chars]\n6789");
  assert.equal(r.stdoutOmitted, 200000);
  assert.equal(r.stderrOmitted, 1);
});

test("new tools respect explicit restricted profiles and protect audit data", () => {
  for (const tool of ["logs.read", "ops.cleanup"]) {
    assert.ok(safetyBlockReason("read-only", tool));
    assert.ok(oncallBlockReason(tool, {}, true));
    assert.equal(safetyBlockReason("standard", tool), null);
    assert.equal(oncallBlockReason(tool, {}, false), null);
  }
  for (const [tool, args] of [
    ["ops.output", { match: "sensitive" }],
    ["logs.read", { path: "sensitive", container: "sensitive", match: "sensitive", cursor: "sensitive", unit: "sensitive" }],
  ] as const) assert.doesNotMatch(JSON.stringify(redactToolArguments(tool, args)), /sensitive/);
});

test("timed-out local stderr keeps one gap marker and the last bytes", async () => {
  const result = await new LocalExecutor(1500, 8).exec("printf 'HEAD123456TAIL' >&2; sleep 6", { outputView: "head_tail" });
  assert.equal(result.timedOut, true);
  assert.equal(result.stderr, "HEAD\n...[truncated 6 chars]\nTAIL");
  assert.equal(result.stderrOmitted, 6);
});
