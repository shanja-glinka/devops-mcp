import assert from "node:assert/strict";
import test from "node:test";
import { toolResponse } from "../src/tool-response.js";
import { redactToolArguments } from "../src/utils.js";
test("text-only clients receive the same failure diagnostics as structured clients", () => {
  const response = toolResponse("ops.exec", { ok: false, changed: false, summary: "Command failed", data: { code: 17, stderr: "missing file", stdout: "partial", timed_out: false, effects: "unknown" } }, false, "request-1");
  assert.equal(response.isError, true);
  const text = JSON.parse(response.content[0]!.text);
  assert.deepEqual(text, response.structuredContent);
  assert.equal(text.error.exit_code, 17);
  assert.equal(text.error.stderr, "missing file");
  assert.equal(text.data.stdout, "partial");
  assert.equal(text.request_id, "request-1");
});
test("audit redaction covers scripts, stdin and command environment", () => {
  for (const name of ["ops.exec", "ops.run", "ops.apply"])
    assert.deepEqual(redactToolArguments(name, { command: "secret script", stdin: "secret input", env: { VALUE: "secret" }, stand: "test" }), { command: "***", stdin: "***", env: "***", stand: "test" });
});
