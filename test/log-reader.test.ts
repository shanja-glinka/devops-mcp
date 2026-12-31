import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test, { type TestContext } from "node:test";

import { LocalExecutor } from "../src/local-executor.js";
import { readLogs } from "../src/log-reader.js";
import { quoteShellArg } from "../src/utils.js";

const local = new LocalExecutor(10_000, 500);
async function fixture(t: TestContext, content: string) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-log-"));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const file = path.join(root, "spaces ' $(exit 1)");
  await fs.writeFile(file, content);
  return { source: "file", path: file };
}
async function page(args: Record<string, unknown>, executor: Pick<LocalExecutor, "exec"> = local) {
  const result = await readLogs(executor, args);
  assert.equal(result.ok, true, result.summary);
  assert.equal(result.changed, false);
  return result.data as Record<string, any>;
}

test("single host call searches beyond a bounded excerpt and counts every matching line", async (t) => {
  const lines = Array.from({ length: 18000 }, (_, i) =>
    String(i).padStart(5, "0") + ([1, 9000, 17999].includes(i) ? " FAIL\n" : " GOOD\n"));
  const file = await fixture(t, lines.join(""));
  let calls = 0;
  const data = await page({ ...file, mode: "search", match: "FAIL" }, {
    exec(command, options) {
      calls++;
      assert.ok(!command.includes('"FAIL"') && !command.includes(file.path));
      return local.exec(command, options);
    },
  });
  assert.equal(calls, 1);
  assert.equal(data.output, lines.filter((line) => line.includes("FAIL")).join(""));
  assert.equal(data.matches, 3);
  assert.equal(data.eof, true);
  assert.equal(data.scan_complete, true);
});

test("search pages preserve overlapping context exactly once across boundaries", async (t) => {
  const rows = ["a", "b", "H", "c", "H", "H", "d", "e", "f", "g", "H", "h", "i"];
  const file = await fixture(t, rows.join("\n"));
  const query = { ...file, match: "H", context: 1, limit_bytes: 4 };
  let data = await page(query);
  assert.equal(data.matches, 4);
  assert.equal(data.scan_complete, true);
  let all = data.output;
  while (!data.eof) {
    assert.ok(data.cursor && data.output && all.length < 50);
    data = await page({ ...query, cursor: data.cursor });
    if (!data.eof) {
      assert.equal(data.scan_complete, false);
      assert.equal(data.matches, null);
    }
    all += data.output;
  }
  assert.equal(all, "b\nH\nc\nH\nH\nd\ng\nH\nh\n");
});

test("file search continuations keep the original byte boundary across appends", async (t) => {
  const file = await fixture(t, "M01\nM02\n");
  const query = { ...file, match: "M", limit_bytes: 4 };
  const first = await page(query);
  assert.equal(first.matches, 2);
  assert.equal(first.output, "M01\n");
  await fs.appendFile(file.path, "M03\n");
  const last = await page({ ...query, cursor: first.cursor });
  assert.equal(last.output, "M02\n");
  assert.equal(last.matches, 1);
  assert.ok(last.scan_complete && last.eof && !last.cursor);
  assert.equal((await page(query)).matches, 3);
});

test("dense search counts once then stops at page overflow without skipping records", async (t) => {
  const lines = Array.from({ length: 10_000 }, (_, i) => "M" + String(i).padStart(4, "0") + "\n");
  const file = await fixture(t, lines.join(""));
  const query = { ...file, match: "M", limit_bytes: 12 };
  const first = await page(query);
  assert.equal(first.matches, lines.length);
  assert.equal(first.scan_complete, true);
  assert.equal(first.output, lines.slice(0, 2).join(""));
  const second = await page({ ...query, cursor: first.cursor });
  assert.equal(second.matches, null);
  assert.equal(second.scan_complete, false);
  assert.equal(second.output, lines.slice(2, 4).join(""));
  const last = await page({ ...query, cursor: second.cursor, limit_bytes: 65536 });
  assert.equal(last.matches, lines.length - 4);
  assert.ok(last.scan_complete && last.eof);
  assert.equal(last.output, lines.slice(4).join(""));
});

test("very long lines match across chunk boundaries, are sampled and resume at the next record", async (t) => {
  const file = await fixture(t, "x".repeat(65534) + "FAIL" + "x".repeat(2_000_000) + "\nFAIL\n");
  const query = { ...file, match: "FAIL", limit_bytes: 8 };
  const first = await page(query);
  assert.equal(first.clipped_lines, 1);
  assert.equal(first.output, "FAILxxxx");
  assert.equal(first.matches, 2);
  assert.equal((await page({ ...query, cursor: first.cursor })).output, "FAIL\n");
});

test("UTF-8 head and backwards tail reconstruct the same byte stream", async (t) => {
  const text = "ab🧭é\n猫🧭";
  const file = await fixture(t, text);
  for (const mode of ["head", "tail"]) {
    let output = "", cursor;
    do {
      const data = await page({ ...file, mode, limit_bytes: 4, cursor });
      assert.ok(Buffer.byteLength(data.output) <= 4 && data.output && output.length < text.length);
      output = mode === "head" ? output + data.output : data.output + output;
      cursor = data.cursor;
      assert.equal(data.eof, !cursor);
    } while (cursor);
    assert.equal(output, text);
  }
});

test("empty, append, source mismatch, rename and missing file are distinct", async (t) => {
  const file = await fixture(t, "");
  const args = { ...file, mode: "head" };
  const first = await page(args);
  assert.ok(first.follow_cursor && first.eof && first.output === "");
  const appended = setTimeout(() => fs.appendFile(file.path, "new"), 50);
  t.after(() => clearTimeout(appended));
  const next = await page({ ...args, wait_ms: 1000, cursor: first.follow_cursor });
  assert.equal(next.output, "new");
  const cursor = next.follow_cursor;
  for (const bad of [{ mode: "tail" }, { stand: "other" }, { cursor: "bogus" }]) {
    const result = await readLogs(local, { ...args, cursor, ...bad });
    assert.equal((result.data as any).error_code, "STALE_CURSOR");
  }
  await fs.rename(file.path, file.path + ".old");
  assert.equal(((await readLogs(local, args)).data as any).error_code, "FILE_MISSING");
  await fs.writeFile(file.path, "new");
  assert.equal(((await readLogs(local, { ...args, cursor })).data as any).error_code, "STALE_CURSOR");
});

test("head polling rechecks the old cursor after same-inode truncate and regrowth", async (t) => {
  for (const append of [false, true]) {
    const file = await fixture(t, "original");
    const query = { ...file, mode: "head" };
    const cursor = (await page(query)).follow_cursor;
    // Intercept the first sleep so the write always lands *inside* the wait, even on slow CI.
    const hook = `
import sys, time
def write_on_wait(delay):
    with open(sys.argv[2], "${append ? "ab" : "wb"}") as target:
        target.write(b"replacement")
time.sleep = write_on_wait
exec(sys.argv[1])
`;
    const result = await readLogs({
      exec(command, options) {
        const wrapped = command.replace("python3 -I -c ", () => `python3 -I -c ${quoteShellArg(hook)} `);
        return local.exec(`${wrapped} ${quoteShellArg(file.path)}`, options);
      },
    }, { ...query, cursor, wait_ms: 1000 });
    if (append) {
      assert.equal(result.ok, true);
      assert.equal((result.data as any).output, "replacement");
    } else {
      assert.equal(result.ok, false);
      assert.equal((result.data as any).error_code, "STALE_CURSOR");
    }
  }
});

test("journal and docker use argv and bounded single snapshots, command failure discards output", async (t) => {
  const file = await fixture(t, "");
  const root = path.dirname(file.path);
  for (const name of ["docker", "journalctl"]) {
    await fs.writeFile(path.join(root, name), `#!/bin/sh
printf '%s\\n' "$@"
if [ "$1" = logs ]; then echo test >&2; fi
if [ "$1" = logs ] && [ "$4" = unavailable ]; then exit 1; fi
if [ "$2" = --unit=denied ]; then echo sensitive >&2; fi
`, { mode: 0o700 });
  }
  const executor: Pick<LocalExecutor, "exec"> = {
    exec: (command, options) => local.exec(`export PATH=${quoteShellArg(root)}:$PATH; ${command}`, options),
  };
  const since = "-x $(exit 1) '";
  const journal = await page({ source: "journal", since, unit: "test.service", mode: "head" }, executor);
  assert.ok(journal.output.includes(`--since=${since}\n--unit=test.service\n`));
  const docker = await page({ source: "docker", container: "demo", limit_bytes: 5 }, executor);
  assert.equal(docker.output, "test\n");
  assert.ok(!docker.eof && !docker.cursor && !docker.scan_complete && docker.truncated);
  assert.equal(docker.tail_lines, 200);
  const recent = await page({ source: "docker", container: "demo" }, executor);
  assert.ok(recent.output.includes("--tail=200") && !recent.truncated);
  const window = await page({ source: "journal" }, executor);
  assert.ok(window.output.includes("--lines=200") && !window.scan_complete && !window.eof);
  const warning = await readLogs(executor, { source: "journal", mode: "head", unit: "denied" });
  assert.equal(warning.ok, false);
  assert.equal((warning.data as any).error_code, "JOURNAL_DIAGNOSTIC");
  assert.ok(!JSON.stringify(warning).includes("sensitive"));
  const search = await page({ source: "docker", container: "demo", match: "test" }, executor);
  assert.equal(search.matches, 1);
  const failed = await readLogs(executor, { source: "docker", container: "unavailable" });
  assert.equal(failed.ok, false);
  assert.ok(!JSON.stringify(failed).includes("unavailable"));
});

test("invalid inputs never execute and a lost response never retries or discloses diagnostics", async () => {
  let calls = 0;
  const executor = { async exec() { calls++; throw new Error("sensitive diagnostic"); } };
  for (const query of [
    { source: "docker", container: "--help" }, { source: "journal", cursor: "bad" },
    { source: "file", path: "relative" }, { source: "file", path: "/demo", limit_bytes: -1 },
    { source: "file", path: "/demo", match: "x", context: 1.5 },
  ]) assert.equal((await readLogs(executor, query)).ok, false);
  assert.equal(calls, 0);
  const result = await readLogs(executor, { source: "journal" });
  assert.equal(calls, 1);
  assert.equal(result.ok, false);
  assert.equal((result.data as any).scan_complete, false);
  assert.ok(!JSON.stringify(result).includes("sensitive"));
});

test("the same file cannot carry a cursor across stands or retargeted profiles", async (t) => {
  const args = { ...await fixture(t, "123456789"), mode: "head", stand: "first", limit_bytes: 4 };
  const page = await readLogs(local, args, "profile-a");
  const { cursor } = page.data as { cursor: string };
  assert.ok(cursor);
  const resumed = await readLogs(local, { ...args, cursor }, "profile-a");
  assert.equal((resumed.data as any).output, "5678");
  for (const [stand, target] of [["second", "profile-a"], ["first", "profile-b"]]) {
    const changed = await readLogs(local, { ...args, cursor, stand }, target);
    assert.equal(changed.ok, false);
    assert.equal((changed.data as any).error_code, "STALE_CURSOR");
  }
});
