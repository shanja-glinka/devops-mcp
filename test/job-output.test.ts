import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test, { type TestContext } from "node:test";
import { CommandOperations } from "../src/command-operations.js";
import { LocalExecutor } from "../src/local-executor.js";
import type { CommandExecutor } from "../src/types.js";
import { quoteShellArg } from "../src/utils.js";

async function fixture(t: TestContext, instrumentLaunch = false) {
  const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "job-output-")));
  const remote = path.join(root, "remote");
  const receipts = path.join(root, "receipts");
  const gate = path.join(root, "go");
  const local = new LocalExecutor(5000, 512);
  const calls: string[] = [];
  let dropReply = false;
  const executor = {
    async exec(command: string, options: any) {
      const action = JSON.parse(options.stdin).action;
      calls.push(action);
      const env = instrumentLaunch && action === "start" ? `PYTHONPATH=${quoteShellArg(root)} ` : "";
      const result = await local.exec(`${env}DEVOPS_MCP_OPERATION_DIR=${quoteShellArg(remote)} ${command}`, options);
      if (dropReply) {
        dropReply = false;
        throw new Error("transport lost after delivery");
      }
      return result;
    },
  } as CommandExecutor;
  const make = () => new CommandOperations(receipts, async (_stand, fn) => fn(executor), 512);
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  return {
    jobs: make(), make, calls, receipts, root,
    drop: () => { dropReply = true; },
    release: () => fs.writeFile(gate, ""),
    pause: `while [ ! -e ${quoteShellArg(gate)} ] && [ -d ${quoteShellArg(root)} ]; do sleep .05; done`,
  };
}

test("compact long poll and incremental output each use one call and preserve split UTF-8", async (t) => {
  const f = await fixture(t);
  const id = { operation_id: "wait" };
  await f.jobs.execute({ ...id, command: `printf '\\316'; printf error >&2; ${f.pause}; printf '\\273'; sleep .4`, background: true });
  const drained: any = (await f.jobs.output({ ...id, wait_ms: 400 })).data;
  assert.equal(drained.total_bytes, 1);
  assert.equal(drained.content, "");
  assert.equal(drained.next_offset, 0);
  assert.equal(drained.at_current_end, true);
  assert.equal(drained.eof, false);
  const live: any = (await f.jobs.status({ ...id, compact: true, wait_ms: 100 })).data;
  assert.equal(live.status, "running");
  assert.equal(live.stderr_bytes, 5);
  assert.ok(!("stderr" in live));
  const pending = f.make().output({ ...id, offset: drained.next_offset, wait_ms: 5000 });
  await new Promise(resolve => setTimeout(resolve, 200));
  await f.release();
  const next: any = (await pending).data;
  assert.equal(next.content, "λ");
  assert.equal(next.next_offset, 2);
  const done: any = (await f.jobs.status({ ...id, compact: true, wait_ms: 5000 })).data;
  assert.equal(done.status, "succeeded");
  assert.equal(done.stdout_bytes, 2);
  assert.ok(!("stdout" in done));
  assert.deepEqual(f.calls, ["start", "output", "status", "output", "status"]);
  assert.equal(((await f.jobs.status(id)).data as any).stdout, "λ");
  assert.equal(((await f.jobs.output({ ...id, offset: 2 })).data as any).eof, true);
});

test("literal search spans chunks and returns byte cursors, tail skips partial UTF-8", async (t) => {
  const f = await fixture(t);
  const id = { operation_id: "search" };
  const prefix = "x".repeat(262142);
  const stdin = prefix + "a.*🙂test";
  await f.jobs.execute({ ...id, command: "cat >&2", stdin, wait_ms: 5000 });
  const args = { ...id, stream: "stderr" };
  const found: any = (await f.jobs.output({ ...args, match: "a.*🙂", length: 5 })).data;
  assert.equal(found.match_found, true);
  assert.equal(found.offset, prefix.length);
  assert.equal(found.content, "a.*");
  assert.equal(found.next_offset, prefix.length + 3);
  assert.equal(found.eof, false);
  const tail: any = (await f.jobs.output({ ...args, tail: true, length: 7 })).data;
  assert.equal(tail.content, "test");
  assert.equal(tail.offset, Buffer.byteLength(stdin) - 4);
  assert.equal(tail.eof, true);
  const miss: any = (await f.jobs.output({ ...args, match: "a.+" })).data;
  assert.equal(miss.match_found, false);
  assert.equal(miss.content, "");
  assert.equal(miss.next_offset, Buffer.byteLength(stdin));
  assert.equal(miss.eof, true);
  await assert.rejects(f.jobs.output({ ...args, tail: true, offset: 0 }), /tail/);
  await assert.rejects(f.jobs.output({ ...args, match: "" }), /match/);
  await assert.rejects(f.jobs.output({ ...args, wait_ms: -1 }), /wait_ms/);
  await assert.rejects(f.jobs.status({ ...id, wait_ms: 25001 }), /wait_ms/);
});

test("a missed live search retains overlap and wakes for the literal or completion", async (t) => {
  const f = await fixture(t);
  const id = { operation_id: "overlap" };
  await f.jobs.execute({ ...id, command: `printf beforeHEL; ${f.pause}; printf LO; sleep .4`, background: true });
  const miss: any = (await f.jobs.output({ ...id, match: "HELLO", wait_ms: 400 })).data;
  assert.equal(miss.match_found, false);
  assert.equal(miss.eof, false);
  assert.ok(miss.next_offset > 0 && miss.next_offset <= 6);
  const pending = f.jobs.output({ ...id, match: "HELLO", offset: miss.next_offset, wait_ms: 5000 });
  await new Promise(resolve => setTimeout(resolve, 200));
  await f.release();
  const found: any = (await pending).data;
  assert.equal(found.match_found, true);
  assert.equal(found.content, "HELLO");
  assert.equal(found.offset, 6);
  const end: any = (await f.jobs.output({ ...id, offset: found.next_offset, wait_ms: 5000 })).data;
  assert.equal(end.eof, true);
  assert.equal(end.content, "");
});

test("cleanup refuses live jobs, retains failed status and never replays after ambiguous delivery", async (t) => {
  const f = await fixture(t);
  const id = { operation_id: "once" };
  const marker = path.join(f.root, "marker");
  const command = `printf x >> ${quoteShellArg(marker)}; ${f.pause}; printf data; exit 7`;
  await f.jobs.execute({ ...id, command, background: true });
  assert.equal((await f.jobs.cleanup(id)).ok, false);
  await f.release();
  const done: any = (await f.jobs.status({ ...id, wait_ms: 5000 })).data;
  assert.equal(done.stdout, "data");
  f.drop();
  await assert.rejects(f.jobs.cleanup(id), /transport lost/);
  assert.equal(f.calls.filter(action => action === "cleanup").length, 2);
  const retry = await f.make().cleanup(id);
  assert.equal(retry.ok, true);
  assert.equal(retry.changed, false);
  assert.deepEqual((await fs.readdir(done.directory)).sort(), ["output.removed", "state.json"]);
  const output = await f.jobs.output(id);
  assert.equal(output.ok, false);
  assert.equal((output.data as any).output_removed, true);
  const replay: any = (await f.make().execute({ ...id, command })).data;
  assert.equal(replay.status, "failed");
  assert.equal(replay.code, 7);
  assert.equal(replay.output_removed, true);
  assert.equal(await fs.readFile(marker, "utf8"), "x");
});

test("cleanup rejects linked streams, linked directories and substituted receipts before removing anything", async (t) => {
  const f = await fixture(t);
  const id = { operation_id: "original" };
  const other = { operation_id: "other" };
  const first: any = (await f.jobs.execute({ ...id, command: "printf first", wait_ms: 5000 })).data;
  const second: any = (await f.jobs.execute({ ...other, command: "printf second", wait_ms: 5000 })).data;
  const stderr = path.join(first.directory, "stderr");
  await fs.unlink(stderr);
  await fs.symlink(path.join(second.directory, "stdout"), stderr);
  assert.equal((await f.jobs.cleanup(id)).ok, false);
  assert.equal(await fs.readFile(path.join(first.directory, "stdout"), "utf8"), "first");
  await fs.unlink(stderr);
  await fs.writeFile(stderr, "");
  await fs.rename(first.directory, first.directory + "-saved");
  await fs.symlink(second.directory, first.directory);
  assert.equal((await f.jobs.cleanup(id)).ok, false);
  await fs.unlink(first.directory);
  await fs.rename(first.directory + "-saved", first.directory);
  assert.equal((await f.jobs.cleanup(id)).changed, true);
  await fs.copyFile(path.join(f.receipts, "other", "receipt.json"), path.join(f.receipts, "original", "receipt.json"));
  await assert.rejects(f.jobs.cleanup(id), /identity/);
  assert.equal(((await f.jobs.output(other)).data as any).content, "second");
});

test("uncertain state is never eligible for cleanup even when there is no supervisor", async (t) => {
  const f = await fixture(t);
  const id = { operation_id: "uncertain" };
  const done: any = (await f.jobs.execute({ ...id, command: "printf keep", wait_ms: 5000 })).data;
  await fs.writeFile(path.join(done.directory, "state.json"), JSON.stringify({ status: "unknown" }));
  const result = await f.jobs.cleanup(id);
  assert.equal(result.ok, false);
  assert.equal(result.changed, false);
  assert.equal(await fs.readFile(path.join(done.directory, "stdout"), "utf8"), "keep");
});

test("compact execution omits long excerpts at launch, during waits and on retry", async (t) => {
  const f = await fixture(t);
  const marker = path.join(f.root, "executions");
  const args = {
    operation_id: "compact", compact: true, stdin: "0123456789".repeat(2000),
    command: `printf x >> ${quoteShellArg(marker)}; tee /dev/stderr; sleep .2`,
  };
  await assert.rejects(f.jobs.execute({ ...args, compact: "true" }), /compact/);
  const launched = await f.jobs.execute({ ...args, background: true });
  assert.ok(!("stdout" in (launched.data as any)));
  assert.ok(!("stderr" in (launched.data as any)));
  assert.equal(launched.next?.[0].tool, "ops.status");
  assert.match(launched.next![0].reason, /compact=true and wait_ms=25000/);
  await f.jobs.status({ operation_id: args.operation_id, compact: true, wait_ms: 5000 });
  for (const operation_id of ["compact", "compact-wait"]) {
    const done: any = (await f.make().execute({ ...args, operation_id, wait_ms: 5000 })).data;
    assert.equal(done.status, "succeeded");
    assert.equal(done.stdout_bytes, 20000);
    assert.equal(done.stderr_bytes, 20000);
    assert.ok(!("stdout" in done));
    assert.ok(!("stderr" in done));
  }
  const ordinary: any = (await f.jobs.execute({ ...args, compact: undefined })).data;
  assert.equal(ordinary.stdout, args.stdin.slice(0, 512));
  assert.equal(ordinary.stderr, args.stdin.slice(0, 512));
  assert.equal(await fs.readFile(marker, "utf8"), "xx");
});

test("completion racing with output, cancellation and cleanup leaves a stable tombstone", async (t) => {
  const f = await fixture(t);
  const id = { operation_id: "racing" };
  const started: any = (await f.jobs.execute({
    ...id, command: `printf ready; ${f.pause}; printf done`, background: true,
  })).data;
  const first: any = (await f.jobs.output({ ...id, wait_ms: 5000 })).data;
  assert.equal(first.content, "ready");
  const waiting = f.jobs.output({ ...id, offset: first.next_offset, wait_ms: 5000 });
  const ending = f.make().status({ ...id, compact: true, wait_ms: 5000 });
  await f.release();
  const [page, status, cancellation, cleanup] = await Promise.all([
    waiting, ending, f.make().cancel(id), f.make().cleanup(id),
  ]);
  assert.equal((status.data as any).status, "succeeded");
  assert.ok(["running", "succeeded"].includes((cancellation.data as any).status));
  if (page.ok) assert.equal((page.data as any).content, "done");
  else assert.equal((page.data as any).output_removed, true);
  if (!cleanup.ok) assert.equal((cleanup.data as any).status, "running");
  const final = await f.jobs.cleanup(id);
  assert.equal(final.ok, true);
  assert.equal(final.changed, !cleanup.ok);
  assert.equal(((await f.jobs.cancel(id)).data as any).output_removed, true);
  assert.deepEqual((await fs.readdir(started.directory)).sort(), ["output.removed", "state.json"]);
});

test("cleanup waits for launcher publication even if the worker has already finished", async (t) => {
  const f = await fixture(t, true);
  // Pause only the launcher after Popen returns, while the independent worker
  // is free to finish and replace its state record.
  await fs.writeFile(path.join(f.root, "sitecustomize.py"), `
import pathlib,subprocess,sys,time
if sys.argv[0]=='-c':
 root=pathlib.Path(__file__).parent
 spawn=subprocess.Popen
 def paused(*args,**kwargs):
  child=spawn(*args,**kwargs)
  child.wait(timeout=5)
  (root/'paused').touch()
  deadline=time.monotonic()+5
  while not (root/'go').exists() and time.monotonic()<deadline:time.sleep(.01)
  return child
 subprocess.Popen=paused
`);
  const id = { operation_id: "early" };
  const launch = f.jobs.execute({ ...id, command: "printf done", background: true });
  for (let i = 0; i < 250; i++) {
    if (await fs.stat(path.join(f.root, "paused")).catch(() => null)) break;
    await new Promise(resolve => setTimeout(resolve, 20));
  }
  await fs.access(path.join(f.root, "paused"));
  const cleanup = f.make().cleanup(id);
  try {
    const settled = await Promise.race([
      cleanup.then(() => true),
      new Promise(resolve => setTimeout(() => resolve(false), 350)),
    ]);
    assert.equal(settled, false);
  } finally {
    await f.release();
  }
  const done: any = (await launch).data;
  assert.equal(done.status, "succeeded");
  assert.equal((await cleanup).changed, true);
  assert.deepEqual((await fs.readdir(done.directory)).sort(), ["output.removed", "state.json"]);
});

test("missing initial state is transient and cannot create cancellation or cleanup markers", async (t) => {
  const f = await fixture(t);
  const id = { operation_id: "initializing" };
  const done: any = (await f.jobs.execute({ ...id, command: "printf ready", wait_ms: 5000 })).data;
  await fs.unlink(path.join(done.directory, "state.json"));
  const before = await fs.readdir(done.directory);
  assert.equal(((await f.jobs.status(id)).data as any).status, "starting");
  assert.equal((await f.jobs.output(id)).ok, false);
  assert.equal((await f.jobs.cancel(id)).ok, false);
  assert.equal((await f.jobs.cleanup(id)).ok, false);
  assert.deepEqual(await fs.readdir(done.directory), before);
});
