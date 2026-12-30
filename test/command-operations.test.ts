import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { CommandOperations } from "../src/command-operations.js";
import { LocalExecutor } from "../src/local-executor.js";
import { quoteShellArg } from "../src/utils.js";
import type { CommandExecutor } from "../src/types.js";
async function fixture() {
  const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "devops-operations-test-")));
  const local = new LocalExecutor(5000, 200);
  const executor = { exec: (command: string, options: any) => local.exec(`DEVOPS_MCP_OPERATION_DIR=${quoteShellArg(path.join(root, "remote"))} ${command}`, options) } as CommandExecutor;
  const make = () => new CommandOperations(path.join(root, "receipts"), async (_stand, fn) => fn(executor), 512);
  return { root, make, cleanup: () => fs.rm(root, { recursive: true, force: true }) };
}
test("full shell supports long scripts, cwd, env and stdin; failed effects remain unknown", async () => {
  const f = await fixture();
  try {
    const command = `# ${"long script ".repeat(1000)}\nprintf '%s\\n' \"$TEST_MESSAGE\"\npwd\ncat\nprintf diagnostic >&2\nexit 17`;
    const result = await f.make().execute({ command, cwd: f.root, env: { TEST_MESSAGE: "hello there" }, stdin: "input λ\n", wait_ms: 10000 });
    const data = result.data as any;
    assert.equal(result.ok, false);
    assert.equal(data.code, 17);
    assert.equal(data.status, "failed");
    assert.equal(data.stdout, `hello there\n${f.root}\ninput λ\n`);
    assert.equal(data.stderr, "diagnostic");
    assert.equal(data.effects, "unknown");
  }
  finally {
    await f.cleanup();
  }
});
test("one operation ID launches once across concurrent callers and new controller instances", async () => {
  const f = await fixture();
  try {
    const marker = path.join(f.root, "once");
    const args = { command: `printf x >> ${quoteShellArg(marker)}; sleep .2; printf done`, operation_id: "same-request", background: true };
    await Promise.all([f.make().execute(args), f.make().execute(args)]);
    let response: any;
    for (let i = 0; i < 30; i++) {
      response = await f.make().status({ operation_id: "same-request" });
      if (response.data.status === "succeeded")
        break;
      await new Promise(r => setTimeout(r, 50));
    }
    assert.equal(response.data.status, "succeeded");
    assert.equal(response.data.stdout, "done");
    assert.equal(await fs.readFile(marker, "utf8"), "x");
    await f.make().execute({ ...args, command: "printf should-not-run" });
    assert.equal(await fs.readFile(marker, "utf8"), "x");
  }
  finally {
    await f.cleanup();
  }
});
test("full UTF-8 output can be reconstructed by byte pages after reconnect", async () => {
  const f = await fixture();
  try {
    const text = "λ🙂Français\n".repeat(2000);
    const done = await f.make().execute({ command: "cat", stdin: text, wait_ms: 10000 });
    const data = done.data as any;
    assert.equal(done.ok, true);
    assert.equal(data.stdout_truncated, true);
    assert.equal(data.stdout_bytes, Buffer.byteLength(text));
    let output = "", offset = 0;
    while (true) {
      const page = (await f.make().output({ operation_id: data.operation_id, offset, length: 4099 })).data as any;
      output += page.content;
      if (page.eof)
        break;
      assert.ok(page.next_offset > offset);
      offset = page.next_offset;
    }
    assert.equal(output, text);
  }
  finally {
    await f.cleanup();
  }
});
test("operation timeout records its outcome and terminates a background descendant", async () => {
  const f = await fixture();
  try {
    const marker = path.join(f.root, "late");
    const result = await f.make().execute({ command: `(sleep 2; printf late > ${quoteShellArg(marker)}) & wait`, timeout_ms: 100, wait_ms: 10000 });
    assert.equal((result.data as any).status, "timed_out");
    assert.equal((result.data as any).timed_out, true);
    await new Promise(r => setTimeout(r, 1200));
    assert.equal(await fs.stat(marker).then(() => true, () => false), false);
  }
  finally {
    await f.cleanup();
  }
});

test("operation IDs are isolated between workspaces on the same host", async () => {
  const f = await fixture();
  try {
    const first=f.make();
    const second=new CommandOperations(path.join(f.root,"other-receipts"),async (_stand,fn)=>fn({exec:(command:string,options:any)=>new LocalExecutor(5000,12000).exec(`DEVOPS_MCP_OPERATION_DIR=${quoteShellArg(path.join(f.root,"remote"))} ${command}`,options)} as CommandExecutor),512);
    const a=await first.execute({operation_id:"deploy",command:"printf first",wait_ms:5000});
    const b=await second.execute({operation_id:"deploy",command:"printf second",wait_ms:5000});
    assert.equal((a.data as any).stdout,"first");assert.equal((b.data as any).stdout,"second");
  } finally {await f.cleanup();}
});

test("output EOF is final only after completion and preserves an incomplete UTF-8 character", async () => {
  const f=await fixture();const gate=path.join(f.root,"continue");
  try {
    const command=`printf '\\316'; while [ ! -e ${quoteShellArg(gate)} ] && [ -d ${quoteShellArg(f.root)} ]; do sleep .05; done; printf '\\273second'`;
    const launched=await f.make().execute({command,background:true});const id=(launched.data as any).operation_id;
    let page:any;
    for(let i=0;i<30;i++){page=(await f.make().output({operation_id:id})).data;if(page.total_bytes>0)break;await new Promise(r=>setTimeout(r,50));}
    assert.equal(page.at_current_end,true);assert.equal(page.eof,false);assert.equal(page.next_offset,0);assert.equal(page.content,"");
    await fs.writeFile(gate,"continue");
    for(let i=0;i<30;i++){const status=(await f.make().status({operation_id:id})).data as any;if(status.status==="succeeded")break;await new Promise(r=>setTimeout(r,50));}
    page=(await f.make().output({operation_id:id,offset:page.next_offset})).data;
    assert.equal(page.content,"λsecond");assert.equal(page.eof,true);assert.equal(page.operation_status,"succeeded");
  } finally {await fs.writeFile(gate,"continue").catch(()=>{});await new Promise(r=>setTimeout(r,100));await f.cleanup();}
});
test("cancellation follows the original supervisor and cleans transient inputs", async () => {
  const f = await fixture();
  try {
    const { data } = await f.make().execute({ command:"sleep 20",stdin:"sample",background:true }) as any;
    const args = {operation_id:data.operation_id};
    const request = await f.make().cancel(args) as any;
    assert.equal(request.data.cancel_requested,true);
    let status;
    for(let i=0;i<30;i++){
      await new Promise(resolve=>setTimeout(resolve,150));
      status=(await f.make().status(args) as any).data;
      if(status.status==="cancelled")break;
    }
    assert.equal(status.status,"cancelled");
    assert.equal((await f.make().cancel(args) as any).data.status,"cancelled");
    const names=await fs.readdir(status.directory);
    for(const name of ["command.sh","request.json","stdin"])assert.ok(!names.includes(name));
  } finally { await f.cleanup(); }
});
