import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { sshFixture } from "./helpers/ssh-fixture.js";
import { SshExecutor } from "../src/ssh.js";
import { FileTransfers } from "../src/file-transfer.js";
import { CommandOperations } from "../src/command-operations.js";
test("real SSH/SFTP round-trips binary artifacts and reconnects to a durable command", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-ssh-transfer-"));
  const server = await sshFixture(path.join(root, "remote-operations"));
  const make = () => new SshExecutor({ host: "127.0.0.1", port: server.port, user: "fixture" }, "fixture-password", 10000, 12000);
  let ssh = make();
  try {
    const bytes = Buffer.from(Array.from({ length: 300000 }, (_, i) => (i * 7) % 256));
    await fs.writeFile(path.join(root, "source.bin"), bytes);
    const transfer = new FileTransfers(root, async (_stand, fn) => fn(ssh));
    const remote = path.join(root, "destination.bin");
    const uploaded = await transfer.transfer({ source_path: "source.bin", destination_path: remote }, "upload");
    assert.equal(uploaded.ok, true);
    const downloaded = await transfer.transfer({ source_path: remote, destination_path: "returned.bin" }, "download");
    assert.equal(downloaded.ok, true);
    assert.deepEqual(await fs.readFile(path.join(root, "returned.bin")), bytes);
    const operations = () => new CommandOperations(path.join(root, "receipts"), async (_stand, fn) => fn(ssh), 100);
    const launched = await operations().execute({ command: "sleep .3; printf reconnected", background: true });
    const id = (launched.data as any).operation_id;
    await ssh.dispose();
    ssh = make();
    let status: any;
    for (let i = 0; i < 30; i++) {
      status = await operations().status({ operation_id: id });
      if (status.data.status === "succeeded")
        break;
      await new Promise(r => setTimeout(r, 50));
    }
    assert.equal(status.data.status, "succeeded");
    assert.equal(status.data.stdout, "reconnected");
  }
  finally {
    await ssh.dispose();
    await server.close();
    await fs.rm(root, { recursive: true, force: true });
  }
});
