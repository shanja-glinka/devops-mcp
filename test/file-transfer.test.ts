import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { createHash } from "node:crypto";
import test from "node:test";
import { FileTransfers } from "../src/file-transfer.js";
import { LocalExecutor } from "../src/local-executor.js";
test("binary uploads/downloads preserve bytes and verify actual file SHA-256", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-binary-"));
  const executor = new LocalExecutor(10000, 12000);
  try {
    const transfer = new FileTransfers(root, async (_stand, fn) => fn(executor));
    const bytes = Buffer.from(Array.from({ length: 256 * 1024 }, (_, i) => i % 256));
    await fs.writeFile(path.join(root, "source.bin"), bytes);
    const remote = path.join(root, "remote", "artifact.bin");
    const uploaded = await transfer.transfer({ source_path: "source.bin", destination_path: remote }, "upload");
    const data = uploaded.data as any;
    assert.equal(uploaded.ok, true);
    assert.equal(data.source_sha256, createHash("sha256").update(bytes).digest("hex"));
    assert.equal(data.source_sha256, data.destination_sha256);
    const downloaded = await transfer.transfer({ source_path: remote, destination_path: "download.bin" }, "download");
    assert.equal(downloaded.ok, true);
    assert.deepEqual(await fs.readFile(path.join(root, "download.bin")), bytes);
  }
  finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});
test("directory sync preserves modes, symlinks and empty directories, skips unchanged files, and supports explicit delete", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-sync-"));
  const executor = new LocalExecutor(10000, 12000);
  try {
    const transfer = new FileTransfers(root, async (_stand, fn) => fn(executor));
    const source = path.join(root, "source"), remote = path.join(root, "remote");
    await fs.mkdir(path.join(source, "empty"), { recursive: true });
    await fs.writeFile(path.join(source, "run.sh"), "#!/bin/sh\nprintf ok\n", { mode: 0o755 });
    await fs.writeFile(path.join(source, "données.txt"), "données");
    await fs.symlink("données.txt", path.join(source, "link"));
    assert.equal((await transfer.transfer({ source_path: source, destination_path: remote }, "upload")).ok, true);
    await fs.writeFile(path.join(remote, "extra"), "keep");
    const same = await transfer.transfer({ source_path: source, destination_path: remote }, "upload");
    assert.equal((same.data as any).files_transferred, 0);
    assert.equal(same.changed, false);
    assert.equal(await fs.readFile(path.join(remote, "extra"), "utf8"), "keep");
    await fs.writeFile(path.join(source, "données.txt"), "changed");
    const changed = await transfer.transfer({ source_path: source, destination_path: remote, delete: true }, "upload");
    assert.equal((changed.data as any).files_transferred, 1);
    assert.equal((changed.data as any).removed, 1);
    assert.equal((await fs.stat(path.join(remote, "run.sh"))).mode & 0o777, 0o755);
    assert.equal(await fs.readlink(path.join(remote, "link")), "données.txt");
    const download = path.join(root, "copy");
    assert.equal((await transfer.transfer({ source_path: remote, destination_path: download }, "download")).ok, true);
    assert.equal(await fs.readlink(path.join(download, "link")), "données.txt");
    assert.equal((await fs.stat(path.join(download, "empty"))).isDirectory(), true);
  }
  finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("a corrupt uploaded file never replaces the existing destination", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-corrupt-transfer-"));
  const executor = new LocalExecutor(10000, 12000);
  try {
    await fs.writeFile(path.join(root, "source.bin"), Buffer.from([0, 1, 2, 255]));
    const target = path.join(root, "destination.bin");
    await fs.writeFile(target, "previous-release");
    const put = executor.putFile.bind(executor);
    executor.putFile = async (source, remote) => { await put(source, remote); await fs.appendFile(remote, "corrupted"); };
    const transfer = new FileTransfers(root, async (_stand, fn) => fn(executor));
    await assert.rejects(transfer.transfer({ source_path: "source.bin", destination_path: target }, "upload"), /Checksum mismatch/);
    assert.equal(await fs.readFile(target, "utf8"), "previous-release");
  } finally { await fs.rm(root, { recursive: true, force: true }); }
});
