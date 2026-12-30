import fs from "node:fs";
import { spawn } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import path from "node:path";
import ssh2 from "ssh2";
const { Server } = ssh2;
/** A loopback SSH/SFTP server backed by real local files, never a deployed stand. */
export async function sshFixture(operationRoot: string) {
  const privateKey = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs1", format: "pem" });
  const clients = new Set<any>();
  const handles = new Set<number>();
  const server = new Server({ hostKeys: [privateKey] }, client => {
    clients.add(client);
    client.on("close", () => clients.delete(client));
    client.on("error", () => { });
    client.on("authentication", ctx => ctx.username === "fixture" && ctx.method === "password" && ctx.password === "fixture-password" ? ctx.accept() : ctx.reject());
    client.on("ready", () => client.on("session", accept => {
      const session = accept();
      session.on("exec", (accept, _reject, info) => {
        const stream = accept();
        const child = spawn("/bin/sh", ["-c", info.command], { env: { ...process.env, DEVOPS_MCP_OPERATION_DIR: operationRoot } });
        child.stdin.on("error", () => { });
        stream.pipe(child.stdin);
        child.stdout.pipe(stream, { end: false });
        child.stderr.pipe(stream.stderr, { end: false });
        child.on("close", code => { stream.exit(code ?? 1); stream.end(); });
        child.on("error", () => { stream.exit(1); stream.end(); });
      });
      session.on("sftp", accept => {
        const sftp = accept();
        const fail = (id: number, e: any) => sftp.status(id, e?.code === "ENOENT" ? 2 : 4, String(e?.message ?? e));
        const attrs = (s: fs.Stats) => ({ mode: s.mode, size: s.size, uid: s.uid, gid: s.gid, atime: Math.floor(s.atimeMs / 1000), mtime: Math.floor(s.mtimeMs / 1000) });
        const fd = (h: Buffer) => h.readUInt32BE(0);
        sftp.on("OPEN", (id, filename, flags, attributes) => {
          try {
            const h = fs.openSync(filename, flags & 2 ? (flags & 8 ? "w" : "r+") : "r", attributes.mode ?? 0o600);
            handles.add(h);
            const b = Buffer.alloc(4);
            b.writeUInt32BE(h);
            sftp.handle(id, b);
          }
          catch (e) {
            fail(id, e);
          }
        });
        sftp.on("CLOSE", (id, handle) => {
          try {
            fs.closeSync(fd(handle));
            handles.delete(fd(handle));
            sftp.status(id, 0);
          }
          catch (e) {
            fail(id, e);
          }
        });
        sftp.on("WRITE", (id, handle, offset, data) => {
          try {
            fs.writeSync(fd(handle), data, 0, data.length, offset);
            sftp.status(id, 0);
          }
          catch (e) {
            fail(id, e);
          }
        });
        sftp.on("READ", (id, handle, offset, length) => {
          try {
            const b = Buffer.alloc(length);
            const n = fs.readSync(fd(handle), b, 0, length, offset);
            if (n)
              sftp.data(id, b.subarray(0, n));
            else
              sftp.status(id, 1);
          }
          catch (e) {
            fail(id, e);
          }
        });
        sftp.on("STAT", (id, filename) => {
          try {
            sftp.attrs(id, attrs(fs.statSync(filename)));
          }
          catch (e) {
            fail(id, e);
          }
        });
        sftp.on("LSTAT", (id, filename) => {
          try {
            sftp.attrs(id, attrs(fs.lstatSync(filename)));
          }
          catch (e) {
            fail(id, e);
          }
        });
        sftp.on("FSTAT", (id, handle) => {
          try {
            sftp.attrs(id, attrs(fs.fstatSync(fd(handle))));
          }
          catch (e) {
            fail(id, e);
          }
        });
        sftp.on("FSETSTAT", (id, handle, attributes) => {
          try {
            if (attributes.mode !== undefined)
              fs.fchmodSync(fd(handle), attributes.mode);
            sftp.status(id, 0);
          }
          catch (e) {
            fail(id, e);
          }
        });
        sftp.on("SETSTAT", (id, filename, attributes) => {
          try {
            if (attributes.mode !== undefined)
              fs.chmodSync(filename, attributes.mode);
            sftp.status(id, 0);
          }
          catch (e) {
            fail(id, e);
          }
        });
        sftp.on("REALPATH", (id, filename) => {
          try {
            sftp.name(id, [{ filename: fs.realpathSync(filename), longname: filename, attrs: attrs(fs.statSync(filename)) }]);
          }
          catch (e) {
            fail(id, e);
          }
        });
        sftp.on("error", () => { });
      });
    }));
  });
  await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen(0, "127.0.0.1", () => resolve()); });
  const port = (server.address() as {
    port: number;
  }).port;
  return {
    port, async close() {
      for (const c of clients)
        c.end(); for (const h of handles) {
          try {
            fs.closeSync(h);
          }
          catch { }
        } await new Promise<void>(resolve => server.close(() => resolve()));
    }
  };
}
