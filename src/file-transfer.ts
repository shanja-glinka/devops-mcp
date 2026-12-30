import fs from "node:fs/promises";
import { createReadStream } from "node:fs";
import path from "node:path";
import os from "node:os";
import { createHash, randomUUID } from "node:crypto";
import type { CommandExecutor } from "./types.js";
import type { ToolResult } from "./devops-service.js";
import { quoteShellArg } from "./utils.js";
type Entry = {
  path: string;
  type: "file" | "directory" | "symlink";
  mode: number;
  size?: number;
  sha256?: string;
  link?: string;
  stage?: string;
  unchanged?: boolean;
};
type Run = <T>(stand: string | undefined, fn: (executor: CommandExecutor) => Promise<T>) => Promise<T>;
const FILES = String.raw`
import hashlib,json,os,pathlib,shutil,stat,sys,uuid
p=json.load(sys.stdin)
def info(full,relative):
 s=os.lstat(full)
 if not (stat.S_ISREG(s.st_mode) or stat.S_ISDIR(s.st_mode) or stat.S_ISLNK(s.st_mode)):raise ValueError('Path is not a regular file, directory or symlink: '+full)
 kind='symlink' if stat.S_ISLNK(s.st_mode) else ('directory' if stat.S_ISDIR(s.st_mode) else 'file')
 v={'path':relative,'type':kind,'mode':stat.S_IMODE(s.st_mode)}
 if kind=='symlink':v['link']=os.readlink(full)
 if kind=='file':
  h=hashlib.sha256()
  with open(full,'rb') as f:
   for data in iter(lambda:f.read(1048576),b''):h.update(data)
  v.update(size=s.st_size,sha256=h.hexdigest())
 return v
def manifest(root):
 if not os.path.lexists(root):return []
 entries=[]
 def visit(full,relative):
  v=info(full,relative);entries.append(v)
  if v['type']=='directory':
   for name in sorted(os.listdir(full)):visit(os.path.join(full,name),name if relative=='.' else relative+'/'+name)
 visit(root,'.');return entries
try:
 action=p['action'];root=os.path.expanduser(p['path'])
 if action=='manifest':
  entries=manifest(root)
  with open(p['manifest'],'w') as f:json.dump(entries,f)
  os.chmod(p['manifest'],0o644);result={'entries':len(entries)}
 elif action=='stat':result={'exists':os.path.lexists(root),'entry':info(root,'.') if os.path.lexists(root) else None}
 elif action=='upload':
  entries=p['entries'];removed=0
  for v in entries:
   target=root if v['path']=='.' else os.path.join(root,v['path'])
   if v.get('unchanged'):continue
   if v['type']=='directory':os.makedirs(target,exist_ok=True)
   else:
    os.makedirs(os.path.dirname(target) or '.',exist_ok=True)
    if v['type']=='symlink':
     temporary=target+'.devops-'+uuid.uuid4().hex
     try:os.symlink(v['link'],temporary);os.replace(temporary,target)
     finally:
      if os.path.lexists(temporary):os.unlink(temporary)
    elif v.get('stage'):
     temporary=target+'.devops-'+uuid.uuid4().hex
     try:
      h=hashlib.sha256()
      with open(v['stage'],'rb') as source,open(temporary,'xb') as dest:
       for data in iter(lambda:source.read(1048576),b''):h.update(data);dest.write(data)
       dest.flush();os.fsync(dest.fileno())
      if h.hexdigest()!=v['sha256']:raise RuntimeError('Checksum mismatch: '+v['path'])
      os.chmod(temporary,v['mode']);os.replace(temporary,target)
     finally:
      if os.path.lexists(temporary):os.unlink(temporary)
    else:os.chmod(target,v['mode'])
  if p.get('delete'):
   keep={v['path'] for v in entries}
   for v in sorted(manifest(root),key=lambda v:v['path'].count('/'),reverse=True):
    if v['path'] not in keep:
     target=os.path.join(root,v['path'])
     if v['type']=='directory':os.rmdir(target)
     else:os.unlink(target)
     removed+=1
  for v in reversed(entries):
   if v['type']=='directory' and not v.get('unchanged'):os.chmod(root if v['path']=='.' else os.path.join(root,v['path']),v['mode'])
  result={'removed':removed}
 elif action=='stage_download':
  for v in p['entries']:
   if v['type']=='file':
    source=root if v['path']=='.' else os.path.join(root,v['path']);shutil.copyfile(source,v['stage']);os.chmod(v['stage'],0o644)
  result={'staged':True}
 else:raise ValueError('Unknown file action')
 print(json.dumps({'ok':True,'data':result}))
except Exception as error:print(json.dumps({'ok':False,'error':str(error)}))
`;
async function checksum(file: string): Promise<string> {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(file)) hash.update(chunk);
  return hash.digest("hex");
}
async function localManifest(root: string): Promise<Entry[]> {
  const result: Entry[] = [];
  async function visit(full: string, relative: string): Promise<void> {
    const stat = await fs.lstat(full);
    const type = stat.isSymbolicLink() ? "symlink" : stat.isDirectory() ? "directory" : "file";
    if (!stat.isFile() && type === "file") throw new Error(`Unsupported file type: ${full}`);
    const entry: Entry = { path: relative, type, mode: stat.mode & 0o7777 };
    result.push(entry);
    if (type === "file") {
      entry.sha256 = await checksum(full);
      entry.size = stat.size;
    }
    if (type === "symlink") entry.link = await fs.readlink(full);
    if (type === "directory")
      for (const name of (await fs.readdir(full)).sort())
        await visit(path.join(full, name), relative === "." ? name : `${relative}/${name}`);
  }
  try {
    await visit(root, ".");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    else if (result.length) throw error;
  }
  return result;
}
function digest(entries: Entry[]): string {
  const hash = createHash("sha256");
  for (const v of [...entries].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0)))
    hash.update(`${v.path}\0${v.type}\0${v.sha256 ?? v.link ?? ""}\0`);
  return hash.digest("hex");
}
function field(args: Record<string, unknown>, name: string): string {
  if (typeof args[name] !== "string" || !(args[name] as string).trim() || (args[name] as string).includes("\0"))
    throw new Error(`${name} must be a non-empty path.`);
  return args[name] as string;
}
export class FileTransfers {
  constructor(
    private readonly workspace: string,
    private readonly run: Run,
  ) {}
  private async call(executor: CommandExecutor, sudo: boolean, input: Record<string, unknown>): Promise<any> {
    const command = `python3 -c ${quoteShellArg(FILES)}`,
      options = { stdin: JSON.stringify(input), timeoutMs: 300000, maxOutputChars: 32768 };
    const run = sudo
      ? await executor.execWithSudoFallback(command, options)
      : await executor.exec(command, options);
    if (!run.ok) throw new Error(run.stderr || run.stdout || `File operation failed (exit=${run.code}).`);
    const result = JSON.parse(run.stdout);
    if (!result.ok) throw new Error(result.error);
    return result.data;
  }
  private async remoteManifest(
    executor: CommandExecutor,
    sudo: boolean,
    remote: string,
    scratch: string,
    local: string,
  ): Promise<Entry[]> {
    await this.call(executor, sudo, { action: "manifest", path: remote, manifest: `${scratch}/manifest.json` });
    await executor.getFile(`${scratch}/manifest.json`, path.join(local, "manifest.json"));
    return JSON.parse(await fs.readFile(path.join(local, "manifest.json"), "utf8"));
  }
  public async inspect(args: Record<string, unknown>): Promise<ToolResult> {
    const remote = field(args, "path");
    return this.run(args.stand as string | undefined, async (executor) => {
      const data = await this.call(executor, args.sudo === true, { action: "stat", path: remote });
      return {
        ok: data.exists,
        changed: false,
        summary: data.exists ? `File metadata and SHA-256: ${remote}` : `Path does not exist: ${remote}`,
        data: { ...data, path: remote, stand: args.stand ?? null },
      };
    });
  }
  public async transfer(args: Record<string, unknown>, direction: "upload" | "download"): Promise<ToolResult> {
    const source = field(args, "source_path"),
      destination = field(args, "destination_path"),
      sudo = args.sudo === true;
    const local = path.resolve(this.workspace, direction === "upload" ? source : destination),
      remote = direction === "upload" ? destination : source;
    const temporary = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-transfer-"));
    try {
      return await this.run(args.stand as string | undefined, async (executor) => {
        const prepare = await executor.exec("umask 077; mktemp -d /tmp/devops-mcp-transfer.XXXXXXXXXX");
        const scratch = prepare.stdout.trim();
        if (!prepare.ok || !/^\/tmp\/devops-mcp-transfer\.[A-Za-z0-9]+$/.test(scratch))
          throw new Error(prepare.stderr || "Cannot create transfer staging directory.");
        try {
          const remoteEntries = await this.remoteManifest(executor, sudo, remote, scratch, temporary);
          const localEntries = await localManifest(local);
          const from = direction === "upload" ? localEntries : remoteEntries,
            to = direction === "upload" ? remoteEntries : localEntries;
          if (!from.length) throw new Error(`Source path does not exist: ${source}`);
          const previous = new Map(to.map((v) => [v.path, v]));
          for (const entry of from) {
            const old = previous.get(entry.path);
            entry.unchanged =
              !!old &&
              old.type === entry.type &&
              old.mode === entry.mode &&
              old.sha256 === entry.sha256 &&
              old.link === entry.link;
          }
          const files = from.filter(
            (v) =>
              v.type === "file" &&
              (previous.get(v.path)?.type !== "file" || previous.get(v.path)?.sha256 !== v.sha256),
          );
          for (let i = 0; i < files.length; i++) files[i]!.stage = `${scratch}/${i}.part`;
          let removed = 0;
          if (direction === "upload") {
            for (const file of files)
              await executor.putFile(file.path === "." ? local : path.join(local, file.path), file.stage!);
            const result = await this.call(executor, sudo, {
              action: "upload",
              path: remote,
              entries: from,
              delete: args.delete === true,
            });
            removed = result.removed;
          } else {
            await this.call(executor, sudo, { action: "stage_download", path: remote, entries: files });
            for (const entry of from) {
              if (entry.unchanged) continue;
              const target = entry.path === "." ? local : path.join(local, entry.path);
              if (entry.type === "directory") await fs.mkdir(target, { recursive: true });
              else if (entry.type === "symlink") {
                await fs.mkdir(path.dirname(target), { recursive: true });
                const temp = `${target}.devops-${randomUUID()}`;
                try {
                  await fs.symlink(entry.link!, temp);
                  await fs.rename(temp, target);
                } finally {
                  await fs.rm(temp, { force: true });
                }
              } else if (entry.stage) {
                await fs.mkdir(path.dirname(target), { recursive: true });
                const temp = `${target}.devops-${randomUUID()}`;
                try {
                  await executor.getFile(entry.stage, temp);
                  if ((await checksum(temp)) !== entry.sha256) throw new Error(`Checksum mismatch: ${entry.path}`);
                  await fs.chmod(temp, entry.mode);
                  await fs.rename(temp, target);
                } finally {
                  await fs.rm(temp, { force: true });
                }
              } else await fs.chmod(target, entry.mode);
            }
            if (args.delete === true) {
              const keep = new Set(from.map((v) => v.path));
              for (const entry of [...to].sort((a, b) => b.path.split("/").length - a.path.split("/").length))
                if (!keep.has(entry.path)) {
                  const target = path.join(local, entry.path);
                  if (entry.type === "directory") await fs.rmdir(target);
                  else await fs.unlink(target);
                  removed++;
                }
            }
            for (const entry of [...from].reverse())
              if (entry.type === "directory" && !entry.unchanged)
                await fs.chmod(entry.path === "." ? local : path.join(local, entry.path), entry.mode);
          }
          const actual =
            direction === "upload"
              ? await this.remoteManifest(executor, sudo, remote, scratch, temporary)
              : await localManifest(local);
          const expectedPaths = new Set(from.map((v) => v.path));
          const expectedDigest = from.length === 1 && from[0]!.type === "file" ? from[0]!.sha256! : digest(from);
          const actualDigest =
            from.length === 1 && from[0]!.type === "file" && actual.length === 1 && actual[0]!.type === "file"
              ? actual[0]!.sha256!
              : digest(actual.filter((v) => expectedPaths.has(v.path)));
          const verified = expectedDigest === actualDigest;
          return {
            ok: verified,
            changed: removed > 0 || from.some((v) => !v.unchanged),
            summary: verified
              ? `${direction}: ${files.length} files transferred; checksum verified.`
              : "Transferred content does not match source manifest.",
            next: [],
            data: {
              checksum_scope: "source_entries",
              stand: args.stand ?? null,
              direction,
              source_path: source,
              destination_path: destination,
              files_transferred: files.length,
              files_unchanged: from.filter((v) => v.type === "file").length - files.length,
              bytes_transferred: files.reduce((n, v) => n + (v.size ?? 0), 0),
              removed,
              source_sha256: expectedDigest,
              destination_sha256: actualDigest,
              verified,
            },
          };
        } finally {
          await executor.exec(`rm -rf -- ${quoteShellArg(scratch)}`).catch(() => undefined);
        }
      });
    } finally {
      await fs.rm(temporary, { recursive: true, force: true });
    }
  }
}
