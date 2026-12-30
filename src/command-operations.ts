import fs from "node:fs/promises";
import path from "node:path";
import { createHash, randomUUID } from "node:crypto";
import type { CommandExecutor } from "./types.js";
import type { ToolResult } from "./devops-service.js";
import { quoteShellArg } from "./utils.js";
// The supervisor and its files live on the execution host, independently of the
// MCP connection. Scripts and stdin are files, not shell arguments (ARG_MAX).
const WORKER = String.raw`
import json,os,pathlib,signal,subprocess,sys,time,shutil
root=pathlib.Path(sys.argv[1])
def save(value):
 tmp=root/'state.tmp';tmp.write_text(json.dumps(value));os.chmod(tmp,0o600);os.replace(tmp,root/'state.json')
state={'status':'running','pid':os.getpid(),'started_at':time.time(),'effects':'unknown'}
try:
 request=json.loads((root/'request.json').read_text());save(state)
 env=os.environ.copy();env.update(request.get('env',{}))
 shell=request.get('shell') or shutil.which('bash') or shutil.which('sh')
 with (root/'stdin').open('rb') as stdin,(root/'stdout').open('wb') as stdout,(root/'stderr').open('wb') as stderr:
  child=subprocess.Popen([shell,str(root/'command.sh')],cwd=request.get('cwd') or None,env=env,stdin=stdin,stdout=stdout,stderr=stderr,start_new_session=True)
  state['command_pid']=child.pid;save(state);timed_out=False
  (root/'request.json').unlink();(root/'stdin').unlink()
  deadline=time.monotonic()+request['timeout_ms']/1000 if request.get('timeout_ms') else None
  cancelled=False
  while True:
   remaining=deadline-time.monotonic() if deadline else 1
   try:
    code=child.wait(timeout=max(0,min(1,remaining)));break
   except subprocess.TimeoutExpired:
    timed_out=bool(deadline and time.monotonic()>=deadline)
    cancelled=(root/'cancel').exists()
    if timed_out or cancelled:break
  if timed_out or cancelled:
   try: os.killpg(child.pid,signal.SIGTERM)
   except (ProcessLookupError,PermissionError):
    try:child.terminate()
    except ProcessLookupError:pass
   # Even if the parent exits, TERM-ignoring descendants still need KILL.
   time.sleep(1)
   try: os.killpg(child.pid,signal.SIGKILL)
   except (ProcessLookupError,PermissionError):
    try:child.kill()
    except ProcessLookupError:pass
   code=child.wait()
 state.update(status='cancelled' if cancelled else 'timed_out' if timed_out else ('succeeded' if code==0 else 'failed'),code=code,timed_out=timed_out,finished_at=time.time())
except BaseException as error:
 state.update(status='failed',code=None,error=str(error),finished_at=time.time())
finally:
 for name in ('request.json','stdin','command.sh'):
  try:(root/name).unlink()
  except OSError:pass
save(state)
`;
const CONTROL = String.raw`
import codecs,json,os,pathlib,subprocess,sys,time
p=json.load(sys.stdin);root=pathlib.Path(os.environ.get('DEVOPS_MCP_OPERATION_DIR',str(pathlib.Path.home()/'.devops-mcp'/'operations')))/p['namespace']/p['operation_id']
def write(name,value):
 f=root/name;f.write_text(value);os.chmod(f,0o600)
def page(name,offset,length,finished=False):
 f=root/name;size=f.stat().st_size if f.exists() else 0
 data=b''
 if f.exists():
  with f.open('rb') as stream:stream.seek(offset);data=stream.read(length)
 decoder=codecs.getincrementaldecoder('utf-8')('replace');text=decoder.decode(data,final=finished and offset+len(data)>=size)
 pending=decoder.getstate()[0];end=offset+len(data)-len(pending)
 return {'content':text,'offset':offset,'next_offset':end,'total_bytes':size,'eof':end>=size,'at_current_end':offset+len(data)>=size}
try:
 action=p['action']
 if action=='start':
  root.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
  try:root.mkdir(mode=0o700)
  except FileExistsError:pass
  else:
   os.umask(0o077)
   write('request.json',json.dumps(p['request']));write('command.sh',p['request']['command']);write('stdin',p['request'].get('stdin',''))
   write('stdout','');write('stderr','');write('worker.py',p['worker'])
   write('state.json',json.dumps({'status':'starting','launcher_pid':os.getpid(),'created_at':time.time(),'effects':'unknown'}))
   child=subprocess.Popen([sys.executable,str(root/'worker.py'),str(root)],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True,close_fds=True)
   write('launcher.json',json.dumps({'pid':child.pid}))
 if not root.exists():print(json.dumps({'status':'not_found','effects':'unknown'}));sys.exit(0)
 state=json.loads((root/'state.json').read_text())
 if state['status'] in ('starting','running'):
  try:
   launcher=root/'launcher.json';pid=state.get('pid') or (json.loads(launcher.read_text())['pid'] if launcher.exists() else state['launcher_pid'])
   os.kill(pid,0)
   if state['status']=='running':
    proc=pathlib.Path('/proc')/str(pid)/'cmdline'
    command=proc.read_bytes().decode(errors='replace') if proc.exists() else subprocess.check_output(['ps','-p',str(pid),'-o','command='],text=True)
    if str(root/'worker.py') not in command:state.update(status='unknown',error='Operation supervisor identity no longer matches the completion record.')
  except (ProcessLookupError,subprocess.CalledProcessError):state.update(status='unknown',error='Operation supervisor exited without a completion record.')
 if action=='cancel' and state['status'] in ('starting','running'):
  (root/'cancel').touch(mode=0o600)
  state['cancel_requested']=True
 finished=state['status'] in ('succeeded','failed','timed_out','cancelled')
 if action=='output':
  output=page(p['stream'],p.get('offset',0),p['length'],finished)
  output['eof']=output['at_current_end'] and finished;output['operation_status']=state['status']
  print(json.dumps(output));sys.exit(0)
 state['directory']=str(root)
 for name in ('stdout','stderr'):
  output=page(name,0,p['length'],finished);state[name]=output['content'];state[name+'_bytes']=output['total_bytes'];state[name+'_truncated']=not output['eof']
 print(json.dumps(state))
except Exception as error:
 print(json.dumps({'status':'unknown','error':str(error),'effects':'unknown'}))
`;
type Run = <T>(stand: string | undefined, fn: (executor: CommandExecutor) => Promise<T>) => Promise<T>;
type Receipt = {
  id: string;
  namespace: string;
  stand?: string;
  sudo: boolean;
  user?: string;
  created_at: string;
  control_version?: number;
  target?: string;
  execution?: string;
  login?: string;
  launch_error?: string;
};
const terminal = new Set(["succeeded", "failed", "timed_out", "cancelled", "unknown", "not_found"]);
export class CommandOperations {
  constructor(
    private readonly directory: string,
    private readonly run: Run,
    private readonly excerptSize: number,
    private readonly identify?: (stand?: string) => Promise<{ target: string; execution: string; login: string }>,
  ) {}
  private id(value: unknown): string {
    const id = value === undefined ? randomUUID() : String(value);
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(id))
      throw new Error("operation_id must be a filename-safe identifier (1..128 characters).");
    return id;
  }
  private async receipt(id: string): Promise<Receipt> {
    return JSON.parse(await fs.readFile(path.join(this.directory, this.id(id), "receipt.json"), "utf8"));
  }
  private async control(receipt: Receipt, input: Record<string, unknown>): Promise<Record<string, any>> {
    if (receipt.target && this.identify && (await this.identify(receipt.stand)).target !== receipt.target)
      throw new Error(
        "Execution profile changed since launch. Restore the original profile before accessing this job.",
      );
    return this.run(receipt.stand, async (executor) => {
      let command = `python3 -c ${quoteShellArg(CONTROL)}`;
      if (receipt.user) command = `sudo -n -H -u ${quoteShellArg(receipt.user)} -- ${command}`;
      const options = {
        timeoutMs: 30000,
        stdin: JSON.stringify({ ...input, operation_id: receipt.id, namespace: receipt.namespace }),
        maxOutputChars: Number(input.length ?? this.excerptSize) * 12 + 16384,
      };
      const result = receipt.sudo
        ? await executor.execWithSudoFallback(command, options)
        : await executor.exec(command, options);
      if (!result.ok)
        throw new Error(result.stderr || result.stdout || `Operation transport failed (exit=${result.code}).`);
      return JSON.parse(result.stdout);
    });
  }
  public async execute(args: Record<string, unknown>, legacyTimeout?: number): Promise<ToolResult> {
    if (typeof args.command !== "string" || !args.command.trim())
      throw new Error('Field "command" must be a non-empty string.');
    if (args.cwd !== undefined && typeof args.cwd !== "string") throw new Error("cwd must be a path string.");
    if (args.shell !== undefined && (typeof args.shell !== "string" || !args.shell || args.shell.includes("\0")))
      throw new Error("shell must be an executable name or path.");
    if (args.stdin !== undefined && typeof args.stdin !== "string") throw new Error("stdin must be a string.");
    if (args.user !== undefined && (typeof args.user !== "string" || !args.user || args.user.includes("\0")))
      throw new Error("user must be a Unix user name or numeric UID.");
    if (
      args.env !== undefined &&
      (!args.env ||
        typeof args.env !== "object" ||
        Array.isArray(args.env) ||
        Object.entries(args.env).some(
          ([key, value]) => !/^[A-Za-z_][A-Za-z0-9_]*$/.test(key) || typeof value !== "string",
        ))
    )
      throw new Error("env must map environment variable names to string values.");
    const timeout = Number(args.timeout_ms ?? legacyTimeout ?? 0);
    if (!Number.isSafeInteger(timeout) || timeout < 0)
      throw new Error("timeout_ms must be a non-negative integer; 0 disables the command timeout.");
    const wait =
      args.background === true
        ? 0
        : Number(args.wait_ms ?? (legacyTimeout === undefined ? 1000 : Number.MAX_SAFE_INTEGER));
    if (!Number.isSafeInteger(wait) || wait < 0) throw new Error("wait_ms must be a non-negative integer.");
    const id = this.id(args.operation_id);
    const identity = await this.identify?.(typeof args.stand === "string" ? args.stand : undefined);
    await fs.mkdir(this.directory, { recursive: true, mode: 0o700 });
    const root = path.join(this.directory, id);
    try {
      await fs.mkdir(root, { mode: 0o700 });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      // A concurrent request can claim the ID before its receipt is flushed.
      for (let attempt = 0; attempt < 20; attempt++) {
        try {
          return await this.status({ operation_id: id });
        } catch (readError) {
          if ((readError as NodeJS.ErrnoException).code !== "ENOENT") throw readError;
          await new Promise((resolve) => setTimeout(resolve, 10));
        }
      }
      return {
        ok: true,
        changed: false,
        summary: "Operation ID is already claimed; launch outcome is not yet available.",
        data: { operation_id: id, status: "unknown", effects: "unknown" },
      };
    }
    const receipt: Receipt = {
      id,
      ...identity,
      control_version: 1,
      namespace: createHash("sha256").update(path.resolve(this.directory)).digest("hex").slice(0, 24),
      stand: typeof args.stand === "string" ? args.stand : undefined,
      sudo: args.sudo === true,
      user: args.user as string | undefined,
      created_at: new Date().toISOString(),
    };
    await fs.writeFile(path.join(root, "receipt.json"), JSON.stringify(receipt), { mode: 0o600 });
    try {
      let state = await this.control(receipt, {
        action: "start",
        worker: WORKER,
        request: {
          command: args.command,
          cwd: args.cwd,
          env: args.env,
          stdin: args.stdin,
          shell: args.shell,
          timeout_ms: timeout,
        },
        length: this.excerptSize,
      });
      const until = Date.now() + wait;
      while (!terminal.has(state.status) && Date.now() < until) {
        await new Promise((resolve) => setTimeout(resolve, Math.min(200, until - Date.now())));
        state = await this.control(receipt, { action: "status", length: this.excerptSize });
      }
      return this.result(receipt, state);
    } catch (error) {
      receipt.launch_error = error instanceof Error ? error.message : String(error);
      await fs.writeFile(path.join(root, "receipt.json"), JSON.stringify(receipt), { mode: 0o600 });
      return {
        ok: false,
        changed: false,
        summary: receipt.launch_error,
        data: { operation_id: id, status: "unknown", effects: "unknown", error_code: "OPERATION_TRANSPORT" },
      };
    }
  }
  private result(receipt: Receipt, state: Record<string, any>): ToolResult {
    const status = String(state.status);
    return {
      ok: !["failed", "timed_out", "unknown", "not_found"].includes(status),
      changed: false,
      summary: state.cancel_requested
        ? "Cancellation requested. Check ops.status for the final outcome."
        : state.error
          ? String(state.error)
          : `Operation ${receipt.id}: ${status}${state.code === undefined ? "" : ` (exit=${state.code})`}.`,
      data: {
        ...state,
        execution: receipt.execution,
        login: receipt.login,
        operation_id: receipt.id,
        stand: receipt.stand ?? null,
        effects: "unknown",
        timed_out: state.timed_out === true,
      },
      next: terminal.has(status)
        ? []
        : [
            {
              tool: "ops.status",
              reason: `Read the existing operation ${receipt.id}; do not submit its command again.`,
            },
          ],
    };
  }
  public async status(args: Record<string, unknown>): Promise<ToolResult> {
    if (args.operation_id === undefined) throw new Error("operation_id is required.");
    const receipt = await this.receipt(this.id(args.operation_id));
    const state = await this.control(receipt, { action: "status", length: this.excerptSize });
    if (
      state.status === "not_found" &&
      !receipt.launch_error &&
      Date.now() - Date.parse(receipt.created_at) < 30000
    )
      state.status = "starting";
    return this.result(receipt, state);
  }
  public async cancel(args: Record<string, unknown>): Promise<ToolResult> {
    if (args.operation_id === undefined) throw new Error("operation_id is required.");
    const receipt = await this.receipt(this.id(args.operation_id));
    if (!receipt.control_version) throw new Error("This older job does not support cancellation.");
    const state = await this.control(receipt, { action: "cancel", length: this.excerptSize });
    return this.result(receipt, state);
  }
  public async output(args: Record<string, unknown>): Promise<ToolResult> {
    if (args.operation_id === undefined) throw new Error("operation_id is required.");
    const receipt = await this.receipt(this.id(args.operation_id));
    const stream = args.stream ?? "stdout";
    if (stream !== "stdout" && stream !== "stderr") throw new Error("stream must be stdout or stderr.");
    const offset = Number(args.offset ?? 0),
      length = Number(args.length ?? this.excerptSize);
    if (
      !Number.isSafeInteger(offset) ||
      offset < 0 ||
      !Number.isSafeInteger(length) ||
      length < 4 ||
      length > 1000000
    )
      throw new Error("offset must be non-negative and length must be 4..1000000 bytes.");
    const data = await this.control(receipt, { action: "output", stream, offset, length });
    return {
      ok: typeof data.content === "string",
      changed: false,
      summary:
        typeof data.content === "string"
          ? `Output ${receipt.id}/${stream}.`
          : String(data.error ?? "Operation output is unavailable."),
      data: {
        ...data,
        stand: receipt.stand,
        execution: receipt.execution,
        login: receipt.login,
        operation_id: receipt.id,
        stream,
      },
    };
  }
}
