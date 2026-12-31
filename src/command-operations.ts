import { CONTROL } from "./job-control.js";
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
const maxWait = 25000;
function pollWait(args: Record<string, unknown>): number {
  const wait = args.wait_ms === undefined ? 0 : args.wait_ms;
  if (typeof wait !== "number" || !Number.isSafeInteger(wait) || wait < 0 || wait > maxWait)
    throw new Error("wait_ms must be an integer from 0 to 25000.");
  return wait;
}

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
    const root = path.join(this.directory, this.id(id));
    const file = path.join(root, "receipt.json");
    if (!(await fs.lstat(root)).isDirectory() || !(await fs.lstat(file)).isFile())
      throw new Error("Unsafe operation receipt.");
    const receipt: Receipt = JSON.parse(await fs.readFile(file, "utf8"));
    if (receipt.id !== id || !/^[0-9a-f]{24}$/.test(receipt.namespace))
      throw new Error("Invalid operation receipt identity.");
    return receipt;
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
    if (args.compact !== undefined && typeof args.compact !== "boolean")
      throw new Error("compact must be a boolean.");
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
          return await this.status({ operation_id: id, compact: args.compact });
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
        compact: args.compact,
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
        state = await this.control(receipt, {
          action: "status",
          compact: args.compact,
          length: this.excerptSize,
          wait_ms: Math.max(0, Math.min(maxWait, until - Date.now())),
        });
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
              reason: `Use operation_id=${receipt.id}, compact=true and wait_ms=25000 to await completion without resubmitting the command.`,
            },
          ],
    };
  }
  public async status(args: Record<string, unknown>): Promise<ToolResult> {
    if (args.operation_id === undefined) throw new Error("operation_id is required.");
    const receipt = await this.receipt(this.id(args.operation_id));
    if (args.compact !== undefined && typeof args.compact !== "boolean")
      throw new Error("compact must be a boolean.");
    const state = await this.control(receipt, {
      action: "status", length: this.excerptSize, compact: args.compact, wait_ms: pollWait(args),
    });
    if (
      state.status === "not_found" &&
      !receipt.launch_error &&
      Date.now() - Date.parse(receipt.created_at) < 30000
    )
      state.status = "starting";
    return this.result(receipt, state);
  }
  public async cleanup(args: Record<string, unknown>): Promise<ToolResult> {
    if (typeof args.operation_id !== "string") throw new Error("operation_id is required.");
    const receipt = await this.receipt(this.id(args.operation_id));
    if (!receipt.control_version) throw new Error("This older job does not support cleanup.");
    const namespace = createHash("sha256").update(path.resolve(this.directory)).digest("hex").slice(0, 24);
    if (receipt.namespace !== namespace) throw new Error("Operation belongs to a different workspace.");
    const state = await this.control(receipt, { action: "cleanup" });
    const removed = state.output_removed === true;
    return {
      ...this.result(receipt, state),
      ok: removed,
      changed: removed && state.changed === true,
      summary: removed
        ? "Operation output removed. Status and operation ID retained."
        : String(state.cleanup_error ?? state.error ?? "Operation cleanup could not be verified."),
    };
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
    if (args.tail !== undefined && typeof args.tail !== "boolean") throw new Error("tail must be a boolean.");
    if (args.tail && (args.offset !== undefined || args.match !== undefined))
      throw new Error("tail cannot be combined with offset or match.");
    if (args.match !== undefined && (typeof args.match !== "string" || !args.match))
      throw new Error("match must be a non-empty literal string.");
    const data = await this.control(receipt, {
      action: "output", stream, offset, length, tail: args.tail, match: args.match, wait_ms: pollWait(args),
    });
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
