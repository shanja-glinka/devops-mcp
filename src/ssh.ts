import { StringDecoder } from "node:string_decoder";
import type { ClientChannel } from "ssh2";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";

import { NodeSSH } from "node-ssh";

import type { ConnectionInfo, ExecOptions, RemoteCommandResult } from "./types.js";
import { quoteShellArg, truncate } from "./utils.js";
import { rememberHostKey, verifySshHostFingerprint } from "./ssh-host-key.js";

interface ExecCommandResult {
  stdout: string;
  stderr: string;
  code?: number | null;
}

// Keep draining even when the response is full. Truncating only after
// joining all chunks makes controller memory proportional to remote output.
class Excerpt {
  private text = "";
  private length = 0;
  private decoder = new StringDecoder("utf8");
  constructor(private readonly limit: number) {}
  push = (chunk: Buffer) => {
    this.add(this.decoder.write(chunk));
  };
  private add(chunk: string) {
    this.length += chunk.length;
    if (this.text.length < this.limit) this.text += chunk.slice(0, this.limit - this.text.length);
  }
  finish() {
    this.add(this.decoder.end());
    return this.length <= this.limit
      ? this.text.trim()
      : this.text.trimStart() + "\n...[truncated " + (this.length - this.limit) + " chars]";
  }
}

export class SshExecutor {
  private readonly ssh = new NodeSSH();
  private isConnected = false;
  private connectPromise: Promise<void> | null = null;
  private sudoModePromise: Promise<"root" | "nopasswd" | "password" | "plain"> | null = null;

  constructor(
    private readonly connection: ConnectionInfo,
    private readonly password: string,
    private readonly defaultTimeoutMs: number,
    private readonly maxOutputChars: number,
    private readonly privateKeyPath?: string,
    private readonly agentSock?: string,
    private readonly sudoPassword?: string,
    private readonly hostFingerprint?: string,
  ) {}

  public async connect(): Promise<void> {
    if (this.isConnected && this.ssh.isConnected()) {
      return;
    }
    this.isConnected = false;
    if (!this.connectPromise) {
      const attempt = (async () => {
        const auth: Record<string, unknown> = {};
        if (this.privateKeyPath) {
          const privateKey = await fs.readFile(this.privateKeyPath, "utf8");
          auth.privateKey = privateKey;
        } else if (this.agentSock) {
          auth.agent = this.agentSock;
        } else {
          auth.password = this.password;
        }

        await this.ssh.connect({
          host: this.connection.host,
          port: this.connection.port,
          username: this.connection.user,
          ...(auth as any),
          hostVerifier: (key: Buffer | string): boolean =>
            Buffer.isBuffer(key) &&
            (this.hostFingerprint
              ? verifySshHostFingerprint(this.hostFingerprint, key)
              : rememberHostKey(
                  path.join(os.homedir(), ".devops-mcp", "known-hosts"),
                  this.connection.host,
                  this.connection.port,
                  key,
                )),
          keepaliveInterval: 15000,
          keepaliveCountMax: 3,
          readyTimeout: this.defaultTimeoutMs,
        });
        this.isConnected = true;
      })();
      this.connectPromise = attempt;
    }
    const pending = this.connectPromise;
    try {
      await pending;
    } catch (error) {
      this.isConnected = false;
      this.ssh.dispose();
      throw error;
    } finally {
      if (this.connectPromise === pending) {
        this.connectPromise = null;
      }
    }
  }

  private active = 0;
  private pending: Array<() => void> = [];

  public async exec(command: string, options: ExecOptions = {}): Promise<RemoteCommandResult> {
    // Leave headroom for SFTP and control channels under common SSH MaxSessions.
    if (this.active >= 6) await new Promise<void>((resolve) => this.pending.push(resolve));
    else this.active++;
    try {
      return await this.execute(command, options);
    } finally {
      const wake = this.pending.shift();
      if (wake) wake();
      else this.active--;
    }
  }

  private async execute(command: string, options: ExecOptions): Promise<RemoteCommandResult> {
    await this.connect();
    const timeoutMs = options.timeoutMs ?? this.defaultTimeoutMs;
    const maxOutputChars = options.maxOutputChars ?? this.maxOutputChars;
    const timeoutSeconds = Math.max(1, Math.ceil(timeoutMs / 1_000));
    // A client-side Promise timeout does not stop the remote process. Prefer the
    // host's timeout utility so process trees receive TERM/KILL before the SSH
    // watchdog gives up; retain a portable fallback for hosts without it.
    const remoteCommand =
      `shell_path="$(command -v bash 2>/dev/null || command -v sh 2>/dev/null)" || exit 127; ` +
      `export DEVOPS_MCP_SHELL="$shell_path"; ` +
      `if [ ${timeoutMs} -gt 0 ] && command -v timeout >/dev/null 2>&1; then ` +
      `timeout -k 1s ${timeoutSeconds}s "$shell_path" -lc ${quoteShellArg(command)}; ` +
      `else "$shell_path" -lc ${quoteShellArg(command)}; fi`;
    const startedAt = Date.now();
    let timeoutHandle: NodeJS.Timeout | undefined;
    let closed = false;
    let channel: ClientChannel | undefined;
    const run = () => {
      const client = this.ssh.connection;
      if (!client) return this.ssh.execCommand(remoteCommand, { stdin: options.stdin });
      return new Promise<ExecCommandResult>((resolve, reject) => {
        client.exec(remoteCommand, (err, stream) => {
          if (err) return reject(err);
          if (closed) {
            stream.close();
            return;
          }
          channel = stream;
          const stdout = new Excerpt(maxOutputChars),
            stderr = new Excerpt(maxOutputChars);
          let code: number | null = null;
          stream.on("data", stdout.push);
          stream.stderr.on("data", stderr.push);
          stream.on("error", reject);
          stream.once("exit", (value) => {
            if (typeof value === "number") code = value;
          });
          stream.once("close", () => resolve({ stdout: stdout.finish(), stderr: stderr.finish(), code }));
          stream.end(options.stdin);
        });
      });
    };

    try {
      const result = await Promise.race<ExecCommandResult | "timeout">([
        run(),
        new Promise<"timeout">((resolve) => {
          if (timeoutMs > 0) timeoutHandle = setTimeout(() => resolve("timeout"), timeoutMs + 2_000);
        }),
      ]);

      if (result === "timeout") {
        closed = true;
        channel?.close();
        return {
          ok: false,
          command,
          stdout: "",
          stderr: `Command timed out after ${timeoutMs} ms`,
          code: null,
          durationMs: Date.now() - startedAt,
          timedOut: true,
        };
      }

      const code = typeof result.code === "number" ? result.code : null;
      const timedOut = code === 124;
      const missingExitStatus = code === null;
      return {
        ok: code === 0 && !timedOut,
        command,
        stdout: channel ? result.stdout : truncate(result.stdout || "", maxOutputChars),
        stderr:
          channel && result.stderr
            ? result.stderr
            : truncate(
                timedOut && !result.stderr
                  ? `Command timed out after ${timeoutMs} ms and was terminated remotely.`
                  : missingExitStatus && !result.stderr
                    ? "SSH channel closed without a remote exit status; command outcome is unknown."
                    : result.stderr || "",
                maxOutputChars,
              ),
        code,
        durationMs: Date.now() - startedAt,
        timedOut,
      };
    } finally {
      if (timeoutHandle) {
        clearTimeout(timeoutHandle);
      }
    }
  }

  public async execWithSudoFallback(command: string, options: ExecOptions = {}): Promise<RemoteCommandResult> {
    const mode = await this.resolveSudoMode();
    if (mode === "root" || mode === "plain") {
      return this.exec(command, options);
    }
    if (mode === "nopasswd") {
      return this.exec(`sudo -n -- "$DEVOPS_MCP_SHELL" -lc ${quoteShellArg(command)}`, options);
    }
    return this.exec(`sudo -S -p '' -- "$DEVOPS_MCP_SHELL" -lc ${quoteShellArg(command)}`, {
      ...options,
      stdin: `${this.sudoPassword}\n${options.stdin ?? ""}`,
    });
  }

  private async resolveSudoMode(): Promise<"root" | "nopasswd" | "password" | "plain"> {
    if (!this.sudoModePromise) {
      this.sudoModePromise = (async () => {
        const identity = await this.exec("id -u", { timeoutMs: Math.min(this.defaultTimeoutMs, 5_000) });
        if (identity.ok && identity.stdout.trim() === "0") {
          return "root" as const;
        }
        const nopasswd = await this.exec("sudo -n true", { timeoutMs: Math.min(this.defaultTimeoutMs, 5_000) });
        if (nopasswd.ok) {
          return "nopasswd" as const;
        }
        return this.sudoPassword ? ("password" as const) : ("plain" as const);
      })();
    }
    return this.sudoModePromise;
  }

  public async putContent(content: string, remotePath: string): Promise<void> {
    await this.connect();
    const tmpFile = path.join(os.tmpdir(), `devops-mcp-${Date.now()}-${Math.random().toString(16).slice(2)}.tmp`);
    await fs.writeFile(tmpFile, content, { encoding: "utf8", mode: 0o600 });
    try {
      await this.ssh.putFile(tmpFile, remotePath);
    } finally {
      await fs.unlink(tmpFile).catch(() => undefined);
    }
  }

  public async putFile(localPath: string, remotePath: string): Promise<void> {
    await this.connect();
    await this.ssh.putFile(localPath, remotePath);
  }

  public async getFile(remotePath: string, localPath: string): Promise<void> {
    await this.connect();
    await fs.mkdir(path.dirname(localPath), { recursive: true });
    await this.ssh.getFile(localPath, remotePath);
  }

  public async dispose(): Promise<void> {
    const pending = this.connectPromise;
    if (pending) {
      await pending.catch(() => undefined);
    }
    this.ssh.dispose();
    this.isConnected = false;
    this.connectPromise = null;
  }
}
