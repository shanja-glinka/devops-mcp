import { OutputExcerpt } from "./output-excerpt.js";
import fs from "node:fs/promises";
import { constants as fsConstants } from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";

import type { CommandExecutor, ExecOptions, RemoteCommandResult } from "./types.js";
import { ensureDir, quoteShellArg, truncate } from "./utils.js";

export class LocalExecutor implements CommandExecutor {
  private sudoModePromise: Promise<"root" | "nopasswd" | "password" | "plain"> | null = null;
  private shellPathPromise: Promise<string> | null = null;

  constructor(
    private readonly defaultTimeoutMs: number,
    private readonly maxOutputChars: number,
    private readonly sudoPassword?: string,
    private readonly preferredShellPath?: string,
  ) {}

  public async exec(command: string, options: ExecOptions = {}): Promise<RemoteCommandResult> {
    const shellPath = await this.resolveShellPath();
    const timeoutMs = options.timeoutMs ?? this.defaultTimeoutMs;
    const maxOutputChars = options.maxOutputChars ?? this.maxOutputChars;
    const startedAt = Date.now();

    return new Promise<RemoteCommandResult>((resolve) => {
      const child = spawn(shellPath, ["-lc", command], {
        stdio: [options.stdin === undefined ? "ignore" : "pipe", "pipe", "pipe"],
        detached: process.platform !== "win32",
      });

      const stdout = new OutputExcerpt(maxOutputChars, options.outputView);
      const stderr = new OutputExcerpt(maxOutputChars, options.outputView);
      let timedOut = false;
      let finished = false;
      let killTimer: NodeJS.Timeout | null = null;
      let forceKillTimer: NodeJS.Timeout | null = null;
      let timedOutCloseCode: number | null | undefined;

      if (options.stdin !== undefined && child.stdin) {
        child.stdin.on("error", () => {
          /* A command may close stdin before consuming all input. */
        });
        child.stdin.end(options.stdin);
      }

      const finish = (result: RemoteCommandResult): void => {
        if (finished) {
          return;
        }
        finished = true;
        if (killTimer) {
          clearTimeout(killTimer);
          killTimer = null;
        }
        if (!timedOut && forceKillTimer) {
          clearTimeout(forceKillTimer);
          forceKillTimer = null;
        }
        resolve({ ...result, stdoutOmitted: stdout.omitted, stderrOmitted: stderr.omitted });
      };

      const finishTimedOut = (code: number | null): void => {
        finish({
          ok: false,
          command,
          stdout: stdout.finish(),
          stderr: stderr.finish() || truncate(`Command timed out after ${timeoutMs} ms`, maxOutputChars),
          code,
          durationMs: Date.now() - startedAt,
          timedOut: true,
        });
      };

      if (timeoutMs > 0)
        killTimer = setTimeout(() => {
          timedOut = true;
          this.killProcessTree(child.pid, "SIGTERM", () => child.kill("SIGTERM"));
          forceKillTimer = setTimeout(() => {
            this.killProcessTree(child.pid, "SIGKILL", () => child.kill("SIGKILL"));
            forceKillTimer = null;
            if (timedOutCloseCode !== undefined) {
              finishTimedOut(timedOutCloseCode);
            }
          }, 1_000);
        }, timeoutMs);

      child.stdout!.on("data", stdout.push);
      child.stderr!.on("data", stderr.push);

      child.on("error", (error) => {
        finish({
          ok: false,
          command,
          stdout: stdout.finish(),
          stderr: stderr.finish() || truncate(error.message, maxOutputChars),
          code: null,
          durationMs: Date.now() - startedAt,
          timedOut,
        });
      });

      child.on("close", (code) => {
        if (timedOut) {
          timedOutCloseCode = code ?? null;
          if (forceKillTimer && !this.processGroupExists(child.pid)) {
            clearTimeout(forceKillTimer);
            forceKillTimer = null;
          }
          if (!forceKillTimer) {
            finishTimedOut(timedOutCloseCode);
          }
          return;
        }

        const normalizedCode = typeof code === "number" ? code : null;
        finish({
          ok: normalizedCode === 0,
          command,
          stdout: stdout.finish(),
          stderr: stderr.finish(),
          code: normalizedCode,
          durationMs: Date.now() - startedAt,
          timedOut: false,
        });
      });
    });
  }

  private killProcessTree(pid: number | undefined, signal: NodeJS.Signals, fallback: () => void): void {
    if (!pid || process.platform === "win32") {
      fallback();
      return;
    }
    try {
      process.kill(-pid, signal);
    } catch {
      fallback();
    }
  }

  private processGroupExists(pid: number | undefined): boolean {
    if (!pid || process.platform === "win32") {
      return false;
    }
    try {
      process.kill(-pid, 0);
      return true;
    } catch (error) {
      return (error as NodeJS.ErrnoException).code !== "ESRCH";
    }
  }

  public async execWithSudoFallback(command: string, options: ExecOptions = {}): Promise<RemoteCommandResult> {
    const mode = await this.resolveSudoMode();
    if (mode === "root" || mode === "plain") {
      return this.exec(command, options);
    }
    const shellPath = await this.resolveShellPath();
    if (mode === "nopasswd") {
      return this.exec(`sudo -n -- ${quoteShellArg(shellPath)} -lc ${quoteShellArg(command)}`, options);
    }
    return this.exec(`sudo -S -p '' -- ${quoteShellArg(shellPath)} -lc ${quoteShellArg(command)}`, {
      ...options,
      stdin: `${this.sudoPassword}\n${options.stdin ?? ""}`,
    });
  }

  private async resolveShellPath(): Promise<string> {
    if (!this.shellPathPromise) {
      this.shellPathPromise = (async () => {
        const candidates = [
          this.preferredShellPath,
          process.env.DEVOPS_MCP_SHELL,
          "/bin/bash",
          "/usr/bin/bash",
          "/bin/sh",
          "/usr/bin/sh",
        ];
        for (const candidate of new Set(candidates)) {
          if (!candidate || !path.isAbsolute(candidate)) {
            continue;
          }
          try {
            await fs.access(candidate, fsConstants.X_OK);
            return candidate;
          } catch {
            // Try the next portable shell candidate.
          }
        }
        throw new Error("No executable bash or POSIX sh shell was found.");
      })();
    }
    return this.shellPathPromise;
  }

  private async resolveSudoMode(): Promise<"root" | "nopasswd" | "password" | "plain"> {
    if (!this.sudoModePromise) {
      this.sudoModePromise = (async () => {
        if (typeof process.getuid === "function" && process.getuid() === 0) {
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
    await ensureDir(path.dirname(remotePath));
    await fs.writeFile(remotePath, content, { encoding: "utf8", mode: 0o600 });
  }

  public async putFile(localPath: string, remotePath: string): Promise<void> {
    await ensureDir(path.dirname(remotePath));
    await fs.copyFile(localPath, remotePath);
  }

  public async getFile(remotePath: string, localPath: string): Promise<void> {
    await ensureDir(path.dirname(localPath));
    await fs.copyFile(remotePath, localPath);
  }

  public async dispose(): Promise<void> {
    // no-op: local executor has no persistent connection
  }
}
