import fs from "node:fs/promises";
import { createHash } from "node:crypto";
import os from "node:os";
import path from "node:path";

import type { AppConfig } from "./config.js";
import { LocalExecutor } from "./local-executor.js";
import type { AuthRef, CommandExecutor, ConnectionConfig } from "./types.js";
import { SshExecutor } from "./ssh.js";

function expandHome(value: string): string {
  if (value.startsWith("~/")) {
    return path.join(os.homedir(), value.slice(2));
  }
  return value;
}

interface ManagedExecutor {
  key: string;
  executor: CommandExecutor;
  lastUsedAt: number;
  activeCalls: number;
  closeTimer: NodeJS.Timeout | null;
}

const MAX_IDLE_EXECUTORS = 4;

export class SshSessionManager {
  private readonly sessions = new Map<string, ManagedExecutor>();
  private lock: Promise<void> = Promise.resolve();
  private activeCalls = 0;
  private disposing = false;
  private drainWaiters: Array<() => void> = [];

  constructor(private readonly config: AppConfig) {}

  public async withSsh<T>(
    connectionConfig: ConnectionConfig,
    fn: (executor: CommandExecutor) => Promise<T>,
  ): Promise<T> {
    const session = await this.withLock(async () => {
      if (this.disposing) {
        throw new Error("SSH session manager is shutting down.");
      }
      const resolved = await this.getOrCreate(connectionConfig);
      this.clearCloseTimer(resolved);
      resolved.activeCalls += 1;
      this.activeCalls += 1;
      return resolved;
    });

    try {
      return await fn(session.executor);
    } finally {
      await this.withLock(async () => {
        session.activeCalls = Math.max(0, session.activeCalls - 1);
        this.activeCalls = Math.max(0, this.activeCalls - 1);
        session.lastUsedAt = Date.now();
        if (this.sessions.get(session.key) === session && session.activeCalls === 0 && !this.disposing) {
          this.scheduleClose(session);
          await this.trimIdleExecutors();
        }
        if (this.activeCalls === 0) {
          const waiters = this.drainWaiters;
          this.drainWaiters = [];
          for (const resolve of waiters) {
            resolve();
          }
        }
      });
    }
  }

  public async dispose(): Promise<void> {
    let waitForDrain: Promise<void> | null = null;
    await this.withLock(async () => {
      this.disposing = true;
      if (this.activeCalls > 0) {
        waitForDrain = new Promise<void>((resolve) => this.drainWaiters.push(resolve));
      }
    });
    await waitForDrain;

    let sessions: ManagedExecutor[] = [];
    await this.withLock(async () => {
      sessions = [...this.sessions.values()];
      this.sessions.clear();
      for (const session of sessions) {
        this.clearCloseTimer(session);
      }
    });
    await Promise.all(sessions.map((session) => session.executor.dispose()));
  }

  private async getOrCreate(connectionConfig: ConnectionConfig): Promise<ManagedExecutor> {
    const key = this.connectionKey(connectionConfig);
    const existing = this.sessions.get(key);
    if (existing) {
      existing.lastUsedAt = Date.now();
      return existing;
    }

    await this.trimIdleExecutors(Math.max(0, MAX_IDLE_EXECUTORS - 1));
    const executor = await this.createExecutor(connectionConfig);
    const session: ManagedExecutor = {
      key,
      executor,
      lastUsedAt: Date.now(),
      activeCalls: 0,
      closeTimer: null,
    };
    this.sessions.set(key, session);
    return session;
  }

  private async createExecutor(connectionConfig: ConnectionConfig): Promise<CommandExecutor> {
    let executor: CommandExecutor;
    if (connectionConfig.mode === "local") {
      executor = new LocalExecutor(
        this.config.commandTimeoutMs,
        this.config.maxOutputChars,
        this.resolveSudoPassword(),
      );
    } else {
      const password = await this.resolvePassword(connectionConfig.auth);
      const sudoPassword = this.resolveSudoPassword(
        connectionConfig.auth.kind === "env" || connectionConfig.auth.kind === "password" ? password : undefined,
      );
      executor = new SshExecutor(
        connectionConfig.connection,
        password,
        this.config.commandTimeoutMs,
        this.config.maxOutputChars,
        this.resolvePrivateKey(connectionConfig.auth),
        this.resolveAgent(connectionConfig.auth),
        sudoPassword,
        connectionConfig.hostFingerprint,
      );
    }

    return executor;
  }

  private resolvePrivateKey(auth: AuthRef): string | undefined {
    if (auth.kind !== "key") {
      return undefined;
    }
    const expanded = expandHome(auth.path);
    return path.isAbsolute(expanded) ? expanded : path.resolve(this.config.rootDir, expanded);
  }

  private resolveAgent(auth: AuthRef): string | undefined {
    if (auth.kind !== "agent") {
      return undefined;
    }
    return process.env.SSH_AUTH_SOCK;
  }

  private async resolvePassword(auth: AuthRef): Promise<string> {
    if (auth.kind === "password") {
      return auth.value;
    }

    if (auth.kind === "env") {
      const fromEnv = process.env[auth.name];
      if (fromEnv && fromEnv.trim() !== "") {
        return fromEnv;
      }
      throw new Error(`Missing SSH password. Set env var ${auth.name}.`);
    }

    // For key/agent auth, password isn't required by node-ssh, but we keep a non-empty placeholder.
    return "unused";
  }

  private resolveSudoPassword(fallback?: string): string | undefined {
    const fromDefaultEnv = process.env.DEVOPS_SUDO_PASSWORD;
    if (fromDefaultEnv && fromDefaultEnv.trim() !== "") {
      return fromDefaultEnv;
    }

    const cfg = this.config.localConfig.ssh;
    const envName = cfg?.sudoPasswordEnv ? String(cfg.sudoPasswordEnv) : undefined;
    const fromCfgEnv = envName ? process.env[envName] : undefined;
    if (fromCfgEnv && fromCfgEnv.trim() !== "") {
      return fromCfgEnv;
    }

    if (cfg?.sudoPassword && String(cfg.sudoPassword).trim() !== "") {
      return String(cfg.sudoPassword);
    }

    return fallback && fallback.trim() !== "" ? fallback : undefined;
  }

  private connectionKey(connectionConfig: ConnectionConfig): string {
    if (connectionConfig.mode === "local") {
      return `local|${connectionConfig.connection.user}@${connectionConfig.connection.host}`;
    }
    const base = `${connectionConfig.connection.user}@${connectionConfig.connection.host}:${connectionConfig.connection.port}`;
    const authRef = connectionConfig.auth;
    const auth =
      authRef.kind === "env"
        ? `env:${authRef.name}:${createHash("sha256")
            .update(process.env[authRef.name] ?? "<missing>")
            .digest("hex")}`
        : authRef.kind === "key"
          ? `key:${this.resolvePrivateKey(authRef)}:${authRef.passphraseEnv ?? ""}`
          : authRef.kind === "agent"
            ? `agent:${this.resolveAgent(authRef) ?? ""}`
            : `password:${createHash("sha256").update(authRef.value).digest("hex")}`;
    return `ssh|${base}|${auth}|host-key:${connectionConfig.hostFingerprint ?? "unverified"}`;
  }

  private scheduleClose(session: ManagedExecutor): void {
    this.clearCloseTimer(session);
    session.closeTimer = setTimeout(() => {
      void this.withLock(async () => {
        if (this.sessions.get(session.key) !== session || session.activeCalls > 0 || this.disposing) {
          return;
        }
        const idleFor = Date.now() - session.lastUsedAt;
        if (idleFor < this.config.sshIdleMs) {
          this.scheduleClose(session);
          return;
        }
        this.sessions.delete(session.key);
        this.clearCloseTimer(session);
        await session.executor.dispose();
      });
    }, this.config.sshIdleMs);
  }

  private clearCloseTimer(session: ManagedExecutor): void {
    if (session.closeTimer) {
      clearTimeout(session.closeTimer);
      session.closeTimer = null;
    }
  }

  private async trimIdleExecutors(limit = MAX_IDLE_EXECUTORS): Promise<void> {
    if (this.sessions.size <= limit) {
      return;
    }
    const idle = [...this.sessions.values()]
      .filter((session) => session.activeCalls === 0)
      .sort((left, right) => left.lastUsedAt - right.lastUsedAt);
    while (this.sessions.size > limit && idle.length > 0) {
      const session = idle.shift()!;
      if (this.sessions.get(session.key) !== session || session.activeCalls > 0) {
        continue;
      }
      this.sessions.delete(session.key);
      this.clearCloseTimer(session);
      await session.executor.dispose();
    }
  }

  private async withLock<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.lock.then(fn, fn);
    this.lock = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }
}
