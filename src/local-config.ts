import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { randomUUID } from "node:crypto";

import * as TOML from "@iarna/toml";
import type { ServerReadAuth } from "./server-read-auth.js";

export interface PostgresDbProfileConfig {
  host: string;
  port?: number;
  user: string;
  database?: string;
  auth?: string;
  serverReadAuth?: ServerReadAuth;
}

export interface MongoDbProfileConfig {
  host: string;
  port?: number;
  user?: string;
  database?: string;
  authDb?: string;
  tls?: boolean;
  auth?: string;
}

export interface RedisDbProfileConfig {
  host: string;
  port?: number;
  user?: string;
  db?: number;
  auth?: string;
  serverReadAuth?: ServerReadAuth;
}

export type ToolMode = "all" | "minimal" | "custom";

export interface ToolsConfig {
  mode?: ToolMode;
  groups?: Record<string, boolean>;
  enabledTools?: string[];
  disabledTools?: string[];
}

export interface LocalConfig {
  workspace?: {
    activeRoot?: string;
  };
  runtime?: {
    commandTimeoutMs?: number;
    maxOutputChars?: number;
  };
  permissions?: {
    /**
     * @deprecated Retained for config compatibility. DB writes are authorized
     * by confirm=true plus the process/session safety mode instead.
     */
    dbWrite?: boolean;
  };
  ssh?: {
    passwordEnv?: string;
    password?: string;
    sudoPasswordEnv?: string;
    sudoPassword?: string;
    idleMs?: number;
    activeStand?: string;
  };
  stands?: Record<
    string,
    {
      execution?: "ssh" | "local";
      host?: string;
      user?: string;
      port?: number;
      auth?: string;
      hostFingerprint?: string;
    }
  >;
  databases?: {
    postgres?: Record<
      string,
      // Supports:
      // - single default profile per stand: [databases.postgres.<stand>]
      // - multiple named profiles per stand: [databases.postgres.<stand>.<profile>]
      PostgresDbProfileConfig | Record<string, PostgresDbProfileConfig>
    >;
    mongodb?: Record<string, MongoDbProfileConfig | Record<string, MongoDbProfileConfig>>;
    redis?: Record<string, RedisDbProfileConfig | Record<string, RedisDbProfileConfig>>;
  };
  logging?: {
    dir?: string;
  };
  tools?: ToolsConfig;
}

function isMissingFileError(error: unknown): boolean {
  return error instanceof Error && (error as NodeJS.ErrnoException).code === "ENOENT";
}

async function readOptional(filePath: string): Promise<string | null> {
  try {
    return await fs.readFile(filePath, "utf8");
  } catch (error) {
    if (isMissingFileError(error)) {
      return null;
    }
    throw error;
  }
}

function parseConfig(content: string, filePath: string): LocalConfig {
  try {
    return (TOML.parse(content) as unknown as LocalConfig) ?? {};
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`Failed to parse TOML config at ${filePath}: ${message}`);
  }
}

function homeConfigPaths(): string[] {
  const xdgRoot = process.env.XDG_CONFIG_HOME?.trim()
    ? path.resolve(process.env.XDG_CONFIG_HOME)
    : path.join(os.homedir(), ".config");
  return [path.join(xdgRoot, "devops-mcp", "config.toml"), path.join(os.homedir(), ".devops-mcp", "config.toml")];
}

async function writeConfigAtomic(filePath: string, config: LocalConfig): Promise<void> {
  await fs.mkdir(path.dirname(filePath), { recursive: true });
  let stat: Awaited<ReturnType<typeof fs.stat>> | null;
  try {
    stat = await fs.stat(filePath);
  } catch (error) {
    if (!isMissingFileError(error)) {
      throw error;
    }
    stat = null;
  }

  const tempPath = path.join(
    path.dirname(filePath),
    `.${path.basename(filePath)}.${process.pid}.${randomUUID()}.tmp`,
  );
  try {
    await fs.writeFile(tempPath, TOML.stringify(config as any), { encoding: "utf8", flag: "wx", mode: 0o600 });
    if (stat && process.platform !== "win32") {
      await fs.chown(tempPath, stat.uid, stat.gid);
    }
    await fs.chmod(tempPath, 0o600);
    await fs.rename(tempPath, filePath);
  } catch (error) {
    await fs.rm(tempPath, { force: true }).catch(() => undefined);
    throw error;
  }
}

async function withConfigLock<T>(configPath: string, operation: () => Promise<T>): Promise<T> {
  const lockPath = `${configPath}.lock`;
  const ownerPath = path.join(lockPath, "owner");
  const ownerToken = `${process.pid}:${randomUUID()}`;
  const deadline = Date.now() + 10_000;
  await fs.mkdir(path.dirname(configPath), { recursive: true });

  while (true) {
    try {
      await fs.mkdir(lockPath);
      await fs.writeFile(ownerPath, `${ownerToken}\n`, { encoding: "utf8", mode: 0o600 });
      break;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code !== "EEXIST") {
        await fs.rm(lockPath, { recursive: true, force: true }).catch(() => undefined);
        throw error;
      }
      let stat: Awaited<ReturnType<typeof fs.stat>> | null;
      try {
        stat = await fs.stat(lockPath);
      } catch (statError) {
        if (!isMissingFileError(statError)) {
          throw statError;
        }
        stat = null;
      }
      if (stat && Date.now() - stat.mtimeMs > 30_000) {
        const stalePath = `${lockPath}.stale.${randomUUID()}`;
        try {
          await fs.rename(lockPath, stalePath);
          await fs.rm(stalePath, { recursive: true, force: true });
          continue;
        } catch {
          // Another process recovered or replaced the stale lock.
        }
      }
      if (Date.now() >= deadline) {
        throw new Error(`Timed out waiting for local config lock: ${lockPath}`);
      }
      await new Promise((resolve) => setTimeout(resolve, 20 + Math.floor(Math.random() * 30)));
    }
  }

  try {
    return await operation();
  } finally {
    const owner = await readOptional(ownerPath);
    if (owner?.trim() === ownerToken) {
      await fs.rm(lockPath, { recursive: true, force: true });
    }
  }
}

async function updateConfig(
  configPath: string,
  transform: (current: LocalConfig) => LocalConfig,
  seed: LocalConfig = {},
): Promise<string> {
  return withConfigLock(configPath, async () => {
    const content = await readOptional(configPath);
    const current = content === null ? seed : parseConfig(content, configPath);
    await writeConfigAtomic(configPath, transform(current));
    return configPath;
  });
}

interface WorkspaceConfigTarget {
  path: string;
  seed: LocalConfig;
}

/**
 * Select the file that currently owns workspace configuration. A repo-root or
 * explicitly selected config must be updated in place; otherwise a new local
 * override is seeded from the effective home config so it cannot accidentally
 * hide the stands/runtime/database sections that were active before the write.
 */
async function resolveWorkspaceConfigTarget(rootDir: string): Promise<WorkspaceConfigTarget> {
  const explicitPath = process.env.DEVOPS_CONFIG_PATH;
  if (explicitPath) {
    const filePath = path.resolve(rootDir, explicitPath);
    const content = await readOptional(filePath);
    if (content === null) {
      throw new Error(`DEVOPS_CONFIG_PATH does not exist: ${filePath}`);
    }
    return { path: filePath, seed: parseConfig(content, filePath) };
  }

  const workspacePath = path.join(rootDir, ".devops-mcp", "config.toml");
  const rootPath = path.join(rootDir, "config.toml");
  for (const filePath of [workspacePath, rootPath]) {
    const content = await readOptional(filePath);
    if (content !== null) {
      return { path: filePath, seed: parseConfig(content, filePath) };
    }
  }

  // Keep the override workspace-local, but copy the complete effective config
  // into it. Writing a partial file here would shadow and silently discard the
  // lower-priority home configuration on the next load.
  return { path: workspacePath, seed: await loadLocalConfig(rootDir) };
}

export async function loadLocalConfig(rootDir: string): Promise<LocalConfig> {
  const explicitPath = process.env.DEVOPS_CONFIG_PATH;
  if (explicitPath) {
    const filePath = path.resolve(rootDir, explicitPath);
    const content = await readOptional(filePath);
    if (content === null) {
      throw new Error(`DEVOPS_CONFIG_PATH does not exist: ${filePath}`);
    }
    return parseConfig(content, filePath);
  }
  const candidates = [
    path.join(rootDir, ".devops-mcp", "config.toml"),
    // Convenience: allow repo-root config.toml (common in infra repos)
    path.join(rootDir, "config.toml"),
    ...homeConfigPaths(),
  ];

  for (const filePath of candidates) {
    const content = await readOptional(filePath);
    if (content === null) {
      continue;
    }
    return parseConfig(content, filePath);
  }

  return {};
}

export async function saveActiveStand(rootDir: string, stand: string): Promise<string> {
  const target = await resolveWorkspaceConfigTarget(rootDir);
  return updateConfig(
    target.path,
    (current) => ({
      ...current,
      ssh: { ...(current.ssh ?? {}), activeStand: stand },
    }),
    target.seed,
  );
}

export async function saveActiveWorkspaceRoot(rootDir: string): Promise<string> {
  const explicitPath = process.env.DEVOPS_CONFIG_PATH;
  let configPath: string;
  if (explicitPath) {
    configPath = path.resolve(rootDir, explicitPath);
    if ((await readOptional(configPath)) === null) {
      throw new Error(`DEVOPS_CONFIG_PATH does not exist: ${configPath}`);
    }
  } else {
    const homeCandidates = homeConfigPaths();
    configPath = homeCandidates[1]!;
    for (const candidate of homeCandidates) {
      if ((await readOptional(candidate)) !== null) {
        configPath = candidate;
        break;
      }
    }
  }
  return updateConfig(configPath, (current) => ({
    ...current,
    workspace: { ...(current.workspace ?? {}), activeRoot: rootDir },
  }));
}

export async function saveToolsConfig(rootDir: string, tools: ToolsConfig): Promise<string> {
  const target = await resolveWorkspaceConfigTarget(rootDir);
  return updateConfig(
    target.path,
    (current) => ({
      ...current,
      tools: {
        mode: tools.mode ?? current.tools?.mode,
        groups: tools.groups ?? current.tools?.groups,
        enabledTools: tools.enabledTools ?? current.tools?.enabledTools,
        disabledTools: tools.disabledTools ?? current.tools?.disabledTools,
      },
    }),
    target.seed,
  );
}
