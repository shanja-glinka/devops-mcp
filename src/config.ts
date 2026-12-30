import path from "node:path";
import type { LocalConfig } from "./local-config.js";
import { initialSafetyModeFromEnv } from "./safety-policy.js";

export interface AppConfig {
  rootDir: string;
  agentsFilePath: string;
  logDir: string;
  reportsDir: string;
  runbooksDir: string;
  templatesDir: string;
  safeMode: boolean;
  permissions: {
    /** @deprecated DB writes use confirm plus the session safety policy. */
    dbWrite: boolean;
  };
  commandTimeoutMs: number;
  maxOutputChars: number;
  sshIdleMs: number;
  localConfig: LocalConfig;
}

function parseClampedInt(raw: unknown, fallback: number, min: number, max: number): number {
  const parsed = Number.parseInt(String(raw ?? ""), 10);
  if (!Number.isFinite(parsed)) {
    return fallback;
  }
  const value = Math.trunc(parsed);
  if (value < min) {
    return min;
  }
  if (value > max) {
    return max;
  }
  return value;
}

function isOutsideRoot(rootDir: string, candidate: string): boolean {
  const relative = path.relative(rootDir, candidate);
  return relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative);
}

function resolveLogDir(cwd: string, localConfig: LocalConfig): string {
  const workspaceRoot = path.resolve(cwd);
  const envLogDir = process.env.DEVOPS_LOG_DIR?.trim();
  if (envLogDir) {
    // Environment overrides are operator-controlled and may intentionally point
    // at a central logging directory outside the selected workspace.
    return path.resolve(workspaceRoot, envLogDir);
  }

  const configuredLogDir = localConfig.logging?.dir;
  if (configuredLogDir === undefined || configuredLogDir.trim() === "") {
    return path.join(workspaceRoot, ".devops-logs");
  }
  if (
    configuredLogDir.includes("\0") ||
    path.isAbsolute(configuredLogDir) ||
    path.posix.isAbsolute(configuredLogDir) ||
    path.win32.isAbsolute(configuredLogDir)
  ) {
    throw new Error("logging.dir in project config must be a relative path inside the workspace");
  }
  if (configuredLogDir.split(/[\\/]+/u).includes("..")) {
    throw new Error("logging.dir in project config must not contain '..' path segments");
  }

  const resolved = path.resolve(workspaceRoot, configuredLogDir);
  if (isOutsideRoot(workspaceRoot, resolved)) {
    throw new Error("logging.dir in project config must resolve inside the workspace");
  }
  return resolved;
}

export function loadConfig(cwd = process.cwd(), localConfig: LocalConfig = {}): AppConfig {
  const safeMode = initialSafetyModeFromEnv(process.env.DEVOPS_SAFE_MODE) === "read-only";
  const logDir = resolveLogDir(cwd, localConfig);
  const commandTimeoutMs = parseClampedInt(
    process.env.DEVOPS_COMMAND_TIMEOUT_MS ?? localConfig.runtime?.commandTimeoutMs,
    20_000,
    1_000,
    300_000,
  );
  const maxOutputChars = parseClampedInt(
    process.env.DEVOPS_MAX_OUTPUT_CHARS ?? localConfig.runtime?.maxOutputChars,
    12_000,
    1_000,
    200_000,
  );

  return {
    rootDir: cwd,
    agentsFilePath: path.resolve(cwd, "AGENTS.md"),
    logDir,
    reportsDir: path.resolve(cwd, "reports"),
    runbooksDir: path.resolve(cwd, "runbooks"),
    templatesDir: path.resolve(cwd, "templates"),
    safeMode,
    permissions: {
      // Kept in the public config shape for older integrations. Authorization
      // is enforced by confirm=true plus the mutable session safety policy.
      dbWrite: true,
    },
    commandTimeoutMs,
    maxOutputChars,
    sshIdleMs: Math.max(5_000, Number(localConfig.ssh?.idleMs ?? 60_000)),
    localConfig,
  };
}
