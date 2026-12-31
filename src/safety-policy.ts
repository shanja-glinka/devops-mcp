export type SafetyMode = "standard" | "read-only";

const READ_ONLY_ENV_VALUES = new Set(["1", "true", "yes", "on"]);
const STANDARD_ENV_VALUES = new Set(["0", "false", "no", "off"]);

/**
 * DEVOPS_SAFE_MODE is a startup compatibility switch only. An unset value now
 * starts the MCP session in standard mode; an explicit/unknown non-empty value
 * remains fail-closed for compatibility with the former boolean safe mode.
 */
export function initialSafetyModeFromEnv(raw: string | undefined): SafetyMode {
  const normalized = raw?.trim().toLowerCase() ?? "";
  if (!normalized) {
    return "standard";
  }
  if (STANDARD_ENV_VALUES.has(normalized)) {
    return "standard";
  }
  if (READ_ONLY_ENV_VALUES.has(normalized)) {
    return "read-only";
  }
  return "read-only";
}

export class SessionSafetyPolicy {
  public readonly initialMode: SafetyMode;
  private currentMode: SafetyMode;

  public constructor(initialMode: SafetyMode) {
    this.initialMode = initialMode;
    this.currentMode = initialMode;
  }

  public get mode(): SafetyMode {
    return this.currentMode;
  }

  public get readOnly(): boolean {
    return this.currentMode === "read-only";
  }

  public configure(
    mode: SafetyMode,
    confirm: unknown,
  ): { previous: SafetyMode; mode: SafetyMode; changed: boolean } {
    const previous = this.currentMode;
    if (mode === "standard" && previous !== "standard" && confirm !== true) {
      throw new Error("Switching the MCP session to standard safety mode requires confirm=true.");
    }
    this.currentMode = mode;
    return { previous, mode, changed: previous !== mode };
  }
}

/** Tools whose successful invocation can mutate a remote/local target host. */
export const REMOTE_MUTATING_TOOLS: ReadonlySet<string> = new Set([
  "alerts.install",
  "alerts.configure",
  "alerts.secrets",
  "alerts.service",
  "alerts.panel",
  "nginx.add_domain",
  "nginx.remove_domain",
  "pm2.restart",
  "pm2.reload",
  "docker.restart",
  "deploy.update",
  "cron.upsert",
  "postgres.create_database",
  "postgres.create_user",
  "postgres.grant",
  "mongo.create_user",
  "redis.set",
  "redis.del",
  "redis.create_user",
  "diagnostics.package_install",
  // Some scanners update signatures/cache or create host-side scan state even
  // when quarantine is not requested, so keep them out of read-only sessions.
  "malware.scan",
  "remote_terminal",
  "ops.cancel",
  "ops.cleanup",
  "ops.exec",
  "files.upload",
  "files.download",
  "files.sync",
  "ops.apply",
  "security.apply",
  // Runbook metadata is advisory, so every remote runbook execution is treated
  // as mutating even when it declares itself read-only.
  "runbook.run",
  "recovery.execute",
  "runtime.repair",
]);

const MUTATING_COMPOSE_ACTIONS = new Set(["up", "down", "pull", "restart"]);

export function isRemoteMutationRequest(tool: string, args: Readonly<Record<string, unknown>> = {}): boolean {
  if (REMOTE_MUTATING_TOOLS.has(tool)) {
    return true;
  }
  if (tool === "docker.compose") {
    const action = typeof args.action === "string" ? args.action.trim().toLowerCase() : "";
    return MUTATING_COMPOSE_ACTIONS.has(action);
  }
  if (tool === "diagnostics.collect") {
    const profile = typeof args.profile === "string" ? args.profile.trim().toLowerCase() : "";
    return profile === "malware";
  }
  return false;
}

export function safetyBlockReason(
  mode: SafetyMode,
  tool: string,
  args: Readonly<Record<string, unknown>> = {},
): string | null {
  if (mode === "read-only" && tool === "logs.read")
    return "Arbitrary log access is disabled in read-only mode. Use the approved diagnostics.";
  if (mode !== "read-only" || !isRemoteMutationRequest(tool, args)) {
    return null;
  }
  return (
    `Tool "${tool}" is blocked by this MCP session's read-only safety mode. ` +
    "Diagnostics and local configuration remain available. To allow confirmed changes without restarting MCP, " +
    'call safety.configure with mode="standard" and confirm=true.'
  );
}

/** On-call sessions cannot bypass approved procedures with general mutation tools. */
export function oncallBlockReason(
  tool: string,
  args: Readonly<Record<string, unknown>> = {},
  oncall = process.env.DEVOPS_ONCALL === "true",
): string | null {
  if (!oncall || tool === "recovery.execute") return null;
  if (tool === "runtime.repair" && process.env.DEVOPS_ONCALL_REMEDIATION === "autonomous") return null;
  if (
    isRemoteMutationRequest(tool, args) ||
    [
      "logs.read",
      "runbook.create",
      "tools.configure",
      "workspace.select",
      "stand.init",
      "stand.select",
      "devops.install",
      "safety.configure",
    ].includes(tool)
  ) {
    return "On-call changes require an operator-approved recovery.execute procedure and the live trusted controls guard.";
  }
  return null;
}
