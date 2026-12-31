import type { ToolsConfig } from "./local-config.js";

export type ToolGroupName = "core" | "nginx" | "operations" | "databases" | "security" | "diagnostics" | "runbooks";
export type ToolMode = "all" | "minimal" | "custom";

export const TOOL_GROUPS: Record<ToolGroupName, readonly string[]> = {
  core: [
    "devops.guide",
    "devops.doctor",
    "devops.install",
    "workspace.get",
    "workspace.select",
    "stand.list",
    "stand.select",
    "stand.init",
    "stand.refresh_inventory",
    "stand.snapshot",
    "domain.registration",
    "incident.check",
    "incident.progress",
    "system.health",
    "report.generate",
    "tools.list",
    "tools.configure",
    "safety.get",
    "safety.configure",
  ],
  nginx: ["nginx.list_sites", "nginx.tail", "nginx.add_domain", "nginx.remove_domain"],
  operations: [
    "alerts.catalog",
    "alerts.inspect",
    "alerts.configure",
    "alerts.install",
    "alerts.secrets",
    "alerts.service",
    "alerts.panel",
    "pm2.list",
    "pm2.logs",
    "pm2.restart",
    "pm2.reload",
    "runtime.inspect",
    "runtime.repair",
    "docker.ps",
    "docker.logs",
    "docker.restart",
    "docker.compose",
    "deploy.update",
    "cron.list",
    "cron.upsert",
    "remote_terminal",
    "ops.cancel",
    "ops.cleanup",
    "ops.exec",
    "ops.status",
    "ops.output",
    "files.upload",
    "files.download",
    "files.sync",
    "files.stat",
    "files.hash",
    "ops.run",
    "ops.apply",
  ],
  databases: [
    "db.check",
    "postgres.list_databases",
    "postgres.list_roles",
    "postgres.query",
    "postgres.table_sample",
    "postgres.create_database",
    "postgres.create_user",
    "postgres.grant",
    "mongo.list_databases",
    "mongo.list_collections",
    "mongo.find",
    "mongo.create_user",
    "redis.ping",
    "redis.get",
    "redis.scan",
    "redis.set",
    "redis.del",
    "redis.create_user",
  ],
  security: ["smtp.check", "security.audit", "security.apply"],
  diagnostics: [
    "diagnostics.profile_list",
    "diagnostics.collect",
    "diagnostics.analyze",
    "diagnostics.package_catalog",
    "diagnostics.package_mirror_search",
    "diagnostics.package_install",
    "pm2.diagnose",
    "load.diagnose",
    "logs.read",
    "logs.collect",
    "security.triage",
    "malware.scan",
    "baseline.capture",
    "baseline.compare",
  ],
  runbooks: [
    "recovery.catalog",
    "recovery.inspect",
    "recovery.execute",
    "runbook.list",
    "runbook.template",
    "runbook.create",
    "runbook.run",
  ],
};

export const TOOL_GROUP_DESCRIPTIONS: Record<ToolGroupName, string> = {
  core: "Workspace, stand operations, incident diagnostics, system snapshot and tool management",
  nginx: "Nginx routing, logs and domain management",
  operations: "PM2, Docker, deploy and cron operations",
  databases: "Redis/Postgres/Mongo checks, read and write operations",
  security: "SMTP diagnostics and security audit/apply operations",
  diagnostics:
    "Deep evidence collection, package/mirror management, PM2/load/log/security/malware triage and baselines",
  runbooks: "Custom runbooks from ./runbooks",
};

export const MINIMAL_GROUPS: ReadonlySet<ToolGroupName> = new Set(["core"]);
export const MANDATORY_TOOLS: ReadonlySet<string> = new Set([
  "devops.guide",
  "devops.doctor",
  "devops.install",
  "tools.list",
  "tools.configure",
  "safety.get",
  "safety.configure",
]);

export const PREINSTALL_TOOLS: ReadonlySet<string> = new Set([
  "devops.guide",
  "devops.doctor",
  "devops.install",
  "tools.list",
  "safety.get",
  "safety.configure",
  "workspace.get",
  "workspace.select",
]);

export interface EffectiveToolConfig {
  mode: ToolMode;
  groups: Record<ToolGroupName, boolean>;
  enabledTools: Set<string>;
  disabledTools: Set<string>;
}

export interface ToolConfigSummary {
  mode: ToolMode;
  totalTools: number;
  enabledTools: number;
  disabledTools: number;
  groups: Array<{
    name: ToolGroupName;
    enabled: boolean;
    description: string;
    total: number;
    enabledCount: number;
    tools: string[];
  }>;
  mandatoryTools: string[];
}

const GROUP_NAMES = Object.keys(TOOL_GROUPS) as ToolGroupName[];
const MODES: ReadonlySet<string> = new Set(["all", "minimal", "custom"]);

function toToolMode(value: string | undefined): ToolMode {
  if (value && MODES.has(value)) {
    return value as ToolMode;
  }
  return "all";
}

function toBoolean(value: unknown): boolean {
  if (typeof value === "boolean") {
    return value;
  }
  return false;
}

function normalizeToolList(raw: unknown, allTools: ReadonlySet<string>): string[] {
  if (!Array.isArray(raw)) {
    return [];
  }

  const result = new Set<string>();
  for (const value of raw) {
    if (typeof value !== "string") {
      continue;
    }
    const tool = value.trim();
    if (!tool || !allTools.has(tool)) {
      continue;
    }
    result.add(tool);
  }

  return [...result];
}

function findGroupByTool(toolName: string): ToolGroupName | null {
  for (const group of GROUP_NAMES) {
    if (TOOL_GROUPS[group].includes(toolName)) {
      return group;
    }
  }
  return null;
}

export function resolveToolConfig(allToolNames: string[], config?: ToolsConfig): EffectiveToolConfig {
  const allTools = new Set(allToolNames);
  const mode = toToolMode(config?.mode);

  const groups: Record<ToolGroupName, boolean> = {
    core: true,
    nginx: true,
    operations: true,
    databases: true,
    security: true,
    diagnostics: true,
    runbooks: true,
  };

  if (mode === "minimal") {
    for (const group of GROUP_NAMES) {
      groups[group] = MINIMAL_GROUPS.has(group);
    }
  } else if (mode === "custom") {
    for (const group of GROUP_NAMES) {
      groups[group] = toBoolean(config?.groups?.[group]);
    }
  }

  const enableOverrides = normalizeToolList(config?.enabledTools, allTools);
  const disableOverrides = normalizeToolList(config?.disabledTools, allTools);

  const enabled = new Set<string>();
  for (const toolName of allTools) {
    const group = findGroupByTool(toolName);
    const baseEnabled = group ? groups[group] : mode !== "custom";
    if (baseEnabled) {
      enabled.add(toolName);
    }
  }

  for (const toolName of enableOverrides) {
    enabled.add(toolName);
  }
  for (const toolName of disableOverrides) {
    enabled.delete(toolName);
  }
  for (const mandatoryTool of MANDATORY_TOOLS) {
    if (allTools.has(mandatoryTool)) {
      enabled.add(mandatoryTool);
    }
  }

  const disabled = new Set<string>();
  for (const toolName of allTools) {
    if (!enabled.has(toolName)) {
      disabled.add(toolName);
    }
  }

  return {
    mode,
    groups,
    enabledTools: enabled,
    disabledTools: disabled,
  };
}

export function isToolEnabled(toolName: string, effective: EffectiveToolConfig): boolean {
  return effective.enabledTools.has(toolName);
}

export function summarizeToolConfig(allToolNames: string[], effective: EffectiveToolConfig): ToolConfigSummary {
  const groups = GROUP_NAMES.map((group) => {
    const tools = TOOL_GROUPS[group].filter((toolName) => allToolNames.includes(toolName));
    const enabledCount = tools.filter((toolName) => effective.enabledTools.has(toolName)).length;
    return {
      name: group,
      enabled: effective.groups[group],
      description: TOOL_GROUP_DESCRIPTIONS[group],
      total: tools.length,
      enabledCount,
      tools,
    };
  });

  return {
    mode: effective.mode,
    totalTools: allToolNames.length,
    enabledTools: effective.enabledTools.size,
    disabledTools: effective.disabledTools.size,
    groups,
    mandatoryTools: [...MANDATORY_TOOLS],
  };
}

export function listKnownGroups(): ToolGroupName[] {
  return [...GROUP_NAMES];
}
