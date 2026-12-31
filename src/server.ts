#!/usr/bin/env node

import { preparePrivateFile } from "../scripts/project-files.mjs";
import { createServer, type Socket } from "node:net";
import { logReadTool } from "./log-reader.js";
import { terminalTool, instructions } from "./terminal.js";
import fs from "node:fs/promises";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { toolResponse, failureDetails } from "./tool-response.js";

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";

import { AgentsFileManager, validateStandId } from "./agents-file.js";
import { ensureClaudeBridge } from "./claude-bridge.js";
import { CATASTROPHIC_DENYLIST_DESCRIPTIONS } from "./command-policy.js";
import { loadConfig } from "./config.js";
import { incidentProgress } from "./incident-progress.js";
import {
  ALERT_TOOL_DEFINITIONS,
  ALERT_READ_OPERATIONS,
  ALERT_WRITE_OPERATIONS,
} from "./alert-operations.js";
import { DevopsService, type ToolResult } from "./devops-service.js";
import { loadEnvFile, type EnvFileLoadResult } from "./env-file.js";
import {
  loadLocalConfig,
  saveActiveStand,
  saveActiveWorkspaceRoot,
  saveToolsConfig,
} from "./local-config.js";
import { ToolLogger } from "./logger.js";
import {
  COMMAND_PROPERTIES,
  OPERATION_TOOL_DEFINITIONS,
} from "./operation-tools.js";
import {
  REMOTE_MUTATING_TOOLS,
  SessionSafetyPolicy,
  safetyBlockReason,
  oncallBlockReason,
  type SafetyMode,
} from "./safety-policy.js";
import { SshSessionManager } from "./ssh-manager.js";
import {
  PREINSTALL_TOOLS,
  listKnownGroups,
  resolveToolConfig,
  summarizeToolConfig,
  isToolEnabled,
} from "./tool-registry.js";
import type { ToolLogRecord } from "./types.js";
import {
  nowIso,
  parseKeyValueLines,
  redactToolArguments,
  redactDiagnosticText,
} from "./utils.js";
import { discoverWorkspaceRoot } from "./workspace-root.js";

type RuntimeContext = {
  workspaceRoot: string;
  envFile: EnvFileLoadResult;
  config: ReturnType<typeof loadConfig>;
  agentsFile: AgentsFileManager;
  sshManager: SshSessionManager;
  service: DevopsService;
  logger: ToolLogger;
};

const nodeMajor = Number.parseInt(
  process.versions.node.split(".")[0] ?? "0",
  10,
);
if (!Number.isInteger(nodeMajor) || nodeMajor < 22) {
  process.stderr.write(
    `devops-mcp requires Node.js 22 or newer; found ${process.version}.\n`,
  );
  process.exit(1);
}

const packageMetadata = JSON.parse(
  await fs.readFile(new URL("../package.json", import.meta.url), "utf8"),
) as {
  version?: unknown;
};
const DEVOPS_MCP_VERSION =
  typeof packageMetadata.version === "string"
    ? packageMetadata.version
    : "0.0.0-unknown";

if (process.argv.includes("--version") || process.argv.includes("-v")) {
  process.stdout.write(`${DEVOPS_MCP_VERSION}\n`);
  process.exit(0);
}
if (process.argv.includes("--help") || process.argv.includes("-h")) {
  process.stdout.write(
    "devops-mcp [--version]\n\nRuns the DevOps MCP stdio server in the current project workspace.\n",
  );
  process.exit(0);
}

const DEVOPS_BOOTSTRAP_BLOCK = "devops-bootstrap";
const DEVOPS_GUIDE_BLOCK = "devops-guide";

async function pathIsDirectory(candidate: string): Promise<boolean> {
  try {
    const stat = await fs.stat(candidate);
    return stat.isDirectory();
  } catch {
    return false;
  }
}

type StartupWorkspaceResolution = {
  root: string;
  source: "cwd-discovery" | "saved-active-root" | "cwd-fallback";
};

async function resolveInitialWorkspaceRoot(
  startDir: string,
): Promise<StartupWorkspaceResolution> {
  const discovery = await discoverWorkspaceRoot(startDir);
  if (discovery.reason !== "fallback") {
    return { root: discovery.root, source: "cwd-discovery" };
  }

  // `workspace.select` persists the preferred root in the user config,
  // but startup previously ignored it and fell back to process.cwd().
  const bootstrapConfig = await loadLocalConfig(discovery.root);
  const savedRoot = bootstrapConfig.workspace?.activeRoot?.trim() ?? "";
  if (savedRoot && (await pathIsDirectory(savedRoot))) {
    return { root: path.resolve(savedRoot), source: "saved-active-root" };
  }

  return { root: discovery.root, source: "cwd-fallback" };
}

/**
 * Startup directory: an explicit DEVOPS_WORKSPACE_ROOT wins, then the project root
 * Claude Code exports to MCP servers (CLAUDE_PROJECT_DIR), then the process cwd
 * (what Codex and most stdio clients provide).
 */
function resolveStartupDir(): string {
  for (const candidate of [
    process.env.DEVOPS_WORKSPACE_ROOT,
    process.env.CLAUDE_PROJECT_DIR,
  ]) {
    const value = candidate?.trim();
    if (value) {
      return path.resolve(value);
    }
  }
  return process.cwd();
}

const startupWorkspace = await resolveInitialWorkspaceRoot(resolveStartupDir());
async function buildRuntime(workspaceRoot: string): Promise<RuntimeContext> {
  const envFile = await loadEnvFile(workspaceRoot);
  try {
    const localConfig = await loadLocalConfig(workspaceRoot);
    const config = loadConfig(workspaceRoot, localConfig);
    const agentsFile = new AgentsFileManager(config.agentsFilePath);
    if (path.parse(workspaceRoot).root === workspaceRoot)
      throw Error("Choose a project workspace, not a filesystem root.");
    const sshManager = new SshSessionManager(config);
    const service = new DevopsService(config, agentsFile, sshManager);
    const logger = new ToolLogger(config.logDir);
    try {
      if ((await agentsFile.readBootstrapState()).installed) {
        const guide =
          await agentsFile.readBlockWithLocalOverride(DEVOPS_GUIDE_BLOCK);
        if (!guide.block?.includes(`server_version=${DEVOPS_MCP_VERSION}`)) {
          await preparePrivateFile(workspaceRoot);
          await agentsFile.updateBlockPreferLocal(
            DEVOPS_GUIDE_BLOCK,
            renderDevopsGuideBlock(workspaceRoot),
          );
        }
      }
    } catch (error) {
      // Keep discovery/doctor reachable when the managed document is damaged.
      await logger
        .log({
          timestamp: nowIso(),
          tool: "bootstrap.refresh",
          params: {},
          ok: false,
          changed: false,
          durationMs: 0,
          error: redactDiagnosticText(
            error instanceof Error ? error.message : String(error),
          ),
          serverVersion: DEVOPS_MCP_VERSION,
          workspace: workspaceRoot,
          phase: "bootstrap",
        })
        .catch(() => undefined);
    }
    return {
      workspaceRoot,
      envFile,
      config,
      agentsFile,
      sshManager,
      service,
      logger,
    };
  } catch (error) {
    envFile.rollback();
    throw error;
  }
}

const toolDefinitions = [
  terminalTool,
  logReadTool,
  ...OPERATION_TOOL_DEFINITIONS,
  ...ALERT_TOOL_DEFINITIONS,
  {
    name: "devops.guide",
    description:
      "Optional reference for setup and tool routing. Skip it when a target and task are known.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "devops.doctor",
    description:
      "Run a read-only self-check for bootstrap, connection, secret availability, sudo mode, runbooks, inventory freshness, and tool config. Use this before bypassing MCP.",
    inputSchema: {
      type: "object",
      properties: { stand: { type: "string" } },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "devops.install",
    description:
      "Bootstrap this workspace for devops-mcp: protect local state with Git ignores, write instructions to AGENTS.local.md and optionally add a shared Claude bridge. No software is installed on SSH targets. Required before other operational tools become available.",
    inputSchema: {
      type: "object",
      properties: {
        private_only: {
          type: "boolean",
          description: "Leave shared Claude instructions untouched.",
        },
        force: {
          type: "boolean",
          description:
            "Rewrite bootstrap and guide blocks even if already installed.",
        },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "workspace.get",
    description:
      "Show current workspace root devops-mcp is operating on (auto-discovered on startup).",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "workspace.select",
    description:
      "Legacy: manually switch workspace root (where AGENTS.md/runbooks/templates live). Writes to ~/.devops-mcp/config.toml. Prefer running devops-mcp from the target repo directory instead.",
    inputSchema: {
      type: "object",
      properties: { root: { type: "string" } },
      required: ["root"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "safety.get",
    description:
      "Show this MCP process/session safety mode. The mode is independent per MCP process and survives workspace.select without a restart.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "safety.configure",
    description:
      "Change this MCP process/session safety mode immediately. read-only blocks target-host mutations; switching to standard requires confirm=true.",
    inputSchema: {
      type: "object",
      properties: {
        mode: { type: "string", enum: ["standard", "read-only"] },
        confirm: {
          type: "boolean",
          description: "Required when switching from read-only to standard.",
        },
      },
      required: ["mode"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "tools.list",
    description:
      "Show effective tool activation config (mode/groups/overrides) and enabled tool set.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "tools.configure",
    description:
      "Configure tool activation for this workspace in .devops-mcp/config.toml. Supports mode, group toggles and per-tool overrides.",
    inputSchema: {
      type: "object",
      properties: {
        mode: { type: "string", enum: ["all", "minimal", "custom"] },
        enable_groups: { type: "array", items: { type: "string" } },
        disable_groups: { type: "array", items: { type: "string" } },
        enable_tools: { type: "array", items: { type: "string" } },
        disable_tools: { type: "array", items: { type: "string" } },
        clear_overrides: { type: "boolean" },
        reset: { type: "boolean" },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "stand.list",
    description:
      "List known stands (from local .devops-mcp/config.toml and AGENTS.md connection block).",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "stand.select",
    description:
      "Select active stand for this repo by updating local .devops-mcp/config.toml (gitignored).",
    inputSchema: {
      type: "object",
      properties: {
        stand: { type: "string" },
      },
      required: ["stand"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "stand.init",
    description:
      "Create or field-update one connection profile without deleting other named stands. Supports execution=ssh|local.",
    inputSchema: {
      type: "object",
      properties: {
        name: {
          type: "string",
          description: "Optional stand name (writes SSH_*__<name> keys)",
        },
        execution: {
          type: "string",
          enum: ["ssh", "local"],
          description: "Execution mode, default ssh",
        },
        host: {
          type: "string",
          description: "SSH host (optional for local mode)",
        },
        user: {
          type: "string",
          description: "SSH username (optional for local mode)",
        },
        port: { type: "number", description: "SSH port, default 22" },
        auth: {
          type: "string",
          description:
            "Auth reference: env:<NAME>, key:<PATH>, or agent. Never pass a raw secret.",
        },
        host_fingerprint: {
          type: "string",
          description:
            "Optional pinned OpenSSH SHA256:<base64> server host-key fingerprint.",
        },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "stand.refresh_inventory",
    description:
      "Discover stack inventory and update a durable per-stand section in shared AGENTS.md. Pass all=true to refresh every configured stand instead of only the selected one.",
    inputSchema: {
      type: "object",
      properties: {
        stand: {
          type: "string",
          description: "One configured stand to refresh.",
        },
        all: {
          type: "boolean",
          description:
            "Refresh every named stand from AGENTS and local config.",
        },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "stand.snapshot",
    description:
      "Use this instead of ad-hoc SSH for first-line read-only operational state: resources, nginx, PM2, Docker and DB health.",
    inputSchema: {
      type: "object",
      properties: { stand: { type: "string" } },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "domain.registration",
    description:
      "Read a fresh WHOIS paid-till via the explicit stand for its operator-configured .ru/.xn--p1ai domain. No arbitrary domains, commands or referrals. This does not verify the monitoring node or website.",
    inputSchema: {
      type: "object",
      properties: { stand: { type: "string", minLength: 1 } },
      required: ["stand"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: true,
    },
  },
  {
    name: "incident.check",
    description:
      "Use this instead of manual grep/curl/SSH for incident triage; returns probable cause, evidence and suggested next MCP tools.",
    inputSchema: {
      type: "object",
      properties: {
        target: { type: "string", description: "Domain, URL, or process hint" },
        stand: { type: "string" },
      },
      required: ["target"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "nginx.list_sites",
    description:
      "Use this instead of SSH grep for nginx routing inventory; lists vhosts and upstream/server_name mappings.",
    inputSchema: {
      type: "object",
      properties: { stand: { type: "string" } },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "nginx.tail",
    description: "Tail nginx error/access logs.",
    inputSchema: {
      type: "object",
      properties: {
        kind: { type: "string", enum: ["error", "access"] },
        lines: { type: "number" },
        site: { type: "string", description: "Optional site log prefix" },
        stand: { type: "string" },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "nginx.add_domain",
    description:
      "Add nginx vhost for domain, run nginx -t + reload, and rollback on failure. Requires confirm=true.",
    inputSchema: {
      type: "object",
      properties: {
        domain: { type: "string" },
        upstream_port: { type: "number" },
        project_hint: { type: "string" },
        enable_ssl: { type: "boolean" },
        confirm: { type: "boolean" },
        stand: { type: "string" },
      },
      required: ["domain", "upstream_port", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "nginx.remove_domain",
    description:
      "Remove nginx vhost with config test + reload + rollback. Requires confirm=true.",
    inputSchema: {
      type: "object",
      properties: {
        domain: { type: "string" },
        confirm: { type: "boolean" },
        stand: { type: "string" },
      },
      required: ["domain", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "pm2.list",
    description:
      "Use this instead of SSH pm2 commands to list PM2 process state.",
    inputSchema: {
      type: "object",
      properties: { stand: { type: "string" } },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "pm2.logs",
    description: "Read PM2 logs for a process.",
    inputSchema: {
      type: "object",
      properties: {
        process: { type: "string" },
        lines: { type: "number" },
        stand: { type: "string" },
      },
      required: ["process"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "pm2.restart",
    description: "Restart PM2 process. Requires confirm=true.",
    inputSchema: {
      type: "object",
      properties: {
        process: { type: "string" },
        confirm: { type: "boolean" },
        stand: { type: "string" },
      },
      required: ["process", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "pm2.reload",
    description: "Reload PM2 process. Requires confirm=true.",
    inputSchema: {
      type: "object",
      properties: {
        process: { type: "string" },
        confirm: { type: "boolean" },
        stand: { type: "string" },
      },
      required: ["process", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "docker.ps",
    description:
      "Use this instead of SSH docker ps to list containers and status.",
    inputSchema: {
      type: "object",
      properties: { stand: { type: "string" } },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "docker.logs",
    description: "Read docker logs for container/service.",
    inputSchema: {
      type: "object",
      properties: {
        container_or_service: { type: "string" },
        lines: { type: "number" },
        stand: { type: "string" },
      },
      required: ["container_or_service"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "docker.restart",
    description:
      "Restart docker container and return health status. Requires confirm=true.",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string" },
        confirm: { type: "boolean" },
        stand: { type: "string" },
      },
      required: ["name", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "docker.compose",
    description:
      "Run docker compose action (ps/logs/up/down/pull/restart) in a project directory. Mutating actions require confirm=true.",
    inputSchema: {
      type: "object",
      properties: {
        action: {
          type: "string",
          enum: ["ps", "logs", "up", "down", "pull", "restart"],
        },
        project_dir: {
          type: "string",
          description: "Path to compose project directory, default .",
        },
        file: {
          type: "string",
          description:
            "Optional compose file path (relative to project_dir or absolute)",
        },
        service: { type: "string", description: "Optional service name" },
        lines: {
          type: "number",
          description: "For logs: 1..2000, default 200",
        },
        confirm: { type: "boolean" },
        stand: { type: "string" },
      },
      required: ["action"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "deploy.update",
    description:
      "Run a basic deploy update flow (git pull/install/build/pm2 reload). Requires confirm=true.",
    inputSchema: {
      type: "object",
      properties: {
        project_hint: { type: "string" },
        confirm: { type: "boolean" },
        stand: { type: "string" },
      },
      required: ["confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "cron.list",
    description: "List user/system cron jobs.",
    inputSchema: {
      type: "object",
      properties: {
        scope: { type: "string", enum: ["user", "system", "both"] },
        user: { type: "string" },
        stand: { type: "string" },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "cron.upsert",
    description:
      "Idempotently create/update cron entry by # mcp:id marker. Requires confirm=true.",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string" },
        schedule: { type: "string" },
        command: { type: "string" },
        user: { type: "string" },
        confirm: { type: "boolean" },
        stand: { type: "string" },
      },
      required: ["id", "schedule", "command", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: true,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "db.check",
    description: "Best-effort Redis/Postgres/Mongo health check.",
    inputSchema: {
      type: "object",
      properties: {
        kind: { type: "string", enum: ["redis", "postgres", "mongo"] },
        target: { type: "string", description: "Optional host[:port]" },
        stand: { type: "string" },
      },
      required: ["kind"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "postgres.list_databases",
    description:
      "List Postgres databases using configured profile (read-only).",
    inputSchema: {
      type: "object",
      properties: { stand: { type: "string" }, db_profile: { type: "string" } },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "postgres.list_roles",
    description: "List Postgres roles/users (read-only).",
    inputSchema: {
      type: "object",
      properties: { stand: { type: "string" }, db_profile: { type: "string" } },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "postgres.query",
    description:
      "Run a read-only SQL query (SELECT-only) and return rows as JSON (limited).",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string" },
        database: {
          type: "string",
          description: "Optional connect database override",
        },
        max_rows: {
          type: "number",
          description: "Max rows to return (1..200), default 50",
        },
        db_profile: { type: "string" },
        stand: { type: "string" },
      },
      required: ["query"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "postgres.table_sample",
    description: "Fetch a small sample from a table (safe identifiers only).",
    inputSchema: {
      type: "object",
      properties: {
        database: {
          type: "string",
          description: "Optional connect database override",
        },
        schema: { type: "string", description: "Default public" },
        table: { type: "string" },
        limit: { type: "number", description: "1..200, default 25" },
        db_profile: { type: "string" },
        stand: { type: "string" },
      },
      required: ["table"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "postgres.create_database",
    description:
      "Create a database (write). Requires confirm=true and session safety mode=standard.",
    inputSchema: {
      type: "object",
      properties: {
        database: { type: "string" },
        owner: { type: "string" },
        db_profile: { type: "string" },
        confirm: { type: "boolean" },
        stand: { type: "string" },
      },
      required: ["database", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "postgres.create_user",
    description:
      "Create or update a Postgres role with LOGIN and password. Requires confirm=true and session safety mode=standard.",
    inputSchema: {
      type: "object",
      properties: {
        username: { type: "string" },
        password_auth: {
          type: "string",
          description:
            "env:VAR is recommended (or password:... in AGENTS.local.md)",
        },
        db_profile: { type: "string" },
        confirm: { type: "boolean" },
        stand: { type: "string" },
      },
      required: ["username", "password_auth", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: true,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "postgres.grant",
    description:
      "Grant a safe preset (readonly/readwrite) on database+schema. Requires confirm=true and session safety mode=standard.",
    inputSchema: {
      type: "object",
      properties: {
        database: { type: "string" },
        schema: { type: "string", description: "Default public" },
        role: { type: "string" },
        preset: { type: "string", enum: ["readonly", "readwrite"] },
        db_profile: { type: "string" },
        confirm: { type: "boolean" },
        stand: { type: "string" },
      },
      required: ["database", "role", "preset", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "mongo.list_databases",
    description: "List MongoDB databases (read-only).",
    inputSchema: {
      type: "object",
      properties: { stand: { type: "string" }, db_profile: { type: "string" } },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "mongo.list_collections",
    description: "List collections in a MongoDB database (read-only).",
    inputSchema: {
      type: "object",
      properties: {
        database: { type: "string" },
        db_profile: { type: "string" },
        stand: { type: "string" },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "mongo.find",
    description: "Run a MongoDB find() and return docs as JSON (read-only).",
    inputSchema: {
      type: "object",
      properties: {
        database: { type: "string" },
        collection: { type: "string" },
        filter_json: {
          type: "string",
          description: "JSON object string, default {}",
        },
        limit: { type: "number", description: "1..200, default 25" },
        db_profile: { type: "string" },
        stand: { type: "string" },
      },
      required: ["collection"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "mongo.create_user",
    description:
      "Create or update a MongoDB user with readonly/readwrite roles. Requires confirm=true and session safety mode=standard.",
    inputSchema: {
      type: "object",
      properties: {
        database: { type: "string" },
        username: { type: "string" },
        password_auth: { type: "string" },
        preset: { type: "string", enum: ["readonly", "readwrite"] },
        db_profile: { type: "string" },
        confirm: { type: "boolean" },
        stand: { type: "string" },
      },
      required: ["database", "username", "password_auth", "preset", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: true,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "redis.ping",
    description: "Ping Redis (read-only).",
    inputSchema: {
      type: "object",
      properties: {
        stand: { type: "string" },
        db_profile: { type: "string" },
        db: { type: "integer", minimum: 0 },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "redis.get",
    description: "Get Redis key value (read-only).",
    inputSchema: {
      type: "object",
      properties: {
        key: { type: "string" },
        db_profile: { type: "string" },
        db: { type: "integer", minimum: 0 },
        stand: { type: "string" },
      },
      required: ["key"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "redis.scan",
    description: "Scan Redis keys (read-only, safe alternative to KEYS).",
    inputSchema: {
      type: "object",
      properties: {
        cursor: { type: "string", description: "Default 0" },
        pattern: { type: "string", description: "Default *" },
        count: { type: "number", description: "1..1000, default 50" },
        db_profile: { type: "string" },
        db: { type: "integer", minimum: 0 },
        stand: { type: "string" },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "redis.set",
    description:
      "Set Redis key (write). Requires confirm=true and session safety mode=standard.",
    inputSchema: {
      type: "object",
      properties: {
        key: { type: "string" },
        value: { type: "string" },
        ttl_seconds: { type: "number", description: "Optional TTL seconds" },
        db_profile: { type: "string" },
        db: { type: "integer", minimum: 0 },
        confirm: { type: "boolean" },
        stand: { type: "string" },
      },
      required: ["key", "value", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "redis.del",
    description:
      "Delete Redis key (write). Requires confirm=true and session safety mode=standard.",
    inputSchema: {
      type: "object",
      properties: {
        key: { type: "string" },
        db_profile: { type: "string" },
        db: { type: "integer", minimum: 0 },
        confirm: { type: "boolean" },
        stand: { type: "string" },
      },
      required: ["key", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "redis.create_user",
    description:
      "Create/update Redis ACL user with preset (readonly/readwrite). Requires confirm=true and session safety mode=standard.",
    inputSchema: {
      type: "object",
      properties: {
        username: { type: "string" },
        password_auth: { type: "string" },
        preset: { type: "string", enum: ["readonly", "readwrite"] },
        key_pattern: { type: "string", description: "Default ~*" },
        db_profile: { type: "string" },
        confirm: { type: "boolean" },
        stand: { type: "string" },
      },
      required: ["username", "password_auth", "preset", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: true,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "smtp.check",
    description: "Best-effort SMTP check (mail container, ports, handshake).",
    inputSchema: {
      type: "object",
      properties: { stand: { type: "string" } },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "system.health",
    description: "Collect quick system health metrics.",
    inputSchema: {
      type: "object",
      properties: { stand: { type: "string" } },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "diagnostics.profile_list",
    description:
      "List deep diagnostic profiles, their collectors, expected evidence, and recommended package dependencies.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "diagnostics.collect",
    description:
      "Collect a structured evidence bundle for deep incident analysis. Profiles include full, pm2-crash-loop, high-load, logs, disk-growth, network-availability, security-suspicion, malware.",
    inputSchema: {
      type: "object",
      properties: {
        profile: {
          type: "string",
          enum: [
            "full",
            "pm2-crash-loop",
            "high-load",
            "logs",
            "disk-growth",
            "network-availability",
            "security-suspicion",
            "malware",
          ],
        },
        target: {
          type: "string",
          description: "Optional service/domain/process/path hint.",
        },
        since: {
          type: "string",
          description: "Journal/log window, default 2h.",
        },
        duration_seconds: {
          type: "number",
          description: "Sampling duration for load profiles, 5..300.",
        },
        lines: {
          type: "number",
          description: "Log line limit per source, 50..5000.",
        },
        save: {
          type: "boolean",
          description:
            "Save local report bundle under reports/diagnostics, default true.",
        },
        stand: { type: "string" },
      },
      required: ["profile"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "diagnostics.analyze",
    description:
      "Analyze a saved diagnostics JSON bundle and return findings, probable causes, confidence, and next tools.",
    inputSchema: {
      type: "object",
      properties: {
        report_path: {
          type: "string",
          description:
            "Path returned by diagnostics.collect/pm2.diagnose/load.diagnose/etc.",
        },
      },
      required: ["report_path"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "diagnostics.package_catalog",
    description:
      "List supported diagnostic/security packages, installation routes, executable checks, and mirror families.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "diagnostics.package_mirror_search",
    description:
      "Detect target OS/package manager and probe configured + known package/source mirrors for a diagnostic package before installation.",
    inputSchema: {
      type: "object",
      properties: {
        package: {
          type: "string",
          description:
            "Package id from diagnostics.package_catalog; optional for OS mirror search only.",
        },
        region: {
          type: "string",
          description:
            "Mirror region hint: auto|global|ru|eu|us. Default auto.",
        },
        custom_mirrors: {
          type: "array",
          items: { type: "string" },
          description: "Extra mirror/base URLs to probe first.",
        },
        stand: { type: "string" },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: true,
    },
  },
  {
    name: "diagnostics.package_install",
    description:
      "Install a supported diagnostic/security package using package-manager mirrors or git/source mirrors. Requires confirm=true.",
    inputSchema: {
      type: "object",
      properties: {
        package: { type: "string" },
        mirror_url: {
          type: "string",
          description:
            "Mirror/base URL selected from diagnostics.package_mirror_search or custom trusted mirror.",
        },
        install_root: {
          type: "string",
          description: "For git/source tools, default /opt/devops-mcp-tools.",
        },
        git_ref: {
          type: "string",
          description:
            "Required full 40-character commit SHA for git installs.",
        },
        expected_sha256: {
          type: "string",
          description: "Required archive SHA-256 for source installs.",
        },
        confirm: { type: "boolean" },
        stand: { type: "string" },
      },
      required: ["package", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: true,
      openWorldHint: true,
    },
  },
  {
    name: "pm2.diagnose",
    description:
      "Deep PM2 crash-loop diagnosis: process metadata, restart counters, env redaction, logs, ports, OOM and journal evidence.",
    inputSchema: {
      type: "object",
      properties: {
        process: {
          type: "string",
          description: "Optional PM2 process name/id; default all.",
        },
        since: {
          type: "string",
          description: "Journal/log window, default 2h.",
        },
        lines: { type: "number", description: "PM2 log lines, 50..5000." },
        save: {
          type: "boolean",
          description: "Save report bundle, default true.",
        },
        stand: { type: "string" },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "load.diagnose",
    description:
      "Deep host load diagnosis with timed CPU/memory/IO/network/docker sampling and probable bottleneck classification.",
    inputSchema: {
      type: "object",
      properties: {
        duration_seconds: {
          type: "number",
          description: "Sampling duration, 5..300, default 60.",
        },
        save: {
          type: "boolean",
          description: "Save report bundle, default true.",
        },
        stand: { type: "string" },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "logs.collect",
    description:
      "Collect correlated logs from systemd/journal, nginx, PM2, docker, auth, kernel, package manager and cron sources.",
    inputSchema: {
      type: "object",
      properties: {
        scope: {
          type: "string",
          enum: [
            "all",
            "system",
            "nginx",
            "pm2",
            "docker",
            "auth",
            "kernel",
            "cron",
            "packages",
          ],
        },
        target: {
          type: "string",
          description: "Optional process/container/domain hint.",
        },
        since: {
          type: "string",
          description: "Journal/log window, default 2h.",
        },
        lines: {
          type: "number",
          description: "Tail lines per source, 50..5000.",
        },
        save: {
          type: "boolean",
          description: "Save report bundle, default true.",
        },
        stand: { type: "string" },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "security.triage",
    description:
      "Deep read-only security triage: auth, users, SSH keys, sudoers, cron/systemd persistence, listeners, SUID/world-writable/recent suspicious files.",
    inputSchema: {
      type: "object",
      properties: {
        level: { type: "string", enum: ["basic", "deep"] },
        sudo: {
          type: "boolean",
          description: "Use sudo fallback for privileged read-only checks.",
        },
        save: {
          type: "boolean",
          description: "Save report bundle, default true.",
        },
        stand: { type: "string" },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "malware.scan",
    description:
      "Run malware/rootkit/IOC scanners without requesting quarantine. Engines may still update cache or scan state, so the tool is blocked in session read-only mode. Missing engines return exact package_install next steps.",
    inputSchema: {
      type: "object",
      properties: {
        engine: {
          type: "string",
          enum: [
            "available",
            "clamav",
            "chkrootkit",
            "rkhunter",
            "lynis",
            "loki",
            "maldet",
            "yara",
          ],
        },
        paths: {
          type: "array",
          items: { type: "string" },
          description: "Paths to scan; default common web/tmp/app paths.",
        },
        save: {
          type: "boolean",
          description: "Save report bundle, default true.",
        },
        stand: { type: "string" },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "baseline.capture",
    description:
      "Capture a host baseline for later drift comparison: services, listeners, users, cron, packages, PM2, Docker and selected file fingerprints.",
    inputSchema: {
      type: "object",
      properties: {
        name: {
          type: "string",
          description: "Baseline name, default host timestamp.",
        },
        save: {
          type: "boolean",
          description: "Save report bundle, default true.",
        },
        stand: { type: "string" },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "baseline.compare",
    description:
      "Compare two saved baseline JSON bundles and summarize drift in users, services, listeners, packages, cron, PM2 and Docker.",
    inputSchema: {
      type: "object",
      properties: {
        before_path: { type: "string" },
        after_path: { type: "string" },
      },
      required: ["before_path", "after_path"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "ops.run",
    description:
      "Run a short remote shell script on a named stand over SSH. Combine inspection, edits and tests in one call. Each call starts a fresh shell. For interactive state use remote_terminal. Standard sessions support full shell syntax without an executable allowlist or script length limit. No confirm is needed. Explicit read-only/on-call sessions retain diagnostic-only behavior. Filter large data on the stand or use logs.read. Synchronous output shows both ends when clipped. Use ops.exec to keep complete output.",
    inputSchema: {
      type: "object",
      properties: {
        ...COMMAND_PROPERTIES,
        output_chars: { type: "integer", minimum: 4, maximum: 200000, description: "Synchronous preview budget per stream, excluding the gap marker." },
        output_view: { type: "string", enum: ["head_tail", "head"], description: "Synchronous preview of long output. Default head_tail." },
      },
      required: ["command"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "runtime.inspect",
    description:
      "Inspect one exact PM2/systemd/Docker runtime and optional loopback HTTP readiness without reading application logs. PM2 requires its verified Unix owner and PM2 home.",
    inputSchema: {
      type: "object",
      properties: {
        driver: { type: "string", enum: ["pm2", "systemd", "docker"] },
        resource: { type: "string" },
        stand: { type: "string" },
        owner: { type: "string" },
        pm2Home: { type: "string" },
        probeUrl: { type: "string" },
      },
      required: ["driver", "resource", "stand"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "runtime.repair",
    description:
      "Choose a bounded restart/reload of one exact runtime after live failure verification. No recovery catalog entry required in operator-enabled autonomous on-call mode. A live guard and durable no-retry receipt govern on-call actions. Dangerous custom scripts, data/auth/network mutations require an operator.",
    inputSchema: {
      type: "object",
      properties: {
        driver: { type: "string", enum: ["pm2", "systemd", "docker"] },
        resource: { type: "string" },
        stand: { type: "string" },
        owner: { type: "string" },
        pm2Home: { type: "string" },
        probeUrl: { type: "string" },
        action: { type: "string", enum: ["restart", "reload"] },
        failureScope: {
          type: "string",
          enum: ["runtime", "application"],
          description:
            "application requires fresh causal incident.progress; process readiness alone does not prove application health",
        },
        confirm: { type: "boolean" },
      },
      required: ["driver", "resource", "stand", "action", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "ops.apply",
    description:
      "Compatible full command executor; confirm is optional in standard sessions. Supports the same arguments as ops.exec and waits for completion by default.",
    inputSchema: {
      type: "object",
      properties: COMMAND_PROPERTIES,
      required: ["command"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "report.generate",
    description:
      "Generate markdown snapshot/daily report and optionally save under reports/.",
    inputSchema: {
      type: "object",
      properties: {
        type: { type: "string", enum: ["snapshot", "daily"] },
        save: { type: "boolean" },
        stand: { type: "string" },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "security.audit",
    description:
      "Run read-only security checks and write security audit report.",
    inputSchema: {
      type: "object",
      properties: {
        level: { type: "string", enum: ["basic"] },
        stand: { type: "string" },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "security.apply",
    description:
      "Apply limited security actions (ufw/fail2ban). Requires confirm=true.",
    inputSchema: {
      type: "object",
      properties: {
        kind: { type: "string" },
        confirm: { type: "boolean" },
        stand: { type: "string" },
      },
      required: ["kind", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "incident.progress",
    description:
      "Persist this active on-call investigation before the final reply. Do not pass stand or incidentId: the authenticated active run supplies identity. Empty checks are permitted only for an initial investigating checkpoint. Include fresh checks, established cause or causeEstablished=false, exact blocker and next discriminating check. Classify nextCheckAvailability as available when this run can perform it, external when a specific outside action is required; explain the dependency in blocker.detail. A blocked final requires external; repeated tool refusal is not proof that diagnosis is exhausted. Do not repeat prior diagnostics without reading historical progress. Missing recovery procedure blocks mutation, not diagnosis. Use stable factual checks without timestamps in prose; no secrets. This checkpoint never grants recovery permissions.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        disposition: {
          type: "string",
          enum: ["investigating", "blocked", "monitoring", "recovered"],
        },
        summary: { type: "string", minLength: 1, maxLength: 2000 },
        cause: { type: "string", minLength: 1, maxLength: 2000 },
        causeEstablished: { type: "boolean" },
        impact: { type: "string", minLength: 1, maxLength: 1000 },
        checks: {
          type: "array",
          maxItems: 12,
          items: {
            type: "object",
            additionalProperties: false,
            required: ["id", "result", "evidence"],
            properties: {
              id: { type: "string", minLength: 1, maxLength: 96 },
              result: { type: "string", minLength: 1, maxLength: 1000 },
              evidence: { type: "string", minLength: 1, maxLength: 2000 },
            },
          },
        },
        blocker: {
          type: "object",
          additionalProperties: false,
          required: ["code", "detail"],
          properties: {
            code: { type: "string", minLength: 1, maxLength: 96 },
            detail: { type: "string", minLength: 1, maxLength: 2000 },
          },
        },
        nextCheck: { type: "string", minLength: 1, maxLength: 1000 },
        nextCheckAvailability: {
          type: "string",
          enum: ["available", "external"],
          description:
            "Whether the next check is executable within current permissions or depends on a concrete external action. Historical evidence only, never permission.",
        },
        actions: {
          type: "array",
          maxItems: 8,
          items: { type: "string", minLength: 1, maxLength: 1000 },
        },
      },
      // Conditional requirements remain enforced in incident-progress.ts. Keep the
      // object visible to MCP clients whose allOf type generator drops its fields.
      required: [
        "disposition",
        "summary",
        "cause",
        "causeEstablished",
        "impact",
        "checks",
        "actions",
      ],
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "recovery.catalog",
    description:
      "List operator-approved fixed recovery procedures, exact resources and checks; catalog alone is not a grant.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "recovery.inspect",
    description:
      "Run fixed read-only checks. For a pending deferred action, reconcile completion against its reviewed proof and update the attempt ledger. STARTED is not recovery; historical attempts are not current health.",
    inputSchema: {
      type: "object",
      properties: {
        procedureId: { type: "string" },
        stand: { type: "string" },
      },
      required: ["procedureId"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "recovery.execute",
    description:
      "Run a fixed enabled/preapproved recovery after current controls, hash, exact target, fresh prechecks and durable target-host lock/budget checks. Deferred actions return STARTED, not recovery; call recovery.inspect to verify completion. UNKNOWN must not be retried.",
    inputSchema: {
      type: "object",
      properties: {
        procedureId: { type: "string" },
        incidentId: { type: "string" },
        reason: { type: "string" },
        confirm: { type: "boolean" },
        stand: { type: "string" },
      },
      required: ["procedureId", "incidentId", "reason", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "runbook.list",
    description: "List local runbooks and metadata from ./runbooks.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "runbook.template",
    description:
      "Generate a bash runbook template with MCP metadata. Use before ad-hoc repeated shell work.",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string" },
        description: { type: "string" },
        read_only: { type: "boolean" },
        command: {
          type: "string",
          description: "Optional initial command body.",
        },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "runbook.create",
    description:
      "Create a local runbook under ./runbooks with MCP metadata. Mutating runbooks require confirm=true; prefer this over one-off ops.apply for repeatable work.",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string" },
        description: { type: "string" },
        read_only: { type: "boolean" },
        command: {
          type: "string",
          description: "Optional initial command body.",
        },
        overwrite: { type: "boolean" },
        confirm: { type: "boolean" },
      },
      required: ["name"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "runbook.run",
    description:
      "Upload and execute a reviewed runbook on the target host. Every execution requires confirm=true and session safety mode=standard; catastrophic patterns remain blocked and metadata is advisory only.",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string" },
        args: { type: "array", items: { type: "string" } },
        sudo: {
          type: "boolean",
          description:
            "Execute the reviewed runbook using the stand's configured sudo transport.",
        },
        confirm: { type: "boolean" },
        stand: { type: "string" },
      },
      required: ["name", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      idempotentHint: false,
      destructiveHint: true,
      openWorldHint: false,
    },
  },
];

const TOOL_NAME_SET = new Set(toolDefinitions.map((tool) => tool.name));
const TOOL_MODE_SET = new Set(["all", "minimal", "custom"]);

function renderDevopsGuideBlock(workspaceRoot: string): string {
  return [
    `status=installed`,
    `workspace_root=${workspaceRoot}`,
    `install_version=1`,
    `server_version=${DEVOPS_MCP_VERSION}`,
    ``,
    `# DevOps MCP Contract`,
    `- Always prefer devops-mcp tools over ad-hoc SSH, local bash, or manual browser/server poking.`,
    instructions,
    `- For an incident use stand.snapshot and incident.check as needed. Skip discovery for a known target.`,
    `- With concurrent agents, pass stand explicitly on every operational call; do not rely on a shared active-stand pointer.`,
    `- Safety is scoped to this MCP process/session: safety.get shows it; safety.configure mode=read-only enables it immediately; mode=standard requires confirm=true. No restart is needed.`,
    `- The safety mode survives workspace.select but is not written to project config. Separate agent MCP processes can therefore use different modes.`,
    `- Use specialized tools when convenient; ops.exec is a complete shell interface, not a last-resort restricted escape hatch.`,
    `- In standard sessions ops.exec, ops.run and ops.apply accept full shell scripts without an executable allowlist, 4000-character limit or confirm requirement.`,
    `- On-call sessions cannot use generic mutations or change safety/tools/workspace. Trusted operator autonomous mode permits only guarded runtime.repair or already approved recovery.execute.`,
    `- Autonomous incident path: incident.progress with fresh causal evidence -> runtime.inspect -> runtime.repair for one exact resource/owner -> user-scenario verification -> final incident.progress.`,
    `- Protected/stateful runtimes and systemd reload require an operator decision; confirm=true does not provide that decision.`,
    `- For repeatable custom work create a runbook: runbook.template -> runbook.create -> runbook.run.`,
    `- Interactive sudo prompts are unsupported; use DEVOPS_SUDO_PASSWORD, existing MCP tools, runbooks, or pre-approved NOPASSWD wrappers.`,
    `- After every mutating action, verify with the same checks that justified the change (stand.snapshot, incident.check, system.health, logs).`,
    ``,
    `# Routing Table`,
    `- Session safety: safety.get -> safety.configure`,
    `- Unsure / before bypassing MCP: devops.doctor`,
    `- State snapshot: stand.snapshot -> system.health`,
    `- Incident/domain unavailable: incident.check -> nginx.tail -> pm2.logs or docker.logs`,
    `- Domain registration telemetry gap: domain.registration with explicit stand verifies the configured expiry from that stand only.`,
    `- Nginx routing: nginx.list_sites -> nginx.add_domain/nginx.remove_domain`,
    `- PM2: pm2.list -> pm2.logs -> pm2.restart/pm2.reload`,
    `- Docker: docker.ps -> docker.logs -> docker.restart/docker.compose`,
    `- Deploy locally built artifacts: files.upload/files.sync -> ops.exec for activation -> ops.status/ops.output for completion. deploy.update remains available for git+node+pm2 projects.`,
    `- Cron: cron.list -> cron.upsert`,
    `- Databases: db.check -> postgres.* / mongo.* / redis.*`,
    `- Deep diagnostics: diagnostics.profile_list -> diagnostics.collect -> diagnostics.analyze`,
    `- PM2 crash loops: pm2.diagnose -> pm2.logs -> pm2.restart/pm2.reload only after cause is isolated`,
    `- High load: load.diagnose -> logs.collect -> package_install only when a missing analyzer is required`,
    `- Security/malware: security.triage -> diagnostics.package_mirror_search -> diagnostics.package_install -> malware.scan`,
    `- Package analyzers: diagnostics.package_catalog -> diagnostics.package_mirror_search -> diagnostics.package_install`,
    `- Security: security.audit -> security.triage -> security.apply`,
    `- For large logs, use logs.read on the stand with match or a bounded tail. Check scan coverage and page only when needed. Use ops.status compact=true with wait_ms and ops.output with next_offset. Use ops.cleanup only when saved output is disposable.`,
    `- Commands: ops.exec with cwd/env/stdin/user/sudo; ops.status by operation_id; ops.output with offset/length until eof. Save operation IDs: repeating an ID never launches again.`,
    ``,
    `# Coverage Matrix`,
    `- Covered: connection profiles, inventory, incident triage, nginx, PM2, Docker/Compose, deploy fallback, cron, Redis/Postgres/Mongo, SMTP, system health, reports, deep diagnostics, package mirror search/install, malware/security triage, baselines, security audit/apply, runbooks, controlled ops escape hatch.`,
    `- Not covered: cloud provider IAM, DNS provider APIs, external CI/CD SaaS, registrar changes, billing consoles.`,
    `- Files: files.upload/download/sync transfer native bytes using the existing connection. Local paths are on the MCP server machine. Runbooks remain optional reusable procedures.`,
  ].join("\n");
}

const initial = await buildRuntime(startupWorkspace.root);
if (process.argv[2] === "--broker") {
  let clients = 0;
  let timer: NodeJS.Timeout;
  const idle = () => {
    timer = setTimeout(() => {
      listener.close();
      void initial.sshManager.dispose();
    }, 60_000);
  };
  const listener = createServer((socket) => {
    clearTimeout(timer);
    clients++;
    socket.on("error", () => socket.destroy());
    socket.once("close", () => {
      if (--clients === 0) idle();
    });
    void serve(socket).catch(() => socket.destroy());
  });
  listener.listen({ fd: 0 });
  idle();
} else {
  await serve();
}

async function serve(socket?: Socket) {
  const MCP_SESSION_ID = randomUUID();
  let runtime = initial;
  if (socket) {
    // One SSH cache per workspace. Configuration, server state and the mutable
    // safety policy belong to the client and must never leak to its neighbours.
    const config = structuredClone(initial.config);
    runtime = {
      ...initial,
      config,
      service: new DevopsService(
        config,
        initial.agentsFile,
        initial.sshManager,
      ),
    };
  }
  const sessionSafety = new SessionSafetyPolicy(
    runtime.config.safeMode ? "read-only" : "standard",
  );
  runtime.config.safeMode = sessionSafety.readOnly;
  let activeToolCalls = 0;
  let workspaceSelectionInProgress = false;
  let standSelectionInProgress = false;

  const server = new Server(
    {
      name: "devops-mcp",
      version: DEVOPS_MCP_VERSION,
    },
    {
      instructions:
        sessionSafety.readOnly || process.env.DEVOPS_ONCALL === "true"
          ? "Use the permitted diagnostics for the specified stand. Respect the current read-only or on-call profile."
          : instructions,
      capabilities: {
        tools: { listChanged: true },
      },
    },
  );

  async function getBootstrapState() {
    try {
      return await runtime.agentsFile.readBootstrapState();
    } catch (error) {
      return {
        status: "invalid",
        version: null,
        requiredTool: "devops.install",
        installed: false,
        filePath: null,
        source: null,
        error: redactDiagnosticText(
          error instanceof Error ? error.message : String(error),
        ),
      };
    }
  }

  async function getVisibleTools() {
    const effective = getEffectiveToolConfig();
    const bootstrap = await getBootstrapState();
    const enabled = toolDefinitions.filter((tool) =>
      isToolEnabled(tool.name, effective),
    );
    if (bootstrap.installed) {
      return { bootstrap, tools: enabled };
    }
    return {
      bootstrap,
      tools: enabled.filter((tool) => PREINSTALL_TOOLS.has(tool.name)),
    };
  }

  function normalizeStringArray(value: unknown): string[] {
    if (!Array.isArray(value)) {
      return [];
    }

    const normalized = new Set<string>();
    for (const entry of value) {
      if (typeof entry !== "string") {
        continue;
      }
      const trimmed = entry.trim();
      if (trimmed) {
        normalized.add(trimmed);
      }
    }
    return [...normalized];
  }

  function getEffectiveToolConfig() {
    return resolveToolConfig(
      [...TOOL_NAME_SET],
      runtime.config.localConfig.tools,
    );
  }

  function getSafetyState() {
    return {
      mode: sessionSafety.mode,
      read_only: sessionSafety.readOnly,
      initial_mode: sessionSafety.initialMode,
      scope: "mcp-process-session",
      persists_across_workspace_select: true,
      resets_on_process_restart: true,
      blocked_in_read_only: {
        tools: [...REMOTE_MUTATING_TOOLS].sort((a, b) => a.localeCompare(b)),
        conditional: {
          "docker.compose": ["up", "down", "pull", "restart"],
          "diagnostics.collect": ["profile=malware"],
        },
      },
      always_blocked_for_generic_shell: [],
      runbook_command_denylist: [...CATASTROPHIC_DENYLIST_DESCRIPTIONS],
    };
  }

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    const started = Date.now();
    try {
      const { tools } = await getVisibleTools();
      return { tools };
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      await runtime.logger
        .log({
          timestamp: nowIso(),
          tool: "tools/list",
          params: {},
          ok: false,
          changed: false,
          durationMs: Date.now() - started,
          error: redactDiagnosticText(message),
          summary: redactDiagnosticText(message),
          errorCode: "DISCOVERY_FAILED",
          requestId: randomUUID(),
          sessionId: MCP_SESSION_ID,
          workspace: runtime.workspaceRoot,
          serverVersion: DEVOPS_MCP_VERSION,
          phase: "discovery",
        })
        .catch(() => undefined);
      // A damaged managed block must not erase the diagnostic/bootstrap surface.
      return {
        tools: toolDefinitions.filter((tool) =>
          PREINSTALL_TOOLS.has(tool.name),
        ),
      };
    }
  });

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const selectionInProgress =
      workspaceSelectionInProgress || standSelectionInProgress;
    activeToolCalls += 1;
    const requestRuntime = runtime;
    const tool = request.params.name;
    const args = (request.params.arguments ?? {}) as Record<string, unknown>;
    const started = Date.now();
    const requestId = randomUUID();
    const identity = {
      requestId,
      sessionId: MCP_SESSION_ID,
      workspace: requestRuntime.workspaceRoot,
      stand: typeof args.stand === "string" ? args.stand : null,
      serverVersion: DEVOPS_MCP_VERSION,
    };
    let result: ToolResult;
    let phase = "admission";
    const warnings: string[] = [];
    try {
      if (selectionInProgress) {
        result = {
          ok: false,
          changed: false,
          summary:
            "A workspace or active-stand configuration change is in progress; retry this call after it completes.",
        };
      } else if (!TOOL_NAME_SET.has(tool)) {
        result = {
          ok: false,
          changed: false,
          summary: `Unknown tool: ${tool}`,
        };
      } else if (
        !PREINSTALL_TOOLS.has(tool) &&
        !(await getBootstrapState()).installed
      ) {
        result = {
          ok: false,
          changed: false,
          summary:
            "Workspace is not bootstrapped for devops-mcp yet. Call devops.install first.",
        };
      } else if (!isToolEnabled(tool, getEffectiveToolConfig())) {
        result = {
          ok: false,
          changed: false,
          summary: `Tool "${tool}" is disabled by tools config (.devops-mcp/config.toml).`,
        };
      } else {
        const reason =
          oncallBlockReason(tool, args) ??
          safetyBlockReason(sessionSafety.mode, tool, args);
        if (reason) result = { ok: false, changed: false, summary: reason };
        else {
          phase = "execution";
          try {
            await requestRuntime.logger.log({
              timestamp: nowIso(),
              tool,
              params: redactToolArguments(tool, args),
              ok: true,
              changed: false,
              durationMs: 0,
              ...identity,
              phase: "started",
            });
          } catch (error) {
            warnings.push(
              `Audit log write failed: ${error instanceof Error ? error.message : String(error)}`,
            );
          }
          result = await dispatchTool(tool, args);
        }
      }
    } catch (error) {
      result = {
        ok: false,
        changed: false,
        summary: error instanceof Error ? error.message : String(error),
      };
    }
    if (
      result.ok &&
      (tool === "devops.install" ||
        tool === "tools.configure" ||
        tool === "workspace.select")
    ) {
      await server.sendToolListChanged().catch(() => undefined);
    }
    const failure = failureDetails(result);
    const data =
      result.data && typeof result.data === "object"
        ? (result.data as Record<string, unknown>)
        : {};
    const logRecord: ToolLogRecord = {
      timestamp: nowIso(),
      tool,
      params: redactToolArguments(tool, args),
      ok: result.ok,
      changed: result.changed,
      durationMs: Date.now() - started,
      ...identity,
      phase: phase === "execution" ? "completed" : phase,
      summary: redactDiagnosticText(result.summary),
      error: result.ok
        ? undefined
        : redactDiagnosticText(
            [
              result.summary,
              tool.startsWith("ops.") ? undefined : failure?.stderr,
            ]
              .filter(Boolean)
              .join("\n"),
          ).slice(0, 8_000),
      errorCode: failure?.code as string | undefined,
      exitCode: typeof data.code === "number" ? data.code : undefined,
      timedOut: data.timed_out === true,
      operationId:
        typeof data.operation_id === "string" ? data.operation_id : undefined,
    };
    try {
      await requestRuntime.logger.log(logRecord);
    } catch (error) {
      warnings.push(
        `Audit log write failed: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    if (warnings.length)
      result = {
        ...result,
        warnings: [...(result.warnings ?? []), ...warnings],
      };
    activeToolCalls = Math.max(0, activeToolCalls - 1);
    return toCallToolResponse(
      tool,
      result,
      requestRuntime.config.safeMode,
      requestId,
    );
  });

  const transport = new StdioServerTransport(socket, socket);
  await server.connect(transport);

  let shutdownPromise: Promise<void> | undefined;
  function requestShutdown(): void {
    shutdownPromise ??= (async () => {
      await server.close();
      if (!socket) await runtime.sshManager.dispose();
    })();
    void shutdownPromise.catch((error: unknown) => {
      const message = error instanceof Error ? error.message : String(error);
      process.stderr.write(`devops-mcp graceful shutdown failed: ${message}\n`);
      process.exitCode = 1;
    });
  }

  // The SDK stdio transport listens for data/errors but not stdin EOF. Explicitly
  // release cached SSH executors so short-lived MCP clients and smoke tests do
  // not leave a child process alive until its idle timers expire.
  if (socket) {
    socket.once("close", requestShutdown);
    if (socket.destroyed) requestShutdown();
  } else {
    process.stdin.once("end", requestShutdown);
    process.stdin.once("close", requestShutdown);
    process.once("SIGINT", requestShutdown);
    process.once("SIGTERM", requestShutdown);
  }

  async function dispatchTool(
    tool: string,
    args: Record<string, unknown>,
  ): Promise<ToolResult> {
    switch (tool) {
      case "devops.guide": {
        const bootstrap = await getBootstrapState();
        const resolvedGuide =
          bootstrap.status === "invalid"
            ? { block: null, filePath: null }
            : await runtime.agentsFile.readBlockWithLocalOverride(
                DEVOPS_GUIDE_BLOCK,
              );
        const guideBlock = bootstrap.installed
          ? renderDevopsGuideBlock(runtime.workspaceRoot)
          : (resolvedGuide.block ??
            "status=pending\nmessage=Run devops.install before using operational tools.");
        return {
          ok: true,
          changed: false,
          summary: bootstrap.installed
            ? "DevOps MCP guide returned."
            : "Workspace is not bootstrapped yet. Run devops.install first.",
          data: {
            bootstrap,
            workspace_root: runtime.workspaceRoot,
            guide: guideBlock,
            guide_file: resolvedGuide.filePath,
            safety: getSafetyState(),
          },
        };
      }
      case "devops.doctor": {
        const serviceResult = await runtime.service.doctor(args);
        const effective = getEffectiveToolConfig();
        const summary = summarizeToolConfig([...TOOL_NAME_SET], effective);
        const serviceData = (
          serviceResult.data && typeof serviceResult.data === "object"
            ? serviceResult.data
            : {}
        ) as Record<string, unknown>;
        return {
          ...serviceResult,
          data: {
            ...serviceData,
            bootstrap: await getBootstrapState(),
            safety: getSafetyState(),
            tool_config: {
              mode: summary.mode,
              enabled_tools: summary.enabledTools,
              disabled_tools: summary.disabledTools,
              groups: summary.groups,
            },
            coverage: {
              covered: [
                "connection profiles",
                "inventory",
                "incident triage",
                "nginx",
                "pm2",
                "docker/compose",
                "deploy fallback",
                "cron",
                "redis/postgres/mongo",
                "smtp",
                "system health",
                "reports",
                "deep diagnostics",
                "package mirror search/install",
                "malware/security triage",
                "baselines",
                "security audit/apply",
                "runbooks",
                "ops.exec/status/output",
                "files.upload/download/sync/stat/hash",
              ],
              not_covered: [
                "cloud IAM",
                "DNS provider APIs",
                "external CI/CD SaaS",
                "registrars",
                "billing consoles",
              ],
              fallback: [
                "ops.exec",
                "files.upload",
                "files.download",
                "files.sync",
                "runbook.run",
              ],
            },
          },
        };
      }
      case "devops.install": {
        await preparePrivateFile(runtime.workspaceRoot);
        const force = args.force === true;
        const bootstrap = await getBootstrapState();
        if (bootstrap.installed && !force) {
          const resolvedGuide =
            await runtime.agentsFile.readBlockWithLocalOverride(
              DEVOPS_GUIDE_BLOCK,
            );
          const guideBlock = resolvedGuide.block ?? "";
          return {
            ok: true,
            changed: false,
            summary: "devops-mcp is already installed for this workspace.",
            data: {
              bootstrap,
              workspace_root: runtime.workspaceRoot,
              guide: guideBlock,
              guide_file: resolvedGuide.filePath,
              hint: "Pass force=true to rewrite bootstrap and guide blocks.",
            },
          };
        }

        const bootstrapBody = [
          "status=installed",
          "version=1",
          "required_tool=devops.install",
          `installed_at=${nowIso()}`,
          `workspace_root=${runtime.workspaceRoot}`,
          `server_version=${DEVOPS_MCP_VERSION}`,
        ].join("\n");

        const bootstrapUpdate = await runtime.agentsFile.updateBlockPreferLocal(
          DEVOPS_BOOTSTRAP_BLOCK,
          bootstrapBody,
        );
        const guideBody = renderDevopsGuideBlock(runtime.workspaceRoot);
        const guideUpdate = await runtime.agentsFile.updateBlockPreferLocal(
          DEVOPS_GUIDE_BLOCK,
          guideBody,
        );
        // Claude Code reads CLAUDE.md instead of AGENTS.md; keep both clients on the same contract.
        const claudeBridge =
          args.private_only === true
            ? null
            : await ensureClaudeBridge(runtime.workspaceRoot);

        return {
          ok: true,
          changed: true,
          summary:
            "devops-mcp bootstrap completed for this workspace. Operational tools are now unlocked.",
          data: {
            bootstrap: await getBootstrapState(),
            workspace_root: runtime.workspaceRoot,
            guide: guideBody,
            bootstrap_file: bootstrapUpdate.filePath,
            guide_file: guideUpdate.filePath,
            claude_bridge: claudeBridge,
          },
        };
      }
      case "workspace.get":
        return {
          ok: true,
          changed: false,
          summary: "Current workspace root returned.",
          data: {
            root: runtime.workspaceRoot,
            startup_discovery: startupWorkspace,
            bootstrap: await getBootstrapState(),
            safety: getSafetyState(),
          },
        };
      case "safety.get":
        return {
          ok: true,
          changed: false,
          summary: `This MCP process/session is in ${sessionSafety.mode} safety mode.`,
          data: getSafetyState(),
        };
      case "safety.configure": {
        const rawMode = typeof args.mode === "string" ? args.mode.trim() : "";
        if (rawMode !== "standard" && rawMode !== "read-only") {
          return {
            ok: false,
            changed: false,
            summary: 'Field "mode" must be "standard" or "read-only".',
          };
        }
        const change = sessionSafety.configure(
          rawMode as SafetyMode,
          args.confirm,
        );
        runtime.config.safeMode = sessionSafety.readOnly;
        return {
          ok: true,
          changed: change.changed,
          summary: change.changed
            ? `MCP process/session safety mode changed from ${change.previous} to ${change.mode}; no restart was needed.`
            : `MCP process/session safety mode is already ${change.mode}.`,
          data: {
            ...getSafetyState(),
            previous_mode: change.previous,
            in_flight_calls_cancelled: false,
          },
          warnings:
            activeToolCalls > 1
              ? [
                  "The new mode applies to calls starting now; already-running calls were not cancelled.",
                ]
              : undefined,
        };
      }
      case "tools.list": {
        const effective = getEffectiveToolConfig();
        const summary = summarizeToolConfig([...TOOL_NAME_SET], effective);
        const enabledTools = [...effective.enabledTools].sort((a, b) =>
          a.localeCompare(b),
        );
        const disabledTools = [...effective.disabledTools].sort((a, b) =>
          a.localeCompare(b),
        );
        const bootstrap = await getBootstrapState();
        const visibleTools = enabledTools.filter(
          (name) => bootstrap.installed || PREINSTALL_TOOLS.has(name),
        );
        return {
          ok: true,
          changed: false,
          summary: `Tool config mode=${summary.mode}; enabled=${summary.enabledTools}/${summary.totalTools}; visible=${visibleTools.length}.`,
          next: [
            {
              tool: bootstrap.installed ? "tools.configure" : "devops.install",
              reason: bootstrap.installed
                ? "Adjust tool activation if needed."
                : "Bootstrap this workspace to expose operational tools.",
            },
          ],
          data: {
            bootstrap,
            config: runtime.config.localConfig.tools ?? null,
            summary,
            enabled_tools: enabledTools,
            visible_tools: visibleTools,
            disabled_tools: disabledTools,
            safety: getSafetyState(),
          },
        };
      }
      case "tools.configure": {
        const modeRaw = typeof args.mode === "string" ? args.mode.trim() : "";
        const mode =
          modeRaw && TOOL_MODE_SET.has(modeRaw) ? modeRaw : undefined;
        if (modeRaw && !mode) {
          return {
            ok: false,
            changed: false,
            summary: `Invalid mode "${modeRaw}". Allowed: all|minimal|custom.`,
          };
        }

        const enableGroups = normalizeStringArray(args.enable_groups);
        const disableGroups = normalizeStringArray(args.disable_groups);
        const knownGroups = new Set<string>(listKnownGroups());
        const unknownGroups = [...enableGroups, ...disableGroups].filter(
          (group) => !knownGroups.has(group),
        );
        if (unknownGroups.length > 0) {
          return {
            ok: false,
            changed: false,
            summary: `Unknown tool groups: ${unknownGroups.join(", ")}`,
          };
        }

        const enableToolsRaw = normalizeStringArray(args.enable_tools);
        const disableToolsRaw = normalizeStringArray(args.disable_tools);
        const unknownTools = [...enableToolsRaw, ...disableToolsRaw].filter(
          (name) => !TOOL_NAME_SET.has(name),
        );
        if (unknownTools.length > 0) {
          return {
            ok: false,
            changed: false,
            summary: `Unknown tool names: ${unknownTools.join(", ")}`,
          };
        }

        const reset = args.reset === true;
        const clearOverrides = args.clear_overrides === true;
        const current = runtime.config.localConfig.tools ?? {};
        const next = {
          mode: current.mode,
          groups: { ...(current.groups ?? {}) },
          enabledTools: [...(current.enabledTools ?? [])],
          disabledTools: [...(current.disabledTools ?? [])],
        };

        if (reset) {
          next.mode = "all";
          next.groups = {};
          next.enabledTools = [];
          next.disabledTools = [];
        }

        if (mode) {
          next.mode = mode as "all" | "minimal" | "custom";
        }

        if (clearOverrides) {
          next.enabledTools = [];
          next.disabledTools = [];
        }

        if (enableGroups.length > 0 || disableGroups.length > 0) {
          if (!next.mode || next.mode === "all" || next.mode === "minimal") {
            next.mode = "custom";
          }
        }

        for (const group of enableGroups) {
          next.groups[group] = true;
        }
        for (const group of disableGroups) {
          next.groups[group] = false;
        }

        const enabledSet = new Set(next.enabledTools);
        const disabledSet = new Set(next.disabledTools);
        for (const toolName of enableToolsRaw) {
          enabledSet.add(toolName);
          disabledSet.delete(toolName);
        }
        for (const toolName of disableToolsRaw) {
          disabledSet.add(toolName);
          enabledSet.delete(toolName);
        }
        next.enabledTools = [...enabledSet].sort((a, b) => a.localeCompare(b));
        next.disabledTools = [...disabledSet].sort((a, b) =>
          a.localeCompare(b),
        );

        const configPath = await saveToolsConfig(runtime.workspaceRoot, next);
        runtime.config.localConfig.tools = next;

        const effective = getEffectiveToolConfig();
        const summary = summarizeToolConfig([...TOOL_NAME_SET], effective);

        return {
          ok: true,
          changed: true,
          summary: `Tool config saved (${summary.mode}); enabled ${summary.enabledTools}/${summary.totalTools}.`,
          data: {
            config_path: configPath,
            config: next,
            summary,
            hint: "Tool visibility updates immediately for new ListTools calls.",
          },
        };
      }
      case "workspace.select": {
        if (socket)
          return {
            ok: false,
            changed: false,
            summary:
              "This pooled client is pinned to DEVOPS_WORKSPACE_ROOT. Use DEVOPS_SHARED=0 for workspace switching.",
          };
        if (activeToolCalls > 1) {
          return {
            ok: false,
            changed: false,
            summary:
              "workspace.select is blocked while another tool call is active; retry after it finishes.",
          };
        }
        const root = typeof args.root === "string" ? args.root.trim() : "";
        if (!root) {
          return {
            ok: false,
            changed: false,
            summary: 'Field "root" must be a non-empty string.',
          };
        }
        workspaceSelectionInProgress = true;
        try {
          const resolvedRoot = path.resolve(root);
          if (!(await pathIsDirectory(resolvedRoot))) {
            return {
              ok: false,
              changed: false,
              summary: `Workspace root is not an existing directory: ${resolvedRoot}`,
            };
          }
          const previousRuntime = runtime;
          const nextRuntime = await buildRuntime(resolvedRoot);
          // Safety belongs to the MCP process/session, not to the selected
          // workspace or its .env file.
          nextRuntime.config.safeMode = sessionSafety.readOnly;
          let configPath: string;
          try {
            configPath = await saveActiveWorkspaceRoot(resolvedRoot);
          } catch (error) {
            nextRuntime.envFile.rollback();
            await nextRuntime.sshManager.dispose().catch(() => undefined);
            throw error;
          }
          runtime = nextRuntime;
          await previousRuntime.sshManager.dispose();
          return {
            ok: true,
            changed: true,
            summary: `Workspace root switched to ${resolvedRoot}.`,
            data: { root: resolvedRoot, configPath },
          };
        } finally {
          workspaceSelectionInProgress = false;
        }
      }
      case "stand.list": {
        const localStands = Object.keys(runtime.config.localConfig.stands ?? {})
          .map((name) => validateStandId(name, "local stand"))
          .sort((a, b) => a.localeCompare(b));
        const agentsStands = await runtime.agentsFile.listStands();
        const activeLocalRaw =
          runtime.config.localConfig.ssh?.activeStand?.trim() ?? "";
        const activeLocal = activeLocalRaw
          ? validateStandId(activeLocalRaw, "ssh.activeStand")
          : null;
        const activeAgents = await runtime.agentsFile.getActiveStand();
        const effectiveStands = [
          ...new Set([...localStands, ...agentsStands]),
        ].sort((a, b) => a.localeCompare(b));
        if (activeLocal && !effectiveStands.includes(activeLocal)) {
          return {
            ok: false,
            changed: false,
            summary: `Configured ssh.activeStand "${activeLocal}" does not exist in local config or AGENTS profiles.`,
            data: {
              active_local: activeLocal,
              local: localStands,
              agents: agentsStands,
            },
          };
        }
        const effectiveActive =
          (await runtime.service.resolveStandName(undefined, true)) || null;
        const activeSource = activeLocal
          ? "local-config"
          : activeAgents
            ? "agents"
            : effectiveActive &&
                localStands.length === 1 &&
                effectiveActive === localStands[0]
              ? "sole-local-config"
              : effectiveActive && effectiveStands.length === 1
                ? "single-stand"
                : effectiveActive
                  ? "resolver"
                  : null;
        return {
          ok: true,
          changed: false,
          summary: `Stands listed: ${effectiveStands.length}; active=${effectiveActive ?? "not selected"}.`,
          data: {
            active: effectiveActive,
            active_source: activeSource,
            stands: effectiveStands.map((name) => ({
              name,
              sources: [
                localStands.includes(name) ? "local-config" : null,
                agentsStands.includes(name) ? "agents" : null,
              ].filter(Boolean),
              active: name === effectiveActive,
            })),
            active_local: activeLocal,
            active_agents: activeAgents,
            local: localStands,
            agents: agentsStands,
          },
        };
      }
      case "stand.select": {
        if (activeToolCalls > 1) {
          return {
            ok: false,
            changed: false,
            summary:
              "stand.select is blocked while another tool call is active; retry after it finishes.",
          };
        }
        const rawStand =
          typeof args.stand === "string" ? args.stand.trim() : "";
        if (!rawStand) {
          return {
            ok: false,
            changed: false,
            summary: 'Field "stand" must be a non-empty string.',
          };
        }
        const stand = validateStandId(rawStand);
        standSelectionInProgress = true;
        try {
          const known = new Set([
            ...Object.keys(runtime.config.localConfig.stands ?? {}).map(
              (name) => validateStandId(name, "local stand"),
            ),
            ...(await runtime.agentsFile.listStands()),
          ]);
          if (!known.has(stand)) {
            return {
              ok: false,
              changed: false,
              summary: `Unknown stand "${stand}". Configure it with stand.init or [stands.${stand}] before selecting it.`,
              data: {
                known_stands: [...known].sort((a, b) => a.localeCompare(b)),
              },
            };
          }
          const path = await saveActiveStand(runtime.workspaceRoot, stand);
          // reflect immediately in memory for this runtime
          (runtime.config.localConfig.ssh ??= {}).activeStand = stand;
          return {
            ok: true,
            changed: true,
            summary: `Active stand set to ${stand} in local config.`,
            data: { stand, path },
          };
        } finally {
          standSelectionInProgress = false;
        }
      }
      case "stand.init": {
        if (activeToolCalls > 1) {
          return {
            ok: false,
            changed: false,
            summary:
              "stand.init is blocked while another tool call is active; retry after it finishes.",
          };
        }
        standSelectionInProgress = true;
        try {
          await preparePrivateFile(runtime.workspaceRoot);
          return await runtime.service.standInit(args);
        } finally {
          standSelectionInProgress = false;
        }
      }
      case "stand.refresh_inventory":
        return runtime.service.standRefreshInventory(args);
      case "stand.snapshot":
        return runtime.service.standSnapshot(args);
      case "domain.registration":
        return runtime.service.domainRegistration(args);
      case "incident.check":
        return runtime.service.incidentCheck(args);
      case "nginx.list_sites":
        return runtime.service.nginxListSites(args);
      case "nginx.tail":
        return runtime.service.nginxTail(args);
      case "nginx.add_domain":
        return runtime.service.nginxAddDomain(args);
      case "nginx.remove_domain":
        return runtime.service.nginxRemoveDomain(args);
      case "pm2.list":
        return runtime.service.pm2List(args);
      case "pm2.logs":
        return runtime.service.pm2Logs(args);
      case "pm2.restart":
        return runtime.service.pm2Restart(args, "restart");
      case "pm2.reload":
        return runtime.service.pm2Restart(args, "reload");
      case "docker.ps":
        return runtime.service.dockerPs(args);
      case "docker.logs":
        return runtime.service.dockerLogs(args);
      case "docker.restart":
        return runtime.service.dockerRestart(args);
      case "docker.compose":
        return runtime.service.dockerCompose(args);
      case "deploy.update":
        return runtime.service.deployUpdate(args);
      case "cron.list":
        return runtime.service.cronList(args);
      case "cron.upsert":
        return runtime.service.cronUpsert(args);
      case "db.check":
        return runtime.service.dbCheck(args);
      case "postgres.list_databases":
        return runtime.service.postgresListDatabases(args);
      case "postgres.list_roles":
        return runtime.service.postgresListRoles(args);
      case "postgres.query":
        return runtime.service.postgresQuery(args);
      case "postgres.table_sample":
        return runtime.service.postgresTableSample(args);
      case "postgres.create_database":
        return runtime.service.postgresCreateDatabase(args);
      case "postgres.create_user":
        return runtime.service.postgresCreateUser(args);
      case "postgres.grant":
        return runtime.service.postgresGrantPreset(args);
      case "mongo.list_databases":
        return runtime.service.mongoListDatabases(args);
      case "mongo.list_collections":
        return runtime.service.mongoListCollections(args);
      case "mongo.find":
        return runtime.service.mongoFind(args);
      case "mongo.create_user":
        return runtime.service.mongoCreateUser(args);
      case "redis.ping":
        return runtime.service.redisPing(args);
      case "redis.get":
        return runtime.service.redisGet(args);
      case "redis.scan":
        return runtime.service.redisScan(args);
      case "redis.set":
        return runtime.service.redisSet(args);
      case "redis.del":
        return runtime.service.redisDel(args);
      case "redis.create_user":
        return runtime.service.redisCreateUser(args);
      case "smtp.check":
        return runtime.service.smtpCheck(args);
      case "system.health":
        return runtime.service.systemHealth(args);
      case "diagnostics.profile_list":
        return runtime.service.diagnosticsProfileList();
      case "diagnostics.collect":
        return runtime.service.diagnosticsCollect(args);
      case "diagnostics.analyze":
        return runtime.service.diagnosticsAnalyze(args);
      case "diagnostics.package_catalog":
        return runtime.service.diagnosticsPackageCatalog();
      case "diagnostics.package_mirror_search":
        return runtime.service.diagnosticsPackageMirrorSearch(args);
      case "diagnostics.package_install":
        return runtime.service.diagnosticsPackageInstall(args);
      case "pm2.diagnose":
        return runtime.service.pm2Diagnose(args);
      case "load.diagnose":
        return runtime.service.loadDiagnose(args);
      case "logs.read":
        return runtime.service.logsRead(args);
      case "logs.collect":
        return runtime.service.logsCollect(args);
      case "security.triage":
        return runtime.service.securityTriage(args);
      case "malware.scan":
        return runtime.service.malwareScan(args);
      case "baseline.capture":
        return runtime.service.baselineCapture(args);
      case "baseline.compare":
        return runtime.service.baselineCompare(args);
      case "ops.exec":
        return runtime.service.opsExec(args);
      case "ops.status":
        return runtime.service.opsStatus(args);
      case "ops.output":
        return runtime.service.opsOutput(args);
      case "files.upload":
        return runtime.service.filesTransfer(args, "upload");
      case "files.download":
        return runtime.service.filesTransfer(args, "download");
      case "files.sync": {
        if (
          args.direction !== undefined &&
          args.direction !== "upload" &&
          args.direction !== "download"
        )
          throw new Error("direction must be upload or download.");
        return runtime.service.filesTransfer(
          args,
          args.direction === "download" ? "download" : "upload",
        );
      }
      case "files.stat":
      case "files.hash":
        return runtime.service.filesInspect(args);
      case "ops.cleanup":
        return runtime.service.opsCleanup(args);
      case "ops.cancel":
        return runtime.service.opsCancel(args);
      case "remote_terminal":
        return runtime.service.remoteTerminal(args);
      case "ops.run":
        return runtime.service.opsRun(args);
      case "alerts.catalog":
        return {
          ok: true,
          changed: false,
          summary: "Autonomous AlertAgent control through DevOps MCP.",
          data: {
            read_operations: ALERT_READ_OPERATIONS,
            write_operations: ALERT_WRITE_OPERATIONS,
            install_source:
              "TgAgent modules/alert-agent submodule (source_dir)",
            target_requires:
              "Python 3.11+, SQLite (stdlib); optional systemd; no TgAgent/model runtime",
            secrets:
              "alerts.secrets accepts server-side environment variable references, never literal values",
            flow: [
              "devops.doctor",
              "stand.snapshot",
              "alerts.install",
              "alerts.secrets",
              "alerts.configure",
              "alerts.service",
              "alerts.panel",
              "alerts.inspect",
            ],
          },
        };
      case "alerts.inspect":
        return runtime.service.alerts(args, "inspect");
      case "alerts.configure":
        return runtime.service.alerts(args, "configure");
      case "alerts.install":
        return runtime.service.alerts(args, "install");
      case "alerts.secrets":
        return runtime.service.alerts(args, "secrets");
      case "alerts.service":
        return runtime.service.alerts(args, "service");
      case "alerts.panel":
        return runtime.service.alerts(args, "panel");
      case "ops.apply":
        return runtime.service.opsApply(args);
      case "runtime.inspect":
        return runtime.service.runtimeMaintenance(args, false);
      case "runtime.repair":
        return runtime.service.runtimeMaintenance(args, true);
      case "report.generate":
        return runtime.service.reportGenerate(args);
      case "security.audit":
        return runtime.service.securityAudit(args);
      case "security.apply":
        return runtime.service.securityApply(args);
      case "incident.progress":
        return incidentProgress(args);
      case "recovery.catalog":
        return runtime.service.recoveryCatalog();
      case "recovery.inspect":
        return runtime.service.recoveryRun(args, "inspect");
      case "recovery.execute":
        return runtime.service.recoveryRun(args, "execute");
      case "runbook.list":
        return runtime.service.runbookList();
      case "runbook.template":
        return runtime.service.runbookTemplate(args);
      case "runbook.create":
        return runtime.service.runbookCreate(args);
      case "runbook.run":
        return runtime.service.runbookRun(args);
      default:
        return {
          ok: false,
          changed: false,
          summary: `Unknown tool: ${tool}`,
        };
    }
  }
}

function toCallToolResponse(
  tool: string,
  result: ToolResult,
  safeMode: boolean,
  requestId?: string,
) {
  return toolResponse(
    tool,
    { ...result, next: result.next ?? nextStepsForTool(tool, result) },
    safeMode,
    requestId,
  );
}

function nextStepsForTool(
  tool: string,
  result: ToolResult,
): Array<{ tool: string; reason: string }> {
  if (!result.ok) {
    return [
      {
        tool: "devops.doctor",
        reason:
          "Check bootstrap, connection, secrets, sudo and tool config before bypassing MCP.",
      },
      {
        tool: "devops.guide",
        reason: "Review the MCP routing table for the right tool or fallback.",
      },
    ];
  }

  if (result.changed) {
    return [
      {
        tool: "stand.snapshot",
        reason: "Verify host state after a mutating operation.",
      },
      {
        tool: "incident.check",
        reason:
          "Use if the change targeted a domain, process or outage symptom.",
      },
      {
        tool: "system.health",
        reason: "Confirm basic system health after the change.",
      },
    ];
  }

  const map: Record<string, Array<{ tool: string; reason: string }>> = {
    "devops.install": [
      {
        tool: "devops.doctor",
        reason: "Validate the installation and connection path.",
      },
      { tool: "stand.list", reason: "See configured stands." },
    ],
    "devops.doctor": [
      {
        tool: "stand.snapshot",
        reason: "Collect operational state if doctor checks are acceptable.",
      },
      { tool: "tools.list", reason: "Inspect visible tools and groups." },
    ],
    "devops.guide": [
      {
        tool: "devops.doctor",
        reason: "Run self-check before operational work.",
      },
      { tool: "stand.snapshot", reason: "Start read-only diagnostics." },
    ],
    "stand.list": [
      { tool: "stand.select", reason: "Select the intended stand if needed." },
      { tool: "stand.snapshot", reason: "Collect state for the active stand." },
    ],
    "stand.snapshot": [
      {
        tool: "incident.check",
        reason: "Investigate specific alerts or unavailable targets.",
      },
      {
        tool: "system.health",
        reason: "Drill into resources and failed units.",
      },
    ],
    "incident.check": [
      {
        tool: "nginx.tail",
        reason: "Inspect nginx logs when routing or HTTP errors are involved.",
      },
      { tool: "pm2.logs", reason: "Inspect app logs when PM2 is involved." },
      {
        tool: "docker.logs",
        reason: "Inspect container logs when Docker is involved.",
      },
    ],
    "ops.run": [
      {
        tool: "runbook.create",
        reason: "Turn repeatable custom checks into a reviewed runbook.",
      },
      {
        tool: "ops.status",
        reason: "Read completion using the returned operation_id.",
      },
    ],
    "runbook.template": [
      {
        tool: "runbook.create",
        reason: "Persist the template under ./runbooks.",
      },
    ],
    "runbook.create": [
      {
        tool: "runbook.run",
        reason: "Execute the reviewed runbook through MCP.",
      },
    ],
    "runbook.list": [
      {
        tool: "runbook.run",
        reason: "Execute a listed runbook if it matches the task.",
      },
    ],
    "tools.list": [
      {
        tool: "tools.configure",
        reason: "Adjust tool groups or overrides if a needed tool is hidden.",
      },
    ],
  };

  return map[tool] ?? [];
}
