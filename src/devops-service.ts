import { createHash as hashTarget } from "node:crypto";
import { readLogs } from "./log-reader.js";
import { terminalRequest } from "./terminal.js";
import fs from "node:fs/promises";
import { CommandOperations } from "./command-operations.js";
import { domainRegistration } from "./domain-registration.js";
import { filesystemUsage, ROOT_DISK_COMMAND, rootDiskUsage } from "./filesystem-usage.js";
import { FileTransfers } from "./file-transfer.js";
import { recoveryCatalog, recoveryRun } from "./recovery.js";
import { runtimeMaintenance, runtimeRepairParameters } from "./runtime-repair.js";
import { alertOperation, type AlertAction } from "./alert-operations.js";
import path from "node:path";

import type { AppConfig } from "./config.js";
import { AgentsFileManager, validateStandId } from "./agents-file.js";
import { CLAUDE_BRIDGE_FILE, CLAUDE_BRIDGE_IMPORTS, listClaudeImports } from "./claude-bridge.js";
import { SshSessionManager } from "./ssh-manager.js";
import type {
  AlertLevel,
  CommandExecutor,
  ConnectionInfo,
  ConnectionConfig,
  ExecutionMode,
  ParsedRunbookMetadata,
  RemoteCommandResult,
} from "./types.js";
import { parseAuthRef } from "./auth.js";
import { parseServerReadAuth, withServerReadAuth, type ServerReadAuth } from "./server-read-auth.js";
import { normalizeSshHostFingerprint } from "./ssh-host-key.js";
import { assertNonCatastrophicShellCommand, assertReadOnlyShellCommand } from "./command-policy.js";
import {
  nowIso,
  parseKeyValueLines,
  parsePort,
  parseTargetHostPort,
  quoteShellArg,
  redactDiagnosticText,
  truncate,
  writeMarkdownFile,
} from "./utils.js";

export interface ToolResult {
  ok: boolean;
  changed: boolean;
  summary: string;
  data?: unknown;
  warnings?: string[];
  next?: Array<{ tool: string; reason: string }>;
}

interface SnapshotData {
  generatedAt: string;
  alerts: Array<{ level: AlertLevel; reason: string }>;
  nginx: {
    status: string;
    configTestOk: boolean;
    fiveXxCount: number | null;
  };
  pm2: {
    available: boolean;
    processCount: number | null;
    raw: string;
  };
  docker: {
    available: boolean;
    containers: string[];
  };
  resources: {
    uptime: string;
    load: string;
    diskRoot: string;
    memory: string;
  };
  checks: {
    redis: unknown;
    postgres: unknown;
    mongo: unknown;
    smtp: unknown;
  };
}

interface NginxLayout {
  configRoot: string;
  sitesAvailableDir: string | null;
  sitesEnabledDir: string | null;
  confDDir: string;
  errorLogPath: string;
  accessLogPath: string;
}

interface DbCheckResult {
  kind: "redis" | "postgres" | "mongo";
  ok: boolean;
  status: "ok" | "warn";
  target: string;
  evidence: string[];
  hints: string[];
}

interface PostgresProfile {
  name: string;
  host: string;
  port: number;
  user: string;
  database: string;
  password?: string;
  serverReadAuth?: ServerReadAuth;
}

interface MongoProfile {
  name: string;
  host: string;
  port: number;
  user?: string;
  authDb: string;
  database: string;
  tls: boolean;
  password?: string;
}

interface RedisProfile {
  name: string;
  host: string;
  port: number;
  user?: string;
  db: number;
  password?: string;
  serverReadAuth?: ServerReadAuth;
}

type PackageManagerKind = "apt" | "dnf" | "yum" | "apk" | "brew" | "unknown";
type DiagnosticsProfileId =
  | "full"
  | "pm2-crash-loop"
  | "high-load"
  | "logs"
  | "disk-growth"
  | "network-availability"
  | "security-suspicion"
  | "malware";

interface DiagnosticsPackage {
  id: string;
  title: string;
  category: "performance" | "security" | "forensics" | "observability" | "base";
  description: string;
  executables: string[];
  osPackages: Partial<Record<PackageManagerKind, string[]>>;
  gitRepo?: string;
  sourceUrl?: string;
  mirrorFamilies: Array<"apt" | "rpm" | "apk" | "git" | "source">;
  scanCommand?: string;
}

interface LinuxPlatform {
  id: string;
  idLike: string;
  versionId: string;
  versionCodename: string;
  arch: string;
  packageManager: PackageManagerKind;
  configuredMirrors: string[];
}

interface MirrorCandidate {
  url: string;
  source: "custom" | "configured" | "known" | "package-source";
  family: "apt" | "rpm" | "apk" | "git" | "source";
  region: string;
  probePath?: string;
}

interface MirrorProbeResult extends MirrorCandidate {
  ok: boolean;
  status: string;
  latencyMs: number | null;
}

interface DiagnosticSection {
  name: string;
  command: string;
  ok: boolean;
  code: number | null;
  durationMs: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
}

interface DiagnosticCommandSpec {
  name: string;
  command: string;
  sudo?: boolean;
  timeoutMs?: number;
}

interface DiagnosticsBundle {
  id: string;
  kind: string;
  generatedAt: string;
  host: string;
  target?: string;
  sections: DiagnosticSection[];
  analysis: DiagnosticsAnalysis;
}

interface DiagnosticsAnalysis {
  confidence: "low" | "medium" | "high";
  findings: Array<{ severity: AlertLevel; title: string; evidence: string }>;
  probableCauses: string[];
  recommendedActions: string[];
  missingPackages: string[];
}

const DIAGNOSTIC_PROFILES: Array<{
  id: DiagnosticsProfileId;
  title: string;
  description: string;
  recommendedPackages: string[];
}> = [
  {
    id: "full",
    title: "Full host incident bundle",
    description:
      "Broad evidence collection across resources, logs, PM2, Docker, nginx, security persistence and malware scanner availability.",
    recommendedPackages: ["sysstat", "lsof", "clamav", "rkhunter", "chkrootkit", "lynis", "uac"],
  },
  {
    id: "pm2-crash-loop",
    title: "PM2 crash-loop/root-cause profile",
    description: "PM2 jlist/describe/logs plus ports, OOM, journal and deployment/package hints.",
    recommendedPackages: ["lsof", "sysstat"],
  },
  {
    id: "high-load",
    title: "High load and noisy-neighbor profile",
    description: "Timed CPU, memory, IO, network and Docker sampling with process attribution.",
    recommendedPackages: ["sysstat", "iotop", "glances", "netdata"],
  },
  {
    id: "logs",
    title: "Correlated logs profile",
    description:
      "Journal, nginx, PM2, Docker, auth, kernel, package-manager and cron logs for a chosen time window.",
    recommendedPackages: ["journalctl", "lsof"],
  },
  {
    id: "disk-growth",
    title: "Disk growth and inode profile",
    description:
      "Disk usage, inode usage, largest directories, journald/docker/pm2/nginx log growth and deleted-open files.",
    recommendedPackages: ["lsof"],
  },
  {
    id: "network-availability",
    title: "Network/listener/routing profile",
    description: "Listeners, sockets, nginx upstreams, DNS/curl timing, firewall and certificate evidence.",
    recommendedPackages: ["lsof"],
  },
  {
    id: "security-suspicion",
    title: "Security suspicion profile",
    description:
      "Read-only persistence, auth, SSH key, sudoer, listener, SUID, temp executable and recent-file triage.",
    recommendedPackages: ["rkhunter", "chkrootkit", "lynis", "uac", "osquery"],
  },
  {
    id: "malware",
    title: "Malware/rootkit/IOC scanner profile",
    description:
      "Runs installed scanners when available and returns exact package install path for missing engines.",
    recommendedPackages: ["clamav", "rkhunter", "chkrootkit", "lynis", "loki", "maldet", "yara"],
  },
];

const DIAGNOSTICS_PACKAGES: DiagnosticsPackage[] = [
  {
    id: "sysstat",
    title: "sysstat",
    category: "performance",
    description: "pidstat/iostat/mpstat/sar collectors for CPU, process, IO and historical load analysis.",
    executables: ["pidstat", "iostat", "mpstat", "sar"],
    osPackages: { apt: ["sysstat"], dnf: ["sysstat"], yum: ["sysstat"], apk: ["sysstat"] },
    mirrorFamilies: ["apt", "rpm", "apk"],
  },
  {
    id: "lsof",
    title: "lsof",
    category: "base",
    description: "Open file/socket/deleted-file attribution for disk leaks and listener investigations.",
    executables: ["lsof"],
    osPackages: { apt: ["lsof"], dnf: ["lsof"], yum: ["lsof"], apk: ["lsof"] },
    mirrorFamilies: ["apt", "rpm", "apk"],
  },
  {
    id: "iotop",
    title: "iotop",
    category: "performance",
    description: "Per-process disk IO visibility. Requires kernel/accounting support and often sudo.",
    executables: ["iotop"],
    osPackages: { apt: ["iotop"], dnf: ["iotop"], yum: ["iotop"], apk: ["iotop"] },
    mirrorFamilies: ["apt", "rpm", "apk"],
  },
  {
    id: "glances",
    title: "Glances",
    category: "observability",
    description:
      "Cross-platform live system metrics collector useful for interactive follow-up after load.diagnose.",
    executables: ["glances"],
    osPackages: { apt: ["glances"], dnf: ["glances"], yum: ["glances"], apk: ["glances"] },
    mirrorFamilies: ["apt", "rpm", "apk"],
  },
  {
    id: "netdata",
    title: "Netdata",
    category: "observability",
    description: "Real-time host observability agent. Use when continuous metrics are needed after triage.",
    executables: ["netdata"],
    osPackages: { apt: ["netdata"], dnf: ["netdata"], yum: ["netdata"], apk: ["netdata"] },
    mirrorFamilies: ["apt", "rpm", "apk"],
  },
  {
    id: "clamav",
    title: "ClamAV",
    category: "security",
    description: "Antivirus scanner engine for malware.scan engine=clamav.",
    executables: ["clamscan"],
    osPackages: {
      apt: ["clamav", "clamav-freshclam"],
      dnf: ["clamav", "clamav-update"],
      yum: ["clamav", "clamav-update"],
      apk: ["clamav", "clamav-libunrar"],
    },
    mirrorFamilies: ["apt", "rpm", "apk"],
    scanCommand: "clamscan",
  },
  {
    id: "rkhunter",
    title: "rkhunter",
    category: "security",
    description: "Rootkit and suspicious-system-state checker for malware.scan engine=rkhunter.",
    executables: ["rkhunter"],
    osPackages: { apt: ["rkhunter"], dnf: ["rkhunter"], yum: ["rkhunter"], apk: ["rkhunter"] },
    mirrorFamilies: ["apt", "rpm", "apk"],
    scanCommand: "rkhunter --check --skip-keypress --report-warnings-only",
  },
  {
    id: "chkrootkit",
    title: "chkrootkit",
    category: "security",
    description: "Classic rootkit checker for malware.scan engine=chkrootkit.",
    executables: ["chkrootkit"],
    osPackages: { apt: ["chkrootkit"], dnf: ["chkrootkit"], yum: ["chkrootkit"], apk: ["chkrootkit"] },
    mirrorFamilies: ["apt", "rpm", "apk"],
    scanCommand: "chkrootkit",
  },
  {
    id: "lynis",
    title: "Lynis",
    category: "security",
    description:
      "Security auditing and hardening triage tool for malware.scan engine=lynis and security.triage follow-up.",
    executables: ["lynis"],
    osPackages: { apt: ["lynis"], dnf: ["lynis"], yum: ["lynis"], apk: ["lynis"] },
    mirrorFamilies: ["apt", "rpm", "apk"],
    scanCommand: "lynis audit system --quick --no-colors",
  },
  {
    id: "yara",
    title: "YARA",
    category: "security",
    description: "Pattern-matching scanner foundation for custom IOC runbooks.",
    executables: ["yara"],
    osPackages: { apt: ["yara"], dnf: ["yara"], yum: ["yara"], apk: ["yara"] },
    mirrorFamilies: ["apt", "rpm", "apk"],
  },
  {
    id: "osquery",
    title: "osquery",
    category: "forensics",
    description: "SQL interface over host state. If unavailable in OS repos, use an approved internal mirror/repo.",
    executables: ["osqueryi"],
    osPackages: { apt: ["osquery"], dnf: ["osquery"], yum: ["osquery"] },
    mirrorFamilies: ["apt", "rpm"],
  },
  {
    id: "wazuh-agent",
    title: "Wazuh Agent",
    category: "security",
    description:
      "Endpoint security agent. Installation should normally use an organization-approved Wazuh repository mirror.",
    executables: ["wazuh-control"],
    osPackages: { apt: ["wazuh-agent"], dnf: ["wazuh-agent"], yum: ["wazuh-agent"] },
    mirrorFamilies: ["apt", "rpm"],
  },
  {
    id: "loki",
    title: "Loki IOC scanner",
    category: "forensics",
    description: "Neo23x0 Loki IOC scanner installed as a git/source tool under /opt/devops-mcp-tools by default.",
    executables: ["loki.py"],
    osPackages: {},
    gitRepo: "https://github.com/Neo23x0/Loki.git",
    mirrorFamilies: ["git"],
    scanCommand: "python3 loki.py --noprocscan",
  },
  {
    id: "maldet",
    title: "Linux Malware Detect",
    category: "security",
    description: "Linux Malware Detect source installer. Prefer trusted internal mirror for sourceUrl.",
    executables: ["maldet", "maldet.sh"],
    osPackages: {},
    sourceUrl: "https://www.rfxn.com/downloads/maldetect-current.tar.gz",
    mirrorFamilies: ["source"],
    scanCommand: "maldet --scan-all",
  },
  {
    id: "uac",
    title: "UAC live response collector",
    category: "forensics",
    description: "Unix-like Artifacts Collector installed as a git/source tool for deep forensic bundles.",
    executables: ["uac"],
    osPackages: {},
    gitRepo: "https://github.com/tclahr/uac.git",
    mirrorFamilies: ["git"],
  },
  {
    id: "unix_collector",
    title: "unix_collector",
    category: "forensics",
    description: "Unix forensic collector installed as a git/source tool.",
    executables: ["unix_collector.sh"],
    osPackages: {},
    gitRepo: "https://github.com/op7ic/unix_collector.git",
    mirrorFamilies: ["git"],
  },
  {
    id: "lbftt",
    title: "Linux Baseline and Forensic Triage Tool",
    category: "forensics",
    description: "Baseline and forensic triage scripts installed as a git/source tool.",
    executables: ["lbftt.sh", "linux_baseline.sh"],
    osPackages: {},
    gitRepo: "https://github.com/jgasmussen/Linux-Baseline-and-Forensic-Triage-Tool.git",
    mirrorFamilies: ["git"],
  },
];

export class DevopsService {
  /** Control an autonomous alert runtime through the already-authorized stand transport. */
  public async alerts(args: Record<string, unknown>, action: AlertAction): Promise<ToolResult> {
    if (action !== "inspect" && this.config.safeMode)
      throw new Error("Alert changes require standard safety mode.");
    return alertOperation(action, args, {
      workspaceRoot: this.config.rootDir,
      withStand: (stand, run) => this.withSsh(stand, run),
    });
  }
  public async runtimeMaintenance(args: Record<string, unknown>, repair: boolean): Promise<ToolResult> {
    const parameters = runtimeRepairParameters(args, repair);
    if (repair && this.config.safeMode) throw new Error("Runtime repair requires standard safety mode");
    return this.withSsh(String(parameters.stand), (ssh) => runtimeMaintenance(ssh, parameters, repair));
  }
  constructor(
    private readonly config: AppConfig,
    private readonly agentsFile: AgentsFileManager,
    private readonly sshManager: SshSessionManager,
  ) {}

  public async doctor(args: Record<string, unknown> = {}): Promise<ToolResult> {
    const stand = this.extractStand(args);
    const checks: Array<{ name: string; status: "ok" | "warn" | "fail"; detail: string }> = [];
    const warnings: string[] = [];

    const bootstrap = await this.agentsFile.readBootstrapState();
    checks.push({
      name: "bootstrap",
      status: bootstrap.installed ? "ok" : "fail",
      detail: bootstrap.installed
        ? `installed via ${bootstrap.source ?? "unknown"} (${bootstrap.filePath ?? "unknown path"})`
        : "not installed; call devops.install",
    });

    // Claude Code only sees AGENTS.md through a CLAUDE.md import; Codex reads it natively.
    const claudeBridgePath = path.join(path.dirname(path.resolve(this.agentsFile.path())), CLAUDE_BRIDGE_FILE);
    const claudeBridgeContent = await fs.readFile(claudeBridgePath, "utf8").catch(() => null);
    const claudeBridgeImports =
      claudeBridgeContent === null ? new Set<string>() : listClaudeImports(claudeBridgeContent);
    const claudeBridgeMissing = CLAUDE_BRIDGE_IMPORTS.filter((entry) => !claudeBridgeImports.has(entry));
    checks.push({
      name: "claude_bridge",
      status: claudeBridgeContent === null || claudeBridgeMissing.length > 0 ? "warn" : "ok",
      detail:
        claudeBridgeContent === null
          ? `${claudeBridgePath} is missing; Claude Code will not see AGENTS.md — run devops.install force=true`
          : claudeBridgeMissing.length > 0
            ? `${claudeBridgePath} lacks ${claudeBridgeMissing.join(", ")} — run devops.install force=true`
            : `${claudeBridgePath} imports ${CLAUDE_BRIDGE_IMPORTS.join(", ")}`,
    });

    const runbooksStat = await fs.stat(this.config.runbooksDir).catch(() => null);
    checks.push({
      name: "runbooks",
      status: runbooksStat?.isDirectory() ? "ok" : "warn",
      detail: runbooksStat?.isDirectory() ? this.config.runbooksDir : "runbooks directory is missing",
    });

    let inventoryStand = "default";
    try {
      inventoryStand = (await this.resolveStandName(stand)) || "default";
    } catch {
      inventoryStand = stand || "default";
    }
    const inventory = (await this.agentsFile.readInventorySection(inventoryStand)) ?? "";
    const inventoryRefresh = inventory.match(/^_last_refresh_:\s*(.+)$/m)?.[1]?.trim() ?? "never";
    const inventoryTime = Date.parse(inventoryRefresh);
    const inventoryStale =
      inventoryRefresh === "never" ||
      !Number.isFinite(inventoryTime) ||
      Date.now() - inventoryTime > 24 * 60 * 60 * 1000;
    checks.push({
      name: "inventory",
      status: inventoryStale ? "warn" : "ok",
      detail: `stand=${inventoryStand}, _last_refresh_: ${inventoryRefresh}${inventoryStale ? " (missing, invalid, or older than 24h)" : ""}`,
    });

    let connectionConfig: ConnectionConfig | null = null;
    try {
      connectionConfig = await this.resolveConnectionConfig(stand);
      checks.push({
        name: "connection_config",
        status: "ok",
        detail:
          connectionConfig.mode === "local"
            ? `local as ${connectionConfig.connection.user}`
            : `${connectionConfig.connection.user}@${connectionConfig.connection.host}:${connectionConfig.connection.port}`,
      });

      const auth = connectionConfig.auth;
      if (connectionConfig.mode === "local") {
        checks.push({ name: "ssh_secret", status: "ok", detail: "not applicable for local execution" });
      } else if (auth.kind === "env") {
        const value = process.env[auth.name];
        checks.push({
          name: "ssh_secret",
          status: value && value.trim() !== "" ? "ok" : "fail",
          detail:
            value && value.trim() !== "" ? `env:${auth.name} is present` : `env:${auth.name} is missing or empty`,
        });
      } else {
        checks.push({ name: "ssh_secret", status: "ok", detail: `auth kind: ${auth.kind}` });
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      checks.push({ name: "connection_config", status: "fail", detail: message });
      warnings.push(message);
    }

    if (connectionConfig) {
      try {
        await this.sshManager.withSsh(connectionConfig, async (ssh) => {
          const probe = await ssh.exec("printf devops-mcp-ok");
          checks.push({
            name: "executor",
            status: probe.ok && probe.stdout.includes("devops-mcp-ok") ? "ok" : "fail",
            detail: probe.ok
              ? "command execution works"
              : probe.stderr || probe.stdout || "command execution failed",
          });

          const sudoNoPassword = await ssh.exec("sudo -n true 2>/dev/null");
          if (sudoNoPassword.ok) {
            checks.push({ name: "sudo", status: "ok", detail: "NOPASSWD sudo works" });
            return;
          }

          const sudoWithFallback = await ssh.execWithSudoFallback(`[ "$(id -u)" = "0" ]`);
          checks.push({
            name: "sudo",
            status: sudoWithFallback.ok ? "ok" : "warn",
            detail: sudoWithFallback.ok
              ? "password-backed sudo works through non-interactive stdin"
              : "sudo is unavailable; set DEVOPS_SUDO_PASSWORD, reuse SSH password auth, or configure NOPASSWD",
          });
        });
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        checks.push({ name: "executor", status: "fail", detail: message });
        warnings.push(message);
      }
    }

    const failed = checks.filter((check) => check.status === "fail");
    const warned = checks.filter((check) => check.status === "warn");
    return {
      ok: failed.length === 0,
      changed: false,
      summary: `Doctor completed: ${failed.length} failed, ${warned.length} warnings.`,
      data: {
        stand: stand ?? null,
        safe_mode: this.config.safeMode,
        db_write_enabled: !this.config.safeMode,
        checks,
      },
      warnings: [...warnings, ...warned.map((check) => `${check.name}: ${check.detail}`)],
    };
  }

  public async remoteTerminal(args: Record<string, unknown>): Promise<ToolResult> {
    if (this.config.safeMode || process.env.DEVOPS_ONCALL === "true")
      throw new Error("Terminal disabled in this profile.");
    const stand = await this.resolveStandName(this.requireString(args.stand, "stand"));
    const connection = await this.resolveConnectionConfig(stand);
    return this.sshManager.withSsh(connection, (executor) =>
      terminalRequest(executor, connection, stand, this.config.rootDir, args),
    );
  }

  private targetIdentity(target: ConnectionConfig): string {
    return hashTarget("sha256")
      .update(JSON.stringify([target.mode, target.connection, target.hostFingerprint]))
      .digest("hex");
  }

  private commandOperations?: CommandOperations;
  private get operations(): CommandOperations {
    return (this.commandOperations ??= new CommandOperations(
      path.join(this.config.reportsDir, "operations"),
      (stand, fn) => this.withSsh(stand, fn),
      this.config.maxOutputChars,
      async (stand) => {
        const c = await this.resolveConnectionConfig(stand);
        return {
          execution: c.mode,
          login: c.connection.user,
          target: this.targetIdentity(c),
        };
      },
    ));
  }

  public async opsExec(args: Record<string, unknown>, legacyTimeout?: number): Promise<ToolResult> {
    if (this.config.safeMode)
      return {
        ok: false,
        changed: false,
        summary: "Command execution is disabled by the explicitly selected read-only session mode.",
      };
    const stand = await this.resolveStandName(this.extractStand(args));
    return this.operations.execute({ ...args, stand }, legacyTimeout);
  }
  public async logsRead(args: Record<string, unknown>): Promise<ToolResult> {
    if (this.config.safeMode || process.env.DEVOPS_ONCALL === "true")
      throw new Error("Arbitrary log access is disabled in this profile.");
    if (args.stand !== undefined && (typeof args.stand !== "string" || !args.stand.trim()))
      throw new Error("Invalid stand. Supply a non-empty profile name or omit it.");
    const stand = await this.resolveStandName(this.extractStand(args));
    const target = await this.resolveConnectionConfig(stand);
    return this.sshManager.withSsh(target, async (ssh) => {
      const result = await readLogs(ssh, { ...args, stand }, this.targetIdentity(target));
      return {
        ...result,
        data: { ...(result.data as object), stand, execution: target.mode, login: target.connection.user },
      };
    });
  }

  public async opsCleanup(args: Record<string, unknown>): Promise<ToolResult> {
    if (this.config.safeMode || process.env.DEVOPS_ONCALL === "true")
      throw new Error("Job cleanup disabled in this profile.");
    return this.operations.cleanup(args);
  }

  public async opsCancel(args: Record<string, unknown>): Promise<ToolResult> {
    if (this.config.safeMode || process.env.DEVOPS_ONCALL === "true")
      throw new Error("Job cancellation disabled in this profile.");
    return this.operations.cancel(args);
  }
  public async opsStatus(args: Record<string, unknown>): Promise<ToolResult> {
    return this.operations.status(args);
  }
  public async opsOutput(args: Record<string, unknown>): Promise<ToolResult> {
    return this.operations.output(args);
  }
  public async filesTransfer(args: Record<string, unknown>, direction: "upload" | "download"): Promise<ToolResult> {
    const stand = await this.resolveStandName(this.extractStand(args));
    return new FileTransfers(this.config.rootDir, (name, fn) => this.withSsh(name, fn)).transfer(
      { ...args, stand },
      direction,
    );
  }
  public async filesInspect(args: Record<string, unknown>): Promise<ToolResult> {
    const stand = await this.resolveStandName(this.extractStand(args));
    return new FileTransfers(this.config.rootDir, (name, fn) => this.withSsh(name, fn)).inspect({ ...args, stand });
  }

  public async opsRun(args: Record<string, unknown>): Promise<ToolResult> {
    // Explicit read-only/on-call sessions retain their existing diagnostic contract.
    // Standard operator sessions have the same complete shell as ops.exec.
    if (!this.config.safeMode && process.env.DEVOPS_ONCALL !== "true") return this.opsLegacy(args);

    const command = this.requireString(args.command, "command");
    const sudo = args.sudo === true;
    const timeoutMs = this.parseCommandTimeout(args.timeout_ms, this.config.commandTimeoutMs);
    const stand = this.extractStand(args);
    this.assertOpsCommandAllowed(command, false);

    return this.withSsh(stand, async (ssh) => {
      const run = sudo
        ? await ssh.execWithSudoFallback(command, { timeoutMs })
        : await ssh.exec(command, { timeoutMs });
      return {
        ok: run.ok,
        changed: false,
        summary: run.ok ? "ops.run completed." : "ops.run failed.",
        data: {
          command,
          sudo,
          stdout: run.stdout,
          stderr: run.stderr,
          code: run.code,
          timed_out: run.timedOut,
        },
      };
    });
  }

  public async opsApply(args: Record<string, unknown>): Promise<ToolResult> {
    return this.opsLegacy(args);
  }

  private async opsLegacy(args: Record<string, unknown>): Promise<ToolResult> {
    if (args.operation_id !== undefined || args.wait_ms !== undefined || args.background === true)
      return this.opsExec(args, this.config.commandTimeoutMs);
    if (this.config.safeMode)
      return {
        ok: false,
        changed: false,
        summary: "Command execution is disabled by the explicitly selected read-only session mode.",
      };
    let command = this.requireString(args.command, "command");
    if (args.cwd !== undefined)
      command = `cd ${quoteShellArg(this.requireString(args.cwd, "cwd"))} || exit $?;\n${command}`;
    if (args.env !== undefined) {
      if (!args.env || typeof args.env !== "object" || Array.isArray(args.env))
        throw new Error("env must map variable names to string values.");
      const entries = Object.entries(args.env);
      if (entries.some(([key, value]) => !/^[A-Za-z_][A-Za-z0-9_]*$/.test(key) || typeof value !== "string"))
        throw new Error("env must map variable names to string values.");
      command =
        entries.map(([key, value]) => `export ${key}=${quoteShellArg(value as string)}`).join("\n") +
        "\n" +
        command;
    }
    if (args.shell !== undefined)
      command = `${quoteShellArg(this.requireString(args.shell, "shell"))} -c ${quoteShellArg(command)}`;
    if (args.user !== undefined)
      command = `sudo -n -H -u ${quoteShellArg(this.requireString(args.user, "user"))} -- sh -c ${quoteShellArg(command)}`;
    if (args.stdin !== undefined && typeof args.stdin !== "string") throw new Error("stdin must be a string.");
    const timeoutMs = Number(args.timeout_ms ?? this.config.commandTimeoutMs);
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 0)
      throw new Error("timeout_ms must be a non-negative integer.");
    const stand = await this.resolveStandName(this.extractStand(args));
    const target = await this.resolveConnectionConfig(stand);
    return this.sshManager.withSsh(target, async (ssh) => {
      const maxOutputChars = args.output_chars ?? this.config.maxOutputChars;
      if (typeof maxOutputChars !== "number" || !Number.isSafeInteger(maxOutputChars) ||
          maxOutputChars < 4 || maxOutputChars > 200_000)
        throw new Error("output_chars must be an integer from 4 to 200000.");
      const outputView = args.output_view ?? "head_tail";
      if (outputView !== "head" && outputView !== "head_tail")
        throw new Error("output_view must be head or head_tail.");
      const options = { timeoutMs, stdin: args.stdin as string | undefined, maxOutputChars, outputView } as const;
      const run =
        args.sudo === true ? await ssh.execWithSudoFallback(command, options) : await ssh.exec(command, options);
      return {
        ok: run.ok,
        changed: false,
        summary: run.ok
          ? "Command completed."
          : `Command failed (exit=${run.code}${run.timedOut ? ", timed out" : ""}).`,
        next: run.stdoutOmitted || run.stderrOmitted
          ? [{ tool: "logs.read", reason: "Output was omitted and not saved. Query the source if available. Never replay a mutation to recover output." }]
          : [],
        data: {
          stand,
          execution: target.mode,
          login: target.connection.user,
          stdout: run.stdout,
          stderr: run.stderr,
          code: run.code,
          timed_out: run.timedOut,
          effects: "unknown",
          execution_mode: "synchronous",
          stdout_truncated: Boolean(run.stdoutOmitted),
          stderr_truncated: Boolean(run.stderrOmitted),
          ...(run.stdoutOmitted ? { stdout_omitted_chars: run.stdoutOmitted } : {}),
          ...(run.stderrOmitted ? { stderr_omitted_chars: run.stderrOmitted } : {}),
        },
      };
    });
  }

  public async postgresListDatabases(args: Record<string, unknown> = {}): Promise<ToolResult> {
    const dbProfile = this.extractDbProfile(args);
    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const pg = await this.resolvePostgresProfile(stand, dbProfile);
      const sql = "SELECT datname FROM pg_database WHERE datistemplate = false ORDER BY 1;";
      const run = await this.execPsqlJson(ssh, pg, sql, { connectDb: "postgres", maxRows: 200 });
      const databases = Array.isArray(run.json)
        ? run.json.map((value) => String((value as any)?.datname ?? value))
        : [];
      return {
        ok: run.ok,
        changed: false,
        summary: run.ok ? `Postgres databases listed: ${databases.length}.` : "Failed to list Postgres databases.",
        data: {
          stand: stand ?? null,
          profile: { name: pg.name, host: pg.host, port: pg.port, user: pg.user, database: pg.database },
          databases,
          stdout: run.stdout,
          stderr: run.stderr,
        },
      };
    });
  }

  public async postgresListRoles(args: Record<string, unknown> = {}): Promise<ToolResult> {
    const dbProfile = this.extractDbProfile(args);
    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const pg = await this.resolvePostgresProfile(stand, dbProfile);
      const sql = "SELECT rolname FROM pg_roles ORDER BY 1;";
      const run = await this.execPsqlJson(ssh, pg, sql, { connectDb: "postgres", maxRows: 500 });
      const roles = Array.isArray(run.json)
        ? run.json.map((value) => String((value as any)?.rolname ?? value))
        : [];
      return {
        ok: run.ok,
        changed: false,
        summary: run.ok ? `Postgres roles listed: ${roles.length}.` : "Failed to list Postgres roles.",
        data: {
          stand: stand ?? null,
          profile: { name: pg.name, host: pg.host, port: pg.port, user: pg.user, database: pg.database },
          roles,
          stdout: run.stdout,
          stderr: run.stderr,
        },
      };
    });
  }

  public async postgresQuery(args: Record<string, unknown>): Promise<ToolResult> {
    const dbProfile = this.extractDbProfile(args);
    const query = this.requireString(args.query, "query");
    const database = typeof args.database === "string" && args.database.trim() ? args.database.trim() : "";
    const maxRowsRaw =
      typeof args.max_rows === "number" ? args.max_rows : Number.parseInt(String(args.max_rows ?? "50"), 10);
    const maxRows = Number.isFinite(maxRowsRaw) ? Math.min(200, Math.max(1, Math.trunc(maxRowsRaw))) : 50;

    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const pg = await this.resolvePostgresProfile(stand, dbProfile);
      this.assertSqlReadOnly(query);
      const wrapped = `SELECT * FROM (${query}) AS t LIMIT ${maxRows};`;
      const run = await this.execPsqlJson(ssh, pg, wrapped, { connectDb: database || undefined, maxRows });
      return {
        ok: run.ok,
        changed: false,
        summary: run.ok ? `Postgres query executed (rows <= ${maxRows}).` : "Postgres query failed.",
        data: {
          stand: stand ?? null,
          profile: { name: pg.name, host: pg.host, port: pg.port, user: pg.user, database: pg.database },
          connect_db: database || pg.database,
          rows: run.json ?? [],
          stdout: run.stdout,
          stderr: run.stderr,
        },
      };
    });
  }

  public async postgresTableSample(args: Record<string, unknown>): Promise<ToolResult> {
    const dbProfile = this.extractDbProfile(args);
    const schema = typeof args.schema === "string" && args.schema.trim() ? args.schema.trim() : "public";
    const table = this.requireString(args.table, "table");
    const database = typeof args.database === "string" && args.database.trim() ? args.database.trim() : "";
    const limitRaw = typeof args.limit === "number" ? args.limit : Number.parseInt(String(args.limit ?? "25"), 10);
    const limit = Number.isFinite(limitRaw) ? Math.min(200, Math.max(1, Math.trunc(limitRaw))) : 25;

    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const pg = await this.resolvePostgresProfile(stand, dbProfile);
      const schemaIdent = this.requireSqlIdent(schema, "schema");
      const tableIdent = this.requireSqlIdent(table, "table");
      const sql = `SELECT * FROM ${this.pgIdent(schemaIdent)}.${this.pgIdent(tableIdent)} LIMIT ${limit};`;
      const run = await this.execPsqlJson(ssh, pg, sql, { connectDb: database || undefined, maxRows: limit });
      return {
        ok: run.ok,
        changed: false,
        summary: run.ok
          ? `Sampled ${schemaIdent}.${tableIdent} (limit ${limit}).`
          : `Failed to sample ${schemaIdent}.${tableIdent}.`,
        data: {
          stand: stand ?? null,
          profile: { name: pg.name, host: pg.host, port: pg.port, user: pg.user, database: pg.database },
          connect_db: database || pg.database,
          schema: schemaIdent,
          table: tableIdent,
          rows: run.json ?? [],
          stdout: run.stdout,
          stderr: run.stderr,
        },
      };
    });
  }

  public async postgresCreateDatabase(args: Record<string, unknown>): Promise<ToolResult> {
    const dbProfile = this.extractDbProfile(args);
    this.requireDbWrite(args.confirm, "postgres.create_database");
    const database = this.requireSqlIdent(this.requireString(args.database, "database"), "database");
    const owner =
      typeof args.owner === "string" && args.owner.trim() ? this.requireSqlIdent(args.owner.trim(), "owner") : null;

    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const pg = await this.resolvePostgresProfile(stand, dbProfile);
      const sql = `CREATE DATABASE ${this.pgIdent(database)}${owner ? ` OWNER ${this.pgIdent(owner)}` : ""};`;
      const run = await this.execPsql(ssh, pg, sql, { connectDb: "postgres" });
      return {
        ok: run.ok,
        changed: run.ok,
        summary: run.ok ? `Database created: ${database}.` : `Failed to create database: ${database}.`,
        data: {
          stand: stand ?? null,
          profile: { name: pg.name, host: pg.host, port: pg.port, user: pg.user, database: pg.database },
          database,
          owner,
          stdout: run.stdout,
          stderr: run.stderr,
        },
      };
    });
  }

  public async postgresCreateUser(args: Record<string, unknown>): Promise<ToolResult> {
    const dbProfile = this.extractDbProfile(args);
    this.requireDbWrite(args.confirm, "postgres.create_user");
    const username = this.requireSqlIdent(this.requireString(args.username, "username"), "username");
    const passwordAuth = this.requireString(args.password_auth, "password_auth");

    const password = this.resolveSecretFromAuth(passwordAuth, "password_auth");

    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const pg = await this.resolvePostgresProfile(stand, dbProfile);
      const sql = [
        "DO $$",
        "BEGIN",
        `  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = ${this.pgLiteral(username)}) THEN`,
        `    CREATE ROLE ${this.pgIdent(username)} LOGIN PASSWORD ${this.pgLiteral(password)};`,
        "  ELSE",
        `    ALTER ROLE ${this.pgIdent(username)} WITH LOGIN PASSWORD ${this.pgLiteral(password)};`,
        "  END IF;",
        "END $$;",
      ].join("\n");

      const run = await this.execPsql(ssh, pg, sql, { connectDb: "postgres" });
      return {
        ok: run.ok,
        changed: run.ok,
        summary: run.ok ? `Role ensured: ${username}.` : `Failed to create/update role: ${username}.`,
        data: {
          stand: stand ?? null,
          profile: { name: pg.name, host: pg.host, port: pg.port, user: pg.user, database: pg.database },
          username,
          stdout: run.stdout,
          stderr: run.stderr,
        },
      };
    });
  }

  public async postgresGrantPreset(args: Record<string, unknown>): Promise<ToolResult> {
    const dbProfile = this.extractDbProfile(args);
    this.requireDbWrite(args.confirm, "postgres.grant");
    const database = this.requireSqlIdent(this.requireString(args.database, "database"), "database");
    const role = this.requireSqlIdent(this.requireString(args.role, "role"), "role");
    const schema =
      typeof args.schema === "string" && args.schema.trim()
        ? this.requireSqlIdent(args.schema.trim(), "schema")
        : "public";
    const preset = typeof args.preset === "string" ? args.preset : "readonly";
    if (!["readonly", "readwrite"].includes(preset)) {
      throw new Error('Field "preset" must be one of: readonly, readwrite.');
    }

    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const pg = await this.resolvePostgresProfile(stand, dbProfile);

      const schemaGrants =
        preset === "readonly"
          ? [
              `GRANT USAGE ON SCHEMA ${this.pgIdent(schema)} TO ${this.pgIdent(role)};`,
              `GRANT SELECT ON ALL TABLES IN SCHEMA ${this.pgIdent(schema)} TO ${this.pgIdent(role)};`,
              `ALTER DEFAULT PRIVILEGES IN SCHEMA ${this.pgIdent(schema)} GRANT SELECT ON TABLES TO ${this.pgIdent(role)};`,
            ].join("\n")
          : [
              `GRANT USAGE ON SCHEMA ${this.pgIdent(schema)} TO ${this.pgIdent(role)};`,
              `GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA ${this.pgIdent(schema)} TO ${this.pgIdent(role)};`,
              `GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA ${this.pgIdent(schema)} TO ${this.pgIdent(role)};`,
              `ALTER DEFAULT PRIVILEGES IN SCHEMA ${this.pgIdent(schema)} GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ${this.pgIdent(role)};`,
              `ALTER DEFAULT PRIVILEGES IN SCHEMA ${this.pgIdent(schema)} GRANT USAGE, SELECT ON SEQUENCES TO ${this.pgIdent(role)};`,
            ].join("\n");

      // Database and schema grants can be issued from the target database, so
      // keep the complete preset in one transaction. A schema failure then
      // rolls CONNECT back instead of returning an ambiguous partial change.
      const grantTransaction = [
        "BEGIN;",
        `GRANT CONNECT ON DATABASE ${this.pgIdent(database)} TO ${this.pgIdent(role)};`,
        schemaGrants,
        "COMMIT;",
      ].join("\n");
      const schemaRun = await this.execPsql(ssh, pg, grantTransaction, { connectDb: database });
      return {
        ok: schemaRun.ok,
        changed: schemaRun.ok,
        summary: schemaRun.ok
          ? `Granted ${preset} on ${database}.${schema} to ${role}.`
          : `Failed to grant on ${database}.${schema}.`,
        data: {
          stand: stand ?? null,
          profile: { name: pg.name, host: pg.host, port: pg.port, user: pg.user, database: pg.database },
          preset,
          database,
          schema,
          role,
          stdout: schemaRun.stdout,
          stderr: schemaRun.stderr,
        },
      };
    });
  }

  public async mongoListDatabases(args: Record<string, unknown> = {}): Promise<ToolResult> {
    const dbProfile = this.extractDbProfile(args);
    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const mongo = await this.resolveMongoProfile(stand, dbProfile);
      const js = `const res = db.getSiblingDB(${JSON.stringify(mongo.authDb)}).adminCommand({ listDatabases: 1 }); print(JSON.stringify(res.databases || []));`;
      const run = await this.execMongoshJson(ssh, mongo, js);
      const databases = Array.isArray(run.json) ? run.json.map((entry) => String((entry as any)?.name ?? "")) : [];
      return {
        ok: run.ok,
        changed: false,
        summary: run.ok ? `MongoDB databases listed: ${databases.length}.` : "Failed to list MongoDB databases.",
        data: {
          stand: stand ?? null,
          profile: {
            name: mongo.name,
            host: mongo.host,
            port: mongo.port,
            user: mongo.user ?? null,
            authDb: mongo.authDb,
            tls: mongo.tls,
          },
          databases,
          stdout: run.stdout,
          stderr: run.stderr,
        },
      };
    });
  }

  public async mongoListCollections(args: Record<string, unknown>): Promise<ToolResult> {
    const dbProfile = this.extractDbProfile(args);
    const database = typeof args.database === "string" && args.database.trim() ? args.database.trim() : "";
    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const mongo = await this.resolveMongoProfile(stand, dbProfile);
      const dbName = database || mongo.database;
      const js = `const names = db.getSiblingDB(${JSON.stringify(dbName)}).getCollectionNames(); print(JSON.stringify(names || []));`;
      const run = await this.execMongoshJson(ssh, mongo, js);
      const collections = Array.isArray(run.json) ? run.json.map((entry) => String(entry)) : [];
      return {
        ok: run.ok,
        changed: false,
        summary: run.ok
          ? `MongoDB collections listed: ${collections.length}.`
          : "Failed to list MongoDB collections.",
        data: {
          stand: stand ?? null,
          profile: {
            name: mongo.name,
            host: mongo.host,
            port: mongo.port,
            user: mongo.user ?? null,
            authDb: mongo.authDb,
            tls: mongo.tls,
          },
          database: dbName,
          collections,
          stdout: run.stdout,
          stderr: run.stderr,
        },
      };
    });
  }

  public async mongoFind(args: Record<string, unknown>): Promise<ToolResult> {
    const dbProfile = this.extractDbProfile(args);
    const database = typeof args.database === "string" && args.database.trim() ? args.database.trim() : "";
    const collection = this.requireString(args.collection, "collection");
    const filterJson =
      typeof args.filter_json === "string" && args.filter_json.trim() ? args.filter_json.trim() : "{}";
    const limitRaw = typeof args.limit === "number" ? args.limit : Number.parseInt(String(args.limit ?? "25"), 10);
    const limit = Number.isFinite(limitRaw) ? Math.min(200, Math.max(1, Math.trunc(limitRaw))) : 25;

    let filter: unknown;
    try {
      filter = JSON.parse(filterJson);
    } catch {
      throw new Error('Field "filter_json" must be valid JSON.');
    }

    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const mongo = await this.resolveMongoProfile(stand, dbProfile);
      const dbName = database || mongo.database;
      const js = [
        `const dbName = ${JSON.stringify(dbName)};`,
        `const col = ${JSON.stringify(collection)};`,
        `const filter = JSON.parse(${JSON.stringify(JSON.stringify(filter))});`,
        `const docs = db.getSiblingDB(dbName).getCollection(col).find(filter).limit(${limit}).toArray();`,
        "print(JSON.stringify(docs || []));",
      ].join("\n");
      const run = await this.execMongoshJson(ssh, mongo, js);
      return {
        ok: run.ok,
        changed: false,
        summary: run.ok ? `MongoDB find executed (limit ${limit}).` : "MongoDB find failed.",
        data: {
          stand: stand ?? null,
          profile: {
            name: mongo.name,
            host: mongo.host,
            port: mongo.port,
            user: mongo.user ?? null,
            authDb: mongo.authDb,
            tls: mongo.tls,
          },
          database: dbName,
          collection,
          filter,
          limit,
          docs: run.json ?? [],
          stdout: run.stdout,
          stderr: run.stderr,
        },
      };
    });
  }

  public async mongoCreateUser(args: Record<string, unknown>): Promise<ToolResult> {
    const dbProfile = this.extractDbProfile(args);
    this.requireDbWrite(args.confirm, "mongo.create_user");
    const database = this.requireString(args.database, "database");
    const username = this.requireString(args.username, "username");
    const passwordAuth = this.requireString(args.password_auth, "password_auth");
    const preset = typeof args.preset === "string" ? args.preset : "readonly";
    if (!["readonly", "readwrite"].includes(preset)) {
      throw new Error('Field "preset" must be one of: readonly, readwrite.');
    }

    const password = this.resolveSecretFromAuth(passwordAuth, "password_auth");

    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const mongo = await this.resolveMongoProfile(stand, dbProfile);
      const roles =
        preset === "readonly" ? [{ role: "read", db: database }] : [{ role: "readWrite", db: database }];
      const js = [
        `const adminDb = ${JSON.stringify(mongo.authDb)};`,
        `const targetDb = ${JSON.stringify(database)};`,
        `const username = ${JSON.stringify(username)};`,
        `const password = ${JSON.stringify(password)};`,
        `const roles = ${JSON.stringify(roles)};`,
        "const adb = db.getSiblingDB(adminDb);",
        // createUser in target db (best practice), authenticated via admin connection
        "const tdb = db.getSiblingDB(targetDb);",
        "try {",
        "  tdb.getUser(username);", // ensure tdb is selected; ignore output
        "} catch (e) {}",
        "try {",
        "  tdb.createUser({ user: username, pwd: password, roles });",
        "  print(JSON.stringify({ ok: true, action: 'created' }));",
        "} catch (e) {",
        "  if (String(e).includes('already exists')) {",
        "    try {",
        "      tdb.updateUser(username, { pwd: password, roles });",
        "      print(JSON.stringify({ ok: true, action: 'updated' }));",
        "    } catch (e2) {",
        "      print(JSON.stringify({ ok: false, error: String(e2) }));",
        "    }",
        "  } else {",
        "    print(JSON.stringify({ ok: false, error: String(e) }));",
        "  }",
        "}",
      ].join("\n");
      const run = await this.execMongoshJson(ssh, mongo, js);
      const ok = run.ok && Boolean((run.json as any)?.ok ?? true);
      return {
        ok,
        changed: ok,
        summary: ok
          ? `MongoDB user ensured: ${username} (${preset} on ${database}).`
          : `Failed to create/update MongoDB user: ${username}.`,
        data: {
          stand: stand ?? null,
          profile: {
            name: mongo.name,
            host: mongo.host,
            port: mongo.port,
            user: mongo.user ?? null,
            authDb: mongo.authDb,
            tls: mongo.tls,
          },
          database,
          username,
          preset,
          result: run.json ?? null,
          stdout: run.stdout,
          stderr: run.stderr,
        },
      };
    });
  }

  public async redisPing(args: Record<string, unknown> = {}): Promise<ToolResult> {
    const dbProfile = this.extractDbProfile(args);
    const dbOverride = this.extractRedisDbOverride(args);
    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const redisBase = await this.resolveRedisProfile(stand, dbProfile);
      const redis = dbOverride === undefined ? redisBase : { ...redisBase, db: dbOverride };
      const run = await this.execRedisCli(ssh, redis, ["PING"]);
      const pong = (run.stdout || "").trim().toUpperCase();
      const ok = run.ok && pong === "PONG";
      return {
        ok,
        changed: false,
        summary: ok ? "Redis ping: PONG." : "Redis ping failed.",
        data: {
          stand: stand ?? null,
          profile: { name: redis.name, host: redis.host, port: redis.port, user: redis.user ?? null, db: redis.db },
          stdout: run.stdout,
          stderr: run.stderr,
        },
      };
    });
  }

  public async redisGet(args: Record<string, unknown>): Promise<ToolResult> {
    const dbProfile = this.extractDbProfile(args);
    const dbOverride = this.extractRedisDbOverride(args);
    const key = this.requireString(args.key, "key");
    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const redisBase = await this.resolveRedisProfile(stand, dbProfile);
      const redis = dbOverride === undefined ? redisBase : { ...redisBase, db: dbOverride };
      const run = await this.execRedisCli(ssh, redis, ["GET", key], { raw: true });
      return {
        ok: run.ok,
        changed: false,
        summary: run.ok ? `Redis GET ok for key=${key}.` : `Redis GET failed for key=${key}.`,
        data: {
          stand: stand ?? null,
          profile: { name: redis.name, host: redis.host, port: redis.port, user: redis.user ?? null, db: redis.db },
          key,
          value: run.ok ? (run.stdout || "").trim() : null,
          stdout: run.stdout,
          stderr: run.stderr,
        },
      };
    });
  }

  public async redisScan(args: Record<string, unknown> = {}): Promise<ToolResult> {
    const dbProfile = this.extractDbProfile(args);
    const dbOverride = this.extractRedisDbOverride(args);
    const cursorRaw = typeof args.cursor === "string" ? args.cursor.trim() : "0";
    const pattern = typeof args.pattern === "string" && args.pattern.trim() ? args.pattern.trim() : "*";
    const countRaw = typeof args.count === "number" ? args.count : Number.parseInt(String(args.count ?? "50"), 10);
    const count = Number.isFinite(countRaw) ? Math.min(1000, Math.max(1, Math.trunc(countRaw))) : 50;

    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const redisBase = await this.resolveRedisProfile(stand, dbProfile);
      const redis = dbOverride === undefined ? redisBase : { ...redisBase, db: dbOverride };
      const run = await this.execRedisCli(
        ssh,
        redis,
        ["SCAN", cursorRaw, "MATCH", pattern, "COUNT", String(count)],
        { raw: true },
      );
      const lines = run.ok
        ? (run.stdout || "")
            .split("\n")
            .map((line) => line.trim())
            .filter(Boolean)
        : [];
      const nextCursor = run.ok ? (lines[0] ?? "0") : null;
      const keys = lines.slice(1);
      return {
        ok: run.ok,
        changed: false,
        summary: run.ok
          ? `Redis SCAN returned ${keys.length} keys (next cursor ${nextCursor}).`
          : "Redis SCAN failed.",
        data: {
          stand: stand ?? null,
          profile: { name: redis.name, host: redis.host, port: redis.port, user: redis.user ?? null, db: redis.db },
          cursor: cursorRaw,
          next_cursor: nextCursor,
          pattern,
          count,
          keys,
          ...(run.ok ? {} : { stdout: run.stdout, stderr: run.stderr }),
        },
      };
    });
  }

  public async redisSet(args: Record<string, unknown>): Promise<ToolResult> {
    const dbProfile = this.extractDbProfile(args);
    const dbOverride = this.extractRedisDbOverride(args);
    this.requireDbWrite(args.confirm, "redis.set");
    const key = this.requireString(args.key, "key");
    const value = this.requireString(args.value, "value");
    const ttlSecRaw =
      typeof args.ttl_seconds === "number"
        ? args.ttl_seconds
        : Number.parseInt(String(args.ttl_seconds ?? "0"), 10);
    const ttlSec = Number.isFinite(ttlSecRaw) ? Math.max(0, Math.trunc(ttlSecRaw)) : 0;

    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const redisBase = await this.resolveRedisProfile(stand, dbProfile);
      const redis = dbOverride === undefined ? redisBase : { ...redisBase, db: dbOverride };
      // redis-cli -x reads the final value from stdin, keeping potentially
      // sensitive data out of the remote shell command and process argv.
      const command = ttlSec > 0 ? ["SETEX", key, String(ttlSec)] : ["SET", key];
      const run = await this.execRedisCli(ssh, redis, command, { raw: true, stdinValue: value });
      return {
        ok: run.ok,
        changed: run.ok,
        summary: run.ok
          ? `Redis ${ttlSec > 0 ? "SETEX" : "SET"} ok for key=${key}.`
          : `Redis SET failed for key=${key}.`,
        data: {
          stand: stand ?? null,
          profile: { name: redis.name, host: redis.host, port: redis.port, user: redis.user ?? null, db: redis.db },
          key,
          ttl_seconds: ttlSec || null,
          stdout: run.stdout,
          stderr: run.stderr,
        },
      };
    });
  }

  public async redisDel(args: Record<string, unknown>): Promise<ToolResult> {
    const dbProfile = this.extractDbProfile(args);
    const dbOverride = this.extractRedisDbOverride(args);
    this.requireDbWrite(args.confirm, "redis.del");
    const key = this.requireString(args.key, "key");
    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const redisBase = await this.resolveRedisProfile(stand, dbProfile);
      const redis = dbOverride === undefined ? redisBase : { ...redisBase, db: dbOverride };
      const run = await this.execRedisCli(ssh, redis, ["DEL", key], { raw: true });
      return {
        ok: run.ok,
        changed: run.ok,
        summary: run.ok ? `Redis DEL ok for key=${key}.` : `Redis DEL failed for key=${key}.`,
        data: {
          stand: stand ?? null,
          profile: { name: redis.name, host: redis.host, port: redis.port, user: redis.user ?? null, db: redis.db },
          key,
          deleted: (run.stdout || "").trim(),
          stdout: run.stdout,
          stderr: run.stderr,
        },
      };
    });
  }

  public async redisCreateUser(args: Record<string, unknown>): Promise<ToolResult> {
    const dbProfile = this.extractDbProfile(args);
    this.requireDbWrite(args.confirm, "redis.create_user");
    const username = this.requireString(args.username, "username");
    if (!/^[A-Za-z0-9_-]+$/.test(username)) {
      throw new Error('Field "username" must match ^[A-Za-z0-9_-]+$.');
    }
    const passwordAuth = this.requireString(args.password_auth, "password_auth");
    const preset = typeof args.preset === "string" ? args.preset : "readonly";
    if (!["readonly", "readwrite"].includes(preset)) {
      throw new Error('Field "preset" must be one of: readonly, readwrite.');
    }
    const keyPattern =
      typeof args.key_pattern === "string" && args.key_pattern.trim() ? args.key_pattern.trim() : "~*";
    if (!/^~[^\s\0]+$/.test(keyPattern)) {
      throw new Error(
        'Field "key_pattern" must be one Redis ACL key pattern beginning with "~" and containing no whitespace.',
      );
    }

    const password = this.resolveSecretFromAuth(passwordAuth, "password_auth");
    if (/\s|\0/.test(password)) {
      throw new Error(
        "The resolved Redis ACL password contains whitespace or a NUL byte, which is unsafe for the redis-cli inline protocol.",
      );
    }
    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const redis = await this.resolveRedisProfile(stand, dbProfile);
      const rules = preset === "readonly" ? ["+@read", "+ping"] : ["+@read", "+@write", "+ping"];
      // SETUSER is incremental by default. Reset first so a previously broad
      // user cannot retain old passwords, key patterns, channels or +@all.
      const line = ["ACL", "SETUSER", username, "reset", "on", `>${password}`, keyPattern, ...rules].join(" ");
      const run = await this.execRedisCliStdin(ssh, redis, line, { raw: true });
      return {
        ok: run.ok,
        changed: run.ok,
        summary: run.ok
          ? `Redis user ensured: ${username} (${preset}).`
          : `Failed to create/update Redis user: ${username}.`,
        data: {
          stand: stand ?? null,
          profile: { name: redis.name, host: redis.host, port: redis.port, user: redis.user ?? null, db: redis.db },
          username,
          preset,
          key_pattern: keyPattern,
          stdout: run.stdout,
          stderr: run.stderr,
        },
      };
    });
  }

  public async standInit(args: Record<string, unknown>): Promise<ToolResult> {
    const execution = this.parseExecutionMode(args.execution);
    const host =
      typeof args.host === "string" && args.host.trim()
        ? args.host.trim()
        : execution === "local"
          ? "localhost"
          : this.requireString(args.host, "host");
    const user =
      typeof args.user === "string" && args.user.trim()
        ? args.user.trim()
        : execution === "local"
          ? process.env.USER || "local"
          : this.requireString(args.user, "user");
    const port = args.port === undefined ? 22 : this.requireNumber(args.port, "port");
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('Field "port" must be an integer between 1 and 65535.');
    }
    const name = typeof args.name === "string" && args.name.trim() ? validateStandId(args.name, "name") : "";
    const auth = typeof args.auth === "string" ? args.auth.trim() : "env:DEVOPS_SSH_PASSWORD";
    const hostFingerprint =
      typeof args.host_fingerprint === "string" && args.host_fingerprint.trim()
        ? normalizeSshHostFingerprint(args.host_fingerprint)
        : undefined;

    await this.agentsFile.ensureExists();
    const updated = await this.agentsFile.upsertConnectionProfile({
      name: name || undefined,
      execution,
      host,
      port,
      user,
      auth,
      hostFingerprint,
    });

    return {
      ok: true,
      changed: updated.changed,
      summary: `Connection profile ${updated.changed ? "updated" : "already current"} in ${path.basename(updated.filePath)} for ${
        name ? `${name} (${execution}, ${user}@${host}:${port})` : `${execution}, ${user}@${host}:${port}`
      }.`,
      data: {
        execution,
        host,
        user,
        port,
        host_fingerprint: hostFingerprint ?? null,
        name: name || null,
        agentsFile: this.agentsFile.path(),
        agentsLocalFile: this.agentsFile.localPath(),
        updatedFile: updated.filePath,
      },
    };
  }

  public async standRefreshInventory(args: Record<string, unknown> = {}): Promise<ToolResult> {
    if (args.all === true) {
      if (typeof args.stand === "string" && args.stand.trim()) {
        throw new Error('stand.refresh_inventory accepts either "stand" or "all=true", not both.');
      }
      const standNames = [
        ...new Set([
          ...Object.keys(this.config.localConfig.stands ?? {}).map((name) => validateStandId(name, "local stand")),
          ...(await this.agentsFile.listStands()),
        ]),
      ].sort((a, b) => a.localeCompare(b));
      if (standNames.length === 0) {
        return this.standRefreshInventory({});
      }

      const refreshed: string[] = [];
      const failures: Array<{ stand: string; error: string }> = [];
      const warnings: string[] = [];
      for (const standName of standNames) {
        try {
          const result = await this.standRefreshInventory({ stand: standName });
          if (result.ok) {
            refreshed.push(standName);
            warnings.push(...(result.warnings ?? []).map((warning) => `${standName}: ${warning}`));
          } else {
            failures.push({ stand: standName, error: result.summary });
          }
        } catch (error) {
          failures.push({ stand: standName, error: error instanceof Error ? error.message : String(error) });
        }
      }

      return {
        ok: failures.length === 0,
        changed: refreshed.length > 0,
        summary: `Inventory refreshed for ${refreshed.length}/${standNames.length} configured stands.`,
        data: { configured: standNames, refreshed, failures },
        warnings: [...warnings, ...failures.map((failure) => `${failure.stand}: ${failure.error}`)],
      };
    }

    const stand = this.extractStand(args);
    const standName = (await this.resolveStandName(stand)) || "default";
    const result = await this.withSsh(stand, async (ssh, connection) => {
      const [
        hostInfo,
        uptime,
        load,
        disk,
        memory,
        nginxVersion,
        nginxCompiled,
        pm2Jlist,
        dockerPs,
        failedUnits,
        nginxStatus,
        openPorts,
        deployCrontab,
        systemCronDirs,
      ] = await this.execProbeBatch(ssh, [
        "uname -a 2>/dev/null || cat /etc/os-release 2>/dev/null || echo 'unknown'",
        "uptime 2>/dev/null || echo 'uptime unavailable'",
        "cat /proc/loadavg 2>/dev/null | awk '{print $1\" \"$2\" \"$3}' || uptime | awk -F'load average:' '{print $2}' || echo 'n/a'",
        "df -h / 2>/dev/null || echo 'disk unavailable'",
        "free -h 2>/dev/null || vm_stat 2>/dev/null || echo 'memory unavailable'",
        "nginx -v 2>&1",
        "nginx -V 2>&1",
        "pm2 jlist",
        "docker ps --format '{{.Names}}|{{.Status}}|{{.Ports}}|{{.Image}}'",
        "systemctl --failed --no-legend --plain 2>/dev/null || true",
        "systemctl is-active nginx 2>/dev/null || service nginx status 2>/dev/null || echo 'unknown'",
        "ss -tulpn 2>/dev/null | head -n 200 || netstat -tulpn 2>/dev/null | head -n 200 || true",
        `crontab -u ${quoteShellArg(connection.user)} -l 2>/dev/null || crontab -l 2>/dev/null || true`,
        "ls -d /etc/cron.* 2>/dev/null || true",
      ]);
      const nginxLayout = this.resolveNginxLayout(nginxCompiled.stdout + "\n" + nginxCompiled.stderr);
      const [sitesEnabled, sitesConfd] = await this.execProbeBatch(ssh, [
        `ls -1 ${nginxLayout.sitesEnabledDir ?? "/non-existent"} 2>/dev/null || true`,
        `ls -1 ${nginxLayout.confDDir} 2>/dev/null || true`,
      ]);

      const parsedPm2 = this.parsePm2Processes(pm2Jlist.stdout);
      const parsedDocker = dockerPs.stdout
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean);

      const inventoryMarkdown = [
        `_last_refresh_: ${nowIso()}`,
        `- connection: ${connection.user}@${connection.host}:${connection.port}`,
        `- os: ${this.firstLine(hostInfo.stdout || hostInfo.stderr)}`,
        `- uptime: ${this.firstLine(uptime.stdout || uptime.stderr)}`,
        `- load: ${this.firstLine(load.stdout || load.stderr)}`,
        `- disk_root: ${this.firstTableDataLine(disk.stdout)}`,
        `- memory: ${this.firstLine(memory.stdout || memory.stderr)}`,
        `- nginx:`,
        `  - version: ${this.firstLine(nginxVersion.stdout || nginxVersion.stderr || "not found")}`,
        `  - config_root: ${nginxLayout.configRoot}`,
        `  - sites_enabled: ${this.countNonEmptyLines(sitesEnabled.stdout)}`,
        `  - conf_d: ${this.countNonEmptyLines(sitesConfd.stdout)}`,
        `  - error_log: ${nginxLayout.errorLogPath}`,
        `  - access_log: ${nginxLayout.accessLogPath}`,
        `- pm2:`,
        `  - available: ${pm2Jlist.ok ? "yes" : "no"}`,
        `  - process_count: ${pm2Jlist.ok ? parsedPm2.length : "unknown"}`,
        ...parsedPm2
          .slice(0, 12)
          .map(
            (proc) =>
              `  - ${proc.name} | status=${proc.status} | cwd=${proc.cwd || "unknown"} | port=${proc.port || "?"}`,
          ),
        `- docker:`,
        `  - available: ${dockerPs.ok ? "yes" : "no"}`,
        `  - container_count: ${dockerPs.ok ? parsedDocker.length : "unknown"}`,
        ...parsedDocker.slice(0, 20).map((line) => `  - ${line}`),
        `- systemd:`,
        `  - nginx_status: ${this.firstLine(nginxStatus.stdout || nginxStatus.stderr)}`,
        `  - failed_units_count: ${this.countNonEmptyLines(failedUnits.stdout)}`,
        `- open_ports_sample:`,
        ...this.sampleLines(openPorts.stdout, 20).map((line) => `  - ${line}`),
        `- cron:`,
        `  - user_${connection.user}_entries: ${this.countNonEmptyLines(deployCrontab.stdout)}`,
        `  - system_dirs: ${this.sampleLines(systemCronDirs.stdout, 12).join(", ") || "none"}`,
      ].join("\n");

      await this.agentsFile.upsertInventorySection(standName, inventoryMarkdown);

      const warnings: string[] = [];
      if (!nginxVersion.ok) {
        warnings.push("nginx command not available or not accessible");
      }
      if (!pm2Jlist.ok) {
        warnings.push("pm2 not available");
      }
      if (!dockerPs.ok) {
        warnings.push("docker not available");
      }

      return {
        ok: true,
        changed: true,
        summary: `Inventory refreshed for ${standName} (${connection.host}).`,
        data: {
          stand: standName,
          host: connection.host,
          pm2Processes: parsedPm2.length,
          dockerContainers: parsedDocker.length,
          openPortLines: this.countNonEmptyLines(openPorts.stdout),
        },
        warnings,
      } satisfies ToolResult;
    });

    return result;
  }

  public async standSnapshot(args: Record<string, unknown> = {}): Promise<ToolResult> {
    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const snapshot = await this.buildSnapshot(ssh);
      const critical = snapshot.alerts.filter((alert) => alert.level === "crit").length;
      const warns = snapshot.alerts.filter((alert) => alert.level === "warn").length;

      return {
        ok: true,
        changed: false,
        summary: `Snapshot generated: ${critical} critical, ${warns} warnings.`,
        data: snapshot,
      };
    });
  }

  public async domainRegistration(args: Record<string, unknown>): Promise<ToolResult> {
    return domainRegistration(
      args,
      this.config.rootDir,
      (stand) => this.resolveConnectionConfig(stand),
      (target, run) => this.sshManager.withSsh(target, run),
    );
  }

  public async incidentCheck(args: Record<string, unknown>): Promise<ToolResult> {
    const target = this.requireString(args.target, "target");
    const stand = this.extractStand(args);

    return this.withSsh(stand, async (ssh) => {
      const evidence: string[] = [];
      const suggestions = new Set<string>();

      let curlHttps = "not tested";
      let curlHttp = "not tested";

      if (target.includes(".") || target.startsWith("http://") || target.startsWith("https://")) {
        const normalized = target.replace(/^https?:\/\//, "");
        const httpsCall = await ssh.exec(
          `curl -k -sS -o /dev/null -w 'code=%{http_code} time=%{time_total}' ${quoteShellArg(`https://${normalized}`)}`,
        );
        const httpCall = await ssh.exec(
          `curl -k -sS -o /dev/null -w 'code=%{http_code} time=%{time_total}' ${quoteShellArg(`http://${normalized}`)}`,
        );
        curlHttps = this.firstLine(httpsCall.stdout || httpsCall.stderr);
        curlHttp = this.firstLine(httpCall.stdout || httpCall.stderr);
        evidence.push(`curl https: ${curlHttps}`);
        evidence.push(`curl http: ${curlHttp}`);
      }

      const nginxTest = await ssh.exec("nginx -t 2>&1");
      evidence.push(`nginx -t: ${this.firstLine(nginxTest.stdout || nginxTest.stderr)}`);

      const domainSearch = await ssh.exec(
        `grep -R --line-number --no-messages ${quoteShellArg(target)} /etc/nginx/sites-enabled /etc/nginx/sites-available /etc/nginx/conf.d 2>/dev/null | head -n 20`,
      );
      if (domainSearch.stdout.trim()) {
        evidence.push(`vhost matches:\n${truncate(domainSearch.stdout, 1000)}`);
      }

      const extractedPort = this.extractUpstreamPort(domainSearch.stdout);
      if (extractedPort) {
        const portState = await ssh.exec(`ss -tulpn 2>/dev/null | grep -E ':${extractedPort}\\b' || true`);
        evidence.push(`upstream :${extractedPort} listening: ${portState.stdout.trim() ? "yes" : "no"}`);
        if (!portState.stdout.trim()) {
          suggestions.add(`Check app on upstream port ${extractedPort}; process may be down.`);
        }
      }

      const pm2List = await ssh.exec("pm2 ls --no-color 2>/dev/null || true");
      if (pm2List.stdout.trim()) {
        evidence.push(`pm2 list:\n${truncate(pm2List.stdout, 1200)}`);
      }

      const tailError = await ssh.exec("tail -n 80 /var/log/nginx/error.log 2>/dev/null || true");
      if (tailError.stdout.trim()) {
        evidence.push(`nginx error.log tail:\n${truncate(tailError.stdout, 1200)}`);
      }

      const disk = await ssh.exec(ROOT_DISK_COMMAND);
      const rootDisk = disk.ok ? rootDiskUsage(disk.stdout) : undefined;
      const memory = await ssh.exec("free -h 2>/dev/null || true");
      evidence.push(`disk /: ${rootDisk?.line ?? "n/a"}`);
      evidence.push(`memory: ${this.firstLine(memory.stdout || memory.stderr)}`);

      let probableCause = "Unable to isolate a single cause. Check evidence and apply suggested fixes.";
      if (!nginxTest.ok) {
        probableCause = "Nginx configuration test failed.";
        suggestions.add("Fix nginx config errors and rerun `nginx -t` before reload.");
      } else if (curlHttps.includes("code=502") || curlHttp.includes("code=502")) {
        probableCause = "Upstream application is unhealthy or not listening on expected port.";
        suggestions.add("Restart/reload PM2 process and verify upstream port is listening.");
      } else if (curlHttps.includes("code=404") || curlHttp.includes("code=404")) {
        probableCause = "Nginx route/vhost mismatch for target domain.";
        suggestions.add("Verify server_name and location rules in vhost configuration.");
      } else if (rootDisk && rootDisk.usedPercent >= 100) {
        probableCause = "Disk appears full and can break writes/logging.";
        suggestions.add("Free disk space before restarting services.");
      } else {
        suggestions.add("Check PM2 logs for application exceptions.");
      }

      return {
        ok: true,
        changed: false,
        summary: `Incident diagnosis complete for ${target}.`,
        data: {
          target,
          probable_cause: probableCause,
          evidence,
          suggested_fixes: Array.from(suggestions),
        },
      };
    });
  }

  public async nginxAddDomain(args: Record<string, unknown>): Promise<ToolResult> {
    this.requireConfirm(args.confirm, "nginx.add_domain");
    const domain = this.requireDomain(args.domain);
    const upstreamPort = this.requireNumber(args.upstream_port, "upstream_port");
    if (!Number.isInteger(upstreamPort) || upstreamPort < 1 || upstreamPort > 65535) {
      throw new Error('Field "upstream_port" must be an integer between 1 and 65535.');
    }
    const projectHint = typeof args.project_hint === "string" ? this.requireProjectHint(args.project_hint) : "";
    const enableSsl = Boolean(args.enable_ssl);

    const stand = this.extractStand(args);
    const standName = (await this.resolveStandName(stand)) || "default";
    return this.withSsh(stand, async (ssh) => {
      const nginxLockDir = "/tmp/devops-mcp-nginx.lock.d";
      await this.acquireRemoteDirectoryLock(ssh, nginxLockDir, "nginx mutation");
      try {
        const layout = await this.discoverNginxLayout(ssh);
        const siteFileName = `${domain}.conf`;
        const targetPath = layout.sitesAvailableDir
          ? `${layout.sitesAvailableDir}/${siteFileName}`
          : `${layout.confDDir}/${siteFileName}`;
        const enabledPath = layout.sitesEnabledDir ? `${layout.sitesEnabledDir}/${siteFileName}` : null;
        const backupPath = `${targetPath}.bak-${Date.now()}`;
        const tempPath = `/tmp/devops-mcp-${siteFileName}-${Date.now()}`;

        const template = await this.loadNginxTemplate(domain, upstreamPort, projectHint, enableSsl);
        await ssh.putContent(template, tempPath);

        const hadTarget = await this.remoteEntryExists(ssh, targetPath);
        const hadEnabled = enabledPath ? await this.remoteEntryExists(ssh, enabledPath) : false;
        if (enabledPath && hadEnabled) {
          const enabledState = await this.inspectNginxEnabledTarget(ssh, enabledPath, targetPath);
          if (enabledState !== "correct") {
            await ssh.exec(`rm -f -- ${quoteShellArg(tempPath)}`);
            return {
              ok: false,
              changed: false,
              summary: `Refusing to update ${domain}: the existing enabled nginx entry does not target its sites-available config.`,
              data: {
                enabledPath,
                expectedTarget: targetPath,
                enabledState,
              },
              warnings: [
                `Inspect ${enabledPath} and repair or remove it explicitly before retrying; devops-mcp will not replace an unrelated nginx entry.`,
              ],
            };
          }
        }
        if (hadTarget) {
          const backup = await ssh.execWithSudoFallback(
            `cp -a -- ${quoteShellArg(targetPath)} ${quoteShellArg(backupPath)}`,
          );
          if (!backup.ok) {
            await ssh.exec(`rm -f -- ${quoteShellArg(tempPath)}`);
            return {
              ok: false,
              changed: false,
              summary: `Failed to back up existing nginx config for ${domain}; no changes applied.`,
              data: { stderr: backup.stderr || backup.stdout },
            };
          }
        }

        const copyResult = await ssh.execWithSudoFallback(
          `cp -- ${quoteShellArg(tempPath)} ${quoteShellArg(targetPath)}`,
        );
        if (!copyResult.ok) {
          const rollback = await this.restoreNginxEntries(ssh, [
            { path: targetPath, backupPath: hadTarget ? backupPath : null, existed: hadTarget },
          ]);
          await ssh.exec(`rm -f -- ${quoteShellArg(tempPath)}`);
          return {
            ok: false,
            changed: !rollback.ok,
            summary: rollback.ok
              ? `Failed to write nginx config for ${domain}; original state restored.`
              : `Failed to write nginx config for ${domain}; rollback is incomplete.`,
            data: { stderr: copyResult.stderr, rollback },
          };
        }

        let linked = false;
        if (enabledPath && !hadEnabled) {
          const linkStatus = await ssh.execWithSudoFallback(
            `ln -s -- ${quoteShellArg(targetPath)} ${quoteShellArg(enabledPath)}`,
          );
          if (!linkStatus.ok) {
            const rollback = await this.restoreNginxEntries(ssh, [
              { path: targetPath, backupPath: hadTarget ? backupPath : null, existed: hadTarget },
              { path: enabledPath, backupPath: null, existed: false },
            ]);
            await ssh.exec(`rm -f -- ${quoteShellArg(tempPath)}`);
            return {
              ok: false,
              changed: !rollback.ok,
              summary: rollback.ok
                ? `Failed to enable nginx config for ${domain}; original state restored.`
                : `Failed to enable nginx config for ${domain}; rollback is incomplete.`,
              data: { stderr: linkStatus.stderr || linkStatus.stdout, rollback },
            };
          }
          linked = true;
        }

        const testResult = await ssh.execWithSudoFallback("nginx -t 2>&1");
        if (!testResult.ok) {
          const rollback = await this.restoreNginxEntries(ssh, [
            { path: targetPath, backupPath: hadTarget ? backupPath : null, existed: hadTarget },
            ...(enabledPath && !hadEnabled ? [{ path: enabledPath, backupPath: null, existed: false }] : []),
          ]);
          await ssh.exec(`rm -f -- ${quoteShellArg(tempPath)}`);
          return {
            ok: false,
            changed: !rollback.ok,
            summary: rollback.ok
              ? `nginx -t failed; original state restored for ${domain}.`
              : `nginx -t failed and rollback is incomplete for ${domain}.`,
            data: { stderr: testResult.stderr || testResult.stdout, rollback },
          };
        }

        const reloadResult = await ssh.execWithSudoFallback("nginx -s reload || systemctl reload nginx");
        if (!reloadResult.ok) {
          const rollback = await this.restoreNginxEntries(
            ssh,
            [
              { path: targetPath, backupPath: hadTarget ? backupPath : null, existed: hadTarget },
              ...(enabledPath && !hadEnabled ? [{ path: enabledPath, backupPath: null, existed: false }] : []),
            ],
            true,
          );
          await ssh.exec(`rm -f -- ${quoteShellArg(tempPath)}`);
          return {
            ok: false,
            changed: !rollback.ok,
            summary: rollback.ok
              ? `Nginx reload failed; original state restored for ${domain}.`
              : `Nginx reload failed and rollback is incomplete for ${domain}.`,
            data: { stderr: reloadResult.stderr || reloadResult.stdout, rollback },
          };
        }

        const routingLine = `${domain} -> nginx:site=${siteFileName} -> upstream 127.0.0.1:${upstreamPort}${projectHint ? ` -> project=${projectHint}` : ""}`;
        let routingWarning: string | undefined;
        try {
          await this.agentsFile.upsertRoutingEntry(routingLine, standName);
        } catch (error) {
          routingWarning = `Nginx changed successfully, but local AGENTS routing metadata was not updated: ${error instanceof Error ? error.message : String(error)}`;
        }
        await ssh.exec(`rm -f -- ${quoteShellArg(tempPath)}`);
        if (hadTarget) {
          await ssh.execWithSudoFallback(`rm -f -- ${quoteShellArg(backupPath)}`);
        }

        return {
          ok: true,
          changed: true,
          summary: routingWarning
            ? `Domain ${domain} added and nginx reloaded; local routing metadata needs repair.`
            : `Domain ${domain} added and nginx reloaded.`,
          data: {
            domain,
            upstreamPort,
            configPath: targetPath,
            linked,
            routing_updated: !routingWarning,
          },
          warnings: routingWarning ? [routingWarning] : [],
        };
      } finally {
        await ssh.exec(`rmdir -- ${quoteShellArg(nginxLockDir)} 2>/dev/null || true`).catch(() => undefined);
      }
    });
  }

  public async nginxRemoveDomain(args: Record<string, unknown>): Promise<ToolResult> {
    this.requireConfirm(args.confirm, "nginx.remove_domain");
    const domain = this.requireDomain(args.domain);

    const stand = this.extractStand(args);
    const standName = (await this.resolveStandName(stand)) || "default";
    return this.withSsh(stand, async (ssh) => {
      const nginxLockDir = "/tmp/devops-mcp-nginx.lock.d";
      await this.acquireRemoteDirectoryLock(ssh, nginxLockDir, "nginx mutation");
      try {
        const layout = await this.discoverNginxLayout(ssh);
        const fileName = `${domain}.conf`;
        const candidates = [
          layout.sitesAvailableDir ? `${layout.sitesAvailableDir}/${fileName}` : null,
          `${layout.confDDir}/${fileName}`,
        ].filter((entry): entry is string => Boolean(entry));
        const enabledPath = layout.sitesEnabledDir ? `${layout.sitesEnabledDir}/${fileName}` : null;

        let targetPath: string | null = null;
        for (const candidate of candidates) {
          if (await this.remoteEntryExists(ssh, candidate)) {
            targetPath = candidate;
            break;
          }
        }
        const hadEnabled = enabledPath ? await this.remoteEntryExists(ssh, enabledPath) : false;

        if (!targetPath && !hadEnabled) {
          return {
            ok: true,
            changed: false,
            summary: `Domain ${domain} config not found.`,
            data: { domain },
          };
        }

        const stamp = Date.now();
        const backupPath = targetPath ? `${targetPath}.bak-${stamp}` : null;
        const enabledBackupPath = enabledPath && hadEnabled ? `${enabledPath}.bak-${stamp}` : null;
        const entries: Array<{ path: string; backupPath: string; existed: true }> = [];
        if (targetPath && backupPath) {
          entries.push({ path: targetPath, backupPath, existed: true });
        }
        if (enabledPath && enabledBackupPath) {
          entries.push({ path: enabledPath, backupPath: enabledBackupPath, existed: true });
        }

        for (const entry of entries) {
          const backup = await ssh.execWithSudoFallback(
            `cp -a -- ${quoteShellArg(entry.path)} ${quoteShellArg(entry.backupPath)}`,
          );
          if (!backup.ok) {
            return {
              ok: false,
              changed: false,
              summary: `Failed to back up nginx state for ${domain}; no live entries were removed.`,
              data: { path: entry.path, stderr: backup.stderr || backup.stdout },
            };
          }
        }

        for (const entry of entries) {
          const removed = await ssh.execWithSudoFallback(`rm -f -- ${quoteShellArg(entry.path)}`);
          if (!removed.ok) {
            const rollback = await this.restoreNginxEntries(ssh, entries);
            return {
              ok: false,
              changed: !rollback.ok,
              summary: rollback.ok
                ? `Failed to remove nginx config for ${domain}; original state restored.`
                : `Failed to remove nginx config for ${domain}; rollback is incomplete.`,
              data: { path: entry.path, stderr: removed.stderr || removed.stdout, rollback },
            };
          }
        }

        const testResult = await ssh.execWithSudoFallback("nginx -t 2>&1");
        if (!testResult.ok) {
          const rollback = await this.restoreNginxEntries(ssh, entries);
          return {
            ok: false,
            changed: !rollback.ok,
            summary: rollback.ok
              ? `nginx -t failed; original state restored for ${domain}.`
              : `nginx -t failed and rollback is incomplete for ${domain}.`,
            data: { stderr: testResult.stderr || testResult.stdout, rollback },
          };
        }

        const reloadResult = await ssh.execWithSudoFallback("nginx -s reload || systemctl reload nginx");
        if (!reloadResult.ok) {
          const rollback = await this.restoreNginxEntries(ssh, entries, true);
          return {
            ok: false,
            changed: !rollback.ok,
            summary: rollback.ok
              ? `Nginx reload failed; original state restored for ${domain}.`
              : `Nginx reload failed and rollback is incomplete for ${domain}.`,
            data: { stderr: reloadResult.stderr || reloadResult.stdout, rollback },
          };
        }

        let routingWarning: string | undefined;
        try {
          await this.agentsFile.removeRoutingEntry(domain, standName);
        } catch (error) {
          routingWarning = `Nginx changed successfully, but local AGENTS routing metadata was not updated: ${error instanceof Error ? error.message : String(error)}`;
        }
        for (const entry of entries) {
          await ssh.execWithSudoFallback(`rm -f -- ${quoteShellArg(entry.backupPath)}`);
        }
        return {
          ok: true,
          changed: true,
          summary: routingWarning
            ? `Domain ${domain} removed and nginx reloaded; local routing metadata needs repair.`
            : `Domain ${domain} removed and nginx reloaded.`,
          data: { domain, removed: entries.map((entry) => entry.path), routing_updated: !routingWarning },
          warnings: routingWarning ? [routingWarning] : [],
        };
      } finally {
        await ssh.exec(`rmdir -- ${quoteShellArg(nginxLockDir)} 2>/dev/null || true`).catch(() => undefined);
      }
    });
  }

  public async nginxListSites(args: Record<string, unknown> = {}): Promise<ToolResult> {
    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const list = await ssh.exec(
        'for d in /etc/nginx/sites-enabled /etc/nginx/conf.d; do [ -d "$d" ] && ls -1 "$d"; done 2>/dev/null || true',
      );
      const grepUpstreams = await ssh.exec(
        "grep -R --line-number --no-messages -E 'server_name|proxy_pass|upstream' /etc/nginx/sites-enabled /etc/nginx/conf.d /etc/nginx/sites-available 2>/dev/null | head -n 200",
      );
      return {
        ok: true,
        changed: false,
        summary: "Nginx sites listed.",
        data: {
          sites: list.stdout
            .split("\n")
            .map((line) => line.trim())
            .filter(Boolean),
          details: truncate(grepUpstreams.stdout, 6000),
        },
      };
    });
  }

  public async nginxTail(args: Record<string, unknown>): Promise<ToolResult> {
    const kindRaw = typeof args.kind === "string" ? args.kind.toLowerCase() : "error";
    const lines = typeof args.lines === "number" ? args.lines : 200;
    const site = typeof args.site === "string" ? args.site : "";
    const kind = kindRaw === "access" ? "access" : "error";

    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      let logPath = kind === "access" ? "/var/log/nginx/access.log" : "/var/log/nginx/error.log";
      if (site) {
        logPath = `/var/log/nginx/${site}-${kind}.log`;
      }
      const tail = await ssh.exec(
        `tail -n ${Math.max(1, Math.min(lines, 2000))} ${quoteShellArg(logPath)} 2>/dev/null || true`,
      );
      return {
        ok: true,
        changed: false,
        summary: `Nginx ${kind} log tail collected.`,
        data: {
          logPath,
          lines: tail.stdout,
        },
      };
    });
  }

  public async pm2List(args: Record<string, unknown> = {}): Promise<ToolResult> {
    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const jlist = await ssh.exec("pm2 jlist");
      const parsed = this.parsePm2Processes(jlist.stdout);
      return {
        ok: jlist.ok,
        changed: false,
        summary: jlist.ok ? `PM2 processes: ${parsed.length}.` : "PM2 is unavailable or cannot list processes.",
        data: { available: jlist.ok, processes: parsed, error: jlist.ok ? null : jlist.stderr || jlist.stdout },
      };
    });
  }

  public async pm2Logs(args: Record<string, unknown>): Promise<ToolResult> {
    const processName = this.requireString(args.process, "process");
    const lines = typeof args.lines === "number" ? args.lines : 200;
    const stand = this.extractStand(args);

    return this.withSsh(stand, async (ssh) => {
      const logs = await ssh.exec(
        `pm2 logs ${quoteShellArg(processName)} --lines ${Math.max(1, Math.min(lines, 1000))} --nostream 2>&1`,
      );
      return {
        ok: logs.ok,
        changed: false,
        summary: logs.ok ? `PM2 logs collected for ${processName}.` : `PM2 logs failed for ${processName}.`,
        data: { process: processName, logs: logs.stdout || logs.stderr },
      };
    });
  }

  public async pm2Restart(args: Record<string, unknown>, mode: "restart" | "reload"): Promise<ToolResult> {
    this.requireConfirm(args.confirm, `pm2.${mode}`);
    const processName = this.requireString(args.process, "process");
    const stand = this.extractStand(args);

    return this.withSsh(stand, async (ssh) => {
      const action = await ssh.exec(`pm2 ${mode} ${quoteShellArg(processName)} 2>&1`);
      const logs = await ssh.exec(
        `pm2 logs ${quoteShellArg(processName)} --lines 50 --nostream 2>/dev/null || true`,
      );
      return {
        ok: action.ok,
        changed: action.ok,
        summary: action.ok ? `PM2 ${mode} succeeded for ${processName}.` : `PM2 ${mode} failed for ${processName}.`,
        data: {
          process: processName,
          output: action.stdout || action.stderr,
          logs: logs.stdout || logs.stderr,
        },
      };
    });
  }

  public async dockerPs(args: Record<string, unknown> = {}): Promise<ToolResult> {
    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const ps = await ssh.exec("docker ps --format '{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}'");
      const rows = ps.stdout
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean);
      return {
        ok: ps.ok,
        changed: false,
        summary: ps.ok
          ? `Docker containers listed: ${rows.length}.`
          : "Docker is unavailable or cannot list containers.",
        data: { available: ps.ok, containers: rows, error: ps.ok ? null : ps.stderr || ps.stdout },
      };
    });
  }

  public async dockerLogs(args: Record<string, unknown>): Promise<ToolResult> {
    const name = this.requireString(args.container_or_service, "container_or_service");
    const lines = typeof args.lines === "number" ? args.lines : 200;
    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const logs = await ssh.exec(
        `docker logs --tail ${Math.max(1, Math.min(lines, 2000))} ${quoteShellArg(name)} 2>&1`,
      );
      return {
        ok: logs.ok,
        changed: false,
        summary: logs.ok ? `Docker logs collected for ${name}.` : `Docker logs failed for ${name}.`,
        data: { container: name, logs: logs.stdout || logs.stderr },
      };
    });
  }

  public async dockerRestart(args: Record<string, unknown>): Promise<ToolResult> {
    this.requireConfirm(args.confirm, "docker.restart");
    const name = this.requireString(args.name, "name");
    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const restart = await ssh.exec(`docker restart ${quoteShellArg(name)} 2>&1`);
      const inspect = await ssh.exec(
        `docker inspect --format '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}no-healthcheck{{end}}' ${quoteShellArg(name)} 2>/dev/null || true`,
      );
      return {
        ok: restart.ok,
        changed: restart.ok,
        summary: restart.ok ? `Docker restart succeeded for ${name}.` : `Docker restart failed for ${name}.`,
        data: {
          output: restart.stdout || restart.stderr,
          health: inspect.stdout.trim() || inspect.stderr.trim(),
        },
      };
    });
  }

  public async dockerCompose(args: Record<string, unknown>): Promise<ToolResult> {
    const action = this.requireString(args.action, "action").toLowerCase();
    if (!["ps", "logs", "up", "down", "pull", "restart"].includes(action)) {
      throw new Error('Field "action" must be one of: ps, logs, up, down, pull, restart.');
    }

    const mutatingActions = new Set(["up", "down", "pull", "restart"]);
    if (mutatingActions.has(action)) {
      this.requireConfirm(args.confirm, "docker.compose");
    }

    const service = typeof args.service === "string" ? args.service.trim() : "";
    const projectDir =
      typeof args.project_dir === "string" && args.project_dir.trim() ? args.project_dir.trim() : ".";
    const file = typeof args.file === "string" ? args.file.trim() : "";
    const linesRaw = typeof args.lines === "number" ? args.lines : Number.parseInt(String(args.lines ?? "200"), 10);
    const lines = Number.isFinite(linesRaw) ? Math.max(1, Math.min(2000, Math.trunc(linesRaw))) : 200;
    const stand = this.extractStand(args);

    return this.withSsh(stand, async (ssh) => {
      const compose = await this.resolveDockerComposeCommand(ssh);
      if (!compose) {
        return {
          ok: false,
          changed: false,
          summary: "Docker Compose is not available (checked: `docker compose`, `docker-compose`).",
        };
      }

      const baseParts = [compose];
      if (file) {
        baseParts.push("-f", quoteShellArg(file));
      }
      const base = baseParts.join(" ");

      let command = "";
      if (action === "ps") {
        command = `${base} ps`;
      } else if (action === "logs") {
        command = `${base} logs --tail ${lines}${service ? ` ${quoteShellArg(service)}` : ""}`;
      } else if (action === "up") {
        command = `${base} up -d${service ? ` ${quoteShellArg(service)}` : ""}`;
      } else if (action === "down") {
        command = `${base} down`;
      } else if (action === "pull") {
        command = `${base} pull${service ? ` ${quoteShellArg(service)}` : ""}`;
      } else {
        command = `${base} restart${service ? ` ${quoteShellArg(service)}` : ""}`;
      }

      const full = `cd ${quoteShellArg(projectDir)} && ${command}`;
      const run = await ssh.exec(full, { timeoutMs: mutatingActions.has(action) ? 5 * 60_000 : 60_000 });

      return {
        ok: run.ok,
        changed: run.ok && mutatingActions.has(action),
        summary: run.ok
          ? `Docker Compose ${action} succeeded${service ? ` for ${service}` : ""}.`
          : `Docker Compose ${action} failed${service ? ` for ${service}` : ""}.`,
        data: {
          action,
          service: service || null,
          project_dir: projectDir,
          file: file || null,
          compose_cmd: compose,
          stdout: run.stdout,
          stderr: run.stderr,
        },
      };
    });
  }

  public async deployUpdate(args: Record<string, unknown>): Promise<ToolResult> {
    this.requireConfirm(args.confirm, "deploy.update");
    const projectHint = typeof args.project_hint === "string" ? args.project_hint.trim() : "";
    if (/[\r\n\0]/.test(projectHint) || (!projectHint.startsWith("/") && projectHint.split("/").includes(".."))) {
      throw new Error(
        'Field "project_hint" must be a single absolute path or a relative name without ".." segments.',
      );
    }
    const stand = this.extractStand(args);
    const baseDir = projectHint
      ? projectHint.startsWith("/")
        ? projectHint
        : `/var/www/${projectHint}`
      : "/var/www";

    return this.withSsh(stand, async (ssh) => {
      const script = [
        "set -euo pipefail",
        `cd ${quoteShellArg(baseDir)}`,
        "printf '%s\\n' '[deploy] git pull --ff-only'",
        "git pull --ff-only",
        "printf '%s\\n' '[deploy-stage] git-pull-complete'",
        "if [ -f package.json ]; then",
        "  if [ -f pnpm-lock.yaml ]; then command -v pnpm >/dev/null; PM=pnpm; INSTALL_ARGS='install --frozen-lockfile'",
        "  elif [ -f yarn.lock ]; then command -v yarn >/dev/null; PM=yarn; INSTALL_ARGS='install --frozen-lockfile'",
        "  else command -v npm >/dev/null; PM=npm; if [ -f package-lock.json ] || [ -f npm-shrinkwrap.json ]; then INSTALL_ARGS=ci; else INSTALL_ARGS=install; fi",
        "  fi",
        "  printf '%s\\n' \"[deploy] dependencies via $PM\"",
        "  $PM $INSTALL_ARGS",
        "  printf '%s\\n' '[deploy-stage] dependencies-complete'",
        "  if node -e \"const p=require('./package.json'); process.exit(p.scripts && p.scripts.build ? 0 : 1)\"; then",
        "    printf '%s\\n' \"[deploy] build via $PM\"",
        "    $PM run build",
        "    printf '%s\\n' '[deploy-stage] build-complete'",
        "  else",
        "    printf '%s\\n' '[deploy] no build script; skipped'",
        "  fi",
        "fi",
        "printf '%s\\n' '[deploy] pm2 reload all'",
        "pm2 reload all",
        "printf '%s\\n' '[deploy-stage] pm2-reload-complete'",
      ].join("\n");

      const run = await ssh.exec(`bash -lc ${quoteShellArg(script)}`, { timeoutMs: 20 * 60_000 });
      const completedStages = [...run.stdout.matchAll(/^\[deploy-stage\]\s+(.+)$/gm)].map((match) => match[1]);
      const partialChange = !run.ok && completedStages.length > 0;
      return {
        ok: run.ok,
        changed: run.ok || partialChange,
        summary: run.ok
          ? `Deploy update completed for ${baseDir}.`
          : partialChange
            ? `Deploy update failed for ${baseDir} after completed stages: ${completedStages.join(", ")}. Partial changes may remain.`
            : `Deploy update failed for ${baseDir} before any stage completed.`,
        data: {
          project_hint: projectHint || null,
          workdir: baseDir,
          stdout: run.stdout,
          stderr: run.stderr,
          completed_stages: completedStages,
        },
        warnings: partialChange
          ? [
              "Deploy stopped after one or more mutating stages; inspect the checkout/process state before retrying.",
            ]
          : [],
      };
    });
  }

  public async securityApply(args: Record<string, unknown>): Promise<ToolResult> {
    this.requireConfirm(args.confirm, "security.apply");
    const kind = this.requireString(args.kind, "kind");
    const stand = this.extractStand(args);

    return this.withSsh(stand, async (ssh) => {
      let command: string | null = null;
      if (kind === "ufw-enable") {
        command = "ufw --force enable";
      } else if (kind === "ufw-allow-http-https") {
        command = "ufw allow 80/tcp && ufw allow 443/tcp";
      } else if (kind === "fail2ban-restart") {
        command = "systemctl restart fail2ban";
      }

      if (!command) {
        return {
          ok: false,
          changed: false,
          summary: `Unsupported security.apply kind: ${kind}. Use runbook.run for custom changes.`,
        };
      }

      const applied = await ssh.execWithSudoFallback(command);
      return {
        ok: applied.ok,
        changed: applied.ok,
        summary: applied.ok ? `security.apply executed: ${kind}.` : `security.apply failed: ${kind}.`,
        data: {
          kind,
          stdout: applied.stdout,
          stderr: applied.stderr,
        },
      };
    });
  }

  public async cronList(args: Record<string, unknown>): Promise<ToolResult> {
    const scope = typeof args.scope === "string" ? args.scope : "user";
    const user = typeof args.user === "string" ? args.user : "";

    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh, connection) => {
      const userName = user || connection.user;
      const userCron = await ssh.exec(
        `crontab -u ${quoteShellArg(userName)} -l 2>/dev/null || crontab -l 2>/dev/null || true`,
      );
      const system = await ssh.exec(
        'for f in /etc/crontab /etc/cron.d/*; do [ -f "$f" ] && echo "### $f" && sed -n \'1,120p\' "$f"; done 2>/dev/null || true',
      );

      if (scope === "system") {
        return {
          ok: true,
          changed: false,
          summary: "System cron entries collected.",
          data: { scope: "system", content: system.stdout },
        };
      }

      if (scope === "both") {
        return {
          ok: true,
          changed: false,
          summary: "User and system cron entries collected.",
          data: {
            scope: "both",
            user: userName,
            userCrontab: userCron.stdout,
            systemCrontab: system.stdout,
          },
        };
      }

      return {
        ok: true,
        changed: false,
        summary: `User cron entries collected for ${userName}.`,
        data: { scope: "user", user: userName, content: userCron.stdout },
      };
    });
  }

  public async cronUpsert(args: Record<string, unknown>): Promise<ToolResult> {
    this.requireConfirm(args.confirm, "cron.upsert");
    const id = this.requireString(args.id, "id");
    const schedule = this.requireString(args.schedule, "schedule");
    const command = this.requireString(args.command, "command");
    const requestedUser = typeof args.user === "string" ? args.user.trim() : "";
    if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(id)) {
      throw new Error('Field "id" must match ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$.');
    }
    if (/[\r\n\0]/.test(schedule) || !this.isValidCronSchedule(schedule)) {
      throw new Error(
        'Field "schedule" must be one supported @macro or exactly five valid cron fields on one line.',
      );
    }
    if (/[\r\n\0]/.test(command) || command.includes("# mcp:id=") || command.length > 4_000) {
      throw new Error(
        'Field "command" must be one line, at most 4000 characters, and must not contain an MCP marker.',
      );
    }
    if (requestedUser && !/^[A-Za-z_][A-Za-z0-9_-]{0,63}$/.test(requestedUser)) {
      throw new Error('Field "user" is not a safe account name.');
    }
    assertNonCatastrophicShellCommand(command);

    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh, connection) => {
      const user = requestedUser || connection.user;
      const marker = `# mcp:id=${id}`;
      const line = `${schedule} ${command} ${marker}`;
      const crontabCmd = user === connection.user ? "crontab" : `crontab -u ${quoteShellArg(user)}`;
      const lockDir = `/tmp/devops-mcp-cron-${user}.lock.d`;
      const script = [
        "set -euo pipefail",
        `LOCK_DIR=${quoteShellArg(lockDir)}`,
        "ATTEMPT=0",
        'while ! mkdir -- "$LOCK_DIR" 2>/dev/null; do ATTEMPT=$((ATTEMPT + 1)); [ "$ATTEMPT" -lt 30 ] || { echo \'Timed out waiting for the DevOps MCP crontab lock\' >&2; exit 75; }; sleep 1; done',
        "TMP=$(mktemp)",
        "CURRENT=$(mktemp)",
        'cleanup() { rm -f -- "${TMP:-}" "${CURRENT:-}"; rmdir -- "$LOCK_DIR" 2>/dev/null || true; }',
        "trap cleanup EXIT HUP INT TERM",
        `${crontabCmd} -l > \"$CURRENT\" 2>/dev/null || :`,
        `grep -F -v -- ${quoteShellArg(marker)} \"$CURRENT\" > \"$TMP\" || { STATUS=$?; [ \"$STATUS\" -eq 1 ] || exit \"$STATUS\"; }`,
        `printf '%s\\n' ${quoteShellArg(line)} >> \"$TMP\"`,
        `${crontabCmd} \"$TMP\"`,
        "trap - EXIT HUP INT TERM",
        "cleanup",
      ].join("\n");

      const applyCommand = `bash -lc ${quoteShellArg(script)}`;
      const apply =
        user === connection.user ? await ssh.exec(applyCommand) : await ssh.execWithSudoFallback(applyCommand);
      return {
        ok: apply.ok,
        changed: apply.ok,
        summary: apply.ok ? `Cron entry upserted for id=${id}.` : `Failed to upsert cron entry id=${id}.`,
        data: { id, user, output: apply.stdout || apply.stderr },
      };
    });
  }

  public async dbCheck(args: Record<string, unknown>): Promise<ToolResult> {
    const kind = this.requireDbKind(args.kind);
    const target = typeof args.target === "string" ? args.target : undefined;
    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const result = await this.dbCheckInternal(kind, target, ssh);
      return {
        ok: true,
        changed: false,
        summary: `${kind} check ${result.ok ? "ok" : "warn"} (${result.target}).`,
        data: result,
        warnings: result.ok ? [] : result.hints,
      };
    });
  }

  public async smtpCheck(args: Record<string, unknown> = {}): Promise<ToolResult> {
    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const result = await this.smtpCheckInternal(ssh);
      return {
        ok: true,
        changed: false,
        summary: result.ok ? "SMTP check passed." : "SMTP check returned warnings.",
        data: result,
        warnings: result.ok ? [] : result.hints,
      };
    });
  }

  public async reportGenerate(args: Record<string, unknown>): Promise<ToolResult> {
    const type = typeof args.type === "string" ? args.type : "snapshot";
    if (!new Set(["snapshot", "daily"]).has(type)) {
      throw new Error('Field "type" must be one of: snapshot, daily.');
    }
    const save = args.save === undefined ? true : Boolean(args.save);

    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh, connection) => {
      const snapshot = await this.buildSnapshot(ssh);
      const [nginxCodes, topDirs, certs] = await this.execProbeBatch(ssh, [
        'tail -n 5000 /var/log/nginx/access.log 2>/dev/null | awk \'{if ($9 ~ /^4/) c4++; if ($9 ~ /^5/) c5++} END {print "4xx="(c4+0)" 5xx="(c5+0)}\' || true',
        "du -xhd1 /var /home 2>/dev/null | sort -h | tail -n 20 || true",
        'for cert in /etc/letsencrypt/live/*/fullchain.pem; do [ -f "$cert" ] && echo "$cert|$(openssl x509 -enddate -noout -in "$cert" 2>/dev/null | cut -d= -f2)"; done 2>/dev/null || true',
      ]);

      const markdown = [
        `# DevOps Report (${type})`,
        ``,
        `Generated at: ${nowIso()}`,
        `Host: ${connection.host}`,
        ``,
        `## Snapshot Summary`,
        `- Alerts: ${snapshot.alerts.length}`,
        ...snapshot.alerts.map((alert) => `- [${alert.level}] ${alert.reason}`),
        ``,
        `## Nginx Status`,
        `- Active: ${snapshot.nginx.status}`,
        `- Config test: ${snapshot.nginx.configTestOk ? "ok" : "failed"}`,
        `- 5xx quick count: ${snapshot.nginx.fiveXxCount ?? "n/a"}`,
        `- Access breakdown: ${this.firstLine(nginxCodes.stdout || nginxCodes.stderr)}`,
        ``,
        `## Resource Hotspots`,
        "```",
        truncate(topDirs.stdout || topDirs.stderr, 4000),
        "```",
        ``,
        `## Certificate Expiry`,
        "```",
        certs.stdout.trim() || "No known certificates",
        "```",
      ].join("\n");

      let reportPath: string | null = null;
      if (save) {
        await this.ensurePrivateReportDirectory(this.config.reportsDir);
        const stamp = nowIso().replace(/[:.]/g, "-");
        reportPath = path.join(this.config.reportsDir, `${type}-report-${stamp}.md`);
        await writeMarkdownFile(reportPath, markdown);
      }

      return {
        ok: true,
        changed: save,
        summary: save ? `Report generated: ${reportPath}` : "Report generated (not saved).",
        data: {
          path: reportPath,
          snapshot,
        },
      };
    });
  }

  public async securityAudit(args: Record<string, unknown>): Promise<ToolResult> {
    const level = typeof args.level === "string" ? args.level : "basic";
    const stand = this.extractStand(args);

    return this.withSsh(stand, async (ssh, connection) => {
      const [firewall, sshd, fail2ban, ports, filePerms, updates] = await this.execProbeBatch(ssh, [
        "(ufw status verbose 2>/dev/null || iptables -S 2>/dev/null || echo 'firewall info unavailable') | head -n 120",
        "(sshd -T 2>/dev/null | grep -E 'permitrootlogin|passwordauthentication' || grep -E 'PermitRootLogin|PasswordAuthentication' /etc/ssh/sshd_config 2>/dev/null || true)",
        "fail2ban-client status 2>/dev/null || echo 'fail2ban unavailable'",
        "ss -tulpn 2>/dev/null | head -n 200 || true",
        'for f in /etc/nginx/nginx.conf ~/.ssh/authorized_keys .env /var/www/*/.env; do [ -e "$f" ] && stat -c \'%a %U:%G %n\' "$f"; done 2>/dev/null || true',
        "(apt list --upgradable 2>/dev/null | head -n 80 || yum check-update 2>/dev/null | head -n 80 || echo 'updates check unavailable')",
      ]);

      const warnings: string[] = [];
      const sshdOut = `${sshd.stdout}\n${sshd.stderr}`;
      if (/permitrootlogin\s+yes/i.test(sshdOut)) {
        warnings.push("PermitRootLogin is enabled.");
      }
      if (/passwordauthentication\s+yes/i.test(sshdOut)) {
        warnings.push("PasswordAuthentication is enabled for SSH.");
      }
      if (/Status:\s+inactive/i.test(firewall.stdout) || /inactive/i.test(firewall.stdout.toLowerCase())) {
        warnings.push("Firewall appears inactive.");
      }
      if (!fail2ban.stdout.toLowerCase().includes("status")) {
        warnings.push("Fail2ban not detected.");
      }

      const report = [
        `# Security Audit (${level})`,
        ``,
        `Generated at: ${nowIso()}`,
        `Host: ${connection.host}`,
        ``,
        `## Warnings`,
        ...(warnings.length > 0
          ? warnings.map((item) => `- ${item}`)
          : ["- No high-confidence warnings detected."]),
        ``,
        `## Firewall`,
        "```",
        truncate(firewall.stdout || firewall.stderr, 4000),
        "```",
        ``,
        `## SSHD`,
        "```",
        truncate(sshdOut, 4000),
        "```",
        ``,
        `## Fail2ban`,
        "```",
        truncate(fail2ban.stdout || fail2ban.stderr, 3000),
        "```",
        ``,
        `## Open Ports`,
        "```",
        truncate(ports.stdout || ports.stderr, 4000),
        "```",
        ``,
        `## File Permissions`,
        "```",
        truncate(filePerms.stdout || filePerms.stderr, 4000),
        "```",
        ``,
        `## Pending Updates`,
        "```",
        truncate(updates.stdout || updates.stderr, 4000),
        "```",
      ].join("\n");

      await this.ensurePrivateReportDirectory(this.config.reportsDir);
      const stamp = nowIso().replace(/[:.]/g, "-");
      const reportPath = path.join(this.config.reportsDir, `security-audit-${stamp}.md`);
      await writeMarkdownFile(reportPath, report);

      return {
        ok: true,
        changed: true,
        summary: `Security audit report saved to ${reportPath}.`,
        data: {
          level,
          warnings,
          reportPath,
        },
        warnings,
      };
    });
  }

  /** Return operator-reviewed recovery grants without exposing action shell. */
  public async recoveryCatalog(): Promise<ToolResult> {
    const procedures = await recoveryCatalog(this.config.rootDir);
    return {
      ok: true,
      changed: false,
      summary: `Recovery procedures: ${procedures.length}.`,
      data: { procedures },
    };
  }

  /** Run the fixed trusted procedure through the existing stand executor. */
  public async recoveryRun(args: Record<string, unknown>, mode: "inspect" | "execute"): Promise<ToolResult> {
    return recoveryRun(
      this.config.rootDir,
      this.config.runbooksDir,
      args,
      mode,
      this.config.safeMode,
      (stand, fn) => this.withSsh(stand, fn),
    );
  }

  public async runbookList(): Promise<ToolResult> {
    const runbooksDir = await this.ensureSafeRunbooksDirectory();
    const files = await fs.readdir(runbooksDir, { withFileTypes: true });
    const runbooks = [];
    for (const entry of files) {
      if (!entry.isFile()) {
        continue;
      }

      const fullPath = path.join(runbooksDir, entry.name);
      const content = await fs.readFile(fullPath, "utf8");
      const metadata = this.parseRunbookMetadata(content);
      runbooks.push({
        name: entry.name,
        path: fullPath,
        read_only: metadata.readOnly,
        needs_confirm: metadata.needsConfirm,
      });
    }

    return {
      ok: true,
      changed: false,
      summary: `Runbooks discovered: ${runbooks.length}.`,
      data: { runbooks },
    };
  }

  public async runbookTemplate(args: Record<string, unknown> = {}): Promise<ToolResult> {
    const name =
      typeof args.name === "string" && args.name.trim()
        ? this.normalizeRunbookName(args.name)
        : "example-runbook.sh";
    const readOnly = args.read_only !== false;
    const description =
      typeof args.description === "string" && args.description.trim()
        ? args.description.trim()
        : readOnly
          ? "Read-only diagnostic runbook."
          : "Confirmed operational change runbook.";
    const command = typeof args.command === "string" && args.command.trim() ? args.command.trim() : "";
    if (readOnly && command) {
      assertReadOnlyShellCommand(command);
    }
    const content = this.renderRunbookTemplate({ name, description, readOnly, command });

    return {
      ok: true,
      changed: false,
      summary: `Runbook template generated for ${name}.`,
      data: {
        name,
        read_only: readOnly,
        content,
      },
    };
  }

  public async runbookCreate(args: Record<string, unknown>): Promise<ToolResult> {
    const name = this.normalizeRunbookName(this.requireString(args.name, "name"));
    const readOnly = args.read_only !== false;
    if (!readOnly) {
      this.requireConfirm(args.confirm, "runbook.create for mutating runbooks");
    }

    const overwrite = args.overwrite === true;
    if (overwrite) {
      this.requireConfirm(args.confirm, "runbook.create with overwrite=true");
    }
    const description =
      typeof args.description === "string" && args.description.trim()
        ? args.description.trim()
        : readOnly
          ? "Read-only diagnostic runbook."
          : "Confirmed operational change runbook.";
    const command = typeof args.command === "string" && args.command.trim() ? args.command.trim() : "";
    if (readOnly && command) {
      assertReadOnlyShellCommand(command);
    }
    const content = this.renderRunbookTemplate({ name, description, readOnly, command });

    const runbooksDir = await this.ensureSafeRunbooksDirectory();
    const filePath = path.join(runbooksDir, name);
    const existingStat = await fs.lstat(filePath).catch((error: unknown) => {
      if (error instanceof Error && (error as NodeJS.ErrnoException).code === "ENOENT") {
        return null;
      }
      throw error;
    });
    if (existingStat?.isSymbolicLink()) {
      throw new Error(`Refusing to create or overwrite a symbolic-link runbook: ${name}.`);
    }
    if (existingStat && existingStat.nlink > 1) {
      throw new Error(`Refusing to overwrite a multiply-linked runbook: ${name}.`);
    }
    const exists = existingStat?.isFile() ?? false;
    if (exists && !overwrite) {
      return {
        ok: false,
        changed: false,
        summary: `Runbook already exists: ${name}. Pass overwrite=true to replace it.`,
        data: { path: filePath },
      };
    }

    await fs.writeFile(filePath, content, { encoding: "utf8", mode: 0o755 });
    return {
      ok: true,
      changed: true,
      summary: `Runbook created: ${filePath}.`,
      data: {
        name,
        path: filePath,
        read_only: readOnly,
        overwritten: exists,
      },
    };
  }

  public async runbookRun(args: Record<string, unknown>): Promise<ToolResult> {
    const name = this.normalizeRunbookName(this.requireString(args.name, "name"));
    this.requireConfirm(args.confirm, "runbook.run");
    if (this.config.safeMode) {
      return {
        ok: false,
        changed: false,
        summary:
          "runbook.run is blocked by this MCP session's read-only mode. Review the script, then call safety.configure mode=standard confirm=true without restarting MCP.",
      };
    }
    const argListRaw = Array.isArray(args.args) ? args.args : [];
    const argList = argListRaw.map((item) => String(item));
    const stand = this.extractStand(args);

    const safeRunbooksDir = await this.ensureSafeRunbooksDirectory();
    const localPath = path.resolve(safeRunbooksDir, name);
    const runbooksRoot = `${path.resolve(safeRunbooksDir)}${path.sep}`;
    if (!localPath.startsWith(runbooksRoot)) {
      throw new Error("Runbook path escapes the configured runbooks directory.");
    }
    const stat = await fs.lstat(localPath).catch((error: unknown) => {
      if (error instanceof Error && (error as NodeJS.ErrnoException).code === "ENOENT") {
        return null;
      }
      throw error;
    });
    if (stat?.isSymbolicLink()) {
      throw new Error(`Refusing to execute a symbolic-link runbook: ${name}.`);
    }
    if (!stat || !stat.isFile()) {
      return {
        ok: false,
        changed: false,
        summary: `Runbook not found: ${name}`,
      };
    }
    if (stat.nlink > 1) {
      throw new Error(`Refusing to execute a linked runbook: ${name}.`);
    }
    const [realRunbooksRoot, realLocalPath] = await Promise.all([
      fs.realpath(safeRunbooksDir),
      fs.realpath(localPath),
    ]);
    const realRelative = path.relative(realRunbooksRoot, realLocalPath);
    if (!realRelative || realRelative.startsWith("..") || path.isAbsolute(realRelative)) {
      throw new Error("Resolved runbook path escapes the configured runbooks directory.");
    }

    const content = await fs.readFile(localPath, "utf8");
    assertNonCatastrophicShellCommand(content);
    const metadata = this.parseRunbookMetadata(content);

    return this.withSsh(stand, async (ssh) => {
      let remoteDir = "";
      try {
        const prepare = await ssh.exec("umask 077; mktemp -d /tmp/devops-mcp-runbook.XXXXXX");
        remoteDir = prepare.stdout.trim();
        if (!prepare.ok || !/^\/tmp\/devops-mcp-runbook\.[A-Za-z0-9]+$/.test(remoteDir)) {
          throw new Error(
            `Unable to prepare isolated remote runbook directory: ${prepare.stderr || prepare.stdout}`,
          );
        }
        const remotePath = `${remoteDir}/runbook.sh`;
        await ssh.putContent(content, remotePath);
        const chmod = await ssh.exec(`chmod 700 ${quoteShellArg(remotePath)}`);
        if (!chmod.ok) {
          throw new Error(`Unable to make uploaded runbook executable: ${chmod.stderr || chmod.stdout}`);
        }

        const joinedArgs = argList.map((item) => quoteShellArg(item)).join(" ");
        const command = `${quoteShellArg(remotePath)}${joinedArgs ? ` ${joinedArgs}` : ""}`;
        const sudo = args.sudo === true;
        const run = sudo
          ? await ssh.execWithSudoFallback(command, { timeoutMs: 10 * 60_000 })
          : await ssh.exec(command, { timeoutMs: 10 * 60_000 });

        return {
          ok: run.ok,
          // Metadata is advisory: a script marked read-only can still mutate the host.
          changed: run.ok,
          summary: run.ok ? `Runbook ${name} executed successfully.` : `Runbook ${name} failed.`,
          data: {
            name,
            sudo,
            declared_read_only: metadata.readOnly,
            declared_needs_confirm: metadata.needsConfirm,
            stdout: run.stdout,
            stderr: run.stderr,
            code: run.code,
          },
          warnings: metadata.readOnly
            ? ["Runbook read-only metadata is declarative and was not trusted for authorization."]
            : undefined,
        };
      } finally {
        if (remoteDir) {
          await ssh.exec(`rm -rf -- ${quoteShellArg(remoteDir)}`).catch(() => undefined);
        }
      }
    });
  }

  public async systemHealth(args: Record<string, unknown> = {}): Promise<ToolResult> {
    const stand = this.extractStand(args);
    return this.withSsh(stand, async (ssh) => {
      const [uptime, disk, memory, failed, top] = await this.execProbeBatch(ssh, [
        "uptime 2>/dev/null || true",
        "df -h / /var 2>/dev/null || true",
        "free -h 2>/dev/null || true",
        "systemctl --failed --no-legend --plain 2>/dev/null || true",
        "ps -eo pid,pcpu,pmem,comm --sort=-pcpu | head -n 12 2>/dev/null || true",
      ]);

      return {
        ok: true,
        changed: false,
        summary: "System health snapshot collected.",
        data: {
          uptime: uptime.stdout,
          disk: disk.stdout,
          memory: memory.stdout,
          failedUnits: failed.stdout,
          top: top.stdout,
        },
      };
    });
  }

  public async diagnosticsProfileList(): Promise<ToolResult> {
    return {
      ok: true,
      changed: false,
      summary: `Diagnostics profiles listed: ${DIAGNOSTIC_PROFILES.length}.`,
      data: {
        profiles: DIAGNOSTIC_PROFILES,
        workflow: [
          "diagnostics.profile_list",
          "diagnostics.package_catalog",
          "diagnostics.package_mirror_search",
          "diagnostics.package_install (only if a required analyzer is missing)",
          "diagnostics.collect",
          "diagnostics.analyze",
        ],
      },
    };
  }

  public async diagnosticsPackageCatalog(): Promise<ToolResult> {
    return {
      ok: true,
      changed: false,
      summary: `Diagnostic package catalog listed: ${DIAGNOSTICS_PACKAGES.length}.`,
      data: {
        packages: DIAGNOSTICS_PACKAGES.map((pkg) => ({
          id: pkg.id,
          title: pkg.title,
          category: pkg.category,
          description: pkg.description,
          executables: pkg.executables,
          os_packages: pkg.osPackages,
          git_repo: pkg.gitRepo ?? null,
          source_url: pkg.sourceUrl ?? null,
          mirror_families: pkg.mirrorFamilies,
        })),
      },
    };
  }

  public async diagnosticsPackageMirrorSearch(args: Record<string, unknown>): Promise<ToolResult> {
    const packageId = typeof args.package === "string" && args.package.trim() ? args.package.trim() : "";
    const pkg = packageId ? this.requireDiagnosticsPackage(packageId) : null;
    const region =
      typeof args.region === "string" && args.region.trim() ? args.region.trim().toLowerCase() : "auto";
    const customMirrors = this.extractStringArray(args.custom_mirrors).map((url, index) =>
      this.requireMirrorUrl(url, `custom_mirrors[${index}]`),
    );
    const stand = this.extractStand(args);

    return this.withSsh(stand, async (ssh) => {
      const platform = await this.detectLinuxPlatform(ssh);
      const candidates = this.buildMirrorCandidates(platform, pkg, region, customMirrors);
      const probes = await this.probeMirrorCandidates(ssh, platform, candidates);
      const ok = probes.filter((probe) => probe.ok);
      const best = ok[0] ?? null;

      return {
        ok: true,
        changed: false,
        summary: best
          ? `Mirror search completed; best reachable mirror: ${best.url}.`
          : "Mirror search completed; no reachable mirror was confirmed.",
        data: {
          package: pkg?.id ?? null,
          platform,
          candidates: probes,
          best,
        },
        warnings: best
          ? []
          : [
              "No mirror probe succeeded. Pass custom_mirrors with an approved internal mirror or use configured repositories.",
            ],
      };
    });
  }

  public async diagnosticsPackageInstall(args: Record<string, unknown>): Promise<ToolResult> {
    this.requireConfirm(args.confirm, "diagnostics.package_install");
    const pkg = this.requireDiagnosticsPackage(this.requireString(args.package, "package"));
    const mirrorUrl =
      typeof args.mirror_url === "string" && args.mirror_url.trim()
        ? this.requireMirrorUrl(args.mirror_url, "mirror_url")
        : "";
    const installRoot =
      typeof args.install_root === "string" && args.install_root.trim()
        ? args.install_root.trim()
        : "/opt/devops-mcp-tools";
    if (!path.isAbsolute(installRoot) || /[\r\n\0]/.test(installRoot)) {
      throw new Error('Field "install_root" must be one absolute single-line path.');
    }
    const gitRef = typeof args.git_ref === "string" && args.git_ref.trim() ? args.git_ref.trim().toLowerCase() : "";
    const expectedSha256 =
      typeof args.expected_sha256 === "string" && args.expected_sha256.trim()
        ? args.expected_sha256.trim().toLowerCase()
        : "";
    if (gitRef && !/^[a-f0-9]{40}$/.test(gitRef)) {
      throw new Error('Field "git_ref" must be one full 40-character commit SHA.');
    }
    if (expectedSha256 && !/^[a-f0-9]{64}$/.test(expectedSha256)) {
      throw new Error('Field "expected_sha256" must be one 64-character SHA-256 digest.');
    }
    const stand = this.extractStand(args);

    return this.withSsh(stand, async (ssh) => {
      const platform = await this.detectLinuxPlatform(ssh);
      const plan = this.buildPackageInstallPlan(pkg, platform, mirrorUrl, installRoot, { gitRef, expectedSha256 });
      if (!plan.command) {
        return {
          ok: false,
          changed: false,
          summary: `No supported install route for ${pkg.id} on package manager ${platform.packageManager}.`,
          data: {
            package: pkg,
            platform,
            install_root: installRoot,
            reason: plan.reason,
            next: [
              "Run diagnostics.package_mirror_search with custom_mirrors for an approved package/source mirror.",
              "Add a runbook for organization-specific repository bootstrap if this package requires a private repository.",
            ],
          },
        };
      }

      const run = await ssh.execWithSudoFallback(plan.command, { timeoutMs: 20 * 60_000 });
      const availability = await this.collectPackageAvailability(ssh, [pkg]);

      return {
        ok: run.ok,
        changed: run.ok,
        summary: run.ok
          ? `Installed diagnostic package ${pkg.id}.`
          : `Failed to install diagnostic package ${pkg.id}.`,
        data: {
          package: pkg.id,
          platform,
          mirror_url: mirrorUrl || null,
          install_root: installRoot,
          git_ref: gitRef || null,
          expected_sha256: expectedSha256 || null,
          route: plan.route,
          command: plan.command,
          stdout: run.stdout,
          stderr: run.stderr,
          availability,
        },
        warnings: run.ok
          ? []
          : [
              "Install failed. Check stderr and rerun mirror search with custom_mirrors if repository access is the issue.",
            ],
      };
    });
  }

  public async diagnosticsCollect(args: Record<string, unknown>): Promise<ToolResult> {
    const profile = this.requireDiagnosticsProfile(this.requireString(args.profile, "profile"));
    if (profile === "pm2-crash-loop") {
      return this.pm2Diagnose({ ...args, process: args.target });
    }
    if (profile === "high-load") {
      return this.loadDiagnose(args);
    }
    if (profile === "logs") {
      return this.logsCollect({ ...args, scope: "all" });
    }
    if (profile === "security-suspicion") {
      return this.securityTriage({ ...args, level: "deep" });
    }
    if (profile === "malware") {
      return this.malwareScan({ ...args, engine: "available" });
    }

    const stand = this.extractStand(args);
    const target = typeof args.target === "string" && args.target.trim() ? args.target.trim() : undefined;
    const since = this.extractSince(args);
    const lines = this.extractLineLimit(args, 500);
    const durationSeconds = this.extractDurationSeconds(args, 60);
    const save = args.save === undefined ? true : Boolean(args.save);

    return this.withSsh(stand, async (ssh, connection) => {
      const specs =
        profile === "disk-growth"
          ? this.buildDiskGrowthCommands(lines)
          : profile === "network-availability"
            ? this.buildNetworkAvailabilityCommands(target, lines)
            : [
                ...this.buildLoadCommands(durationSeconds),
                ...this.buildLogsCommands("all", target, since, lines),
                ...this.buildPm2Commands(target, since, lines),
                ...this.buildDiskGrowthCommands(lines),
                ...this.buildNetworkAvailabilityCommands(target, lines),
                ...this.buildSecurityTriageCommands("deep", false),
              ];
      const sections = await this.runDiagnosticSections(ssh, specs);
      const analysis = await this.analyzeDiagnosticSections(ssh, profile, sections);
      const bundle: DiagnosticsBundle = {
        id: this.diagnosticsId(profile),
        kind: profile,
        generatedAt: nowIso(),
        host: connection.host,
        target,
        sections,
        analysis,
      };
      const saved = save ? await this.saveDiagnosticsBundle(bundle) : null;

      return {
        ok: true,
        changed: save,
        summary: `${profile} diagnostics collected: ${analysis.findings.length} findings, confidence=${analysis.confidence}.`,
        data: {
          bundle: this.bundleSummary(bundle),
          report: saved,
        },
        warnings: analysis.findings
          .filter((finding) => finding.severity !== "info")
          .map((finding) => `${finding.title}: ${finding.evidence}`),
        next: [{ tool: "diagnostics.analyze", reason: "Review saved bundle with deterministic post-processing." }],
      };
    });
  }

  public async diagnosticsAnalyze(args: Record<string, unknown>): Promise<ToolResult> {
    const reportPath = this.requireString(args.report_path, "report_path");
    const resolved = await this.resolveDiagnosticsJsonPath(reportPath);
    const raw = await fs.readFile(resolved, "utf8");
    const parsed = JSON.parse(raw) as DiagnosticsBundle;
    const analysis = this.analyzeSavedBundle(parsed);

    return {
      ok: true,
      changed: false,
      summary: `Diagnostics analysis completed: ${analysis.findings.length} findings, confidence=${analysis.confidence}.`,
      data: {
        report_path: resolved,
        kind: parsed.kind,
        generated_at: parsed.generatedAt,
        host: parsed.host,
        target: parsed.target ?? null,
        analysis,
      },
      warnings: analysis.findings
        .filter((finding) => finding.severity !== "info")
        .map((finding) => `${finding.title}: ${finding.evidence}`),
    };
  }

  public async pm2Diagnose(args: Record<string, unknown>): Promise<ToolResult> {
    const processName = typeof args.process === "string" && args.process.trim() ? args.process.trim() : "";
    const since = this.extractSince(args);
    const lines = this.extractLineLimit(args, 1000);
    const save = args.save === undefined ? true : Boolean(args.save);
    const stand = this.extractStand(args);

    return this.withSsh(stand, async (ssh, connection) => {
      const sections = await this.runDiagnosticSections(
        ssh,
        this.buildPm2Commands(processName || undefined, since, lines),
      );
      const analysis = await this.analyzeDiagnosticSections(ssh, "pm2-crash-loop", sections);
      const bundle: DiagnosticsBundle = {
        id: this.diagnosticsId("pm2-crash-loop"),
        kind: "pm2-crash-loop",
        generatedAt: nowIso(),
        host: connection.host,
        target: processName || undefined,
        sections,
        analysis,
      };
      const saved = save ? await this.saveDiagnosticsBundle(bundle) : null;
      return {
        ok: true,
        changed: save,
        summary: `PM2 diagnosis collected: ${analysis.findings.length} findings, confidence=${analysis.confidence}.`,
        data: {
          bundle: this.bundleSummary(bundle),
          report: saved,
        },
        warnings: analysis.findings
          .filter((finding) => finding.severity !== "info")
          .map((finding) => `${finding.title}: ${finding.evidence}`),
      };
    });
  }

  public async loadDiagnose(args: Record<string, unknown>): Promise<ToolResult> {
    const durationSeconds = this.extractDurationSeconds(args, 60);
    const save = args.save === undefined ? true : Boolean(args.save);
    const stand = this.extractStand(args);

    return this.withSsh(stand, async (ssh, connection) => {
      const sections = await this.runDiagnosticSections(ssh, this.buildLoadCommands(durationSeconds));
      const analysis = await this.analyzeDiagnosticSections(ssh, "high-load", sections);
      const bundle: DiagnosticsBundle = {
        id: this.diagnosticsId("high-load"),
        kind: "high-load",
        generatedAt: nowIso(),
        host: connection.host,
        sections,
        analysis,
      };
      const saved = save ? await this.saveDiagnosticsBundle(bundle) : null;
      return {
        ok: true,
        changed: save,
        summary: `Load diagnosis collected over ${durationSeconds}s: ${analysis.findings.length} findings, confidence=${analysis.confidence}.`,
        data: {
          bundle: this.bundleSummary(bundle),
          report: saved,
        },
        warnings: analysis.findings
          .filter((finding) => finding.severity !== "info")
          .map((finding) => `${finding.title}: ${finding.evidence}`),
      };
    });
  }

  public async logsCollect(args: Record<string, unknown>): Promise<ToolResult> {
    const scope = typeof args.scope === "string" && args.scope.trim() ? args.scope.trim() : "all";
    const allowedScopes = new Set([
      "all",
      "system",
      "nginx",
      "pm2",
      "docker",
      "auth",
      "kernel",
      "cron",
      "packages",
    ]);
    if (!allowedScopes.has(scope)) {
      throw new Error(
        'Field "scope" must be one of: all, system, nginx, pm2, docker, auth, kernel, cron, packages.',
      );
    }
    const target = typeof args.target === "string" && args.target.trim() ? args.target.trim() : undefined;
    const since = this.extractSince(args);
    const lines = this.extractLineLimit(args, 1000);
    const save = args.save === undefined ? true : Boolean(args.save);
    const stand = this.extractStand(args);

    return this.withSsh(stand, async (ssh, connection) => {
      const sections = await this.runDiagnosticSections(ssh, this.buildLogsCommands(scope, target, since, lines));
      const analysis = await this.analyzeDiagnosticSections(ssh, "logs", sections);
      const bundle: DiagnosticsBundle = {
        id: this.diagnosticsId("logs"),
        kind: `logs:${scope}`,
        generatedAt: nowIso(),
        host: connection.host,
        target,
        sections,
        analysis,
      };
      const saved = save ? await this.saveDiagnosticsBundle(bundle) : null;
      return {
        ok: true,
        changed: save,
        summary: `Logs collected for scope=${scope}: ${sections.length} sections.`,
        data: {
          bundle: this.bundleSummary(bundle),
          report: saved,
        },
        warnings: analysis.findings
          .filter((finding) => finding.severity !== "info")
          .map((finding) => `${finding.title}: ${finding.evidence}`),
      };
    });
  }

  public async securityTriage(args: Record<string, unknown>): Promise<ToolResult> {
    const level = typeof args.level === "string" && args.level.trim() ? args.level.trim() : "basic";
    if (!["basic", "deep"].includes(level)) {
      throw new Error('Field "level" must be basic or deep.');
    }
    const sudo = args.sudo === true;
    const save = args.save === undefined ? true : Boolean(args.save);
    const stand = this.extractStand(args);

    return this.withSsh(stand, async (ssh, connection) => {
      const sections = await this.runDiagnosticSections(
        ssh,
        this.buildSecurityTriageCommands(level as "basic" | "deep", sudo),
      );
      const analysis = await this.analyzeDiagnosticSections(ssh, "security-suspicion", sections);
      const bundle: DiagnosticsBundle = {
        id: this.diagnosticsId("security-suspicion"),
        kind: `security-suspicion:${level}`,
        generatedAt: nowIso(),
        host: connection.host,
        sections,
        analysis,
      };
      const saved = save ? await this.saveDiagnosticsBundle(bundle) : null;
      return {
        ok: true,
        changed: save,
        summary: `Security triage collected: ${analysis.findings.length} findings, confidence=${analysis.confidence}.`,
        data: {
          bundle: this.bundleSummary(bundle),
          report: saved,
        },
        warnings: analysis.findings
          .filter((finding) => finding.severity !== "info")
          .map((finding) => `${finding.title}: ${finding.evidence}`),
      };
    });
  }

  public async malwareScan(args: Record<string, unknown>): Promise<ToolResult> {
    const engine = typeof args.engine === "string" && args.engine.trim() ? args.engine.trim() : "available";
    const allowed = new Set(["available", "clamav", "chkrootkit", "rkhunter", "lynis", "loki", "maldet", "yara"]);
    if (!allowed.has(engine)) {
      throw new Error(
        'Field "engine" must be one of: available, clamav, chkrootkit, rkhunter, lynis, loki, maldet, yara.',
      );
    }
    const paths = this.requireMalwareScanPaths(args.paths);
    const save = args.save === undefined ? true : Boolean(args.save);
    const stand = this.extractStand(args);

    return this.withSsh(stand, async (ssh, connection) => {
      const sections = await this.runDiagnosticSections(ssh, this.buildMalwareScanCommands(engine, paths));
      const analysis = await this.analyzeDiagnosticSections(ssh, "malware", sections);
      const missingPackages = this.detectMissingScannerPackages(sections, engine);
      const mergedAnalysis: DiagnosticsAnalysis = {
        ...analysis,
        missingPackages: [...new Set([...analysis.missingPackages, ...missingPackages])],
        recommendedActions: [
          ...analysis.recommendedActions,
          ...missingPackages.map(
            (pkg) =>
              `Install missing scanner via diagnostics.package_mirror_search(package=${pkg}) then diagnostics.package_install(package=${pkg}, confirm=true).`,
          ),
        ],
      };
      const bundle: DiagnosticsBundle = {
        id: this.diagnosticsId("malware"),
        kind: `malware:${engine}`,
        generatedAt: nowIso(),
        host: connection.host,
        target: paths.join(", ") || undefined,
        sections,
        analysis: mergedAnalysis,
      };
      const saved = save ? await this.saveDiagnosticsBundle(bundle) : null;
      return {
        ok: true,
        changed: save,
        summary: `Malware scan profile completed with engine=${engine}: ${mergedAnalysis.findings.length} findings.`,
        data: {
          bundle: this.bundleSummary(bundle),
          report: saved,
        },
        warnings: mergedAnalysis.findings
          .filter((finding) => finding.severity !== "info")
          .map((finding) => `${finding.title}: ${finding.evidence}`),
        next: missingPackages.map((pkg) => ({
          tool: "diagnostics.package_mirror_search",
          reason: `Find a mirror before installing missing scanner ${pkg}.`,
        })),
      };
    });
  }

  public async baselineCapture(args: Record<string, unknown>): Promise<ToolResult> {
    const name = typeof args.name === "string" && args.name.trim() ? args.name.trim() : "baseline";
    const save = args.save === undefined ? true : Boolean(args.save);
    const stand = this.extractStand(args);

    return this.withSsh(stand, async (ssh, connection) => {
      const sections = await this.runDiagnosticSections(ssh, this.buildBaselineCommands());
      const analysis = await this.analyzeDiagnosticSections(ssh, "baseline", sections);
      const bundle: DiagnosticsBundle = {
        id: this.diagnosticsId(`baseline-${this.safeReportName(name)}`),
        kind: `baseline:${name}`,
        generatedAt: nowIso(),
        host: connection.host,
        sections,
        analysis,
      };
      const saved = save ? await this.saveDiagnosticsBundle(bundle, "baselines") : null;
      return {
        ok: true,
        changed: save,
        summary: `Baseline captured: ${sections.length} sections.`,
        data: {
          bundle: this.bundleSummary(bundle),
          report: saved,
        },
      };
    });
  }

  public async baselineCompare(args: Record<string, unknown>): Promise<ToolResult> {
    const beforePath = await this.resolveDiagnosticsJsonPath(
      this.requireString(args.before_path, "before_path"),
      "baselines",
    );
    const afterPath = await this.resolveDiagnosticsJsonPath(
      this.requireString(args.after_path, "after_path"),
      "baselines",
    );
    const before = JSON.parse(await fs.readFile(beforePath, "utf8")) as DiagnosticsBundle;
    const after = JSON.parse(await fs.readFile(afterPath, "utf8")) as DiagnosticsBundle;
    const diff = this.diffBundles(before, after);

    return {
      ok: true,
      changed: false,
      summary: `Baseline comparison completed: ${diff.changed_sections.length} changed sections.`,
      data: {
        before_path: beforePath,
        after_path: afterPath,
        before: this.bundleSummary(before),
        after: this.bundleSummary(after),
        diff,
      },
      warnings: diff.changed_sections.map((section) => `${section}: changed`),
    };
  }

  private requireDiagnosticsProfile(value: string): DiagnosticsProfileId {
    const normalized = value.trim() as DiagnosticsProfileId;
    if (!DIAGNOSTIC_PROFILES.some((profile) => profile.id === normalized)) {
      throw new Error(`Unknown diagnostics profile: ${value}.`);
    }
    return normalized;
  }

  private requireDiagnosticsPackage(value: string): DiagnosticsPackage {
    const normalized = value.trim();
    const pkg = DIAGNOSTICS_PACKAGES.find((entry) => entry.id === normalized);
    if (!pkg) {
      throw new Error(`Unknown diagnostics package: ${value}. Call diagnostics.package_catalog first.`);
    }
    return pkg;
  }

  private requireMirrorUrl(value: string, field: string): string {
    const normalized = value.trim();
    if (!normalized || normalized.length > 2_048 || /[\r\n\0]/.test(normalized)) {
      throw new Error(`Field "${field}" must be one non-empty single-line URL (max 2048 characters).`);
    }
    let parsed: URL;
    try {
      parsed = new URL(normalized);
    } catch {
      throw new Error(`Field "${field}" must be a valid absolute http(s) URL.`);
    }
    if (!new Set(["http:", "https:"]).has(parsed.protocol) || parsed.username || parsed.password) {
      throw new Error(`Field "${field}" must be an http(s) URL without embedded credentials.`);
    }
    return normalized;
  }

  private extractStringArray(value: unknown): string[] {
    if (!Array.isArray(value)) {
      return [];
    }
    return value
      .map((entry) => (typeof entry === "string" ? entry.trim() : ""))
      .filter((entry) => entry.length > 0);
  }

  private requireMalwareScanPaths(value: unknown): string[] {
    if (value === undefined || value === null) {
      return [];
    }
    if (!Array.isArray(value)) {
      throw new Error('Field "paths" must be an array of absolute paths.');
    }
    if (value.length > 64) {
      throw new Error('Field "paths" may contain at most 64 paths.');
    }

    return value.map((entry, index) => {
      if (typeof entry !== "string") {
        throw new Error(`Field "paths[${index}]" must be an absolute path.`);
      }
      const normalized = entry.trim();
      if (
        !normalized ||
        normalized.length > 4_096 ||
        /[\r\n\0]/.test(normalized) ||
        normalized.startsWith("-") ||
        !path.posix.isAbsolute(normalized)
      ) {
        throw new Error(
          `Field "paths[${index}]" must be one absolute single-line path (max 4096 characters) and cannot be a command option.`,
        );
      }
      return normalized;
    });
  }

  private extractSince(args: Record<string, unknown>): string {
    return typeof args.since === "string" && args.since.trim() ? args.since.trim() : "2 hours ago";
  }

  private extractLineLimit(args: Record<string, unknown>, fallback: number): number {
    const raw = typeof args.lines === "number" ? args.lines : Number.parseInt(String(args.lines ?? ""), 10);
    if (!Number.isFinite(raw)) {
      return fallback;
    }
    return Math.max(50, Math.min(5000, Math.trunc(raw)));
  }

  private extractDurationSeconds(args: Record<string, unknown>, fallback: number): number {
    const raw =
      typeof args.duration_seconds === "number"
        ? args.duration_seconds
        : Number.parseInt(String(args.duration_seconds ?? ""), 10);
    if (!Number.isFinite(raw)) {
      return fallback;
    }
    return Math.max(5, Math.min(300, Math.trunc(raw)));
  }

  private diagnosticsId(kind: string): string {
    const stamp = nowIso().replace(/[:.]/g, "-");
    return `${this.safeReportName(kind)}-${stamp}`;
  }

  private safeReportName(value: string): string {
    return (
      value
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9._-]+/g, "-")
        .replace(/^-+|-+$/g, "") || "diagnostics"
    );
  }

  private async runDiagnosticSections(
    ssh: CommandExecutor,
    specs: DiagnosticCommandSpec[],
  ): Promise<DiagnosticSection[]> {
    return this.mapWithConcurrency(specs, 4, async (spec) => {
      const command = spec.sudo ? `[ "$(id -u)" = "0" ] || exit 77\n${spec.command}` : spec.command;
      const run = spec.sudo
        ? await ssh.execWithSudoFallback(command, { timeoutMs: spec.timeoutMs ?? this.config.commandTimeoutMs })
        : await ssh.exec(command, { timeoutMs: spec.timeoutMs ?? this.config.commandTimeoutMs });
      return {
        name: spec.name,
        command: redactDiagnosticText(spec.command),
        ok: run.ok,
        code: run.code,
        durationMs: run.durationMs,
        stdout: truncate(this.sanitizeDiagnosticOutput(spec.name, run.stdout), this.config.maxOutputChars),
        stderr: truncate(redactDiagnosticText(run.stderr), this.config.maxOutputChars),
        timedOut: run.timedOut,
      } satisfies DiagnosticSection;
    });
  }

  private async mapWithConcurrency<T, R>(
    items: readonly T[],
    concurrency: number,
    worker: (item: T, index: number) => Promise<R>,
  ): Promise<R[]> {
    if (items.length === 0) {
      return [];
    }
    const results = new Array<R>(items.length);
    let nextIndex = 0;
    const workerCount = Math.max(1, Math.min(Math.trunc(concurrency), items.length));

    await Promise.all(
      Array.from({ length: workerCount }, async () => {
        while (true) {
          const index = nextIndex;
          nextIndex += 1;
          if (index >= items.length) {
            return;
          }
          results[index] = await worker(items[index], index);
        }
      }),
    );

    return results;
  }

  private async execProbeBatch(
    ssh: CommandExecutor,
    commands: readonly string[],
    concurrency = 4,
  ): Promise<RemoteCommandResult[]> {
    return this.mapWithConcurrency(commands, concurrency, (command) => ssh.exec(command));
  }

  private async saveDiagnosticsBundle(
    bundle: DiagnosticsBundle,
    subdir = "",
  ): Promise<{ json_path: string; markdown_path: string }> {
    const baseDir = path.join(this.config.reportsDir, "diagnostics", subdir);
    await this.ensurePrivateReportDirectory(baseDir);
    const base = path.join(baseDir, bundle.id);
    const jsonPath = `${base}.json`;
    const markdownPath = `${base}.md`;
    await this.writePrivateReportFile(jsonPath, `${JSON.stringify(bundle, null, 2)}\n`);
    await writeMarkdownFile(markdownPath, this.renderDiagnosticsMarkdown(bundle));
    return { json_path: jsonPath, markdown_path: markdownPath };
  }

  private sanitizeDiagnosticOutput(sectionName: string, value: string): string {
    if (sectionName === "pm2 jlist json" || sectionName === "pm2 processes") {
      try {
        const parsed = JSON.parse(value.trim());
        if (!Array.isArray(parsed)) {
          throw new Error("PM2 jlist did not return an array.");
        }
        const safeProcesses = parsed.map((entry: unknown) => {
          const process = this.isRecord(entry) ? entry : {};
          const env = this.isRecord(process.pm2_env) ? process.pm2_env : {};
          const monit = this.isRecord(process.monit) ? process.monit : {};
          return {
            name: typeof process.name === "string" ? process.name : null,
            pid: typeof process.pid === "number" ? process.pid : null,
            pm_id: typeof process.pm_id === "number" ? process.pm_id : null,
            status: typeof env.status === "string" ? env.status : null,
            exec_mode: typeof env.exec_mode === "string" ? env.exec_mode : null,
            instances: typeof env.instances === "number" ? env.instances : null,
            restart_time: typeof env.restart_time === "number" ? env.restart_time : null,
            unstable_restarts: typeof env.unstable_restarts === "number" ? env.unstable_restarts : null,
            created_at: typeof env.created_at === "number" ? env.created_at : null,
            uptime: typeof env.pm_uptime === "number" ? env.pm_uptime : null,
            version: typeof env.version === "string" ? env.version : null,
            node_version: typeof env.node_version === "string" ? env.node_version : null,
            monit: {
              cpu: typeof monit.cpu === "number" ? monit.cpu : null,
              memory: typeof monit.memory === "number" ? monit.memory : null,
            },
          };
        });
        return JSON.stringify(safeProcesses, null, 2);
      } catch {
        return value.trim() ? "[PM2 JSON omitted because it could not be safely parsed]" : "[]";
      }
    }
    return redactDiagnosticText(value);
  }

  private async ensurePrivateReportDirectory(directory: string): Promise<void> {
    const workspaceRoot = path.resolve(this.config.rootDir);
    const reportsRoot = path.resolve(this.config.reportsDir);
    const requested = path.resolve(directory);
    const reportRelative = path.relative(reportsRoot, requested);
    const workspaceRelative = path.relative(workspaceRoot, reportsRoot);
    if (
      !workspaceRelative ||
      workspaceRelative.startsWith("..") ||
      path.isAbsolute(workspaceRelative) ||
      reportRelative.startsWith("..") ||
      path.isAbsolute(reportRelative)
    ) {
      throw new Error("Report directories must remain inside the workspace reports directory.");
    }

    const existingReportsRoot = await fs.lstat(reportsRoot).catch((error: unknown) => {
      if (error instanceof Error && (error as NodeJS.ErrnoException).code === "ENOENT") {
        return null;
      }
      throw error;
    });
    if (existingReportsRoot?.isSymbolicLink() || (existingReportsRoot && !existingReportsRoot.isDirectory())) {
      throw new Error(`Reports root must be a real directory, not a symbolic link: ${reportsRoot}.`);
    }

    await fs.mkdir(requested, { recursive: true, mode: 0o700 });
    const requestedStat = await fs.lstat(requested);
    if (requestedStat.isSymbolicLink() || !requestedStat.isDirectory()) {
      throw new Error(`Report directory must be a real directory: ${requested}.`);
    }

    const [realWorkspace, realReports, realRequested] = await Promise.all([
      fs.realpath(workspaceRoot),
      fs.realpath(reportsRoot),
      fs.realpath(requested),
    ]);
    const reportsFromWorkspace = path.relative(realWorkspace, realReports);
    const requestedFromReports = path.relative(realReports, realRequested);
    if (
      !reportsFromWorkspace ||
      reportsFromWorkspace.startsWith("..") ||
      path.isAbsolute(reportsFromWorkspace) ||
      requestedFromReports.startsWith("..") ||
      path.isAbsolute(requestedFromReports)
    ) {
      throw new Error("Resolved report directory escapes the workspace reports root.");
    }
    await fs.chmod(reportsRoot, 0o700);
    await fs.chmod(requested, 0o700);
  }

  private async ensureSafeRunbooksDirectory(): Promise<string> {
    const workspaceRoot = path.resolve(this.config.rootDir);
    const runbooksDir = path.resolve(this.config.runbooksDir);
    const lexicalRelative = path.relative(workspaceRoot, runbooksDir);
    if (!lexicalRelative || lexicalRelative.startsWith("..") || path.isAbsolute(lexicalRelative)) {
      throw new Error("Runbooks directory must remain inside the workspace root.");
    }

    const existing = await fs.lstat(runbooksDir).catch((error: unknown) => {
      if (error instanceof Error && (error as NodeJS.ErrnoException).code === "ENOENT") {
        return null;
      }
      throw error;
    });
    if (existing?.isSymbolicLink() || (existing && !existing.isDirectory())) {
      throw new Error(`Runbooks root must be a real directory, not a symbolic link: ${runbooksDir}.`);
    }

    await fs.mkdir(runbooksDir, { recursive: true, mode: 0o755 });
    const [realWorkspace, realRunbooks] = await Promise.all([fs.realpath(workspaceRoot), fs.realpath(runbooksDir)]);
    const realRelative = path.relative(realWorkspace, realRunbooks);
    if (!realRelative || realRelative.startsWith("..") || path.isAbsolute(realRelative)) {
      throw new Error("Resolved runbooks directory escapes the workspace root.");
    }
    return runbooksDir;
  }

  private async writePrivateReportFile(filePath: string, content: string): Promise<void> {
    const existing = await fs.lstat(filePath).catch((error: unknown) => {
      if (error instanceof Error && (error as NodeJS.ErrnoException).code === "ENOENT") {
        return null;
      }
      throw error;
    });
    if (existing?.isSymbolicLink() || (existing && !existing.isFile())) {
      throw new Error(`Refusing to write a report through a non-regular path: ${filePath}.`);
    }
    await fs.writeFile(filePath, content, { encoding: "utf8", mode: 0o600 });
    await fs.chmod(filePath, 0o600);
  }

  private async resolveDiagnosticsJsonPath(inputPath: string, subdir = ""): Promise<string> {
    const allowedBase = path.resolve(this.config.reportsDir, "diagnostics", subdir);
    const candidate = path.resolve(this.config.rootDir, inputPath);
    const relative = path.relative(allowedBase, candidate);
    if (
      !relative ||
      relative.startsWith("..") ||
      path.isAbsolute(relative) ||
      path.extname(candidate).toLowerCase() !== ".json"
    ) {
      throw new Error(`Report path must be a JSON file inside ${allowedBase}.`);
    }
    const stat = await fs.lstat(candidate);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new Error("Report path must be a regular file, not a symbolic link or directory.");
    }
    const [realBase, realCandidate] = await Promise.all([fs.realpath(allowedBase), fs.realpath(candidate)]);
    const realRelative = path.relative(realBase, realCandidate);
    if (!realRelative || realRelative.startsWith("..") || path.isAbsolute(realRelative)) {
      throw new Error(`Resolved report path escapes ${realBase}.`);
    }
    return realCandidate;
  }

  private renderDiagnosticsMarkdown(bundle: DiagnosticsBundle): string {
    const lines = [
      `# Diagnostics Bundle: ${bundle.kind}`,
      ``,
      `Generated at: ${bundle.generatedAt}`,
      `Host: ${bundle.host}`,
      `Target: ${bundle.target ?? "n/a"}`,
      ``,
      `## Analysis`,
      `- Confidence: ${bundle.analysis.confidence}`,
      `- Findings: ${bundle.analysis.findings.length}`,
      `- Missing packages: ${bundle.analysis.missingPackages.join(", ") || "none"}`,
      ``,
      `### Findings`,
      ...(bundle.analysis.findings.length > 0
        ? bundle.analysis.findings.map((finding) => `- [${finding.severity}] ${finding.title}: ${finding.evidence}`)
        : ["- No high-confidence findings detected."]),
      ``,
      `### Probable Causes`,
      ...(bundle.analysis.probableCauses.length > 0
        ? bundle.analysis.probableCauses.map((item) => `- ${item}`)
        : ["- n/a"]),
      ``,
      `### Recommended Actions`,
      ...(bundle.analysis.recommendedActions.length > 0
        ? bundle.analysis.recommendedActions.map((item) => `- ${item}`)
        : ["- n/a"]),
      ``,
    ];

    for (const section of bundle.sections) {
      lines.push(`## ${section.name}`);
      lines.push(`- ok: ${section.ok}`);
      lines.push(`- code: ${section.code ?? "n/a"}`);
      lines.push(`- duration_ms: ${section.durationMs}`);
      lines.push(`- timed_out: ${section.timedOut}`);
      lines.push("");
      lines.push("```bash");
      lines.push(section.command);
      lines.push("```");
      lines.push("");
      lines.push("```text");
      lines.push(truncate(section.stdout || section.stderr || "no output", 8000));
      lines.push("```");
      lines.push("");
    }

    return lines.join("\n");
  }

  private bundleSummary(bundle: DiagnosticsBundle): Record<string, unknown> {
    return {
      id: bundle.id,
      kind: bundle.kind,
      generated_at: bundle.generatedAt,
      host: bundle.host,
      target: bundle.target ?? null,
      sections: bundle.sections.length,
      findings: bundle.analysis.findings.length,
      confidence: bundle.analysis.confidence,
      missing_packages: bundle.analysis.missingPackages,
    };
  }

  private async analyzeDiagnosticSections(
    _ssh: CommandExecutor,
    kind: string,
    sections: DiagnosticSection[],
  ): Promise<DiagnosticsAnalysis> {
    return this.analyzeSavedBundle({
      id: "inline",
      kind,
      generatedAt: nowIso(),
      host: "inline",
      sections,
      analysis: {
        confidence: "low",
        findings: [],
        probableCauses: [],
        recommendedActions: [],
        missingPackages: [],
      },
    });
  }

  private analyzeSavedBundle(bundle: DiagnosticsBundle): DiagnosticsAnalysis {
    const findings: DiagnosticsAnalysis["findings"] = [];
    const probableCauses = new Set<string>();
    const recommendedActions = new Set<string>();
    const missingPackages = new Set<string>();
    const combined = bundle.sections
      .map((section) => `${section.name}\n${section.stdout}\n${section.stderr}`)
      .join("\n");
    const lower = combined.toLowerCase();

    const add = (severity: AlertLevel, title: string, evidence: string, cause?: string, action?: string): void => {
      findings.push({ severity, title, evidence: truncate(evidence, 500) });
      if (cause) {
        probableCauses.add(cause);
      }
      if (action) {
        recommendedActions.add(action);
      }
    };

    const missingMatches = combined.matchAll(/MISSING_PACKAGE:\s*([a-z0-9._-]+)/gi);
    for (const match of missingMatches) {
      missingPackages.add(match[1]);
    }

    if (/eaddrinuse|address already in use/i.test(combined)) {
      add(
        "crit",
        "Port already in use",
        "Detected EADDRINUSE/address already in use in logs.",
        "PM2 process is colliding on a bound port.",
        "Find listener with ss/lsof and fix duplicate process or port configuration.",
      );
    }
    if (/cannot find module|module_not_found|err_module_not_found/i.test(combined)) {
      add(
        "crit",
        "Node dependency/module missing",
        "Detected module resolution failure.",
        "Deploy/install step did not install the required dependency tree.",
        "Run a project-specific deploy runbook that installs dependencies and rebuilds before PM2 reload.",
      );
    }
    if (/permission denied|eacces/i.test(combined)) {
      add(
        "warn",
        "Permission denied errors",
        "Detected permission denied/EACCES.",
        "Service user may not own runtime files, sockets or log directories.",
        "Check cwd ownership, log path permissions and systemd/PM2 user.",
      );
    }
    if (/heap out of memory|javascript heap|allocation failed/i.test(combined)) {
      add(
        "crit",
        "Node memory exhaustion",
        "Detected JS heap/memory allocation failure.",
        "Application exceeds memory limit or leaks memory under current workload.",
        "Inspect PM2 max_memory_restart, recent deploys and memory growth.",
      );
    }
    if (/oom-killer|out of memory: killed process|killed process \d+/i.test(combined)) {
      add(
        "crit",
        "Kernel OOM kill evidence",
        "Kernel logs mention OOM killer/killed process.",
        "Host memory pressure killed the application or dependency.",
        "Use load.diagnose and reduce memory pressure before restarting blindly.",
      );
    }
    if (/ecconnrefused|connection refused|upstream prematurely closed|connect\(\) failed/i.test(combined)) {
      add(
        "warn",
        "Upstream connection failures",
        "Detected refused/failed upstream connections.",
        "Nginx or app dependency cannot reach expected upstream.",
        "Verify process listener, Docker health and DB/cache availability.",
      );
    }
    if (
      /no space left on device|filesystem full/i.test(combined) ||
      bundle.sections.some((section) => filesystemUsage(section.stdout).some((row) => row.usedPercent >= 100))
    ) {
      add(
        "crit",
        "Disk full or no space left",
        "Disk output/logs indicate full filesystem.",
        "Full disk can break PM2, journald, DB writes and deploys.",
        "Run disk-growth profile and clear/rotate logs or docker artifacts.",
      );
    }
    if (/failed password|invalid user|authentication failure|break-in attempt/i.test(combined)) {
      add(
        "warn",
        "Authentication attack noise",
        "Auth logs contain failed password/invalid user events.",
        "SSH is being probed or attacked.",
        "Check fail2ban, SSH password auth, allowed users and firewall exposure.",
      );
    }
    if (/world-writable|suid|\/tmp|\/dev\/shm/i.test(lower) && bundle.kind.includes("security")) {
      add(
        "warn",
        "Persistence/suspicious file surface",
        "Security profile found writable/temp/SUID persistence-relevant artifacts.",
        "Host may have risky persistence surfaces or suspicious temp executables.",
        "Review section output manually; run malware.scan with installed scanners.",
      );
    }
    if (/infected files|infected:|found virus|possible rootkit|warning: suspicious|malware/i.test(combined)) {
      add(
        "crit",
        "Scanner reported suspicious malware/rootkit signal",
        "Malware/rootkit scanner output contains suspicious indicators.",
        "Host may be compromised or scanner produced a false positive requiring review.",
        "Do not delete automatically; preserve evidence, isolate if needed, and review scanner output.",
      );
    }
    if (/command not found|not installed|scanner_missing/i.test(lower)) {
      add(
        "info",
        "Diagnostic analyzer missing",
        "One or more optional analyzers are not installed.",
        undefined,
        "Use diagnostics.package_mirror_search then diagnostics.package_install for required analyzer packages.",
      );
    }

    const cpuTop = bundle.sections.find((section) => section.name.includes("top processes"));
    if (cpuTop && /(?:^|\n)\s*\d+\s+\d+\s+\S+\s+\S+\s+([5-9]\d|100)\./.test(cpuTop.stdout)) {
      add(
        "warn",
        "High CPU process observed",
        "Top process sample shows a process near or above 50% CPU.",
        "Host load may be driven by a specific process.",
        "Use load.diagnose with longer duration and inspect the top process logs.",
      );
    }

    let confidence: DiagnosticsAnalysis["confidence"] = "low";
    const criticalCount = findings.filter((finding) => finding.severity === "crit").length;
    if (criticalCount > 0 || probableCauses.size > 0) {
      confidence = findings.length >= 2 ? "high" : "medium";
    } else if (findings.length > 0) {
      confidence = "medium";
    }

    return {
      confidence,
      findings,
      probableCauses: [...probableCauses],
      recommendedActions: [...recommendedActions],
      missingPackages: [...missingPackages],
    };
  }

  private buildPm2Commands(processName: string | undefined, since: string, lines: number): DiagnosticCommandSpec[] {
    const proc = processName ? quoteShellArg(processName) : "";
    const grepProc = processName ? ` | grep -F -- ${quoteShellArg(processName)} || true` : " || true";
    const pm2Logs = processName
      ? `pm2 logs ${proc} --lines ${lines} --nostream --no-color 2>&1 || true`
      : `pm2 logs --lines ${lines} --nostream --no-color 2>&1 || true`;
    return [
      { name: "pm2 jlist json", command: "pm2 jlist 2>/dev/null || echo '[]'" },
      { name: "pm2 pretty list", command: "pm2 ls --no-color 2>/dev/null || true" },
      {
        name: "pm2 describe",
        command: processName
          ? `pm2 describe ${proc} --no-color 2>&1 || true`
          : "pm2 describe all --no-color 2>&1 || true",
      },
      { name: "pm2 logs", command: pm2Logs, timeoutMs: 60_000 },
      { name: "listeners for pm2/node", command: `ss -tulpn 2>/dev/null | grep -Ei 'node|pm2'${grepProc}` },
      {
        name: "kernel oom evidence",
        command: `journalctl -k --since ${quoteShellArg(since)} --no-pager 2>/dev/null | grep -Ei 'oom|out of memory|killed process' | tail -n 120 || dmesg 2>/dev/null | grep -Ei 'oom|out of memory|killed process' | tail -n 120 || true`,
      },
      {
        name: "recent service journal errors",
        command: `journalctl --since ${quoteShellArg(since)} -p warning..alert --no-pager 2>/dev/null | grep -Ei 'pm2|node|npm|${processName ? this.escapeGrepPattern(processName) : "node"}' | tail -n 200 || true`,
      },
      {
        name: "runtime resources",
        command:
          "uptime; free -h 2>/dev/null || true; df -h / /var 2>/dev/null || true; ps -eo pid,ppid,user,stat,pcpu,pmem,etimes,comm,args --sort=-pcpu | head -n 30",
      },
    ];
  }

  private buildLoadCommands(durationSeconds: number): DiagnosticCommandSpec[] {
    const samples = Math.max(2, Math.min(60, durationSeconds));
    return [
      {
        name: "load overview",
        command:
          "printf 'nproc='; nproc 2>/dev/null || echo unknown; uptime; cat /proc/loadavg 2>/dev/null || true; free -h 2>/dev/null || true; cat /proc/pressure/cpu /proc/pressure/memory /proc/pressure/io 2>/dev/null || true",
      },
      {
        name: "top processes cpu",
        command: "ps -eo pid,ppid,user,stat,pcpu,pmem,etimes,comm,args --sort=-pcpu | head -n 35",
      },
      {
        name: "top processes memory",
        command: "ps -eo pid,ppid,user,stat,pcpu,pmem,etimes,comm,args --sort=-pmem | head -n 35",
      },
      {
        name: "vmstat sample",
        command: `vmstat 1 ${samples} 2>/dev/null || true`,
        timeoutMs: (samples + 5) * 1000,
      },
      {
        name: "pidstat sample",
        command: `if command -v pidstat >/dev/null 2>&1; then pidstat -dur 1 ${samples}; else echo 'MISSING_PACKAGE: sysstat'; fi`,
        timeoutMs: (samples + 5) * 1000,
      },
      {
        name: "iostat sample",
        command: `if command -v iostat >/dev/null 2>&1; then iostat -xz 1 ${samples}; else echo 'MISSING_PACKAGE: sysstat'; fi`,
        timeoutMs: (samples + 5) * 1000,
      },
      {
        name: "network socket summary",
        command:
          "ss -s 2>/dev/null || true; ss -tan state established 2>/dev/null | awk 'NR>1 {print $4\" -> \"$5}' | sort | uniq -c | sort -nr | head -n 40 || true",
      },
      {
        name: "docker stats",
        command:
          "docker stats --no-stream --format 'table {{.Name}}\\t{{.CPUPerc}}\\t{{.MemUsage}}\\t{{.NetIO}}\\t{{.BlockIO}}' 2>/dev/null || true",
      },
    ];
  }

  private buildLogsCommands(
    scope: string,
    target: string | undefined,
    since: string,
    lines: number,
  ): DiagnosticCommandSpec[] {
    const specs: DiagnosticCommandSpec[] = [];
    const include = (name: string): boolean => scope === "all" || scope === name;
    const targetGrep = target ? ` | grep -F -- ${quoteShellArg(target)} || true` : "";

    if (include("system")) {
      specs.push({
        name: "journal warnings",
        command: `journalctl --since ${quoteShellArg(since)} -p warning..alert --no-pager 2>/dev/null | tail -n ${lines}${targetGrep}`,
      });
      specs.push({
        name: "failed systemd units",
        command: "systemctl --failed --no-legend --plain 2>/dev/null || true",
      });
    }
    if (include("nginx")) {
      specs.push({
        name: "nginx error log",
        command: `tail -n ${lines} /var/log/nginx/error.log 2>/dev/null${targetGrep} || true`,
      });
      specs.push({
        name: "nginx recent access status",
        command: `tail -n ${Math.min(lines, 5000)} /var/log/nginx/access.log 2>/dev/null | awk '{codes[$9]++} END {for (c in codes) print c,codes[c]}' | sort || true`,
      });
      specs.push({
        name: "nginx upstream failures",
        command: `tail -n ${Math.min(lines, 5000)} /var/log/nginx/error.log 2>/dev/null | grep -Ei 'upstream|connect\\(\\)|refused|timeout|prematurely' | tail -n 300 || true`,
      });
    }
    if (include("pm2")) {
      specs.push({
        name: "pm2 logs all",
        command: `pm2 logs ${target ? quoteShellArg(target) : ""} --lines ${lines} --nostream --no-color 2>&1 || true`,
        timeoutMs: 60_000,
      });
    }
    if (include("docker")) {
      specs.push({
        name: "docker recent events",
        command: `docker events --since ${quoteShellArg(since)} --until 0s 2>/dev/null | tail -n ${lines} || true`,
        timeoutMs: 30_000,
      });
      specs.push({
        name: "docker ps",
        command: "docker ps -a --format '{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}' 2>/dev/null || true",
      });
      if (target) {
        specs.push({
          name: "docker target logs",
          command: `docker logs --tail ${lines} ${quoteShellArg(target)} 2>&1 || true`,
          timeoutMs: 60_000,
        });
      }
    }
    if (include("auth")) {
      specs.push({
        name: "auth log failures",
        command: `journalctl --since ${quoteShellArg(since)} _COMM=sshd --no-pager 2>/dev/null | tail -n ${lines} || tail -n ${lines} /var/log/auth.log /var/log/secure 2>/dev/null || true`,
      });
    }
    if (include("kernel")) {
      specs.push({
        name: "kernel warnings",
        command: `journalctl -k --since ${quoteShellArg(since)} -p warning..alert --no-pager 2>/dev/null | tail -n ${lines} || dmesg 2>/dev/null | tail -n ${lines} || true`,
      });
    }
    if (include("cron")) {
      specs.push({
        name: "cron logs",
        command: `journalctl --since ${quoteShellArg(since)} -u cron -u crond --no-pager 2>/dev/null | tail -n ${lines} || grep -Ei 'CRON|crond' /var/log/syslog /var/log/cron 2>/dev/null | tail -n ${lines} || true`,
      });
    }
    if (include("packages")) {
      specs.push({
        name: "package manager logs",
        command: `tail -n ${lines} /var/log/apt/history.log /var/log/dpkg.log /var/log/yum.log /var/log/dnf.log /var/log/apk.log 2>/dev/null || true`,
      });
    }

    return specs;
  }

  private buildDiskGrowthCommands(lines: number): DiagnosticCommandSpec[] {
    return [
      { name: "filesystem usage", command: "df -hT 2>/dev/null || true; echo; df -ih 2>/dev/null || true" },
      {
        name: "largest root directories",
        command: "du -xhd1 / /var /home /srv /opt 2>/dev/null | sort -h | tail -n 80 || true",
        timeoutMs: 60_000,
      },
      { name: "journald disk usage", command: "journalctl --disk-usage 2>/dev/null || true" },
      { name: "docker disk usage", command: "docker system df -v 2>/dev/null || true", timeoutMs: 60_000 },
      {
        name: "large logs",
        command: `find /var/log /var/www /srv /opt -xdev -type f -size +50M -printf '%s %TY-%Tm-%Td %p\\n' 2>/dev/null | sort -n | tail -n ${Math.min(lines, 300)} || true`,
        timeoutMs: 60_000,
      },
      {
        name: "deleted open files",
        command:
          "if command -v lsof >/dev/null 2>&1; then lsof +L1 2>/dev/null | head -n 200; else echo 'MISSING_PACKAGE: lsof'; fi",
        sudo: true,
        timeoutMs: 60_000,
      },
    ];
  }

  private buildNetworkAvailabilityCommands(target: string | undefined, lines: number): DiagnosticCommandSpec[] {
    const targetUrl = target && /^https?:\/\//i.test(target) ? target : target ? `https://${target}` : "";
    return [
      {
        name: "listeners",
        command: `ss -tulpn 2>/dev/null | head -n ${Math.min(lines, 500)} || netstat -tulpn 2>/dev/null | head -n ${Math.min(lines, 500)} || true`,
        sudo: true,
      },
      {
        name: "socket states",
        command:
          "ss -s 2>/dev/null || true; ss -tan 2>/dev/null | awk 'NR>1 {s[$1]++} END {for (k in s) print k,s[k]}' | sort || true",
      },
      {
        name: "nginx config upstreams",
        command:
          "grep -R --line-number --no-messages -E 'server_name|proxy_pass|upstream ' /etc/nginx/sites-enabled /etc/nginx/conf.d 2>/dev/null | head -n 300 || true",
      },
      {
        name: "firewall state",
        command:
          "ufw status verbose 2>/dev/null || firewall-cmd --list-all 2>/dev/null || iptables -S 2>/dev/null | head -n 200 || true",
        sudo: true,
      },
      {
        name: "dns target",
        command: target
          ? `(dig +short ${quoteShellArg(target.replace(/^https?:\/\//, ""))} 2>/dev/null || getent hosts ${quoteShellArg(target.replace(/^https?:\/\//, ""))} || true)`
          : "echo 'target not provided'",
      },
      {
        name: "curl target timing",
        command: targetUrl
          ? `curl -k -sS -o /dev/null -w 'code=%{http_code} dns=%{time_namelookup} connect=%{time_connect} tls=%{time_appconnect} first_byte=%{time_starttransfer} total=%{time_total}\\n' ${quoteShellArg(targetUrl)} 2>&1 || true`
          : "echo 'target not provided'",
      },
      {
        name: "certificates",
        command:
          'for cert in /etc/letsencrypt/live/*/fullchain.pem; do [ -f "$cert" ] && printf \'%s|\' "$cert" && openssl x509 -noout -subject -issuer -enddate -in "$cert" 2>/dev/null; done 2>/dev/null || true',
      },
    ];
  }

  private buildSecurityTriageCommands(level: "basic" | "deep", sudo: boolean): DiagnosticCommandSpec[] {
    const base: DiagnosticCommandSpec[] = [
      {
        name: "identity and uptime",
        command: "id; hostname -f 2>/dev/null || hostname; uptime; who -a 2>/dev/null || true",
      },
      {
        name: "users and shells",
        command: 'awk -F: \'$7 !~ /(nologin|false)$/ {print $1":"$3":"$6":"$7}\' /etc/passwd 2>/dev/null || true',
        sudo,
      },
      {
        name: "sudoers",
        command:
          "grep -R --line-number --no-messages -E 'ALL|NOPASSWD|sudo' /etc/sudoers /etc/sudoers.d 2>/dev/null || true",
        sudo,
      },
      {
        name: "ssh authorized keys",
        command:
          'for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do [ -f "$f" ] && echo "### $f" && sed -n \'1,80p\' "$f"; done 2>/dev/null || true',
        sudo,
      },
      {
        name: "auth failures",
        command:
          "journalctl --since '24 hours ago' _COMM=sshd --no-pager 2>/dev/null | grep -Ei 'failed|invalid|accepted|authentication' | tail -n 300 || tail -n 300 /var/log/auth.log /var/log/secure 2>/dev/null || true",
        sudo,
      },
      {
        name: "persistence cron systemd",
        command:
          "crontab -l 2>/dev/null || true; echo '--- /etc/cron ---'; for f in /etc/crontab /etc/cron.d/*; do [ -f \"$f\" ] && echo \"### $f\" && sed -n '1,120p' \"$f\"; done 2>/dev/null; echo '--- timers ---'; systemctl list-timers --all --no-pager 2>/dev/null || true",
        sudo,
      },
      { name: "listeners processes", command: "ss -tulpn 2>/dev/null | head -n 300 || true", sudo },
      {
        name: "recent package installs",
        command:
          "tail -n 300 /var/log/apt/history.log /var/log/dpkg.log /var/log/yum.log /var/log/dnf.log /var/log/apk.log 2>/dev/null || true",
        sudo,
      },
    ];

    if (level === "deep") {
      base.push(
        {
          name: "suid files",
          command:
            "timeout 45s find / -xdev -type f -perm -4000 -printf '%m %u:%g %p\\n' 2>/dev/null | sort | head -n 300 || true",
          sudo,
          timeoutMs: 60_000,
        },
        {
          name: "world writable directories",
          command:
            "timeout 45s find / -xdev -type d -perm -0002 -printf '%m %u:%g %p\\n' 2>/dev/null | head -n 300 || true",
          sudo,
          timeoutMs: 60_000,
        },
        {
          name: "temp executables",
          command:
            "find /tmp /var/tmp /dev/shm -xdev -type f -perm /111 -printf '%m %u:%g %TY-%Tm-%Td %TH:%TM %p\\n' 2>/dev/null | sort | tail -n 300 || true",
          sudo,
        },
        {
          name: "recent changed executables",
          command:
            "timeout 45s find /usr/bin /usr/sbin /bin /sbin /opt /srv /var/www -xdev -type f -perm /111 -mtime -7 -printf '%TY-%Tm-%Td %TH:%TM %m %u:%g %p\\n' 2>/dev/null | sort | tail -n 300 || true",
          sudo,
          timeoutMs: 60_000,
        },
        {
          name: "process tree",
          command: "ps -eo pid,ppid,user,stat,etimes,comm,args --sort=ppid | head -n 500",
          sudo,
        },
      );
    }

    return base;
  }

  private buildMalwareScanCommands(engine: string, paths: string[]): DiagnosticCommandSpec[] {
    const scanPaths = paths.length > 0 ? paths : ["/var/www", "/srv", "/opt", "/tmp", "/var/tmp", "/dev/shm"];
    const quotedPaths = scanPaths.map((entry) => quoteShellArg(entry)).join(" ");
    const availability = DIAGNOSTICS_PACKAGES.filter((pkg) =>
      ["clamav", "chkrootkit", "rkhunter", "lynis", "loki", "maldet", "yara"].includes(pkg.id),
    )
      .map((pkg) => this.packageAvailabilitySnippet(pkg))
      .join("\n");

    const specs: DiagnosticCommandSpec[] = [
      { name: "scanner availability", command: `set +e\n${availability}`, timeoutMs: 60_000 },
    ];

    const include = (name: string): boolean => engine === "available" || engine === name;
    if (include("clamav")) {
      specs.push({
        name: "clamav scan",
        command: `if command -v clamscan >/dev/null 2>&1; then timeout 180s clamscan -r --infected --no-summary -- ${quotedPaths} 2>&1 || true; else echo 'MISSING_PACKAGE: clamav'; fi`,
        sudo: true,
        timeoutMs: 210_000,
      });
    }
    if (include("chkrootkit")) {
      specs.push({
        name: "chkrootkit scan",
        command:
          "if command -v chkrootkit >/dev/null 2>&1; then timeout 180s chkrootkit 2>&1 || true; else echo 'MISSING_PACKAGE: chkrootkit'; fi",
        sudo: true,
        timeoutMs: 210_000,
      });
    }
    if (include("rkhunter")) {
      specs.push({
        name: "rkhunter warnings",
        command:
          "if command -v rkhunter >/dev/null 2>&1; then timeout 180s rkhunter --check --skip-keypress --report-warnings-only 2>&1 || true; else echo 'MISSING_PACKAGE: rkhunter'; fi",
        sudo: true,
        timeoutMs: 210_000,
      });
    }
    if (include("lynis")) {
      specs.push({
        name: "lynis quick audit",
        command:
          "if command -v lynis >/dev/null 2>&1; then timeout 180s lynis audit system --quick --no-colors 2>&1 || true; else echo 'MISSING_PACKAGE: lynis'; fi",
        sudo: true,
        timeoutMs: 210_000,
      });
    }
    if (include("loki")) {
      specs.push({
        name: "loki ioc scan",
        command:
          "if [ -f /opt/devops-mcp-tools/loki/loki.py ]; then cd /opt/devops-mcp-tools/loki && timeout 240s python3 loki.py --noprocscan 2>&1 || true; elif command -v loki.py >/dev/null 2>&1; then timeout 240s loki.py --noprocscan 2>&1 || true; else echo 'MISSING_PACKAGE: loki'; fi",
        sudo: true,
        timeoutMs: 270_000,
      });
    }
    if (include("maldet")) {
      specs.push({
        name: "maldet scan",
        command: `if command -v maldet >/dev/null 2>&1; then timeout 240s maldet --scan-all ${quotedPaths} 2>&1 || true; else echo 'MISSING_PACKAGE: maldet'; fi`,
        sudo: true,
        timeoutMs: 270_000,
      });
    }
    if (include("yara")) {
      specs.push({
        name: "yara availability",
        command:
          "if command -v yara >/dev/null 2>&1; then yara --version; echo 'YARA installed; provide organization IOC rules through a runbook for targeted scanning.'; else echo 'MISSING_PACKAGE: yara'; fi",
      });
    }

    return specs;
  }

  private buildBaselineCommands(): DiagnosticCommandSpec[] {
    return [
      { name: "os release", command: "cat /etc/os-release 2>/dev/null || true; uname -a" },
      {
        name: "users",
        command: 'getent passwd 2>/dev/null | awk -F: \'{print $1":"$3":"$6":"$7}\' | sort || true',
      },
      { name: "groups", command: "getent group 2>/dev/null | sort || true" },
      { name: "listeners", command: "ss -tulpn 2>/dev/null | sort || true", sudo: true },
      {
        name: "systemd enabled units",
        command: "systemctl list-unit-files --state=enabled --no-pager 2>/dev/null | sort || true",
      },
      {
        name: "cron",
        command:
          'crontab -l 2>/dev/null || true; for f in /etc/crontab /etc/cron.d/*; do [ -f "$f" ] && echo "### $f" && sed -n \'1,160p\' "$f"; done 2>/dev/null || true',
        sudo: true,
      },
      { name: "pm2 processes", command: "pm2 jlist 2>/dev/null || echo '[]'" },
      {
        name: "docker containers",
        command: "docker ps -a --format '{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}' 2>/dev/null | sort || true",
      },
      {
        name: "installed packages",
        command:
          "(dpkg-query -W -f='${Package} ${Version}\\n' 2>/dev/null || rpm -qa 2>/dev/null || apk info -vv 2>/dev/null || true) | sort | head -n 5000",
        timeoutMs: 60_000,
      },
      {
        name: "web app fingerprints",
        command:
          "find /var/www /srv /opt -maxdepth 3 -type f \\( -name package.json -o -name ecosystem.config.js -o -name docker-compose.yml -o -name '.env' \\) -printf '%m %u:%g %TY-%Tm-%Td %TH:%TM %p\\n' 2>/dev/null | sort | head -n 500 || true",
      },
    ];
  }

  private diffBundles(
    before: DiagnosticsBundle,
    after: DiagnosticsBundle,
  ): {
    changed_sections: string[];
    added_sections: string[];
    removed_sections: string[];
    details: Array<{ section: string; before_hash: string; after_hash: string }>;
  } {
    const beforeMap = new Map(before.sections.map((section) => [section.name, this.simpleHash(section.stdout)]));
    const afterMap = new Map(after.sections.map((section) => [section.name, this.simpleHash(section.stdout)]));
    const changed: string[] = [];
    const added: string[] = [];
    const removed: string[] = [];
    const details: Array<{ section: string; before_hash: string; after_hash: string }> = [];

    for (const [name, hash] of afterMap) {
      if (!beforeMap.has(name)) {
        added.push(name);
        continue;
      }
      const beforeHash = beforeMap.get(name)!;
      if (beforeHash !== hash) {
        changed.push(name);
        details.push({ section: name, before_hash: beforeHash, after_hash: hash });
      }
    }
    for (const name of beforeMap.keys()) {
      if (!afterMap.has(name)) {
        removed.push(name);
      }
    }
    return { changed_sections: changed, added_sections: added, removed_sections: removed, details };
  }

  private simpleHash(value: string): string {
    let hash = 0;
    for (let i = 0; i < value.length; i += 1) {
      hash = (hash * 31 + value.charCodeAt(i)) | 0;
    }
    return Math.abs(hash).toString(16);
  }

  private detectMissingScannerPackages(sections: DiagnosticSection[], engine: string): string[] {
    const found = new Set<string>();
    for (const section of sections) {
      for (const match of section.stdout.matchAll(/MISSING_PACKAGE:\s*([a-z0-9._-]+)/gi)) {
        found.add(match[1]);
      }
    }
    if (engine !== "available" && found.size === 0) {
      const pkg = DIAGNOSTICS_PACKAGES.find((entry) => entry.id === engine);
      const scanSection = sections.find((section) => section.name.includes(engine));
      if (pkg && scanSection && /command not found|not found/i.test(scanSection.stdout + scanSection.stderr)) {
        found.add(pkg.id);
      }
    }
    return [...found];
  }

  private packageAvailabilitySnippet(pkg: DiagnosticsPackage): string {
    const checks = pkg.executables
      .map((exe) => {
        const exePath = exe.includes("/") ? exe : "";
        if (exePath) {
          return `[ -x ${quoteShellArg(exePath)} ]`;
        }
        return `command -v ${quoteShellArg(exe)} >/dev/null 2>&1`;
      })
      .join(" || ");
    const gitPath = pkg.gitRepo ? ` || [ -d /opt/devops-mcp-tools/${quoteShellArg(pkg.id).slice(1, -1)} ]` : "";
    return `if ${checks || "false"}${gitPath}; then echo 'PACKAGE_AVAILABLE: ${pkg.id}'; else echo 'MISSING_PACKAGE: ${pkg.id}'; fi`;
  }

  private async collectPackageAvailability(
    ssh: CommandExecutor,
    packages: DiagnosticsPackage[] = DIAGNOSTICS_PACKAGES,
  ): Promise<Array<{ package: string; available: boolean; evidence: string }>> {
    const script = packages.map((pkg) => this.packageAvailabilitySnippet(pkg)).join("\n");
    const run = await ssh.exec(script || "true");
    return packages.map((pkg) => {
      const available = run.stdout.includes(`PACKAGE_AVAILABLE: ${pkg.id}`);
      return { package: pkg.id, available, evidence: available ? "available" : "missing" };
    });
  }

  private async detectLinuxPlatform(ssh: CommandExecutor): Promise<LinuxPlatform> {
    const command = [
      "set +e",
      ". /etc/os-release 2>/dev/null || true",
      "if command -v apt-get >/dev/null 2>&1; then PM=apt; elif command -v dnf >/dev/null 2>&1; then PM=dnf; elif command -v yum >/dev/null 2>&1; then PM=yum; elif command -v apk >/dev/null 2>&1; then PM=apk; elif command -v brew >/dev/null 2>&1; then PM=brew; else PM=unknown; fi",
      'echo "ID=${ID:-unknown}"',
      'echo "ID_LIKE=${ID_LIKE:-}"',
      'echo "VERSION_ID=${VERSION_ID:-}"',
      'echo "VERSION_CODENAME=${VERSION_CODENAME:-${UBUNTU_CODENAME:-}}"',
      'echo "ARCH=$(uname -m 2>/dev/null || echo unknown)"',
      'echo "PACKAGE_MANAGER=$PM"',
      'echo "__MIRRORS__"',
      'case "$PM" in',
      "  apt) { awk '/^deb / {print $2}' /etc/apt/sources.list /etc/apt/sources.list.d/*.list 2>/dev/null; awk -F': ' '/^URIs:/ {print $2}' /etc/apt/sources.list.d/*.sources 2>/dev/null; } | tr ' ' '\\n' | grep -E '^https?://' | sort -u ;;",
      "  dnf) dnf repolist -v 2>/dev/null | awk -F': ' '/Repo-baseurl|Repo-mirrors/ {print $2}' | grep -E '^https?://' | sort -u ;;",
      "  yum) yum repolist -v 2>/dev/null | awk -F': ' '/Repo-baseurl|Repo-mirrors/ {print $2}' | grep -E '^https?://' | sort -u ;;",
      "  apk) grep -E '^https?://' /etc/apk/repositories 2>/dev/null | sort -u ;;",
      "esac",
    ].join("\n");
    const run = await ssh.exec(command);
    const [kvText, mirrorsText = ""] = run.stdout.split("__MIRRORS__");
    const kv = parseKeyValueLines(kvText);
    const manager = this.normalizePackageManager(kv.PACKAGE_MANAGER);
    return {
      id: kv.ID || "unknown",
      idLike: kv.ID_LIKE || "",
      versionId: kv.VERSION_ID || "",
      versionCodename: kv.VERSION_CODENAME || "",
      arch: kv.ARCH || "unknown",
      packageManager: manager,
      configuredMirrors: mirrorsText
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean),
    };
  }

  private normalizePackageManager(value: string | undefined): PackageManagerKind {
    if (value === "apt" || value === "dnf" || value === "yum" || value === "apk" || value === "brew") {
      return value;
    }
    return "unknown";
  }

  private buildMirrorCandidates(
    platform: LinuxPlatform,
    pkg: DiagnosticsPackage | null,
    region: string,
    customMirrors: string[],
  ): MirrorCandidate[] {
    const candidates: MirrorCandidate[] = [];
    const family = this.platformMirrorFamily(platform.packageManager);
    const add = (
      url: string,
      source: MirrorCandidate["source"],
      candidateFamily = family,
      candidateRegion = "global",
    ): void => {
      const normalized = url.trim().replace(/\/+$/, "");
      if (!normalized || candidates.some((candidate) => candidate.url === normalized)) {
        return;
      }
      candidates.push({
        url: normalized,
        source,
        family: candidateFamily,
        region: candidateRegion,
        probePath: this.defaultProbePath(platform, candidateFamily, normalized),
      });
    };

    for (const url of customMirrors) {
      add(url, "custom", pkg?.mirrorFamilies.includes("git") && url.endsWith(".git") ? "git" : family, region);
    }
    for (const url of platform.configuredMirrors) {
      add(url, "configured");
    }

    if (pkg?.gitRepo) {
      add(pkg.gitRepo, "package-source", "git");
    }
    if (pkg?.sourceUrl) {
      add(pkg.sourceUrl, "package-source", "source");
    }

    for (const mirror of this.knownMirrorsForPlatform(platform, region)) {
      add(mirror.url, "known", mirror.family, mirror.region);
    }

    return candidates;
  }

  private platformMirrorFamily(manager: PackageManagerKind): MirrorCandidate["family"] {
    if (manager === "apt") {
      return "apt";
    }
    if (manager === "apk") {
      return "apk";
    }
    if (manager === "dnf" || manager === "yum") {
      return "rpm";
    }
    return "source";
  }

  private knownMirrorsForPlatform(
    platform: LinuxPlatform,
    region: string,
  ): Array<{ url: string; family: MirrorCandidate["family"]; region: string }> {
    const wanted = new Set([region, "global", "auto"]);
    const result: Array<{ url: string; family: MirrorCandidate["family"]; region: string }> = [];
    const push = (url: string, family: MirrorCandidate["family"], mirrorRegion: string): void => {
      if (region === "auto" || wanted.has(mirrorRegion) || wanted.has("global")) {
        result.push({ url, family, region: mirrorRegion });
      }
    };

    if (platform.packageManager === "apt") {
      if (platform.id.includes("ubuntu") || platform.idLike.includes("ubuntu")) {
        push("http://archive.ubuntu.com/ubuntu", "apt", "global");
        push("http://security.ubuntu.com/ubuntu", "apt", "global");
        push("https://mirror.yandex.ru/ubuntu", "apt", "ru");
        push("https://mirror.selectel.ru/ubuntu", "apt", "ru");
        push("https://mirrors.kernel.org/ubuntu", "apt", "us");
      } else {
        push("https://deb.debian.org/debian", "apt", "global");
        push("https://security.debian.org/debian-security", "apt", "global");
        push("https://mirror.yandex.ru/debian", "apt", "ru");
        push("https://mirror.selectel.ru/debian", "apt", "ru");
        push("https://mirrors.kernel.org/debian", "apt", "us");
      }
    } else if (platform.packageManager === "apk") {
      const branch = this.alpineBranch(platform.versionId);
      push(`https://dl-cdn.alpinelinux.org/alpine/${branch}/main`, "apk", "global");
      push(`https://mirror.yandex.ru/mirrors/alpine/${branch}/main`, "apk", "ru");
      push(`https://mirrors.edge.kernel.org/alpine/${branch}/main`, "apk", "us");
    } else if (platform.packageManager === "dnf" || platform.packageManager === "yum") {
      const major = platform.versionId.split(".")[0] || "$releasever";
      if (platform.id.includes("fedora")) {
        push(
          `https://download.fedoraproject.org/pub/fedora/linux/releases/${major}/Everything/${platform.arch}/os`,
          "rpm",
          "global",
        );
        push(`https://mirrors.kernel.org/fedora/releases/${major}/Everything/${platform.arch}/os`, "rpm", "us");
      } else if (platform.id.includes("rocky")) {
        push(`https://dl.rockylinux.org/pub/rocky/${major}/BaseOS/${platform.arch}/os`, "rpm", "global");
        push(`https://mirror.yandex.ru/rocky/${major}/BaseOS/${platform.arch}/os`, "rpm", "ru");
      } else if (platform.id.includes("almalinux")) {
        push(`https://repo.almalinux.org/almalinux/${major}/BaseOS/${platform.arch}/os`, "rpm", "global");
        push(`https://mirror.yandex.ru/almalinux/${major}/BaseOS/${platform.arch}/os`, "rpm", "ru");
      } else {
        push(`https://mirror.stream.centos.org/${major}-stream/BaseOS/${platform.arch}/os`, "rpm", "global");
        push(`https://mirrors.kernel.org/centos-stream/${major}-stream/BaseOS/${platform.arch}/os`, "rpm", "us");
      }
    }

    return result;
  }

  private defaultProbePath(platform: LinuxPlatform, family: MirrorCandidate["family"], url: string): string {
    if (family === "apt") {
      const codename = platform.versionCodename || (platform.id.includes("debian") ? "stable" : "");
      return codename ? `/dists/${codename}/Release` : "";
    }
    if (family === "rpm") {
      return url.includes("repodata/repomd.xml") ? "" : "/repodata/repomd.xml";
    }
    if (family === "apk") {
      return url.includes("APKINDEX.tar.gz") ? "" : `/${this.alpineArch(platform.arch)}/APKINDEX.tar.gz`;
    }
    return "";
  }

  private async probeMirrorCandidates(
    ssh: CommandExecutor,
    _platform: LinuxPlatform,
    candidates: MirrorCandidate[],
  ): Promise<MirrorProbeResult[]> {
    const results = await this.mapWithConcurrency(candidates.slice(0, 20), 4, async (candidate) => {
      const probeUrl = `${candidate.url}${candidate.probePath ?? ""}`;
      const script =
        candidate.family === "git"
          ? `START=$(date +%s 2>/dev/null || echo 0); if timeout 8s git ls-remote --heads ${quoteShellArg(candidate.url)} HEAD >/dev/null 2>&1 || timeout 8s git ls-remote ${quoteShellArg(candidate.url)} >/dev/null 2>&1; then STATUS=ok; else STATUS=fail; fi; END=$(date +%s 2>/dev/null || echo "$START"); echo "$STATUS|$(( (END-START) * 1000 ))"`
          : `START=$(date +%s 2>/dev/null || echo 0); if command -v curl >/dev/null 2>&1; then CODE=$(curl -L -sS -o /dev/null -w '%{http_code}' --max-time 8 ${quoteShellArg(probeUrl)} 2>/dev/null || echo 000); elif command -v wget >/dev/null 2>&1; then wget -q --spider --timeout=8 ${quoteShellArg(probeUrl)} >/dev/null 2>&1 && CODE=200 || CODE=000; else CODE=000; fi; END=$(date +%s 2>/dev/null || echo "$START"); echo "$CODE|$(( (END-START) * 1000 ))"`;
      const run = await ssh.exec(script, { timeoutMs: 12_000 });
      const line = this.firstLine(run.stdout || run.stderr);
      const [statusRaw, latencyRaw] = line.split("|");
      const ok = candidate.family === "git" ? statusRaw === "ok" : /^2\d\d|3\d\d$/.test(statusRaw || "");
      const latency = Number.parseInt(latencyRaw ?? "", 10);
      return {
        ...candidate,
        ok,
        status: statusRaw || "unknown",
        latencyMs: Number.isFinite(latency) ? latency : null,
      } satisfies MirrorProbeResult;
    });
    return results.sort((a, b) => Number(b.ok) - Number(a.ok) || (a.latencyMs ?? 999999) - (b.latencyMs ?? 999999));
  }

  private buildPackageInstallPlan(
    pkg: DiagnosticsPackage,
    platform: LinuxPlatform,
    mirrorUrl: string,
    installRoot: string,
    integrity: { gitRef: string; expectedSha256: string },
  ): { command: string | null; route: string; reason?: string } {
    const nativePackages = pkg.osPackages[platform.packageManager] ?? [];
    if (nativePackages.length > 0) {
      const packageList = nativePackages.map((entry) => quoteShellArg(entry)).join(" ");
      if (platform.packageManager === "apt") {
        const codenameExpr = "${VERSION_CODENAME:-${UBUNTU_CODENAME:-}}";
        const mirrorBlock = mirrorUrl
          ? [
              ". /etc/os-release 2>/dev/null || true",
              `MIRROR=${quoteShellArg(mirrorUrl)}`,
              `CODENAME=${codenameExpr}`,
              "[ -n \"$CODENAME\" ] || { echo 'Cannot determine apt codename'; exit 2; }",
              "COMPONENTS=main",
              "case \"${ID:-}\" in ubuntu) COMPONENTS='main universe';; debian) COMPONENTS='main contrib non-free non-free-firmware';; esac",
              'printf \'deb %s %s %s\\n\' "$MIRROR" "$CODENAME" "$COMPONENTS" > /etc/apt/sources.list.d/devops-mcp-diagnostics.list',
            ].join("\n")
          : "";
        return {
          route: "apt",
          command: [
            "set -euo pipefail",
            "export DEBIAN_FRONTEND=noninteractive",
            mirrorBlock,
            "apt-get update",
            `apt-get install -y --no-install-recommends ${packageList}`,
          ]
            .filter(Boolean)
            .join("\n"),
        };
      }
      if (platform.packageManager === "dnf" || platform.packageManager === "yum") {
        const manager = platform.packageManager;
        const mirrorBlock = mirrorUrl
          ? `printf '%s\\n' ${quoteShellArg(
              [
                "[devops-mcp-diagnostics]",
                "name=devops-mcp diagnostics mirror",
                `baseurl=${mirrorUrl}`,
                "enabled=1",
                "gpgcheck=1",
              ].join("\n"),
            )} > /etc/yum.repos.d/devops-mcp-diagnostics.repo`
          : "";
        return {
          route: manager,
          command: ["set -euo pipefail", mirrorBlock, `${manager} install -y ${packageList}`]
            .filter(Boolean)
            .join("\n"),
        };
      }
      if (platform.packageManager === "apk") {
        const mirrorBlock = mirrorUrl
          ? [
              "cp /etc/apk/repositories /etc/apk/repositories.devops-mcp.bak.$(date +%s) 2>/dev/null || true",
              `grep -qxF ${quoteShellArg(mirrorUrl)} /etc/apk/repositories 2>/dev/null || echo ${quoteShellArg(mirrorUrl)} >> /etc/apk/repositories`,
            ].join("\n")
          : "";
        return {
          route: "apk",
          command: ["set -euo pipefail", mirrorBlock, "apk update", `apk add --no-cache ${packageList}`]
            .filter(Boolean)
            .join("\n"),
        };
      }
    }

    if (pkg.gitRepo) {
      if (!integrity.gitRef) {
        return {
          command: null,
          route: "git",
          reason: "git/source installs require git_ref with a full reviewed commit SHA.",
        };
      }
      const repo = mirrorUrl || pkg.gitRepo;
      return {
        route: "git",
        command: [
          "set -euo pipefail",
          "command -v git >/dev/null 2>&1 || { echo 'git is required; install diagnostics package git via OS package manager first'; exit 2; }",
          `install -d -m 0755 ${quoteShellArg(installRoot)}`,
          `TARGET=${quoteShellArg(path.join(installRoot, pkg.id))}`,
          '[ ! -e "$TARGET" ] || [ -d "$TARGET/.git" ] || { echo \'Install target exists and is not a git repository\'; exit 2; }',
          '[ -d "$TARGET/.git" ] || { mkdir -p "$TARGET"; git -C "$TARGET" init; }',
          `git -C "$TARGET" remote remove origin >/dev/null 2>&1 || true; git -C "$TARGET" remote add origin ${quoteShellArg(repo)}`,
          `git -C "$TARGET" fetch --depth 1 origin ${quoteShellArg(integrity.gitRef)}`,
          `ACTUAL=$(git -C "$TARGET" rev-parse FETCH_HEAD); [ "$ACTUAL" = ${quoteShellArg(integrity.gitRef)} ] || { echo 'Fetched commit does not match git_ref'; exit 3; }`,
          'git -C "$TARGET" checkout --detach --force "$ACTUAL"',
        ].join("\n"),
      };
    }

    if (pkg.sourceUrl) {
      if (!integrity.expectedSha256) {
        return {
          command: null,
          route: "source",
          reason: "source installs require expected_sha256 for the reviewed archive.",
        };
      }
      const source = mirrorUrl || pkg.sourceUrl;
      return {
        route: "source",
        command: [
          "set -euo pipefail",
          "command -v curl >/dev/null 2>&1 || { echo 'curl is required for source install'; exit 2; }",
          "TMPDIR=$(mktemp -d)",
          "trap 'rm -rf \"$TMPDIR\"' EXIT",
          'cd "$TMPDIR"',
          `curl -fsSL ${quoteShellArg(source)} -o package.tgz`,
          `if command -v sha256sum >/dev/null 2>&1; then printf '%s  %s\\n' ${quoteShellArg(integrity.expectedSha256)} package.tgz | sha256sum -c -; else ACTUAL=$(shasum -a 256 package.tgz | awk '{print $1}'); [ "$ACTUAL" = ${quoteShellArg(integrity.expectedSha256)} ]; fi`,
          "tar -xzf package.tgz",
          "cd maldetect-* 2>/dev/null || cd */",
          "./install.sh",
        ].join("\n"),
      };
    }

    return {
      command: null,
      route: "none",
      reason: "No native package, git repository, or source URL route exists in catalog.",
    };
  }

  private alpineBranch(versionId: string): string {
    const match = versionId.match(/^(\d+\.\d+)/);
    return match ? `v${match[1]}` : "latest-stable";
  }

  private alpineArch(arch: string): string {
    if (arch === "x86_64") {
      return "x86_64";
    }
    if (arch === "aarch64" || arch === "arm64") {
      return "aarch64";
    }
    return arch || "x86_64";
  }

  private escapeGrepPattern(value: string): string {
    return value.replace(/[.[\]*^$()+?{}|\\]/g, "\\$&").replace(/'/g, "");
  }

  private async withSsh<T>(
    stand: string | undefined,
    fn: (ssh: CommandExecutor, connection: ConnectionInfo) => Promise<T>,
  ): Promise<T> {
    const connectionConfig = await this.resolveConnectionConfig(stand);
    const connection = connectionConfig.connection;
    return this.sshManager.withSsh(connectionConfig, async (ssh) => fn(ssh, connection));
  }

  private async resolveConnectionConfig(standOverride?: string): Promise<ConnectionConfig> {
    const stand = await this.resolveStandName(standOverride);

    const fromLocal = stand ? this.config.localConfig.stands?.[stand] : undefined;
    if (fromLocal) {
      const mode = this.parseExecutionMode(fromLocal.execution);
      const hostFromConfig = typeof fromLocal.host === "string" ? fromLocal.host.trim() : "";
      const userFromConfig = typeof fromLocal.user === "string" ? fromLocal.user.trim() : "";
      if (/[\r\n\0]/.test(hostFromConfig) || /[\r\n\0]/.test(userFromConfig)) {
        throw new Error(`Stand ${stand} host/user fields must be single-line values.`);
      }
      const host = hostFromConfig || (mode === "local" ? "localhost" : "");
      const user = userFromConfig || (mode === "local" ? process.env.USER || "local" : "");
      if (mode === "ssh" && !host) {
        throw new Error(`Stand ${stand} has empty host in .devops-mcp/config.toml`);
      }
      if (mode === "ssh" && !user) {
        throw new Error(`Stand ${stand} has empty user in .devops-mcp/config.toml`);
      }
      const port = fromLocal.port ?? 22;
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        throw new Error(`Stand ${stand} port must be an integer between 1 and 65535.`);
      }
      const auth = parseAuthRef(fromLocal.auth?.trim() || (mode === "local" ? "agent" : "env:DEVOPS_SSH_PASSWORD"));
      const hostFingerprint = fromLocal.hostFingerprint?.trim()
        ? normalizeSshHostFingerprint(fromLocal.hostFingerprint)
        : undefined;
      return {
        mode,
        connection: {
          host,
          user,
          port,
        },
        auth,
        ...(hostFingerprint ? { hostFingerprint } : {}),
      };
    }

    // fallback: AGENTS.md/AGENTS.local.md connection block; explicit stand must override SSH_ACTIVE
    return this.agentsFile.parseConnectionConfig(stand);
  }

  public async resolveStandName(standOverride?: string, allowAmbiguous = false): Promise<string> {
    const resolved =
      (standOverride && standOverride.trim()) ||
      (this.config.localConfig.ssh?.activeStand?.trim() ?? "") ||
      ((await this.agentsFile.getActiveStand()) ?? "") ||
      "";

    if (resolved) {
      return validateStandId(resolved);
    }

    const localStands = Object.keys(this.config.localConfig.stands ?? {}).map((name) =>
      validateStandId(name, "local stand"),
    );
    const agentStands = await this.agentsFile.listStands();
    const namedAgentStands = agentStands.filter((name) => name !== "default");
    if (localStands.length === 1 && namedAgentStands.length === 0) {
      return localStands[0] ?? "";
    }

    const stands = new Set([...localStands, ...agentStands]);
    if (stands.size > 1 && !allowAmbiguous) {
      throw new Error(
        `No active stand is selected; choose one explicitly from: ${[...stands].sort((a, b) => a.localeCompare(b)).join(", ")}.`,
      );
    }
    return stands.size === 1 ? (Array.from(stands)[0] ?? "") : "";
  }

  private async resolvePostgresProfile(standOverride?: string, profileOverride?: string): Promise<PostgresProfile> {
    const requestedStand = await this.resolveStandName(standOverride);
    const requestedProfile =
      typeof profileOverride === "string" && profileOverride.trim() ? profileOverride.trim() : "";
    const candidates = this.config.localConfig.databases?.postgres ?? {};

    const standNames = Object.keys(candidates).sort((a, b) => a.localeCompare(b));

    const parse = (config: Record<string, unknown>, name: string, authField: string): PostgresProfile => {
      const host = String(config.host ?? "").trim();
      const user = String(config.user ?? "").trim();
      if (!host) {
        throw new Error(`Postgres profile ${name} has empty host.`);
      }
      if (!user) {
        throw new Error(`Postgres profile ${name} has empty user.`);
      }
      const port = this.parseConfiguredDbPort(config.port, 5432, `Postgres profile ${name} port`);
      const database = String(config.database ?? "postgres").trim() || "postgres";
      const auth = typeof config.auth === "string" ? config.auth.trim() : "";
      const serverReadAuth = parseServerReadAuth(config.serverReadAuth, auth);
      const password = auth ? this.resolveSecretFromAuth(auth, authField) : undefined;
      return { name, host, port, user, database, password, ...(serverReadAuth ? { serverReadAuth } : {}) };
    };

    const pickFromStandEntry = (standName: string, entryRaw: unknown): PostgresProfile => {
      if (!this.isRecord(entryRaw)) {
        throw new Error(`Postgres config for stand ${standName} must be an object.`);
      }

      const hasDefault = typeof entryRaw.host === "string" && entryRaw.host.trim() !== "";
      const defaultConfig = hasDefault ? entryRaw : null;

      const reserved = new Set(["host", "port", "user", "database", "auth", "serverReadAuth"]);
      const namedConfigs: Record<string, Record<string, unknown>> = {};
      for (const [key, value] of Object.entries(entryRaw)) {
        if (reserved.has(key)) {
          continue;
        }
        if (this.isRecord(value) && typeof value.host === "string" && value.host.trim() !== "") {
          namedConfigs[key] = value;
        }
      }

      const available = [
        ...(defaultConfig ? ["default"] : []),
        ...Object.keys(namedConfigs).sort((a, b) => a.localeCompare(b)),
      ];
      if (available.length === 0) {
        throw new Error(`No Postgres profiles configured for stand ${standName}.`);
      }

      let chosen = requestedProfile;
      if (!chosen) {
        chosen = defaultConfig ? "default" : available.length === 1 ? available[0]! : "";
      }
      if (!chosen) {
        throw new Error(
          `Multiple Postgres profiles configured for stand ${standName}. Pass db_profile: ${available.join(", ")}.`,
        );
      }

      if (chosen === "default") {
        if (!defaultConfig) {
          throw new Error(
            `Postgres db_profile=default not found for stand ${standName}. Available: ${available.join(", ")}.`,
          );
        }
        return parse(defaultConfig, standName, `databases.postgres.${standName}.auth`);
      }

      const selected = namedConfigs[chosen];
      if (!selected) {
        throw new Error(
          `Postgres db_profile not found for stand ${standName}: ${chosen}. Available: ${available.join(", ")}.`,
        );
      }
      return parse(selected, `${standName}.${chosen}`, `databases.postgres.${standName}.${chosen}.auth`);
    };

    const pickLocal = (standName: string): PostgresProfile =>
      pickFromStandEntry(standName, (candidates as any)[standName]);

    if (requestedStand) {
      if ((candidates as any)[requestedStand] !== undefined) {
        return pickLocal(requestedStand);
      }
      if (standNames.length > 0) {
        throw new Error(
          `No Postgres profile configured for stand ${requestedStand}. Configured stands: ${standNames.join(", ")}.`,
        );
      }
    }
    if (!requestedStand && standNames.length === 1) {
      return pickLocal(standNames[0]!);
    }

    if (requestedProfile) {
      throw new Error(
        `db_profile is only supported with config.toml DB profiles. Add [databases.postgres.${requestedStand || "<stand>"}.${requestedProfile}] to .devops-mcp/config.toml.`,
      );
    }

    const globals = await this.agentsFile.readGlobalKeyValues();
    const stand = requestedStand || globals.POSTGRES_ACTIVE?.trim() || "";
    this.assertLegacyDbStandProfile(globals, "POSTGRES", stand);
    const host = this.pickKey(globals, "POSTGRES_HOST", stand) || "127.0.0.1";
    const port = this.parseConfiguredDbPort(this.pickKey(globals, "POSTGRES_PORT", stand), 5432, "POSTGRES_PORT");
    const user = this.pickKey(globals, "POSTGRES_USER", stand) || "postgres";
    const database = this.pickKey(globals, "POSTGRES_DB", stand) || "postgres";
    const auth = this.pickKey(globals, "POSTGRES_AUTH", stand);
    const password = auth ? this.resolveSecretFromAuth(auth, "POSTGRES_AUTH") : undefined;

    return {
      name: stand ? `agents:${stand}` : "agents",
      host,
      port,
      user,
      database,
      password,
    };
  }

  private async resolveMongoProfile(standOverride?: string, profileOverride?: string): Promise<MongoProfile> {
    const requestedStand = await this.resolveStandName(standOverride);
    const requestedProfile =
      typeof profileOverride === "string" && profileOverride.trim() ? profileOverride.trim() : "";
    const candidates = this.config.localConfig.databases?.mongodb ?? {};

    const standNames = Object.keys(candidates).sort((a, b) => a.localeCompare(b));

    const parse = (config: Record<string, unknown>, name: string, authField: string): MongoProfile => {
      const host = String(config.host ?? "").trim();
      if (!host) {
        throw new Error(`MongoDB profile ${name} has empty host.`);
      }
      const port = this.parseConfiguredDbPort(config.port, 27017, `MongoDB profile ${name} port`);
      const user = typeof config.user === "string" && config.user.trim() ? config.user.trim() : "";
      const authDb = String(config.authDb ?? "admin").trim() || "admin";
      const database = String(config.database ?? authDb).trim() || authDb;
      const tls = Boolean(config.tls);
      const auth = typeof config.auth === "string" ? config.auth.trim() : "";
      const password = auth ? this.resolveSecretFromAuth(auth, authField) : undefined;
      return { name, host, port, user: user || undefined, authDb, database, tls, password };
    };

    const pickFromStandEntry = (standName: string, entryRaw: unknown): MongoProfile => {
      if (!this.isRecord(entryRaw)) {
        throw new Error(`MongoDB config for stand ${standName} must be an object.`);
      }

      const hasDefault = typeof entryRaw.host === "string" && entryRaw.host.trim() !== "";
      const defaultConfig = hasDefault ? entryRaw : null;

      const reserved = new Set(["host", "port", "user", "authDb", "database", "tls", "auth"]);
      const namedConfigs: Record<string, Record<string, unknown>> = {};
      for (const [key, value] of Object.entries(entryRaw)) {
        if (reserved.has(key)) {
          continue;
        }
        if (this.isRecord(value) && typeof value.host === "string" && value.host.trim() !== "") {
          namedConfigs[key] = value;
        }
      }

      const available = [
        ...(defaultConfig ? ["default"] : []),
        ...Object.keys(namedConfigs).sort((a, b) => a.localeCompare(b)),
      ];
      if (available.length === 0) {
        throw new Error(`No MongoDB profiles configured for stand ${standName}.`);
      }

      let chosen = requestedProfile;
      if (!chosen) {
        chosen = defaultConfig ? "default" : available.length === 1 ? available[0]! : "";
      }
      if (!chosen) {
        throw new Error(
          `Multiple MongoDB profiles configured for stand ${standName}. Pass db_profile: ${available.join(", ")}.`,
        );
      }

      if (chosen === "default") {
        if (!defaultConfig) {
          throw new Error(
            `MongoDB db_profile=default not found for stand ${standName}. Available: ${available.join(", ")}.`,
          );
        }
        return parse(defaultConfig, standName, `databases.mongodb.${standName}.auth`);
      }

      const selected = namedConfigs[chosen];
      if (!selected) {
        throw new Error(
          `MongoDB db_profile not found for stand ${standName}: ${chosen}. Available: ${available.join(", ")}.`,
        );
      }
      return parse(selected, `${standName}.${chosen}`, `databases.mongodb.${standName}.${chosen}.auth`);
    };

    const pickLocal = (standName: string): MongoProfile =>
      pickFromStandEntry(standName, (candidates as any)[standName]);

    if (requestedStand) {
      if ((candidates as any)[requestedStand] !== undefined) {
        return pickLocal(requestedStand);
      }
      if (standNames.length > 0) {
        throw new Error(
          `No MongoDB profile configured for stand ${requestedStand}. Configured stands: ${standNames.join(", ")}.`,
        );
      }
    }
    if (!requestedStand && standNames.length === 1) {
      return pickLocal(standNames[0]!);
    }

    if (requestedProfile) {
      throw new Error(
        `db_profile is only supported with config.toml DB profiles. Add [databases.mongodb.${requestedStand || "<stand>"}.${requestedProfile}] to .devops-mcp/config.toml.`,
      );
    }

    const globals = await this.agentsFile.readGlobalKeyValues();
    const stand = requestedStand || globals.MONGO_ACTIVE?.trim() || "";
    this.assertLegacyDbStandProfile(globals, "MONGO", stand);
    const host = this.pickKey(globals, "MONGO_HOST", stand) || "127.0.0.1";
    const port = this.parseConfiguredDbPort(this.pickKey(globals, "MONGO_PORT", stand), 27017, "MONGO_PORT");
    const user = this.pickKey(globals, "MONGO_USER", stand) || "";
    const authDb = this.pickKey(globals, "MONGO_AUTH_DB", stand) || "admin";
    const database = this.pickKey(globals, "MONGO_DB", stand) || authDb;
    const tlsRaw = this.pickKey(globals, "MONGO_TLS", stand);
    const tls = ["1", "true", "yes", "on"].includes(String(tlsRaw || "").toLowerCase());
    const auth = this.pickKey(globals, "MONGO_AUTH", stand);
    const password = auth ? this.resolveSecretFromAuth(auth, "MONGO_AUTH") : undefined;

    return {
      name: stand ? `agents:${stand}` : "agents",
      host,
      port,
      user: user || undefined,
      authDb,
      database,
      tls,
      password,
    };
  }

  private async resolveRedisProfile(standOverride?: string, profileOverride?: string): Promise<RedisProfile> {
    const requestedStand = await this.resolveStandName(standOverride);
    const requestedProfile =
      typeof profileOverride === "string" && profileOverride.trim() ? profileOverride.trim() : "";
    const candidates = this.config.localConfig.databases?.redis ?? {};

    const standNames = Object.keys(candidates).sort((a, b) => a.localeCompare(b));

    const parse = (config: Record<string, unknown>, name: string, authField: string): RedisProfile => {
      const host = String(config.host ?? "").trim();
      if (!host) {
        throw new Error(`Redis profile ${name} has empty host.`);
      }
      const port = this.parseConfiguredDbPort(config.port, 6379, `Redis profile ${name} port`);
      const user = typeof config.user === "string" && config.user.trim() ? config.user.trim() : "";
      const db = this.parseRedisDb(config.db, `Redis profile ${name} db`);
      const auth = typeof config.auth === "string" ? config.auth.trim() : "";
      const serverReadAuth = parseServerReadAuth(config.serverReadAuth, auth);
      const password = auth ? this.resolveSecretFromAuth(auth, authField) : undefined;
      return {
        name,
        host,
        port,
        user: user || undefined,
        db,
        password,
        ...(serverReadAuth ? { serverReadAuth } : {}),
      };
    };

    const pickFromStandEntry = (standName: string, entryRaw: unknown): RedisProfile => {
      if (!this.isRecord(entryRaw)) {
        throw new Error(`Redis config for stand ${standName} must be an object.`);
      }

      const hasDefault = typeof entryRaw.host === "string" && entryRaw.host.trim() !== "";
      const defaultConfig = hasDefault ? entryRaw : null;

      const reserved = new Set(["host", "port", "user", "db", "auth", "serverReadAuth"]);
      const namedConfigs: Record<string, Record<string, unknown>> = {};
      for (const [key, value] of Object.entries(entryRaw)) {
        if (reserved.has(key)) {
          continue;
        }
        if (this.isRecord(value) && typeof value.host === "string" && value.host.trim() !== "") {
          namedConfigs[key] = value;
        }
      }

      const available = [
        ...(defaultConfig ? ["default"] : []),
        ...Object.keys(namedConfigs).sort((a, b) => a.localeCompare(b)),
      ];
      if (available.length === 0) {
        throw new Error(`No Redis profiles configured for stand ${standName}.`);
      }

      let chosen = requestedProfile;
      if (!chosen) {
        chosen = defaultConfig ? "default" : available.length === 1 ? available[0]! : "";
      }
      if (!chosen) {
        throw new Error(
          `Multiple Redis profiles configured for stand ${standName}. Pass db_profile: ${available.join(", ")}.`,
        );
      }

      if (chosen === "default") {
        if (!defaultConfig) {
          throw new Error(
            `Redis db_profile=default not found for stand ${standName}. Available: ${available.join(", ")}.`,
          );
        }
        return parse(defaultConfig, standName, `databases.redis.${standName}.auth`);
      }

      const selected = namedConfigs[chosen];
      if (!selected) {
        throw new Error(
          `Redis db_profile not found for stand ${standName}: ${chosen}. Available: ${available.join(", ")}.`,
        );
      }
      return parse(selected, `${standName}.${chosen}`, `databases.redis.${standName}.${chosen}.auth`);
    };

    const pickLocal = (standName: string): RedisProfile =>
      pickFromStandEntry(standName, (candidates as any)[standName]);

    if (requestedStand) {
      if ((candidates as any)[requestedStand] !== undefined) {
        return pickLocal(requestedStand);
      }
      if (standNames.length > 0) {
        throw new Error(
          `No Redis profile configured for stand ${requestedStand}. Configured stands: ${standNames.join(", ")}.`,
        );
      }
    }
    if (!requestedStand && standNames.length === 1) {
      return pickLocal(standNames[0]!);
    }

    if (requestedProfile) {
      throw new Error(
        `db_profile is only supported with config.toml DB profiles. Add [databases.redis.${requestedStand || "<stand>"}.${requestedProfile}] to .devops-mcp/config.toml.`,
      );
    }

    const globals = await this.agentsFile.readGlobalKeyValues();
    const stand = requestedStand || globals.REDIS_ACTIVE?.trim() || "";
    this.assertLegacyDbStandProfile(globals, "REDIS", stand);
    const host = this.pickKey(globals, "REDIS_HOST", stand) || "127.0.0.1";
    const port = this.parseConfiguredDbPort(this.pickKey(globals, "REDIS_PORT", stand), 6379, "REDIS_PORT");
    const user = this.pickKey(globals, "REDIS_USER", stand) || "";
    const db = this.parseRedisDb(this.pickKey(globals, "REDIS_DB", stand), "REDIS_DB");
    const auth = this.pickKey(globals, "REDIS_AUTH", stand);
    const password = auth ? this.resolveSecretFromAuth(auth, "REDIS_AUTH") : undefined;

    return {
      name: stand ? `agents:${stand}` : "agents",
      host,
      port,
      user: user || undefined,
      db,
      password,
    };
  }

  private async execRedisCli(
    ssh: CommandExecutor,
    redis: RedisProfile,
    command: string[],
    options: { raw?: boolean; timeoutMs?: number; stdinValue?: string } = {},
  ): Promise<RemoteCommandResult> {
    const parts: string[] = [
      "redis-cli",
      // Redis errors otherwise exit 0, making NOAUTH look like a value/cursor.
      "-e",
      "--no-auth-warning",
      "-h",
      quoteShellArg(redis.host),
      "-p",
      String(redis.port),
    ];
    if (redis.user) {
      parts.push("--user", quoteShellArg(redis.user));
    }
    if (redis.db) {
      parts.push("-n", String(redis.db));
    }
    if (options.raw) {
      parts.push("--raw");
    }
    if (options.stdinValue !== undefined) {
      parts.push("-x");
    }
    for (const arg of command) {
      parts.push(quoteShellArg(arg));
    }
    let cmd = parts.join(" ");
    let stdin = options.stdinValue;
    if (redis.serverReadAuth) {
      if (!["PING", "GET", "SCAN"].includes(command[0]?.toUpperCase() ?? "") || stdin !== undefined) {
        throw new Error("serverReadAuth is available only for built-in Redis read operations.");
      }
      cmd = withServerReadAuth(redis.serverReadAuth, "REDISCLI_AUTH", cmd);
      const execute = redis.serverReadAuth.sudo === true ? ssh.execWithSudoFallback.bind(ssh) : ssh.exec.bind(ssh);
      return execute(cmd, { timeoutMs: options.timeoutMs ?? 20_000 });
    }
    if (redis.password) {
      if (/[\r\n\0]/.test(redis.password)) {
        throw new Error("Redis authentication password must not contain a newline or NUL byte.");
      }
      const wrapper = `IFS= read -r REDISCLI_AUTH || exit 65\nexport REDISCLI_AUTH\nexec ${cmd}`;
      cmd = `sh -c ${quoteShellArg(wrapper)}`;
      stdin = `${redis.password}\n${stdin ?? ""}`;
    }
    return ssh.exec(cmd, { timeoutMs: options.timeoutMs ?? 20_000, ...(stdin === undefined ? {} : { stdin }) });
  }

  private async execRedisCliStdin(
    ssh: CommandExecutor,
    redis: RedisProfile,
    line: string,
    options: { raw?: boolean; timeoutMs?: number } = {},
  ): Promise<RemoteCommandResult> {
    if (redis.serverReadAuth) throw new Error("serverReadAuth cannot authorize Redis writes.");
    const parts: string[] = [
      "redis-cli",
      "-e",
      "--no-auth-warning",
      "-h",
      quoteShellArg(redis.host),
      "-p",
      String(redis.port),
    ];
    if (redis.user) {
      parts.push("--user", quoteShellArg(redis.user));
    }
    if (redis.db) {
      parts.push("-n", String(redis.db));
    }
    if (options.raw) {
      parts.push("--raw");
    }
    // Feed the ACL command over stdin so the new password never appears in the
    // remote shell command/argv or process listings. Authentication is also
    // read by the wrapper rather than embedded in the command.
    let cmd = parts.join(" ");
    let stdin = `${line}\n`;
    if (redis.password) {
      if (/[\r\n\0]/.test(redis.password)) {
        throw new Error("Redis authentication password must not contain a newline or NUL byte.");
      }
      const wrapper = `IFS= read -r REDISCLI_AUTH || exit 65\nexport REDISCLI_AUTH\nexec ${cmd}`;
      cmd = `sh -c ${quoteShellArg(wrapper)}`;
      stdin = `${redis.password}\n${stdin}`;
    }
    return ssh.exec(cmd, {
      timeoutMs: options.timeoutMs ?? 20_000,
      stdin,
    });
  }

  private async execMongosh(
    ssh: CommandExecutor,
    mongo: MongoProfile,
    js: string,
    options: { timeoutMs?: number } = {},
  ): Promise<RemoteCommandResult> {
    if (mongo.password !== undefined && !mongo.user) {
      throw new Error("MongoDB profile must define a username when authentication is configured.");
    }
    if (/[\s/?#@]/.test(mongo.host)) {
      throw new Error("MongoDB profile host must be one hostname or IP address without URI delimiters.");
    }
    const uriHost = mongo.host.includes(":") && !mongo.host.startsWith("[") ? `[${mongo.host}]` : mongo.host;
    const credentials = mongo.user
      ? `${encodeURIComponent(mongo.user)}:${encodeURIComponent(mongo.password ?? "")}@`
      : "";
    const query = new URLSearchParams();
    if (mongo.user) {
      query.set("authSource", mongo.authDb);
    }
    if (mongo.tls) {
      query.set("tls", "true");
    }
    const queryString = query.size > 0 ? `?${query.toString()}` : "";
    const uri = `mongodb://${credentials}${uriHost}:${mongo.port}/${encodeURIComponent(mongo.database)}${queryString}`;

    // MongoDB documents process.env + --file as the scripting path for
    // credentials. Read the URI from stdin, export it only to mongosh, and let
    // the shell consume the remaining stdin as the script. Neither credentials
    // nor user-provided JS then appear in the remote command/process argv.
    const wrapper = [
      "IFS= read -r MONGODB_URI || exit 65",
      "export MONGODB_URI",
      "exec mongosh --quiet --norc --nodb --file /dev/stdin",
    ].join("\n");
    const script = `db = connect(process.env.MONGODB_URI);\n${js}\n`;
    return ssh.exec(`sh -c ${quoteShellArg(wrapper)}`, {
      timeoutMs: options.timeoutMs ?? 20_000,
      stdin: `${uri}\n${script}`,
    });
  }

  private async execMongoshJson(
    ssh: CommandExecutor,
    mongo: MongoProfile,
    js: string,
    options: { timeoutMs?: number } = {},
  ): Promise<{ ok: boolean; stdout: string; stderr: string; json: unknown }> {
    const run = await this.execMongosh(ssh, mongo, js, options);
    const output = (run.stdout || "").trim();
    let json: unknown = null;
    if (output) {
      try {
        json = JSON.parse(output);
      } catch {
        json = null;
      }
    }
    return { ok: run.ok, stdout: run.stdout, stderr: run.stderr, json };
  }

  private pickKey(map: Record<string, string>, baseKey: string, stand: string): string {
    if (stand) {
      const value = map[`${baseKey}__${stand}`];
      if (value !== undefined) {
        return value;
      }
    }
    return map[baseKey] ?? "";
  }

  private assertLegacyDbStandProfile(
    map: Record<string, string>,
    prefix: "POSTGRES" | "MONGO" | "REDIS",
    stand: string,
  ): void {
    if (!stand) {
      return;
    }
    const qualifiedPrefix = `${prefix}_HOST__`;
    const hasQualifiedProfiles = Object.keys(map).some((key) => key.startsWith(qualifiedPrefix));
    const selectedHost = map[`${qualifiedPrefix}${stand}`];
    if (hasQualifiedProfiles && (selectedHost === undefined || selectedHost.trim() === "")) {
      const configured = Object.keys(map)
        .filter((key) => key.startsWith(qualifiedPrefix))
        .map((key) => key.slice(qualifiedPrefix.length))
        .sort((a, b) => a.localeCompare(b));
      throw new Error(
        `No legacy ${prefix} database profile configured for stand ${stand}. Configured stands: ${configured.join(", ")}.`,
      );
    }
  }

  private isRecord(value: unknown): value is Record<string, unknown> {
    return Boolean(value) && typeof value === "object" && !Array.isArray(value);
  }

  private resolveSecretFromAuth(authRaw: string, fieldName: string): string {
    const auth = parseAuthRef(authRaw);
    if (auth.kind === "env") {
      const value = process.env[auth.name];
      if (!value || value.trim() === "") {
        throw new Error(
          `Missing secret for ${fieldName}: env var ${auth.name} is empty. Use .env.devops-mcp or your shell env.`,
        );
      }
      return value;
    }
    if (auth.kind === "password") {
      return auth.value;
    }
    throw new Error(`Unsupported auth kind for ${fieldName}: ${auth.kind}. Use env:... or password:...`);
  }

  private async execPsql(
    ssh: CommandExecutor,
    pg: PostgresProfile,
    sql: string,
    options: { connectDb?: string; timeoutMs?: number; readOnly?: boolean } = {},
  ): Promise<RemoteCommandResult> {
    const connectDb = options.connectDb ?? pg.database;
    const env: string[] = [
      `PGHOST=${quoteShellArg(pg.host)}`,
      `PGPORT=${pg.port}`,
      `PGUSER=${quoteShellArg(pg.user)}`,
      `PGDATABASE=${quoteShellArg(connectDb)}`,
      // hard timeouts for safety
      `PGOPTIONS=${quoteShellArg(
        options.readOnly
          ? "-c statement_timeout=5000 -c default_transaction_read_only=on"
          : "-c statement_timeout=5000",
      )}`,
    ];
    const psqlCommand = "psql -X -v ON_ERROR_STOP=1 -tA -f -";
    let cmd = `${env.join(" ")} ${psqlCommand}`;
    let stdin = `${sql}\n`;
    if (pg.serverReadAuth) {
      if (!options.readOnly)
        throw new Error("serverReadAuth is available only for built-in Postgres read operations.");
      // Password-mode sudo owns transport stdin. The host loader supplies the
      // caller-provided query to psql, never a password through argv/stdin.
      cmd = withServerReadAuth(pg.serverReadAuth, "PGPASSWORD", cmd, stdin);
      const execute = pg.serverReadAuth.sudo === true ? ssh.execWithSudoFallback.bind(ssh) : ssh.exec.bind(ssh);
      return execute(cmd, { timeoutMs: options.timeoutMs ?? 20_000 });
    }
    if (pg.password) {
      if (/[\r\n\0]/.test(pg.password)) {
        throw new Error("Postgres password must not contain a newline or NUL byte.");
      }
      const wrapper = `IFS= read -r PGPASSWORD || exit 65\nexport PGPASSWORD\nexec ${psqlCommand}`;
      cmd = `${env.join(" ")} sh -c ${quoteShellArg(wrapper)}`;
      stdin = `${pg.password}\n${stdin}`;
    }
    return ssh.exec(cmd, { timeoutMs: options.timeoutMs ?? 20_000, stdin });
  }

  private async execPsqlJson(
    ssh: CommandExecutor,
    pg: PostgresProfile,
    sql: string,
    options: { connectDb?: string; timeoutMs?: number; maxRows?: number } = {},
  ): Promise<{ ok: boolean; stdout: string; stderr: string; json: unknown }> {
    const clean = sql.trim().replace(/;+\s*$/, "");
    const wrapped = `SELECT COALESCE(json_agg(t), '[]'::json) FROM (${clean}) AS t;`;
    const run = await this.execPsql(ssh, pg, wrapped, { ...options, readOnly: true });
    const output = (run.stdout || run.stderr).trim();
    let json: unknown = [];
    if (output) {
      try {
        json = JSON.parse(output);
      } catch {
        json = [];
      }
    }
    return { ok: run.ok, stdout: run.stdout, stderr: run.stderr, json };
  }

  private assertSqlReadOnly(query: string): void {
    const normalized = query.trim().toLowerCase();
    if (query.includes("\\") || query.includes("\0")) {
      throw new Error("Read-only query must not contain psql backslash/meta-commands or NUL bytes.");
    }
    if (normalized.includes(";")) {
      throw new Error('Read-only query must not contain ";" (single statement only).');
    }
    const firstToken = normalized.split(/\s+/)[0] || "";
    if (firstToken !== "select" && firstToken !== "with") {
      throw new Error('Read-only query must start with "SELECT" (or "WITH" for CTE SELECT).');
    }
    const forbidden = [
      "insert",
      "update",
      "delete",
      "drop",
      "alter",
      "create",
      "grant",
      "revoke",
      "truncate",
      "copy",
      "into",
    ];
    for (const keyword of forbidden) {
      const re = new RegExp(`\\b${keyword}\\b`, "i");
      if (re.test(query)) {
        throw new Error(`Read-only query contains forbidden keyword: ${keyword}.`);
      }
    }
    const unsafeFunctions =
      /\b(?:pg_(?:terminate_backend|cancel_backend|reload_conf|rotate_logfile|switch_wal|create_restore_point|promote|advisory_(?:lock|unlock)|read_(?:file|binary_file)|ls_dir)|setval|nextval|lo_(?:import|export|unlink)|dblink_(?:exec|connect))\s*\(/i;
    if (unsafeFunctions.test(query)) {
      throw new Error(
        "Read-only query calls a server-side function with side effects or privileged filesystem/process access.",
      );
    }
  }

  private requireSqlIdent(value: string, fieldName: string): string {
    const trimmed = value.trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(trimmed)) {
      throw new Error(`Field "${fieldName}" must be a safe SQL identifier ([A-Za-z_][A-Za-z0-9_]*).`);
    }
    return trimmed;
  }

  private pgIdent(value: string): string {
    return `"${value.replace(/"/g, '""')}"`;
  }

  private pgLiteral(value: string): string {
    return `'${value.replace(/'/g, "''")}'`;
  }

  private extractStand(args: Record<string, unknown>): string | undefined {
    if (typeof args.stand !== "string") {
      return undefined;
    }
    const trimmed = args.stand.trim();
    return trimmed ? validateStandId(trimmed) : undefined;
  }

  private extractDbProfile(args: Record<string, unknown>): string | undefined {
    const raw =
      typeof args.db_profile === "string"
        ? args.db_profile
        : typeof (args as any).dbProfile === "string"
          ? (args as any).dbProfile
          : typeof (args as any).profile === "string"
            ? (args as any).profile
            : "";
    const trimmed = raw.trim();
    return trimmed ? trimmed : undefined;
  }

  private extractRedisDbOverride(args: Record<string, unknown>): number | undefined {
    if (args.db === undefined || args.db === null) {
      return undefined;
    }
    const raw =
      typeof args.db === "number"
        ? args.db
        : /^\d+$/.test(String(args.db).trim())
          ? Number(String(args.db).trim())
          : Number.NaN;
    if (!Number.isSafeInteger(raw) || raw < 0) {
      throw new Error('Field "db" must be a non-negative integer.');
    }
    return raw;
  }

  private resolveNginxLayout(nginxVOutput: string): NginxLayout {
    const confPathMatch = nginxVOutput.match(/--conf-path=([^\s]+)/);
    const confPath = confPathMatch ? confPathMatch[1] : "/etc/nginx/nginx.conf";
    const configRoot = path.dirname(confPath);
    return {
      configRoot,
      sitesAvailableDir: `${configRoot}/sites-available`,
      sitesEnabledDir: `${configRoot}/sites-enabled`,
      confDDir: `${configRoot}/conf.d`,
      errorLogPath: "/var/log/nginx/error.log",
      accessLogPath: "/var/log/nginx/access.log",
    };
  }

  private async discoverNginxLayout(ssh: CommandExecutor): Promise<NginxLayout> {
    const nginxCompiled = await ssh.exec("nginx -V 2>&1");
    const layout = this.resolveNginxLayout(`${nginxCompiled.stdout}\n${nginxCompiled.stderr}`);

    const hasSitesAvailable = await ssh.exec(
      `[ -d ${quoteShellArg(layout.sitesAvailableDir!)} ] && echo yes || echo no`,
    );
    const hasSitesEnabled = await ssh.exec(
      `[ -d ${quoteShellArg(layout.sitesEnabledDir!)} ] && echo yes || echo no`,
    );
    const hasConfD = await ssh.exec(`[ -d ${quoteShellArg(layout.confDDir)} ] && echo yes || echo no`);

    return {
      ...layout,
      sitesAvailableDir: hasSitesAvailable.stdout.trim() === "yes" ? layout.sitesAvailableDir : null,
      sitesEnabledDir: hasSitesEnabled.stdout.trim() === "yes" ? layout.sitesEnabledDir : null,
      confDDir: hasConfD.stdout.trim() === "yes" ? layout.confDDir : "/etc/nginx/conf.d",
    };
  }

  private async loadNginxTemplate(
    domain: string,
    upstreamPort: number,
    projectHint: string,
    enableSsl: boolean,
  ): Promise<string> {
    const templatePath = path.join(this.config.templatesDir, "nginx_vhost.conf.tpl");
    let customTemplate: string | null;
    try {
      customTemplate = await fs.readFile(templatePath, "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        customTemplate = null;
      } else {
        throw new Error(
          `Unable to read nginx template ${templatePath}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
    }

    const sslBlock = enableSsl
      ? `server {
    listen 443 ssl http2;
    server_name ${domain};

    ssl_certificate /etc/letsencrypt/live/${domain}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/${domain}/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:${upstreamPort};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}`
      : "";

    const fallback = `# managed by devops-mcp${projectHint ? ` (${projectHint})` : ""}
server {
    listen 80;
    server_name ${domain};
${enableSsl ? "    return 301 https://$host$request_uri;" : `    location / {\n        proxy_pass http://127.0.0.1:${upstreamPort};\n        proxy_http_version 1.1;\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection "upgrade";\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n    }`}
}
${sslBlock}
`;

    if (!customTemplate) {
      return fallback;
    }

    return customTemplate
      .replaceAll("{{DOMAIN}}", domain)
      .replaceAll("{{UPSTREAM_PORT}}", String(upstreamPort))
      .replaceAll("{{UPSTREAM_HOST}}", "127.0.0.1")
      .replaceAll("{{PROJECT_HINT}}", projectHint)
      .replaceAll("{{SSL_BLOCK}}", sslBlock);
  }

  private async acquireRemoteDirectoryLock(
    ssh: CommandExecutor,
    lockDir: string,
    operation: string,
  ): Promise<void> {
    const script = [
      `LOCK_DIR=${quoteShellArg(lockDir)}`,
      "ATTEMPT=0",
      'while ! mkdir -- "$LOCK_DIR" 2>/dev/null; do ATTEMPT=$((ATTEMPT + 1)); [ "$ATTEMPT" -lt 30 ] || exit 75; sleep 1; done',
    ].join("\n");
    const acquired = await ssh.exec(script, { timeoutMs: 35_000 });
    if (!acquired.ok) {
      throw new Error(
        `Timed out waiting for the remote ${operation} lock ${lockDir}. ` +
          "Another agent may still be working; if no operation is active, remove the stale empty lock directory manually.",
      );
    }
  }

  private async remoteEntryExists(ssh: CommandExecutor, entryPath: string): Promise<boolean> {
    const result = await ssh.execWithSudoFallback(
      `if [ -e ${quoteShellArg(entryPath)} ] || [ -L ${quoteShellArg(entryPath)} ]; then printf yes; else printf no; fi`,
    );
    const value = result.stdout.trim();
    if (!result.ok || (value !== "yes" && value !== "no")) {
      throw new Error(
        `Unable to inspect remote nginx path ${entryPath}: ${result.stderr || result.stdout || "unknown error"}`,
      );
    }
    return value === "yes";
  }

  private async inspectNginxEnabledTarget(
    ssh: CommandExecutor,
    enabledPath: string,
    targetPath: string,
  ): Promise<"correct" | "wrong-target" | "not-symlink" | "target-missing"> {
    const command = [
      `ENABLED=${quoteShellArg(enabledPath)}`,
      `TARGET=${quoteShellArg(targetPath)}`,
      `if [ ! -L "$ENABLED" ]; then`,
      `  printf not-symlink`,
      `elif [ ! -e "$TARGET" ]; then`,
      `  printf target-missing`,
      `else`,
      `  ENABLED_REAL="$(readlink -f -- "$ENABLED" 2>/dev/null || true)"`,
      `  TARGET_REAL="$(readlink -f -- "$TARGET" 2>/dev/null || true)"`,
      `  if [ -n "$ENABLED_REAL" ] && [ "$ENABLED_REAL" = "$TARGET_REAL" ]; then`,
      `    printf correct`,
      `  else`,
      `    printf wrong-target`,
      `  fi`,
      `fi`,
    ].join("\n");
    const result = await ssh.execWithSudoFallback(command);
    const state = result.stdout.trim();
    if (!result.ok || !new Set(["correct", "wrong-target", "not-symlink", "target-missing"]).has(state)) {
      throw new Error(
        `Unable to verify enabled nginx entry ${enabledPath}: ${result.stderr || result.stdout || "unknown error"}`,
      );
    }
    return state as "correct" | "wrong-target" | "not-symlink" | "target-missing";
  }

  private async restoreNginxEntries(
    ssh: CommandExecutor,
    entries: Array<{ path: string; backupPath: string | null; existed: boolean }>,
    reload = false,
  ): Promise<{ ok: boolean; errors: string[] }> {
    const errors: string[] = [];
    for (const entry of entries) {
      const command =
        entry.existed && entry.backupPath
          ? `rm -f -- ${quoteShellArg(entry.path)} && cp -a -- ${quoteShellArg(entry.backupPath)} ${quoteShellArg(entry.path)}`
          : `rm -f -- ${quoteShellArg(entry.path)}`;
      const restored = await ssh.execWithSudoFallback(command);
      if (!restored.ok) {
        errors.push(`${entry.path}: ${restored.stderr || restored.stdout || "restore command failed"}`);
        continue;
      }
      try {
        const exists = await this.remoteEntryExists(ssh, entry.path);
        if (exists !== entry.existed) {
          errors.push(`${entry.path}: expected existence=${entry.existed}, got ${exists}`);
        }
      } catch (error) {
        errors.push(error instanceof Error ? error.message : String(error));
      }
    }

    const configTest = await ssh.execWithSudoFallback("nginx -t 2>&1");
    if (!configTest.ok) {
      errors.push(`restored nginx -t failed: ${configTest.stderr || configTest.stdout}`);
    }
    if (reload && errors.length === 0) {
      const reloadResult = await ssh.execWithSudoFallback("nginx -s reload || systemctl reload nginx");
      if (!reloadResult.ok) {
        errors.push(`restored nginx reload failed: ${reloadResult.stderr || reloadResult.stdout}`);
      }
    }
    return { ok: errors.length === 0, errors };
  }

  private async buildSnapshot(ssh: CommandExecutor): Promise<SnapshotData> {
    const [nginxStatus, nginxTest, nginx5xx, pm2List, pm2Jlist, dockerPs, uptime, load, disk, memory] =
      await this.execProbeBatch(ssh, [
        "systemctl is-active nginx 2>/dev/null || service nginx status 2>/dev/null || echo 'unknown'",
        "nginx -t 2>&1",
        "tail -n 5000 /var/log/nginx/access.log 2>/dev/null | awk '$9 ~ /^5/ {c++} END {print c+0}' || true",
        "pm2 ls --no-color",
        "pm2 jlist",
        "docker ps --format '{{.Names}}|{{.Status}}|{{.Ports}}'",
        "uptime 2>/dev/null || true",
        "cat /proc/loadavg 2>/dev/null | awk '{print $1\" \"$2\" \"$3}' || uptime | awk -F'load average:' '{print $2}' || true",
        ROOT_DISK_COMMAND,
        "free -h 2>/dev/null || true",
      ]);

    const [redis, postgres, mongo, smtp] = await Promise.all([
      this.dbCheckInternal("redis", undefined, ssh),
      this.dbCheckInternal("postgres", undefined, ssh),
      this.dbCheckInternal("mongo", undefined, ssh),
      this.smtpCheckInternal(ssh),
    ]);

    const alerts: Array<{ level: AlertLevel; reason: string }> = [];
    const nginxStatusLine = this.firstLine(nginxStatus.stdout || nginxStatus.stderr || "unknown");
    if (!nginxStatusLine.toLowerCase().includes("active") && !nginxStatusLine.toLowerCase().includes("running")) {
      alerts.push({ level: "crit", reason: `nginx status is not active (${nginxStatusLine})` });
    }
    if (!nginxTest.ok) {
      alerts.push({ level: "crit", reason: "nginx -t failed" });
    }

    const fiveXxCount = this.parseInteger(nginx5xx.stdout);
    if (fiveXxCount !== null && fiveXxCount > 50) {
      alerts.push({ level: "warn", reason: `high nginx 5xx count in recent sample (${fiveXxCount})` });
    }

    const rootDisk = disk.ok ? rootDiskUsage(disk.stdout) : undefined;
    if (rootDisk && rootDisk.usedPercent >= 90) {
      alerts.push({
        level: rootDisk.usedPercent >= 100 ? "crit" : "warn",
        reason: `disk usage reached ${rootDisk.usedPercent}% on root filesystem`,
      });
    }

    if (!redis.ok) {
      alerts.push({ level: "warn", reason: "redis check failed" });
    }
    if (!postgres.ok) {
      alerts.push({ level: "warn", reason: "postgres check failed" });
    }
    if (!mongo.ok) {
      alerts.push({ level: "warn", reason: "mongo check failed" });
    }
    if (!smtp.ok) {
      alerts.push({ level: "warn", reason: "smtp check failed" });
    }

    return {
      generatedAt: nowIso(),
      alerts,
      nginx: {
        status: nginxStatusLine,
        configTestOk: nginxTest.ok,
        fiveXxCount,
      },
      pm2: {
        available: pm2List.ok || pm2Jlist.ok,
        processCount: pm2Jlist.ok ? this.parsePm2Processes(pm2Jlist.stdout).length : null,
        raw: truncate(pm2List.stdout || pm2List.stderr, 3000),
      },
      docker: {
        available: dockerPs.ok,
        containers: dockerPs.stdout
          .split("\n")
          .map((line) => line.trim())
          .filter(Boolean),
      },
      resources: {
        uptime: this.firstLine(uptime.stdout || uptime.stderr),
        load: this.firstLine(load.stdout || load.stderr),
        diskRoot: rootDisk?.line ?? "n/a",
        memory: this.firstLine(memory.stdout || memory.stderr),
      },
      checks: {
        redis,
        postgres,
        mongo,
        smtp,
      },
    };
  }

  private async dbCheckInternal(
    kind: "redis" | "postgres" | "mongo",
    target: string | undefined,
    ssh: CommandExecutor,
  ): Promise<DbCheckResult> {
    const explicit = parseTargetHostPort(target);
    const agentsHint = await this.readDbHint(kind);
    const defaultPort = kind === "redis" ? 6379 : kind === "postgres" ? 5432 : 27017;
    const inferredPort =
      explicit.port ?? agentsHint.port ?? (await this.inferDbPortFromDocker(kind, ssh)) ?? defaultPort;
    const host = explicit.host ?? agentsHint.host ?? "127.0.0.1";
    const endpoint = `${host}:${inferredPort}`;

    const evidence: string[] = [];
    const hints: string[] = [
      `If detection is wrong, add explicit ${kind} host/port notes in ${this.agentsFile.path()} and pass target explicitly.`,
    ];

    if (kind === "redis") {
      const ping = await ssh.exec(
        `redis-cli -h ${quoteShellArg(host)} -p ${inferredPort} ping 2>/dev/null || true`,
      );
      if (ping.stdout.trim().toUpperCase().includes("PONG")) {
        evidence.push("redis-cli ping => PONG");
        return { kind, ok: true, status: "ok", target: endpoint, evidence, hints };
      }
      const nc = await ssh.exec(
        `nc -z -w 3 ${quoteShellArg(host)} ${inferredPort} 2>/dev/null && echo ok || echo fail`,
      );
      evidence.push(`redis-cli output: ${this.firstLine(ping.stdout || ping.stderr)}`);
      evidence.push(`nc probe: ${this.firstLine(nc.stdout || nc.stderr)}`);
      return {
        kind,
        ok: nc.stdout.trim() === "ok",
        status: nc.stdout.trim() === "ok" ? "ok" : "warn",
        target: endpoint,
        evidence,
        hints,
      };
    }

    if (kind === "postgres") {
      const ready = await ssh.exec(`pg_isready -h ${quoteShellArg(host)} -p ${inferredPort} 2>/dev/null || true`);
      if ((ready.stdout || "").toLowerCase().includes("accepting connections")) {
        evidence.push(`pg_isready => ${this.firstLine(ready.stdout)}`);
        return { kind, ok: true, status: "ok", target: endpoint, evidence, hints };
      }
      const nc = await ssh.exec(
        `nc -z -w 3 ${quoteShellArg(host)} ${inferredPort} 2>/dev/null && echo ok || echo fail`,
      );
      evidence.push(`pg_isready output: ${this.firstLine(ready.stdout || ready.stderr)}`);
      evidence.push(`nc probe: ${this.firstLine(nc.stdout || nc.stderr)}`);
      return {
        kind,
        ok: nc.stdout.trim() === "ok",
        status: nc.stdout.trim() === "ok" ? "ok" : "warn",
        target: endpoint,
        evidence,
        hints,
      };
    }

    const ping = await ssh.exec(
      `mongosh --host ${quoteShellArg(host)} --port ${inferredPort} --quiet --eval 'db.adminCommand({ ping: 1 }).ok' 2>/dev/null || true`,
    );
    if (ping.stdout.trim().startsWith("1")) {
      evidence.push("mongosh ping => 1");
      return { kind, ok: true, status: "ok", target: endpoint, evidence, hints };
    }
    const nc = await ssh.exec(
      `nc -z -w 3 ${quoteShellArg(host)} ${inferredPort} 2>/dev/null && echo ok || echo fail`,
    );
    evidence.push(`mongosh output: ${this.firstLine(ping.stdout || ping.stderr)}`);
    evidence.push(`nc probe: ${this.firstLine(nc.stdout || nc.stderr)}`);
    return {
      kind,
      ok: nc.stdout.trim() === "ok",
      status: nc.stdout.trim() === "ok" ? "ok" : "warn",
      target: endpoint,
      evidence,
      hints,
    };
  }

  private async smtpCheckInternal(
    ssh: CommandExecutor,
  ): Promise<{ ok: boolean; evidence: string[]; hints: string[] }> {
    const evidence: string[] = [];
    const hints: string[] = ["If SMTP is remote, pass explicit host/port via AGENTS.md notes and custom runbook."];

    const mailContainers = await ssh.exec(
      "docker ps --format '{{.Names}}|{{.Ports}}' 2>/dev/null | grep -Ei 'mail|smtp' || true",
    );
    const port25 = await ssh.exec("ss -tulpn 2>/dev/null | grep -E ':25\\b' || true");
    const port587 = await ssh.exec("ss -tulpn 2>/dev/null | grep -E ':587\\b' || true");
    const handshake = await ssh.exec(
      "printf 'EHLO localhost\\r\\nQUIT\\r\\n' | nc -w 3 127.0.0.1 25 2>/dev/null | head -n 5 || true",
    );

    evidence.push(`mail containers: ${mailContainers.stdout.trim() || "none"}`);
    evidence.push(`port 25 listening: ${port25.stdout.trim() ? "yes" : "no"}`);
    evidence.push(`port 587 listening: ${port587.stdout.trim() ? "yes" : "no"}`);
    evidence.push(`handshake sample: ${this.firstLine(handshake.stdout || handshake.stderr)}`);

    const ok =
      Boolean(port25.stdout.trim() || port587.stdout.trim()) &&
      !/refused|timed out/i.test(handshake.stdout + handshake.stderr);
    return { ok, evidence, hints };
  }

  private async inferDbPortFromDocker(
    kind: "redis" | "postgres" | "mongo",
    ssh: CommandExecutor,
  ): Promise<number | null> {
    const marker = kind === "redis" ? "6379" : kind === "postgres" ? "5432" : "27017";
    const dockerPorts = await ssh.exec("docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null || true");
    for (const line of dockerPorts.stdout.split("\n")) {
      if (!line.includes(marker)) {
        continue;
      }
      const match = line.match(/(\d+)->\d+\/tcp/);
      if (match) {
        return parsePort(match[1], Number.parseInt(marker, 10));
      }
    }

    return null;
  }

  private async readDbHint(kind: "redis" | "postgres" | "mongo"): Promise<{ host?: string; port?: number }> {
    const globals = await this.agentsFile.readGlobalKeyValues();
    const prefix = kind.toUpperCase();
    const host = globals[`${prefix}_HOST`] || globals[`${kind}_host`] || globals[`${kind}_HOST`];
    const rawPort = globals[`${prefix}_PORT`] || globals[`${kind}_port`] || globals[`${kind}_PORT`];
    const port = rawPort ? parsePort(rawPort, 0) : undefined;
    return { host, port };
  }

  private async resolveDockerComposeCommand(ssh: CommandExecutor): Promise<string | null> {
    const modern = await ssh.exec("docker compose version >/dev/null 2>&1");
    if (modern.ok) {
      return "docker compose";
    }

    const legacy = await ssh.exec("docker-compose version >/dev/null 2>&1");
    if (legacy.ok) {
      return "docker-compose";
    }

    return null;
  }

  private parseRunbookMetadata(content: string): ParsedRunbookMetadata {
    const preview = content.split("\n").slice(0, 40).join("\n");
    const readOnlyMatch = preview.match(/(?:#|\/\/)\s*mcp:read_only=(true|false)/i);
    const needsConfirmMatch = preview.match(/(?:#|\/\/)\s*mcp:needs_confirm=(true|false)/i);

    const readOnly = readOnlyMatch ? readOnlyMatch[1].toLowerCase() === "true" : false;
    const needsConfirm = needsConfirmMatch ? needsConfirmMatch[1].toLowerCase() === "true" : !readOnly;

    return { readOnly, needsConfirm };
  }

  private parsePm2Processes(raw: string): Array<{ name: string; status: string; cwd?: string; port?: number }> {
    try {
      const parsed = JSON.parse(raw) as Array<Record<string, unknown>>;
      return parsed.map((entry) => {
        const env = (entry.pm2_env as Record<string, unknown>) || {};
        const cwd = typeof env.pm_cwd === "string" ? env.pm_cwd : undefined;
        const status = typeof env.status === "string" ? env.status : "unknown";
        const port = typeof env.PORT === "number" ? env.PORT : undefined;
        const name = typeof entry.name === "string" ? entry.name : "unknown";
        return { name, status, cwd, port };
      });
    } catch {
      return [];
    }
  }

  private firstLine(value: string): string {
    return (
      value
        .split("\n")
        .map((line) => line.trim())
        .find((line) => line.length > 0) || "n/a"
    );
  }

  private firstTableDataLine(value: string): string {
    const lines = value
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean);
    return lines.length >= 2 ? lines[1] : lines[0] || "n/a";
  }

  private countNonEmptyLines(value: string): number {
    return value
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean).length;
  }

  private sampleLines(value: string, limit: number): string[] {
    return value
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean)
      .slice(0, limit);
  }

  private parseInteger(value: string): number | null {
    const match = value.match(/-?\d+/);
    return match ? Number.parseInt(match[0], 10) : null;
  }

  private parseConfiguredDbPort(value: unknown, fallback: number, field: string): number {
    if (value === undefined || value === null || value === "") {
      return fallback;
    }
    const normalized =
      typeof value === "number"
        ? value
        : /^\d+$/.test(String(value).trim())
          ? Number(String(value).trim())
          : Number.NaN;
    if (!Number.isInteger(normalized) || normalized < 1 || normalized > 65535) {
      throw new Error(`${field} must be an integer between 1 and 65535.`);
    }
    return normalized;
  }

  private isValidCronSchedule(value: string): boolean {
    if (/^@(yearly|annually|monthly|weekly|daily|midnight|hourly|reboot)$/.test(value)) {
      return true;
    }
    const fields = value.trim().split(/[ \t]+/);
    return fields.length === 5 && fields.every((field) => /^[A-Za-z0-9*?,/\-#LW]+$/.test(field));
  }

  private parseRedisDb(value: unknown, field: string): number {
    if (value === undefined || value === null || value === "") {
      return 0;
    }
    const normalized =
      typeof value === "number"
        ? value
        : /^\d+$/.test(String(value).trim())
          ? Number(String(value).trim())
          : Number.NaN;
    if (!Number.isSafeInteger(normalized) || normalized < 0) {
      throw new Error(`${field} must be a non-negative integer.`);
    }
    return normalized;
  }

  private extractUpstreamPort(content: string): number | null {
    const match = content.match(/127\.0\.0\.1:(\d{2,5})/);
    if (!match) {
      return null;
    }
    return parsePort(match[1], 0);
  }

  private parseCommandTimeout(value: unknown, fallback: number): number {
    const raw = typeof value === "number" ? value : Number.parseInt(String(value ?? ""), 10);
    if (!Number.isFinite(raw)) {
      return fallback;
    }
    return Math.min(300_000, Math.max(1_000, Math.trunc(raw)));
  }

  private assertOpsCommandAllowed(command: string, mutating: boolean): void {
    if (command.length > 4_000) {
      throw new Error("Command is too long for ops.*; create a runbook instead.");
    }

    assertNonCatastrophicShellCommand(command);

    if (mutating) {
      return;
    }
    assertReadOnlyShellCommand(command);
  }

  private normalizeRunbookName(name: string): string {
    const normalized = name.trim().endsWith(".sh") ? name.trim() : `${name.trim()}.sh`;
    if (!/^[A-Za-z0-9._-]+$/.test(normalized)) {
      throw new Error("Runbook name may contain only letters, numbers, dot, underscore and dash.");
    }
    return normalized;
  }

  private renderRunbookTemplate(input: {
    name: string;
    description: string;
    readOnly: boolean;
    command: string;
  }): string {
    const metadata = [
      "#!/usr/bin/env bash",
      `# ${input.description}`,
      `# mcp:read_only=${input.readOnly ? "true" : "false"}`,
      `# mcp:needs_confirm=${input.readOnly ? "false" : "true"}`,
      "",
      "set -Eeuo pipefail",
      "",
      'log() { printf \'[%s] %s\\n\' "$(date -Is)" "$*"; }',
      "",
      'log "starting ${0##*/}"',
    ];

    const body = input.command
      ? [input.command]
      : [
          "# Add implementation here. Prefer read-only diagnostics unless this runbook",
          "# explicitly has mcp:read_only=false and mcp:needs_confirm=true.",
          "uname -a",
        ];

    return [...metadata, ...body, "", 'log "completed"', ""].join("\n");
  }

  private requireConfirm(confirm: unknown, toolName: string): void {
    if (confirm !== true) {
      throw new Error(`${toolName} requires confirm=true.`);
    }
  }

  private requireDbWrite(confirm: unknown, toolName: string): void {
    this.requireConfirm(confirm, toolName);
  }

  private requireString(value: unknown, fieldName: string): string {
    if (typeof value !== "string" || value.trim() === "") {
      throw new Error(`Field "${fieldName}" must be a non-empty string.`);
    }
    return value.trim();
  }

  private requireSingleLine(value: unknown, fieldName: string, maxLength: number, allowEmpty = false): string {
    if (typeof value !== "string") {
      throw new Error(`Field "${fieldName}" must be a string.`);
    }
    const normalized = value.trim();
    if (!allowEmpty && !normalized) {
      throw new Error(`Field "${fieldName}" must be a non-empty string.`);
    }
    if (normalized.length > maxLength) {
      throw new Error(`Field "${fieldName}" must be at most ${maxLength} characters.`);
    }
    if (/[\r\n\0]/.test(normalized) || /<!--\s*mcp:/i.test(normalized)) {
      throw new Error(`Field "${fieldName}" must be a single line without control characters or MCP markers.`);
    }
    return normalized;
  }

  private requireDomain(value: unknown): string {
    const domain = this.requireSingleLine(value, "domain", 253).toLowerCase();
    const hostname = domain.startsWith("*.") ? domain.slice(2) : domain;
    if (!hostname || hostname.includes("..") || hostname.includes("/") || hostname.includes("\\")) {
      throw new Error('Field "domain" must be a DNS hostname, optionally prefixed with "*.".');
    }
    const labels = hostname.split(".");
    if (labels.some((label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
      throw new Error('Field "domain" contains an invalid DNS label.');
    }
    return domain;
  }

  private requireProjectHint(value: unknown): string {
    const hint = this.requireSingleLine(value, "project_hint", 200, true);
    if (hint && !/^[A-Za-z0-9][A-Za-z0-9._/@:+-]*$/.test(hint)) {
      throw new Error(
        'Field "project_hint" may contain only letters, digits, dot, underscore, slash, @, colon, plus and dash.',
      );
    }
    return hint;
  }

  private requireNumber(value: unknown, fieldName: string): number {
    if (typeof value !== "number" || !Number.isFinite(value)) {
      throw new Error(`Field "${fieldName}" must be a number.`);
    }
    return value;
  }

  private requireDbKind(value: unknown): "redis" | "postgres" | "mongo" {
    if (value === "redis" || value === "postgres" || value === "mongo") {
      return value;
    }
    throw new Error(`Field "kind" must be one of: redis, postgres, mongo.`);
  }

  private parseExecutionMode(value: unknown): ExecutionMode {
    if (value === undefined || value === null || value === "") {
      return "ssh";
    }
    if (typeof value !== "string") {
      throw new Error('Field "execution" must be one of: ssh, local.');
    }
    const normalized = value.trim().toLowerCase();
    if (normalized === "local") {
      return "local";
    }
    if (normalized === "ssh") {
      return "ssh";
    }
    throw new Error('Field "execution" must be one of: ssh, local.');
  }
}
