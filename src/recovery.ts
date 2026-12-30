import fs from "node:fs/promises";
import path from "node:path";
import { createHash } from "node:crypto";
import { assertNonCatastrophicShellCommand } from "./command-policy.js";
import { quoteShellArg } from "./utils.js";
import { RECOVERY_RUNNER } from "./recovery-runner.js";
import type { CommandExecutor } from "./types.js";
import type { ToolResult } from "./devops-service.js";

export interface RecoveryProbe {
  id: string;
  kind: "http" | "redis" | "pm2" | "runbook";
  runbook?: string;
  sha256?: string;
  url?: string;
  status?: number;
  dependencies?: Record<string, "ready" | "not_ready">;
  envFiles?: string[];
  host?: string;
  port?: number;
  process?: string;
  user?: string;
  home?: string;
  pm2Home?: string;
  cwd?: string;
}
export interface RecoveryProcedure {
  id: string;
  title: string;
  stand: string;
  resource: string;
  kinds: string[];
  /** Exact structured signal classes admitted by the trusted on-call guard. */
  allowedSignals?: string[];
  enabled: boolean;
  preapproved: boolean;
  stateDir: string;
  prechecks: RecoveryProbe[];
  postchecks: RecoveryProbe[];
  action: { runbook: string; sha256: string; args?: string[]; sudo?: boolean };
  cooldownSeconds: number;
  maxAttemptsPerDay: number;
  actionTimeoutSeconds: number;
  settleSeconds?: number;
  postcheckSamples: number;
  postcheckIntervalSeconds: number;
  /** Deferred action: postchecks prove launch only; this reviewed probe proves completion. */
  completion?: { runbook: string; sha256: string };
}

function string(value: unknown, label: string): asserts value is string {
  if (typeof value !== "string" || !value.trim() || value.length > 2048)
    throw new Error(`Invalid recovery ${label}`);
}
function integer(value: unknown, min: number, max: number, label: string): void {
  if (!Number.isInteger(value) || Number(value) < min || Number(value) > max)
    throw new Error(`Invalid recovery ${label}`);
}

function reviewedScript(value: { runbook?: string; sha256?: string }): void {
  if (!/^[A-Za-z0-9_.-]+$/.test(value.runbook ?? "") || !/^[a-f0-9]{64}$/.test(value.sha256 ?? ""))
    throw new Error("Invalid reviewed recovery probe");
}

/** Load operator-owned fixed procedures; no commands or targets come from tool input. */
export async function recoveryCatalog(root: string): Promise<RecoveryProcedure[]> {
  const file = path.join(root, ".devops-mcp", "recovery.json");
  const stat = await fs.lstat(file).catch((error) => {
    if (error.code === "ENOENT") return null;
    throw error;
  });
  if (!stat) return [];
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || stat.size > 131072)
    throw new Error("Unsafe recovery catalog");
  const raw: unknown = JSON.parse(await fs.readFile(file, "utf8"));
  if (
    !raw ||
    typeof raw !== "object" ||
    !("version" in raw) ||
    raw.version !== 1 ||
    !("procedures" in raw) ||
    !Array.isArray(raw.procedures)
  )
    throw new Error("Invalid recovery catalog");
  const procedures = raw.procedures as RecoveryProcedure[];
  const ids = new Set<string>();
  const resourcePolicies = new Map<string, string>();
  for (const p of procedures) {
    for (const field of ["id", "title", "stand", "resource", "stateDir"] as const) string(p[field], field);
    if (!/^[A-Za-z0-9_.-]+$/.test(p.id) || ids.has(p.id)) throw new Error("Invalid or duplicate procedure ID");
    ids.add(p.id);
    const resourceKey = `${p.stand}:${p.resource}`;
    const policy = JSON.stringify([p.stateDir, p.cooldownSeconds, p.maxAttemptsPerDay]);
    if (resourcePolicies.has(resourceKey) && resourcePolicies.get(resourceKey) !== policy)
      throw new Error("Recovery resource must share ledger and budget");
    resourcePolicies.set(resourceKey, policy);
    if (
      !path.isAbsolute(p.stateDir) ||
      p.stateDir === "/" ||
      !Array.isArray(p.kinds) ||
      !p.kinds.length ||
      !p.kinds.every((k) => typeof k === "string")
    )
      throw new Error("Invalid recovery scope");
    if (typeof p.enabled !== "boolean" || typeof p.preapproved !== "boolean")
      throw new Error("Invalid recovery grant");
    if (
      p.allowedSignals !== undefined &&
      (!Array.isArray(p.allowedSignals) ||
        !p.allowedSignals.length ||
        p.allowedSignals.length > 64 ||
        !p.allowedSignals.every((signal) => typeof signal === "string" && /^[a-z][a-z0-9_]{0,95}$/.test(signal)))
    )
      throw new Error("Invalid recovery signal allowlist");
    integer(p.cooldownSeconds, 1, 86400, "cooldownSeconds");
    integer(p.maxAttemptsPerDay, 1, 10, "maxAttemptsPerDay");
    integer(p.actionTimeoutSeconds, 1, 120, "actionTimeoutSeconds");
    if (p.settleSeconds !== undefined) integer(p.settleSeconds, 0, 60, "settleSeconds");
    integer(p.postcheckSamples, 2, 5, "postcheckSamples");
    integer(p.postcheckIntervalSeconds, 1, 30, "postcheckIntervalSeconds");
    if (
      !p.action ||
      !/^[A-Za-z0-9_.-]+$/.test(p.action.runbook) ||
      !/^[a-f0-9]{64}$/.test(p.action.sha256) ||
      (p.action.args !== undefined &&
        (!Array.isArray(p.action.args) || !p.action.args.every((a) => typeof a === "string")))
    )
      throw new Error("Invalid reviewed recovery action");
    if (p.action.sudo !== undefined && typeof p.action.sudo !== "boolean")
      throw new Error("Invalid recovery sudo transport");
    if (p.action.args && (p.action.args.length > 16 || p.action.args.some((a) => a.length > 2048)))
      throw new Error("Recovery arguments exceed bounds");
    if (p.completion !== undefined) reviewedScript(p.completion);
    for (const group of [p.prechecks, p.postchecks]) {
      if (!Array.isArray(group) || !group.length || group.length > 12)
        throw new Error("Recovery requires bounded checks");
      const checkIds = new Set<string>();
      for (const check of group) {
        string(check.id, "check ID");
        if (checkIds.has(check.id)) throw new Error("Duplicate recovery check ID");
        checkIds.add(check.id);
        if (check.kind === "http") {
          string(check.url, "URL");
          if (!["http:", "https:"].includes(new URL(check.url).protocol)) throw new Error("Invalid recovery URL");
          integer(check.status, 100, 599, "HTTP status");
          if (
            check.dependencies &&
            (!Object.keys(check.dependencies).length ||
              !Object.values(check.dependencies).every((v) => v === "ready" || v === "not_ready"))
          )
            throw new Error("Invalid dependency readiness assertions");
        } else if (check.kind === "redis") {
          string(check.host, "Redis host");
          integer(check.port, 1, 65535, "Redis port");
          if (
            check.envFiles &&
            (!Array.isArray(check.envFiles) ||
              check.envFiles.length !== 2 ||
              !check.envFiles.every((f) => typeof f === "string" && path.isAbsolute(f)))
          )
            throw new Error("Invalid approved Redis env files");
        } else if (check.kind === "pm2") {
          for (const field of ["process", "user", "home", "pm2Home", "cwd"] as const) string(check[field], field);
          if (!/^[A-Za-z0-9_.-]+$/.test(check.process!) || !/^[A-Za-z0-9_-]+$/.test(check.user!))
            throw new Error("Invalid PM2 recovery identity");
          for (const field of ["home", "pm2Home", "cwd"] as const)
            if (!path.isAbsolute(check[field]!)) throw new Error("PM2 paths must be absolute");
        } else if (check.kind === "runbook") reviewedScript(check);
        else throw new Error("Unknown recovery probe");
      }
    }
  }
  return procedures;
}

/** Fail closed on the current trusted on-call permission, independent of model prompts. */
export async function assertRecoveryGuard(p: RecoveryProcedure, incidentId: string): Promise<void> {
  const url = process.env.DEVOPS_RECOVERY_GUARD_URL;
  const token = process.env.DEVOPS_RECOVERY_GUARD_TOKEN;
  if (!url && !token && process.env.DEVOPS_ONCALL !== "true") return;
  if (!url || !token) throw new Error("Recovery guard missing");
  const parsed = new URL(url);
  if (parsed.username || parsed.password || parsed.hash) throw new Error("Invalid recovery guard URL");
  if (
    parsed.protocol !== "https:" &&
    !(parsed.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname))
  )
    throw new Error("Invalid recovery guard transport");
  let allowed = false;
  let denial = "recovery_denied";
  try {
    const response = await fetch(url, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(3000),
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify({ procedureId: p.id, incidentId, stand: p.stand, resource: p.resource }),
    });
    const body: unknown = await response.json();
    allowed = response.ok && !!body && typeof body === "object" && "allowed" in body && body.allowed === true;
    if (
      body &&
      typeof body === "object" &&
      "reason" in body &&
      typeof body.reason === "string" &&
      [
        "project_busy_recovery_deferred",
        "deployment_quiet",
        "recovery_disabled",
        "procedure_authority_mismatch",
        "signal_authority_mismatch",
        "resource_target_mismatch",
      ].includes(body.reason)
    )
      denial = body.reason;
  } catch {
    throw new Error("Recovery guard unavailable");
  }
  if (!allowed) throw new Error(`Recovery denied by trusted on-call controls: ${denial}`);
}

/** Execute fixed probes and an immutable reviewed action using the existing stand transport. */
export async function recoveryRun(
  root: string,
  runbooksDir: string,
  args: Record<string, unknown>,
  mode: "inspect" | "execute",
  safeMode: boolean,
  withExecutor: (stand: string, fn: (executor: CommandExecutor) => Promise<ToolResult>) => Promise<ToolResult>,
): Promise<ToolResult> {
  const allowed = new Set(
    mode === "execute" ? ["procedureId", "incidentId", "reason", "confirm", "stand"] : ["procedureId", "stand"],
  );
  if (Object.keys(args).some((key) => !allowed.has(key)))
    throw new Error("Recovery accepts only fixed procedure identifiers");
  string(args.procedureId, "procedureId");
  const p = (await recoveryCatalog(root)).find((item) => item.id === args.procedureId);
  if (!p) throw new Error("Unknown recovery procedure");
  if (args.stand !== undefined && args.stand !== p.stand) throw new Error("Recovery stand mismatch");
  if (mode === "execute") {
    if (safeMode || args.confirm !== true)
      throw new Error("Recovery execute requires confirm=true and standard safety mode");
    if (!p.enabled || !p.preapproved) throw new Error("Recovery procedure is not enabled and preapproved");
    string(args.incidentId, "incidentId");
    string(args.reason, "reason");
  }
  const rootReal = await fs.realpath(root);
  const base = await fs.realpath(runbooksDir);
  const runbooksStat = await fs.lstat(runbooksDir);
  const relativeBase = path.relative(rootReal, base);
  if (
    !runbooksStat.isDirectory() ||
    runbooksStat.isSymbolicLink() ||
    !relativeBase ||
    relativeBase.startsWith("..") ||
    path.isAbsolute(relativeBase)
  )
    throw new Error("Unsafe recovery runbooks directory");
  const readScript = async (spec: { runbook: string; sha256: string }): Promise<string> => {
    const filename = path.join(base, spec.runbook);
    const stat = await fs.lstat(filename);
    if (
      !stat.isFile() ||
      stat.isSymbolicLink() ||
      stat.nlink !== 1 ||
      stat.size > 131072 ||
      (await fs.realpath(filename)) !== filename
    )
      throw new Error("Unsafe recovery runbook");
    const content = await fs.readFile(filename, "utf8");
    if (createHash("sha256").update(content).digest("hex") !== spec.sha256)
      throw new Error("Reviewed recovery runbook hash changed");
    assertNonCatastrophicShellCommand(content);
    return content;
  };
  const content = await readScript(p.action);
  const probeContents: Record<string, string> = {};
  for (const check of [...p.prechecks, ...p.postchecks, ...(p.completion ? [p.completion] : [])]) {
    if (check.runbook && check.sha256)
      probeContents[check.sha256] = await readScript({ runbook: check.runbook, sha256: check.sha256 });
  }
  const payload = { mode, procedure: p, incidentId: args.incidentId, actionContent: content, probeContents };
  return withExecutor(p.stand, async (executor) => {
    if (mode === "execute") await assertRecoveryGuard(p, String(args.incidentId));
    const prepare = await executor.exec("umask 077; mktemp -d /tmp/devops-mcp-runbook.XXXXXX");
    const remote = prepare.stdout.trim();
    if (!prepare.ok || !/^\/tmp\/devops-mcp-runbook\.[A-Za-z0-9]+$/.test(remote))
      throw new Error("Recovery staging failed");
    try {
      const runner = `${remote}/recovery.py`;
      const snapshot = `${remote}/snapshot.json`;
      await executor.putContent(RECOVERY_RUNNER, runner);
      await executor.putContent(JSON.stringify(payload), snapshot);
      const secured = await executor.exec(
        `chmod 700 ${quoteShellArg(remote)}; chmod 600 ${quoteShellArg(runner)} ${quoteShellArg(snapshot)}`,
      );
      if (!secured.ok) throw new Error("Recovery snapshot permissions failed");
      // Recheck immediately before the target-side lock/precheck/action sequence.
      if (mode === "execute") await assertRecoveryGuard(p, String(args.incidentId));
      const command = `python3 ${quoteShellArg(runner)} < ${quoteShellArg(snapshot)}`;
      const timeoutMs =
        1000 *
        ((p.settleSeconds ?? 0) +
          p.actionTimeoutSeconds +
          10 *
            (p.prechecks.length +
              p.postchecks.length * p.postcheckSamples +
              (p.completion ? p.postcheckSamples : 0)) +
          p.postcheckIntervalSeconds * p.postcheckSamples +
          15);
      const result =
        p.action.sudo === true
          ? await executor.execWithSudoFallback(command, { timeoutMs })
          : await executor.exec(command, { timeoutMs });
      if (result.timedOut)
        return {
          ok: false,
          changed: mode === "execute",
          summary: "Recovery outcome UNKNOWN; do not retry.",
          data: { status: "UNKNOWN" },
        };
      let receipt: { ok: boolean; changed: boolean; status: string };
      try {
        receipt = JSON.parse(result.stdout);
      } catch {
        return {
          ok: false,
          changed: mode === "execute",
          summary: "Recovery receipt unavailable; outcome UNKNOWN.",
          data: { status: "UNKNOWN" },
        };
      }
      return {
        ok: receipt.ok,
        changed: receipt.changed,
        summary: `Recovery ${p.id}: ${receipt.status}.`,
        data: { procedureId: p.id, stand: p.stand, resource: p.resource, ...receipt },
      };
    } finally {
      await executor.exec(`rm -rf -- ${quoteShellArg(remote)}`).catch(() => undefined);
    }
  });
}
