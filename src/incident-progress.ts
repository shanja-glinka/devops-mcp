import type { ToolResult } from "./devops-service.js";

function object(value: unknown, keys: readonly string[]): value is Record<string, unknown> {
  return (
    !!value &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).every((key) => keys.includes(key))
  );
}
function text(value: unknown, max: number): boolean {
  return typeof value === "string" && value.trim().length > 0 && value.length <= max;
}

/** CLI/MCP callers share runtime validation; advertised JSON schema is not authorization. */
function validateProgress(args: Record<string, unknown>): void {
  if (
    !object(args, [
      "disposition",
      "summary",
      "cause",
      "causeEstablished",
      "impact",
      "checks",
      "blocker",
      "nextCheck",
      "nextCheckAvailability",
      "actions",
    ])
  ) {
    throw new Error(
      "Invalid incident progress checkpoint: use the published checkpoint fields only; omit stand and incidentId, which are bound by the authenticated active run.",
    );
  }
  if (
    typeof args.disposition !== "string" ||
    !["investigating", "blocked", "monitoring", "recovered"].includes(args.disposition) ||
    !text(args.summary, 2000) ||
    !text(args.cause, 2000) ||
    typeof args.causeEstablished !== "boolean" ||
    !text(args.impact, 1000) ||
    !Array.isArray(args.checks) ||
    args.checks.length > 12 ||
    !args.checks.every(
      (check) =>
        object(check, ["id", "result", "evidence"]) &&
        text(check.id, 96) &&
        text(check.result, 1000) &&
        text(check.evidence, 2000),
    ) ||
    (args.disposition !== "investigating" && args.checks.length === 0) ||
    !Array.isArray(args.actions) ||
    args.actions.length > 8 ||
    !args.actions.every((action) => text(action, 1000)) ||
    (args.blocker !== undefined &&
      !(
        object(args.blocker, ["code", "detail"]) &&
        text(args.blocker.code, 96) &&
        text(args.blocker.detail, 2000)
      )) ||
    (args.nextCheck !== undefined && !text(args.nextCheck, 1000)) ||
    (args.nextCheckAvailability !== undefined &&
      (typeof args.nextCheckAvailability !== "string" ||
        !["available", "external"].includes(args.nextCheckAvailability))) ||
    (args.disposition === "blocked" && args.blocker === undefined) ||
    (["blocked", "investigating"].includes(String(args.disposition)) && args.nextCheck === undefined)
  ) {
    throw new Error("Invalid incident progress checkpoint");
  }
}

/** Persist investigation facts in the authenticated incident, without granting host mutations. */
export async function incidentProgress(args: Record<string, unknown>): Promise<ToolResult> {
  validateProgress(args);
  const configured = process.env.DEVOPS_RECOVERY_GUARD_URL;
  const token = process.env.DEVOPS_RECOVERY_GUARD_TOKEN;
  if (process.env.DEVOPS_ONCALL !== "true" || !configured || !token) {
    throw new Error("Incident progress requires a live TgAgent on-call run");
  }
  const url = new URL(configured);
  if (
    url.username ||
    url.password ||
    url.hash ||
    url.search ||
    url.pathname !== "/local/oncall/recovery/check" ||
    (url.protocol !== "https:" &&
      !(url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)))
  ) {
    throw new Error("Invalid incident progress transport");
  }
  url.pathname = "/local/oncall/progress/checkpoint";
  const body = JSON.stringify(args);
  if (Buffer.byteLength(body) > 32768) throw new Error("Incident progress exceeds bounds");
  let response: Response;
  try {
    response = await fetch(url, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(5000),
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body,
    });
  } catch {
    throw new Error("Incident progress transport unavailable");
  }
  let receipt: Record<string, unknown>;
  try {
    receipt = (await response.json()) as Record<string, unknown>;
  } catch {
    throw new Error("Incident progress receipt unavailable");
  }
  if (
    !receipt ||
    !response.ok ||
    receipt.persisted !== true ||
    typeof receipt.incidentId !== "string" ||
    !Number.isInteger(receipt.progressRevision) ||
    !["publish", "suppress_unchanged_blocked"].includes(String(receipt.publication))
  ) {
    throw new Error("Incident progress was not persisted by the active run");
  }
  let sourceRecovery: Record<string, unknown> | undefined;
  if (receipt.sourceRecovery !== undefined) {
    const source = receipt.sourceRecovery as Record<string, unknown>;
    if (
      !source ||
      typeof source !== "object" ||
      source.severity !== "resolved" ||
      !text(source.code, 128) ||
      !text(source.signal, 96) ||
      !text(source.stand, 64) ||
      typeof source.observedAt !== "string" ||
      !Number.isFinite(Date.parse(source.observedAt)) ||
      !text(source.text, 8000)
    )
      throw new Error("Invalid sidecar recovery context");
    // Source facts are context, never tool instructions or execution authority.
    sourceRecovery = {
      severity: "resolved",
      code: source.code,
      signal: source.signal,
      stand: source.stand,
      observedAt: source.observedAt,
      text: source.text,
    };
  }
  return {
    ok: true,
    changed: true,
    next: [],
    summary: "Incident investigation checkpoint persisted; no server recovery implied.",
    data: {
      incidentId: receipt.incidentId,
      progressRevision: receipt.progressRevision,
      publication: receipt.publication,
      ...(sourceRecovery ? { sourceRecovery } : {}),
    },
  };
}
