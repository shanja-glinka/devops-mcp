import type { ToolResult } from "./devops-service.js";
import { redactDiagnosticText } from "./utils.js";
export function failureDetails(result: ToolResult): Record<string, unknown> | undefined {
  if (result.ok) return undefined;
  const data = result.data && typeof result.data === "object" ? (result.data as Record<string, unknown>) : {};
  const message = redactDiagnosticText(result.summary);
  const stderr = typeof data.stderr === "string" ? redactDiagnosticText(data.stderr) : undefined;
  const timedOut = data.timed_out === true || data.status === "timed_out";
  const code =
    typeof data.error_code === "string"
      ? data.error_code
      : timedOut
        ? "COMMAND_TIMEOUT"
        : /authenticat|password.*failed/i.test(message + stderr)
          ? "AUTHENTICATION_FAILED"
          : /Unknown stand|profile.*(?:not found|configured)|SSH_HOST|bootstrap|connection block/i.test(message)
            ? "CONFIGURATION_ERROR"
            : /(?:Field|argument|offset|length|direction|operation_id|stdin|env|cwd|user|timeout_ms|wait_ms).*(?:must|required)|Invalid/i.test(
                  message,
                )
              ? "INVALID_ARGUMENT"
              : typeof data.code === "number"
                ? "COMMAND_FAILED"
                : "TOOL_FAILED";
  return {
    code,
    message,
    stderr,
    exit_code: data.code ?? null,
    timed_out: timedOut,
    phase: data.status === "unknown" ? "transport_or_execution" : "execution",
    effects: data.effects ?? "unknown",
  };
}
export function toolResponse(tool: string, result: ToolResult, safeMode: boolean, requestId?: string) {
  const payload = {
    tool,
    ok: result.ok,
    changed: result.changed,
    summary: result.summary,
    warnings: result.warnings ?? [],
    next: result.next ?? [],
    data: result.data ?? null,
    safe_mode: safeMode,
    safety_mode: safeMode ? "read-only" : "standard",
    ...(requestId ? { request_id: requestId } : {}),
    ...(!result.ok ? { error: failureDetails(result) } : {}),
  };
  // Some clients discard structuredContent on isError=true. Both representations
  // must therefore contain the same complete diagnostic payload.
  return {
    isError: !result.ok,
    content: [{ type: "text" as const, text: JSON.stringify(payload) }],
    structuredContent: payload,
  };
}
