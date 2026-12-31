export type AlertLevel = "info" | "warn" | "crit";

export interface ConnectionInfo {
  host: string;
  user: string;
  port: number;
}

export type ExecutionMode = "ssh" | "local";

export type AuthRef =
  | { kind: "env"; name: string }
  | { kind: "password"; value: string }
  | { kind: "key"; path: string; passphraseEnv?: string }
  | { kind: "agent" };

export interface ConnectionConfig {
  mode: ExecutionMode;
  connection: ConnectionInfo;
  auth: AuthRef;
  /** Optional pinned OpenSSH SHA256 host-key fingerprint. */
  hostFingerprint?: string;
}

export interface RemoteCommandResult {
  ok: boolean;
  command: string;
  stdout: string;
  stderr: string;
  code: number | null;
  durationMs: number;
  timedOut: boolean;
  stdoutOmitted?: number;
  stderrOmitted?: number;
}

export interface CommandExecutor {
  exec(command: string, options?: ExecOptions): Promise<RemoteCommandResult>;
  execWithSudoFallback(command: string, options?: ExecOptions): Promise<RemoteCommandResult>;
  putContent(content: string, remotePath: string): Promise<void>;
  putFile(localPath: string, remotePath: string): Promise<void>;
  getFile(remotePath: string, localPath: string): Promise<void>;
  dispose(): Promise<void>;
}

export interface ExecOptions {
  timeoutMs?: number;
  stdin?: string;
  maxOutputChars?: number;
  outputView?: "head" | "head_tail";
}

export interface ToolExecutionContext {
  safeMode: boolean;
}

export interface ToolLogRecord {
  timestamp: string;
  tool: string;
  params: Record<string, unknown>;
  ok: boolean;
  changed: boolean;
  durationMs: number;
  error?: string;
  requestId?: string;
  sessionId?: string;
  workspace?: string;
  stand?: string | null;
  serverVersion?: string;
  phase?: string;
  summary?: string;
  errorCode?: string;
  exitCode?: number | null;
  timedOut?: boolean;
  operationId?: string;
}

export interface ParsedRunbookMetadata {
  readOnly: boolean;
  needsConfirm: boolean;
}

export interface ToolNextStep {
  tool: string;
  reason: string;
}
