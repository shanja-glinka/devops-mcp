import fs from "node:fs/promises";
import path from "node:path";
import { randomUUID } from "node:crypto";

import type { ConnectionConfig, ConnectionInfo } from "./types.js";
import { parseAuthRef } from "./auth.js";
import { normalizeSshHostFingerprint } from "./ssh-host-key.js";
import {
  ensureDir,
  extractBlock,
  normalizeLineEndings,
  parseDatabaseKeyValueLines,
  parseKeyValueLines,
  upsertBlock,
} from "./utils.js";

const DEFAULT_TEMPLATE = `# AGENTS — Stand / DevOps Notes

Keep team notes outside managed markers. MCP edits only the marked blocks.
Keep credentials outside Git. Reference environment variables or the SSH agent.

## Connection (managed by MCP)
<!-- mcp:begin connection -->
EXECUTION=ssh
SSH_HOST=
SSH_PORT=22
SSH_USER=
AUTH=env:DEVOPS_SSH_PASSWORD
<!-- mcp:end connection -->

## Operator notes
- Repository locations
- Host conventions
- Protected resources

## DevOps Bootstrap (managed by MCP)
<!-- mcp:begin devops-bootstrap -->
status=pending
version=1
required_tool=devops.install
<!-- mcp:end devops-bootstrap -->

## DevOps Guide (managed by MCP)
<!-- mcp:begin devops-guide -->
status=pending
message=Run devops.install before using operational tools.
<!-- mcp:end devops-guide -->

## Inventory (managed by MCP)
<!-- mcp:begin inventory -->
_last_refresh_: never
- os: unknown
- nginx: unknown
- pm2: unknown
- docker: unknown
- databases: unknown
<!-- mcp:end inventory -->

## Routing (managed by MCP)
<!-- mcp:begin routing -->
_empty_
<!-- mcp:end routing -->

## Runbooks (project scripts)
Directory ./runbooks
`;

const LOCAL_TEMPLATE = `# AGENTS.local — Local overrides (keep out of Git)

This file holds machine-specific settings.
Add \`AGENTS.local.md\` to \`.gitignore\`.
Private bootstrap and guide blocks take precedence here.

## Connection (managed by MCP)
<!-- mcp:begin connection -->
EXECUTION=ssh
SSH_HOST=
SSH_PORT=22
SSH_USER=
AUTH=env:DEVOPS_SSH_PASSWORD
<!-- mcp:end connection -->

## DevOps Bootstrap (private, managed by MCP)
<!-- mcp:begin devops-bootstrap -->
status=pending
version=1
required_tool=devops.install
<!-- mcp:end devops-bootstrap -->

## DevOps Guide (private, managed by MCP)
<!-- mcp:begin devops-guide -->
status=pending
message=Run devops.install before using operational tools.
<!-- mcp:end devops-guide -->
`;

const LOCAL_PREFERRED_BLOCKS = new Set(["connection", "devops-bootstrap", "devops-guide"]);
const SHARED_ONLY_BLOCKS = new Set(["inventory", "routing"]);
const STAND_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const REQUIRED_PROFILE_KEYS = ["SSH_HOST", "SSH_PORT", "SSH_USER", "AUTH"] as const;
const CONNECTION_KEY_PATTERN =
  /^(?:SSH_ACTIVE|(?:EXECUTION|SSH_HOST|SSH_PORT|SSH_USER|SSH_FINGERPRINT|AUTH)(?:__([A-Za-z0-9][A-Za-z0-9_-]{0,63}))?)$/;

function isMissingFileError(error: unknown): boolean {
  return error instanceof Error && (error as NodeJS.ErrnoException).code === "ENOENT";
}

export interface ConnectionProfileInput {
  name?: string;
  execution: "ssh" | "local";
  host: string;
  port: number;
  user: string;
  auth: string;
  hostFingerprint?: string;
}

export function validateStandId(value: string, fieldName = "stand"): string {
  const normalized = value.trim();
  if (!STAND_ID_PATTERN.test(normalized)) {
    throw new Error(`Field "${fieldName}" must match ${STAND_ID_PATTERN.source}.`);
  }
  return normalized;
}

function validateManagedScalar(value: string, fieldName: string): string {
  if (/[\r\n\0]/.test(value) || /<!--\s*mcp:/i.test(value)) {
    throw new Error(`Field "${fieldName}" must be a single line without control characters or MCP markers.`);
  }
  return value;
}

function parseConnectionKeyValues(content: string): Record<string, string> {
  const result: Record<string, string> = {};
  const seen = new Set<string>();

  for (const rawLine of normalizeLineEndings(content).split("\n")) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    const index = line.indexOf("=");
    if (index === -1) {
      throw new Error(
        `Invalid line in managed connection block: ${JSON.stringify(line)}; expected KEY=VALUE or a comment.`,
      );
    }
    const key = line.slice(0, index).trim();
    const match = key.match(CONNECTION_KEY_PATTERN);
    if (!match) {
      throw new Error(`Unsupported key "${key}" in managed connection block.`);
    }
    if (seen.has(key)) {
      throw new Error(`Duplicate key "${key}" in managed connection block.`);
    }
    if (match[1]) {
      validateStandId(match[1], `connection key ${key}`);
    }
    seen.add(key);
    result[key] = line.slice(index + 1).trim();
  }

  return result;
}

function updateKeyValueBody(
  body: string,
  updates: ReadonlyMap<string, string>,
  removals: ReadonlySet<string> = new Set(),
): string {
  const pending = new Map(updates);
  const seen = new Set<string>();
  const nextLines: string[] = [];

  for (const rawLine of normalizeLineEndings(body).split("\n")) {
    const line = rawLine.trim();
    const index = line.indexOf("=");
    if (!line || line.startsWith("#")) {
      nextLines.push(rawLine);
      continue;
    }
    if (index === -1) {
      throw new Error(
        `Invalid line in managed connection block: ${JSON.stringify(line)}; expected KEY=VALUE or a comment.`,
      );
    }

    const key = line.slice(0, index).trim();
    if (!CONNECTION_KEY_PATTERN.test(key)) {
      throw new Error(`Unsupported key "${key}" in managed connection block.`);
    }
    if (seen.has(key)) {
      throw new Error(`Duplicate key "${key}" in managed connection block.`);
    }
    seen.add(key);

    if (removals.has(key)) {
      pending.delete(key);
      continue;
    }
    if (pending.has(key)) {
      nextLines.push(`${key}=${pending.get(key)}`);
      pending.delete(key);
      continue;
    }
    nextLines.push(rawLine);
  }

  while (nextLines.length > 0 && nextLines[nextLines.length - 1]?.trim() === "") {
    nextLines.pop();
  }
  for (const [key, value] of pending) {
    nextLines.push(`${key}=${value}`);
  }
  return nextLines.join("\n");
}

export class AgentsFileManager {
  private readonly localFilePath: string;
  private readonly mutationLockPath: string;
  private mutationQueue: Promise<void> = Promise.resolve();

  constructor(
    private readonly filePath: string,
    localFilePath?: string,
  ) {
    this.localFilePath = localFilePath
      ? path.resolve(localFilePath)
      : path.resolve(path.dirname(this.filePath), "AGENTS.local.md");
    this.mutationLockPath = path.join(path.dirname(path.resolve(this.filePath)), ".devops-mcp", "agents-file.lock");
  }

  public path(): string {
    return this.filePath;
  }

  public localPath(): string {
    return this.localFilePath;
  }

  public async ensureExists(): Promise<void> {
    try {
      await fs.access(this.filePath);
    } catch (error) {
      if (!isMissingFileError(error)) {
        throw error;
      }
      await this.writeFileAtomic(this.filePath, DEFAULT_TEMPLATE, 0o644);
    }
  }

  public async read(): Promise<string> {
    return (await this.readOptional(this.filePath)) ?? DEFAULT_TEMPLATE;
  }

  private async readOptional(filePath: string): Promise<string | null> {
    try {
      return await fs.readFile(filePath, "utf8");
    } catch (error) {
      if (isMissingFileError(error)) {
        return null;
      }
      throw error;
    }
  }

  private async readLocal(): Promise<string | null> {
    return this.readOptional(this.localFilePath);
  }

  private async ensureLocalExists(): Promise<void> {
    try {
      await fs.access(this.localFilePath);
    } catch (error) {
      if (!isMissingFileError(error)) {
        throw error;
      }
      await this.writeFileAtomic(this.localFilePath, LOCAL_TEMPLATE, 0o600, true);
    }
  }

  private async writeLocal(content: string): Promise<void> {
    await this.writeFileAtomic(this.localFilePath, content, 0o600, true);
  }

  public async write(content: string): Promise<void> {
    await this.writeFileAtomic(this.filePath, content, 0o644);
  }

  private async writeFileAtomic(
    filePath: string,
    content: string,
    defaultMode: number,
    enforceMode = false,
  ): Promise<boolean> {
    await ensureDir(path.dirname(filePath));
    const current = await this.readOptional(filePath);
    let stat: Awaited<ReturnType<typeof fs.stat>> | null;
    try {
      stat = await fs.stat(filePath);
    } catch (error) {
      if (!isMissingFileError(error)) {
        throw error;
      }
      stat = null;
    }
    if (stat && current === content) {
      if (enforceMode && stat && (stat.mode & 0o777) !== defaultMode) {
        await fs.chmod(filePath, defaultMode);
        return true;
      }
      return false;
    }

    const mode = enforceMode ? defaultMode : stat ? stat.mode & 0o777 : defaultMode;
    const tempPath = path.join(
      path.dirname(filePath),
      `.${path.basename(filePath)}.${process.pid}.${randomUUID()}.tmp`,
    );
    try {
      await fs.writeFile(tempPath, content, { encoding: "utf8", flag: "wx", mode });
      if (stat && process.platform !== "win32") {
        await fs.chown(tempPath, stat.uid, stat.gid);
      }
      await fs.chmod(tempPath, mode);
      await fs.rename(tempPath, filePath);
      return true;
    } catch (error) {
      await fs.rm(tempPath, { force: true }).catch(() => undefined);
      throw error;
    }
  }

  private async withMutation<T>(operation: () => Promise<T>): Promise<T> {
    const next = this.mutationQueue.then(
      () => this.withCrossProcessLock(operation),
      () => this.withCrossProcessLock(operation),
    );
    this.mutationQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  private async withCrossProcessLock<T>(operation: () => Promise<T>): Promise<T> {
    const ownerToken = `${process.pid}:${randomUUID()}`;
    const ownerPath = path.join(this.mutationLockPath, "owner");
    const deadline = Date.now() + 10_000;
    await ensureDir(path.dirname(this.mutationLockPath));

    while (true) {
      let acquired = false;
      try {
        await fs.mkdir(this.mutationLockPath);
        acquired = true;
      } catch (error) {
        const code =
          typeof error === "object" && error !== null && "code" in error
            ? String((error as { code?: unknown }).code ?? "")
            : "";
        if (code !== "EEXIST") {
          throw error;
        }

        let stat: Awaited<ReturnType<typeof fs.stat>> | null;
        try {
          stat = await fs.stat(this.mutationLockPath);
        } catch (statError) {
          if (!isMissingFileError(statError)) {
            throw statError;
          }
          stat = null;
        }
        if (stat && Date.now() - stat.mtimeMs > 30_000) {
          const stalePath = `${this.mutationLockPath}.stale.${randomUUID()}`;
          try {
            await fs.rename(this.mutationLockPath, stalePath);
            await fs.rm(stalePath, { recursive: true, force: true });
            continue;
          } catch {
            // Another process acquired or recovered the lock first.
          }
        }

        if (Date.now() >= deadline) {
          throw new Error(`Timed out waiting for managed AGENTS file lock: ${this.mutationLockPath}`);
        }
        await new Promise((resolve) => setTimeout(resolve, 20 + Math.floor(Math.random() * 30)));
      }

      if (acquired) {
        try {
          await fs.writeFile(ownerPath, `${ownerToken}\n`, { encoding: "utf8", mode: 0o600 });
          break;
        } catch (error) {
          await fs.rm(this.mutationLockPath, { recursive: true, force: true }).catch(() => undefined);
          throw error;
        }
      }
    }

    try {
      return await operation();
    } finally {
      const currentOwner = await fs.readFile(ownerPath, "utf8").catch(() => "");
      if (currentOwner.trim() === ownerToken) {
        await fs.rm(this.mutationLockPath, { recursive: true, force: true });
      }
    }
  }

  public async readBlock(blockName: string): Promise<string | null> {
    const content = await this.read();
    return extractBlock(content, blockName);
  }

  public async readBlockWithLocalOverride(blockName: string): Promise<{
    block: string | null;
    filePath: string | null;
    source: "local" | "main" | null;
  }> {
    if (LOCAL_PREFERRED_BLOCKS.has(blockName)) {
      const localContent = await this.readLocal();
      if (localContent !== null) {
        const localBlock = this.extractBlockForSource(localContent, blockName, "local");
        if (localBlock !== null) {
          return { block: localBlock, filePath: this.localFilePath, source: "local" };
        }
      }
    }

    const mainBlock = await this.readBlock(blockName);
    if (mainBlock !== null) {
      return { block: mainBlock, filePath: this.filePath, source: "main" };
    }

    return { block: null, filePath: null, source: null };
  }

  private async mutateManagedBlock(
    blockName: string,
    transform: (currentBody: string | null) => string,
  ): Promise<{ filePath: string; changed: boolean }> {
    return this.withMutation(async () => {
      const target = await this.resolveBlockWriteTarget(blockName);
      const currentBody = this.extractBlockForSource(target.content, blockName, target.source);
      const nextBody = transform(currentBody);
      const updated = this.upsertBlockForSource(target.content, blockName, nextBody, target.source);
      if (updated === target.content) {
        if (target.filePath === this.localFilePath) {
          let stat: Awaited<ReturnType<typeof fs.stat>> | null;
          try {
            stat = await fs.stat(this.localFilePath);
          } catch (error) {
            if (!isMissingFileError(error)) {
              throw error;
            }
            stat = null;
          }
          if (stat && (stat.mode & 0o777) !== 0o600) {
            await fs.chmod(this.localFilePath, 0o600);
            return { filePath: target.filePath, changed: true };
          }
        }
        return { filePath: target.filePath, changed: false };
      }
      await this.writeTarget(target.filePath, updated);
      return { filePath: target.filePath, changed: true };
    });
  }

  public async updateBlock(blockName: string, blockBody: string): Promise<void> {
    await this.mutateManagedBlock(blockName, () => blockBody);
  }

  public async updateBlockPreferLocal(
    blockName: string,
    blockBody: string,
  ): Promise<{ filePath: string; changed: boolean }> {
    return this.mutateManagedBlock(blockName, () => blockBody);
  }

  public async readBootstrapState(): Promise<{
    status: string;
    version: string | null;
    requiredTool: string;
    installed: boolean;
    filePath: string | null;
    source: "local" | "main" | null;
  }> {
    const resolved = await this.readBlockWithLocalOverride("devops-bootstrap");
    const block = resolved.block ?? "";
    const map = parseKeyValueLines(block);
    const status = (map.status ?? "pending").trim().toLowerCase() || "pending";
    const version = map.version?.trim() || null;
    const requiredTool = map.required_tool?.trim() || "devops.install";
    return {
      status,
      version,
      requiredTool,
      installed: status === "installed",
      filePath: resolved.filePath,
      source: resolved.source,
    };
  }

  public async upsertInventorySection(sectionName: string, sectionBody: string): Promise<void> {
    const normalizedName = sectionName.trim();
    if (!normalizedName) {
      await this.updateBlock("inventory", sectionBody);
      return;
    }

    await this.upsertInventorySections(
      new Map([[validateStandId(normalizedName, "inventory section"), sectionBody]]),
    );
  }

  public async readInventorySection(sectionName: string): Promise<string | null> {
    const stand = validateStandId(sectionName, "inventory section");
    const block = await this.readBlock("inventory");
    if (block === null) {
      return null;
    }
    const parsed = this.parseInventorySections(normalizeLineEndings(block).trim());
    if (!parsed.hasSections) {
      return stand === "default" ? block : null;
    }
    return parsed.sections.get(stand) ?? null;
  }

  public async upsertInventorySections(
    sections: ReadonlyMap<string, string>,
  ): Promise<{ filePath: string; changed: boolean }> {
    const validated = new Map<string, string>();
    for (const [name, body] of sections) {
      validated.set(validateStandId(name, "inventory section"), body);
    }
    return this.mutateManagedBlock("inventory", (currentBody) => {
      let next = currentBody ?? "";
      for (const [name, body] of validated) {
        next = this.renderInventorySections(next, name, body);
      }
      return next;
    });
  }

  public async updateConnectionBlock(blockBody: string): Promise<{ filePath: string; changed: boolean }> {
    const updates = new Map(Object.entries(parseConnectionKeyValues(blockBody)));
    return this.mutateManagedBlock("connection", (currentBody) => updateKeyValueBody(currentBody ?? "", updates));
  }

  public async upsertConnectionProfile(
    profile: ConnectionProfileInput,
  ): Promise<{ filePath: string; changed: boolean }> {
    const name = profile.name ? validateStandId(profile.name, "name") : "";
    if (name === "default") {
      throw new Error('Stand name "default" is reserved for the unnamed profile; omit "name" to update it.');
    }
    const execution = profile.execution;
    if (execution !== "ssh" && execution !== "local") {
      throw new Error('Field "execution" must be one of: ssh, local.');
    }
    if (!Number.isInteger(profile.port) || profile.port < 1 || profile.port > 65535) {
      throw new Error('Field "port" must be an integer between 1 and 65535.');
    }
    const host = validateManagedScalar(profile.host.trim(), "host");
    const user = validateManagedScalar(profile.user.trim(), "user");
    const auth = validateManagedScalar(profile.auth.trim(), "auth");
    if (!host || !user || !auth) {
      throw new Error('Managed connection profile fields "host", "user", and "auth" must be non-empty.');
    }
    const parsedAuth = parseAuthRef(auth);
    if (parsedAuth.kind === "password") {
      throw new Error(
        'Managed connection profiles must reference secrets with "env:", "key:", or "agent"; raw password values are never written.',
      );
    }

    const suffix = name ? `__${name}` : "";
    const updates = new Map<string, string>([
      [`EXECUTION${suffix}`, execution],
      [`SSH_HOST${suffix}`, host],
      [`SSH_PORT${suffix}`, String(profile.port)],
      [`SSH_USER${suffix}`, user],
      [`AUTH${suffix}`, auth],
    ]);
    if (profile.hostFingerprint?.trim()) {
      updates.set(`SSH_FINGERPRINT${suffix}`, normalizeSshHostFingerprint(profile.hostFingerprint));
    }
    if (name) {
      updates.set("SSH_ACTIVE", name);
    } else {
      updates.set("SSH_ACTIVE", "default");
    }

    return this.mutateManagedBlock("connection", (currentBody) => updateKeyValueBody(currentBody ?? "", updates));
  }

  public async parseConnection(standOverride?: string): Promise<ConnectionInfo> {
    return (await this.parseConnectionConfig(standOverride)).connection;
  }

  public async parseConnectionConfig(standOverride?: string): Promise<ConnectionConfig> {
    const mainBlock = await this.readBlock("connection");
    const localContent = await this.readLocal();
    const localBlock = localContent ? this.extractBlockForSource(localContent, "connection", "local") : null;

    if (!mainBlock && !localBlock) {
      throw new Error("Connection block not found in AGENTS.md or AGENTS.local.md");
    }

    const mainMap = mainBlock ? parseConnectionKeyValues(mainBlock) : {};
    const localMap = localBlock ? parseConnectionKeyValues(localBlock) : {};
    const map = { ...mainMap, ...localMap };
    const stands = this.collectStandNames(map);
    this.assertCompleteNamedProfiles(map, stands);
    const hasDefault = this.hasCompleteDefaultProfile(map);
    this.assertUnambiguousDefault(stands, hasDefault);
    const availableStands = new Set(stands);
    if (hasDefault) {
      availableStands.add("default");
    }

    const requestedStand = standOverride?.trim() ? validateStandId(standOverride, "stand") : "";
    let active = requestedStand || map.SSH_ACTIVE?.trim() || "";
    if (active) {
      active = validateStandId(active, "SSH_ACTIVE");
    }
    if (requestedStand && !availableStands.has(requestedStand)) {
      throw new Error(`Unknown stand "${requestedStand}" in AGENTS connection block.`);
    }
    if (active && !availableStands.has(active)) {
      throw new Error(`SSH_ACTIVE references unknown or incomplete stand "${active}" in AGENTS connection block.`);
    }
    if (!active) {
      if (!hasDefault && stands.size === 1) {
        active = Array.from(stands)[0] ?? "";
      }
    }

    const profileName = active === "default" && hasDefault ? "" : active;
    const executionRaw = this.pickProfileValue(map, "EXECUTION", profileName).trim().toLowerCase();
    if (executionRaw && executionRaw !== "ssh" && executionRaw !== "local") {
      throw new Error(`Invalid EXECUTION value "${executionRaw}" in managed connection block.`);
    }
    const mode = executionRaw === "local" ? "local" : "ssh";
    const rawHost = this.pickProfileValue(map, "SSH_HOST", profileName).trim();
    const rawUser = this.pickProfileValue(map, "SSH_USER", profileName).trim();
    const host = rawHost || (mode === "local" ? "localhost" : "");
    const user = rawUser || (mode === "local" ? process.env.USER || "local" : "");
    const portRaw = this.pickProfileValue(map, "SSH_PORT", profileName);
    const port = this.parseConfiguredPort(portRaw);
    const authRaw =
      this.pickProfileValue(map, "AUTH", profileName) || (mode === "local" ? "agent" : "env:DEVOPS_SSH_PASSWORD");
    const fingerprintRaw = this.pickProfileValue(map, "SSH_FINGERPRINT", profileName).trim();

    if (mode === "ssh" && !host) {
      throw new Error(`SSH_HOST is empty for ${active ? `stand "${active}"` : "the default profile"}.`);
    }

    if (mode === "ssh" && !user) {
      throw new Error(`SSH_USER is empty for ${active ? `stand "${active}"` : "the default profile"}.`);
    }

    const auth = parseAuthRef(authRaw);
    const hostFingerprint = fingerprintRaw ? normalizeSshHostFingerprint(fingerprintRaw) : undefined;
    return { mode, connection: { host, user, port }, auth, ...(hostFingerprint ? { hostFingerprint } : {}) };
  }

  public async readGlobalKeyValues(): Promise<Record<string, string>> {
    const main = await this.read();
    const local = await this.readLocal();
    const mainMap = parseDatabaseKeyValueLines(main);
    const localMap = local ? parseDatabaseKeyValueLines(local) : {};
    for (const [key, value] of Object.entries(mainMap)) {
      if (key.endsWith("_AUTH") && value.trim().toLowerCase().startsWith("password:")) {
        throw new Error(
          `${key}=password:... is not allowed in shared AGENTS.md; move raw credentials to gitignored AGENTS.local.md or use env:/key:/agent auth.`,
        );
      }
    }
    return { ...mainMap, ...localMap };
  }

  public async listStands(): Promise<string[]> {
    const config = await this.readConnectionKeyValues();
    const names = this.collectStandNames(config.map);
    if (this.hasCompleteDefaultProfile(config.map)) {
      names.add("default");
    }
    const active = config.active;
    const sorted = Array.from(names).sort((a, b) => a.localeCompare(b));
    if (active && !names.has(active)) {
      sorted.unshift(active);
    }
    return sorted;
  }

  public async getActiveStand(): Promise<string | null> {
    const config = await this.readConnectionKeyValues();
    return config.active || null;
  }

  public async setActiveStand(stand: string): Promise<void> {
    const normalized = validateStandId(stand);
    const known = await this.listStands();
    if (!known.includes(normalized)) {
      throw new Error(`Unknown stand "${normalized}". Known stands: ${known.join(", ") || "none"}.`);
    }
    await this.mutateManagedBlock("connection", (currentBody) => {
      if (currentBody === null) {
        throw new Error("Connection block not found in AGENTS.md or AGENTS.local.md.");
      }
      return updateKeyValueBody(currentBody, new Map([["SSH_ACTIVE", normalized]]));
    });
  }

  private async resolveBlockWriteTarget(
    blockName: string,
  ): Promise<{ filePath: string; content: string; source: "local" | "main" }> {
    const mainContent = await this.read();
    const localContent = await this.readLocal();

    // Shared operational state must stay in AGENTS.md even if a stale copy of
    // that block exists in AGENTS.local.md.
    if (SHARED_ONLY_BLOCKS.has(blockName)) {
      return { filePath: this.filePath, content: mainContent, source: "main" };
    }

    // Private connection/bootstrap/guide state always targets an existing local
    // override file, even when the particular block has not been created there yet.
    if (LOCAL_PREFERRED_BLOCKS.has(blockName) && localContent !== null) {
      return { filePath: this.localFilePath, content: localContent, source: "local" };
    }

    return { filePath: this.filePath, content: mainContent, source: "main" };
  }

  private async writeTarget(filePath: string, content: string): Promise<void> {
    if (filePath === this.localFilePath) {
      await this.writeLocal(content);
      return;
    }

    await this.write(content);
  }

  private extractBlockForSource(content: string, blockName: string, source: "local" | "main"): string | null {
    return extractBlock(content, blockName, this.blockOptionsForSource(blockName, source));
  }

  private upsertBlockForSource(
    content: string,
    blockName: string,
    blockBody: string,
    source: "local" | "main",
  ): string {
    return upsertBlock(content, blockName, blockBody, this.blockOptionsForSource(blockName, source));
  }

  private blockOptionsForSource(blockName: string, source: "local" | "main"): { includeFencedBlocks?: boolean } {
    return source === "local" && LOCAL_PREFERRED_BLOCKS.has(blockName) ? { includeFencedBlocks: true } : {};
  }

  private pickProfileValue(map: Record<string, string>, baseKey: string, stand: string | undefined): string {
    if (stand) {
      return map[`${baseKey}__${stand}`] ?? "";
    }
    return map[baseKey] ?? "";
  }

  public async upsertRoutingEntry(entry: string, standName = "default"): Promise<void> {
    const stand = validateStandId(standName, "stand");
    const normalizedEntry = validateManagedScalar(entry.trim(), "routing entry");
    const domain = normalizedEntry.split("->")[0]?.trim() ?? "";
    if (!domain) {
      throw new Error("Routing entry must begin with a domain followed by ->.");
    }
    const scopedEntry = `[stand:${stand}] ${normalizedEntry}`;

    await this.mutateManagedBlock("routing", (currentBody) => {
      const lines = this.routingLines(currentBody);
      const next = lines.filter((line) => {
        const key = this.routingKey(line);
        return key.stand !== stand || key.domain !== domain;
      });
      next.push(scopedEntry);
      next.sort((a, b) => a.localeCompare(b));
      return next.length > 0 ? next.join("\n") : "_empty_";
    });
  }

  public async removeRoutingEntry(domain: string, standName = "default"): Promise<void> {
    const stand = validateStandId(standName, "stand");
    const normalizedDomain = validateManagedScalar(domain.trim(), "domain");
    await this.mutateManagedBlock("routing", (currentBody) => {
      const next = this.routingLines(currentBody).filter((line) => {
        const key = this.routingKey(line);
        return key.stand !== stand || key.domain !== normalizedDomain;
      });
      return next.length > 0 ? next.join("\n") : "_empty_";
    });
  }

  private routingLines(block: string | null): string[] {
    return (block ?? "_empty_")
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line && line !== "_empty_");
  }

  private routingKey(line: string): { stand: string; domain: string } {
    const scoped = line.match(/^\[stand:([A-Za-z0-9][A-Za-z0-9_-]{0,63})\]\s+(.+)$/);
    const stand = scoped ? scoped[1] : "default";
    const entry = scoped ? scoped[2] : line;
    return { stand, domain: entry.split("->")[0]?.trim() ?? "" };
  }

  private collectStandNames(map: Record<string, string>): Set<string> {
    const names = new Set<string>();
    for (const key of Object.keys(map)) {
      const match = key.match(CONNECTION_KEY_PATTERN);
      if (match?.[1]) {
        names.add(match[1]);
      }
    }
    return names;
  }

  private assertCompleteNamedProfiles(map: Record<string, string>, names: ReadonlySet<string>): void {
    for (const name of names) {
      // Profiles created before 0.2.0 did not persist EXECUTION__name. Missing
      // execution is the only safe legacy default: target/auth fields never
      // fall back to the unnamed profile.
      const execution = map[`EXECUTION__${name}`]?.trim().toLowerCase() || "ssh";
      if (execution !== "ssh" && execution !== "local") {
        throw new Error(`Stand "${name}" has invalid EXECUTION value ${JSON.stringify(execution)}.`);
      }
      const missing =
        execution === "ssh" ? REQUIRED_PROFILE_KEYS.filter((key) => !map[`${key}__${name}`]?.trim()) : [];
      if (missing.length > 0) {
        throw new Error(
          `Stand "${name}" is incomplete in the managed connection block; missing or empty: ${missing.join(", ")}.`,
        );
      }
      this.parseConfiguredPort(map[`SSH_PORT__${name}`] ?? "");
      const fingerprint = map[`SSH_FINGERPRINT__${name}`]?.trim();
      if (fingerprint) {
        normalizeSshHostFingerprint(fingerprint);
      }
      const auth = parseAuthRef(map[`AUTH__${name}`]?.trim() || (execution === "local" ? "agent" : ""));
      if (auth.kind === "password") {
        throw new Error(`Stand "${name}" contains a raw password; use env:, key:, or agent auth references.`);
      }
    }
  }

  private hasCompleteDefaultProfile(map: Record<string, string>): boolean {
    const hasDefaultFields = ["EXECUTION", "SSH_HOST", "SSH_PORT", "SSH_USER", "AUTH"].some((key) =>
      Object.prototype.hasOwnProperty.call(map, key),
    );
    if (!hasDefaultFields) {
      return false;
    }
    const execution = map.EXECUTION?.trim().toLowerCase() || "ssh";
    if (execution !== "ssh" && execution !== "local") {
      throw new Error(`Default profile has invalid EXECUTION value ${JSON.stringify(execution)}.`);
    }
    if (execution === "ssh" && (!map.SSH_HOST?.trim() || !map.SSH_USER?.trim())) {
      return false;
    }
    const authRaw = map.AUTH?.trim() || (execution === "local" ? "agent" : "");
    if (!authRaw) {
      throw new Error("Default connection profile has an empty AUTH; use env:, key:, or agent.");
    }
    this.parseConfiguredPort(map.SSH_PORT ?? "");
    if (map.SSH_FINGERPRINT?.trim()) {
      normalizeSshHostFingerprint(map.SSH_FINGERPRINT);
    }
    const auth = parseAuthRef(authRaw);
    if (auth.kind === "password") {
      throw new Error("Default connection profile contains a raw password; use env:, key:, or agent.");
    }
    return true;
  }

  private assertUnambiguousDefault(names: ReadonlySet<string>, _hasDefault: boolean): void {
    if (names.has("default")) {
      throw new Error('Named stand "default" is reserved for the unnamed default profile.');
    }
  }

  private async readConnectionKeyValues(): Promise<{ map: Record<string, string>; active: string }> {
    const mainBlock = await this.readBlock("connection");
    const localContent = await this.readLocal();
    const localBlock = localContent ? this.extractBlockForSource(localContent, "connection", "local") : null;

    const mainMap = mainBlock ? parseConnectionKeyValues(mainBlock) : {};
    const localMap = localBlock ? parseConnectionKeyValues(localBlock) : {};
    const map = { ...mainMap, ...localMap };
    const stands = this.collectStandNames(map);
    this.assertCompleteNamedProfiles(map, stands);
    const hasDefault = this.hasCompleteDefaultProfile(map);
    this.assertUnambiguousDefault(stands, hasDefault);
    const availableStands = new Set(stands);
    if (hasDefault) {
      availableStands.add("default");
    }

    let active = map.SSH_ACTIVE?.trim() || "";
    if (active) {
      active = validateStandId(active, "SSH_ACTIVE");
    }
    if (active && !availableStands.has(active)) {
      throw new Error(`SSH_ACTIVE references unknown or incomplete stand "${active}" in AGENTS connection block.`);
    }

    return { map, active };
  }

  private parseConfiguredPort(raw: string): number {
    const value = raw.trim();
    if (!value) {
      return 22;
    }
    if (!/^\d+$/.test(value)) {
      throw new Error(`Invalid SSH_PORT value "${value}" in managed connection block.`);
    }
    const port = Number(value);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`SSH_PORT must be an integer between 1 and 65535; received "${value}".`);
    }
    return port;
  }

  private renderInventorySections(currentBlock: string, sectionName: string, sectionBody: string): string {
    const normalizedBody = normalizeLineEndings(sectionBody).trim();
    const trimmedBlock = normalizeLineEndings(currentBlock).trim();
    const parsed = this.parseInventorySections(trimmedBlock);

    if (!parsed.hasSections) {
      return `## ${sectionName}\n${normalizedBody}`;
    }

    parsed.sections.set(sectionName, normalizedBody);
    if (!parsed.order.includes(sectionName)) {
      parsed.order.push(sectionName);
    }

    return parsed.order
      .map((name) => `## ${name}\n${parsed.sections.get(name) ?? ""}`.trimEnd())
      .join("\n\n")
      .trim();
  }

  private parseInventorySections(block: string): {
    hasSections: boolean;
    order: string[];
    sections: Map<string, string>;
  } {
    if (!block) {
      return { hasSections: false, order: [], sections: new Map() };
    }

    const lines = block.split("\n");
    const headerIndexes: Array<{ index: number; name: string }> = [];

    for (let index = 0; index < lines.length; index += 1) {
      const match = lines[index]?.match(/^##\s+(.+?)\s*$/);
      if (match) {
        headerIndexes.push({ index, name: match[1].trim() });
      }
    }

    if (headerIndexes.length === 0) {
      return { hasSections: false, order: [], sections: new Map() };
    }

    const order: string[] = [];
    const sections = new Map<string, string>();

    for (let idx = 0; idx < headerIndexes.length; idx += 1) {
      const current = headerIndexes[idx];
      const next = headerIndexes[idx + 1];
      const bodyLines = lines.slice(current.index + 1, next?.index ?? lines.length);
      const body = bodyLines.join("\n").replace(/^\n+|\n+$/g, "");
      order.push(current.name);
      sections.set(current.name, body);
    }

    return { hasSections: true, order, sections };
  }
}
