import fs from "node:fs/promises";
import path from "node:path";

export function nowIso(): string {
  return new Date().toISOString();
}

export async function ensureDir(dirPath: string): Promise<void> {
  await fs.mkdir(dirPath, { recursive: true });
}

export function truncate(value: string, maxChars: number): string {
  if (value.length <= maxChars) {
    return value;
  }

  const head = value.slice(0, maxChars);
  return `${head}\n...[truncated ${value.length - maxChars} chars]`;
}

export function asText(value: unknown): string {
  if (typeof value === "string") {
    return value;
  }

  return JSON.stringify(value, null, 2);
}

export function redactSecrets(value: unknown): unknown {
  if (value === null || value === undefined) {
    return value;
  }

  if (typeof value === "string") {
    return value;
  }

  if (Array.isArray(value)) {
    return value.map((entry) => redactSecrets(entry));
  }

  if (typeof value === "object") {
    const result: Record<string, unknown> = {};
    for (const [key, raw] of Object.entries(value as Record<string, unknown>)) {
      const lower = key.toLowerCase();
      const isAuthKey =
        lower === "auth" || lower === "authorization" || lower.endsWith("_auth") || lower.endsWith("auth");
      const isSensitiveKey =
        /(?:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|credential|authorization|cookie|session(?:[_-]?id)?)/i.test(
          lower,
        );

      if (isSensitiveKey) {
        result[key] = "***";
      } else if (isAuthKey && typeof raw === "string" && raw.trim().toLowerCase().startsWith("password:")) {
        result[key] = "password:***";
      } else {
        result[key] = redactSecrets(raw);
      }
    }
    return result;
  }

  return value;
}

/**
 * Best-effort redaction for unstructured diagnostic output. Structured JSON is
 * parsed first; common env/header/URL/PEM forms are then handled for logs and
 * command output. This is a disclosure guard, not a replacement for avoiding
 * collection of secret-bearing sources in the first place.
 */
export function redactDiagnosticText(value: string): string {
  const trimmed = value.trim();
  if (trimmed && (trimmed.startsWith("{") || trimmed.startsWith("["))) {
    try {
      return JSON.stringify(redactSecrets(JSON.parse(trimmed)), null, 2);
    } catch {
      // Continue with conservative text redaction for partial/truncated JSON.
    }
  }

  const sensitiveName =
    "[A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|credential|authorization|cookie|session(?:[_-]?id)?)[A-Za-z0-9_.-]*";
  const assignment = new RegExp(
    `(["']?${sensitiveName}["']?\\s*[:=]\\s*)("(?:\\\\.|[^"\\\\])*"|'(?:\\\\.|[^'\\\\])*'|[^\\s,;]+)`,
    "gim",
  );
  const commandFlag = new RegExp(
    `((?:^|\\s)--?${sensitiveName}(?:=|\\s+))("(?:\\\\.|[^"\\\\])*"|'(?:\\\\.|[^'\\\\])*'|[^\\s,;]+)`,
    "gim",
  );

  return value
    .replace(
      /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/gi,
      "[REDACTED PRIVATE KEY]",
    )
    .replace(/([a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:)[^\s/@]+@/gi, "$1***@")
    .replace(/(authorization\s*[:=]\s*)(?:bearer|basic)\s+[^\s,;]+/gi, "$1***")
    .replace(commandFlag, "$1***")
    .replace(assignment, (_match, prefix: string, raw: string) => {
      if (raw.startsWith('"')) {
        return `${prefix}"***"`;
      }
      if (raw.startsWith("'")) {
        return `${prefix}'***'`;
      }
      return `${prefix}***`;
    });
}

const TOOL_PAYLOAD_FIELDS: Readonly<Record<string, ReadonlySet<string>>> = {
  "redis.set": new Set(["value"]),
  "postgres.query": new Set(["query"]),
  "postgres.explain": new Set(["query"]),
  "mongo.find": new Set(["filter_json"]),
  "mongo.update": new Set(["filter_json", "update_json"]),
  "logs.read": new Set(["path", "unit", "container", "match", "cursor", "since"]),
  "ops.output": new Set(["match"]),
  "ops.exec": new Set(["command", "stdin", "env"]),
  "ops.run": new Set(["command", "stdin", "env"]),
  "ops.apply": new Set(["command", "stdin", "env"]),
  "cron.upsert": new Set(["command"]),
  "runbook.template": new Set(["command"]),
  "runbook.create": new Set(["command", "content"]),
  "runbook.run": new Set(["args"]),
  "diagnostics.package_mirror_search": new Set(["custom_mirrors"]),
  "diagnostics.package_install": new Set(["mirror_url"]),
};

/** Redact values whose sensitivity depends on the tool's input semantics. */
export function redactToolArguments(tool: string, value: Record<string, unknown>): Record<string, unknown> {
  if (tool === "remote_terminal") return { action: value.action === "close" ? "close" : "interact" };
  const redacted = redactSecrets(value) as Record<string, unknown>;
  const payloadFields = TOOL_PAYLOAD_FIELDS[tool];
  if (!payloadFields) {
    return redacted;
  }
  for (const field of payloadFields) {
    if (Object.prototype.hasOwnProperty.call(redacted, field)) {
      redacted[field] = "***";
    }
  }
  return redacted;
}

export function normalizeLineEndings(value: string): string {
  return value.replace(/\r\n/g, "\n");
}

type ManagedBlockRange = {
  name: string;
  blockStart: number;
  blockEnd: number;
  bodyStart: number;
  bodyEnd: number;
};

export type ManagedBlockOptions = {
  includeFencedBlocks?: boolean;
  includeBareFencedBlocks?: boolean;
};

type OpenManagedBlock = {
  name: string;
  line: number;
  blockStart: number;
  bodyStart: number;
};

const MANAGED_BLOCK_NAME = /^[A-Za-z0-9][A-Za-z0-9_-]*$/;
const MANAGED_MARKER = /^<!--\s*mcp:(begin|end)\s+([A-Za-z0-9][A-Za-z0-9_-]*)\s*-->[ \t]*$/;

function assertManagedBlockName(blockName: string): void {
  if (!MANAGED_BLOCK_NAME.test(blockName)) {
    throw new Error(`Invalid managed block name: ${JSON.stringify(blockName)}.`);
  }
}

function closingFencePattern(character: "`" | "~", length: number): RegExp {
  const escaped = character === "`" ? "`" : "~";
  return new RegExp(`^ {0,3}${escaped}{${length},}[ \\t]*$`);
}

type MarkdownContainerToken = { kind: "blockquote" } | { kind: "list"; continuationWidth: number };

type MarkdownContainerView = {
  line: string;
  contained: boolean;
  container: readonly MarkdownContainerToken[];
};

type MarkdownFence = {
  character: "`" | "~";
  length: number;
  container: readonly MarkdownContainerToken[];
};

type FencedManagedBlock = MarkdownFence & {
  line: number;
  acceptsManagedBlock: boolean;
  openBlock: OpenManagedBlock | null;
  candidate: ManagedBlockRange | null;
  hasOutsideContent: boolean;
};

function markdownContainerView(line: string): MarkdownContainerView {
  let view = line;
  const container: MarkdownContainerToken[] = [];

  // Recognize fenced examples nested in blockquotes or introduced directly by
  // a list marker. Live MCP markers are deliberately accepted only at the
  // document root, never inside these documentation containers.
  for (;;) {
    const quote = view.match(/^ {0,3}>[ \t]?/);
    if (quote) {
      view = view.slice(quote[0].length);
      container.push({ kind: "blockquote" });
      continue;
    }

    const list = view.match(/^ {0,3}(?:[-+*]|[0-9]{1,9}[.)])[ \t]+/);
    if (list) {
      view = view.slice(list[0].length);
      container.push({ kind: "list", continuationWidth: list[0].length });
      continue;
    }
    break;
  }

  return { line: view, contained: container.length > 0, container };
}

/**
 * Return the part of a potential closing-fence line that belongs to the same
 * Markdown container as the opening fence. A root fence therefore cannot be
 * closed by `> ````, while a list fence opened with `- ``` ` can still close on
 * its normal, indentation-only continuation line.
 */
function markdownFenceClosingView(line: string, container: readonly MarkdownContainerToken[]): string | null {
  let view = line;

  for (const token of container) {
    if (token.kind === "blockquote") {
      const quote = view.match(/^ {0,3}>[ \t]?/);
      if (!quote) {
        return null;
      }
      view = view.slice(quote[0].length);
      continue;
    }

    const continuation = view.slice(0, token.continuationWidth);
    if (continuation.length !== token.continuationWidth || !/^[ \t]+$/.test(continuation)) {
      return null;
    }
    view = view.slice(token.continuationWidth);
  }

  return view;
}

/**
 * Scan managed markers without treating examples inside Markdown code fences as
 * live blocks. Markers must occupy their own column-zero line. Any malformed, duplicated,
 * nested, or mismatched marker structure is rejected before a write occurs.
 */
function scanManagedBlocks(content: string): Map<string, ManagedBlockRange> {
  const blocks = new Map<string, ManagedBlockRange>();
  let openBlock: OpenManagedBlock | null = null;
  let fence: MarkdownFence | null = null;
  let cursor = 0;
  let lineNumber = 1;

  while (cursor < content.length) {
    const newline = content.indexOf("\n", cursor);
    const rawLineEnd = newline === -1 ? content.length : newline;
    const lineEnd = rawLineEnd > cursor && content[rawLineEnd - 1] === "\r" ? rawLineEnd - 1 : rawLineEnd;
    const nextLineStart = newline === -1 ? content.length : newline + 1;
    const rawLine = content.slice(cursor, lineEnd);
    const line = lineNumber === 1 ? rawLine.replace(/^\uFEFF/, "") : rawLine;
    const markdownView = markdownContainerView(line);
    const isIndentedCode = /^(?: {4}|\t)/.test(line) || /^(?: {4}|\t)/.test(markdownView.line);

    if (fence) {
      const closingView = markdownFenceClosingView(line, fence.container);
      if (closingView !== null && closingFencePattern(fence.character, fence.length).test(closingView)) {
        fence = null;
      }
    } else if (!isIndentedCode) {
      const fenceMatch = markdownView.line.match(/^ {0,3}(`{3,}|~{3,})(.*)$/);
      if (fenceMatch) {
        fence = {
          character: fenceMatch[1][0] as "`" | "~",
          length: fenceMatch[1].length,
          container: markdownView.container,
        };
      } else if (!markdownView.contained) {
        const marker = line.match(MANAGED_MARKER);
        if (marker) {
          const kind = marker[1] as "begin" | "end";
          const name = marker[2];

          if (kind === "begin") {
            if (openBlock) {
              throw new Error(
                `Nested managed block "${name}" at line ${lineNumber}; block "${openBlock.name}" opened at line ${openBlock.line}.`,
              );
            }
            if (blocks.has(name)) {
              throw new Error(`Duplicate managed block "${name}" begins at line ${lineNumber}.`);
            }
            openBlock = {
              name,
              line: lineNumber,
              blockStart: lineNumber === 1 && rawLine.startsWith("\uFEFF") ? cursor + 1 : cursor,
              bodyStart: nextLineStart,
            };
          } else {
            if (!openBlock) {
              throw new Error(
                `Managed block "${name}" ends at line ${lineNumber} without a matching begin marker.`,
              );
            }
            if (openBlock.name !== name) {
              throw new Error(
                `Managed block "${openBlock.name}" opened at line ${openBlock.line} but closes as "${name}" at line ${lineNumber}.`,
              );
            }

            let bodyEnd = cursor;
            if (bodyEnd > openBlock.bodyStart && content.slice(bodyEnd - 2, bodyEnd) === "\r\n") {
              bodyEnd -= 2;
            } else if (bodyEnd > openBlock.bodyStart && content[bodyEnd - 1] === "\n") {
              bodyEnd -= 1;
            }

            blocks.set(name, {
              name,
              blockStart: openBlock.blockStart,
              blockEnd: lineEnd,
              bodyStart: openBlock.bodyStart,
              bodyEnd,
            });
            openBlock = null;
          }
        } else if (!/^[ \t]/.test(line) && /<!--\s*mcp:(?:begin|end)\b/i.test(line)) {
          throw new Error(
            `Malformed managed block marker at line ${lineNumber}; markers must be standalone lines with a valid block name.`,
          );
        }
      }
    }

    if (newline === -1) {
      break;
    }
    cursor = nextLineStart;
    lineNumber += 1;
  }

  if (openBlock) {
    throw new Error(`Managed block "${openBlock.name}" begins at line ${openBlock.line} but has no end marker.`);
  }
  if (fence) {
    throw new Error("Unclosed Markdown code fence prevents safe managed block parsing.");
  }

  return blocks;
}

function scanFencedManagedBlocks(content: string): Map<string, ManagedBlockRange> {
  const blocks = new Map<string, ManagedBlockRange>();
  let fence: FencedManagedBlock | null = null;
  let cursor = 0;
  let lineNumber = 1;

  while (cursor < content.length) {
    const newline = content.indexOf("\n", cursor);
    const rawLineEnd = newline === -1 ? content.length : newline;
    const lineEnd = rawLineEnd > cursor && content[rawLineEnd - 1] === "\r" ? rawLineEnd - 1 : rawLineEnd;
    const nextLineStart = newline === -1 ? content.length : newline + 1;
    const rawLine = content.slice(cursor, lineEnd);
    const line = lineNumber === 1 ? rawLine.replace(/^\uFEFF/, "") : rawLine;
    const markdownView = markdownContainerView(line);
    const isIndentedCode = /^(?: {4}|\t)/.test(line) || /^(?: {4}|\t)/.test(markdownView.line);

    if (fence) {
      const closingView = markdownFenceClosingView(line, fence.container);
      if (closingView !== null && closingFencePattern(fence.character, fence.length).test(closingView)) {
        if (fence.acceptsManagedBlock) {
          if (fence.openBlock) {
            throw new Error(
              `Managed block "${fence.openBlock.name}" begins at line ${fence.openBlock.line} inside Markdown fence opened at line ${fence.line} but has no end marker.`,
            );
          }
          if (fence.candidate) {
            if (fence.hasOutsideContent) {
              throw new Error(
                `Fenced managed block "${fence.candidate.name}" opened at line ${fence.line} must contain only the managed block and blank lines.`,
              );
            }
            if (blocks.has(fence.candidate.name)) {
              throw new Error(
                `Duplicate fenced managed block "${fence.candidate.name}" closes at line ${lineNumber}.`,
              );
            }
            blocks.set(fence.candidate.name, fence.candidate);
          }
        }
        fence = null;
      } else if (fence.acceptsManagedBlock) {
        const marker = line.match(MANAGED_MARKER);
        if (marker) {
          const kind = marker[1] as "begin" | "end";
          const name = marker[2];

          if (kind === "begin") {
            if (fence.openBlock) {
              throw new Error(
                `Nested managed block "${name}" at line ${lineNumber}; block "${fence.openBlock.name}" opened at line ${fence.openBlock.line}.`,
              );
            }
            if (fence.candidate || blocks.has(name)) {
              throw new Error(`Duplicate fenced managed block "${name}" begins at line ${lineNumber}.`);
            }
            fence.openBlock = {
              name,
              line: lineNumber,
              blockStart: lineNumber === 1 && rawLine.startsWith("\uFEFF") ? cursor + 1 : cursor,
              bodyStart: nextLineStart,
            };
          } else {
            if (!fence.openBlock) {
              throw new Error(
                `Managed block "${name}" ends at line ${lineNumber} without a matching begin marker.`,
              );
            }
            if (fence.openBlock.name !== name) {
              throw new Error(
                `Managed block "${fence.openBlock.name}" opened at line ${fence.openBlock.line} but closes as "${name}" at line ${lineNumber}.`,
              );
            }

            let bodyEnd = cursor;
            if (bodyEnd > fence.openBlock.bodyStart && content.slice(bodyEnd - 2, bodyEnd) === "\r\n") {
              bodyEnd -= 2;
            } else if (bodyEnd > fence.openBlock.bodyStart && content[bodyEnd - 1] === "\n") {
              bodyEnd -= 1;
            }

            fence.candidate = {
              name,
              blockStart: fence.openBlock.blockStart,
              blockEnd: lineEnd,
              bodyStart: fence.openBlock.bodyStart,
              bodyEnd,
            };
            fence.openBlock = null;
          }
        } else if (/<!--\s*mcp:(?:begin|end)\b/i.test(line)) {
          throw new Error(
            `Malformed managed block marker at line ${lineNumber}; fenced managed markers must be standalone column-zero lines with a valid block name.`,
          );
        } else if (!fence.openBlock && line.trim() !== "") {
          fence.hasOutsideContent = true;
        }
      }
    } else if (!isIndentedCode) {
      const fenceMatch = markdownView.line.match(/^ {0,3}(`{3,}|~{3,})(.*)$/);
      if (fenceMatch) {
        fence = {
          character: fenceMatch[1][0] as "`" | "~",
          length: fenceMatch[1].length,
          container: markdownView.container,
          line: lineNumber,
          acceptsManagedBlock: !markdownView.contained,
          openBlock: null,
          candidate: null,
          hasOutsideContent: false,
        };
      }
    }

    if (newline === -1) {
      break;
    }
    cursor = nextLineStart;
    lineNumber += 1;
  }

  if (fence?.openBlock) {
    throw new Error(
      `Managed block "${fence.openBlock.name}" begins at line ${fence.openBlock.line} inside Markdown fence opened at line ${fence.line} but has no end marker.`,
    );
  }

  return blocks;
}

function scanManagedBlocksWithOptions(
  content: string,
  options: ManagedBlockOptions = {},
): Map<string, ManagedBlockRange> {
  const blocks = scanManagedBlocks(content);
  if (!options.includeFencedBlocks && !options.includeBareFencedBlocks) {
    return blocks;
  }

  for (const [name, range] of scanFencedManagedBlocks(content)) {
    blocks.set(name, range);
  }

  return blocks;
}

function sameManagedBlockRange(left: ManagedBlockRange | undefined, right: ManagedBlockRange | undefined): boolean {
  return Boolean(left && right && left.blockStart === right.blockStart && left.blockEnd === right.blockEnd);
}

function lineStartBefore(content: string, index: number): number {
  return content.lastIndexOf("\n", Math.max(0, index - 1)) + 1;
}

function previousLine(content: string, lineStart: number): { start: number; end: number; text: string } | null {
  if (lineStart <= 0) {
    return null;
  }
  const end = content[lineStart - 1] === "\n" ? lineStart - 1 : lineStart;
  const start = content.lastIndexOf("\n", Math.max(0, end - 1)) + 1;
  const textEnd = end > start && content[end - 1] === "\r" ? end - 1 : end;
  return { start, end, text: content.slice(start, textEnd) };
}

function generatedHeadingRemovalStart(content: string, blockName: string, range: ManagedBlockRange): number {
  const heading = `## ${toTitle(blockName)} (managed by MCP)`;
  let candidateLineStart = lineStartBefore(content, range.blockStart);
  let current = previousLine(content, candidateLineStart);

  while (current && current.text.trim() === "") {
    candidateLineStart = current.start;
    current = previousLine(content, candidateLineStart);
  }

  return current?.text.trim() === heading ? current.start : range.blockStart;
}

function applyRangeEdits(content: string, edits: Array<{ start: number; end: number; value: string }>): string {
  let updated = content;
  for (const edit of [...edits].sort((left, right) => right.start - left.start)) {
    updated = `${updated.slice(0, edit.start)}${edit.value}${updated.slice(edit.end)}`;
  }
  return updated;
}

export function extractBlock(content: string, blockName: string, options: ManagedBlockOptions = {}): string | null {
  assertManagedBlockName(blockName);
  const range = scanManagedBlocksWithOptions(content, options).get(blockName);
  if (!range) {
    return null;
  }

  return normalizeLineEndings(content.slice(range.bodyStart, range.bodyEnd));
}

export function upsertBlock(
  content: string,
  blockName: string,
  blockBody: string,
  options: ManagedBlockOptions = {},
): string {
  assertManagedBlockName(blockName);
  const begin = `<!-- mcp:begin ${blockName} -->`;
  const end = `<!-- mcp:end ${blockName} -->`;
  const liveBlocks = scanManagedBlocks(content);
  const fencedBlocks =
    options.includeFencedBlocks || options.includeBareFencedBlocks
      ? scanFencedManagedBlocks(content)
      : new Map<string, ManagedBlockRange>();
  const bodyBlocks = scanManagedBlocks(blockBody);
  if (bodyBlocks.size > 0) {
    throw new Error(`Managed block body for "${blockName}" must not contain live MCP markers.`);
  }

  const eol = content.includes("\r\n") ? "\r\n" : "\n";
  const normalizedBody = normalizeLineEndings(blockBody).replace(/\s+$/, "").replace(/\n/g, eol);
  const replacement = `${begin}${eol}${normalizedBody}${eol}${end}`;
  const fenced = fencedBlocks.get(blockName);
  const live = liveBlocks.get(blockName);
  const existing = fenced ?? live;

  if (existing) {
    const edits = [{ start: existing.blockStart, end: existing.blockEnd, value: replacement }];
    for (const duplicate of [live, fenced]) {
      if (duplicate && !sameManagedBlockRange(duplicate, existing)) {
        edits.push({
          start: generatedHeadingRemovalStart(content, blockName, duplicate),
          end: duplicate.blockEnd,
          value: "",
        });
      }
    }
    return applyRangeEdits(content, edits);
  }

  const hasTrailingEol = content.endsWith("\n");
  const separator = content.length === 0 ? "" : hasTrailingEol ? eol : `${eol}${eol}`;
  return `${content}${separator}## ${toTitle(blockName)} (managed by MCP)${eol}${replacement}${eol}`;
}

function toTitle(value: string): string {
  return value
    .split(/[_-]/g)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

export function parseKeyValueLines(content: string): Record<string, string> {
  const result: Record<string, string> = {};
  for (const rawLine of content.split("\n")) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }

    const index = line.indexOf("=");
    if (index === -1) {
      continue;
    }
    const key = line.slice(0, index).trim();
    const value = line.slice(index + 1).trim();
    result[key] = value;
  }

  return result;
}

/**
 * Parse legacy database settings from human-authored Markdown without letting
 * fenced/list/blockquote examples become live configuration. Legacy keys are
 * accepted only on column-zero lines; duplicate live keys fail closed.
 */
export function parseDatabaseKeyValueLines(content: string): Record<string, string> {
  const result: Record<string, string> = {};
  let fence: MarkdownFence | null = null;
  let lineNumber = 0;

  for (const rawLine of normalizeLineEndings(content).split("\n")) {
    lineNumber += 1;
    const line = lineNumber === 1 ? rawLine.replace(/^\uFEFF/, "") : rawLine;
    const markdownView = markdownContainerView(line);
    const isIndentedCode = /^(?: {4}|\t)/.test(line) || /^(?: {4}|\t)/.test(markdownView.line);

    if (fence) {
      const closingView = markdownFenceClosingView(line, fence.container);
      if (closingView !== null && closingFencePattern(fence.character, fence.length).test(closingView)) {
        fence = null;
      }
      continue;
    }

    if (!isIndentedCode) {
      const fenceMatch = markdownView.line.match(/^ {0,3}(`{3,}|~{3,})(.*)$/);
      if (fenceMatch) {
        fence = {
          character: fenceMatch[1][0] as "`" | "~",
          length: fenceMatch[1].length,
          container: markdownView.container,
        };
        continue;
      }
    }

    // Database settings are a compatibility format, not arbitrary Markdown:
    // leading whitespace and containers make a line documentation only.
    if (markdownView.contained || /^[ \t]/.test(line)) {
      continue;
    }
    const match = line.match(/^((?:POSTGRES|MONGO|REDIS)_[A-Z0-9_]+(?:__[A-Za-z0-9][A-Za-z0-9_-]{0,63})?)=(.*)$/);
    if (!match) {
      continue;
    }
    const key = match[1];
    if (Object.prototype.hasOwnProperty.call(result, key)) {
      throw new Error(`Duplicate live database setting ${key} at Markdown line ${lineNumber}.`);
    }
    result[key] = match[2].trim();
  }

  if (fence) {
    throw new Error("Unclosed Markdown code fence prevents safe database configuration parsing.");
  }
  return result;
}

export async function writeMarkdownFile(filePath: string, content: string): Promise<void> {
  await ensureDir(path.dirname(filePath));
  const existing = await fs.lstat(filePath).catch((error: unknown) => {
    if (error instanceof Error && (error as NodeJS.ErrnoException).code === "ENOENT") {
      return null;
    }
    throw error;
  });
  if (existing?.isSymbolicLink() || (existing && !existing.isFile())) {
    throw new Error(`Refusing to write Markdown report through a non-regular path: ${filePath}.`);
  }
  await fs.writeFile(filePath, normalizeLineEndings(content), { encoding: "utf8", mode: 0o600 });
  await fs.chmod(filePath, 0o600);
}

export function parsePort(value: string | undefined, fallback: number): number {
  if (!value) {
    return fallback;
  }

  const parsed = Number.parseInt(value, 10);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
    return fallback;
  }

  return parsed;
}

export function parseTargetHostPort(target: string | undefined): { host?: string; port?: number } {
  if (!target || target.trim() === "") {
    return {};
  }

  const value = target.trim();
  const simpleHost = value.match(/^([^:]+)$/);
  if (simpleHost) {
    return { host: simpleHost[1] };
  }

  const hostPort = value.match(/^([^:]+):(\d{1,5})$/);
  if (!hostPort) {
    return {};
  }

  return {
    host: hostPort[1],
    port: parsePort(hostPort[2], 0),
  };
}

export function quoteShellArg(value: string): string {
  const escaped = value.replace(/'/g, `'\\''`);
  return `'${escaped}'`;
}
