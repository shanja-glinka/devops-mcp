import fs from "node:fs/promises";
import path from "node:path";

type ActiveAssignment = {
  previousValue: string | undefined;
  appliedValue: string;
};

export type EnvFileLoadResult = {
  loaded: boolean;
  path: string;
  /** Restore the environment that was active immediately before this load. */
  rollback: () => boolean;
};

let activeAssignments = new Map<string, ActiveAssignment>();
let activeTransactionId = 0;
let nextTransactionId = 0;

export async function loadEnvFile(rootDir: string, fileName = ".env.devops-mcp"): Promise<EnvFileLoadResult> {
  const filePath = path.join(rootDir, fileName);
  let content: string | null;
  try {
    content = await fs.readFile(filePath, "utf8");
  } catch (error) {
    if (isNodeError(error) && error.code === "ENOENT") {
      content = null;
    } else {
      throw error;
    }
  }

  // Parse before changing process.env so malformed/unreadable workspace files
  // cannot partially switch a running server to another workspace.
  const assignments = new Map<string, string>();
  if (content !== null) {
    for (const rawLine of content.split("\n")) {
      const parsed = parseEnvAssignment(rawLine);
      if (!parsed) {
        continue;
      }
      const [key, value] = parsed;
      assignments.set(key, value);
    }
  }

  const previousAssignments = new Map(activeAssignments);
  const previousTransactionId = activeTransactionId;
  const affectedKeys = new Set([...activeAssignments.keys(), ...assignments.keys()]);
  const previousValues = snapshotEnvironment(affectedKeys);
  const nextAssignments = new Map<string, ActiveAssignment>();

  try {
    restoreActiveAssignments(activeAssignments);

    for (const [key, value] of assignments) {
      // Values inherited from the server process always win over workspace files.
      if (process.env[key] !== undefined) {
        continue;
      }
      process.env[key] = value;
      nextAssignments.set(key, { previousValue: undefined, appliedValue: value });
    }
  } catch (error) {
    restoreEnvironment(previousValues);
    throw error;
  }

  activeAssignments = nextAssignments;
  const transactionId = ++nextTransactionId;
  activeTransactionId = transactionId;
  let rolledBack = false;

  return {
    loaded: content !== null,
    path: filePath,
    rollback: () => {
      if (rolledBack || activeTransactionId !== transactionId) {
        return false;
      }
      restoreEnvironment(previousValues);
      activeAssignments = previousAssignments;
      activeTransactionId = previousTransactionId;
      rolledBack = true;
      return true;
    },
  };
}

function restoreActiveAssignments(assignments: ReadonlyMap<string, ActiveAssignment>): void {
  for (const [key, assignment] of assignments) {
    // Preserve an explicit runtime override made after the env file was loaded.
    if (process.env[key] !== assignment.appliedValue) {
      continue;
    }
    setEnvironmentValue(key, assignment.previousValue);
  }
}

function snapshotEnvironment(keys: Iterable<string>): Map<string, string | undefined> {
  return new Map([...keys].map((key) => [key, process.env[key]]));
}

function restoreEnvironment(snapshot: ReadonlyMap<string, string | undefined>): void {
  for (const [key, value] of snapshot) {
    setEnvironmentValue(key, value);
  }
}

function setEnvironmentValue(key: string, value: string | undefined): void {
  if (value === undefined) {
    delete process.env[key];
  } else {
    process.env[key] = value;
  }
}

function isNodeError(error: unknown): error is NodeJS.ErrnoException {
  return error instanceof Error && "code" in error;
}

function parseEnvAssignment(rawLine: string): [string, string] | null {
  let line = rawLine.trimStart().replace(/\r$/, "");
  if (!line || line.startsWith("#")) {
    return null;
  }

  if (line.startsWith("export ")) {
    line = line.slice("export ".length).trimStart();
  }

  const index = line.indexOf("=");
  if (index === -1) {
    return null;
  }

  const key = line.slice(0, index).trim();
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
    return null;
  }

  return [key, parseEnvValue(line.slice(index + 1))];
}

function parseEnvValue(rawValue: string): string {
  const value = rawValue.trimStart();
  if (value.startsWith('"')) {
    return parseQuotedEnvValue(value, '"', true);
  }
  if (value.startsWith("'")) {
    return parseQuotedEnvValue(value, "'", false);
  }

  return stripUnquotedComment(value).trim();
}

function parseQuotedEnvValue(value: string, quote: '"' | "'", expandEscapes: boolean): string {
  let result = "";
  let escaped = false;

  for (let index = 1; index < value.length; index += 1) {
    const char = value[index];

    if (expandEscapes && escaped) {
      result += decodeEnvEscape(char);
      escaped = false;
      continue;
    }

    if (expandEscapes && char === "\\") {
      escaped = true;
      continue;
    }

    if (char === quote) {
      return result;
    }

    result += char;
  }

  if (escaped) {
    result += "\\";
  }

  return result;
}

function decodeEnvEscape(char: string): string {
  switch (char) {
    case "n":
      return "\n";
    case "r":
      return "\r";
    case "t":
      return "\t";
    default:
      return char;
  }
}

function stripUnquotedComment(value: string): string {
  for (let index = 0; index < value.length; index += 1) {
    if (value[index] === "#" && (index === 0 || /\s/.test(value[index - 1]))) {
      return value.slice(0, index);
    }
  }

  return value;
}
