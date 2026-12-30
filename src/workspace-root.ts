import fs from "node:fs/promises";
import path from "node:path";

async function pathExists(filePath: string): Promise<boolean> {
  try {
    await fs.access(filePath);
    return true;
  } catch {
    return false;
  }
}

export type WorkspaceRootDiscovery = {
  root: string;
  reason: "devops-mcp-config" | "agents-md" | "git" | "fallback";
};

/**
 * Discover the repo/workspace root by walking up from `startDir`.
 * This makes devops-mcp usable from any nested directory inside a repo
 * without requiring an explicit workspace.select(...) call.
 */
export async function discoverWorkspaceRoot(startDir: string): Promise<WorkspaceRootDiscovery> {
  let current = path.resolve(startDir);

  while (true) {
    if (await pathExists(path.join(current, ".devops-mcp", "config.toml"))) {
      return { root: current, reason: "devops-mcp-config" };
    }
    if (await pathExists(path.join(current, "AGENTS.md"))) {
      return { root: current, reason: "agents-md" };
    }
    if (await pathExists(path.join(current, "AGENTS.local.md"))) {
      return { root: current, reason: "agents-md" };
    }
    if (await pathExists(path.join(current, ".git"))) {
      return { root: current, reason: "git" };
    }

    const parent = path.dirname(current);
    if (parent === current) {
      break;
    }
    current = parent;
  }

  return { root: path.resolve(startDir), reason: "fallback" };
}
