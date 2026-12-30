import fs from "node:fs/promises";
import { constants as fsConstants } from "node:fs";
import path from "node:path";

import type { ToolLogRecord } from "./types.js";

function isMissingPathError(error: unknown): boolean {
  return error instanceof Error && (error as NodeJS.ErrnoException).code === "ENOENT";
}

export class ToolLogger {
  constructor(private readonly logDir: string) {}

  public async log(entry: ToolLogRecord): Promise<void> {
    await this.ensureLogDirectory();
    const fileName = `devops-mcp-${entry.timestamp.slice(0, 10)}.jsonl`;
    const filePath = path.join(this.logDir, fileName);
    const line = `${JSON.stringify(entry)}\n`;
    const noFollow = typeof fsConstants.O_NOFOLLOW === "number" ? fsConstants.O_NOFOLLOW : 0;
    const handle = await fs.open(
      filePath,
      fsConstants.O_APPEND | fsConstants.O_CREAT | fsConstants.O_WRONLY | noFollow,
      0o600,
    );
    try {
      await handle.chmod(0o600);
      await handle.writeFile(line, "utf8");
    } finally {
      await handle.close();
    }
  }

  private async ensureLogDirectory(): Promise<void> {
    let createdPath: string | undefined;
    let stat: Awaited<ReturnType<typeof fs.lstat>>;
    try {
      stat = await fs.lstat(this.logDir);
    } catch (error) {
      if (!isMissingPathError(error)) {
        throw error;
      }
      createdPath = await fs.mkdir(this.logDir, { recursive: true, mode: 0o700 });
      stat = await fs.lstat(this.logDir);
    }

    if (stat.isSymbolicLink()) {
      throw new Error(`Refusing to use symbolic link as log directory: ${this.logDir}`);
    }
    if (!stat.isDirectory()) {
      throw new Error(`Log path is not a directory: ${this.logDir}`);
    }

    // mkdir() returns the first directory it created. If it returns undefined,
    // the directory already existed and may be an operator-managed external
    // location whose permissions must not be changed by this process.
    if (createdPath !== undefined) {
      await fs.chmod(this.logDir, 0o700);
    }
  }
}
