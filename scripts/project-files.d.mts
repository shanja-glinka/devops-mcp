import type { Stats } from "node:fs";
export function inspectFile(
  file: string,
  directory?: boolean,
): Promise<Stats | null>;
export function protectProject(root: string, clients?: string[]): Promise<void>;
export function preparePrivateFile(root: string): Promise<void>;
