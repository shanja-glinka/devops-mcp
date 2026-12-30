#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile, writeFile, copyFile, access } from "node:fs/promises";
import { resolve, join } from "node:path";
import { fileURLToPath } from "node:url";

process.chdir(fileURLToPath(new URL("..", import.meta.url)));
const dir = resolve(process.argv[2] || ".");
const git = (...args) => execFileSync("git", args, { encoding: "utf8" }).trim();
if (git("status", "--porcelain", "--untracked-files=no"))
  throw Error("Commit tracked changes before building a release");
const commit = git("rev-parse", "HEAD");
const tag = "v" + JSON.parse(await readFile("package.json", "utf8")).version;
for (const platform of ["linux-x64", "linux-arm64", "darwin-arm64"]) await access("native/relay-" + platform);
execFileSync(process.execPath, ["scripts/runtime.mjs", dir], { stdio: "inherit" });
const sha256 = createHash("sha256")
  .update(await readFile(join(dir, "runtime-" + tag + ".tar.gz")))
  .digest("hex");
await writeFile(join(dir, "runtime.json"), JSON.stringify({ tag, commit, sha256 }, null, 2) + "\n");
await copyFile("scripts/update.mjs", join(dir, "update.mjs"));
console.log({ tag, commit, sha256 });
