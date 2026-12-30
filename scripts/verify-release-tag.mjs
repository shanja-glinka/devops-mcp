#!/usr/bin/env node

import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const packageJson = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
const tag = (process.argv[2] ?? process.env.GITHUB_REF_NAME ?? "").trim();

function fail(message) {
  console.error(`release tag check failed: ${message}`);
  process.exit(1);
}

function git(args) {
  return execFileSync("git", args, {
    cwd: root,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"]
  }).trim();
}

if (!/^v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?$/.test(tag)) {
  fail(`expected an exact SemVer tag such as v0.2.0, got ${JSON.stringify(tag)}`);
}

const expectedTag = `v${packageJson.version}`;
if (tag !== expectedTag) {
  fail(`tag ${tag} does not match package.json version ${packageJson.version} (${expectedTag})`);
}

let head;
let tagCommit;
try {
  head = git(["rev-parse", "HEAD"]);
  tagCommit = git(["rev-parse", `${tag}^{commit}`]);
} catch (error) {
  fail(`cannot resolve ${tag}: ${error instanceof Error ? error.message : String(error)}`);
}

if (tagCommit !== head) {
  fail(`tag ${tag} points to ${tagCommit}, but the checked-out revision is ${head}`);
}

const remoteMain = "refs/remotes/origin/main";
const remoteMainExists = spawnSync("git", ["show-ref", "--verify", "--quiet", remoteMain], {
  cwd: root,
  stdio: "ignore"
});
if (remoteMainExists.status !== 0) {
  fail(`${remoteMain} is missing; fetch the complete main branch before releasing`);
}

const ancestry = spawnSync("git", ["merge-base", "--is-ancestor", tagCommit, remoteMain], {
  cwd: root,
  stdio: "ignore"
});
if (ancestry.status !== 0) {
  fail(`tagged commit ${tagCommit} is not contained in origin/main`);
}

console.log(`release tag verified: ${tag} -> ${tagCommit} (package ${packageJson.name}@${packageJson.version})`);
