#!/usr/bin/env node

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const packageJson = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
const requestedArchive = process.argv[2];
let failed = false;

function fail(message) {
  failed = true;
  console.error(`package smoke test failed: ${message}`);
  process.exitCode = 1;
}

let archive;
if (requestedArchive) {
  archive = path.resolve(root, requestedArchive);
} else {
  const candidates = fs.readdirSync(root)
    .filter((name) => /^devops-mcp-.*\.tgz$/.test(name))
    .map((name) => path.join(root, name));
  if (candidates.length !== 1) {
    fail(`expected one devops-mcp archive in ${root}, found ${candidates.length}`);
  } else {
    [archive] = candidates;
  }
}

if (!archive || !fs.statSync(archive, { throwIfNoEntry: false })?.isFile()) {
  fail(`archive does not exist: ${archive ?? "(not specified)"}`);
} else {
  const installRoot = fs.mkdtempSync(path.join(os.tmpdir(), "devops-mcp-smoke-"));
  try {
    execFileSync(
      "npm",
      [
        "install",
        "--global",
        "--prefix",
        installRoot,
        "--ignore-scripts",
        "--omit=dev",
        "--no-audit",
        "--no-fund",
        archive
      ],
      { cwd: root, stdio: "inherit" }
    );

    const installedBin = (name) => process.platform === "win32"
      ? path.join(installRoot, `${name}.cmd`)
      : path.join(installRoot, "bin", name);
    const executable = installedBin("devops-mcp");
    const output = execFileSync(executable, ["--version"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "inherit"],
      timeout: 15_000
    }).trim();

    if (output !== packageJson.version && output !== `devops-mcp ${packageJson.version}`) {
      fail(`installed CLI reported ${JSON.stringify(output)}; expected ${packageJson.version}`);
    } else {
      const installedPackageRoot = process.platform === "win32"
        ? path.join(installRoot, "node_modules", packageJson.name)
        : path.join(installRoot, "lib", "node_modules", packageJson.name);
      const installedLockPath = path.join(installedPackageRoot, "npm-shrinkwrap.json");
      if (!fs.statSync(installedLockPath, { throwIfNoEntry: false })?.isFile()) {
        fail("installed package does not contain npm-shrinkwrap.json");
      } else {
        const lock = JSON.parse(fs.readFileSync(installedLockPath, "utf8"));
        for (const dependency of Object.keys(packageJson.dependencies ?? {})) {
          const expected = lock.packages?.[`node_modules/${dependency}`]?.version;
          const actualPath = path.join(installedPackageRoot, "node_modules", dependency, "package.json");
          const actual = JSON.parse(fs.readFileSync(actualPath, "utf8")).version;
          if (!expected || actual !== expected) {
            fail(`dependency ${dependency} resolved to ${actual}; shrinkwrap requires ${expected ?? "missing"}`);
          }
        }
        const workspace = path.join(installRoot, "workspace");
        fs.mkdirSync(workspace);
        const catalog = JSON.parse(execFileSync(installedBin("devops"), ["tools", "--workspace", workspace], {
          encoding: "utf8",
          stdio: ["ignore", "pipe", "inherit"],
          timeout: 30_000
        }));
        if (!Array.isArray(catalog.tools) || !catalog.tools.some((tool) => tool.name === "devops.install")) {
          fail("installed devops CLI did not complete MCP bootstrap tool discovery");
        }
        const help = execFileSync(installedBin("devops-watch"), ["help"], {
          encoding: "utf8",
          stdio: ["ignore", "pipe", "inherit"],
          timeout: 15_000
        });
        if (!help.includes("devops-watch onboard") || !help.includes("notify-test")) {
          fail("installed devops-watch CLI did not provide the on-call help contract");
        }
        if (!failed) {
          console.log(`package smoke test passed: ${path.basename(archive)} -> ${output} (direct dependencies match shrinkwrap; devops MCP handshake; devops-watch help)`);
        }
      }
    }
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error));
  } finally {
    fs.rmSync(installRoot, { recursive: true, force: true });
  }
}
