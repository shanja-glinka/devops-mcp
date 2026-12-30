#!/usr/bin/env node

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const packageJson = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));

function fail(message) {
  console.error(`package check failed: ${message}`);
  process.exit(1);
}

let packResult;
try {
  const output = execFileSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], {
    cwd: root,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "inherit"]
  });
  packResult = JSON.parse(output)[0];
} catch (error) {
  fail(`npm pack --dry-run failed: ${error instanceof Error ? error.message : String(error)}`);
}

if (!packResult || !Array.isArray(packResult.files)) {
  fail("npm returned no package file manifest");
}

const files = packResult.files.map((entry) => entry.path);
const fileSet = new Set(files);
const requiredFiles = [
  "scripts/project-files.mjs",
  "scripts/update.mjs",
  "src/terminal.py",
  "dist/index.js",
  "src/terminal.py",
  "package.json",
  "README.md",
  "LICENSE",
  "npm-shrinkwrap.json",
  "templates/AGENTS.local.md.example",
  "templates/CLAUDE.md.example",
  "templates/config.example.toml"
];
for (const requiredFile of requiredFiles) {
  if (!fileSet.has(requiredFile)) {
    fail(`required file is absent from the archive: ${requiredFile}`);
  }
}

const forbiddenExact = new Set([
  "AGENTS.md",
  "AGENTS.local.md",
  ".env",
  ".env.devops-mcp"
]);
const forbiddenPrefixes = [

  "test/",
  "tests/",
  ".planning/",
  ".github/",
  ".devops-mcp/",
  "node_modules/"
];
for (const file of files) {
  if ((file.startsWith("src/") && file !== "src/terminal.py") || forbiddenExact.has(file) || forbiddenPrefixes.some((prefix) => file.startsWith(prefix))) {
    fail(`private or development-only path leaked into the archive: ${file}`);
  }
}

if (packageJson.bin?.["devops-mcp"] !== "dist/index.js") {
  fail('package.json must expose bin["devops-mcp"] as dist/index.js');
}
if (packageJson.bin?.devops !== "dist/cli.js" || !files.includes("dist/cli.js")) {
  fail('package must include the devops MCP client at dist/cli.js');
}
if (packageJson.main !== "dist/index.js") {
  fail("package.json main must be dist/index.js");
}
if (packageJson.license !== "MIT") {
  fail("package.json license must be MIT");
}
if (packageJson.private !== true) {
  fail("package.json must remain private; distribution is through GitHub Releases");
}
if (!packageJson.engines?.node || !/>=\s*22/.test(packageJson.engines.node)) {
  fail("package.json engines.node must require Node.js 22 or newer");
}

const entrypoint = fs.readFileSync(path.join(root, "dist/index.js"), "utf8");
if (!entrypoint.startsWith("#!/usr/bin/env node\n")) {
  fail("dist/index.js must start with a Node.js shebang so the installed bin is executable");
}

const maxUnpackedBytes = 5 * 1024 * 1024;
if (Number(packResult.unpackedSize) > maxUnpackedBytes) {
  fail(`archive unpacked size ${packResult.unpackedSize} exceeds ${maxUnpackedBytes} bytes`);
}

console.log(
  `package contents verified: ${packResult.name}@${packResult.version}, ${files.length} files, ${packResult.unpackedSize} unpacked bytes`
);
