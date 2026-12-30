// Shared by the server, project initializer and watch onboarding.
import { constants as F } from "node:fs";
import fs from "node:fs/promises";
import { join } from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const exec = promisify(execFile);
const entries = [
  "AGENTS.local.md",
  ".env.devops-mcp",
  ".devops-mcp/",
  ".devops-logs/",
  "reports/operations/",
  "reports/diagnostics/",
  "reports/*-report-*.md",
  "reports/security-audit-*.md",
  ".AGENTS.local.md.*.tmp",
  ".devops-mcp-*.tmp",
];

export async function inspectFile(file, directory = false) {
  try {
    const st = await fs.lstat(file);
    if (directory ? !st.isDirectory() : !st.isFile() || st.nlink !== 1)
      throw Error("Refusing a linked or unexpected project path: " + file);
    return st;
  } catch (e) {
    if (e.code === "ENOENT") return null;
    throw e;
  }
}

async function git(root, args) {
  try {
    return (
      await exec("git", ["-C", root, ...args], {
        env: { ...process.env, LC_ALL: "C", GIT_OPTIONAL_LOCKS: "0" },
      })
    ).stdout;
  } catch (e) {
    if (
      e.code === "ENOENT" ||
      (e.code === 128 && e.stderr.includes("not a git repository"))
    )
      return null;
    throw Error(
      "Could not check the project Git index. Verify ownership and Git permissions.",
    );
  }
}

export async function protectProject(root, clients = []) {
  for (const dir of [
    ".devops-mcp",
    ".devops-logs",
    ...(clients.includes(".codex/config.toml") ? [".codex"] : []),
  ])
    await inspectFile(join(root, dir), true);
  for (const file of [
    "AGENTS.local.md",
    ".env.devops-mcp",
    ".gitignore",
    ...clients,
  ])
    await inspectFile(join(root, file));
  const names = [...entries, ...clients];
  const tracked = await git(root, ["ls-files", "-z", "--", ...names]);
  if (tracked)
    throw Error(
      "A private project file is tracked by Git. Remove it from the index and check its history before setup: " +
        tracked.split("\0")[0],
    );
  const file = join(root, ".gitignore");
  const handle = await fs.open(
    file,
    F.O_RDWR | F.O_APPEND | F.O_CREAT | (F.O_NOFOLLOW ?? 0),
    0o644,
  );
  try {
    const old = await handle.readFile("utf8");
    const lines = old.split(/\r?\n/);
    const missing = names.filter(
      (n) => !lines.includes(n) && !lines.includes("/" + n),
    );
    if (missing.length) {
      const nl = old.includes("\r\n") ? "\r\n" : "\n";
      const prefix = old && !old.endsWith("\n") ? nl : "";
      await handle.appendFile(
        prefix +
          ["# DevOps MCP local state", ...missing.map((n) => "/" + n), ""].join(
            nl,
          ),
      );
    }
  } finally {
    await handle.close();
  }
  if (tracked !== null) {
    const probes = names.map((n) => (n.endsWith("/") ? n + "probe" : n));
    const ignored = await git(root, [
      "check-ignore",
      "--no-index",
      "--",
      ...probes,
    ]);
    if (
      ignored === null ||
      ignored.trimEnd().split("\n").length !== probes.length
    )
      throw Error(
        "Some private files are not ignored. Check for negative Git ignore rules.",
      );
  }
}

export async function preparePrivateFile(root) {
  await protectProject(root);
  const local = join(root, "AGENTS.local.md");
  try {
    await fs.writeFile(local, "# Private DevOps MCP settings\n", {
      mode: 0o600,
      flag: "wx",
    });
  } catch (e) {
    if (e.code !== "EEXIST") throw e;
    const file = await fs.open(local, F.O_RDONLY | (F.O_NOFOLLOW ?? 0));
    try {
      const stat = await file.stat();
      if (!stat.isFile() || stat.nlink !== 1)
        throw Error("Unsafe local settings path");
      if ((stat.mode & 0o777) !== 0o600) await file.chmod(0o600);
    } finally {
      await file.close();
    }
  }
}
