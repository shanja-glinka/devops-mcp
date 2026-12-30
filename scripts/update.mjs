#!/usr/bin/env node
// Anonymous GitHub Releases installer. Never sends a GitHub access token.
import { createHash, randomUUID } from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs/promises";
import { homedir } from "node:os";
import { join, resolve } from "node:path";

const repository = "shanja-glinka/devops-mcp";
const options = process.argv.slice(2);
const initAt = options.indexOf("--init");
const initArgs = initAt === -1 ? null : options.splice(initAt).slice(1);
const value = (name, fallback) => {
  const pos = options.indexOf(name);
  if (pos < 0) return fallback;
  const v = options[pos + 1];
  if (!v || v.startsWith("--")) throw Error("Missing value for " + name);
  options.splice(pos, 2);
  return v;
};
const prefix = resolve(
  value("--prefix", join(homedir(), ".local/share/devops-mcp")),
);
const releases = join(prefix, "releases");
const current = join(prefix, "current");
const version = value("--version", "latest");
const rollback = value("--rollback", null);
const pin = value("--sha256", null);
const check = options.length === 1 && options[0] === "--check";
const shaPattern = /^[a-f0-9]{40}$/;
const versionPattern = /^v\d+\.\d+\.\d+$/;
if (options.includes("--help")) {
  console.log(
    "devops-update [--prefix DIR] [--version vX.Y.Z] [--sha256 HEX] [--check] [--init --ssh ALIAS --client both --verify] | --rollback COMMIT",
  );
  process.exit(0);
}
if (
  (initArgs && (!initArgs.length || check || rollback)) ||
  (!check && options.length) ||
  (version !== "latest" && !versionPattern.test(version)) ||
  (rollback &&
    (!shaPattern.test(rollback) || pin || version !== "latest" || check)) ||
  (pin && !/^[0-9a-f]{64}$/.test(pin))
)
  throw Error("Invalid arguments. See --help.");

async function get(url) {
  const res = await fetch(url, {
    headers: { "user-agent": "devops-mcp-updater" },
    signal: AbortSignal.timeout(60000),
  });
  if (!res.ok)
    throw Error("GitHub download failed (" + res.status + "): " + url);
  return res;
}
async function inspect(file) {
  try {
    return await fs.lstat(file);
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw error;
  }
}
async function smoke(dir, sha, tag) {
  const info = await fs.lstat(dir);
  if (
    !info.isDirectory() ||
    (await fs.readFile(join(dir, "RELEASE_SHA"), "utf8")).trim() !== sha
  )
    throw Error("Unexpected release identity");
  const actual = execFileSync(
    process.execPath,
    [join(dir, "dist/index.js"), "--version"],
    {
      encoding: "utf8",
      timeout: 15000,
    },
  ).trim();
  if (tag && "v" + actual !== tag) throw Error("Version mismatch");
  return actual;
}
const old = await inspect(current);
if (old && !old.isSymbolicLink())
  throw Error("Refusing to overwrite an unmanaged current directory");
const previous = old ? await fs.realpath(current) : null;
let tag,
  sha = rollback,
  expected;
const api = "https://api.github.com/repos/" + repository;
const release = "https://github.com/" + repository + "/releases/download/";
if (!rollback) {
  tag =
    version === "latest"
      ? (await (await get(api + "/releases/latest")).json()).tag_name
      : version;
  if (!versionPattern.test(tag)) throw Error("Expected stable version tag");
  const proof = await (await get(release + tag + "/runtime.json")).json();
  sha = proof.commit;
  expected = proof.sha256;
  if (
    !shaPattern.test(sha) ||
    proof.tag !== tag ||
    !/^[a-f0-9]{64}$/.test(expected) ||
    (pin && pin !== expected)
  )
    throw Error("Manifest or digest mismatch");
  if (check) {
    console.log(
      JSON.stringify({
        tag,
        commit: sha,
        sha256: expected,
        current: previous,
        update: previous !== join(releases, sha),
      }),
    );
    process.exit(0);
  }
}
const dest = join(releases, sha);
await fs.mkdir(releases, { recursive: true });
if (!(await fs.lstat(releases)).isDirectory())
  throw Error("Unsafe releases directory");
const lock = join(prefix, ".update.lock");
// Claim a nonempty directory atomically. A crashed process leaves its unique
// marker behind. Only remove that exact marker, never a new owner's directory.
const marker = String(process.pid) + "-" + randomUUID();
async function acquire() {
  const pending = lock + "-" + marker;
  await fs.mkdir(pending, { mode: 0o700 });
  try {
    await fs.writeFile(join(pending, marker), "", { flag: "wx", mode: 0o600 });
    const currentLock = await inspect(lock);
    if (currentLock) {
      if (!currentLock.isDirectory())
        throw Error("Unexpected update lock path");
      const entries = await fs.readdir(lock);
      const match =
        entries.length === 1 && /^(\d+)-[0-9a-f-]{36}$/.exec(entries[0]);
      if (!match)
        throw Error(
          "Unknown update lock. Check for running updaters before removing an old empty lock directory.",
        );
      try {
        process.kill(Number(match[1]), 0);
        throw Error("Another installer is active");
      } catch (e) {
        if (e.code !== "ESRCH") throw e;
      }
      await fs.unlink(join(lock, entries[0]));
      await fs.rmdir(lock);
    }
    await fs.rename(pending, lock);
  } finally {
    await fs.rm(pending, { force: true, recursive: true });
  }
}
await acquire();
const stage = join(releases, ".staging-" + randomUUID());
const link = join(prefix, ".next-" + randomUUID());
try {
  if (
    previous !== ((await inspect(current)) ? await fs.realpath(current) : null)
  )
    throw Error("Concurrent activation");
  if (!rollback && !(await inspect(dest))) {
    const bytes = Buffer.from(
      await (
        await get(release + tag + "/runtime-" + tag + ".tar.gz")
      ).arrayBuffer(),
    );
    if (createHash("sha256").update(bytes).digest("hex") !== expected)
      throw Error("Release SHA-256 mismatch");
    await fs.mkdir(stage, { mode: 0o700 });
    execFileSync("tar", ["-xzf", "-", "--no-same-owner", "-C", stage], {
      input: bytes,
    });
    await fs.writeFile(join(stage, "RELEASE_SHA"), sha + "\n", { flag: "wx" });
    await fs.writeFile(join(stage, "RELEASE_DIGEST"), expected + "\n", {
      flag: "wx",
    });
    await smoke(stage, sha, tag);
    await fs.chmod(stage, 0o755);
    await fs.rename(stage, dest);
  }
  if (
    !rollback &&
    (await fs.readFile(join(dest, "RELEASE_DIGEST"), "utf8")).trim() !==
      expected
  )
    throw Error("Existing release digest mismatch");
  const installed = await smoke(dest, sha, tag);
  await fs.symlink(dest, link);
  await fs.rename(link, current);
  console.log(JSON.stringify({ installed, commit: sha, current, previous }));
} finally {
  await fs.rm(stage, { recursive: true, force: true });
  await fs.rm(link, { force: true });
  await fs.unlink(join(lock, marker));
  await fs.rmdir(lock);
}

if (initArgs) {
  // Always invoke initialization here on the controller, after releasing the update lock.
  const cli = join(current, "dist/cli.js");
  try {
    execFileSync(process.execPath, [cli, "init", ...initArgs], {
      stdio: "inherit",
    });
  } catch {
    console.error(
      "Runtime installed. Project initialization failed. Retry with the installed CLI.",
    );
    process.exitCode = 1;
  }
}
