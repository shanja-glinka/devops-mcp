import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const execFileAsync = promisify(execFile);

test("release installer serializes parallel publication and keeps a shim-resolved Node runtime across sudo secure_path", {
  skip: process.platform === "win32"
}, async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-installer-test-"));
  const shims = path.join(root, "shims");
  const fakeNpmRoot = path.join(root, "fake-npm-root");
  const archiveSource = path.join(root, "archive-source", "package");
  const archive = path.join(root, "devops-mcp-0.2.0.tgz");
  const checksums = path.join(root, "SHA256SUMS");
  const installBarrier = path.join(root, "install-barrier");
  const prefixParent = path.join(root, "protected");
  const prefix = path.join(prefixParent, "devops-mcp");

  try {
    await fs.mkdir(shims, { recursive: true });
    await fs.mkdir(path.join(fakeNpmRoot, "npm", "bin"), { recursive: true });
    await fs.mkdir(archiveSource, { recursive: true });
    await fs.mkdir(prefixParent, { recursive: true });
    await fs.symlink(process.execPath, path.join(shims, "node"));

    const npmLauncher = path.join(shims, "npm");
    await fs.writeFile(npmLauncher, [
      "#!/usr/bin/env node",
      "if (process.argv.slice(2).join(' ') !== 'root --global') process.exit(64);",
      "process.stdout.write(process.env.FAKE_NPM_ROOT + '\\n');",
      ""
    ].join("\n"), { mode: 0o755 });

    const npmCli = path.join(fakeNpmRoot, "npm", "bin", "npm-cli.js");
    await fs.writeFile(npmCli, [
      "#!/usr/bin/env node",
      "const fs = require('node:fs');",
      "const path = require('node:path');",
      "const args = process.argv.slice(2);",
      "if (args[0] !== 'install') process.exit(64);",
      "const prefixIndex = args.indexOf('--prefix');",
      "if (prefixIndex < 0 || !args[prefixIndex + 1]) process.exit(64);",
      "const barrier = process.env.FAKE_INSTALL_BARRIER;",
      "if (barrier) {",
      "  fs.mkdirSync(barrier, { recursive: true });",
      "  fs.writeFileSync(path.join(barrier, String(process.pid)), 'ready');",
      "  const deadline = Date.now() + 10000;",
      "  const waitBuffer = new Int32Array(new SharedArrayBuffer(4));",
      "  while (fs.readdirSync(barrier).length < 2) {",
      "    if (Date.now() >= deadline) process.exit(65);",
      "    Atomics.wait(waitBuffer, 0, 0, 25);",
      "  }",
      "}",
      "const installRoot = args[prefixIndex + 1];",
      "const bin = path.join(installRoot, 'bin');",
      "const dist = path.join(installRoot, 'lib', 'node_modules', 'devops-mcp', 'dist');",
      "fs.mkdirSync(bin, { recursive: true });",
      "fs.mkdirSync(dist, { recursive: true });",
      "fs.writeFileSync(path.join(dist, 'index.js'), \"if (process.argv[2] === '--version') console.log('0.2.0'); else process.exit(64);\\n\");",
      ""
    ].join("\n"), { mode: 0o755 });

    const fakeSudo = path.join(shims, "sudo");
    await fs.writeFile(fakeSudo, [
      "#!/bin/sh",
      "set -eu",
      "if [ \"${1-}\" = '-v' ]; then",
      "  chmod u+w \"$FAKE_PREFIX_PARENT\"",
      "  exit 0",
      "fi",
      "if [ \"${1-}\" = '--' ]; then shift; fi",
      "exec /usr/bin/env -i PATH=/usr/bin:/bin HOME=\"$HOME\" FAKE_INSTALL_BARRIER=\"${FAKE_INSTALL_BARRIER-}\" \"$@\"",
      ""
    ].join("\n"), { mode: 0o755 });

    const fakeGh = path.join(shims, "gh");
    await fs.writeFile(fakeGh, [
      "#!/bin/sh",
      "set -eu",
      "if [ \"${1-} ${2-}\" = 'auth status' ]; then exit 0; fi",
      "if [ \"${1-} ${2-}\" != 'release download' ]; then exit 64; fi",
      "shift 2",
      "destination=''",
      "while [ \"$#\" -gt 0 ]; do",
      "  if [ \"$1\" = '--dir' ]; then destination=$2; shift 2; else shift; fi",
      "done",
      "[ -n \"$destination\" ]",
      "cp \"$FAKE_ARCHIVE\" \"$destination/\"",
      "cp \"$FAKE_CHECKSUMS\" \"$destination/SHA256SUMS\"",
      ""
    ].join("\n"), { mode: 0o755 });

    await fs.writeFile(path.join(archiveSource, "package.json"), JSON.stringify({
      name: "devops-mcp",
      version: "0.2.0"
    }));
    execFileSync("tar", ["-czf", archive, "-C", path.dirname(archiveSource), "package"]);
    const digest = createHash("sha256").update(await fs.readFile(archive)).digest("hex");
    await fs.writeFile(checksums, `${digest}  ${path.basename(archive)}\n`);
    await fs.chmod(prefixParent, 0o555);

    const installerArguments = [
      path.join(projectRoot, "scripts", "install-release.sh"),
      "--version", "v0.2.0",
      "--repo", "owner/repository",
      "--prefix", prefix
    ];
    const installerEnvironment = {
      ...process.env,
      PATH: `${shims}:/usr/bin:/bin`,
      FAKE_ARCHIVE: archive,
      FAKE_CHECKSUMS: checksums,
      FAKE_NPM_ROOT: fakeNpmRoot,
      FAKE_PREFIX_PARENT: prefixParent,
      FAKE_INSTALL_BARRIER: installBarrier
    };
    const installs = await Promise.all([
      execFileAsync("/bin/bash", installerArguments, {
        encoding: "utf8",
        env: installerEnvironment
      }),
      execFileAsync("/bin/bash", installerArguments, {
        encoding: "utf8",
        env: installerEnvironment
      })
    ]);

    for (const install of installs) {
      assert.match(String(install.stdout), /Install complete/);
    }
    assert.deepEqual(await fs.readdir(path.join(prefix, "releases")), ["v0.2.0"]);
    assert.equal(
      (await fs.readdir(path.join(prefix, "releases", "v0.2.0"))).some((entry) => entry.includes(".staging.")),
      false
    );
    await assert.rejects(fs.lstat(path.join(prefix, ".install.lock")), { code: "ENOENT" });
    assert.equal(await fs.readlink(path.join(prefix, "current")), "releases/v0.2.0");
    assert.equal(execFileSync(path.join(prefix, "current", "bin", "devops-mcp"), ["--version"], {
      encoding: "utf8",
      env: { PATH: "/usr/bin:/bin" }
    }).trim(), "0.2.0");

    const staleLock = path.join(prefix, ".install.lock");
    await fs.mkdir(staleLock, { mode: 0o700 });
    await fs.writeFile(path.join(staleLock, "owner"), "99999999:stale.test\n", { mode: 0o600 });
    await assert.rejects(
      execFileAsync("/bin/bash", [
        path.join(projectRoot, "scripts", "install-release.sh"),
        "--rollback", "v0.2.0",
        "--prefix", prefix
      ], {
        encoding: "utf8",
        env: {
          ...process.env,
          PATH: `${shims}:/usr/bin:/bin`,
          FAKE_PREFIX_PARENT: prefixParent
        }
      }),
      (error: unknown) => {
        assert.match(String((error as { stderr?: string }).stderr), /stale install lock/);
        return true;
      }
    );
    assert.equal(await fs.readlink(path.join(prefix, "current")), "releases/v0.2.0");
    await fs.rm(staleLock, { recursive: true });

    // Simulate another publisher releasing between mkdir and stat on rollback.
    const race = path.join(root, "released");
    await fs.writeFile(path.join(shims, "mkdir"), [
      "#!/bin/sh",
      'case "$*" in',
      '  *"/.install.lock") if /bin/mkdir "$FAKE_RELEASED" 2>/dev/null; then exit 1; fi ;;',
      'esac',
      'exec /bin/mkdir "$@"',
    ].join("\n"), { mode: 0o755 });
    await fs.unlink(npmLauncher);
    const rollbackOutput = execFileSync("/bin/bash", [
      path.join(projectRoot, "scripts", "install-release.sh"),
      "--rollback", "v0.2.0",
      "--prefix", prefix
    ], {
      encoding: "utf8",
      env: {
        ...process.env,
        PATH: `${shims}:/usr/bin:/bin`,
        FAKE_RELEASED: race,
        FAKE_PREFIX_PARENT: prefixParent
      }
    });
    assert.ok((await fs.stat(race)).isDirectory());
    assert.match(rollbackOutput, /Rollback complete/);
  } finally {
    await fs.chmod(prefixParent, 0o755).catch(() => undefined);
    await fs.rm(root, { recursive: true, force: true });
  }
});
