#!/usr/bin/env node
import { build } from "esbuild";
import { execFileSync } from "node:child_process";
import { cp, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";

process.chdir(fileURLToPath(new URL("..", import.meta.url)));
const pkg = JSON.parse(await readFile("package.json", "utf8"));
const root = await mkdtemp(join(tmpdir(), "devops-runtime-"));
const output = resolve(process.argv[2] || ".", "runtime-v" + pkg.version + ".tar.gz");
const sdk = "node_modules/@modelcontextprotocol/sdk/dist/esm/client/";
try {
  const copy = (file) => cp(file, join(root, file), { recursive: true });
  for (const file of [
    "LICENSE",
    "README.md",
    "PRODUCT.md",
    "SECURITY.md",
    "CHANGELOG.md",
    "package.json",
    "watch",
    "templates",
    "dist/index.js",
    "src/terminal.py",
    "scripts/update.mjs",
    "scripts/project-files.mjs",
    "scripts/check-pool.mjs",
  ])
    await copy(file);
  for (const name of (await readdir("native")).filter((n) => /^relay-(darwin|linux)-(arm64|x64)$/.test(n)))
    await copy("native/" + name);
  // Keep the SDK entry points for compatibility with existing installation probes.
  const result = await build({
    entryPoints: [
      "dist/server.js",
      "dist/cli.js",
      sdk + "index.js",
      sdk + "stdio.js",
      "watch/discovery.mjs",
      "scripts/check-pool.mjs",
    ],
    bundle: true,
    platform: "node",
    target: "node22",
    format: "esm",
    outdir: root,
    outbase: ".",
    banner: {
      js: 'import {createRequire as __req} from "node:module";const require=__req(import.meta.url),__dirname=import.meta.dirname,__filename=import.meta.filename;',
    },
    minify: true,
    splitting: true,
    metafile: true,
    legalComments: "none",
    external: ["*.node"],
  });
  // Entry points use .js by default. Keep the existing .mjs names.
  for (const name of ["watch/discovery", "scripts/check-pool"]) {
    await cp(join(root, name + ".js"), join(root, name + ".mjs"));
    await rm(join(root, name + ".js"));
  }
  await writeFile(join(root, "node_modules/@modelcontextprotocol/sdk/package.json"), '{"type":"module"}\n');
  const components = new Set(
    Object.keys(result.metafile.inputs)
      .filter((k) => k.startsWith("node_modules/"))
      .map((k) => {
        const i = k.lastIndexOf("node_modules/") + 13;
        return (
          k.slice(0, i) +
          k
            .slice(i)
            .split("/")
            .slice(0, k[i] === "@" ? 2 : 1)
            .join("/")
        );
      }),
  );
  const notices = [];
  for (const module of [...components].sort()) {
    const manifest = JSON.parse(await readFile(join(module, "package.json"), "utf8"));
    const license = (await readdir(module)).find((n) => /^licen[cs]e(\..+)?$/i.test(n));
    notices.push(
      [manifest.name, manifest.version, manifest.license].join(" ") +
        "\n" +
        (license ? await readFile(join(module, license), "utf8") : ""),
    );
  }
  await writeFile(join(root, "THIRD_PARTY.txt"), notices.join("\n\n"));
  execFileSync("python3", [
    "-c",
    `
import tarfile, pathlib, sys
root=pathlib.Path(sys.argv[1])
def clean(info):
    info.uid=info.gid=info.mtime=0
    info.uname=info.gname=""
    info.mode=0o755 if info.isdir() or info.mode & 0o111 else 0o644
    return info
with tarfile.open(sys.argv[2],"w:gz") as archive:
    for f in sorted(root.iterdir()):
        archive.add(f,arcname=f.name,filter=clean)
`,
    root,
    output,
  ]);
  console.log(output);
} finally {
  await rm(root, { recursive: true, force: true });
}
