import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { DevopsService } from "../src/devops-service.js";

type InputPolicy = {
  requireDomain(value: unknown): string;
  requireProjectHint(value: unknown): string;
  extractRedisDbOverride(args: Record<string, unknown>): number | undefined;
  loadNginxTemplate(domain: string, port: number, hint: string, ssl: boolean): Promise<string>;
  requireMirrorUrl(value: string, field: string): string;
  buildPackageInstallPlan(pkg: Record<string, unknown>, platform: Record<string, unknown>, mirror: string, root: string, integrity: { gitRef: string; expectedSha256: string }): { command: string | null; route: string; reason?: string };
};
const policy = new DevopsService({} as never, {} as never, {} as never) as unknown as InputPolicy;

test("nginx identifiers accept expected values", () => {
  assert.equal(policy.requireDomain("Api.Example.COM"), "api.example.com");
  assert.equal(policy.requireProjectHint("org/api-service:/srv/api"), "org/api-service:/srv/api");
});

test("nginx project hints cannot inject template directives", () => {
  for (const hint of ["api; include /tmp/evil", "api { root /; }", "api # comment", "api\nroot /;"]) {
    assert.throws(() => policy.requireProjectHint(hint), undefined, hint);
  }
});

test("Redis database overrides require an exact non-negative integer", () => {
  assert.equal(policy.extractRedisDbOverride({ db: 2 }), 2);
  assert.equal(policy.extractRedisDbOverride({ db: "2" }), 2);
  for (const db of [1.9, -1, "2junk", "1.9", Number.NaN]) {
    assert.throws(() => policy.extractRedisDbOverride({ db }), /non-negative integer/, String(db));
  }
});

test("an unreadable custom nginx template fails closed", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "devops-mcp-nginx-template-"));
  try {
    await fs.mkdir(path.join(root, "nginx_vhost.conf.tpl"));
    const service = new DevopsService({ templatesDir: root } as never, {} as never, {} as never) as unknown as InputPolicy;
    await assert.rejects(service.loadNginxTemplate("example.test", 3000, "", false), /Unable to read nginx template/);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("package mirror URLs cannot inject shell or embed credentials", () => {
  assert.equal(policy.requireMirrorUrl("https://mirror.example/repo", "mirror_url"), "https://mirror.example/repo");
  for (const value of [
    "https://mirror.example/repo\nEOF\ntouch /tmp/pwn",
    "https://user:token@mirror.example/repo",
    "file:///etc/passwd",
    "not-a-url"
  ]) {
    assert.throws(() => policy.requireMirrorUrl(value, "mirror_url"), /single-line URL|valid absolute|without embedded credentials/);
  }
});

test("custom RPM repositories keep signature checks and source routes require pins", () => {
  const rpmPlan = policy.buildPackageInstallPlan(
    { id: "lsof", osPackages: { dnf: ["lsof"] } },
    { packageManager: "dnf" },
    "https://mirror.example/rpm",
    "/opt/tools",
    { gitRef: "", expectedSha256: "" }
  );
  assert.match(rpmPlan.command ?? "", /gpgcheck=1/);
  assert.doesNotMatch(rpmPlan.command ?? "", /gpgcheck=0|<<.*EOF/);

  const unpinned = policy.buildPackageInstallPlan(
    { id: "scanner", osPackages: {}, gitRepo: "https://example.test/scanner.git" },
    { packageManager: "unknown" },
    "",
    "/opt/tools",
    { gitRef: "", expectedSha256: "" }
  );
  assert.equal(unpinned.command, null);
  assert.match(unpinned.reason ?? "", /require git_ref/);
});
