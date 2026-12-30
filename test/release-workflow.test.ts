import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("release build is isolated from publish and OIDC credentials", async () => {
  const workflow = await fs.readFile(path.join(projectRoot, ".github", "workflows", "release.yml"), "utf8");
  const buildStart = workflow.indexOf("  build:\n");
  const attestStart = workflow.indexOf("  attest:\n");
  const publishStart = workflow.indexOf("  publish:\n");
  assert.ok(buildStart > 0 && attestStart > buildStart && publishStart > attestStart);

  const build = workflow.slice(buildStart, attestStart);
  const attest = workflow.slice(attestStart, publishStart);
  const publish = workflow.slice(publishStart);
  assert.match(workflow.slice(0, buildStart), /permissions:\n  contents: read/);
  assert.match(build, /persist-credentials: false/);
  assert.doesNotMatch(build, /id-token: write|attestations: write|contents: write/);
  assert.match(attest, /id-token: write/);
  assert.match(publish, /contents: write/);
  assert.doesNotMatch(publish, /steps\.package\.outputs/);
  assert.match(publish, /packages=\(devops-mcp-\*\.tgz\)/);
  assert.match(publish, /sboms=\(devops-mcp-\*\.sbom\.cdx\.json\)/);
});

test("CI checkouts do not persist repository credentials", async () => {
  const workflow = await fs.readFile(path.join(projectRoot, ".github", "workflows", "ci.yml"), "utf8");
  assert.equal(workflow.match(/persist-credentials: false/g)?.length, 2);
});
