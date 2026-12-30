import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import test from "node:test";
import { parse } from "yaml";

test("release and CI use hosted runners and have no stand deployment steps", async () => {
  const dir = new URL("../../.github/workflows/", import.meta.url);
  for (const name of (await readdir(dir)).filter((n) => /\.ya?ml$/.test(n))) {
    const source = await readFile(new URL(name, dir), "utf8");
    const workflow = parse(source);
    assert.doesNotMatch(source, /\bsecrets\.|\bself-hosted\b/i, name);
    for (const job of Object.values(workflow.jobs)) {
      assert.match(job["runs-on"], /^(ubuntu|macos)-(latest|[\d.]+)$/, name);
      assert.equal(job.environment, undefined, name);
      for (const step of job.steps) {
        if (step.uses)
          assert.match(step.uses, /^actions\/[\w-]+@[0-9a-f]{40}$/, name);
        assert.doesNotMatch(
          step.run || "",
          /(?:^|[;&|\s])(?:ssh|scp|sftp|rsync|ansible-playbook|kubectl|helm|devops-update)(?:\s|$)|\bnode\s+\S*update\.mjs\b/m,
          name,
        );
      }
    }
  }
});
