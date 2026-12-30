import assert from "node:assert/strict";
import test from "node:test";

import {
  SessionSafetyPolicy,
  initialSafetyModeFromEnv,
  isRemoteMutationRequest,
  safetyBlockReason
} from "../src/safety-policy.js";
import { MANDATORY_TOOLS, PREINSTALL_TOOLS, resolveToolConfig } from "../src/tool-registry.js";

test("session safety starts standard by default and honors legacy DEVOPS_SAFE_MODE values", () => {
  assert.equal(initialSafetyModeFromEnv(undefined), "standard");
  assert.equal(initialSafetyModeFromEnv(""), "standard");
  assert.equal(initialSafetyModeFromEnv("0"), "standard");
  assert.equal(initialSafetyModeFromEnv("false"), "standard");
  assert.equal(initialSafetyModeFromEnv("1"), "read-only");
  assert.equal(initialSafetyModeFromEnv("true"), "read-only");
  assert.equal(initialSafetyModeFromEnv("unexpected"), "read-only");
});

test("read-only can be enabled immediately while switching to standard requires confirmation", () => {
  const policy = new SessionSafetyPolicy("standard");
  assert.deepEqual(policy.configure("read-only", false), {
    previous: "standard",
    mode: "read-only",
    changed: true
  });
  assert.throws(() => policy.configure("standard", false), /requires confirm=true/);
  assert.equal(policy.mode, "read-only");
  assert.deepEqual(policy.configure("standard", true), {
    previous: "read-only",
    mode: "standard",
    changed: true
  });
  assert.equal(policy.mode, "standard");
});

test("central read-only gate blocks remote mutations but keeps diagnostics and local controls usable", () => {
  for (const tool of [
    "nginx.add_domain",
    "pm2.restart",
    "deploy.update",
    "postgres.create_database",
    "redis.set",
    "diagnostics.package_install",
    "malware.scan",
    "ops.apply",
    "runbook.run"
  ]) {
    assert.equal(isRemoteMutationRequest(tool), true, tool);
    assert.match(safetyBlockReason("read-only", tool) ?? "", /safety\.configure/, tool);
    assert.equal(safetyBlockReason("standard", tool), null, tool);
  }

  for (const tool of [
    "stand.snapshot",
    "incident.check",
    "ops.run",
    "workspace.select",
    "stand.select",
    "tools.configure",
    "safety.configure",
    "runbook.create"
  ]) {
    assert.equal(isRemoteMutationRequest(tool), false, tool);
    assert.equal(safetyBlockReason("read-only", tool), null, tool);
  }
});

test("docker.compose is gated by action instead of hiding read-only compose diagnostics", () => {
  assert.equal(isRemoteMutationRequest("docker.compose", { action: "ps" }), false);
  assert.equal(isRemoteMutationRequest("docker.compose", { action: "logs" }), false);
  assert.equal(isRemoteMutationRequest("docker.compose", { action: "up" }), true);
  assert.equal(isRemoteMutationRequest("docker.compose", { action: "restart" }), true);
});

test("scanner profiles are gated because engines can write cache and scan state", () => {
  assert.equal(isRemoteMutationRequest("malware.scan"), true);
  assert.equal(isRemoteMutationRequest("diagnostics.collect", { profile: "malware" }), true);
  assert.equal(isRemoteMutationRequest("diagnostics.collect", { profile: "high-load" }), false);
});

test("safety controls stay mandatory and visible before workspace bootstrap", () => {
  for (const tool of ["safety.get", "safety.configure"]) {
    assert.equal(MANDATORY_TOOLS.has(tool), true, tool);
    assert.equal(PREINSTALL_TOOLS.has(tool), true, tool);
  }

  const allTools = ["devops.guide", "tools.list", "safety.get", "safety.configure", "ops.apply"];
  const effective = resolveToolConfig(allTools, {
    mode: "custom",
    groups: {},
    disabledTools: ["safety.get", "safety.configure"]
  });
  assert.equal(effective.enabledTools.has("safety.get"), true);
  assert.equal(effective.enabledTools.has("safety.configure"), true);
});
