import type { AuthRef } from "./types.js";

const ENV_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;

function assertEnvName(name: string): string {
  if (!ENV_NAME_PATTERN.test(name)) {
    throw new Error(`AUTH environment name must match ${ENV_NAME_PATTERN.source}.`);
  }
  return name;
}

export function parseAuthRef(value: string): AuthRef {
  const raw = value.trim();
  if (!raw) {
    throw new Error("AUTH must be a non-empty env:, key:, agent, or password: reference.");
  }
  if (raw.startsWith("env:")) {
    const name = raw.slice("env:".length).trim();
    return { kind: "env", name: assertEnvName(name) };
  }

  if (raw.startsWith("password:")) {
    const password = raw.slice("password:".length).trim();
    if (!password) {
      throw new Error("AUTH=password:<VALUE> is invalid (empty VALUE).");
    }
    return { kind: "password", value: password };
  }

  if (raw.startsWith("key:")) {
    const pathValue = raw.slice("key:".length).trim();
    if (!pathValue) {
      throw new Error("AUTH=key:<PATH> is invalid (empty PATH).");
    }
    return { kind: "key", path: pathValue };
  }

  if (raw === "agent" || raw === "ssh-agent") {
    return { kind: "agent" };
  }

  // Never treat unknown as secret value; assume it's an env var name.
  return { kind: "env", name: assertEnvName(raw) };
}

export function formatAuthRef(auth: AuthRef): string {
  if (auth.kind === "env") {
    return `env:${auth.name}`;
  }
  if (auth.kind === "key") {
    return `key:${auth.path}`;
  }
  if (auth.kind === "agent") {
    return "agent";
  }
  if (auth.kind === "password") {
    return "password:***";
  }
  return "env:DEVOPS_SSH_PASSWORD";
}
