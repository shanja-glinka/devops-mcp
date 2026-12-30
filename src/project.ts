import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";
import { promisify, isDeepStrictEqual } from "node:util";
import { randomUUID } from "node:crypto";

import * as TOML from "@iarna/toml";
import { inspectFile, protectProject } from "../scripts/project-files.mjs";
import { normalizeSshHostFingerprint } from "./ssh-host-key.js";
import { loadLocalConfig } from "./local-config.js";

const exec = promisify(execFile);
const get = (s: Map<string, string | boolean>, key: string) =>
  String(s.get("--" + key) || "");
const valid = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/;
export class SetupError extends Error {}

export async function planProfile(flags: Map<string, string | boolean>) {
  const alias = get(flags, "ssh");
  const name = get(flags, "stand") || alias;
  if (
    !valid.test(name) ||
    ["constructor", "prototype", "default"].includes(name)
  )
    throw new SetupError(
      "Choose --stand NAME using letters, numbers, underscores or hyphens.",
    );
  let host = get(flags, "host"),
    user = get(flags, "user"),
    port = Number(get(flags, "port") || "22");
  if (alias) {
    if (!/^[\w][\w.-]*$/.test(alias) || host || user || flags.has("--port"))
      throw new SetupError(
        "Use either --ssh ALIAS or --host HOST --user USER [--port PORT].",
      );
    // OpenSSH resolves the operator's trusted client config without opening a session.
    const { stdout } = await exec("ssh", ["-G", "--", alias], {
      timeout: 10000,
    });
    const options = new Map(
      stdout
        .split("\n")
        .map((line) => [line.split(" ")[0], line.slice(line.indexOf(" ") + 1)]),
    );
    if (
      ["proxyjump", "proxycommand", "hostkeyalias"].some(
        (k) => options.has(k) && options.get(k) !== "none",
      )
    )
      throw new SetupError(
        "This SSH alias requires routing or host key options that cannot be imported. Use a directly reachable host.",
      );
    host = options.get("hostname") || "";
    user = options.get("user") || "";
    port = Number(options.get("port"));
  }
  if (
    !host ||
    !user ||
    /[\s\0]/.test(host + user) ||
    !Number.isInteger(port) ||
    port < 1 ||
    port > 65535
  )
    throw new SetupError("Provide a valid SSH host, user and port.");
  const env = get(flags, "password-env");
  const key = get(flags, "identity");
  if ((env && key) || (env && !/^[A-Za-z_][A-Za-z_0-9]*$/.test(env)))
    throw new SetupError(
      "Supply either --identity FILE or --password-env NAME. Omit both for SSH agent authentication.",
    );
  const auth = key
    ? "key:" + (await fs.realpath(key))
    : env
      ? "env:" + env
      : "agent";
  const pin = get(flags, "fingerprint");
  return {
    name,
    profile: {
      execution: "ssh",
      host,
      user,
      port,
      auth,
      ...(pin ? { hostFingerprint: normalizeSshHostFingerprint(pin) } : {}),
    },
  };
}

type Data = Record<string, any>;
async function prepareEdit(
  root: string,
  relative: string,
  keys: string[],
  value: Data,
) {
  const file = path.join(root, relative);
  const old = (await inspectFile(file))
    ? await fs.readFile(file, "utf8")
    : null;
  const json = relative.endsWith(".json");
  const doc: Data =
    old === null ? {} : json ? JSON.parse(old) : TOML.parse(old);
  const validObject = (v: unknown) =>
    typeof v === "object" && v !== null && !Array.isArray(v);
  if (!validObject(doc))
    throw new SetupError("Expected a configuration object in " + relative);
  const [section, name] = keys;
  const existing = doc[section];
  if (existing !== undefined && !validObject(existing))
    throw new SetupError("Expected an object for " + section);
  const oldValue = existing?.[name];
  if (oldValue !== undefined) {
    if (!isDeepStrictEqual(JSON.parse(JSON.stringify(oldValue)), value))
      throw new SetupError(
        "A different entry already exists in " +
          relative +
          ". Reconcile it before setup.",
      );
    return null;
  }
  const patch = { [section]: { [name]: value } };
  const next = json
    ? JSON.stringify(
        { ...doc, [section]: { ...existing, [name]: value } },
        null,
        2,
      ) + "\n"
    : (old ? old.trimEnd() + "\n\n" : "") +
      TOML.stringify(patch as TOML.JsonMap);
  if (!json) TOML.parse(next);
  return async () => {
    await fs.mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
    await inspectFile(path.dirname(file), true);
    if (old === null)
      return fs.writeFile(file, next, { flag: "wx", mode: 0o600 });
    const temp = path.join(
      path.dirname(file),
      ".devops-mcp-" + randomUUID() + ".tmp",
    );
    await fs.writeFile(temp, next, { flag: "wx", mode: 0o600 });
    try {
      if (
        !(await inspectFile(file)) ||
        (await fs.readFile(file, "utf8")) !== old
      )
        throw new SetupError("Configuration changed during setup. Retry.");
      await fs.rename(temp, file);
    } finally {
      await fs.rm(temp, { force: true });
    }
  };
}

export async function initProject(
  root: string,
  entry: string,
  flags: Map<string, string | boolean>,
) {
  const client = get(flags, "client") || "none";
  if (!["none", "both", "codex", "claude"].includes(client))
    throw new SetupError("Use --client codex, claude or both.");
  const { name, profile } = await planProfile(flags);
  const codex = ["both", "codex"].includes(client),
    claude = ["both", "claude"].includes(client);
  const cc = ".codex/config.toml",
    mc = ".mcp.json",
    config = ".devops-mcp/config.toml";
  await protectProject(root, [...(codex ? [cc] : []), ...(claude ? [mc] : [])]);
  await inspectFile(path.join(root, config));
  const old = path.join(root, "AGENTS.local.md");
  if (
    (await inspectFile(old)) &&
    (await fs.readFile(old, "utf8"))
      .split(/\r?\n/)
      .some((line) => line.trimStart().startsWith("SSH_HOST__" + name + "="))
  )
    throw new SetupError(
      "This stand already has a private profile. Choose another name or use the existing profile.",
    );
  const inherited = (await loadLocalConfig(root)).stands?.[name];
  if (
    inherited &&
    !isDeepStrictEqual(JSON.parse(JSON.stringify(inherited)), profile)
  )
    throw new SetupError(
      "A different SSH profile already uses this name. Choose another --stand.",
    );
  const common = {
    command: process.execPath,
    args: [entry],
    env: { DEVOPS_WORKSPACE_ROOT: root },
  };
  const plans = [
    await prepareEdit(root, config, ["stands", name], profile),
    codex &&
      (await prepareEdit(root, cc, ["mcp_servers", "devops-mcp"], {
        ...common,
        env_vars: ["SSH_AUTH_SOCK"],
      })),
    claude &&
      (await prepareEdit(root, mc, ["mcpServers", "devops-mcp"], {
        type: "stdio",
        ...common,
      })),
  ];
  for (const plan of plans) if (plan) await plan();
  return {
    stand: name,
    client,
    auth: profile.auth.split(":")[0],
    pinned: !!profile.hostFingerprint,
  };
}
