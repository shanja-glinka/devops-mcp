import fs from "node:fs/promises";
import path from "node:path";
import { createHash } from "node:crypto";
import type { CommandExecutor } from "./types.js";
import type { ToolResult } from "./devops-service.js";
import { quoteShellArg, redactSecrets, redactDiagnosticText } from "./utils.js";

export const ALERT_READ_OPERATIONS = [
  "status",
  "settings.get",
  "rules.list",
  "rules.get",
  "destinations.list",
  "events.list",
  "deliveries.list",
];
export const ALERT_WRITE_OPERATIONS = [
  "settings.update",
  "rules.upsert",
  "rules.update",
  "rules.delete",
  "destinations.upsert",
  "destinations.delete",
];
const SECRET_KEYS = new Set([
  "ALERT_AGENT_TELEGRAM_TOKEN",
  "ALERT_AGENT_PROXY_LIST",
  "ALERT_AGENT_API_TOKEN",
  "ALERT_AGENT_API_PORT",
  "OPENOBSERVE_ENDPOINT",
  "OPENOBSERVE_ORG",
  "OPENOBSERVE_LOG_STREAM",
  "OPENOBSERVE_USER",
  "OPENOBSERVE_PASSWORD",
]);

const common = {
  stand: {
    type: "string",
    description: "Exact configured stand; never inferred from alert text.",
  },
  instance: { type: "string", default: "default" },
  prefix: {
    type: "string",
    description:
      "Managed installation prefix; default /opt/alert-agent/INSTANCE.",
  },
  state_dir: {
    type: "string",
    description:
      "Persistent state outside releases; default /var/lib/alert-agent/INSTANCE.",
  },
  python: {
    type: "string",
    description:
      "Python 3.11+ executable (python3 by default), optionally an absolute path.",
  },
  sudo: { type: "boolean" },
};

/** Public tools use bounded domain operations rather than an arbitrary shell bridge. */
export const ALERT_TOOL_DEFINITIONS = [
  {
    name: "alerts.catalog",
    description:
      "Describe standalone alert installation/control operations and secret references. No host mutation.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "alerts.inspect",
    description:
      "Read the installed standalone alert runtime through its CLI. Does not require TgAgent on the target.",
    inputSchema: {
      type: "object",
      properties: {
        ...common,
        operation: { type: "string", enum: ALERT_READ_OPERATIONS },
        arguments: { type: "object" },
      },
      required: ["stand"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      openWorldHint: true,
    },
  },
  {
    name: "alerts.configure",
    description:
      "Change shared alert rules/settings/destinations with revision checks. Requires an operator request, confirm=true and standard safety mode.",
    inputSchema: {
      type: "object",
      properties: {
        ...common,
        operation: { type: "string", enum: ALERT_WRITE_OPERATIONS },
        arguments: { type: "object" },
        confirm: { type: "boolean" },
      },
      required: ["stand", "operation", "arguments", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      openWorldHint: true,
    },
  },
  {
    name: "alerts.install",
    description:
      "Install a reviewed standalone AlertAgent artifact from the local TgAgent submodule onto a selected stand, preserve state, prepare an owned service. Never installs TgAgent or a model runner on the target.",
    inputSchema: {
      type: "object",
      properties: {
        ...common,
        source_dir: { type: "string" },
        profile: {
          type: "string",
          pattern: "^[a-z][a-z0-9_-]{0,62}$",
          description:
            "Profile supported by the reviewed artifact, e.g. host or empty.",
        },
        project: { type: "string" },
        environment: { type: "string" },
        service_user: { type: "string" },
        create_user: { type: "boolean" },
        systemd: { type: "boolean" },
        confirm: { type: "boolean" },
      },
      required: ["stand", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      openWorldHint: true,
    },
  },
  {
    name: "alerts.secrets",
    description:
      "Provision only named runtime environment bindings from this MCP server's approved environment. Values never go to the model, result, logs or CLI arguments. Use a dedicated alert-delivery bot, not a competing poller for an active TgAgent identity.",
    inputSchema: {
      type: "object",
      properties: {
        ...common,
        bindings: { type: "object", additionalProperties: { type: "string" } },
        confirm: { type: "boolean" },
      },
      required: ["stand", "bindings", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      openWorldHint: true,
    },
  },
  {
    name: "alerts.service",
    description:
      "Start, stop or restart only the exact owned AlertAgent systemd instance. Verify status and actual delivery separately.",
    inputSchema: {
      type: "object",
      properties: {
        ...common,
        action: { type: "string", enum: ["start", "stop", "restart"] },
        confirm: { type: "boolean" },
      },
      required: ["stand", "action", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      openWorldHint: true,
    },
  },
  {
    name: "alerts.panel",
    description:
      "Publish the initial AlertAgent panel for an allowed operator in the configured exact chat/topic. Sends one panel, never starts another poller.",
    inputSchema: {
      type: "object",
      properties: {
        ...common,
        actor_id: { type: "string" },
        chat_id: { type: "string" },
        thread_id: { type: "integer", minimum: 1 },
        confirm: { type: "boolean" },
      },
      required: ["stand", "actor_id", "chat_id", "confirm"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      openWorldHint: true,
    },
  },
];

export type AlertAction =
  | "inspect"
  | "configure"
  | "install"
  | "secrets"
  | "service"
  | "panel";

interface AlertTarget {
  stand: string;
  instance: string;
  prefix: string;
  state: string;
  sudo: boolean;
  python: string;
}

function text(value: unknown, fallback = ""): string {
  if (value === undefined) return fallback;
  if (
    typeof value !== "string" ||
    value.length > 4096 ||
    /[\r\n\0]/u.test(value)
  )
    throw new Error("Invalid alert operation string.");
  return value;
}

function object(value: unknown): Record<string, unknown> {
  if (value === undefined) return {};
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw new Error("Alert arguments must be an object.");
  return Object.fromEntries(Object.entries(value));
}

/** Validate host identity and managed paths before opening any remote connection. */
export function alertTarget(args: Record<string, unknown>): AlertTarget {
  const stand = text(args.stand);
  const instance = text(args.instance, "default");
  if (
    !/^[A-Za-z][A-Za-z0-9_-]{0,63}$/u.test(stand) ||
    !/^[a-z][a-z0-9-]{0,47}$/u.test(instance)
  )
    throw new Error("Explicit valid stand and instance are required.");
  const prefix = text(args.prefix, `/opt/alert-agent/${instance}`);
  const state = text(args.state_dir, `/var/lib/alert-agent/${instance}`);
  const python = text(args.python, "python3");
  if (
    !/^(?:\/[A-Za-z0-9_./-]+\/)?python3(?:\.[0-9]+)?$/u.test(python) ||
    python.split("/").includes("..")
  )
    throw new Error("Select a Python executable name or absolute path.");
  for (const item of [prefix, state]) {
    if (
      !/^\/[A-Za-z0-9_./-]+$/u.test(item) ||
      item.split("/").includes("..") ||
      item.split("/").filter(Boolean).length < 2
    )
      throw new Error("Invalid managed AlertAgent path.");
  }
  if (
    prefix === state ||
    state.startsWith(`${prefix}/`) ||
    prefix.startsWith(`${state}/`)
  )
    throw new Error("Alert state must be outside the installation prefix.");
  return { stand, instance, prefix, state, sudo: args.sudo === true, python };
}

/** Reject raw secret values; resolve only explicitly named, bounded bindings server-side. */
export function resolveAlertSecrets(
  value: unknown,
  environment: NodeJS.ProcessEnv,
): Record<string, string> {
  const result: Record<string, string> = {};
  const bindings = object(value);
  const approved = new Set([
    ...SECRET_KEYS,
    ...(environment.ALERT_AGENT_SECRET_REFS ?? "")
      .split(",")
      .map((name) => name.trim())
      .filter(Boolean),
  ]);
  if (
    !Object.keys(bindings).length ||
    Object.keys(bindings).length > SECRET_KEYS.size
  )
    throw new Error("Provide one or more supported alert secret bindings.");
  for (const [key, reference] of Object.entries(bindings)) {
    if (
      !SECRET_KEYS.has(key) ||
      typeof reference !== "string" ||
      !/^[A-Z_][A-Z0-9_]{0,127}$/u.test(reference) ||
      !approved.has(reference)
    )
      throw new Error(
        "Alert secrets accept supported keys and source environment refs approved by ALERT_AGENT_SECRET_REFS only.",
      );
    const secret = environment[reference];
    if (!secret || secret.length > 4096 || /\0/u.test(secret))
      throw new Error(
        `Required server-side binding is unavailable: ${reference}`,
      );
    result[key] = secret;
  }
  return result;
}

async function artifact(
  source: string,
): Promise<{ files: Record<string, string>; digest: string }> {
  const root = path.resolve(source);
  if ((await fs.lstat(root)).isSymbolicLink())
    throw new Error("Alert artifact source must not be a symlink.");
  const files: Record<string, string> = {};
  let size = 0;
  const visit = async (directory: string): Promise<void> => {
    for (const item of await fs.readdir(directory, { withFileTypes: true })) {
      const full = path.join(directory, item.name);
      if (item.isSymbolicLink())
        throw new Error("Alert artifact contains a symlink.");
      if (item.isDirectory() && item.name !== "__pycache__") await visit(full);
      else if (item.isFile() && item.name.endsWith(".py")) {
        const data = await fs.readFile(full);
        size += data.length;
        if (size > 2 * 1024 * 1024 || Object.keys(files).length > 1000)
          throw new Error("Alert artifact exceeds the bounded runtime size.");
        files[path.relative(root, full).split(path.sep).join("/")] =
          data.toString("base64");
      }
    }
  };
  await visit(path.join(root, "alert_agent"));
  for (const name of [
    "README.md",
    "LICENSE",
    "docs/CONTRACT.md",
    "skills/alert-operator/SKILL.md",
  ]) {
    const full = path.join(root, name);
    const stat = await fs.lstat(full).catch(() => null);
    if (stat?.isSymbolicLink())
      throw new Error("Alert artifact guidance must not be a symlink.");
    if (stat?.isFile()) {
      if (stat.size > 131072)
        throw new Error("Alert artifact guidance exceeds the size limit.");
      files[name] = (await fs.readFile(full)).toString("base64");
    }
  }
  for (const required of [
    "alert_agent/__main__.py",
    "alert_agent/install.py",
    "alert_agent/service.py",
    "alert_agent/panel.py",
  ]) {
    if (!files[required])
      throw new Error(`Incomplete AlertAgent source: ${required}`);
  }
  const hash = createHash("sha256");
  for (const [name, data] of Object.entries(files).sort(([a], [b]) =>
    a < b ? -1 : a > b ? 1 : 0,
  )) {
    hash.update(name);
    hash.update("\0");
    hash.update(Buffer.from(data, "base64"));
    hash.update("\0");
  }
  return { files, digest: hash.digest("hex") };
}

const BOOTSTRAP = `import base64,hashlib,json,os,pathlib,pwd,subprocess,sys
assert sys.version_info >= (3,11),'Python 3.11 or newer is required'
payload=json.loads(pathlib.Path(sys.argv[1]).read_text()); opts=json.loads(sys.argv[2]); root=pathlib.Path(sys.argv[1]).parent/'source'; root.mkdir()
files=payload['files']; h=hashlib.sha256()
for name in sorted(files):
 p=pathlib.PurePosixPath(name)
 assert not p.is_absolute() and '..' not in p.parts and (name.startswith('alert_agent/') and name.endswith('.py') or name in ('README.md','LICENSE','docs/CONTRACT.md','skills/alert-operator/SKILL.md'))
 data=base64.b64decode(files[name],validate=True); h.update(name.encode()+b'\\0'+data+b'\\0'); out=root/name;out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(data)
assert h.hexdigest()==payload['digest']
sys.path.insert(0,str(root))
from alert_agent.install import install,safe_directory
from alert_agent.service import AlertService
from alert_agent.profiles import rules_for
safe_directory(opts['prefix']);safe_directory(opts['state'])
user=opts.get('service_user')
if user:
 try:pwd.getpwnam(user)
 except KeyError:
  assert opts.get('create_user') and os.geteuid()==0,'Runtime account must be provisioned explicitly'
  subprocess.run(['useradd','--system','--no-create-home','--shell','/usr/sbin/nologin',user],check=True,capture_output=True)
result=install(opts['prefix'],opts['state'],instance=opts['instance'],service_user=user,systemd_dir='/etc/systemd/system' if opts.get('systemd') else None)
with AlertService(opts['state']) as service:
 settings=service.dispatch('settings.get',{})['settings']
 if settings['revision']==1:service.dispatch('settings.update',{'changes':{'project':opts['project'],'environment':opts['environment']},'expected_revision':1},actor='devops-mcp')
 existing={r['id'] for r in service.dispatch('rules.list',{'limit':100})['rules']}
 for rule in rules_for(opts['profile']):
  if rule['id'] not in existing:service.dispatch('rules.upsert',{'rule':rule},actor='devops-mcp')
install(opts['prefix'],opts['state'],instance=opts['instance'],service_user=user,systemd_dir='/etc/systemd/system' if opts.get('systemd') else None)
print(json.dumps(result))
`;

const PROVISION = `import json,os,pathlib,tempfile,sys
state=pathlib.Path(sys.argv[1]);values=json.loads(pathlib.Path(sys.argv[2]).read_text());path=state/'runtime.env.json'
assert state.is_absolute() and state.is_dir() and not any(p.is_symlink() for p in (path,*path.parents))
existing=json.loads(path.read_text()) if path.exists() else {};assert isinstance(existing,dict);existing.update(values)
fd,tmp=tempfile.mkstemp(dir=state,prefix='.alert-env-')
with os.fdopen(fd,'w') as stream:json.dump(existing,stream);stream.flush();os.fsync(stream.fileno())
os.chmod(tmp,0o600);owner=state.stat();os.chown(tmp,owner.st_uid,owner.st_gid);os.replace(tmp,path)
print(json.dumps({'provisioned':True,'keys':sorted(values)}))
`;

const CONTROL_SERVICE = `import json,pathlib,subprocess,sys
prefix,instance,state,action=sys.argv[1:];root=pathlib.Path(prefix);data=json.loads((root/'installation.json').read_text());unit='alert-agent-'+instance+'.service'
assert data['product']=='alert-agent' and data['instance']==instance and data['unit']==unit and data['state_dir']==state
assert data.get('systemd_dir')=='/etc/systemd/system'
installed=pathlib.Path('/etc/systemd/system')/unit
for entry in (root/'installation.json',root/unit,installed,pathlib.Path(state)):
 assert entry.is_absolute() and not any(p.is_symlink() for p in (entry,*entry.parents))
assert installed.is_file() and (root/unit).is_file() and installed.read_bytes()==(root/unit).read_bytes()
subprocess.run(['systemctl','daemon-reload'],check=True,capture_output=True,timeout=30)
fragment=subprocess.run(['systemctl','show',unit,'--property=FragmentPath','--value'],check=True,capture_output=True,text=True,timeout=10).stdout.strip()
assert fragment==str(installed)
subprocess.run(['systemctl',*(['enable','--now',unit] if action=='start' else [action,unit])],check=True,capture_output=True,timeout=45)
active=subprocess.run(['systemctl','is-active','--quiet',unit],capture_output=True,timeout=10).returncode==0
assert active==(action!='stop')
print(json.dumps({'action':action,'active':active,'unit':unit,'delivery_verified':False}))
`;

/** Bound remote receipts and apply the existing disclosure guard before model output. */
export function safeAlertResult(
  action: AlertAction,
  operation: string,
  value: unknown,
  environment: NodeJS.ProcessEnv,
): unknown {
  const data = object(value);
  const domainKeys: Record<string, string[]> = {
    status: [
      "version",
      "schema_version",
      "settings_revision",
      "rule_count",
      "state_count",
      "pending_count",
      "active_count",
    ],
    "settings.get": ["settings"],
    "settings.update": ["settings"],
    "rules.list": ["rules", "total", "offset", "limit"],
    "rules.get": ["rule", "states", "fields"],
    "rules.upsert": ["rule", "states", "fields"],
    "rules.update": ["rule", "states", "fields"],
    "rules.delete": ["deleted"],
    "destinations.list": ["destinations"],
    "destinations.upsert": ["destination"],
    "destinations.delete": ["deleted"],
    "events.list": ["events"],
    "deliveries.list": ["deliveries"],
  };
  const actionKeys: Partial<Record<AlertAction, string[]>> = {
    install: [
      "installed",
      "changed",
      "product",
      "version",
      "digest",
      "release",
      "state_dir",
      "instance",
      "unit",
      "service_user",
      "env_file",
      "systemd_dir",
      "previous_release",
      "activated",
    ],
    secrets: ["provisioned", "keys"],
    service: ["action", "active", "unit", "delivery_verified"],
    panel: ["opened", "actor_id", "chat_id", "thread_id"],
  };
  const allowed = actionKeys[action] ?? domainKeys[operation];
  if (
    !allowed ||
    !Object.keys(data).length ||
    Object.keys(data).some((key) => !allowed.includes(key))
  )
    throw new Error("Unexpected AlertAgent receipt.");
  const primary = allowed[0];
  if (!(primary in data)) throw new Error("Missing AlertAgent receipt.");
  if (
    (action === "install" && data.installed !== true) ||
    (action === "secrets" && data.provisioned !== true) ||
    (action === "panel" && data.opened !== true)
  )
    throw new Error("Negative AlertAgent receipt.");
  const approvedRefs = new Set(
    (environment.ALERT_AGENT_SECRET_REFS ?? "")
      .split(",")
      .map((name) => name.trim())
      .filter(Boolean),
  );
  const sensitiveValues = Object.entries(environment)
    .filter(
      ([name, raw]) =>
        name !== "ALERT_AGENT_SECRET_REFS" &&
        raw &&
        (approvedRefs.has(name) ||
          (raw.length >= 4 &&
            /password|secret|token|api[_-]?key|credential|proxy_list/i.test(
              name,
            ))),
    )
    .map(([, raw]) => raw as string);
  const clean = (item: unknown): unknown => {
    if (typeof item === "string") {
      let safe = redactDiagnosticText(item);
      for (const secret of sensitiveValues)
        safe = safe.split(secret).join("***");
      return safe;
    }
    if (Array.isArray(item)) return item.map(clean);
    if (item && typeof item === "object")
      return Object.fromEntries(
        Object.entries(item).map(([key, entry]) => [key, clean(entry)]),
      );
    return item;
  };
  return clean(redactSecrets(data));
}

/** Execute a fixed product operation through the MCP's existing stand transport. */
export async function alertOperation(
  action: AlertAction,
  args: Record<string, unknown>,
  dependencies: {
    withStand<T>(
      stand: string,
      run: (ssh: CommandExecutor) => Promise<T>,
    ): Promise<T>;
    workspaceRoot: string;
    environment?: NodeJS.ProcessEnv;
  },
): Promise<ToolResult> {
  const target = alertTarget(args);
  if (action !== "inspect" && args.confirm !== true)
    throw new Error(`alerts.${action} requires confirm=true.`);
  const operation = text(args.operation, "status");
  if (
    (action === "inspect" && !ALERT_READ_OPERATIONS.includes(operation)) ||
    (action === "configure" && !ALERT_WRITE_OPERATIONS.includes(operation))
  )
    throw new Error("Unsupported alert operation for this tool.");
  const argumentsObject = object(args.arguments);
  if (
    ["rules.list", "events.list", "deliveries.list"].includes(operation) &&
    argumentsObject.limit === undefined
  )
    argumentsObject.limit = 5;
  const argumentsJson = JSON.stringify(argumentsObject);
  if (argumentsJson.length > 65536)
    throw new Error("Alert arguments exceed the limit.");
  const serviceAction = text(args.action);
  if (
    action === "service" &&
    !["start", "stop", "restart"].includes(serviceAction)
  )
    throw new Error("Invalid AlertAgent service action.");
  const actor = action === "panel" ? text(args.actor_id) : "";
  const chat = action === "panel" ? text(args.chat_id) : "";
  if (
    action === "panel" &&
    (!/^[1-9][0-9]{0,18}$/u.test(actor) ||
      !/^-?[1-9][0-9]{0,18}$/u.test(chat) ||
      (args.thread_id !== undefined &&
        (!Number.isSafeInteger(args.thread_id) || Number(args.thread_id) <= 0)))
  )
    throw new Error(
      "Panel needs canonical actor/chat IDs and a positive topic ID.",
    );
  let bundle: Awaited<ReturnType<typeof artifact>> | undefined;
  let secrets: Record<string, string> | undefined;
  if (action === "install")
    bundle = await artifact(
      text(
        args.source_dir,
        path.join(dependencies.workspaceRoot, "modules", "alert-agent"),
      ),
    );
  if (action === "secrets")
    secrets = resolveAlertSecrets(
      args.bindings,
      dependencies.environment ?? process.env,
    );
  const profile = text(args.profile, "host");
  const serviceUser =
    args.service_user === undefined ? null : text(args.service_user);
  if (
    action === "install" &&
    (!/^[a-z][a-z0-9_-]{0,62}$/u.test(profile) ||
      (serviceUser !== null && !/^[a-z_][a-z0-9_-]{0,31}$/u.test(serviceUser)))
  )
    throw new Error("Invalid alert profile or runtime account.");
  return dependencies.withStand(target.stand, async (ssh) => {
    const execute = (command: string) =>
      target.sudo
        ? ssh.execWithSudoFallback(command, { timeoutMs: 120_000 })
        : ssh.exec(command, { timeoutMs: 120_000 });
    let temporary = "";
    try {
      let command: string;
      if (action === "install" || action === "secrets") {
        const prepared = await ssh.exec(
          "umask 077; mktemp -d /tmp/devops-mcp-alert.XXXXXX",
        );
        temporary = prepared.stdout.trim();
        if (
          !prepared.ok ||
          !/^\/tmp\/devops-mcp-alert\.[A-Za-z0-9]+$/u.test(temporary)
        )
          throw new Error("Unable to prepare private AlertAgent transfer.");
        const dataPath = `${temporary}/input.json`;
        const scriptPath = `${temporary}/operation.py`;
        await ssh.putContent(
          JSON.stringify(action === "install" ? bundle : secrets),
          dataPath,
        );
        await ssh.putContent(
          action === "install" ? BOOTSTRAP : PROVISION,
          scriptPath,
        );
        if (
          !(
            await ssh.exec(
              `chmod 600 ${quoteShellArg(dataPath)} ${quoteShellArg(scriptPath)}`,
            )
          ).ok
        )
          throw new Error("Unable to protect private AlertAgent transfer.");
        const options = {
          ...target,
          profile,
          project: text(args.project, "Alerts"),
          environment: text(args.environment, "production"),
          service_user: serviceUser,
          create_user: args.create_user === true,
          systemd: args.systemd === true,
        };
        command =
          action === "install"
            ? `${quoteShellArg(target.python)} ${quoteShellArg(scriptPath)} ${quoteShellArg(dataPath)} ${quoteShellArg(JSON.stringify(options))}`
            : `${quoteShellArg(target.python)} ${quoteShellArg(scriptPath)} ${quoteShellArg(target.state)} ${quoteShellArg(dataPath)}`;
      } else if (action === "service") {
        command = `${quoteShellArg(target.python)} -c ${quoteShellArg(CONTROL_SERVICE)} ${[target.prefix, target.instance, target.state, serviceAction].map(quoteShellArg).join(" ")}`;
      } else if (action === "panel") {
        command =
          `${quoteShellArg(`${target.prefix}/bin/alert-agent`)} panel --actor ${quoteShellArg(actor)} --chat ${quoteShellArg(chat)}` +
          (args.thread_id === undefined
            ? ""
            : ` --topic ${quoteShellArg(String(args.thread_id))}`);
      } else {
        const payload = Buffer.from(argumentsJson).toString("base64");
        command = `PYTHONDONTWRITEBYTECODE=1 ${quoteShellArg(`${target.prefix}/bin/alert-agent`)} call ${quoteShellArg(operation)} --json-base64 ${quoteShellArg(payload)}`;
      }
      const result = await execute(command);
      if (!result.ok) {
        let errorCode = "";
        try {
          const parsed = JSON.parse(result.stdout);
          if (
            [
              "CONFLICT",
              "INVALID_ARGUMENT",
              "NOT_FOUND",
              "NOT_CONFIGURED",
              "NOT_INSTALLED",
              "LEASE_EXPIRED",
              "PANEL_NOT_CONFIRMED",
            ].includes(parsed?.error?.code)
          )
            errorCode = ` ${parsed.error.code}.`;
        } catch {
          /* Never echo raw output. */
        }
        return {
          ok: false,
          changed: action !== "inspect",
          summary: `AlertAgent ${action} was not confirmed (exit ${result.code ?? "unknown"}).${errorCode} Inspect this exact installation; secret/provider output was withheld.`,
        };
      }
      let data: unknown = { action: serviceAction, instance: target.instance };
      {
        try {
          data = safeAlertResult(
            action,
            operation,
            JSON.parse(result.stdout),
            dependencies.environment ?? process.env,
          );
        } catch {
          return {
            ok: false,
            changed: action !== "inspect",
            summary:
              "AlertAgent returned an invalid result; acceptance was not established.",
          };
        }
      }
      return {
        ok: true,
        changed: action !== "inspect",
        summary: `AlertAgent ${action} completed for ${target.stand}/${target.instance}.`,
        data,
      };
    } finally {
      if (temporary)
        await execute(`rm -rf -- ${quoteShellArg(temporary)}`).catch(
          () => undefined,
        );
    }
  });
}
