import path from "node:path";
import { quoteShellArg } from "./utils.js";
import type { CommandExecutor } from "./types.js";
import type { ToolResult } from "./devops-service.js";

const INSPECT = String.raw`
import json,sys,subprocess,urllib.request,urllib.error,os,pwd,stat,re
p=json.load(sys.stdin)
def protected(value):
 return bool(re.search(r'(?:^|[/_.:@-])(redis(?:-server)?|postgres(?:ql)?|postmaster|mysqld?|mariadb[d]?|mongo[d]?|etcd|consul|patroni|cassandra|vault|keycloak|kube[a-z-]*|docker[d]?|containerd|firewall[a-z-]*|iptables|nftables|sshd?|network[a-z-]*)(?:$|[/_.:@ -])',value.lower()))
def run(argv):
 r=subprocess.run(argv,capture_output=True,text=True,timeout=8)
 if r.returncode: raise RuntimeError('runtime_inspection_failed')
 return r.stdout
try:
 driver=p['driver'];target=p['resource'];ready=False;state='unknown';risk=protected(target)
 if driver=='systemd':
  props=run(['systemctl','show',target,'--property=LoadState','--property=ActiveState']).strip().splitlines()
  props=dict(x.split('=',1) for x in props)
  if props.get('LoadState')!='loaded': raise RuntimeError('runtime_target_not_loaded')
  state=props.get('ActiveState','unknown');ready=state=='active'
  if p.get('autonomous'):
   executable=run(['systemctl','show',target,'--property=ExecStart','--value'])
   hooks=run(['systemctl','show',target,'--property=ExecStartPre','--property=ExecStartPost','--property=ExecStop','--property=ExecStopPost'])
   hooks=dict(x.split('=',1) for x in hooks.strip().splitlines())
   if not all(k in hooks for k in ['ExecStartPre','ExecStartPost','ExecStop','ExecStopPost']): raise RuntimeError('runtime_inspection_failed')
   opaque=bool(re.search(r'(?:path=|/)(?:ba|da|a)?sh(?: |;|$)|\.(?:sh|py|pl)(?: |;|$)',executable))
   risk=risk or protected(executable) or any(v.strip() for v in hooks.values()) or opaque or p.get('action')=='reload'
 elif driver=='docker':
  row=json.loads(run(['docker','inspect',target]))[0]
  state=row['State']['Status'];ready=state=='running'
  risk=risk or protected(row.get('Config',{}).get('Image','')) or any(m.get('RW',False) for m in row.get('Mounts',[]))
  host=row.get('HostConfig',{});risk=risk or bool(host.get('Privileged')) or host.get('PidMode')=='host' or host.get('NetworkMode')=='host' or bool(host.get('CapAdd'))
 else:
  owner=pwd.getpwnam(p['owner']);home=p['pm2Home']
  if os.path.realpath(home)!=home or not stat.S_ISDIR(os.lstat(home).st_mode): raise RuntimeError('pm2_home_not_canonical')
  if os.stat(home).st_uid!=owner.pw_uid: raise RuntimeError('pm2_home_owner_mismatch')
  risk=risk or owner.pw_uid==0
  pidfile=home+'/pm2.pid';s=os.lstat(pidfile)
  if not stat.S_ISREG(s.st_mode) or s.st_uid!=owner.pw_uid: raise RuntimeError('pm2_owner_mismatch')
  pid=int(open(pidfile).read().strip());status=open('/proc/'+str(pid)+'/status').read()
  uid=next(x for x in status.splitlines() if x.startswith('Uid:')).split()[1]
  cmd=open('/proc/'+str(pid)+'/cmdline','rb').read().decode(errors='replace')
  if int(uid)!=owner.pw_uid or 'PM2' not in cmd or 'God Daemon' not in cmd or home not in cmd: raise RuntimeError('pm2_daemon_identity_mismatch')
  rows=json.loads(run(['sudo','-n','-H','-u',p['owner'],'env','PM2_HOME='+p['pm2Home'],'pm2','jlist']))
  rows=[r for r in rows if r.get('name')==target]
  if not rows: raise RuntimeError('runtime_target_not_found')
  risk=risk or any(protected(r.get('pm2_env',{}).get('pm_exec_path','')) for r in rows)
  states=[r.get('pm2_env',{}).get('status') for r in rows];ready=all(x=='online' for x in states);state='online' if ready else 'not_online'
  for row in rows:
   if row.get('pid',0)>0:
    status=open('/proc/'+str(row['pid'])+'/status').read()
    uid=next(x for x in status.splitlines() if x.startswith('Uid:')).split()[1]
    if int(uid)!=owner.pw_uid: raise RuntimeError('pm2_process_owner_mismatch')
 probe=None
 if p.get('probeUrl'):
  try:
   req=urllib.request.Request(p['probeUrl'],method='GET')
   class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None
   with urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect()).open(req,timeout=5) as response: probe=response.status
  except urllib.error.HTTPError as e: probe=e.code
  except (urllib.error.URLError,TimeoutError): probe=0
  ready=ready and probe==200
 print(json.dumps({'inspected':True,'ready':ready,'state':state,'probeStatus':probe,'approvalRequired':bool(risk)}))
except Exception as error:
 codes={'runtime_inspection_failed','runtime_target_not_loaded','pm2_home_not_canonical','pm2_home_owner_mismatch','pm2_owner_mismatch','pm2_daemon_identity_mismatch','runtime_target_not_found','pm2_process_owner_mismatch'}
 reason=str(error) if isinstance(error,RuntimeError) and str(error) in codes else 'runtime_inspection_unavailable_or_identity_mismatch'
 print(json.dumps({'inspected':False,'ready':False,'reason':reason}))
`;

export function runtimeRepairParameters(args: Record<string, unknown>, repair: boolean): Record<string, unknown> {
  const keys = new Set([
    "driver",
    "resource",
    "stand",
    "owner",
    "pm2Home",
    "probeUrl",
    ...(repair ? ["action", "confirm", "failureScope"] : []),
  ]);
  if (
    Object.keys(args).some((k) => !keys.has(k)) ||
    typeof args.driver !== "string" ||
    !["pm2", "systemd", "docker"].includes(args.driver) ||
    typeof args.stand !== "string" ||
    !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(args.stand) ||
    typeof args.resource !== "string" ||
    !/^[A-Za-z][A-Za-z0-9_.@:-]{0,127}$/.test(args.resource) ||
    args.resource === "all"
  )
    throw new Error("Runtime maintenance requires an exact stand and single named resource");
  if (args.driver === "systemd" && !args.resource.endsWith(".service"))
    throw new Error("Use an exact systemd .service unit");
  if (
    repair &&
    args.driver === "systemd" &&
    /^(?:systemd-|dbus\.|ssh(?:d)?\.|network|firewall|reboot\.|halt\.|poweroff\.|shutdown\.|redis|postgres|mongo|mysql|maria|etcd|consul|patroni|vault|keycloak|kube|docker|containerd|cassandra)/i.test(
      args.resource,
    )
  )
    throw new Error("Host-control, network or durable-database service changes require operator approval");
  if (args.driver === "pm2") {
    if (
      typeof args.owner !== "string" ||
      !/^[A-Za-z_][A-Za-z0-9_-]{0,63}$/.test(args.owner) ||
      typeof args.pm2Home !== "string" ||
      args.pm2Home.length > 512 ||
      !path.posix.isAbsolute(args.pm2Home) ||
      path.posix.normalize(args.pm2Home) !== args.pm2Home ||
      args.pm2Home === "/"
    )
      throw new Error("PM2 requires its verified Unix owner and exact PM2 home");
  } else if (args.owner !== undefined || args.pm2Home !== undefined)
    throw new Error("PM2 identity parameters require the PM2 driver");
  if (args.probeUrl !== undefined) {
    if (typeof args.probeUrl !== "string") throw new Error("Readiness probe must be a URL string");
    const u = new URL(args.probeUrl);
    if (
      !["http:", "https:"].includes(u.protocol) ||
      !["127.0.0.1", "[::1]", "localhost"].includes(u.hostname) ||
      u.username ||
      u.password ||
      u.search ||
      u.hash
    )
      throw new Error("Runtime readiness probe must be credential-free stand-local loopback HTTP");
  }
  if (
    repair &&
    (args.confirm !== true ||
      typeof args.action !== "string" ||
      !["restart", "reload"].includes(args.action) ||
      (args.driver === "docker" && args.action !== "restart"))
  )
    throw new Error("Runtime repair requires confirm=true and a supported restart/reload action");
  if (repair && process.env.DEVOPS_ONCALL === "true" && args.driver === "systemd" && args.action === "reload")
    throw new Error("Systemd reload may execute opaque ExecReload; requires operator approval");
  if (
    repair &&
    args.failureScope !== undefined &&
    args.failureScope !== "runtime" &&
    args.failureScope !== "application"
  )
    throw new Error("Use runtime or application failure scope");
  if (repair && args.failureScope === "application" && process.env.DEVOPS_ONCALL !== "true")
    throw new Error("Application failure repair requires a live causal on-call checkpoint");
  return args;
}

async function guard(args: Record<string, unknown>): Promise<string | undefined> {
  if (process.env.DEVOPS_ONCALL !== "true") return undefined;
  if (process.env.DEVOPS_ONCALL_REMEDIATION !== "autonomous")
    throw new Error("Autonomous runtime repair is not enabled by the operator");
  const endpoint = process.env.DEVOPS_RECOVERY_GUARD_URL;
  const token = process.env.DEVOPS_RECOVERY_GUARD_TOKEN;
  if (!endpoint || !token) throw new Error("Live on-call action guard missing");
  const u = new URL(endpoint);
  if (
    u.username ||
    u.password ||
    u.search ||
    u.hash ||
    u.pathname !== "/local/oncall/recovery/check" ||
    (u.protocol !== "https:" &&
      !(u.protocol === "http:" && ["127.0.0.1", "localhost", "[::1]"].includes(u.hostname)))
  )
    throw new Error("Invalid on-call action guard transport");
  const response = await fetch(u, {
    method: "POST",
    redirect: "error",
    signal: AbortSignal.timeout(5000),
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify({
      kind: "autonomous",
      tool: "runtime.repair",
      driver: args.driver,
      resource: args.resource,
      action: args.action,
      failureScope: args.failureScope ?? "runtime",
      stand: args.stand,
      incidentId: process.env.DEVOPS_ONCALL_INCIDENT_ID,
    }),
  });
  const receipt = (await response.json()) as { allowed?: boolean; receiptId?: string; reason?: string };
  if (!response.ok || receipt.allowed !== true || !/^[a-f0-9-]{36}$/.test(receipt.receiptId ?? ""))
    throw new Error(`Autonomous repair denied: ${receipt.reason ?? "guard_unavailable"}`);
  return receipt.receiptId;
}

export async function runtimeMaintenance(
  executor: CommandExecutor,
  args: Record<string, unknown>,
  repair: boolean,
): Promise<ToolResult> {
  const inspect = async (): Promise<Record<string, unknown>> => {
    const r = await executor.execWithSudoFallback(
      `python3 -c ${quoteShellArg(INSPECT)} <<'RUNTIME_PARAMETERS'\n${JSON.stringify({ ...args, autonomous: process.env.DEVOPS_ONCALL === "true" })}\nRUNTIME_PARAMETERS`,
      { timeoutMs: 20000 },
    );
    if (!r.ok) throw new Error("Runtime inspection unavailable");
    return JSON.parse(r.stdout) as Record<string, unknown>;
  };
  const before = await inspect();
  if (!repair)
    return {
      ok: before.inspected === true,
      changed: false,
      summary: "Runtime metadata and bounded readiness probe; no application logs.",
      data: before,
    };
  if (before.inspected !== true || (before.ready === true && args.failureScope !== "application"))
    return {
      ok: false,
      changed: false,
      summary: "Repair not performed: no confirmed current runtime failure.",
      data: { before },
    };
  if (process.env.DEVOPS_ONCALL === "true" && before.approvalRequired === true)
    return {
      ok: false,
      changed: false,
      summary: "Protected or persistent runtime requires an explicit operator decision; no action reserved.",
      data: { before, reason: "operator_approval_required" },
    };
  const receiptId = await guard(args);
  let status = "unknown";
  try {
    const target = quoteShellArg(String(args.resource));
    const command =
      args.driver === "systemd"
        ? `systemctl ${String(args.action)} -- ${target}`
        : args.driver === "docker"
          ? `docker restart -- ${target}`
          : `sudo -n -H -u ${quoteShellArg(String(args.owner))} env PM2_HOME=${quoteShellArg(String(args.pm2Home))} pm2 ${String(args.action)} ${target}`;
    const action = await executor.execWithSudoFallback(command, { timeoutMs: 30000 });
    status = action.timedOut ? "unknown" : action.ok ? "applied" : "failed";
    const after = action.timedOut ? undefined : await inspect();
    return {
      ok: action.ok && after?.ready === true,
      changed: true,
      summary: action.timedOut
        ? "Runtime repair outcome UNKNOWN; do not retry."
        : "Runtime action performed; verify the affected user scenario separately.",
      data: { status, receiptId, before, after },
    };
  } catch {
    return {
      ok: false,
      changed: true,
      summary: "Runtime repair outcome or verification UNKNOWN; do not retry.",
      data: { status, receiptId },
    };
  } finally {
    if (receiptId) {
      try {
        await fetch(process.env.DEVOPS_RECOVERY_GUARD_URL!, {
          method: "POST",
          redirect: "error",
          signal: AbortSignal.timeout(5000),
          headers: {
            authorization: `Bearer ${process.env.DEVOPS_RECOVERY_GUARD_TOKEN}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({ kind: "autonomous_result", receiptId, status }),
        });
      } catch {
        /* Durable authorized receipt remains a no-retry fence. */
      }
    }
  }
}
