import { constants } from "node:fs";
import fs from "node:fs/promises";
import { domainToASCII } from "node:url";
import { validateStandId } from "./agents-file.js";
import type { ToolResult } from "./devops-service.js";
import type { CommandExecutor, ConnectionConfig } from "./types.js";
import { quoteShellArg } from "./utils.js";

const directory = "/etc/devops-mcp";
const configFile = directory + "/domain-registration.json";
const domainPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:ru|xn--p1ai)$/;
interface Registration {
  stand: string;
  domain: string;
}

export function registrationStand(args: Record<string, unknown>): string {
  if (Object.keys(args).length !== 1 || typeof args.stand !== "string" || args.stand !== args.stand.trim()) {
    throw new Error("domain.registration requires exactly one explicit stand.");
  }
  return validateStandId(args.stand);
}

// Never take the query name, server, port, or alternate configuration path
// from the workspace, a tool argument, incident text or environment variables.
async function readRegistrationPolicy(): Promise<unknown> {
  const parent = await fs.lstat(directory);
  if (
    !parent.isDirectory() ||
    parent.uid !== 0 ||
    parent.mode & 0o022 ||
    (await fs.realpath(directory)) !== directory
  ) {
    throw new Error("Unsafe registration policy directory.");
  }
  const file = await fs.open(configFile, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await file.stat();
    if (!stat.isFile() || stat.uid !== 0 || stat.mode & 0o022 || stat.nlink !== 1 || stat.size > 8192) {
      throw new Error("Unsafe registration policy.");
    }
    return JSON.parse(await file.readFile("utf8"));
  } finally {
    await file.close();
  }
}

export function matchRegistrationPolicy(
  policy: unknown,
  root: string,
  stand: string,
  target: ConnectionConfig,
): Registration | undefined {
  if (!policy || typeof policy !== "object" || Array.isArray(policy)) return;
  const p = policy as Record<string, unknown>;
  if (
    p.version !== 1 ||
    p.projectRoot !== root ||
    p.stand !== stand ||
    target.mode !== "ssh" ||
    p.host !== target.connection.host ||
    p.user !== target.connection.user ||
    p.port !== target.connection.port ||
    typeof p.domain !== "string" ||
    !domainPattern.test(p.domain) ||
    domainToASCII(p.domain) !== p.domain
  )
    return;
  return { stand, domain: p.domain };
}

// Parse on the selected stand. Registry output may include contact details,
// referral servers or arbitrary text. Only a single matching expiry can leave it.
export const WHOIS_PROGRAM = `import socket, sys, re, signal
def deadline(*unused):
    raise TimeoutError()
signal.signal(signal.SIGALRM, deadline)
signal.alarm(8)
domain = sys.stdin.readline(128).strip().lower()
def lookup():
    with socket.create_connection(("whois.tcinet.ru", 43), timeout=5) as conn:
        conn.sendall((domain + "\\r\\n").encode("ascii"))
        data = bytearray()
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > 65536:
                return "LIMIT"
    fields = {}
    for line in data.decode("ascii", "replace").splitlines():
        key, sep, value = line.partition(":")
        if sep and key.lower() in ("domain", "paid-till"):
            fields.setdefault(key.lower(), []).append(value.strip())
    if [v.lower() for v in fields.get("domain", [])] != [domain]:
        return "MISMATCH"
    expiry = fields.get("paid-till", [])
    if len(expiry) != 1 or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", expiry[0]):
        return "NO_DATE"
    return expiry[0]
try:
    result = lookup()
except (TimeoutError, socket.timeout):
    result = "TIMEOUT"
except socket.gaierror:
    result = "DNS"
except ConnectionRefusedError:
    result = "REFUSED"
except OSError:
    result = "UNAVAILABLE"
signal.alarm(0)
print(result)`;

const knownErrors = new Set(["TIMEOUT", "DNS", "REFUSED", "UNAVAILABLE", "LIMIT", "MISMATCH", "NO_DATE"]);
type Probe = (fn: (executor: CommandExecutor) => Promise<ToolResult>) => Promise<ToolResult>;

export async function queryRegistration({ stand, domain }: Registration, probe: Probe): Promise<ToolResult> {
  const facts = { stand, domain, vantage: "stand", provider: "whois.tcinet.ru:43", authenticated: false };
  const failed = (reason: string): ToolResult => ({
    ok: false,
    changed: false,
    summary: "No confirmed registration expiry from the stand.",
    data: { ...facts, observedAt: new Date().toISOString(), error_code: "WHOIS_" + reason },
  });
  try {
    return await probe(async (executor) => {
      const result = await executor.exec("/usr/bin/python3 -I -S -c " + quoteShellArg(WHOIS_PROGRAM), {
        stdin: domain + "\n",
        timeoutMs: 10000,
        maxOutputChars: 128,
      });
      if (result.timedOut) return failed("TIMEOUT");
      if (!result.ok || result.code !== 0) return failed("PROBE_FAILED");
      const paidTill = result.stdout.trim();
      if (knownErrors.has(paidTill)) return failed(paidTill);
      if (
        !/^[1-9]\d{3}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(paidTill) ||
        !Number.isFinite(Date.parse(paidTill)) ||
        new Date(paidTill).toISOString() !== paidTill.slice(0, -1) + ".000Z"
      ) {
        return failed("NO_DATE");
      }
      return {
        ok: true,
        changed: false,
        summary:
          "Registration paid-till from this stand only. Site availability and the monitoring path are untested.",
        data: { ...facts, paidTill, observedAt: new Date().toISOString() },
      };
    });
  } catch {
    return failed("TRANSPORT_FAILED");
  }
}

export async function domainRegistration(
  args: Record<string, unknown>,
  projectRoot: string,
  resolve: (stand: string) => Promise<ConnectionConfig>,
  connect: (target: ConnectionConfig, run: Parameters<Probe>[0]) => Promise<ToolResult>,
): Promise<ToolResult> {
  const stand = registrationStand(args);
  try {
    const policy = await readRegistrationPolicy();
    const target = await resolve(stand);
    const binding = matchRegistrationPolicy(policy, await fs.realpath(projectRoot), stand, target);
    if (binding) return queryRegistration(binding, (run) => connect(target, run));
  } catch {
    // Invalid/absent operator settings and unresolved profiles fail closed.
  }
  return {
    ok: false,
    changed: false,
    summary: "No authorized registration check for this workspace and stand.",
    data: { error_code: "WHOIS_NOT_CONFIGURED" },
  };
}
