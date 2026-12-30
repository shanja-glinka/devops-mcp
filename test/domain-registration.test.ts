import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import test from "node:test";
import {
  matchRegistrationPolicy, queryRegistration, registrationStand, WHOIS_PROGRAM
} from "../src/domain-registration.js";
import { oncallBlockReason, safetyBlockReason } from "../src/safety-policy.js";
import { TOOL_GROUPS } from "../src/tool-registry.js";
import type { CommandExecutor, ConnectionConfig, RemoteCommandResult } from "../src/types.js";

const projectRoot = "/work/fixture";
const target: ConnectionConfig = {
  mode: "ssh", auth: { kind: "agent" }, connection: { host: "stand.test", port: 22, user: "svc" }
};
const check = { stand: "production", domain: "example.ru" };
const policy = { version: 1, projectRoot, ...check, ...target.connection };

test("only explicit stand is accepted and on-call and read-only policies remain intact", () => {
  assert.equal(registrationStand({ stand: "production" }), "production");
  for (const invalid of [{}, { stand: "" }, { stand: "production " }, { stand: "p\nq" }, { stand: ".." },
    { stand: "production", domain: "another.ru" }, { stand: "production", command: "true" },
    { stand: "production", sudo: true }, { stand: "production", endpoint: "other.test" }]) {
    assert.throws(() => registrationStand(invalid));
  }
  assert.ok(TOOL_GROUPS.core.includes("domain.registration"));
  assert.equal(safetyBlockReason("read-only", "domain.registration"), null);
  assert.equal(oncallBlockReason("domain.registration", {}, true), null);
  for (const tool of ["ops.exec", "runbook.run", "stand.select", "safety.configure"]) {
    assert.ok(oncallBlockReason(tool, {}, true));
  }
});

test("operator policy binds one canonical workspace, identity, host, port, SSH stand and second-level RU or xn--p1ai domain", () => {
  const match = (p: unknown, connection = target) => matchRegistrationPolicy(p, projectRoot, check.stand, connection);
  assert.deepEqual(match(policy), check);
  assert.equal(match({ ...policy, domain: "xn--e1afmkfd.xn--p1ai" })?.domain, "xn--e1afmkfd.xn--p1ai");
  for (const patch of [
    { version: 2 }, { projectRoot: "/other" }, { stand: "stage" }, { host: "other.test" }, { port: 2222 }, { user: "admin" }
  ]) assert.equal(match({ ...policy, ...patch }), undefined);
  for (const domain of ["a.example.ru", "example.com", "x-.ru", "xn--.ru", "-x.ru", "example.ru\r\nother.ru", "example.ru\n", "a".repeat(64) + ".ru", "a.ru:43"]) {
    assert.equal(match({ ...policy, domain }), undefined);
  }
  assert.equal(match(policy, { ...target, mode: "local" }), undefined);
  assert.equal(match(null), undefined);
});

// Run the actual isolated Python program with an in-memory registry peer.
function lookup(text: string, failure = ""): string {
  const prelude = `import socket
class Peer:
    def __init__(self):
        self.body = ${JSON.stringify(text)}.encode()
    def __enter__(self): return self
    def __exit__(self, *exc): return False
    def sendall(self, query): assert query == b"example.ru\\r\\n"
    def recv(self, size):
        chunk, self.body = self.body[:size], self.body[size:]
        return chunk
def connect(to, timeout):
    assert to == ("whois.tcinet.ru", 43) and timeout == 5
    ${failure || 'return Peer()'}
socket.create_connection = connect
`;
  return execFileSync("python3", ["-I", "-S", "-c", prelude + WHOIS_PROGRAM],
    { input: "example.ru\n", encoding: "utf8", timeout: 5000 }).trim();
}

const date = "2027-10-28T07:05:04Z";
const reply = "domain: EXAMPLE.RU\r\npaid-till: " + date + "\r\n";
test("no referrals, contact output, mismatches, missing or ambiguous dates, response overrun or timeout", () => {
  assert.equal(lookup(reply + "phone: PRIVATE\r\nrefer: elsewhere.test"), date);
  assert.equal(lookup(reply.replace("EXAMPLE", "ANOTHER")), "MISMATCH");
  assert.equal(lookup(reply + reply), "MISMATCH");
  assert.equal(lookup(reply + "paid-till: ???\r\n"), "NO_DATE");
  assert.equal(lookup(reply.replace(date, "")), "NO_DATE");
  assert.equal(lookup(reply + "x".repeat(65537)), "LIMIT");
  assert.equal(lookup("", "raise TimeoutError()"), "TIMEOUT");
  assert.equal(lookup("", "raise socket.gaierror()"), "DNS");
  assert.equal(lookup("", "raise ConnectionRefusedError()"), "REFUSED");
});

test("only the fixed non-root command runs, never expose raw stdout, stderr or profile strings", async () => {
  const run = (stdout: string, overrides: Partial<RemoteCommandResult> = {}) => queryRegistration(check, fn => fn({
    exec: async (command, options) => {
      assert.match(command, /^\/usr\/bin\/python3 -I -S -c /);
      assert.ok(!command.includes(check.domain));
      assert.deepEqual(options, { stdin: "example.ru\n", timeoutMs: 10000, maxOutputChars: 128 });
      return { command, stdout, stderr: "PRIVATE", code: 0, ok: true, durationMs: 1, timedOut: false, ...overrides };
    }
  } as CommandExecutor));
  const result = await run(date + "\n");
  assert.equal(result.ok, true);
  assert.equal(result.changed, false);
  assert.equal((result.data as any).paidTill, date);
  assert.equal((result.data as any).authenticated, false);
  assert.ok(!JSON.stringify(result).includes("PRIVATE"));
  for (const failure of [
    await run(date + "\nPRIVATE"), await run("2027-02-29T00:00:00Z"),
    await run(date, { timedOut: true }), await run(date, { code: 1 }), await run("REFUSED"),
    await queryRegistration(check, async () => { throw new Error("PRIVATE"); })
  ]) {
    assert.equal(failure.ok, false);
    assert.equal(failure.changed, false);
    assert.equal((failure.data as any).paidTill, undefined);
    assert.ok(!JSON.stringify(failure).includes("PRIVATE"));
  }
});
