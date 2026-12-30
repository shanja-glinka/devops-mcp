import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { createHash } from 'node:crypto';
import { assertRecoveryGuard, recoveryCatalog, recoveryRun } from '../src/recovery.js';
import { oncallBlockReason } from '../src/safety-policy.js';
import { LocalExecutor } from '../src/local-executor.js';

async function fixture() {
  const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'recovery-unit-')));
  await fs.mkdir(path.join(root, '.devops-mcp'));
  await fs.mkdir(path.join(root, 'runbooks'));
  const mark = path.join(root, 'fixed');
  const script = `#!/bin/bash\nprintf ok > '${mark}'\n`;
  await fs.writeFile(path.join(root, 'runbooks', 'repair.sh'), script);
  const server = http.createServer(async (_request, response) => {
    const repaired = await fs.access(mark).then(() => true, () => false);
    response.writeHead(repaired ? 200 : 503); response.end();
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const address = server.address(); assert.ok(address && typeof address !== 'string');
  const url = `http://127.0.0.1:${address.port}/`;
  const p = { id: 'app-repair', title: 'Fixture', stand: 'local', resource: 'app', kinds: ['http-errors'], enabled: true, preapproved: true, stateDir: path.join(root, 'ledger'), prechecks: [{ id: 'app-unhealthy', kind: 'http', url, status: 503 }], postchecks: [{ id: 'app-healthy', kind: 'http', url, status: 200 }], action: { runbook: 'repair.sh', sha256: createHash('sha256').update(script).digest('hex') }, cooldownSeconds: 1, maxAttemptsPerDay: 1, actionTimeoutSeconds: 2, postcheckSamples: 2, postcheckIntervalSeconds: 1 };
  const write = () => fs.writeFile(path.join(root, '.devops-mcp', 'recovery.json'), JSON.stringify({ version: 1, procedures: [p] }));
  await write();
  const executor = new LocalExecutor(30000, 131072);
  const run = (mode: 'inspect' | 'execute', extra = {}) => recoveryRun(root, path.join(root, 'runbooks'), { procedureId: p.id, ...(mode === 'execute' ? { incidentId: 'http:episode-1', reason: 'HTTP 503 remains', confirm: true } : {}), ...extra }, mode, false, (_stand, fn) => fn(executor));
  return { root, p, run, write, mark, cleanup: async () => { await new Promise<void>(resolve => server.close(() => resolve())); await fs.rm(root, { recursive: true, force: true }); } };
}

test('fixed procedure diagnoses, repairs, repeatedly verifies and prevents cross-instance replay/budget bypass', async () => {
  const f = await fixture();
  try {
    assert.equal((await recoveryCatalog(f.root)).length, 1);
    const observed = await f.run('inspect') as { ok: boolean; changed: boolean }; assert.equal(observed.ok, true); assert.equal(observed.changed, false);
    const recovered = await f.run('execute') as { ok: boolean; data: { status: string; postchecks: unknown[] } }; assert.equal(recovered.ok, true); assert.equal(recovered.data.status, 'SUCCEEDED'); assert.equal(recovered.data.postchecks.length, 2);
    const replay = await f.run('execute') as { data: { reason: string } }; assert.equal(replay.data.reason, 'incident_already_attempted');
    await new Promise(resolve => setTimeout(resolve, 1100));
    const budget = await f.run('execute', { incidentId: 'http:episode-2' }) as { data: { reason: string } }; assert.equal(budget.data.reason, 'daily_budget');
    await assert.rejects(f.run('execute', { command: 'ignored' }), /only fixed/);
    await assert.rejects(f.run('execute', { stand: 'other' }), /stand mismatch/);
    await fs.appendFile(path.join(f.root, 'runbooks', 'repair.sh'), '# drift\n');
    await assert.rejects(f.run('execute'), /hash changed/);
  } finally { await f.cleanup(); }
});

test('failed prechecks do not spend budget or invoke action; disabled grants and safety cannot execute', async () => {
  const f = await fixture();
  try {
    f.p.prechecks[0].status = 200; await f.write();
    const result = await f.run('execute') as { changed: boolean; data: { reason: string } };
    assert.equal(result.changed, false); assert.equal(result.data.reason, 'prechecks_failed'); await assert.rejects(fs.access(f.mark));
    f.p.enabled = false; await f.write(); await assert.rejects(f.run('execute'), /not enabled/);
    await assert.rejects(f.run('execute', { confirm: false }), /confirm/);
  } finally { await f.cleanup(); }
});

test('timeout persists UNKNOWN and blocks a different incident or procedure on the same resource', async () => {
  const f = await fixture();
  try {
    const script = '#!/bin/bash\nsleep 5\n'; await fs.writeFile(path.join(f.root, 'runbooks', 'repair.sh'), script);
    f.p.action.sha256 = createHash('sha256').update(script).digest('hex'); f.p.actionTimeoutSeconds = 1; await f.write();
    const result = await f.run('execute') as { changed: boolean; data: { status: string } }; assert.equal(result.changed, true); assert.equal(result.data.status, 'UNKNOWN');
    const next = await f.run('execute', { incidentId: 'different' }) as { data: { reason: string } }; assert.equal(next.data.reason, 'unknown_requires_operator_reconciliation');
  } finally { await f.cleanup(); }
});

test('oncall controls fail closed and all general mutation paths remain blocked', async () => {
  for (const tool of ['ops.apply', 'runbook.run', 'pm2.restart', 'tools.configure', 'workspace.select']) assert.ok(oncallBlockReason(tool, {}, true));
  assert.ok(oncallBlockReason('docker.compose', { action: 'up' }, true));
  assert.equal(oncallBlockReason('recovery.execute', {}, true), null); assert.equal(oncallBlockReason('redis.ping', {}, true), null);
  const old = { ...process.env };
  const f = await fixture();
  try {
    process.env.DEVOPS_ONCALL = 'true'; delete process.env.DEVOPS_RECOVERY_GUARD_URL; delete process.env.DEVOPS_RECOVERY_GUARD_TOKEN;
    await assert.rejects(assertRecoveryGuard((await recoveryCatalog(f.root))[0], 'episode'), /guard missing/);
    const guard = http.createServer((_req, res) => { res.setHeader('content-type', 'application/json'); res.end('{"allowed":false}'); });
    await new Promise<void>(resolve => guard.listen(0, '127.0.0.1', resolve)); const address = guard.address(); assert.ok(address && typeof address !== 'string');
    process.env.DEVOPS_RECOVERY_GUARD_URL = `http://127.0.0.1:${address.port}/`; process.env.DEVOPS_RECOVERY_GUARD_TOKEN = 'fixture';
    await assert.rejects(f.run('execute'), /trusted on-call/);
    await new Promise<void>(resolve => guard.close(() => resolve()));
    await assert.rejects(f.run('execute'), /guard unavailable/);
  } finally { for (const k of Object.keys(process.env)) if (!(k in old)) delete process.env[k]; Object.assign(process.env, old); await f.cleanup(); }
});

test('target-host resource lock serializes concurrent independent runners and records partial action failure', async () => {
  const f = await fixture();
  try {
    const script = `#!/bin/bash\nsleep 1\nprintf ok > '${f.mark}'\nexit 7\n`;
    await fs.writeFile(path.join(f.root, 'runbooks', 'repair.sh'), script); f.p.action.sha256 = createHash('sha256').update(script).digest('hex'); await f.write();
    const outcomes = await Promise.all([f.run('execute'), f.run('execute')]) as Array<{ ok: boolean; changed: boolean; data: { status: string; reason?: string } }>;
    assert.ok(outcomes.some(r => r.data.reason === 'resource_busy'));
    const failed = outcomes.find(r => r.data.status === 'FAILED'); assert.ok(failed); assert.equal(failed.changed, true); assert.equal(failed.ok, false);
    const replay = await f.run('execute') as { data: { reason: string } }; assert.equal(replay.data.reason, 'incident_already_attempted');
  } finally { await f.cleanup(); }
});

test('guard rechecks live controls after staging and preserves trusted deferral codes', async () => {
  const f = await fixture(); const old = { ...process.env }; let calls = 0;
  const guard = http.createServer((req, res) => { assert.equal(req.headers.authorization, 'Bearer fixture'); calls++; res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ allowed: calls === 1, reason: calls === 1 ? 'allowed' : 'project_busy_recovery_deferred' })); });
  try {
    await new Promise<void>(resolve => guard.listen(0, '127.0.0.1', resolve)); const address = guard.address(); assert.ok(address && typeof address !== 'string');
    process.env.DEVOPS_ONCALL = 'true'; process.env.DEVOPS_RECOVERY_GUARD_URL = `http://127.0.0.1:${address.port}/`; process.env.DEVOPS_RECOVERY_GUARD_TOKEN = 'fixture';
    await assert.rejects(f.run('execute'), /project_busy_recovery_deferred/); assert.equal(calls, 2); await assert.rejects(fs.access(f.mark));
  } finally { for (const key of Object.keys(process.env)) if (!(key in old)) delete process.env[key]; Object.assign(process.env, old); await new Promise<void>(resolve => guard.close(() => resolve())); await f.cleanup(); }
});

test('structured signal allowlist is optional for existing operator catalogs and validates explicit grants', async () => {
  const f = await fixture();
  try {
    assert.equal((await recoveryCatalog(f.root))[0].allowedSignals, undefined);
    const catalogFile = path.join(f.root, '.devops-mcp', 'recovery.json');
    await fs.writeFile(catalogFile, JSON.stringify({ version: 1, procedures: [{ ...f.p, allowedSignals: ['http_5xx'] }] }));
    assert.deepEqual((await recoveryCatalog(f.root))[0].allowedSignals, ['http_5xx']);
    for (const allowedSignals of [[], ['http_5xx; restart'], 'http_5xx', ['*']]) {
      await fs.writeFile(catalogFile, JSON.stringify({ version: 1, procedures: [{ ...f.p, allowedSignals }] }));
      await assert.rejects(recoveryCatalog(f.root), /signal allowlist/);
    }
  } finally { await f.cleanup(); }
});

async function deferredFixture() {
  const f = await fixture();
  const action = `#!/bin/bash\nprintf ok > '${f.mark}'\nprintf '%s\\n%s' "$DEVOPS_RECOVERY_ATTEMPT_STARTED_AT" "$DEVOPS_RECOVERY_INCIDENT_ID" > '${path.join(f.root, 'action-context')}'\n`;
  await fs.writeFile(path.join(f.root, 'runbooks', 'repair.sh'), action);
  f.p.action.sha256 = createHash('sha256').update(action).digest('hex');
  const complete = path.join(f.root, 'completion-code');
  const context = path.join(f.root, 'completion-context');
  const script = `#!/bin/bash\nprintf '%s\\n%s' "$1" "$2" > '${context}'\nexit "$(cat '${complete}')"\n`;
  await fs.writeFile(path.join(f.root, 'runbooks', 'completion.sh'), script);
  await fs.writeFile(complete, '10');
  const p = { ...f.p, completion: { runbook: 'completion.sh', sha256: createHash('sha256').update(script).digest('hex') } };
  await fs.writeFile(path.join(f.root, '.devops-mcp', 'recovery.json'), JSON.stringify({ version: 1, procedures: [p] }));
  return { ...f, complete, context };
}

test('deferred action launch is STARTED, prevents duplicate work and reconciles only exact repeated completion proof', async () => {
  const f = await deferredFixture();
  try {
    const started = await f.run('execute') as any;
    assert.equal(started.ok, false); assert.equal(started.data.status, 'STARTED'); assert.equal(started.changed, true);
    assert.equal((await f.run('inspect') as any).data.status, 'STARTED');
    const [startedAt, incident] = (await fs.readFile(f.context, 'utf8')).split('\n');
    assert.ok(Number(startedAt) > Date.now() / 1000 - 60); assert.equal(incident, 'http:episode-1');
    assert.equal(await fs.readFile(path.join(f.root, 'action-context'), 'utf8'), `${startedAt}\n${incident}`);
    assert.equal((await f.run('execute', { incidentId: 'other' }) as any).data.reason, 'unknown_requires_operator_reconciliation');
    await fs.writeFile(f.complete, '0');
    const complete = await f.run('inspect') as any;
    assert.equal(complete.data.status, 'SUCCEEDED'); assert.equal(complete.ok, true); assert.equal(complete.changed, false);
    assert.equal(complete.data.completionChecks.length, 2);
    const historical = await f.run('inspect') as any;
    assert.equal(historical.data.status, 'INSPECTED'); assert.equal(historical.data.lastAttempt.status, 'SUCCEEDED');
    assert.equal(historical.ok, false); // current unhealthy precondition no longer holds; history is not new proof
    assert.equal((await f.run('execute') as any).data.reason, 'incident_already_attempted');
  } finally { await f.cleanup(); }
});

test('deferred completion unavailable remains pending; proven failed job is never recovered', async () => {
  const f = await deferredFixture();
  try {
    await f.run('execute');
    await fs.writeFile(f.complete, '1');
    const missing = await f.run('inspect') as any;
    assert.equal(missing.data.status, 'STARTED'); assert.equal(missing.data.reason, 'completion_probe_unavailable');
    await fs.writeFile(f.complete, '20');
    const failed = await f.run('inspect') as any;
    assert.equal(failed.data.status, 'FAILED'); assert.equal(failed.ok, false);
    await fs.writeFile(f.complete, '0');
    assert.equal((await f.run('inspect') as any).data.lastAttempt.status, 'FAILED');
  } finally { await f.cleanup(); }
});

test('reviewed script probes are pinned and fixed; caller cannot select or replace probe content', async () => {
  const f = await fixture();
  try {
    const probe = '#!/bin/bash\nexit 0\n';
    await fs.writeFile(path.join(f.root, 'runbooks', 'probe.sh'), probe);
    const p = { ...f.p, prechecks: [{ id: 'fixed-precheck', kind: 'runbook', runbook: 'probe.sh', sha256: createHash('sha256').update(probe).digest('hex') }] };
    await fs.writeFile(path.join(f.root, '.devops-mcp', 'recovery.json'), JSON.stringify({ version: 1, procedures: [p] }));
    assert.equal((await f.run('inspect') as any).ok, true);
    await assert.rejects(f.run('inspect', { probeContents: {} }), /only fixed/);
    await fs.appendFile(path.join(f.root, 'runbooks', 'probe.sh'), '# drift');
    await assert.rejects(f.run('inspect'), /hash changed/);
    p.prechecks[0].runbook = '../escape.sh';
    await fs.writeFile(path.join(f.root, '.devops-mcp', 'recovery.json'), JSON.stringify({ version: 1, procedures: [p] }));
    await assert.rejects(recoveryCatalog(f.root), /reviewed recovery probe/);
  } finally { await f.cleanup(); }
});

test('deferred launch acknowledgement failure quarantines attempt and changed proof cannot certify an earlier launch', async () => {
  const f = await deferredFixture();
  try {
    const catalogFile = path.join(f.root, '.devops-mcp', 'recovery.json');
    const catalog = JSON.parse(await fs.readFile(catalogFile, 'utf8'));
    catalog.procedures[0].postchecks[0].status = 503;
    await fs.writeFile(catalogFile, JSON.stringify(catalog));
    assert.equal((await f.run('execute') as any).data.status, 'UNKNOWN');
    assert.equal((await f.run('execute', { incidentId: 'another' }) as any).data.reason, 'unknown_requires_operator_reconciliation');
  } finally { await f.cleanup(); }
  const g = await deferredFixture();
  try {
    await g.run('execute');
    const catalogFile = path.join(g.root, '.devops-mcp', 'recovery.json');
    const catalog = JSON.parse(await fs.readFile(catalogFile, 'utf8'));
    const altered = '#!/bin/bash\nexit 0\n';
    await fs.writeFile(path.join(g.root, 'runbooks', 'completion.sh'), altered);
    catalog.procedures[0].completion.sha256 = createHash('sha256').update(altered).digest('hex');
    await fs.writeFile(catalogFile, JSON.stringify(catalog));
    const receipt = await g.run('inspect') as any;
    assert.equal(receipt.data.status, 'STARTED');
    assert.equal(receipt.data.reason, 'reviewed_procedure_changed_requires_reconciliation');
  } finally { await g.cleanup(); }
});
