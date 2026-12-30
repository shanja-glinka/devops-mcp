import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Store } from '../../watch/store.mjs';
import { Controller } from '../../watch/controller.mjs';
import { Runner } from '../../watch/runner.mjs';
import { defaultConfig, Observability } from '../../watch/observability.mjs';

async function fixture(t) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'devops-watch-correctness-'));
  const cfg = defaultConfig(dir, 'test'); cfg.executionMode = 'local-agent'; cfg.observeOnly = false; cfg.stateDir = path.join(dir, 'state');
  const store = new Store(cfg.stateDir);
  t.after(async () => { store.close(); await fs.rm(dir, { recursive: true, force: true }); });
  const core = { call: async () => ({ ok: true }) };
  const obs = new Observability(cfg, core, store);
  const control = new Controller(cfg, core, store, obs, { sleep: async () => {} });
  return { cfg, store, core, obs, control };
}
const event = (id, extra = {}) => ({ id, kind: 'availability', resource: 'app', severity: 'warning', message: 'app unavailable', ...extra });
const approve = cfg => { cfg.actions = [{ id: 'restart', enabled: true, preapproved: true, kinds: ['availability'], resources: ['app'], tool: 'pm2.restart', args: { process: 'app' }, prechecks: ['before'], postchecks: ['after'], cooldownSeconds: 0, maxPerDay: 3, verifySeconds: 2 }]; };
const lease = row => ({ id: row.id, generation: row.generation, expiresAt: Date.now() + 60000 });
const due = store => store.db.exec("UPDATE incidents SET due=0 WHERE status IN ('queued','monitoring')");
const df = (used, mount = '/') => `Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda 100 ${used} ${100 - used} ${used}% ${mount}\n`;

for (const kind of ['storage-error', 'security-compromise', 'quorum-loss']) {
  test(`prechecks cannot authorize a mutation after concurrent ${kind}`, async t => {
    const f = await fixture(t); approve(f.cfg);
    let release, entered; const precheckEntered = new Promise(resolve => { entered = resolve; });
    f.obs.check = async id => id === 'before' ? new Promise(resolve => { release = resolve; entered(); }) : { ok: true };
    let mutations = 0; f.core.call = async () => { mutations++; return { ok: true }; };
    f.control.ingest(event('down')); const session = lease(f.store.claim());
    const execution = f.control.execute(session, 'restart', 'preapproved');
    await precheckEntered;
    f.control.ingest(event(`barrier:${kind}`, { kind, resource: 'host', severity: 'critical' }));
    release({ ok: true });
    await assert.rejects(execution, /HIGH_RISK_INCIDENT_ACTIVE/);
    assert.equal(mutations, 0);
    assert.equal(f.store.db.prepare('SELECT count(*) AS n FROM actions').get().n, 0);
    assert.equal(f.control.busy, false);
  });
}

for (const kind of ['disk-capacity', 'inode-capacity', 'memory-pressure']) {
  test(`${kind} noise requires measured resource recovery despite healthy HTTP`, async t => {
    const f = await fixture(t);
    // Even a misleading kind/resource on the HTTP check must not replace capacity evidence.
    f.cfg.checks = [{ id: '/', kind, type: 'http', url: 'http://unused.example' }];
    let checks = 0; f.obs.check = async () => { checks++; return { ok: true }; };
    let output = kind === 'memory-pressure' ? 'MemTotal: 1000 kB\nMemAvailable: 50 kB\n' : df(95);
    const commands = [];
    f.core.call = async (tool, args) => { assert.equal(tool, 'ops.run'); commands.push(args.command); return { ok: true, data: { stdout: output } }; };
    const record = f.control.ingest(event(kind, { kind, resource: kind === 'memory-pressure' ? 'host' : '/' }));
    const runner = new Runner(f.cfg, f.control, f.store, f.obs);
    const incident = f.store.incident(record.incidentId);
    assert.equal(await runner.recovered(incident, true), false);
    output = kind === 'memory-pressure' ? 'MemTotal: 1000 kB\nMemAvailable: 500 kB\n' : df(40);
    assert.equal(await runner.recovered(incident, true), true);
    output = 'unavailable'; assert.equal(await runner.recovered(incident, true), false);
    if (kind !== 'memory-pressure') { output = df(40, '/other'); assert.equal(await runner.recovered(incident, true), false); }
    assert.equal(checks, 0);
    assert.ok(commands.every(c => c === (kind === 'memory-pressure' ? 'cat /proc/meminfo' : kind === 'disk-capacity' ? 'df -Pk' : 'df -Pi')));
  });
}

test('exhausted episode verifies recovery without LLM budget and starts a bounded new episode', async t => {
  const f = await fixture(t); approve(f.cfg); f.cfg.checks = [{ id: 'app', kind: 'availability' }];
  let healthy = false, agentCalls = 0, mutations = 0;
  f.obs.check = async id => ({ id, ok: id === 'app' ? healthy : true });
  f.core.call = async () => { mutations++; return { ok: true }; };
  const runner = new Runner(f.cfg, f.control, f.store, f.obs, { agent: async (_cfg, capability, incident) => {
    agentCalls++;
    const session = [...runner.sessions.values()].find(s => s.token === capability.token);
    await f.control.call(session, 'remediation.execute', { actionId: 'restart', reason: 'approved recovery' });
    if (incident.attempts < 3) throw new Error('provider failure after mutation');
    await f.control.call(session, 'incident.report', { outcome: 'monitoring', summary: 'await recovery', evidence: [], next: '' });
  } });
  const first = f.control.ingest(event('outage'));
  for (let i = 0; i < 3; i++) { due(f.store); await runner.dispatchOne(); }
  due(f.store); await runner.dispatchOne();
  assert.equal(agentCalls, 3); assert.equal(mutations, 1);
  assert.equal(f.store.incident(first.incidentId).status, 'escalated');
  assert.equal(f.store.incident(first.incidentId).attempts, 3);
  for (let i = 0; i < 3; i++) {
    f.control.ingest(event(`same-outage:${i}`)); await runner.dispatchOne();
    assert.equal(f.store.incident(first.incidentId).attempts, 3);
    assert.equal(f.store.incident(first.incidentId).status, 'escalated');
  }
  f.cfg.agent.maxRunsPerHour = 1;
  f.control.ingest(event('unverified-recovery', { status: 'resolved' })); await runner.dispatchOne();
  assert.equal(f.store.incident(first.incidentId).status, 'escalated');
  healthy = true;
  f.control.ingest(event('recovery', { status: 'resolved' })); await runner.dispatchOne();
  assert.equal(f.store.incident(first.incidentId).status, 'resolved');
  assert.equal(f.store.incident(first.incidentId).attempts, 3);
  assert.equal(agentCalls, 3); assert.equal(mutations, 1); assert.equal(runner.active, null);
  healthy = false;
  const second = f.control.ingest(event('new-outage'));
  assert.notEqual(second.incidentId, first.incidentId);
  assert.equal(f.store.incident(second.incidentId).attempts, 0);
  await runner.dispatchOne(); // Hourly budget still applies across episodes.
  assert.equal(agentCalls, 3); assert.equal(f.store.incident(second.incidentId).attempts, 0); assert.equal(runner.active, null);
  f.store.set('agentRuns', []); due(f.store); await runner.dispatchOne();
  assert.equal(agentCalls, 4); assert.equal(mutations, 2);
  assert.equal(f.store.db.prepare('SELECT count(*) AS n FROM actions').get().n, 2);
  assert.equal(f.store.incident(second.incidentId).attempts, 1);
});

test('new evidence during independent recovery verification cannot close an exhausted outage', async t => {
  const f = await fixture(t); f.cfg.checks = [{ id: 'app', kind: 'availability' }];
  const record = f.control.ingest(event('down'));
  f.store.db.prepare("UPDATE incidents SET attempts=3,status='escalated' WHERE id=?").run(record.incidentId);
  f.control.ingest(event('recovery', { status: 'resolved' }));
  let release, entered; const checking = new Promise(resolve => { entered = resolve; });
  f.obs.check = async () => new Promise(resolve => { release = resolve; entered(); });
  let agentCalls = 0; const runner = new Runner(f.cfg, f.control, f.store, f.obs, { agent: async () => { agentCalls++; } });
  const dispatch = runner.dispatchOne(); await checking;
  assert.equal(await runner.dispatchOne(), false);
  f.control.ingest(event('down-again')); release({ ok: true }); await dispatch;
  assert.equal(f.store.incident(record.incidentId).status, 'queued');
  assert.equal(f.store.incident(record.incidentId).attempts, 3);
  assert.equal(agentCalls, 0);
});

test('scheduler retains disk warning when model reports noise but only HTTP is healthy', async t => {
  const f = await fixture(t); f.cfg.checks = [{ id: 'http', kind: 'availability' }];
  f.obs.check = async () => ({ ok: true });
  f.core.call = async () => ({ ok: true, data: { stdout: df(95) } });
  const record = f.control.ingest(event('disk-full', { kind: 'disk-capacity', resource: '/' }));
  const runner = new Runner(f.cfg, f.control, f.store, f.obs, { agent: async (_cfg, capability) => {
    const session = [...runner.sessions.values()].find(s => s.token === capability.token);
    await f.control.call(session, 'incident.report', { outcome: 'noise', summary: 'HTTP healthy', evidence: [], next: '' });
  } });
  await runner.dispatchOne();
  assert.equal(f.store.incident(record.incidentId).status, 'monitoring');
  assert.equal(f.store.incident(record.incidentId).attempts, 1);
});

test('fresh healthy observation can close exhausted firing evidence without resetting its attempts', async t => {
  const f = await fixture(t); f.cfg.checks = [{ id: 'app', kind: 'availability' }];
  f.obs.check = async () => ({ ok: true });
  const record = f.control.ingest(event('down'));
  f.store.db.prepare("UPDATE incidents SET attempts=4,status='escalated' WHERE id=?").run(record.incidentId);
  f.control.ingest(event('new-evidence'));
  let calls = 0; const runner = new Runner(f.cfg, f.control, f.store, f.obs, { agent: async () => { calls++; } });
  await runner.dispatchOne();
  assert.equal(f.store.incident(record.incidentId).status, 'resolved');
  assert.equal(f.store.incident(record.incidentId).attempts, 4);
  assert.equal(calls, 0);
});
