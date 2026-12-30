import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { Store, acquireLock, digest, redact } from '../../watch/store.mjs';
import { defaultConfig, loadConfig, Observability, parseDf, parseMemory, httpCheck, safeLogPath } from '../../watch/observability.mjs';
import { Controller, TOOLS } from '../../watch/controller.mjs';
import { Runner } from '../../watch/runner.mjs';
import { agentEnvironment, agentLaunch } from '../../watch/agent.mjs';
import { McpClient } from '../../watch/rpc.mjs';
const exec = promisify(execFile);

async function fixture(t) {
  // A checkout under macOS TMPDIR resolves through /private. The file adapter
  // intentionally refuses those paths. Keep the synthetic log outside the checkout.
  const base = await fs.realpath(process.platform === 'darwin' ? os.homedir() : os.tmpdir());
  const dir = await fs.mkdtemp(path.join(base, 'devops-watch-test-'));
  const cfg = defaultConfig(dir, 'test'); cfg.executionMode = 'local-agent'; cfg.observeOnly = false; cfg.stateDir = path.join(dir, 'state'); cfg.ingress.port = 0; cfg.discover = { nginx: false, pm2: false }; cfg.sources = []; cfg.allowedLogRoots = [dir]; cfg.thresholds.consecutiveSamples = 1;
  const store = new Store(cfg.stateDir);
  t.after(async () => { store.close(); await fs.rm(dir, { recursive: true, force: true }); });
  const core = { async call(tool, args) {
    if (tool !== 'ops.run') return { ok: true, data: { name: tool } };
    if (process.platform === 'darwin' && args.command.startsWith("stat -Lc '%d:%i:%s' -- '")) {
      const file = args.command.slice("stat -Lc '%d:%i:%s' -- '".length, -1); const stat = await fs.stat(file);
      return { ok: true, data: { stdout: `${stat.dev}:${stat.ino}:${stat.size}\n`, stderr: '' } };
    }
    const { stdout, stderr } = await exec('sh', ['-c', args.command], { timeout: 1000, maxBuffer: 100000 });
    return { ok: true, data: { stdout, stderr } };
  } };
  const obs = new Observability(cfg, core, store); const control = new Controller(cfg, core, store, obs, { sleep: async () => {} });
  return { dir, cfg, store, core, obs, control };
}
function event(id = 'a', extra = {}) { return { id, source: 'test', kind: 'availability', resource: 'app', severity: 'warning', message: 'test incident', observedAt: Date.now(), ...extra }; }
function snapshot(extra = {}) { return { observedAt: Date.now(), sources: [], evidence: [], checks: [], signals: { filesystems: [{ mount: '/', usedPercent: 20 }], inodes: [{ mount: '/', usedPercent: 20 }], memoryAvailablePercent: 70 }, ...extra }; }
function session(store, payload) { const r = store.claim(); assert.equal(r.id, payload.incidentId); return { id: r.id, generation: r.generation, expiresAt: Date.now() + 60000 }; }
function action(cfg) { cfg.actions = [{ id: 'restart', enabled: true, preapproved: true, kinds: ['availability'], resources: ['app'], tool: 'pm2.restart', args: { process: 'app' }, prechecks: ['before'], postchecks: ['after'], cooldownSeconds: 60, maxPerDay: 2, verifySeconds: 2 }]; }

test('resource parsers reject unavailable measurements', () => {
  assert.equal(parseMemory('MemTotal: 1000 kB\nMemAvailable: 200 kB'), 20);
  assert.throws(() => parseMemory('MemTotal: 1000 kB'));
  assert.deepEqual(parseDf('Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda 100 80 20 80% /srv data'), [{ filesystem: '/dev/vda', total: 100, available: 20, usedPercent: 80, mount: '/srv data' }]);
  assert.throws(() => parseDf('no data'));
});
test('secrets redacted recursively, not treated as instructions', () => {
  assert.equal(redact({ token: 'abc', message: 'password=xyz' }).token, '[REDACTED]');
  assert.equal(redact('password=xyz'), 'password=[REDACTED]');
});
test('exclusive lock refuses a second live runner', async t => {
  const f = await fixture(t); const unlock = acquireLock(f.cfg.stateDir); assert.throws(() => acquireLock(f.cfg.stateDir), /RUNNER_ALREADY_RUNNING/); unlock();
});
test('cursor/evidence/pending work commit together and survive reopening', async t => {
  const f = await fixture(t); const id = f.store.batch('s', { offset: 123 }, { records: [], gaps: [] });
  const other = new Store(f.cfg.stateDir); assert.equal(other.get('cursor:s').offset, 123); assert.equal(other.pendingBatches()[0].id, id); other.close();
});
test('transaction rollback does not advance cursor', async t => {
  const f = await fixture(t); assert.throws(() => f.store.tx(() => { f.store.set('cursor:s', 20); throw Error('crash'); })); assert.equal(f.store.get('cursor:s'), null);
});
test('duplicate deliveries do not create new generations', async t => {
  const f = await fixture(t); const a = f.store.ingest(event()); assert.equal(f.store.ingest(event()), null); assert.equal(f.store.incident(a.incidentId).generation, 1);
});
test('new episode after recovery gets a new action identity', async t => {
  const f = await fixture(t); const a = f.store.ingest(event()); f.store.finish(a.incidentId, 1, 'resolved', {}); const b = f.store.ingest(event('b')); assert.notEqual(a.incidentId, b.incidentId);
});
test('new evidence arriving during investigation cannot be lost by old report', async t => {
  const f = await fixture(t); const a = f.store.ingest(event()); f.store.claim(); f.store.ingest(event('b')); f.store.finish(a.incidentId, 1, 'resolved', {}); assert.equal(f.store.incident(a.incidentId).status, 'queued');
});
test('file adapter rejects sensitive paths even under an allowed log root', () => {
  for (const dir of ['/private/tmp', '/logs/.ssh', '/logs/credentials', '/logs/secrets']) {
    assert.equal(safeLogPath(path.join(dir, 'service.log'), [dir]), false);
  }
  assert.equal(safeLogPath('/logs/application/service.log', ['/logs/application']), true);
});

test('file adapter: UTF8, incomplete records and incremental read', async t => {
  const f = await fixture(t); const file = path.join(f.dir, 'events.log'); await fs.writeFile(file, 'première\nsecond');
  const source = { id: 'file', type: 'file', path: file, fromBeginning: true };
  const a = await f.obs.file(source, null); assert.equal(a.records.length, 1); assert.equal(a.cursor.offset, Buffer.byteLength('première\n'));
  assert.equal((await f.obs.file(source, a.cursor)).records.length, 0);
  await fs.appendFile(file, '\nthird\n'); const b = await f.obs.file(source, a.cursor); assert.deepEqual(b.records.map(r => r.text), ['second', 'third']);
});
test('raw-byte accounting is not broken by redacted secrets', async t => {
  const f = await fixture(t); const original = f.core.call.bind(f.core);
  f.core.call = async (name, args) => { const result = await original(name, args); result.data.stdout = redact(result.data.stdout); return result; };
  const file = path.join(f.dir, 'events.log'); const text = 'password=a\nnext\n'; await fs.writeFile(file, text);
  const result = await f.obs.file({ id: 's', path: file, fromBeginning: true }, null); assert.equal(result.cursor.offset, Buffer.byteLength(text));
});
test('rotation produces explicit gap, not empty healthy result', async t => {
  const f = await fixture(t); const file = path.join(f.dir, 'log'); await fs.writeFile(file, 'old\n'); const source = { id: 's', path: file, fromBeginning: true };
  const a = await f.obs.file(source, null); await fs.rename(file, file + '.1'); await fs.writeFile(file, 'new\n'); const b = await f.obs.file(source, a.cursor);
  assert.match(b.gaps.join(), /rotation/); assert.equal(b.records[0].text, 'new');
});
test('initial file history is explicitly not claimed', async t => {
  const f = await fixture(t); const file = path.join(f.dir, 'log'); await fs.writeFile(file, 'old\n'); const a = await f.obs.file({ id: 's', path: file }, null); assert.deepEqual(a.gaps, ['initial-history-not-ingested']); assert.equal(a.records.length, 0);
});
test('oversized record is surfaced as a gap and does not wedge cursor', async t => {
  const f = await fixture(t); const file = path.join(f.dir, 'log'); await fs.writeFile(file, 'x'.repeat(5000) + '\nnext\n'); const source = { id: 's', path: file, fromBeginning: true };
  const a = await f.obs.file(source, null); assert.equal(a.cursor.offset, 4096); const b = await f.obs.file(source, a.cursor); assert.deepEqual(b.records.map(r => r.text), ['next']);
});
test('unreadable source remains an error; missing data cannot resolve disk alert', async t => {
  const f = await fixture(t); f.control.evaluate(snapshot({ signals: { filesystems: [{ mount: '/', usedPercent: 99 }], inodes: [], memoryAvailablePercent: 70 } }));
  f.control.evaluate(snapshot({ signals: { filesystems: null, inodes: [], memoryAvailablePercent: 70 } }));
  assert.equal(f.store.get('rule:disk:/').active, true);
});
test('pending pre-crash log batch is evaluated after restart', async t => {
  const f = await fixture(t); const id = f.store.batch('kernel', null, { records: [{ id: 'io1', text: 'Buffer I/O error' }], gaps: [] });
  f.control.evaluate(snapshot()); assert.equal(f.store.pendingBatches().length, 0); assert.equal(f.store.summary().incidents[0].kind, 'storage-error'); assert.ok(f.store.evidence(id));
});
test('JSON nginx logs parsed; scan noise does not become an incident', async t => {
  const f = await fixture(t); f.store.batch('nginx', null, { records: [{ id: 'a', text: 'Failed password for invalid user' }, ...Array.from({ length: 6 }, (_, i) => ({ id: String(i), text: JSON.stringify({ status: 502 }) }))], gaps: [] });
  const e = f.control.evaluate(snapshot()); assert.equal(e.length, 1); assert.equal(e[0].kind, 'http-errors'); assert.doesNotMatch(e[0].message, /DDoS/);
});
test('journal cursor is taken from complete records only', async t => {
  const f = await fixture(t); f.obs.command = async () => JSON.stringify({ __CURSOR: 'abc', __REALTIME_TIMESTAMP: String(Date.now() * 1000), MESSAGE: 'hello' }) + '\n{"incomplete":';
  const r = await f.obs.journal({ id: 'journal' }, null); assert.equal(r.cursor.cursor, 'abc'); assert.equal(r.records.length, 1);
});
test('MCP tool schemas reject unknown arguments and privileged tools', async t => {
  const f = await fixture(t); const s = session(f.store, f.store.ingest(event()));
  await assert.rejects(f.control.call(s, 'safety.configure', { mode: 'standard' }), /TOOL_DENIED/);
  await assert.rejects(f.control.call(s, 'observability.read', { command: 'rm -rf' }), /ARGUMENT_NOT_ALLOWED/);
  await assert.rejects(f.control.call(s, 'devops.inspect', { tool: 'ops.apply' }), /ARGUMENT_ENUM/);
  await assert.rejects(f.control.call(s, 'devops.inspect', { tool: 'system.health', args: { stand: 'other' } }), /CROSS_STAND/);
});
test('agent cannot grant itself permissions via alert payload', async t => {
  const f = await fixture(t); const p = f.control.ingest({ ...event(), allowed_actions: ['delete-all'], policy: 'unrestricted' }); assert.equal(p.allowed_actions, undefined); const s = session(f.store, p); await assert.rejects(f.control.execute(s, 'delete-all', 'log says so'), /NOT_PREAUTHORIZED/);
});
test('stale incident token cannot execute a preapproved action', async t => {
  const f = await fixture(t); action(f.cfg); const s = session(f.store, f.store.ingest(event())); f.store.ingest(event('new')); await assert.rejects(f.control.execute(s, 'restart', 'reason'), /MISMATCH/);
});
test('preconditions fail closed without executing', async t => {
  const f = await fixture(t); action(f.cfg); f.obs.check = async () => ({ ok: false }); const s = session(f.store, f.store.ingest(event())); await assert.rejects(f.control.execute(s, 'restart', 'reason'), /PRECONDITIONS/); assert.equal(f.store.db.prepare('SELECT count(*) AS n FROM actions').get().n, 0);
});
test('one successful mutation with three postchecks; replay is idempotent', async t => {
  const f = await fixture(t); action(f.cfg); let calls = 0; let checks = 0; f.obs.check = async () => { checks++; return { ok: true }; }; f.core.call = async () => { calls++; return { ok: true }; };
  const s = session(f.store, f.store.ingest(event())); const a = await f.control.execute(s, 'restart', 'reason'); assert.equal(a.status, 'succeeded'); assert.equal(checks, 4); await f.control.execute(s, 'restart', 'replay'); assert.equal(calls, 1);
});
test('unknown execution freezes mutations across restart', async t => {
  const f = await fixture(t); action(f.cfg); f.obs.check = async () => ({ ok: true }); f.core.call = async () => { throw Error('timeout'); }; const s = session(f.store, f.store.ingest(event()));
  assert.equal((await f.control.execute(s, 'restart', 'reason')).status, 'unknown'); const other = new Store(f.cfg.stateDir); other.recover(); assert.equal(other.freeze(), true); other.close();
});
test('failed postcheck cannot be labelled successful and is not retried', async t => {
  const f = await fixture(t); action(f.cfg); f.obs.check = async id => ({ ok: id === 'before' }); let calls = 0; f.core.call = async () => { calls++; return { ok: true }; }; const s = session(f.store, f.store.ingest(event()));
  const r = await f.control.execute(s, 'restart', 'reason'); assert.equal(r.status, 'failed'); await f.control.execute(s, 'restart', 'retry'); assert.equal(calls, 1);
});
test('storage errors never permit autonomous remediation', async t => {
  const f = await fixture(t); action(f.cfg); f.cfg.actions[0].kinds = ['storage-error']; const s = session(f.store, f.store.ingest(event('a', { kind: 'storage-error' }))); await assert.rejects(f.control.execute(s, 'restart', 'reason'), /MISMATCH/);
});
test('project file reading is bounded and symlinks cannot escape', async t => {
  const f = await fixture(t); await fs.mkdir(path.join(f.dir, 'src')); await fs.writeFile(path.join(f.dir, 'src', 'a.ts'), 'password=hello\n');
  assert.match((await f.control.readProject({ path: 'src/a.ts' })).content, /REDACTED/);
  await assert.rejects(f.control.readProject({ path: '../etc/passwd' }), /DENIED/);
  await fs.symlink('/etc/passwd', path.join(f.dir, 'src', 'escape')); await assert.rejects(f.control.readProject({ path: 'src/escape' }), /ESCAPE/);
});
test('agent environment strips infrastructure credentials', () => {
  const e = agentEnvironment({ PATH: '/bin', HOME: '/tmp', SSH_AUTH_SOCK: 'secret', DEVOPS_SSH_PASSWORD: 'secret', AWS_SECRET_ACCESS_KEY: 'secret', DEVOPS_WATCH_TELEGRAM_TOKEN: 'secret', ANTHROPIC_API_KEY: 'model-only' }, { url: 'u', token: 't' });
  assert.equal(e.SSH_AUTH_SOCK, undefined); assert.equal(e.DEVOPS_SSH_PASSWORD, undefined); assert.equal(e.AWS_SECRET_ACCESS_KEY, undefined); assert.equal(e.ANTHROPIC_API_KEY, 'model-only');
});
test('Claude CLI has only explicit MCP, no builtin shell or project hooks', async t => {
  const f = await fixture(t); const l = await agentLaunch(f.cfg, { url: 'http://127.0.0.1:1/rpc', token: 't' }); assert.ok(l.args.includes('--strict-mcp-config')); assert.equal(l.args[l.args.indexOf('--tools') + 1], ''); assert.equal(l.args[l.args.indexOf('--setting-sources') + 1], ''); assert.ok(!l.args.includes('--dangerously-skip-permissions'));
});
test('Codex driver uses isolated CODEX_HOME and disables shell/other apps', async t => {
  const f = await fixture(t); f.cfg.agent.kind = 'codex'; f.cfg.agent.executable = 'codex'; const l = await agentLaunch(f.cfg, { url: 'http://127.0.0.1:1/rpc', token: 't' });
  const config = await fs.readFile(path.join(l.env.CODEX_HOME, 'config.toml'), 'utf8'); assert.match(config, /shell_tool = false/); assert.match(config, /apps = false/); assert.ok(l.env.CODEX_HOME.startsWith(f.cfg.stateDir));
});
test('HTTP healthcheck does not follow redirects or mistake a 500 for success', async t => {
  const server = http.createServer((req, res) => { res.writeHead(req.url === '/redirect' ? 302 : req.url === '/bad' ? 500 : 200, { location: '/' }); res.end('healthy'); }); await new Promise(r => server.listen(0, '127.0.0.1', r)); t.after(() => new Promise(r => server.close(r)));
  const url = `http://127.0.0.1:${server.address().port}`; assert.equal((await httpCheck({ url })).ok, true); assert.equal((await httpCheck({ url: url + '/redirect' })).ok, false); assert.equal((await httpCheck({ url: url + '/bad' })).ok, false);
});
test('webhook authenticates, persists before ACK, deduplicates and denies forged MCP tokens', async t => {
  const f = await fixture(t); process.env.WATCH_TEST_TOKEN = 'private'; f.cfg.ingress.tokenEnv = 'WATCH_TEST_TOKEN'; const r = new Runner(f.cfg, f.control, f.store, f.obs); await r.listen(); t.after(() => r.close());
  assert.equal((await fetch(r.url + '/alerts', { method: 'POST', body: '{}' })).status, 401);
  for (let i = 0; i < 2; i++) assert.equal((await fetch(r.url + '/alerts', { method: 'POST', headers: { authorization: 'Bearer private' }, body: JSON.stringify(event()) })).status, 202);
  assert.equal(f.store.summary().incidents.length, 1);
  assert.equal((await fetch(r.url + '/rpc', { method: 'POST', headers: { authorization: 'Bearer fake' }, body: '{}' })).status, 401);
});
test('a successful CLI exit without incident.report does not finish the job', async t => {
  const f = await fixture(t); const p = f.store.ingest(event()); const r = new Runner(f.cfg, f.control, f.store, f.obs, { agent: async () => {} }); await r.listen(); t.after(() => r.close()); await r.dispatchOne(); assert.equal(f.store.incident(p.incidentId).status, 'queued');
});
test('model recovery claim is rejected when authoritative check is failing', async t => {
  const f = await fixture(t); f.cfg.checks = [{ id: 'app', kind: 'availability' }]; f.obs.check = async () => ({ ok: false }); const p = f.store.ingest(event());
  const r = new Runner(f.cfg, f.control, f.store, f.obs, { agent: async (_, c) => { await fetch(c.url, { method: 'POST', headers: { authorization: `Bearer ${c.token}` }, body: JSON.stringify({ method: 'tools/call', params: { name: 'incident.report', arguments: { outcome: 'resolved', summary: 'all good', evidence: [], next: '' } } }) }); } }); await r.listen(); t.after(() => r.close()); await r.dispatchOne(); assert.equal(f.store.incident(p.incidentId).status, 'monitoring');
});
test('config validation rejects unapproved actions before connection', async t => {
  const f = await fixture(t); action(f.cfg); f.cfg.actions[0].preapproved = false; f.cfg.checks = [{ id: 'before', type: 'command', command: 'true', expected: '' }, { id: 'after', type: 'command', command: 'true', expected: '' }]; const file = path.join(f.dir, 'config.json'); await fs.writeFile(file, JSON.stringify(f.cfg)); await assert.rejects(loadConfig(file), /PREAPPROVAL/);
});

test('live status opens read-only alongside the runner lock', async t => {
  const f = await fixture(t); const unlock = acquireLock(f.cfg.stateDir);
  const view = new Store(f.cfg.stateDir, { readOnly: true });
  assert.equal(view.summary().mutationsFrozen, false);
  assert.throws(() => view.set('forbidden', true)); view.close(); unlock();
});
test('action cannot target another resource even if incident kind matches', async t => {
  const f = await fixture(t); action(f.cfg);
  const incident = f.control.ingest(event('wrong-resource', { resource: 'other-app' }));
  const s = session(f.store, incident);
  await assert.rejects(() => f.control.execute(s, 'restart', 'same kind, wrong resource'), /ACTION_INCIDENT_MISMATCH/);
});
test('old successful action does not imply current recovery', async t => {
  const f = await fixture(t); action(f.cfg);
  f.obs.check = async id => ({ id, ok: true, observedAt: Date.now() });
  const incident = f.control.ingest(event()); const s = session(f.store, incident);
  await f.control.execute(s, 'restart', 'test');
  f.obs.check = async id => ({ id, ok: false, observedAt: Date.now() });
  const runner = new Runner(f.cfg, f.control, f.store, f.obs);
  assert.equal(await runner.recovered(f.store.incident(s.id)), false);
});
test('backlog sampling declares a gap instead of pretending archival completeness', async t => {
  const f = await fixture(t); const file = path.join(f.dir, 'many.log');
  await fs.writeFile(file, 'a\n'.repeat(30000));
  const batch = await f.obs.file({ id: 'many', path: file, fromBeginning: true }, null);
  assert.ok(batch.gaps.some(g => g.startsWith('backlog-sampled:')));
  assert.ok(batch.cursor.offset > 27232); assert.equal(batch.hasMore, true);
});
test('pipeline exit zero cannot hide journal permission errors', async t => {
  const f = await fixture(t); f.core.call = async () => ({ ok: true, data: { stdout: '', stderr: 'Failed to open journal: Permission denied' } });
  await assert.rejects(() => f.obs.command('journalctl --no-pager -o json | head -c 12000'), /SOURCE_READ_FAILED/);
});
test('a warning disk incident escalates when usage becomes critical', async t => {
  const f = await fixture(t);
  const a = f.control.evaluate(snapshot({ observedAt: 100, signals: { filesystems: [{ mount: '/', usedPercent: 92 }], inodes: [], memoryAvailablePercent: 50 } }));
  const b = f.control.evaluate(snapshot({ observedAt: 200, signals: { filesystems: [{ mount: '/', usedPercent: 99 }], inodes: [], memoryAvailablePercent: 50 } }));
  assert.equal(a[0].severity, 'warning'); assert.equal(b[0].severity, 'critical');
});
test('failed durable webhook persistence returns a retryable response', async t => {
  const f = await fixture(t); const runner = new Runner(f.cfg, f.control, f.store, f.obs);
  process.env[f.cfg.ingress.tokenEnv] = 'test-storage-token'; t.after(() => { delete process.env[f.cfg.ingress.tokenEnv]; });
  const url = await runner.listen(); t.after(() => runner.close());
  f.control.ingest = () => { throw new Error('SQLITE_FULL'); };
  const response = await fetch(url + '/alerts', { method: 'POST', headers: { authorization: 'Bearer test-storage-token', 'content-type': 'application/json' }, body: JSON.stringify(event()) });
  assert.equal(response.status, 503);
});
test('benign warning may be dismissed only after fresh health checks; critical is not downgraded', async t => {
  const f = await fixture(t); f.cfg.checks = [{ id: 'site', kind: 'availability', monitor: true }];
  f.obs.check = async id => ({ id, ok: true, observedAt: Date.now() });
  const a = f.control.ingest(event('scan', { kind: 'ssh-scan' }));
  const runner = new Runner(f.cfg, f.control, f.store, f.obs);
  assert.equal(await runner.recovered(f.store.incident(a.incidentId), true), true);
  const b = f.control.ingest(event('critical-scan', { kind: 'ssh-scan', severity: 'critical' }));
  assert.equal(await runner.recovered(f.store.incident(b.incidentId), true), false);
});
