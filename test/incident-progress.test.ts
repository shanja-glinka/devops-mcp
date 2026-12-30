import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { incidentProgress } from '../src/incident-progress.js';

test('incident progress uses live capability and fixed endpoint without exposing token', async () => {
  const names = ['DEVOPS_ONCALL', 'DEVOPS_RECOVERY_GUARD_URL', 'DEVOPS_RECOVERY_GUARD_TOKEN'] as const;
  const previous = names.map(name => process.env[name]);
  const requests: Array<{ url: string; auth?: string; body: unknown }> = [];
  let mode = 'success';
  let sourceRecovery: unknown;
  const server = http.createServer(async (req, res) => {
    let body = ''; for await (const chunk of req) body += String(chunk);
    requests.push({ url: req.url!, auth: req.headers.authorization, body: JSON.parse(body) });
    if (mode === 'redirect') { res.writeHead(302, { location: '/unexpected' }).end(); return; }
    res.writeHead(mode === 'denied' ? 403 : 200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(mode === 'denied' ? { persisted: false, reason: 'incident_authority_changed' } :
      { persisted: true, incidentId: 'incident:1', progressRevision: 2, publication: 'suppress_unchanged_blocked', sourceRecovery }));
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as { port: number }).port;
  const report = { disposition: 'blocked', summary: 'Capacity prevents backup', cause: 'Target below reserve', causeEstablished: true,
    impact: 'No new complete backup', checks: [{ id: 'target-free', result: 'below reserve', evidence: 'MCP capacity probe' }],
    blocker: { code: 'capacity', detail: 'Retained copies preserved' }, nextCheck: 'Inspect abandoned temporary artifacts', nextCheckAvailability: 'available', actions: [] };
  try {
    process.env.DEVOPS_ONCALL = 'true';
    process.env.DEVOPS_RECOVERY_GUARD_URL = `http://127.0.0.1:${port}/local/oncall/recovery/check`;
    process.env.DEVOPS_RECOVERY_GUARD_TOKEN = 'private-run-token';
    const result = await incidentProgress(report);
    assert.equal(result.ok, true);
    assert.equal(requests[0].url, '/local/oncall/progress/checkpoint');
    assert.equal(requests[0].auth, 'Bearer private-run-token');
    assert.deepEqual(requests[0].body, report);
    assert.equal(JSON.stringify(result).includes('private-run-token'), false);
    sourceRecovery = { severity: 'resolved', code: 'backup_failed_resolved', signal: 'backup_failed',
      stand: 'production', observedAt: new Date().toISOString(), text: 'Sidecar reports recovery' };
    const withRecovery = await incidentProgress(report);
    assert.deepEqual(withRecovery.data?.sourceRecovery, sourceRecovery);
    sourceRecovery = { severity: 'alert' };
    await assert.rejects(incidentProgress(report), /Invalid sidecar recovery context/);
    sourceRecovery = undefined;
    mode = 'denied'; await assert.rejects(incidentProgress(report), /not persisted/);
    mode = 'redirect'; await assert.rejects(incidentProgress(report), /transport unavailable/);
    mode = 'success';
    const external = { ...report, nextCheckAvailability: 'external', nextCheck: 'Operator supplies an approved capacity procedure' };
    await incidentProgress(external);
    assert.deepEqual(requests.at(-1)?.body, external);
    const { nextCheckAvailability: _availability, ...legacy } = report;
    await incidentProgress(legacy);
    assert.deepEqual(requests.at(-1)?.body, legacy);
    assert.equal(requests.length, 7);
    await assert.rejects(incidentProgress({ ...report, stand: 'production', incidentId: 'foreign:1' }),
      /omit stand and incidentId.*authenticated active run/);
    for (const invalid of [
      { ...report, checks: [] }, { ...report, stand: 'foreign' }, { ...report, nextCheck: undefined }, { ...report, blocker: undefined },
      { ...report, disposition: 'investigating', nextCheck: undefined }, { ...report, causeEstablished: 'yes' },
      { ...report, nextCheckAvailability: 'unknown' },
      { ...report, nextCheckAvailability: ['available'] },
      { ...report, checks: [{ id: 'x', result: 'x', evidence: 'x', command: 'bad' }] },
      { ...report, actions: ['a'.repeat(1001)] }, { ...report, summary: '   ' }
    ]) await assert.rejects(incidentProgress(invalid), /Invalid incident/);
    const oversized = { ...report, checks: Array.from({ length: 12 }, (_, i) => ({ id: String(i), result: 'a'.repeat(1000), evidence: 'b'.repeat(2000) })) };
    await assert.rejects(incidentProgress(oversized), /exceeds bounds/);
    delete process.env.DEVOPS_RECOVERY_GUARD_TOKEN;
    await assert.rejects(incidentProgress(report), /live TgAgent/);
    assert.equal(requests.length, 7);
  } finally {
    names.forEach((name, index) => { if (previous[index] === undefined) delete process.env[name]; else process.env[name] = previous[index]; });
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
});
