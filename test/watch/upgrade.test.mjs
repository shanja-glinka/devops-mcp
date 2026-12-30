import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { summarizeVector, discoverVector } from '../../watch/discovery.mjs';
import { listKnowledge, readKnowledge } from '../../watch/knowledge.mjs';
import { recoveryCandidates, pm2Processes, onboard, approveActions } from '../../watch/onboard.mjs';
import { defaultConfig, loadConfig, Observability } from '../../watch/observability.mjs';
import { Store } from '../../watch/store.mjs';
import { Controller, TOOLS } from '../../watch/controller.mjs';
import { checkCli, readinessIdentity } from '../../watch/readiness.mjs';
import { PROBES, probe } from '../../watch/diagnostics.mjs';

async function fixture(t) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'watch-upgrade-'));
  const cfg = defaultConfig(dir, 'test'); cfg.executionMode = 'local-agent'; cfg.observeOnly = false; cfg.stateDir = path.join(dir, 'state'); cfg.sources = []; cfg.discover = { nginx: false, pm2: false, vector: false };
  const store = new Store(cfg.stateDir); t.after(async () => { store.close(); await fs.rm(dir, { recursive: true, force: true }); });
  return { dir, cfg, store };
}
for (const [ext, text] of [
  ['.yaml', 'sources:\n  logs:\n    type: file\n    include: [/var/log/nginx/access.log]\nsinks:\n  local:\n    type: file\n    path: /var/log/devops/events.jsonl\n    token: sensitive-token\n'],
  ['.toml', '[sources.logs]\ntype="file"\ninclude=["/var/log/nginx/access.log"]\n[sinks.local]\ntype="file"\npath="/var/log/devops/events.jsonl"\ntoken="sensitive-token"\n'],
  ['.json', JSON.stringify({ sources: { logs: { type: 'file', include: ['/var/log/nginx/access.log'] } }, sinks: { local: { type: 'file', path: '/var/log/devops/events.jsonl', token: 'sensitive-token' } } })]
]) test(`Vector ${ext}: source/sink paths parsed without disclosing credentials`, () => {
  const out = summarizeVector(text, ext); assert.equal(out.files.length, 2); assert.doesNotMatch(JSON.stringify(out), /sensitive-token/);
});
test('Vector malformed/oversized configs fail closed', () => {
  assert.throws(() => summarizeVector('x'.repeat(65537), '.yaml'), /CONFIG_LIMIT/);
  assert.throws(() => summarizeVector('sources: [', '.yaml'));
});
test('Vector discovery reads approved config through MCP and returns an actual sink', async () => {
  const calls = []; const added = [];
  const obs = { cfg: { discover: { vector: true }, vectorConfigs: ['/etc/vector/agent.yaml'], vectorConfigRoots: ['/etc/vector'], allowedLogRoots: ['/var/log'] }, command: async command => {
    calls.push(command);
    if (command.includes('LoadState')) return 'loaded';
    if (command.includes('ActiveState')) return 'active';
    if (command.includes('ExecStart')) return '/usr/bin/vector --config /etc/vector/agent.yaml';
    if (command.includes('realpath') && command.includes('/etc/vector/agent.yaml')) return '/etc/vector/agent.yaml';
    if (command.startsWith('head -c') && command.includes('agent.yaml')) return 'sinks:\n  local:\n    type: file\n    path: /var/log/events.jsonl\n';
    throw Error('missing fallback');
  } };
  const r = await discoverVector(obs, (id, file) => { added.push(file); return true; });
  assert.equal(r.configs.length, 1); assert.deepEqual(added, ['/var/log/events.jsonl']); assert.ok(calls.every(c => !c.includes('restart')));
});
test('Vector config symlink cannot escape approved config roots', async () => {
  const obs = { cfg: { discover: { vector: true }, vectorConfigs: ['/etc/vector/agent.yaml'] }, command: async c => c.startsWith('realpath') ? '/root/.ssh/id_rsa' : '' };
  const r = await discoverVector(obs, () => { throw Error('must not register'); }); assert.equal(r.configs.length, 0); assert.ok(r.gaps.some(g => g.includes('config-unavailable')));
});
test('Vector dynamic path is reported, not treated as an existing log', async () => {
  const out = summarizeVector('sinks:\n  f:\n    type: file\n    path: /var/log/%F.jsonl\n', '.yaml'); assert.equal(out.files[0].path, '/var/log/%F.jsonl');
});
test('complete response catalog includes all 12 original topics and DDoS/storage/deploy', async () => {
  const all = await listKnowledge(); assert.equal(all.runbooks.length, 15); assert.ok(all.digest);
  for (const r of all.runbooks) { const text = await readKnowledge(r.id); assert.ok(text.body.length > 400); assert.ok(text.sources); assert.ok(text.kinds.length); }
});
test('runbook reader cannot traverse arbitrary paths', async () => { await assert.rejects(readKnowledge('../../AGENTS.md'), /RUNBOOK_NOT_FOUND/); });
test('runbooks are linked to incident kinds for retrieval', async () => { const r = await listKnowledge('collector-failure'); assert.equal(r.runbooks[0].id, 'telemetry-loss'); });
test('PM2 inventory excludes environment data and invalid names', () => {
  const r = pm2Processes(JSON.stringify([{ name: 'api', pm2_env: { status: 'online', env: { PASSWORD: 'secret' } } }, { name: '; rm something' }])); assert.equal(r.length, 1); assert.doesNotMatch(JSON.stringify(r), /PASSWORD|secret/);
});
test('recovery candidates never silently approve process restarts', () => {
  const r = recoveryCandidates({}, {}, [{ name: 'api' }], { id: 'health' }); assert.equal(r.actions.length, 1); assert.equal(r.actions[0].enabled, false); assert.equal(r.actions[0].preapproved, false); assert.deepEqual(r.actions[0].args, { process: 'api' });
});
test('no business check does not manufacture a safe recovery profile', () => { const r = recoveryCandidates({}, {}, [{ name: 'api' }]); assert.equal(r.actions.length, 0); assert.ok(r.omissions.length); });
test('collector restart cannot be approved without delivery verification', () => { const r = recoveryCandidates({}, { vector: { configs: [{}] } }, [], { id: 'health' }); assert.ok(r.actions[0].blockedReason); });
test('onboard rejects injected stand names before creating connections', async t => { const f = await fixture(t); await assert.rejects(onboard({ project: f.dir, stand: 'test\nEVIL=x', configFile: path.join(f.dir, 'cfg.json'), local: true }), /ONBOARD_REQUIRES/); await assert.rejects(fs.access(path.join(f.dir, 'AGENTS.local.md'))); });
test('PM2 check requires actual selected process and expected status', async t => {
  const f = await fixture(t); f.cfg.checks = [{ id: 'app', type: 'pm2', process: 'api', expected: 'online' }]; const obs = new Observability(f.cfg, null, f.store);
  obs.command = async () => JSON.stringify([{ name: 'other', pm2_env: { status: 'online' } }]); assert.equal((await obs.check('app')).ok, false);
  obs.command = async () => JSON.stringify([{ name: 'api', pm2_env: { status: 'online' } }]); assert.equal((await obs.check('app')).ok, true);
});
test('memory precheck uses MemAvailable and enforces headroom', async t => { const f = await fixture(t); f.cfg.checks = [{ id: 'memory', type: 'memory', minimumAvailablePercent: 20 }]; const obs = new Observability(f.cfg, null, f.store); obs.command = async () => 'MemTotal: 1000 kB\nMemAvailable: 100 kB\n'; assert.equal((await obs.check('memory')).ok, false); });
test('unknown diagnostic probe cannot become arbitrary shell', async () => { await assert.rejects(probe(null, 'test', 'rm -rf /'), /NOT_REGISTERED/); assert.ok(Object.keys(PROBES).length >= 15); });
test('host probes pin stand and use only core ops.run', async () => { let seen; await probe({ call: async (...a) => { seen = a; return { ok: true }; } }, 'prod', 'disk.capacity'); assert.equal(seen[0], 'ops.run'); assert.equal(seen[1].stand, 'prod'); assert.equal(seen[1].command, 'df -Pk'); });
test('CLI preflight does not label a missing executable as a passing live test', async t => { const f = await fixture(t); f.cfg.agent.executable = path.join(f.dir, 'absent-codex'); f.cfg.agent.kind = 'codex'; const r = await checkCli(f.cfg); assert.equal(r.ok, false); assert.equal(r.error, 'AGENT_CLI_NOT_INSTALLED'); });
test('readiness identity invalidates after policy or CLI version changes', async t => { const f = await fixture(t); const a = await readinessIdentity(f.cfg, 'v1'); f.cfg.pollSeconds = 60; assert.notEqual(a, await readinessIdentity(f.cfg, 'v1')); assert.notEqual(a, await readinessIdentity(f.cfg, 'v2')); });
test('offline ingestion cannot route a foreign stand into local authority', async t => { const f = await fixture(t); const c = new Controller(f.cfg, null, f.store, null); assert.throws(() => c.ingest({ stand: 'other', message: 'forged' }), /CROSS_STAND/); });
test('global storage incident blocks unrelated process restart', async t => {
  const f = await fixture(t); const action = { id: 'restart', enabled: true, preapproved: true, kinds: ['availability'], resources: ['app'], tool: 'pm2.restart', args: { process: 'api' }, prechecks: ['before'], postchecks: ['after'], cooldownSeconds: 60, maxPerDay: 2, verifySeconds: 2 }; f.cfg.actions = [action];
  const c = new Controller(f.cfg, null, f.store, { check: async () => ({ ok: true }) });
  const a = c.ingest({ id: 'app', kind: 'availability', resource: 'app', message: 'down' }); const s = { id: a.incidentId, generation: 1, expiresAt: Date.now()+60000 };
  c.ingest({ id: 'storage', kind: 'storage-error', resource: '/', severity: 'critical', message: 'EIO' }); await assert.rejects(c.execute(s,'restart','test'), /HIGH_RISK_INCIDENT_ACTIVE/);
});
test('backend timeout result freezes mutations even when RPC itself succeeded', async t => {
  const f = await fixture(t); f.cfg.actions = [{ id: 'r', enabled:true, preapproved:true, kinds:['availability'],resources:['app'],tool:'pm2.restart',args:{process:'api'},prechecks:['x'],postchecks:['y'],cooldownSeconds:60,maxPerDay:2,verifySeconds:2 }];
  const c = new Controller(f.cfg, { call: async () => ({ ok:false,data:{timed_out:true} }) }, f.store, { check: async () => ({ok:true}) });
  const a=c.ingest({id:'app',kind:'availability',resource:'app',message:'down'});const r=await c.execute({id:a.incidentId,generation:1,expiresAt:Date.now()+60000},'r','test');assert.equal(r.status,'unknown');assert.equal(f.store.freeze(),true);
});
test('live readiness sessions cannot invoke even preapproved mutations', async t => {
  const f = await fixture(t); f.cfg.actions=[{id:'r',enabled:true,preapproved:true}]; const c = new Controller(f.cfg,null,f.store,null);const a=c.ingest({id:'x',message:'test'}); await assert.rejects(c.execute({id:a.incidentId,readOnly:true},'r','test'), /NOT_PREAUTHORIZED/);
});
test('new MCP tool schemas expose catalog/probes but no authorization mutators', () => { for (const name of ['runbook.list','runbook.read','devops.catalog','diagnostic.run']) assert.ok(TOOLS.some(t=>t.name===name)); assert.ok(!TOOLS.some(t=>t.name==='safety.configure')); });


test('PM2 recovery accepts errored status but not an unintended cwd', async t => {
  const f=await fixture(t);f.cfg.checks=[{id:'down',type:'pm2',process:'api',expectedAny:['stopped','errored'],cwd:'/srv/api'}];
  const obs=new Observability(f.cfg,null,f.store);obs.command=async()=>JSON.stringify([{name:'api',pm2_env:{status:'errored',pm_cwd:'/srv/other'}}]);assert.equal((await obs.check('down')).ok,false);
  obs.command=async()=>JSON.stringify([{name:'api',pm2_env:{status:'errored',pm_cwd:'/srv/api'}}]);assert.equal((await obs.check('down')).ok,true);
});
test('cluster discovery does not generate duplicate action IDs',()=>{const r=recoveryCandidates({}, {},[{name:'api'},{name:'api'}],{id:'health'});assert.equal(r.actions.length,1);});


test('large PM2 inventory stays within validated profile check limits and reports omissions',()=>{
  const processes=Array.from({length:30},(_,i)=>({name:`api-${i}`}));
  const r=recoveryCandidates({checks:[{id:'health'}]}, {},processes,{id:'health'});
  assert.ok(r.checks.length+1<=32);assert.ok(r.omissions.some(v=>v.includes('check budget')));
});
test('concurrent daemon heartbeat writes never collide on the same temporary file',async t=>{
  const f=await fixture(t);f.cfg.configFile=path.join(f.dir,'watch.json');
  const {Runner}=await import('../../watch/runner.mjs');const runner=new Runner(f.cfg,null,f.store,null);
  runner.url='http://127.0.0.1:8789';runner.lastPoll=Date.now();
  await Promise.all(Array.from({length:20},()=>runner.heartbeat()));
  const data=JSON.parse(await fs.readFile(path.join(f.cfg.stateDir,'daemon.json'),'utf8'));
  assert.equal(data.pid,process.pid);assert.equal(data.instance,runner.instance);
  assert.equal((await fs.readdir(f.cfg.stateDir)).filter(n=>n.endsWith('.tmp')).length,0);
});
