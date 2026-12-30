import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import http from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Store } from '../../watch/store.mjs';
import { Controller } from '../../watch/controller.mjs';
import { Runner } from '../../watch/runner.mjs';
import { defaultConfig, loadConfig } from '../../watch/observability.mjs';
import { TgAgentBridge, validateTgAgent } from '../../watch/tgagent.mjs';
import { testNotifications } from '../../watch/notifications.mjs';
import { integratedReadiness, assertReady } from '../../watch/readiness.mjs';
async function fixture(t) {
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'watch-tgagent-'));const cfg=defaultConfig(dir,'test');cfg.stateDir=path.join(dir,'state');cfg.ingress.port=0;cfg.sources=[];
  const store=new Store(cfg.stateDir);t.after(async()=>{store.close();await fs.rm(dir,{recursive:true,force:true});});
  const control=new Controller(cfg,null,store,null);return {dir,cfg,store,control};
}
const event=(id,extra={})=>({id,kind:'disk-capacity',resource:'/srv/data',severity:'warning',observedAt:100000,message:'Disk 93%',...extra});
test('default integrated mode, legacy explicit compatibility and mutation guard',async t=>{
  const f=await fixture(t);assert.equal(f.cfg.executionMode,'tgagent');assert.equal(f.cfg.observeOnly,true);
  const file=path.join(f.dir,'config.json');await fs.writeFile(file,JSON.stringify({...f.cfg,observeOnly:false}));await assert.rejects(loadConfig(file),/OBSERVE_ONLY/);
  const legacy={...f.cfg};delete legacy.executionMode;delete legacy.observeOnly;await fs.writeFile(file,JSON.stringify(legacy));assert.equal((await loadConfig(file)).executionMode,'local-agent');
});
test('event and each generation atomically persist; duplicate observation stays one',async t=>{
  const f=await fixture(t);f.control.ingest(event('a'));f.control.ingest(event('a'));f.control.ingest(event('b',{status:'resolved'}));
  const rows=f.store.db.prepare('SELECT * FROM tgagent_events ORDER BY rowid').all();assert.equal(rows.length,2);
  const [a,b]=rows.map(r=>JSON.parse(r.payload));assert.equal(a.severity,'alert');assert.equal(b.severity,'resolved');assert.equal(a.signal,b.signal);assert.notEqual(a.eventId,b.eventId);assert.equal(a.observedAt,'1970-01-01T00:01:40.000Z');
  assert.throws(()=>f.store.tx(()=>{f.control.ingest(event('rolledback'));throw Error('crash');}));assert.equal(f.store.db.prepare('SELECT count(*) n FROM tgagent_events').get().n,2);assert.equal(f.store.db.prepare("SELECT count(*) n FROM events WHERE id='rolledback'").get().n,0);
});
test('lost acknowledgement retries immutable event once at durable TgAgent; no local agent or mutation',async t=>{
  const f=await fixture(t);const received=new Map();let calls=0;let local=0;
  const server=http.createServer(async(req,res)=>{let body='';for await(const c of req)body+=c;const value=JSON.parse(body);assert.equal(req.headers.authorization,'Bearer test-token');
    if(received.has(value.eventId))assert.deepEqual(value,received.get(value.eventId));else received.set(value.eventId,value);
    if(++calls===1){req.socket.destroy();return;}res.writeHead(202,{'content-type':'application/json'});res.end(JSON.stringify({persisted:true,disposition:'replayed',eventId:value.eventId}));
  });await new Promise(r=>server.listen(0,'127.0.0.1',r));t.after(()=>new Promise(r=>server.close(r)));
  f.cfg.tgagent.endpoint=`http://127.0.0.1:${server.address().port}`;const bridge=new TgAgentBridge(f.cfg,{env:{DEVOPS_WATCH_TGAGENT_TOKEN:'test-token'}});
  const first=f.control.ingest(event('a'));const runner=new Runner(f.cfg,f.control,f.store,null,{bridge,agent:async()=>{local++;}});
  await runner.dispatchOne();assert.equal(f.store.get('lastForward'),null);f.control.ingest(event('recovery',{status:'resolved'}));
  // Recovery cannot overtake an earlier failed firing event for the same signal.
  assert.equal(await runner.dispatchOne(),false);
  f.store.db.prepare('UPDATE tgagent_events SET due=0').run();await runner.dispatchOne();await runner.dispatchOne();
  assert.equal(received.size,2);assert.equal(calls,3);assert.equal(local,0);assert.equal(f.store.incident(first.incidentId).status,'forwarded');assert.equal(f.store.get('lastForward').persisted,true);assert.equal(f.store.summary().pendingNotifications,0);
});
test('different kinds/resources discriminate signals even if slug sanitization collides',async t=>{
  const f=await fixture(t);f.control.ingest(event('a',{resource:'/a b'}));f.control.ingest(event('b',{resource:'/a-b'}));f.control.ingest(event('c',{resource:'/a-b',kind:'inode-capacity'}));
  const signals=f.store.db.prepare('SELECT payload FROM tgagent_events').all().map(r=>JSON.parse(r.payload).signal);assert.equal(new Set(signals).size,3);assert.ok(signals.every(s=>s.length<=80 && /^[a-z][a-z0-9_]{0,95}$/.test(s)));
});
test('relay validates bindings, requires persisted202, refuses redirects and cleartext nonlocal',async t=>{
  const f=await fixture(t);assert.throws(()=>validateTgAgent({...f.cfg,tgagent:{...f.cfg.tgagent,endpoint:'http://remote.example'}}),/LOOPBACK_OR_HTTPS/);
  let opt;const bridge=new TgAgentBridge(f.cfg,{env:{DEVOPS_WATCH_TGAGENT_TOKEN:'token'},fetch:async(_u,o)=>{opt=o;return {ok:true,status:200,json:async()=>({ready:true,sourceId:'wrong',stand:'test'})};}});
  await assert.rejects(bridge.ready(),/BINDING_MISMATCH/);assert.equal(opt.redirect,'error');await assert.rejects(bridge.event({eventId:'a'}),/NOT_PERSISTED/);
});
test('integrated readiness exercises collection and binding without standalone CLI',async t=>{
  const f=await fixture(t);f.cfg.agent.executable='/absent';let polls=0;const observations={poll:async()=>{polls++;return {signals:{filesystems:[],inodes:[],memoryAvailablePercent:60},sources:[],coverage:'partial'};}};
  const binding={ready:true,sourceId:'devops-test',stand:'test',scopeKey:'scope',botKey:'bot',projectPath:f.dir,sessionName:''};
  const result=await integratedReadiness(f.cfg,f.store,observations,{bridge:{ready:async()=>binding}});assert.equal(result.status,'passed');assert.equal(result.liveModel,false);assert.equal(polls,1);assert.equal(result.telegramDelivery,'requires-notify-test');
  const failed=await integratedReadiness(f.cfg,f.store,{poll:async()=>({signals:{a:null,b:null}})},{bridge:{ready:async()=>binding}});assert.equal(failed.status,'failed');
});
test('standalone notification drain uses TgAgent receipts and retry preserves same id',async t=>{
  const f=await fixture(t);f.cfg.executionMode='local-agent';let calls=0;const ids=[];
  const runner=new Runner(f.cfg,f.control,f.store,null,{bridge:{notification:async payload=>{ids.push(payload.eventId);if(++calls===1)throw Error('offline');return {acceptedByTelegram:true,messageIds:[8],scopeKey:'scope',botKey:'bot'};}}});
  f.store.notify('page-one','page',{message:'Incident'});await runner.drain();assert.equal(f.store.summary().pendingNotifications,1);f.store.db.prepare('UPDATE outbox SET due=0').run();await runner.drain();assert.equal(f.store.summary().pendingNotifications,0);assert.deepEqual(ids,['watch-outbox:page-one','watch-outbox:page-one']);assert.equal(f.store.get('lastNotification').acceptedByTelegram,true);
});

test('integrated real CLI preflight/doctor/once/status use MCP and relay, require no model CLI',async t=>{
  const f=await fixture(t);const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../..');
  const core=path.join(f.dir,'core.mjs');
  await fs.writeFile(core,`import {serveStdio} from ${JSON.stringify(pathToFileURL(path.join(root,'watch/rpc.mjs')).href)};
serveStdio(async(method,p)=>{
 if(method==='tools/list') return {tools:[{name:'ops.run',inputSchema:{type:'object'}}]};
 if(p.arguments?.stand!=='test') throw Error('stand not pinned');
 if(p.name==='devops.doctor') return {structuredContent:{ok:true,summary:'fixture'}};
 if(p.name!=='ops.run') throw Error('mutation or unexpected tool');
 const c=p.arguments.command;let stdout;
 if(c==='df -Pk'||c==='df -Pi') stdout='Filesystem Blocks Used Available Capacity Mounted on\\n/dev/test 100 95 5 95% /\\n';
 else if(c==='cat /proc/meminfo') stdout='MemTotal: 1000 kB\\nMemAvailable: 800 kB\\n';
 else throw Error('unexpected command');
 return {structuredContent:{ok:true,data:{stdout}}};
});`);
  const received=[];const binding={ready:true,sourceId:f.cfg.tgagent.sourceId,stand:'test',projectPath:f.dir,scopeKey:'scope',botKey:'bot',sessionName:''};
  const server=http.createServer(async(req,res)=>{
    if(req.method==='GET'){res.setHeader('content-type','application/json');res.end(JSON.stringify(binding));return;}
    let body='';for await(const chunk of req)body+=chunk;const value=JSON.parse(body);
    if(req.url.includes('/notifications/')){res.end(JSON.stringify({acceptedByTelegram:true,messageIds:[4],scopeKey:'scope',botKey:'bot'}));return;}
    received.push(value);res.writeHead(202,{'content-type':'application/json'});res.end(JSON.stringify({persisted:true,eventId:value.eventId,disposition:'queued'}));
  });await new Promise(r=>server.listen(0,'127.0.0.1',r));t.after(()=>new Promise(r=>server.close(r)));
  f.cfg.tgagent.endpoint=`http://127.0.0.1:${server.address().port}`;f.cfg.agent.executable='/nonexistent-agent';f.cfg.core={command:process.execPath,args:[core]};f.cfg.discover={nginx:false,pm2:false,vector:false};f.cfg.thresholds.consecutiveSamples=1;
  const file=path.join(f.dir,'watch.json');await fs.writeFile(file,JSON.stringify(f.cfg));const exec=promisify(execFile);
  const run=async(command,...args)=>{const r=await exec(process.execPath,[path.join(root,'watch/cli.mjs'),command,'--config',file,...args],{timeout:10000,env:{...process.env,DEVOPS_WATCH_TGAGENT_TOKEN:'fixture-token'}});return r.stdout?JSON.parse(r.stdout):null;};
  const preflight=await run('preflight','--live','true');assert.equal(preflight.status,'passed');assert.equal(preflight.liveModel,false);
  const doctor=await run('doctor');assert.equal(doctor.executionMode,'tgagent');assert.equal(doctor.tgagent.status,'ready');assert.equal(doctor.agentAuthNotTested,false);
  assert.equal((await run('notify-test')).acceptedByTelegram,true);
  await run('once');const status=await run('status');assert.equal(status.executionMode,'tgagent');assert.ok(status.lastForward);assert.ok(received.length);assert.match(received[0].signal,/^[a-z][a-z0-9_]{0,95}$/);
});

test('actual start admission rejects prior Telegram receipt after rebind and fresh successful preflight',async t=>{
  const f=await fixture(t);let binding={ready:true,sourceId:f.cfg.tgagent.sourceId,stand:'test',projectPath:f.dir,scopeKey:'old-topic',botKey:'old-bot',sessionName:''};
  const server=http.createServer((_req,res)=>res.end(JSON.stringify(binding)));await new Promise(r=>server.listen(0,'127.0.0.1',r));t.after(()=>new Promise(r=>server.close(r)));
  f.cfg.tgagent.endpoint=`http://127.0.0.1:${server.address().port}`;
  const previous=process.env.DEVOPS_WATCH_TGAGENT_TOKEN;process.env.DEVOPS_WATCH_TGAGENT_TOKEN='fixture-token';t.after(()=>{if(previous===undefined)delete process.env.DEVOPS_WATCH_TGAGENT_TOKEN;else process.env.DEVOPS_WATCH_TGAGENT_TOKEN=previous;});
  const obs={poll:async()=>({signals:{filesystems:[],inodes:[],memoryAvailablePercent:50},sources:[],coverage:'complete'})};
  assert.equal((await integratedReadiness(f.cfg,f.store,obs)).status,'passed');
  assert.equal((await testNotifications(f.cfg,f.store,{bridge:{notification:async()=>({acceptedByTelegram:true,messageIds:[8],scopeKey:'old-topic',botKey:'old-bot'})}})).status,'passed');
  await assertReady(f.cfg,f.store);
  binding={...binding,scopeKey:'new-topic',botKey:'new-bot'};
  assert.equal((await integratedReadiness(f.cfg,f.store,obs)).status,'passed');
  await assert.rejects(assertReady(f.cfg,f.store),/notify-test/);
});

test('actual admission preserves verified binding and delivery across mutable control changes', async t => {
  const f = await fixture(t);
  const identity = { ready: true, sourceId: f.cfg.tgagent.sourceId, stand: 'test', projectPath: f.dir, scopeKey: 'topic', botKey: 'bot', sessionName: '' };
  let binding = { ...identity, control: { watchEnabled: true, recoveryEnabled: true, revision: 1 } };
  const server = http.createServer((_req, res) => res.end(JSON.stringify(binding)));
  await new Promise(r => server.listen(0, '127.0.0.1', r)); t.after(() => new Promise(r => server.close(r)));
  f.cfg.tgagent.endpoint = `http://127.0.0.1:${server.address().port}`;
  const previous = process.env.DEVOPS_WATCH_TGAGENT_TOKEN; process.env.DEVOPS_WATCH_TGAGENT_TOKEN = 'fixture-token';
  t.after(() => { if (previous === undefined) delete process.env.DEVOPS_WATCH_TGAGENT_TOKEN; else process.env.DEVOPS_WATCH_TGAGENT_TOKEN = previous; });
  let polls = 0;
  const observations = { poll: async () => { polls++; return { signals: { memoryAvailablePercent: 50 }, sources: [], coverage: 'complete' }; } };
  await integratedReadiness(f.cfg, f.store, observations);
  await testNotifications(f.cfg, f.store, { bridge: { notification: async () => ({ acceptedByTelegram: true, messageIds: [8], scopeKey: 'topic', botKey: 'bot' }) } });
  const receipt = f.store.get('notification-readiness');
  binding = { control: { watchEnabled: false, recoveryEnabled: false, revision: 9 }, ...identity };
  await assertReady(f.cfg, f.store);
  // An explicit paused preflight still proves collection, without sending events or notifications.
  await integratedReadiness(f.cfg, f.store, observations);
  await assertReady(f.cfg, f.store);
  assert.equal(polls, 2); assert.deepEqual(f.store.get('notification-readiness'), receipt);
  binding = { ...identity, control: { watchEnabled: true, recoveryEnabled: true, revision: 10 } };
  await assertReady(f.cfg, f.store);
  for (const [key, value] of [['scopeKey', 'other-topic'], ['botKey', 'other-bot'], ['sessionName', 'other-session']]) {
    binding = { ...identity, [key]: value, control: { watchEnabled: false, revision: 11 } };
    await assert.rejects(assertReady(f.cfg, f.store), /source binding changed/);
  }
  for (const [key, value] of [['sourceId', 'other-source'], ['stand', 'other-stand'], ['projectPath', '/other-project']]) {
    binding = { ...identity, [key]: value, control: { watchEnabled: false, revision: 11 } };
    await assert.rejects(assertReady(f.cfg, f.store), /SOURCE_BINDING_MISMATCH/);
  }
  // Legacy omitted kind and explicit alert identify the same source semantics.
  binding = { ...identity, sourceKind: 'alert' };
  await assertReady(f.cfg, f.store);
  await integratedReadiness(f.cfg, f.store, observations);
  binding = { ...identity };
  await assertReady(f.cfg, f.store);
  binding = { ...identity, sourceKind: 'watch' };
  await integratedReadiness(f.cfg, f.store, observations);
  binding = { ...identity, sourceKind: 'alert' };
  await assert.rejects(assertReady(f.cfg, f.store), /source binding changed/);
  binding = { ...identity };
  await assert.rejects(assertReady(f.cfg, f.store), /source binding changed/);
});

test('paused admission still requires exact preflight and a real matching delivery receipt', async t => {
  const f = await fixture(t);
  const binding = { ready: true, sourceId: f.cfg.tgagent.sourceId, stand: 'test', projectPath: f.dir, scopeKey: 'topic', botKey: 'bot', sessionName: '', control: { watchEnabled: false, revision: 2 } };
  const server = http.createServer((_req, res) => res.end(JSON.stringify(binding)));
  await new Promise(r => server.listen(0, '127.0.0.1', r)); t.after(() => new Promise(r => server.close(r)));
  f.cfg.tgagent.endpoint = `http://127.0.0.1:${server.address().port}`;
  const previous = process.env.DEVOPS_WATCH_TGAGENT_TOKEN; process.env.DEVOPS_WATCH_TGAGENT_TOKEN = 'fixture-token';
  t.after(() => { if (previous === undefined) delete process.env.DEVOPS_WATCH_TGAGENT_TOKEN; else process.env.DEVOPS_WATCH_TGAGENT_TOKEN = previous; });
  await assert.rejects(assertReady(f.cfg, f.store), /preflight/);
  await integratedReadiness(f.cfg, f.store, { poll: async () => ({ signals: { memoryAvailablePercent: 50 }, sources: [], coverage: 'complete' }) });
  await assert.rejects(assertReady(f.cfg, f.store), /notify-test/);
  await testNotifications(f.cfg, f.store, { bridge: { notification: async () => ({ suppressed: true, reason: 'source_paused' }) } });
  await assert.rejects(assertReady(f.cfg, f.store), /notify-test/);
  await testNotifications(f.cfg, f.store, { bridge: { notification: async () => ({ acceptedByTelegram: true, messageIds: [8], scopeKey: 'topic', botKey: 'bot' }) } });
  await assertReady(f.cfg, f.store);
  const stale = f.store.get('readiness'); f.store.set('readiness', { ...stale, identity: 'prior-runtime' });
  await assert.rejects(assertReady(f.cfg, f.store), /preflight/);
});

test('Telegram control pauses native collection and forwarding while control heartbeat can resume it', async t => {
  const f = await fixture(t); let enabled = false; let polls = 0; let sends = 0; let fail = false;
  const runner = new Runner(f.cfg, { ...f.control, evaluate() {} }, f.store, { poll: async () => { polls++; return {}; } }, { bridge: {
    ready: async () => { if (fail) throw Error('offline'); return { control: { watchEnabled: enabled, revision: 2 } }; },
    event: async p => { sends++; return { disposition: 'accepted', eventId: p.eventId }; },
  } });
  f.control.ingest(event('paused-pending'));
  await runner.refreshRemoteControl(); await runner.poll(); await runner.dispatchOne();
  assert.equal(polls, 0); assert.equal(sends, 0); assert.equal(f.store.get('remoteControl').watchEnabled, false);
  enabled = true; await runner.refreshRemoteControl(); await runner.poll(); await runner.dispatchOne();
  assert.equal(polls, 1); assert.equal(sends, 1);
  fail = true; await runner.refreshRemoteControl(); await runner.poll();
  assert.equal(polls, 1); assert.equal(f.store.get('remoteControl').available, false);
  fail = false; await runner.refreshRemoteControl(); await runner.poll(); assert.equal(polls, 2);
});

test('deployment quiet suppression is acknowledged but never called a Telegram delivery receipt', async t => {
  const f = await fixture(t);
  const bridge = new TgAgentBridge(f.cfg, { env: { DEVOPS_WATCH_TGAGENT_TOKEN: 'token' }, fetch: async (_url, options) => {
    const payload = JSON.parse(options.body);
    return { ok: true, status: 202, json: async () => ({ persisted: true, suppressed: true, reason: 'deployment_quiet', eventId: payload.eventId }) };
  } });
  const receipt = await bridge.notification({ eventId: 'quiet-test' });
  assert.equal(receipt.suppressed, true); assert.equal(receipt.acceptedByTelegram, undefined);
  const result = await testNotifications(f.cfg, f.store, { bridge, env: { DEVOPS_WATCH_TGAGENT_TOKEN: 'token' } });
  assert.equal(result.status, 'suppressed'); assert.equal(result.acceptedByTelegram, false);
});

for (const reason of ['deployment_quiet', 'source_paused']) test(`terminal ${reason} suppression drains the Watch outbox without delivery claim`, async t => {
  const f = await fixture(t);
  const bridge = new TgAgentBridge(f.cfg, { env: { DEVOPS_WATCH_TGAGENT_TOKEN: 'token' }, fetch: async (_u, options) => {
    const payload = JSON.parse(options.body);
    return { ok: true, status: 202, json: async () => ({ persisted: true, suppressed: true, reason, eventId: payload.eventId }) };
  } });
  f.store.notify('pause-race', 'page', { message: 'queued before pause' });
  const runner = new Runner(f.cfg, f.control, f.store, null, { bridge });
  await runner.drain();
  assert.equal(f.store.db.prepare('SELECT count(*) n FROM outbox').get().n, 0);
  assert.equal(f.store.get('lastNotification').suppressed, true);
  assert.equal(f.store.get('lastNotification').acceptedByTelegram, undefined);
  assert.equal(f.store.get('lastNotificationError'), null);
});

test('paused controller remains ready for Telegram resume without pretending a native poll happened', async t => {
  const f = await fixture(t);
  const runner = new Runner(f.cfg, f.control, f.store, { poll: async () => { throw Error('must not poll'); } }, { bridge: { ready: async () => ({ control: { watchEnabled: false, revision: 9 } }) } });
  const url = await runner.listen(); t.after(() => runner.close());
  await runner.refreshRemoteControl(); await runner.poll();
  const response = await fetch(`${url}/ready`); const body = await response.json();
  assert.equal(response.status, 200); assert.equal(body.paused, true); assert.equal(body.lastPoll, 0);
  runner.remoteControl.available = false;
  assert.equal((await fetch(`${url}/ready`)).status, 503);
});
