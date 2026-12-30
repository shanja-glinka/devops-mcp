import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { defaultConfig } from '../../watch/observability.mjs';
import { Store } from '../../watch/store.mjs';
import { Controller } from '../../watch/controller.mjs';
import { Runner } from '../../watch/runner.mjs';
import { TgAgentBridge } from '../../watch/tgagent.mjs';
const interval = 10 * 60_000;
async function fixture(t, mode='tgagent') {
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'watch-reassert-'));const cfg=defaultConfig(dir,'test');cfg.executionMode=mode;cfg.stateDir=path.join(dir,'state');cfg.sources=[];cfg.checks=[];cfg.ingress.port=0;
  const store=new Store(cfg.stateDir);t.after(async()=>{store.close();await fs.rm(dir,{recursive:true,force:true});});
  return {cfg,store,control:new Controller(cfg,null,store,null)};
}
const snapshot=(observedAt,disk=20)=>({observedAt,sources:[],checks:[],evidence:[],signals:{filesystems:disk===null?null:[{mount:'/',usedPercent:disk}],inodes:[],memoryAvailablePercent:50}});
test('integrated fresh state restores firing and recovery after both original transitions expire in an outage',async t=>{
  const f=await fixture(t);const base=Date.now();let remoteNow=base;let unavailable=true;let remoteState='unknown';const delivered=[];const accepted=new Map();
  const server=http.createServer(async(req,res)=>{
    let body='';for await(const chunk of req)body+=chunk;const payload=JSON.parse(body);
    if(unavailable){req.socket.destroy();return;}
    if(accepted.has(payload.eventId))assert.deepEqual(payload,accepted.get(payload.eventId));else accepted.set(payload.eventId,payload);
    const disposition=remoteNow-Date.parse(payload.observedAt)>15*60_000?'stale':payload.severity==='resolved'?'resolved':'queued';
    if(disposition!=='stale')remoteState=payload.severity==='resolved'?'resolved':'firing';
    delivered.push({payload,disposition});res.writeHead(202,{'content-type':'application/json'});res.end(JSON.stringify({persisted:true,eventId:payload.eventId,disposition}));
  });await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));t.after(()=>new Promise(resolve=>server.close(resolve)));
  f.cfg.tgagent.endpoint=`http://127.0.0.1:${server.address().port}`;
  const runner=new Runner(f.cfg,f.control,f.store,null,{bridge:new TgAgentBridge(f.cfg,{env:{DEVOPS_WATCH_TGAGENT_TOKEN:'fixture'}}),agent:async()=>assert.fail('Integrated dispatch must not start a local agent')});
  const firing=f.control.evaluate(snapshot(base,99));assert.equal(firing.length,1);await runner.dispatchOne();
  const originalFiring=f.store.db.prepare('SELECT payload FROM tgagent_events ORDER BY rowid LIMIT 1').get().payload;
  remoteNow=base+16*60_000;
  const refresh=f.control.evaluate(snapshot(remoteNow,99));assert.equal(refresh.length,1,'still-active freshly measured condition must reassert after outage');assert.equal(refresh[0].observedAt,remoteNow);
  unavailable=false;f.store.db.prepare('UPDATE tgagent_events SET due=0').run();await runner.dispatchOne();await runner.dispatchOne();
  assert.deepEqual(delivered.map(v=>v.disposition),['stale','queued']);assert.equal(remoteState,'firing');assert.equal(f.store.db.prepare('SELECT payload FROM tgagent_events ORDER BY rowid LIMIT 1').get().payload,originalFiring);
  remoteNow=base+17*60_000;assert.equal(f.control.evaluate(snapshot(remoteNow,20))[0].status,'resolved');
  unavailable=true;await runner.dispatchOne();const originalRecovery=f.store.db.prepare('SELECT payload FROM tgagent_events WHERE forwarded=0 ORDER BY rowid LIMIT 1').get().payload;
  remoteNow=base+35*60_000;const recovery=f.control.evaluate(snapshot(remoteNow,20));assert.equal(recovery.length,1,'confirmed normal state must reassert previously emitted recovery');assert.equal(recovery[0].status,'resolved');
  unavailable=false;f.store.db.prepare('UPDATE tgagent_events SET due=0').run();await runner.dispatchOne();await runner.dispatchOne();
  assert.deepEqual(delivered.map(v=>v.disposition),['stale','queued','stale','resolved']);assert.equal(remoteState,'resolved');
  assert.equal(delivered[2].payload.observedAt,new Date(base+17*60_000).toISOString());assert.equal(delivered[3].payload.observedAt,new Date(remoteNow).toISOString());
  assert.equal(f.store.db.prepare('SELECT payload FROM tgagent_events ORDER BY rowid LIMIT 1 OFFSET 2').get().payload,originalRecovery);
  assert.equal(new Set(delivered.map(v=>v.payload.eventId)).size,4);assert.equal(new Set(delivered.map(v=>v.payload.signal)).size,1);
});
test('reassertion is bounded to ten minutes, persisted, and absent for never-emitted healthy rules',async t=>{
  const f=await fixture(t);const base=Date.now();assert.equal(f.control.evaluate(snapshot(base,20)).length,0);assert.equal(f.control.evaluate(snapshot(base+2*interval,20)).length,0);
  const firingAt=base+3*interval;f.control.evaluate(snapshot(firingAt,99));
  assert.equal(f.store.get('rule:disk:/').lastEmittedAt,firingAt);
  assert.equal(f.control.evaluate(snapshot(firingAt+interval-1,99)).length,0);assert.equal(f.control.evaluate(snapshot(firingAt+interval,99)).length,1);
  const reopened=new Store(f.cfg.stateDir);assert.equal(reopened.get('rule:disk:/').lastEmittedAt,firingAt+interval);reopened.close();
  assert.equal(f.control.evaluate(snapshot(firingAt+interval,99)).length,0,'same snapshot cannot duplicate the new generation');
  assert.equal(f.store.get('rule:memory').lastEmittedAt,undefined);
});
test('unknown or still-bad below-threshold observations never fabricate recovery or fresh assertion',async t=>{
  const f=await fixture(t);const base=Date.now();assert.equal(f.control.evaluate(snapshot(base,92)).length,0);assert.equal(f.control.evaluate(snapshot(base+1,92)).length,1);
  f.cfg.thresholds.consecutiveSamples=5;
  assert.equal(f.control.evaluate(snapshot(base+interval+1,92)).length,0,'still-bad transitional sample must not emit resolved');
  assert.equal(f.control.evaluate(snapshot(base+2*interval,null)).filter(e=>e.kind==='disk-capacity').length,0,'missing mount cannot reassert a previously firing disk');
  assert.equal(f.store.get('rule:disk:/').lastEmittedAt,base+1);
});
test('local-agent rule behavior remains transition-only',async t=>{
  const f=await fixture(t,'local-agent');const base=Date.now();assert.equal(f.control.evaluate(snapshot(base,99)).length,1);
  assert.equal(f.control.evaluate(snapshot(base+2*interval,99)).length,0);assert.equal(f.control.evaluate(snapshot(base+2*interval+1,20)).length,1);
  assert.equal(f.control.evaluate(snapshot(base+4*interval,20)).length,0);assert.equal(f.store.get('rule:disk:/').lastEmittedAt,undefined);
});
