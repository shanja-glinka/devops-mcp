import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import http from 'node:http';
import net from 'node:net';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { McpClient } from '../../watch/rpc.mjs';
import { Store } from '../../watch/store.mjs';
import { defaultConfig, Observability, quote } from '../../watch/observability.mjs';
import { Controller } from '../../watch/controller.mjs';
import { Runner } from '../../watch/runner.mjs';
const exec=promisify(execFile);
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../..');
async function port(){const s=net.createServer();await new Promise(r=>s.listen(0,'127.0.0.1',r));const p=s.address().port;await new Promise(r=>s.close(r));return p;}

test('REAL nginx + Node upstream + repository MCP: diagnose 502, repair scoped config, verify recovery and prevent replay', async t=>{
  const nginx=process.env.WATCH_TEST_NGINX??'/usr/sbin/nginx';
  try{await fs.access(nginx);await fs.access(path.join(root,'dist/index.js'));}catch{if(process.env.WATCH_REQUIRE_REAL_SERVICES==='1')throw Error('REAL_NGINX_OR_BUILD_REQUIRED');t.skip('Real service dependencies unavailable; not counted as passed');return;}
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'watch-real-nginx-'));let core,runner,store,app;
  t.after(async()=>{await runner?.close();core?.close();try{await exec(nginx,['-p',dir,'-c',path.join(dir,'nginx.conf'),'-s','quit']);}catch{};if(app)await new Promise(r=>app.close(r));store?.close();await new Promise(r=>setTimeout(r,100));await fs.rm(dir,{recursive:true,force:true});});
  const listenPort=await port();const unavailablePort=await port();
  app=http.createServer((_req,res)=>{res.writeHead(200);res.end('application-ok');});await new Promise(r=>app.listen(0,'127.0.0.1',r));
  const config=upstream=>`pid ${dir}/nginx.pid;\nerror_log ${dir}/error.log;\nevents {}\nhttp { client_body_temp_path body; proxy_temp_path proxy; fastcgi_temp_path fastcgi; uwsgi_temp_path uwsgi; scgi_temp_path scgi; access_log ${dir}/access.log; server { listen 127.0.0.1:${listenPort}; location / { proxy_pass http://127.0.0.1:${upstream}; } } }\n`;
  await fs.writeFile(path.join(dir,'nginx.conf'),config(unavailablePort));await fs.writeFile(path.join(dir,'good.conf'),config(app.address().port));
  await exec(nginx,['-p',dir,'-c',path.join(dir,'nginx.conf')]);
  await fs.writeFile(path.join(dir,'AGENTS.local.md'),'<!-- mcp:begin connection -->\nEXECUTION=local\n<!-- mcp:end connection -->\n');
  core=await new McpClient(process.execPath,[path.join(root,'dist/index.js')],{cwd:dir,env:{...process.env,DEVOPS_WORKSPACE_ROOT:dir,DEVOPS_SAFE_MODE:'0'}}).connect();
  await core.call('devops.install');await core.call('tools.configure',{mode:'all'});await core.call('stand.init',{name:'test',execution:'local'});
  const cfg=defaultConfig(dir,'test');cfg.executionMode='local-agent';cfg.observeOnly=false;cfg.stateDir=path.join(dir,'state');cfg.sources=[{id:'nginx-access',type:'file',path:path.join(dir,'access.log'),fromBeginning:true,required:true}];cfg.discover={nginx:false,pm2:false,vector:false};cfg.allowedLogRoots=[dir];cfg.ingress.port=0;cfg.thresholds.consecutiveSamples=1;
  const url=`http://127.0.0.1:${listenPort}/`;
  cfg.checks=[{id:'application',type:'http',url,bodyIncludes:'application-ok',kind:'availability'},{id:'bad-upstream',type:'http',url,status:502,monitor:false}];
  cfg.actions=[{id:'repair-test-route',enabled:true,preapproved:true,kinds:['availability'],resources:['application'],tool:'ops.apply',args:{command:`cp ${quote(path.join(dir,'good.conf'))} ${quote(path.join(dir,'nginx.conf'))} && ${nginx} -p ${quote(dir)} -c ${quote(path.join(dir,'nginx.conf'))} -t && ${nginx} -p ${quote(dir)} -c ${quote(path.join(dir,'nginx.conf'))} -s reload`},prechecks:['bad-upstream'],postchecks:['application'],cooldownSeconds:60,maxPerDay:1,settleSeconds:1,verifySeconds:2}];
  store=new Store(cfg.stateDir);const obs=new Observability(cfg,core,store);const control=new Controller(cfg,core,store,obs);runner=new Runner(cfg,control,store,obs);
  assert.equal((await obs.check('application')).ok,false);
  const snapshot=await obs.poll();
  // Only the HTTP fixture belongs to this test. Host mounts such as devfs can report 100% in use.
  snapshot.signals.filesystems=[];
  const events=control.evaluate(snapshot);assert.ok(events.some(e=>e.resource==='application'));
  const incident=store.claim();assert.equal(incident.payload.resource,'application');const session={id:incident.id,generation:incident.generation,expiresAt:Date.now()+30000,token:'test-local-capability'};
  await runner.listen();runner.sessions.set(session.id,session);
  const gateway=await new McpClient(process.execPath,[path.join(root,'watch/gateway.mjs')],{env:{...process.env,DEVOPS_WATCH_RPC_URL:runner.url+'/rpc',DEVOPS_WATCH_RPC_TOKEN:session.token}}).connect();t.after(()=>gateway.close());
  await gateway.call('runbook.read',{id:'nginx-upstream'});const probe=await gateway.call('diagnostic.run',{id:'network.listeners'});assert.ok(probe.evidenceId);
  const action=await gateway.call('remediation.execute',{actionId:'repair-test-route',reason:'Isolated test: invalid upstream confirmed by expected 502; applying preauthored config only'});assert.equal(action.status,'succeeded',JSON.stringify(action));
  assert.equal(await(await fetch(url)).text(),'application-ok');
  const replay=await gateway.call('remediation.execute',{actionId:'repair-test-route',reason:'Replay must return ledger, not repeat reload'});assert.equal(replay.id,action.id);assert.equal(store.db.prepare('SELECT count(*) AS n FROM actions').get().n,1);
  assert.equal(await runner.recovered(incident),true);
  console.log('REAL_SERVICE_RECOVERY_VERIFIED; TEST_CLIENT_NOT_LIVE_LLM');
});
