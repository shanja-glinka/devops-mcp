#!/usr/bin/env node
// Native MCP CLI against one disposable local Docker resource; no production access.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
if (!process.argv.includes('--run')) throw new Error('Use --run for disposable local fixtures');
const exec = promisify(execFile);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'runtime-repair-proof-'));
const name = `runtime-repair-proof-${randomUUID().slice(0,8)}`;
const env = {...process.env};
for (const key of Object.keys(env)) if (key.startsWith('DEVOPS_ONCALL') || key.startsWith('DEVOPS_RECOVERY_GUARD') || key === 'DEVOPS_SHELL') delete env[key];
let created=false, protectedCreated=false, server;
const protectedName=name+'-database';
const reservations=[], results=[];
let deny=false;
async function call(tool,args,write=false) {
 const file=path.join(dir,'args.json'); await fs.writeFile(file,JSON.stringify(args));
 const out=await exec(process.execPath,[path.join(root,'dist/cli.js'),'call',tool,'--workspace',dir,'--args-file',file,...(write?['--allow-write']:[])],{env,timeout:45000}).catch(e=>{if(e.code===2&&e.stdout)return {stdout:e.stdout};throw e;});
 return JSON.parse(out.stdout);
}
try {
 await exec('docker',['create','--name',name,'alpine:3.22','sleep','3600']); created=true;
 await fs.writeFile(path.join(dir,'AGENTS.local.md'),'<!-- mcp:begin connection -->\nEXECUTION=local\nEXECUTION__local=local\nSSH_HOST__local=localhost\nSSH_USER__local=fixture\nAUTH__local=agent\n<!-- mcp:end connection -->\n');
 assert.equal((await call('devops.install',{},true)).structuredContent.ok,true);
 const args={driver:'docker',resource:name,stand:'local'};
 const initial=await call('runtime.inspect',args);assert.equal(initial.structuredContent?.data?.state,'created',JSON.stringify(initial));
 env.DEVOPS_ONCALL='true';env.DEVOPS_ONCALL_REMEDIATION='autonomous';env.DEVOPS_ONCALL_INCIDENT_ID='fixture:1';
 const repair={...args,action:'restart',confirm:true};
 const missing=await call('runtime.repair',repair,true);
 assert.ok(missing.isError || missing.structuredContent?.ok===false); assert.match(JSON.stringify(missing),/guard missing/i);
 assert.equal((await exec('docker',['inspect','--format','{{.State.Status}}',name])).stdout.trim(),'created');
 server=http.createServer(async(req,res)=>{
  const chunks=[];for await(const c of req)chunks.push(c);
  const body=JSON.parse(Buffer.concat(chunks).toString());
  assert.equal(req.headers.authorization,'Bearer isolated-proof-token');
  res.setHeader('content-type','application/json');
  if(body.kind==='autonomous_result'){results.push(body);res.end(JSON.stringify({persisted:true}));return;}
  reservations.push(body);res.end(JSON.stringify(deny?{allowed:false,reason:'action_already_attempted'}:{allowed:true,receiptId:'00000000-0000-4000-8000-000000000001'}));
 });
 await new Promise(r=>server.listen(0,'127.0.0.1',r));
 env.DEVOPS_RECOVERY_GUARD_URL=`http://127.0.0.1:${server.address().port}/local/oncall/recovery/check`;env.DEVOPS_RECOVERY_GUARD_TOKEN='isolated-proof-token';
 const repaired=(await call('runtime.repair',repair,true)).structuredContent;
 assert.equal(repaired.ok,true);assert.equal(repaired.changed,true);assert.equal(repaired.data.after.ready,true);
 assert.equal(reservations.length,1);assert.equal(reservations[0].incidentId,'fixture:1');assert.equal(results[0].status,'applied');
 assert.equal((await call('runtime.repair',repair,true)).structuredContent.changed,false);assert.equal(reservations.length,1);
 // Application failure may coexist with a running process; the causal live guard owns that evidence.
 deny=true;
 const denied=await call('runtime.repair',{...repair,failureScope:'application'},true);
 assert.match(JSON.stringify(denied),/action_already_attempted/);assert.equal(results.length,1);
 for(const extra of [{resource:'all'},{action:'reload'},{command:'docker rm'},{driver:['docker']}]){
  const rejected=await call('runtime.repair',{...repair,...extra},true);assert.ok(rejected.isError || rejected.structuredContent?.ok===false);
 }
 await exec('docker',['create','--name',protectedName,'redis:7-alpine','redis-server','--save','','--appendonly','no']);protectedCreated=true;
 const protectedResult=(await call('runtime.repair',{...repair,resource:protectedName},true)).structuredContent;assert.equal(protectedResult.changed,false);assert.equal(protectedResult.data.reason,'operator_approval_required');assert.equal(results.length,1);
 console.log(JSON.stringify({ok:true,consumer:'MCP CLI',nativeDocker:true,checks:['missing guard blocks action','repair without catalogue starts exact container','receipt reports applied','healthy runtime prevents repeat','application fault uses live causal guard','unsafe parameters rejected','native database image requires approval'],productionTouched:false}));
} finally {
 if(server)await new Promise(r=>server.close(r));
 if(protectedCreated)await exec('docker',['rm','-f',protectedName]);
 if(created)await exec('docker',['rm','-f',name]);
 await fs.rm(dir,{recursive:true,force:true});
}
