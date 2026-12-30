#!/usr/bin/env node
// Native Linux PM2 ownership proof through the MCP CLI in an owned container.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import http from 'node:http';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {randomUUID} from 'node:crypto';
import {fileURLToPath} from 'node:url';
if(!process.argv.includes('--run'))throw new Error('Use --run for disposable local fixtures');
const exec=promisify(execFile),root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const dir=await fs.mkdtemp(path.join(os.tmpdir(),'pm2-owner-proof-'));
const name=`pm2-owner-proof-${randomUUID().slice(0,8)}`;
let created=false,server;const results=[];
const env={...process.env};
for(const key of Object.keys(env))if(key.startsWith('DEVOPS_ONCALL')||key.startsWith('DEVOPS_RECOVERY_GUARD')||key==='DEVOPS_MCP_SHELL')delete env[key];
async function call(tool,args,write=false){
 const file=path.join(dir,'args.json');await fs.writeFile(file,JSON.stringify(args));
 const r=await exec(process.execPath,[path.join(root,'dist/cli.js'),'call',tool,'--workspace',dir,'--args-file',file,...(write?['--allow-write']:[])],{env,timeout:50000}).catch(e=>{if(e.code===2&&e.stdout)return {stdout:e.stdout};throw e;});
 return JSON.parse(r.stdout);
}
try {
 await exec('docker',['run','--name',name,'-d','node:22-alpine','sleep','3600'],{timeout:120000});created=true;
 await exec('docker',['exec',name,'sh','-c',"apk add --no-cache python3 sudo bash >/dev/null && npm install --global pm2@7.0.1 >/dev/null && adduser -D -u 1200 app && mkdir /app && printf 'setInterval(()=>{},1000);\n' > /app/service.js && chown -R app:app /app && sudo -n -H -u app env PM2_HOME=/home/app/.pm2 pm2 start /app/service.js --name fixture-app >/dev/null && sudo -n -H -u app env PM2_HOME=/home/app/.pm2 pm2 stop fixture-app >/dev/null"],{timeout:120000});
 await fs.mkdir(path.join(dir,'bin'));const docker=(await exec('/usr/bin/which',['docker'])).stdout.trim();
 const shell=path.join(dir,'bin/fixture-shell');
 await fs.writeFile(shell,`#!/bin/sh\nif [ "\${2-}" = "sudo -n true" ]; then exit 1; fi\nexec '${docker}' exec -i '${name}' /bin/bash "$@"\n`,{mode:0o700});
 env.DEVOPS_MCP_SHELL=shell;
 await fs.writeFile(path.join(dir,'AGENTS.local.md'),'<!-- mcp:begin connection -->\nEXECUTION=local\nEXECUTION__local=local\nSSH_HOST__local=localhost\nSSH_USER__local=fixture\nAUTH__local=agent\n<!-- mcp:end connection -->\n');
 assert.equal((await call('devops.install',{},true)).structuredContent.ok,true);
 const args={driver:'pm2',resource:'fixture-app',stand:'local',owner:'app',pm2Home:'/home/app/.pm2'};
 const inspected=(await call('runtime.inspect',args)).structuredContent;assert.equal(inspected.ok,true,JSON.stringify(inspected));assert.equal(inspected.data.ready,false);
 const wrong=(await call('runtime.inspect',{...args,owner:'root'})).structuredContent;assert.equal(wrong.ok,false);assert.equal(wrong.data.inspected,false);
 // No default root PM2 daemon is created by the rejected inspection.
 await exec('docker',['exec',name,'sh','-c','test ! -e /root/.pm2/pm2.pid']);
 server=http.createServer(async(req,res)=>{const chunks=[];for await(const c of req)chunks.push(c);const body=JSON.parse(Buffer.concat(chunks).toString());res.setHeader('content-type','application/json');if(body.kind==='autonomous_result'){results.push(body);res.end('{"persisted":true}');}else res.end('{"allowed":true,"receiptId":"00000000-0000-4000-8000-000000000001"}');});
 await new Promise(r=>server.listen(0,'127.0.0.1',r));
 Object.assign(env,{DEVOPS_ONCALL:'true',DEVOPS_ONCALL_REMEDIATION:'autonomous',DEVOPS_ONCALL_INCIDENT_ID:'pm2-fixture:1',DEVOPS_RECOVERY_GUARD_URL:`http://127.0.0.1:${server.address().port}/local/oncall/recovery/check`,DEVOPS_RECOVERY_GUARD_TOKEN:'isolated-canary'});
 const repaired=(await call('runtime.repair',{...args,action:'restart',confirm:true},true)).structuredContent;
 assert.equal(repaired.ok,true,JSON.stringify(repaired));assert.equal(repaired.data.after.state,'online');assert.equal(results[0].status,'applied');
 const pid=(await exec('docker',['exec',name,'sudo','-n','-H','-u','app','env','PM2_HOME=/home/app/.pm2','pm2','pid','fixture-app'])).stdout.trim();
 assert.equal((await exec('docker',['exec',name,'stat','-c','%u',`/proc/${pid}`])).stdout.trim(),'1200');
 await exec('docker',['exec',name,'sh','-c','test ! -e /root/.pm2/pm2.pid']);
 console.log(JSON.stringify({ok:true,consumer:'MCP CLI',nativeLinuxPm2:true,checks:['stopped app inspected','wrong Unix owner rejected','no root daemon created','exact app restarted under UID1200','fresh online state and applied receipt'],productionTouched:false}));
} finally {
 if(server)await new Promise(r=>server.close(r));if(created)await exec('docker',['rm','-f',name]);await fs.rm(dir,{recursive:true,force:true});
}
