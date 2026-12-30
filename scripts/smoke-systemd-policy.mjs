#!/usr/bin/env node
// Real CLI/Python inspection against a fixture systemctl, not a live systemd host.
import assert from 'node:assert/strict';import fs from 'node:fs/promises';import path from 'node:path';import os from 'node:os';import http from 'node:http';import {execFile} from 'node:child_process';import {promisify} from 'node:util';import {fileURLToPath} from 'node:url';
if(!process.argv.includes('--run'))throw new Error('Use --run for isolated fixtures');
const exec=promisify(execFile),root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');const dir=await fs.mkdtemp(path.join(os.tmpdir(),'systemd-policy-proof-'));const env={...process.env};let server,reserved=0;
for(const key of Object.keys(env))if(key.startsWith('DEVOPS_ONCALL')||key.startsWith('DEVOPS_RECOVERY_GUARD')||key==='DEVOPS_MCP_SHELL')delete env[key];
const quote=v=>"'"+v.replaceAll("'","'\\''")+"'";
async function call(tool,args,write=false){const f=path.join(dir,'args.json');await fs.writeFile(f,JSON.stringify(args));const r=await exec(process.execPath,[path.join(root,'dist/cli.js'),'call',tool,'--workspace',dir,'--args-file',f,...(write?['--allow-write']:[])],{env,timeout:30000}).catch(e=>{if(e.code===2&&e.stdout)return {stdout:e.stdout};throw e;});return JSON.parse(r.stdout).structuredContent;}
try {
 await fs.mkdir(path.join(dir,'bin'));const mark=path.join(dir,'performed');
 await fs.writeFile(path.join(dir,'bin/systemctl'),`#!/bin/sh
if [ "$1" = restart ]; then printf performed > ${quote(mark)}; exit 0; fi
if [ "$3" = --property=LoadState ]; then
 printf 'LoadState=loaded\\n'; if [ -e ${quote(mark)} ]; then printf 'ActiveState=active\\n'; else printf 'ActiveState=inactive\\n'; fi; exit 0
fi
if [ "$3" = --property=ExecStart ]; then
 case "$2" in
 opaque.service) printf '{ path=/bin/bash ; argv[]=/bin/bash /opt/custom/start.sh ; }\\n';;
 hidden.service) printf '{ path=/usr/bin/postgres ; argv[]=/usr/bin/postgres ; }\\n';;
 *) printf '{ path=/usr/bin/node ; argv[]=/usr/bin/node /app/main.js ; }\\n';;
 esac; exit 0
fi
printf 'ExecStartPre=\\nExecStartPost=\\nExecStopPost=\\n'
if [ "$2" = hooked.service ]; then printf 'ExecStop={ path=/bin/sh ; argv[]=/bin/sh /opt/custom/change-state.sh ; }\\n'; else printf 'ExecStop=\\n'; fi
`,{mode:0o700});
 const shell=path.join(dir,'bin/fixture-shell');await fs.writeFile(shell,'#!/bin/sh\nif [ "${2-}" = "sudo -n true" ]; then exit 1; fi\nexec /bin/sh -c "$2"\n',{mode:0o700});env.DEVOPS_MCP_SHELL=shell;env.PATH=`${path.join(dir,'bin')}:${env.PATH}`;
 await fs.writeFile(path.join(dir,'AGENTS.local.md'),'<!-- mcp:begin connection -->\nEXECUTION=local\nEXECUTION__local=local\nSSH_HOST__local=localhost\nSSH_USER__local=fixture\nAUTH__local=agent\n<!-- mcp:end connection -->\n');assert.equal((await call('devops.install',{},true)).ok,true);
 server=http.createServer(async(req,res)=>{const chunks=[];for await(const c of req)chunks.push(c);const b=JSON.parse(Buffer.concat(chunks).toString());res.setHeader('content-type','application/json');if(b.kind==='autonomous'){reserved++;res.end('{"allowed":true,"receiptId":"00000000-0000-4000-8000-000000000001"}');}else res.end('{"persisted":true}');});await new Promise(r=>server.listen(0,'127.0.0.1',r));
 Object.assign(env,{DEVOPS_ONCALL:'true',DEVOPS_ONCALL_REMEDIATION:'autonomous',DEVOPS_ONCALL_INCIDENT_ID:'systemd:1',DEVOPS_RECOVERY_GUARD_URL:`http://127.0.0.1:${server.address().port}/local/oncall/recovery/check`,DEVOPS_RECOVERY_GUARD_TOKEN:'isolated-fixture'});
 const args={driver:'systemd',stand:'local',action:'restart',confirm:true};
 for(const resource of ['hooked.service','opaque.service','hidden.service']){const r=await call('runtime.repair',{...args,resource},true);assert.equal(r.changed,false);assert.equal(r.data.reason,'operator_approval_required',JSON.stringify(r));}
 assert.equal(reserved,0);await assert.rejects(fs.access(mark));
 const safe=await call('runtime.repair',{...args,resource:'app.service'},true);assert.equal(safe.ok,true,JSON.stringify(safe));assert.equal(safe.data.after.ready,true);assert.equal(reserved,1);
 console.log(JSON.stringify({ok:true,consumer:'MCP CLI and Python',fixtureSystemctl:true,liveSystemd:false,checks:['opaque lifecycle hook denied','opaque ExecStart denied','hidden database executable denied','direct app with empty hooks repairs and checks ready'],productionTouched:false}));
}finally{if(server)await new Promise(r=>server.close(r));await fs.rm(dir,{recursive:true,force:true});}
