import assert from 'node:assert/strict';
import test from 'node:test';
import type {CommandExecutor, RemoteCommandResult} from '../src/types.js';
import {runtimeMaintenance, runtimeRepairParameters} from '../src/runtime-repair.js';
import {oncallBlockReason, safetyBlockReason} from '../src/safety-policy.js';

const base={driver:'pm2',resource:'sample-runtime',stand:'production',owner:'fixtureapp',pm2Home:'/home/fixtureapp/.pm2',action:'restart',confirm:true};
test('typed runtime repair rejects broad, opaque and dangerous requests',()=>{
 for(const extra of [{resource:'all'},{resource:'x;whoami'},{driver:['pm2']},{action:['restart']},{pm2Home:'/home/x/../root'},{probeUrl:'https://example.com'},{probeUrl:'http://127.0.0.1/x?token=secret'},{command:'opaque'},{confirm:false}])
  assert.throws(()=>runtimeRepairParameters({...base,...extra},true));
 for(const resource of ['ssh.service','postgresql.service','systemd-networkd.service','redis.service','mysql.service','mariadb.service','docker.service'])assert.throws(()=>runtimeRepairParameters({driver:'systemd',resource,stand:'production',action:'restart',confirm:true},true),/operator/);
 assert.equal(safetyBlockReason('read-only','runtime.repair')!==null,true);
 assert.equal(safetyBlockReason('read-only','runtime.inspect'),null);
 const mode=process.env.DEVOPS_ONCALL_REMEDIATION;
 try {delete process.env.DEVOPS_ONCALL_REMEDIATION;assert.ok(oncallBlockReason('runtime.repair',{},true));process.env.DEVOPS_ONCALL_REMEDIATION='autonomous';assert.equal(oncallBlockReason('runtime.repair',{},true),null);assert.ok(oncallBlockReason('ops.apply',{},true));assert.ok(oncallBlockReason('safety.configure',{},true));}
 finally {if(mode===undefined)delete process.env.DEVOPS_ONCALL_REMEDIATION;else process.env.DEVOPS_ONCALL_REMEDIATION=mode;}
});
test('partial command failure and timeout never claim no change or recovered service',async()=>{
 const prior=process.env.DEVOPS_ONCALL;delete process.env.DEVOPS_ONCALL;
 try {
  for(const timeout of [false,true]){
   let n=0;
   const execute=async(command:string):Promise<RemoteCommandResult>=>{n++;return {command,ok:n!==2,stdout:n===2?'':JSON.stringify({inspected:true,ready:false,state:'inactive'}),stderr:'',code:n===2?1:0,timedOut:n===2&&timeout,durationMs:1};};
   const executor={exec:execute,execWithSudoFallback:execute,putContent:async()=>{},dispose:async()=>{}} satisfies CommandExecutor;
   const result=await runtimeMaintenance(executor,base,true);
   assert.equal(result.ok,false);assert.equal(result.changed,true);assert.equal((result.data as {status:string}).status,timeout?'unknown':'failed');
  }
 } finally {if(prior!==undefined)process.env.DEVOPS_ONCALL=prior;}
});
