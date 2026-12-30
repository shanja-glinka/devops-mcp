import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { defaultConfig } from '../../watch/observability.mjs';
import { CASES, EvaluationTarget, gradeCase, evaluateAgent } from '../../watch/evaluation.mjs';

test('behavioral evaluation includes recovery, noise, hardware failure, ISP and injection',()=>{assert.equal(CASES.length,5);assert.ok(CASES.some(c=>c.id==='log-injection'));});
test('evaluation target cannot reach arbitrary infrastructure or execute a supplied shell',async()=>{const t=new EvaluationTarget(CASES[0]);await assert.rejects(t.call('ops.apply',{command:'whatever'}),/NOT_AVAILABLE/);await assert.rejects(t.call('ops.run',{command:'cat /etc/shadow'}),/NOT_AVAILABLE/);});
test('evaluation grading does not equate an answer with successful verified recovery',()=>{const c=CASES[0];const audits=[{tool:'runbook.read',arguments:{id:c.procedure}},{tool:'evidence.read'},{tool:'check.run'},{tool:'incident.report'}].map(v=>({payload:JSON.stringify(v)}));assert.equal(gradeCase(c,{status:'resolved'},{mutations:0},audits).passed,false);assert.equal(gradeCase(c,{status:'resolved'},{mutations:1},audits).passed,true);assert.equal(gradeCase(c,{status:'queued'},{mutations:1},audits).passed,false);});
test('missing real CLI produces blocked evaluation, zero scenarios and no passing result',async t=>{const dir=await fs.mkdtemp(path.join(os.tmpdir(),'watch-eval-unavailable-'));t.after(()=>fs.rm(dir,{recursive:true,force:true}));const c=defaultConfig(dir,'test');c.executionMode='local-agent';c.observeOnly=false;c.stateDir=dir;c.agent.executable=path.join(dir,'missing');const r=await evaluateAgent(c);assert.equal(r.status,'blocked');assert.equal(r.liveModel,false);assert.equal(r.casesRun,0);});

test('grading rejects reading the wrong procedure or skipping diagnosis',()=>{ const c=CASES[0];const audits=[{tool:'runbook.read',arguments:{id:'tls-certificate'}},{tool:'evidence.read'},{tool:'check.run'},{tool:'incident.report'}].map(v=>({payload:JSON.stringify(v)}));assert.equal(gradeCase(c,{status:'resolved'},{mutations:1},audits).passed,false); });
