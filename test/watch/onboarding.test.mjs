import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { onboard } from '../../watch/onboard.mjs';
import { loadConfig } from '../../watch/observability.mjs';
import { fileURLToPath } from 'node:url';

test('real built MCP onboards an explicit local disposable project without installing a collector',async t=>{
  const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../..');
  try{await fs.access(path.join(root,'dist/index.js'));}catch{t.skip('requires built core');return;}
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'watch-onboard-real-'));t.after(()=>fs.rm(dir,{recursive:true,force:true}));
  const project=path.join(dir,'project');await fs.mkdir(project);
  const configFile=path.join(dir,'watch.json');const result=await onboard({project,stand:'test',agent:'codex',local:true,configFile});
  assert.equal(result.targetChanged,false);const cfg=await loadConfig(configFile);assert.equal(cfg.stand,'test');assert.equal(cfg.agent.kind,'codex');assert.equal(cfg.actions.length,0);
  assert.ok((await fs.readFile(path.join(project,'AGENTS.local.md'),'utf8')).includes('EXECUTION__test=local'));
  await assert.rejects(onboard({project,stand:'other',agent:'codex',local:true,configFile}),/EEXIST/);
});
