import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { execFile } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { defaultConfig } from '../../watch/observability.mjs';
import { McpClient } from '../../watch/rpc.mjs';
const exec = promisify(execFile);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

test('real processes: CLI -> runner -> agent CLI fixture -> MCP gateway -> core fixture -> recovery ledger', async t => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'devops-watch-e2e-')); t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const state = path.join(dir, 'target.json'); await fs.writeFile(state, JSON.stringify({ active: false, mutations: 0 }));
  const coreFile = path.join(dir, 'core.mjs'); const agentFile = path.join(dir, 'claude');
  await fs.writeFile(coreFile, `import fs from 'node:fs';\nimport {serveStdio} from ${JSON.stringify(pathToFileURL(path.join(root, 'watch/rpc.mjs')).href)};\nconst file=${JSON.stringify(state)};\nserveStdio(async (method, p) => {\n if(method==='tools/list') return {tools:[{name:'ops.run',inputSchema:{type:'object'}}]};\n let result={ok:true,data:{}}; if(p.name==='safety.get') result.data={mode:'standard'}; const s=JSON.parse(fs.readFileSync(file));\n if(p.name==='ops.run'){let stdout=''; const c=p.arguments.command;\n if(c==='df -Pk'||c==='df -Pi') stdout='Filesystem Blocks Used Available Capacity Mounted on\\n/dev/test 100 20 80 20% /\\n';\n else if(c==='cat /proc/meminfo') stdout='MemTotal: 1000 kB\\nMemAvailable: 800 kB\\n';\n else if(c.startsWith('systemctl show')) stdout=s.active?'active\\n':'inactive\\n';\n else throw Error('Unexpected command '+c);\n result={ok:true,data:{stdout}};\n } else if(p.name==='pm2.restart'){s.active=true;s.mutations++;fs.writeFileSync(file,JSON.stringify(s));}\n return {content:[{type:'text',text:JSON.stringify(result)}]};\n});\n`);
  await fs.writeFile(agentFile, `#!/usr/bin/env node\nimport {McpClient} from ${JSON.stringify(pathToFileURL(path.join(root, 'watch/rpc.mjs')).href)};\nconst args=process.argv;\nif(!args.includes('--strict-mcp-config')||args[args.indexOf('--tools')+1]!=='') process.exit(31);\nconst cfg=JSON.parse(args[args.indexOf('--mcp-config')+1]).mcpServers.devops_watch;\nconst c=await new McpClient(cfg.command,cfg.args,{env:{...process.env,...cfg.env}}).connect();\ntry { const tools=await c.request('tools/list');if(tools.tools.some(t=>t.name==='ops.apply'||t.name==='safety.configure'))throw Error('tool leak');\n await c.call('skill.read',{name:'triage'}); await c.call('watch.status');\n const a=await c.call('remediation.execute',{actionId:'restore-app',reason:'fixture prechecks confirmed'});if(a.status!=='succeeded')throw Error('not recovered');\n await c.call('incident.report',{outcome:'resolved',summary:'Recovered by approved action',evidence:[],next:''});\n console.log(JSON.stringify({type:'result',result:'done'}));\n}finally{c.close();}\n`, { mode: 0o700 });
  const cfg = defaultConfig(dir, 'test'); cfg.executionMode = 'local-agent'; cfg.observeOnly = false; cfg.stateDir = path.join(dir, 'watch-state'); cfg.core = { command: process.execPath, args: [coreFile] }; cfg.agent.executable = agentFile; cfg.agent.timeoutSeconds = 20; cfg.ingress.port = 0; cfg.sources = []; cfg.discover = { nginx: false, pm2: false }; cfg.thresholds.consecutiveSamples = 1;
  cfg.checks = [{ id: 'app', type: 'command', command: 'systemctl show app --property=ActiveState --value', expected: 'active', kind: 'availability' }, { id: 'down', type: 'command', command: 'systemctl show app --property=ActiveState --value', expected: 'inactive', monitor: false }];
  cfg.actions = [{ id: 'restore-app', enabled: true, preapproved: true, tool: 'pm2.restart', args: { process: 'app' }, kinds: ['availability'], resources: ['app'], prechecks: ['down'], postchecks: ['app'], verifySeconds: 2, cooldownSeconds: 60, maxPerDay: 1 }];
  const configFile = path.join(dir, 'watch.json'); await fs.writeFile(configFile, JSON.stringify(cfg));
  await exec(process.execPath, [path.join(root, 'watch/cli.mjs'), 'once', '--config', configFile], { timeout: 15000, maxBuffer: 200000 });
  assert.deepEqual(JSON.parse(await fs.readFile(state, 'utf8')), { active: true, mutations: 1 });
  const db = new DatabaseSync(path.join(cfg.stateDir, 'watch.sqlite'), { readOnly: true });
  assert.equal(db.prepare('SELECT status FROM actions').get().status, 'succeeded'); assert.equal(db.prepare('SELECT status FROM incidents').get().status, 'resolved'); db.close();
  // A second process run observes healthy state; it must not repeat the change.
  await exec(process.execPath, [path.join(root, 'watch/cli.mjs'), 'once', '--config', configFile], { timeout: 15000, maxBuffer: 200000 });
  assert.equal(JSON.parse(await fs.readFile(state, 'utf8')).mutations, 1);
});

test('built repository core: real stdio bootstrap and native file inspection', async t => {
  try { await fs.access(path.join(root, 'dist/index.js')); } catch { t.skip('Build dist/index.js first; GitHub Actions runs this after npm run build.'); return; }
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'devops-watch-core-')); t.after(() => fs.rm(dir, { recursive: true, force: true }));
  await fs.writeFile(path.join(dir, 'AGENTS.local.md'), '# Test only\n<!-- mcp:begin connection -->\nEXECUTION=local\n<!-- mcp:end connection -->\n');
  await fs.writeFile(path.join(dir, 'evidence.log'), 'native-check\n');
  const client = await new McpClient(process.execPath, [path.join(root, 'dist/index.js')], { cwd: dir, env: { ...process.env, DEVOPS_WORKSPACE_ROOT: dir, DEVOPS_SAFE_MODE: '1' } }).connect(); t.after(() => client.close());
  await client.call('devops.install'); await client.call('tools.configure', { mode: 'all' });
  const result = await client.call('ops.run', { command: `tail -n 1 '${path.join(dir, 'evidence.log')}'` }); assert.equal(result.ok, true); assert.match(result.data.stdout, /native-check/);
});
