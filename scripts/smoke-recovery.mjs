#!/usr/bin/env node
// Isolated opt-in proof: actual Redis container, real HTTP process, MCP and CLI.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import http from 'node:http';
import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
const exec = promisify(execFile);
if (!process.argv.includes('--run')) throw new Error('Use --run to authorize creation/removal of isolated local fixtures.');
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
await fs.access(path.join(root, 'dist', 'cli.js'));
await exec('docker', ['info', '--format', '{{.ServerVersion}}']);
const dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'devops-recovery-smoke-')));
const name = 'devops-recovery-' + createHash('sha256').update(dir).digest('hex').slice(0, 12);
let app;
let guard;
const env = { ...process.env };
for (const key of ['DEVOPS_ONCALL', 'DEVOPS_RECOVERY_GUARD_URL', 'DEVOPS_RECOVERY_GUARD_TOKEN', 'DEVOPS_SHELL']) delete env[key];
const quote = value => "'" + value.replaceAll("'", "'\\''") + "'";
async function port() {
  const server = net.createServer(); await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const selected = server.address().port; await new Promise(resolve => server.close(resolve)); return selected;
}
async function poll(check, timeout = 10000) {
  const until = Date.now() + timeout;
  while (Date.now() < until) { try { if (await check()) return; } catch {} await new Promise(resolve => setTimeout(resolve, 100)); }
  throw new Error('Fixture verification timeout');
}
async function call(tool, args, allow = false) {
  const file = path.join(dir, 'args.json'); await fs.writeFile(file, JSON.stringify(args));
  const { stdout } = await exec(process.execPath, [path.join(root, 'dist', 'cli.js'), 'call', tool, '--workspace', dir, '--args-file', file, ...(allow ? ['--allow-write'] : [])], { env, timeout: 90000, maxBuffer: 1048576 }).catch(error => { if (error.code === 2 && error.stdout) return { stdout: error.stdout }; throw error; });
  const envelope = JSON.parse(stdout);
  const result = envelope.structuredContent ?? JSON.parse(envelope.content.find(c => c.type === 'text').text);
  return result;
}
try {
  const redisPort = await port(), appPort = await port();
  await exec('docker', ['create', '--name', name, '-p', `127.0.0.1:${redisPort}:6379`, 'redis:7-alpine', 'redis-server', '--save', '', '--appendonly', 'no']);
  await fs.mkdir(path.join(dir, 'runbooks')); await fs.mkdir(path.join(dir, 'bin'));
  const docker = (await exec('/usr/bin/which', ['docker'])).stdout.trim();
  await fs.writeFile(path.join(dir, 'bin', 'redis-cli'), `#!/bin/sh\nexec ${quote(docker)} exec ${quote(name)} redis-cli "$@"\n`, { mode: 0o755 });
  // Redis-cli remains the real container client; only its isolated transport is adapted.
  env.PATH = path.join(dir, 'bin') + ':' + env.PATH;
  const pidFile = path.join(dir, 'app.pid');
  const appFile = path.join(dir, 'app.cjs');
  await fs.writeFile(appFile, `const http=require('node:http'),net=require('node:net'),fs=require('node:fs');\nlet ready=false;const client=net.createConnection(${redisPort},'127.0.0.1');client.setTimeout(500);client.on('connect',()=>client.write('*1\\r\\n$4\\r\\nPING\\r\\n'));client.on('data',data=>{ready=data.toString().startsWith('+PONG');client.destroy();});client.on('timeout',()=>client.destroy());client.on('error',()=>{});client.on('close',()=>{http.createServer((req,res)=>{res.writeHead(ready?200:503,{'content-type':'application/json'});res.end(JSON.stringify({dependencies:[{dependency:'redis',status:ready?'ready':'not_ready'}]}));}).listen(${appPort},'127.0.0.1',()=>fs.writeFileSync(${JSON.stringify(pidFile)},String(process.pid)));});\n`);
  app = spawn(process.execPath, [appFile], { env, stdio: 'ignore' });
  const url = `http://127.0.0.1:${appPort}/ready`;
  await poll(async () => (await fetch(url)).status === 503);
  const original = Number(await fs.readFile(pidFile, 'utf8'));
  await exec('docker', ['start', name]);
  await poll(async () => (await exec('docker', ['exec', name, 'redis-cli', 'PING'])).stdout.trim() === 'PONG');
  assert.equal((await fetch(url)).status, 503, 'Redis recovery alone must not mark the app recovered');
  const script = `#!/bin/bash\nset -euo pipefail\nold=$(cat ${quote(pidFile)})\nkill "$old"\nfor i in {1..50}; do if ! kill -0 "$old" 2>/dev/null; then break; fi; sleep 0.1; done\nnohup ${quote(process.execPath)} ${quote(appFile)} >/dev/null 2>&1 &\n`;
  await fs.writeFile(path.join(dir, 'runbooks', 'restart-fixture.sh'), script);
  await fs.writeFile(path.join(dir, 'AGENTS.local.md'), '<!-- mcp:begin connection -->\nEXECUTION=local\n<!-- mcp:end connection -->\n');
  await call('devops.install', {}, true);
  const redis = { id: 'redis-recovered', kind: 'redis', host: '127.0.0.1', port: 6379 };
  const procedure = { id: 'fixture-app-reconnect', title: 'Isolated Redis/app recovery', stand: 'default', resource: 'isolated-app', kinds: ['availability'], enabled: true, preapproved: true, stateDir: path.join(dir, 'ledger'), prechecks: [redis, { id: 'app-still-503', kind: 'http', url, status: 503, dependencies: { redis: 'not_ready' } }], postchecks: [redis, { id: 'app-ready', kind: 'http', url, status: 200, dependencies: { redis: 'ready' } }], action: { runbook: 'restart-fixture.sh', sha256: createHash('sha256').update(script).digest('hex') }, cooldownSeconds: 300, maxAttemptsPerDay: 1, actionTimeoutSeconds: 10, postcheckSamples: 3, postcheckIntervalSeconds: 1 };
  await fs.writeFile(path.join(dir, '.devops-mcp', 'recovery.json'), JSON.stringify({ version: 1, procedures: [procedure] }));
  const inspect = await call('recovery.inspect', { procedureId: procedure.id }); assert.equal(inspect.ok, true);
  assert.deepEqual(inspect.data.checks.map(c => c.id), ['redis-recovered', 'app-still-503']);
  const request = { procedureId: procedure.id, incidentId: 'redis:isolated-episode', reason: 'Independent Redis PONG; app retains startup failure and 503.', confirm: true };
  env.DEVOPS_ONCALL = 'true';
  const forbiddenMarker = path.join(dir, 'bypass');
  const bypass = await call('ops.apply', { command: `touch ${quote(forbiddenMarker)}`, confirm: true }, true);
  assert.match(bypass.summary, /operator-approved recovery/); await assert.rejects(fs.access(forbiddenMarker));
  const absentGuard = await call('recovery.execute', request, true); assert.match(absentGuard.summary, /guard missing/);
  assert.equal((await fetch(url)).status, 503);
  let guardAllowed = false;
  guard = http.createServer((_request, response) => { response.setHeader('content-type', 'application/json'); response.end(JSON.stringify({ allowed: guardAllowed, reason: guardAllowed ? 'allowed' : 'recovery_disabled' })); });
  await new Promise(resolve => guard.listen(0, '127.0.0.1', resolve));
  env.DEVOPS_RECOVERY_GUARD_URL = `http://127.0.0.1:${guard.address().port}/`; env.DEVOPS_RECOVERY_GUARD_TOKEN = 'fixture-token';
  const disabled = await call('recovery.execute', request, true); assert.match(disabled.summary, /recovery_disabled/);
  assert.equal((await fetch(url)).status, 503); guardAllowed = true;
  const repaired = await call('recovery.execute', request, true); assert.equal(repaired.ok, true, JSON.stringify(repaired));
  assert.equal(repaired.data.postchecks.length, 3);
  const current = Number(await fs.readFile(pidFile, 'utf8')); assert.notEqual(current, original);
  assert.equal((await fetch(url)).status, 200);
  const replay = await call('recovery.execute', request, true); assert.equal(replay.data.reason, 'incident_already_attempted');
  const evidence = { generatedAt: new Date().toISOString(), fixture: 'real Redis + real Node process + repository MCP via CLI', productionMutations: 0, oncallGeneralMutationBlocked: true, absentGuardBlocked: true, recoveryDisabledBlocked: true, redisRecoveredAppStayed503: true, action: repaired.data.action, postchecks: repaired.data.postchecks, beforePid: original, afterPid: current, replay: replay.data.reason };
  console.log(JSON.stringify(evidence, null, 2));
} finally {
  try { const pid = Number(await fs.readFile(path.join(dir, 'app.pid'), 'utf8')); process.kill(pid, 'SIGTERM'); } catch {}
  app?.kill('SIGTERM');
  if (guard) await new Promise(resolve => guard.close(resolve));
  await exec('docker', ['rm', '-f', name]).catch(() => {});
  await fs.rm(dir, { recursive: true, force: true });
}
