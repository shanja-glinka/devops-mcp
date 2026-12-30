#!/usr/bin/env node
// Real Redis/CLI proof. Owns only a disposable local container and temporary workspace.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';

if (!process.argv.includes('--run')) throw new Error('Use --run for disposable local fixtures.');
const exec = promisify(execFile);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'devops-redis-errors-'));
const name = `devops-redis-errors-${randomUUID().slice(0, 8)}`;
const quote = value => "'" + value.replaceAll("'", "'\\''") + "'";
const env = { ...process.env, REDIS_ERROR_PROOF_ROOT: 'isolated-root-canary', REDIS_ERROR_PROOF_READER: 'isolated-reader-canary' };
for (const key of ['DEVOPS_ONCALL', 'DEVOPS_RECOVERY_GUARD_URL', 'DEVOPS_RECOVERY_GUARD_TOKEN', 'DEVOPS_SHELL']) delete env[key];
let created = false;
async function call(tool, args, allowWrite = false) {
  const file = path.join(dir, 'args.json');
  await fs.writeFile(file, JSON.stringify(args));
  const output = await exec(process.execPath, [path.join(root, 'dist/cli.js'), 'call', tool,
    '--workspace', dir, '--args-file', file, ...(allowWrite ? ['--allow-write'] : [])], { env, timeout: 20000 })
    .catch(error => { if (error.code === 2 && error.stdout) return { stdout: error.stdout }; throw error; });
  return JSON.parse(output.stdout).structuredContent;
}
async function profile(user, auth) {
  await fs.writeFile(path.join(dir, '.devops-mcp/config.toml'),
    `[databases.redis.default]\nhost="127.0.0.1"\nport=6379\nuser=${JSON.stringify(user)}\nauth=${JSON.stringify(auth)}\n`);
}
try {
  const docker = (await exec('/usr/bin/which', ['docker'])).stdout.trim();
  await exec(docker, ['create', '--name', name, 'redis:7-alpine', 'redis-server', '--save', '', '--appendonly', 'no', '--requirepass', env.REDIS_ERROR_PROOF_ROOT]);
  created = true;
  await exec(docker, ['start', name]);
  for (let i = 0; i < 50; i += 1) {
    try { const r = await exec(docker, ['exec', '-e', `REDISCLI_AUTH=${env.REDIS_ERROR_PROOF_ROOT}`, name, 'redis-cli', '-e', 'PING']); if (r.stdout.trim() === 'PONG') break; }
    catch { if (i === 49) throw new Error('Redis fixture did not start'); }
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  await fs.mkdir(path.join(dir, 'bin'));
  await fs.writeFile(path.join(dir, 'bin/redis-cli'), `#!/bin/sh\nexec ${quote(docker)} exec -i -e REDISCLI_AUTH ${quote(name)} redis-cli "$@"\n`, { mode: 0o700 });
  env.PATH = `${path.join(dir, 'bin')}:${env.PATH}`;
  await fs.writeFile(path.join(dir, 'AGENTS.local.md'), '<!-- mcp:begin connection -->\nEXECUTION=local\n<!-- mcp:end connection -->\n');
  assert.equal((await call('devops.install', {}, true)).ok, true);
  const ping = await call('redis.ping', {});
  assert.equal(ping.ok, false);
  const get = await call('redis.get', { key: 'owner:fixture' });
  assert.equal(get.ok, false); assert.equal(get.data.value, null);
  const scan = await call('redis.scan', { pattern: 'owner:*' });
  assert.equal(scan.ok, false); assert.equal(scan.data.next_cursor, null); assert.deepEqual(scan.data.keys, []);
  assert.match(scan.data.stdout + scan.data.stderr, /NOAUTH/);

  await profile('default', 'env:REDIS_ERROR_PROOF_ROOT');
  assert.equal((await call('redis.ping', {})).ok, true);
  assert.equal((await call('redis.set', { key: 'owner:fixture', value: 'NOAUTH Authentication required.', confirm: true }, true)).ok, true);
  const legitimate = await call('redis.get', { key: 'owner:fixture' });
  assert.equal(legitimate.ok, true); assert.equal(legitimate.data.value, 'NOAUTH Authentication required.');
  const healthyScan = await call('redis.scan', { pattern: 'owner:*' });
  assert.equal(healthyScan.ok, true); assert.match(healthyScan.data.next_cursor, /^\d+$/); assert.deepEqual(healthyScan.data.keys, ['owner:fixture']);
  assert.equal((await call('redis.create_user', { username: 'reader', password_auth: 'env:REDIS_ERROR_PROOF_READER', key_pattern: '~owner:*', preset: 'readonly', confirm: true }, true)).ok, true);
  await profile('reader', 'env:REDIS_ERROR_PROOF_READER');
  assert.equal((await call('redis.get', { key: 'owner:fixture' })).ok, true);
  const deniedWrite = await call('redis.set', { key: 'owner:fixture', value: 'forbidden', confirm: true }, true);
  assert.equal(deniedWrite.ok, false); assert.equal(deniedWrite.changed, false);
  assert.equal((await call('redis.get', { key: 'owner:fixture' })).data.value, 'NOAUTH Authentication required.');
  env.REDIS_ERROR_PROOF_READER = 'wrong-password-canary';
  const wrongPassword = await call('redis.get', { key: 'owner:fixture' });
  assert.equal(wrongPassword.ok, false); assert.equal(wrongPassword.data.value, null);
  console.log(JSON.stringify({ ok: true, nativeRedis: true, consumer: 'MCP CLI', checks: ['NOAUTH PING/GET/SCAN fail', 'authenticated GET/SCAN pass', 'error-like user value preserved', 'NOPERM write reports no change', 'WRONGPASS fails'], productionTouched: false }));
} finally {
  if (created) await exec('docker', ['rm', '-f', name]);
  await fs.rm(dir, { recursive: true, force: true });
}
