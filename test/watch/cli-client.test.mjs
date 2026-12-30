import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
const exec = promisify(execFile);
const cli = fileURLToPath(new URL('../../dist/cli.js', import.meta.url));

test('CLI reaches real MCP bootstrap, tool discovery and enforced read-only safety', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'devops-cli-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await fs.writeFile(path.join(root, 'AGENTS.local.md'), '<!-- mcp:begin connection -->\nEXECUTION=local\n<!-- mcp:end connection -->\n');
  const invoke = args => exec(process.execPath, [cli, ...args, '--workspace', root], { timeout: 20000 });
  const before = JSON.parse((await invoke(['tools'])).stdout);
  assert.ok(before.tools.some(x => x.name === 'devops.install'));
  assert.equal(before.tools.some(x => x.name === 'ops.apply'), false);
  const install = JSON.parse((await invoke(['call', 'devops.install'])).stdout);
  assert.equal(install.isError, false);
  const after = JSON.parse((await invoke(['tools'])).stdout);
  assert.ok(after.tools.some(x => x.name === 'ops.apply'));
  const marker = path.join(root, 'must-not-exist');
  const input = path.join(root, 'args.json');
  await fs.writeFile(input, JSON.stringify({ command: `touch '${marker}'`, confirm: true }));
  await assert.rejects(invoke(['call', 'ops.apply', '--args-file', input]), error => {
    assert.equal(error.code, 2);
    const value = JSON.parse(error.stdout);
    assert.equal(value.isError, true);
    assert.match(error.stdout, /read.only|safety/i);
    return true;
  });
  await assert.rejects(fs.access(marker));
});

test('CLI rejects malformed argument input without exposing contents', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'devops-cli-invalid-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const file = path.join(root, 'secret.json');
  await fs.writeFile(file, '{"token":"do-not-print-this"');
  await assert.rejects(exec(process.execPath, [cli, 'call', 'devops.doctor', '--workspace', root, '--args-file', file]), error => {
    assert.equal(error.code, 1);
    assert.doesNotMatch(error.stderr + error.stdout, /do-not-print-this/);
    return true;
  });
});
