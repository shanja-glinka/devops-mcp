import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
test('Codex and Claude onboarding skills agree on real readiness, delivery and start', async () => {
  const codex = await fs.readFile(path.join(root, '.agents/skills/devops-oncall/SKILL.md'), 'utf8');
  const claude = await fs.readFile(path.join(root, '.claude/skills/devops-oncall/SKILL.md'), 'utf8');
  assert.equal(codex, claude);
  for (const command of ['onboard', 'preflight', 'evaluate', 'notify-test', 'start', 'status']) assert.ok(codex.includes(`cli.mjs ${command}`), command);
  const pkg = JSON.parse(await fs.readFile(path.join(root, 'package.json'), 'utf8'));
  assert.ok(pkg.files.includes('watch/'));
});

test('all shipped runbooks refer to available documentation or source modules', async () => {
  const catalog=JSON.parse(await fs.readFile(path.join(root,'watch/knowledge/runbooks.json'),'utf8'));
  const sources=JSON.parse(await fs.readFile(path.join(root,'watch/knowledge/sources.json'),'utf8'));
  const ids=new Set([...sources.public,...sources.repository].map(entry=>entry.id));
  for (const r of catalog.runbooks) for(const id of r.sourceRefs) assert.ok(ids.has(id),id);
  for (const r of sources.repository) await fs.access(path.join(root,r.path));
});
