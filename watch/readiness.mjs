import fs from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomBytes } from 'node:crypto';
import { agentLaunch, runAgent } from './agent.mjs';
import { knowledgeCatalog } from './knowledge.mjs';
import { digest, redact } from './store.mjs';
import { assertNotificationReady } from './notifications.mjs';
import { TgAgentBridge } from './tgagent.mjs';
const exec = promisify(execFile);

/** Controls change independently of the authenticated source's destination. */
function sourceBindingIdentity(binding) {
  return JSON.stringify([...['sourceId', 'stand', 'projectPath', 'scopeKey', 'botKey', 'sessionName'].map(key => binding?.[key]), binding?.sourceKind ?? 'alert']);
}

/** A readiness certificate is tied to exact policy, agent version and knowledge. */
export async function readinessIdentity(config, version) {
  const knowledge = await knowledgeCatalog();
  const { configFile, ...cfg } = config;
  const root = path.dirname(fileURLToPath(import.meta.url));
  const runtimeFiles = [...(await fs.readdir(root)).filter(n => n.endsWith('.mjs')).sort(), 'AGENTS.md', 'knowledge/sources.json', ...['triage','runtime','storage','network','recovery'].map(n => `skills/${n}/SKILL.md`)];
  const runtime = createHash('sha256');
  for (const name of runtimeFiles) runtime.update(name).update(await fs.readFile(path.join(root, name)));
  return digest({ config: cfg, version, knowledge: knowledge.digest, nodeVersion: process.version, runtime: runtime.digest('hex') });
}
/** Inspect a real installed CLI without making an inference request or granting target access. */
export async function checkCli(config) {
  const launch = await agentLaunch(config, { url: 'http://127.0.0.1:1/rpc', token: 'preflight-no-authority' });
  const result = { kind: config.agent.kind, executable: config.agent.executable, ok: false };
  try {
    const version = await exec(launch.command, ['--version'], { cwd: launch.cwd, env: launch.env, timeout: 10000, maxBuffer: 65536 });
    result.version = (version.stdout || version.stderr).trim().slice(0, 160);
    const help = await exec(launch.command, config.agent.kind === 'codex' ? ['exec', '--help'] : ['--help'], { cwd: launch.cwd, env: launch.env, timeout: 10000, maxBuffer: 200000 });
    const required = config.agent.kind === 'codex' ? ['--sandbox', '--json', '--skip-git-repo-check', '--ephemeral'] : ['--restricted', '--strict-mcp-config', '--tools', '--system-prompt'];
    const missing = required.filter(flag => !(help.stdout + help.stderr).includes(flag));
    if (missing.length) throw new Error(`CLI_FLAGS_UNSUPPORTED:${missing.join(',')}`);
    if (config.agent.kind === 'codex') {
      const parsed = await exec(launch.command, ['mcp', 'list', '--json'], { cwd: launch.cwd, env: launch.env, timeout: 15000, maxBuffer: 200000 });
      const servers = JSON.parse(parsed.stdout);
      if (!Array.isArray(servers) || servers.length !== 1 || servers[0].name !== 'devops_watch') throw new Error('UNEXPECTED_MCP_CONFIGURATION');
    }
    result.ok = true;
  } catch (error) { result.error = String(error.code === 'ENOENT' ? 'AGENT_CLI_NOT_INSTALLED' : error.message).slice(0, 300); }
  return result;
}
/** Integrated preflight proves the real read-only poll and exact server-side TgAgent binding. */
export async function integratedReadiness(config, store, observations, options = {}) {
  const started = Date.now(); let result;
  try {
    const binding = await (options.bridge ?? new TgAgentBridge(config, options)).ready();
    const snapshot = await observations.poll();
    if (!snapshot.signals || Object.values(snapshot.signals).every(v => v === null)) throw new Error('MCP_READ_ONLY_POLL_UNAVAILABLE');
    result = { status: 'passed', executionMode: 'tgagent', liveModel: false, testedAt: Date.now(), durationMs: Date.now() - started, identity: await readinessIdentity(config, 'tgagent-http-v1'), binding, coverage: snapshot.coverage, gaps: snapshot.sources.filter(s => !s.ok || s.gaps?.length), queueReady: true, telegramDelivery: 'requires-notify-test' };
  } catch (error) { result = { status: 'failed', executionMode: 'tgagent', liveModel: false, testedAt: Date.now(), reason: redact(error.message) }; }
  store.set('readiness', result); return result;
}
/** A REAL model must demonstrate the tool/knowledge path. No fixture is accepted as a live evaluation. */
export async function liveReadiness(config, runner, store, observations, cli) {
  if (!cli.ok) return { status: 'blocked', reason: cli.error, liveModel: false };
  const snapshot = await observations.poll();
  const challenge = randomBytes(12).toString('hex');
  const record = runner.control.ingest({ id: `readiness:${challenge}`, source: 'operator-preflight', kind: 'operator-readiness', resource: 'watch', severity: 'warning', message: `Read-only readiness exercise. Read triage and recovery skills, list runbooks, read telemetry-loss procedure, inspect observability and one evidence bundle. Report outcome monitoring, mention challenge ${challenge}. Do NOT execute remediation.`, evidence: snapshot.evidence });
  store.db.prepare("UPDATE incidents SET status='running' WHERE id=?").run(record.incidentId);
  const session = { id: record.incidentId, generation: record.generation, token: randomBytes(32).toString('hex'), expiresAt: Date.now() + config.agent.timeoutSeconds * 1000, calls: 0, readOnly: true };
  runner.sessions.set(session.id, session);
  const started = Date.now(); let result;
  try {
    await runAgent(config, { url: runner.url + '/rpc', token: session.token }, store.incident(session.id), runner.abort.signal);
    const required = ['skill.read', 'watch.status', 'observability.read', 'runbook.list', 'runbook.read', 'evidence.read', 'incident.report'];
    const missing = required.filter(t => !session.toolsUsed?.has(t));
    if (missing.length || !session.report?.summary.includes(challenge) || !session.runbooksRead?.includes('telemetry-loss')) throw new Error(`READINESS_PROTOCOL_NOT_COMPLETED:${missing.join(',')}`);
    result = { status: 'passed', liveModel: true, diagnosticHandshakeOnly: true, testedAt: Date.now(), durationMs: Date.now() - started, version: cli.version, identity: await readinessIdentity(config, cli.version), tools: [...session.toolsUsed], model: config.agent.model ?? 'CLI default' };
    store.finish(session.id, session.generation, 'dismissed', result);
  } catch (error) {
    result = { status: 'failed', liveModel: true, testedAt: Date.now(), durationMs: Date.now() - started, reason: redact(error.message) };
    store.finish(session.id, session.generation, 'escalated', result);
  } finally { runner.sessions.delete(session.id); }
  store.set('readiness', result);
  return result;
}
/** Fail admission closed when CLI/config changed or no live handshake exists. */
export async function assertReady(config, store) {
  if (config.executionMode === 'tgagent') {
    const last = store.get('readiness');
    if (last?.status !== 'passed' || last.identity !== await readinessIdentity(config, 'tgagent-http-v1')) throw new Error('ONCALL_NOT_READY: run preflight --live true for this exact integrated config');
    const binding = await new TgAgentBridge(config).ready();
    if (sourceBindingIdentity(binding) !== sourceBindingIdentity(last.binding)) throw new Error('ONCALL_NOT_READY: TgAgent source binding changed; rerun preflight and notify-test');
    assertNotificationReady(config, store, process.env, binding); return last;
  }
  const cli = await checkCli(config);
  if (!cli.ok) throw new Error(`ONCALL_NOT_READY:${cli.error}`);
  const last = store.get('readiness');
  if (last?.status !== 'passed' || last.identity !== await readinessIdentity(config, cli.version)) throw new Error('ONCALL_NOT_READY: run preflight --live true for this exact config and CLI');
  if (!config.observeOnly && config.actions.some(a => a.enabled)) {
    let evaluation; try { evaluation = JSON.parse(await fs.readFile(path.join(config.stateDir, 'live-evaluation.json'), 'utf8')); } catch {}
    if (evaluation?.status !== 'passed' || evaluation.identity !== last.identity) throw new Error('ONCALL_NOT_READY: run evaluate for this policy before enabling autonomous changes');
  }
  const binding = config.notifications.required === false ? null : await new TgAgentBridge(config).ready();
  assertNotificationReady(config, store, process.env, binding);
  return last;
}
