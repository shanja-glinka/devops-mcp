import { protectProject } from "../scripts/project-files.mjs";
import fs from 'node:fs/promises';
import path from 'node:path';
import { digest } from './store.mjs';
import { defaultConfig, loadConfig, quote, safeLogPath } from './observability.mjs';
import { McpClient } from './rpc.mjs';
import { Store, acquireLock } from './store.mjs';
import { Observability } from './observability.mjs';

/** Bound PM2 discovery to process identity, excluding environment variables and secrets. */
export function pm2Processes(text) {
  const start = text.indexOf('['); const entries = JSON.parse(text.slice(start));
  if (!Array.isArray(entries)) throw new Error('PM2_LIST_INVALID');
  return entries.slice(0, 30).filter(p => /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,70}$/.test(p.name ?? '')).map(p => ({ name: p.name, mode: p.pm2_env?.exec_mode ?? 'unknown', status: p.pm2_env?.status ?? 'unknown', cwd: p.pm2_env?.pm_cwd ?? null }));
}
/** Build concrete bounded restart policies, disabled until exact action IDs are approved. */
export function recoveryCandidates(config, discovery, processes, applicationCheck) {
  const checks = []; const actions = []; const omissions = [];
  if (!applicationCheck) omissions.push('No explicit application check: restart procedures remain unavailable, not inferred from an arbitrary 200 endpoint.');
  const add = (id, resource, tool, args, down, up, kinds) => {
    checks.push(down, up);
    if (!applicationCheck) return;
    const memoryId = 'recovery-memory-headroom';
    if (!checks.some(c => c.id === memoryId)) checks.push({ id: memoryId, type: 'memory', minimumAvailablePercent: 15, monitor: false });
    actions.push({ id, enabled: false, preapproved: false, kinds, resources: [up.id, applicationCheck.id], tool, args,
      prechecks: [down.id, memoryId], postchecks: [up.id, applicationCheck.id], settleSeconds: 5, verifySeconds: 20, cooldownSeconds: 1800, maxPerDay: 2,
      description: `Restart only ${resource} when stopped and memory headroom exists; verify exact target and application. Restart is not rollback.` });
  };
  if (discovery.vector?.configs?.length || discovery.vector?.serviceLoaded) {
    add('restart-vector', 'vector.service', 'ops.apply', { command: 'systemctl restart vector.service', sudo: true },
      { id: 'vector-stopped', type: 'command', command: 'systemctl show vector.service --property=ActiveState --value', expected: 'inactive', monitor: false },
      { id: 'vector-running', type: 'command', command: 'systemctl show vector.service --property=ActiveState --value', expected: 'active', kind: 'collector-failure' }, ['collector-failure']);
    omissions.push('Vector delivery requires a separate heartbeat/source-freshness check: a running process alone does not prove delivery.');
    // Require actual delivery verification before enabling the generated collector restart.
    const vector = actions.find(a => a.id === 'restart-vector');
    if (vector) { vector.blockedReason = 'Configure a delivery check and append its ID to postchecks before approval.'; }
  }
  const uniqueProcesses = [...new Map(processes.map(p => [p.name, p])).values()];
  // Reserve check slots for the caller's health checks and shared memory precondition.
  const capacity = Math.max(0, Math.floor((32 - (config.checks?.length ?? (applicationCheck ? 1 : 0)) - checks.length - 1) / 2));
  if (uniqueProcesses.length > capacity) omissions.push(`PM2 inventory exceeds this profile's check budget: ${uniqueProcesses.length - capacity} processes need an additional profile.`);
  for (const proc of uniqueProcesses.slice(0, capacity)) {
    const slug = proc.name;
    add(`restart-pm2-${slug}`, proc.name, 'pm2.restart', { process: proc.name },
      { id: `pm2-${slug}-stopped`, type: 'pm2', process: proc.name, expectedAny: ['stopped', 'errored'], cwd: proc.cwd ?? undefined, monitor: false },
      { id: `pm2-${slug}-online`, type: 'pm2', process: proc.name, expected: 'online', cwd: proc.cwd ?? undefined, kind: 'runtime-failure' }, ['runtime-failure', 'availability']);
  }
  return { checks, actions, omissions };
}
/** Onboard existing infrastructure through MCP only. Does not install packages or change server configuration. */
export async function onboard({ project, stand, configFile, agent = 'codex', url, local = false, executionMode = 'tgagent', tgagentEndpoint, tgagentSource, tlsHost, domain, rdapUrl, diskDevice, diskDriver }) {
  if (!project || !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/.test(stand ?? '')) throw new Error('ONBOARD_REQUIRES_PROJECT_AND_STAND');
  const file = path.resolve(configFile); const cfg = defaultConfig(project, stand);
  cfg.executionMode = executionMode; cfg.observeOnly = executionMode === 'tgagent';
  if (tgagentEndpoint) cfg.tgagent.endpoint = tgagentEndpoint;
  if (tgagentSource) cfg.tgagent.sourceId = tgagentSource;
  if (tlsHost) cfg.checks.push({ id: 'tls-expiry', type: 'tls', host: tlsHost, warnDays: 30 });
  if (domain || rdapUrl) { if (!domain || !rdapUrl) throw new Error('DOMAIN_CHECK_REQUIRES_DOMAIN_AND_EXPLICIT_RDAP_URL'); cfg.checks.push({ id: 'domain-expiry', type: 'domain-expiry', domain, rdapUrl, warnDays: 30 }); }
  if (diskDevice) cfg.checks.push({ id: 'disk-health', type: 'disk-health', device: diskDevice, driver: diskDriver ?? 'smartctl' });
  cfg.agent.kind = agent; cfg.agent.executable = agent;
  cfg.stateDir = path.join(path.dirname(file), 'watch-state');
  cfg.vectorConfigRoots = ['/etc/vector']; cfg.discover.vector = true;
  if (url) {
    const target = new URL(url); if (!['https:', 'http:'].includes(target.protocol) || target.username || target.password) throw new Error('APPLICATION_URL_INVALID');
    cfg.checks.push({ id: 'application-health', type: 'http', url: target.href, status: 200, kind: 'availability' });
  }
  await fs.mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
  const handle = await fs.open(file, 'wx', 0o600);
  await handle.writeFile(JSON.stringify(cfg, null, 2) + '\n'); await handle.close();
  let core; let store; let unlock;
  try {
    if (local) {
      await protectProject(cfg.projectRoot);
      const privateFile = path.join(cfg.projectRoot, 'AGENTS.local.md');
      try { await fs.access(privateFile); throw new Error('LOCAL_PROFILE_EXISTS: refusing to overwrite an existing connection; use its stand name'); }
      catch (e) { if (e.code !== 'ENOENT') throw e; }
      // Explicit --local true authorizes a local profile; never silently infer the runner is the target.
      await fs.writeFile(privateFile, `# Local DevOps connection\n<!-- mcp:begin connection -->\nEXECUTION__${stand}=local\nSSH_HOST__${stand}=localhost\nSSH_PORT__${stand}=22\nSSH_USER__${stand}=${process.env.USER ?? 'local'}\nAUTH__${stand}=agent\n<!-- mcp:end connection -->\n`, { flag: 'wx', mode: 0o600 });
    }
    const loaded = await loadConfig(file); unlock = acquireLock(loaded.stateDir); store = new Store(loaded.stateDir);
    core = await new McpClient(loaded.core.command, loaded.core.args, { cwd: loaded.projectRoot, env: { ...process.env, DEVOPS_WORKSPACE_ROOT: loaded.projectRoot, DEVOPS_SAFE_MODE: '1' } }).connect();
    // Bootstrap only project-local instruction blocks, never target-host packages.
    await core.call('devops.install');
    let tools = await core.request('tools/list');
    if (!tools.tools.some(t => t.name === 'ops.run')) {
      await core.call('tools.configure', { enable_tools: ['ops.run'] }); tools = await core.request('tools/list');
    }
    if (!tools.tools.some(t => t.name === 'ops.run')) throw new Error('CORE_OPS_RUN_UNAVAILABLE');
    const doctor = await core.call('devops.doctor', { stand });
    if (!doctor.ok) throw new Error(`CORE_DOCTOR_FAILED:${doctor.summary}`);
    const obs = new Observability(loaded, core, store); const registry = await obs.discover();
    cfg.sources = registry.sources;
    let processes = []; try { processes = pm2Processes(await obs.command('pm2 jlist')); } catch {}
    const candidates = recoveryCandidates(cfg, registry, processes, cfg.checks.find(c => c.type === 'http'));
    cfg.checks.push(...candidates.checks); cfg.actions = candidates.actions;
    loaded.checks = cfg.checks; loaded.actions = cfg.actions;
    const snapshot = await obs.poll();
    const profile = { generatedAt: new Date().toISOString(), stand, projectRoot: loaded.projectRoot, registry, processes,
      omissions: candidates.omissions, coverage: snapshot.coverage, coverageScope: 'configured sources, native disk/memory and explicit configured checks', reviewed: false,
      next: executionMode === 'tgagent' ? 'Register this source in TgAgent with the bound project/session; set the token environment reference; run preflight --live true and notify-test, then start. Recovery runs only in TgAgent.' : 'Review identities and business checks; approve exact action IDs, run preflight --live true, evaluate and notify-test, then start.' };
    await fs.writeFile(file, JSON.stringify(cfg, null, 2) + '\n', { mode: 0o600 });
    await fs.writeFile(path.join(path.dirname(file), 'discovery.json'), JSON.stringify(profile, null, 2) + '\n', { mode: 0o600 });
    return { configFile: file, sources: cfg.sources.length, checks: cfg.checks.length, actionCandidates: cfg.actions.map(a => a.id), coverage: snapshot.coverage, omissions: candidates.omissions, targetChanged: false };
  } catch (e) {
    // Keep a failed config for inspection; never call it onboarded/ready.
    throw new Error(`ONBOARD_FAILED:${e.message}; draft retained at ${file}`);
  } finally { core?.close(); store?.close(); unlock?.(); }
}
/** Approve exact previously generated or operator-authored procedures; no wildcard grants. */
export async function approveActions(file, ids) {
  const cfg = await loadConfig(file); const unlock = acquireLock(cfg.stateDir);
  try {
    const requested = ids.split(',').filter(Boolean);
    if (!requested.length || requested.some(id => !cfg.actions.some(a => a.id === id))) throw new Error('EXACT_REGISTERED_ACTION_IDS_REQUIRED');
    if (cfg.executionMode === 'tgagent') throw new Error('TGAGENT_ACTIONS_BELONG_TO_BOUND_SESSION');
    for (const a of cfg.actions.filter(a => requested.includes(a.id))) {
      if (a.blockedReason) throw new Error(`ACTION_NOT_READY:${a.id}:${a.blockedReason}`);
      a.enabled = true; a.preapproved = true;
    }
    delete cfg.configFile;
    const temporary = `${file}.tmp-${process.pid}`;
    await fs.writeFile(temporary, JSON.stringify(cfg, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
    await fs.rename(temporary, file);
    return { approved: requested, digest: digest(cfg), authority: 'explicit operator CLI, not incident payload' };
  } finally { unlock(); }
}
