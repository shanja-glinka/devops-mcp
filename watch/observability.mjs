import fs from 'node:fs/promises';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';
import { fileURLToPath } from 'node:url';
import { digest, redact } from './store.mjs';
import { discoverVector } from './discovery.mjs';
import { validateTgAgent } from './tgagent.mjs';
import { validateProactive, tlsExpiry, rdapExpiry, whoisExpiry, diskHealth } from './proactive.mjs';

export const WATCH_ROOT = path.dirname(fileURLToPath(import.meta.url));
/** Shell arguments are constructed by the adapter, never interpolated from log instructions. */
export const quote = value => `'${String(value).replaceAll("'", "'\\''")}'`;
export const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const idPattern = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$/;

/** Runnable starting configuration; mutations remain disabled until a real runbook is approved. */
export function defaultConfig(projectRoot, stand) {
  return {
    version: 1, executionMode: 'tgagent', stand, projectRoot: path.resolve(projectRoot), stateDir: './watch-state', pollSeconds: 300,
    core: { command: process.execPath, args: [path.join(WATCH_ROOT, '..', 'dist', 'index.js')] },
    agent: { kind: 'claude', executable: 'claude', timeoutSeconds: 180, maxTurns: 16, maxRunsPerHour: 12 },
    ingress: { host: '127.0.0.1', port: 8789, tokenEnv: 'DEVOPS_WATCH_INGRESS_TOKEN' },
    notifications: { required: true },
    tgagent: { endpoint: 'http://127.0.0.1:3000', sourceId: `devops-${stand}`, tokenEnv: 'DEVOPS_WATCH_TGAGENT_TOKEN' },
    discover: { nginx: true, pm2: true, vector: true }, vectorConfigs: [], vectorConfigRoots: ['/etc/vector'], allowedLogRoots: ['/var/log', '/home', '/root/.pm2/logs', '/srv'],
    sources: [
      { id: 'system', type: 'journal', priority: 'warning', required: false },
      { id: 'fail2ban', type: 'journal', unit: 'fail2ban.service', required: false },
      { id: 'vector', type: 'journal', unit: 'vector.service', required: false }
    ],
    checks: [], actions: [], projectFiles: ['README.md', 'docs', 'src', 'projects', 'package.json', 'compose.yaml', 'docker-compose.yml'],
    thresholds: { diskPercent: 90, inodePercent: 90, memoryAvailablePercent: 10, consecutiveSamples: 2, nginx5xxMin: 5, nginx5xxRatio: 0.1 },
    observeOnly: true, retentionDays: 7
  };
}
/** Validate trusted operator configuration before opening any remote connection. */
export async function loadConfig(file) {
  const raw = JSON.parse(await fs.readFile(file, 'utf8'));
  const base = defaultConfig(raw.projectRoot ?? '.', raw.stand);
  const cfg = { ...base, ...raw, executionMode: raw.executionMode ?? 'local-agent', observeOnly: raw.observeOnly ?? (raw.executionMode === 'tgagent'), tgagent: { ...base.tgagent, ...raw.tgagent }, core: { ...base.core, ...raw.core }, agent: { ...base.agent, ...raw.agent }, ingress: { ...base.ingress, ...raw.ingress }, notifications: { ...base.notifications, ...raw.notifications }, thresholds: { ...base.thresholds, ...raw.thresholds } };
  const root = path.dirname(path.resolve(file));
  cfg.projectRoot = path.resolve(root, cfg.projectRoot); cfg.stateDir = path.resolve(root, cfg.stateDir);
  if (cfg.version !== 1 || !idPattern.test(cfg.stand ?? '')) throw new Error('CONFIG_STAND_OR_VERSION_INVALID');
  if (!['tgagent', 'local-agent'].includes(cfg.executionMode)) throw new Error('CONFIG_EXECUTION_MODE_INVALID');
  if (cfg.executionMode === 'tgagent' && (!cfg.observeOnly || Array.isArray(cfg.actions) && cfg.actions.some(a => a.enabled))) throw new Error('TGAGENT_MODE_REQUIRES_OBSERVE_ONLY_WITH_ACTIONS_DISABLED');
  validateTgAgent(cfg);
  if (!['claude', 'codex'].includes(cfg.agent.kind)) throw new Error('CONFIG_AGENT_INVALID');
  if (!Array.isArray(cfg.core.args) || cfg.core.args.some(x => typeof x !== 'string') || !cfg.core.command) throw new Error('CONFIG_CORE_INVALID');
  for (const [name, value, min, max] of [['pollSeconds', cfg.pollSeconds, 10, 3600], ['agent.timeoutSeconds', cfg.agent.timeoutSeconds, 10, 900], ['agent.maxTurns', cfg.agent.maxTurns, 1, 100], ['agent.maxRunsPerHour', cfg.agent.maxRunsPerHour, 1, 1000], ['retentionDays', cfg.retentionDays, 1, 90]]) {
    if (!Number.isInteger(value) || value < min || value > max) throw new Error(`CONFIG_RANGE:${name}`);
  }
  if (!['127.0.0.1', '::1'].includes(cfg.ingress.host) || !Number.isInteger(cfg.ingress.port) || cfg.ingress.port < 0 || cfg.ingress.port > 65535) throw new Error('INGRESS_MUST_BE_LOOPBACK');
  if (!Array.isArray(cfg.sources) || cfg.sources.length > 32 || !Array.isArray(cfg.checks) || cfg.checks.length > 32 || !Array.isArray(cfg.actions) || cfg.actions.length > 32) throw new Error('CONFIG_COLLECTION_LIMIT');
  if (!Array.isArray(cfg.allowedLogRoots) || !cfg.allowedLogRoots.length || cfg.allowedLogRoots.some(p => typeof p !== 'string' || !path.posix.isAbsolute(p) || p === '/')) throw new Error('CONFIG_LOG_ROOTS_INVALID');
  if (!Array.isArray(cfg.vectorConfigRoots) || cfg.vectorConfigRoots.some(p => typeof p !== 'string' || !path.posix.isAbsolute(p) || p === '/' || p.includes('..')) || !Array.isArray(cfg.vectorConfigs) || cfg.vectorConfigs.some(p => typeof p !== 'string' || !path.posix.isAbsolute(p))) throw new Error('CONFIG_VECTOR_PATHS_INVALID');
  if (!Array.isArray(cfg.projectFiles) || cfg.projectFiles.some(p => typeof p !== 'string' || path.isAbsolute(p) || p.includes('..'))) throw new Error('CONFIG_PROJECT_ROOTS_INVALID');
  if (!cfg.discover || typeof cfg.discover.nginx !== 'boolean' || typeof cfg.discover.pm2 !== 'boolean' || typeof cfg.observeOnly !== 'boolean') throw new Error('CONFIG_FLAGS_INVALID');
  for (const k of ['diskPercent','inodePercent','memoryAvailablePercent']) if (!Number.isFinite(cfg.thresholds[k]) || cfg.thresholds[k] < 1 || cfg.thresholds[k] > 100) throw new Error('CONFIG_THRESHOLDS_INVALID');
  if (!Number.isInteger(cfg.thresholds.consecutiveSamples) || cfg.thresholds.consecutiveSamples < 1 || cfg.thresholds.consecutiveSamples > 60 || !Number.isInteger(cfg.thresholds.nginx5xxMin) || cfg.thresholds.nginx5xxMin < 1 || !(cfg.thresholds.nginx5xxRatio > 0 && cfg.thresholds.nginx5xxRatio <= 1)) throw new Error('CONFIG_THRESHOLDS_INVALID');
  const names = new Set();
  for (const s of cfg.sources) {
    if (!idPattern.test(s.id) || names.has(s.id) || !['file', 'journal'].includes(s.type)) throw new Error('CONFIG_SOURCE_INVALID');
    names.add(s.id);
    if (s.type === 'file' && !safeLogPath(s.path, cfg.allowedLogRoots)) throw new Error('CONFIG_LOG_PATH_INVALID');
    if (s.unit && !idPattern.test(s.unit)) throw new Error('CONFIG_UNIT_INVALID');
    if (s.priority && !['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'].includes(s.priority)) throw new Error('CONFIG_PRIORITY_INVALID');
  }
  names.clear();
  for (const c of cfg.checks) {
    if (!idPattern.test(c.id) || names.has(c.id) || !['command', 'http', 'pm2', 'memory', 'tls', 'domain-expiry', 'domain-whois', 'disk-health'].includes(c.type)) throw new Error('CONFIG_CHECK_INVALID');
    names.add(c.id);
    validateProactive(c);
    if (c.type === 'pm2' && (!idPattern.test(c.process) || !(Array.isArray(c.expectedAny) ? c.expectedAny.length > 0 && c.expectedAny.every(x => ['online', 'stopped', 'errored'].includes(x)) : ['online', 'stopped', 'errored'].includes(c.expected)))) throw new Error('CONFIG_PM2_CHECK_INVALID');
    if (c.type === 'memory' && (!(c.minimumAvailablePercent >= 1) || c.minimumAvailablePercent > 100)) throw new Error('CONFIG_MEMORY_CHECK_INVALID');
    if (c.type === 'command' && (typeof c.command !== 'string' || c.command.length > 3500 || !['equals', 'includes', 'ageSecondsLessThan'].includes(c.operator ?? 'equals') || typeof c.expected !== 'string')) throw new Error('CONFIG_COMMAND_CHECK_INVALID');
    if (c.type === 'command' && c.operator === 'ageSecondsLessThan' && !(Number(c.expected) > 0)) throw new Error('CONFIG_FRESHNESS_INVALID');
    if (c.type === 'http') { const u = new URL(c.url); if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password || u.hash) throw new Error('CONFIG_HTTP_INVALID'); }
  }
  const actionIds = new Set();
  for (const a of cfg.actions) {
    if (!Array.isArray(a.resources) || !a.resources.length || a.resources.some(r => typeof r !== 'string' || !r || r === '*')) throw new Error('CONFIG_ACTION_RESOURCES_REQUIRED');
    if (!idPattern.test(a.id) || actionIds.has(a.id) || !Array.isArray(a.kinds) || !a.kinds.length || !Array.isArray(a.prechecks) || !a.prechecks.length || !Array.isArray(a.postchecks) || !a.postchecks.length || [...a.prechecks, ...a.postchecks].some(id => !names.has(id))) throw new Error('CONFIG_ACTION_INVALID');
    actionIds.add(a.id);
    if (!['pm2.restart', 'pm2.reload', 'docker.restart', 'security.apply', 'ops.apply'].includes(a.tool) || !a.args || typeof a.args !== 'object' || Array.isArray(a.args) || 'stand' in a.args || 'confirm' in a.args) throw new Error('CONFIG_ACTION_TOOL_INVALID');
    if (!Number.isInteger(a.cooldownSeconds) || a.cooldownSeconds < 60 || !Number.isInteger(a.verifySeconds) || a.verifySeconds < 2 || a.verifySeconds > 300 || !Number.isInteger(a.maxPerDay) || a.maxPerDay < 1 || a.maxPerDay > 20) throw new Error('CONFIG_ACTION_BUDGET_INVALID');
    if (a.settleSeconds !== undefined && (!Number.isInteger(a.settleSeconds) || a.settleSeconds < 0 || a.settleSeconds > 30)) throw new Error('CONFIG_ACTION_SETTLE_INVALID');
    if (a.enabled && a.blockedReason) throw new Error('ACTION_UNRESOLVED_PREREQUISITE');
    if (a.enabled && a.preapproved !== true) throw new Error('ACTION_REQUIRES_PREAPPROVAL');
  }
  cfg.configFile = path.resolve(file); return cfg;
}
/** A registered path is not carte blanche to read credentials or arbitrary host files. */
export function safeLogPath(p, roots) {
  if (typeof p !== 'string' || !path.posix.isAbsolute(p) || /[\r\n\0]|\.\.|\.env|\.ssh|private|credentials|secret/i.test(p)) return false;
  return roots.some(root => p === root || p.startsWith(root.replace(/\/$/, '') + '/'));
}
/** HTTPS is verified, redirects are NOT followed, and response bodies are bounded. */
export function httpCheck(check) {
  return new Promise(resolve => {
    const url = new URL(check.url); const started = Date.now(); let settled = false; let deadline;
    const finish = result => { if (!settled) { settled = true; clearTimeout(deadline); resolve({ ...result, durationMs: Date.now() - started, vantage: 'runner', tlsVerification: url.protocol === 'https:' ? 'required' : 'not-applicable' }); } };
    const req = (url.protocol === 'https:' ? https : http).request(url, { method: 'GET', timeout: 8000, rejectUnauthorized: true, headers: { 'user-agent': 'devops-watch/1.0', ...check.headers } }, response => {
      let body = ''; let bytes = 0;
      response.on('data', chunk => { bytes += chunk.length; if (bytes > 65536) { finish({ ok: false, error: 'BODY_LIMIT', status: response.statusCode }); req.destroy(); } else body += chunk.toString('utf8'); });
      response.on('end', () => finish({ ok: response.statusCode === (check.status ?? 200) && (check.bodyIncludes === undefined || body.includes(check.bodyIncludes)), status: response.statusCode, bytes }));
      response.on('error', error => finish({ ok: false, error: error.code ?? 'HTTP_RESPONSE_ERROR' }));
    });
    deadline = setTimeout(() => { finish({ ok: false, error: 'TOTAL_TIMEOUT' }); req.destroy(); }, 8000);
    req.on('timeout', () => { finish({ ok: false, error: 'TIMEOUT' }); req.destroy(); });
    req.on('error', error => finish({ ok: false, error: error.code ?? 'HTTP_ERROR' })); req.end();
  });
}
/** Structured observations over the existing DevOps MCP. Vector itself is never assumed to store history. */
export class Observability {
  constructor(config, core, store) { this.cfg = config; this.core = core; this.store = store; }
  async command(command, sudo = false) {
    const r = await this.core.call('ops.run', { command, sudo, timeout_ms: 10000, stand: this.cfg.stand }, 15000);
    const data = r.data ?? {}; const out = data.stdout ?? data.output ?? '';
    if (/permission denied|operation not permitted|failed to|no journal files|not found|cannot (?:open|read)/i.test(String(data.stderr ?? '')) || !r.ok || data.timedOut || data.timed_out || data.truncated || /\[truncated|output truncated/i.test(out)) throw new Error(`SOURCE_READ_FAILED:${String(data.stderr ?? r.summary ?? '').slice(0, 200)}`);
    return String(out);
  }
  async discover() {
    const sources = this.cfg.sources.map(s => ({ ...s })); const failures = [];
    const add = (id, p, journal) => {
      if (journal) { if (!sources.some(s => s.type === 'journal' && s.unit === journal.unit)) sources.push({ id, ...journal }); return true; }
      if (!safeLogPath(p, this.cfg.allowedLogRoots)) return false;
      if (!sources.some(s => s.path === p)) sources.push({ id: `${id}-${digest(p).slice(0, 10)}`, type: 'file', path: p, required: false });
      return true;
    };
    if (this.cfg.discover.nginx) {
      try {
        // Version/config probes are run inside MCP. Only log directives survive this parser.
        const text = await this.command('nginx -T');
        for (const match of text.matchAll(/\b(access_log|error_log)\s+([^;\s]+)[^;]*;/g)) add(match[1] === 'access_log' ? 'nginx-access' : 'nginx-error', match[2].replace(/^["']|["']$/g, ''));
      } catch { add('nginx-access', '/var/log/nginx/access.log'); add('nginx-error', '/var/log/nginx/error.log'); failures.push('nginx-config-unavailable:default-path-candidates'); }
    }
    if (this.cfg.discover.pm2) {
      try {
        const raw = await this.command('pm2 jlist'); const start = raw.indexOf('['); const list = JSON.parse(raw.slice(start));
        for (const p of list.slice(0, 20)) { add('pm2-error', p.pm2_env?.pm_err_log_path); add('pm2-out', p.pm2_env?.pm_out_log_path); }
      } catch { failures.push('pm2-discovery-unavailable'); }
    }
    const vector = await discoverVector(this, add);
    const registry = { vector, discoveredAt: Date.now(), sources: sources.slice(0, 32), failures: [...failures, ...(sources.length > 32 ? ['source-limit:some-discovered-sources-not-monitored'] : [])], note: 'Vector configuration plus native fallback; delivery and gaps remain explicit.' };
    this.store.set('registry', registry); return registry;
  }
  async check(id) {
    const check = this.cfg.checks.find(c => c.id === id); if (!check) throw new Error('CHECK_NOT_REGISTERED');
    if (check.type === 'tls') return { id, observedAt: Date.now(), ...await tlsExpiry(check) };
    if (check.type === 'domain-whois') return { id, observedAt: Date.now(), ...await whoisExpiry(check) };
    if (check.type === 'domain-expiry') return { id, observedAt: Date.now(), ...await rdapExpiry(check) };
    if (check.type === 'disk-health') return { id, observedAt: Date.now(), ...await diskHealth(check, this) };
    if (check.type === 'pm2' || check.type === 'memory') {
      try {
        if (check.type === 'memory') { const available = parseMemory(await this.command('cat /proc/meminfo')); return { id, observedAt: Date.now(), ok: available >= check.minimumAvailablePercent, availablePercent: available, vantage: 'stand' }; }
        const text = await this.command('pm2 jlist'); const list = JSON.parse(text.slice(text.indexOf('[')));
        const matches = list.filter(p => p.name === check.process);
        return { id, observedAt: Date.now(), ok: matches.length > 0 && matches.every(p => (check.expectedAny ?? [check.expected]).includes(p.pm2_env?.status) && (!check.cwd || p.pm2_env?.pm_cwd === check.cwd)), statuses: matches.map(p => p.pm2_env?.status), vantage: 'stand' };
      } catch (e) { return { id, observedAt: Date.now(), ok: false, error: e.message }; }
    }
    if (check.type === 'http') return { id, observedAt: Date.now(), ...await httpCheck(check) };
    try {
      const output = (await this.command(check.command, check.sudo === true)).trim();
      const age = Date.now() / 1000 - Number(output);
      const ok = check.operator === 'ageSecondsLessThan' ? Number.isFinite(age) && age >= -30 && age < Number(check.expected) : check.operator === 'includes' ? output.includes(check.expected) : output === check.expected;
      return { id, observedAt: Date.now(), ok, output: redact(output).slice(0, 500), vantage: 'stand' };
    } catch (e) { return { id, observedAt: Date.now(), ok: false, error: e.message }; }
  }
  /** Read newline records with raw-byte accounting: redaction does not move the checkpoint. */
  async file(source, previous) {
    const canonical = (await this.command(`realpath -- ${quote(source.path)}`)).trim();
    if (!safeLogPath(canonical, this.cfg.allowedLogRoots)) throw new Error('SOURCE_PATH_ESCAPES_ROOTS');
    const stat = async () => {
      const text = (await this.command(`stat -Lc '%d:%i:%s' -- ${quote(canonical)}`)).trim();
      const parts = text.split(':'); if (parts.length !== 3 || !parts.every(x => /^\d+$/.test(x))) throw new Error('SOURCE_STAT_INVALID');
      return { identity: parts.slice(0, 2).join(':'), size: Number(parts[2]) };
    };
    const before = await stat(); const gaps = [];
    let offset = previous?.offset ?? (source.fromBeginning ? 0 : before.size); let dropping = previous?.dropping ?? false;
    if (!previous && offset) gaps.push('initial-history-not-ingested');
    if (previous && (previous.identity !== before.identity || before.size < offset)) { offset = 0; dropping = false; gaps.push('rotation-or-truncation:unread-old-file-unknown'); }
    if (before.size - offset > 32768) { gaps.push(`backlog-sampled:${before.size - offset - 32768}-bytes-skipped`); offset = before.size - 32768; dropping = true; }
    const take = Math.min(4096, before.size - offset);
    if (!take) return { cursor: { identity: before.identity, offset, dropping }, records: [], gaps, hasMore: false };
    const slice = `tail -c +${offset + 1} -- ${quote(canonical)} | head -c ${take}`;
    const text = await this.command(slice);
    let parts = text.split('\n'); parts.pop(); // incomplete last record is not consumed
    if (!parts.length) {
      if (take === 4096) return { cursor: { identity: before.identity, offset: offset + take, dropping: true }, records: [], gaps: [...gaps, 'oversized-record-skipped'], hasMore: before.size > offset + take };
      return { cursor: { identity: before.identity, offset, dropping }, records: [], gaps, hasMore: false };
    }
    const consumed = Number((await this.command(`${slice} | head -n ${parts.length} | wc -c`)).trim());
    const after = await stat();
    if (!Number.isSafeInteger(consumed) || consumed <= 0 || consumed > take || after.identity !== before.identity || after.size < before.size) throw new Error('SOURCE_CHANGED_DURING_READ');
    const records = parts.map((text, i) => ({ id: digest(`${source.id}:${before.identity}:${offset}:${i}`), text }));
    if (dropping) { records.shift(); gaps.push('oversized-record-tail-discarded'); }
    return { cursor: { identity: before.identity, offset: offset + consumed, dropping: false }, records, gaps, hasMore: before.size > offset + consumed };
  }
  async journal(source, previous) {
    let command = 'journalctl --no-pager -o json';
    if (source.unit) command += ` -u ${quote(source.unit)}`;
    if (source.priority) command += ` -p ${source.priority}`;
    command += previous?.cursor ? ` --after-cursor=${quote(previous.cursor)}` : " --since='5 minutes ago'";
    const text = await this.command(command + ' | head -c 12000');
    const records = []; const gaps = [];
    for (const line of text.split('\n').slice(0, -1)) {
      if (!line.trim()) continue;
      try {
        const r = JSON.parse(line); if (!r.__CURSOR) throw new Error('NO_CURSOR');
        records.push({ id: digest(`${source.id}:${r.__CURSOR}`), text: String(r.MESSAGE ?? ''), timestamp: new Date(Number(r.__REALTIME_TIMESTAMP) / 1000).toISOString(), cursor: r.__CURSOR });
      } catch { gaps.push('journal-record-unparseable'); break; }
    }
    if (!records.length && text.trim()) gaps.push('journal-incomplete-or-oversized');
    return { cursor: { cursor: records.at(-1)?.cursor ?? previous?.cursor ?? null }, records, gaps, hasMore: Buffer.byteLength(text) >= 12000 };
  }
  async poll() {
    let registry = this.store.get('registry');
    if (!registry || Date.now() - registry.discoveredAt > 3600000) registry = await this.discover();
    const result = { observedAt: Date.now(), sources: [], checks: [], signals: {}, evidence: [] };
    for (const source of registry.sources) {
      try {
        // Drain a bounded page budget; full archival remains the collector/backend's job.
        for (let page = 0; page < 8; page++) {
          const batch = await this[source.type](source, this.store.get(`cursor:${source.id}`));
          const id = this.store.batch(source.id, batch.cursor, { source: source.id, observedAt: Date.now(), ...batch, records: batch.records.map(r => ({ ...r, text: redact(r.text) })) });
          result.evidence.push(id);
          result.sources.push({ id: source.id, ok: true, required: source.required, records: batch.records.length, gaps: batch.gaps, hasMore: batch.hasMore, evidenceId: id });
          if (!batch.hasMore) break;
        }
      } catch (e) { result.sources.push({ id: source.id, ok: false, required: source.required, error: e.message }); }
    }
    try { result.signals.filesystems = parseDf(await this.command('df -Pk')); } catch { result.signals.filesystems = null; }
    try { result.signals.inodes = parseDf(await this.command('df -Pi')); } catch { result.signals.inodes = null; }
    try { result.signals.memoryAvailablePercent = parseMemory(await this.command('cat /proc/meminfo')); } catch { result.signals.memoryAvailablePercent = null; }
    for (const c of this.cfg.checks) result.checks.push(await this.check(c.id));
    result.coverage = result.checks.some(c => c.coverageGap) || result.sources.some(s => !s.ok || s.gaps?.length) || Object.values(result.signals).some(v => v === null) ? 'partial' : 'complete';
    this.store.set('latest', redact(result)); return result;
  }
}
/** Parse POSIX df without assuming that every mount point is '/'. */
export function parseDf(text) {
  const rows = text.trim().split('\n').slice(1).map(line => { const m = line.match(/^(.+?)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)%\s+(.+)$/); return m ? { filesystem: m[1], total: Number(m[2]), available: Number(m[4]), usedPercent: Number(m[5]), mount: m[6] } : null; }).filter(Boolean);
  if (!rows.length) throw new Error('DF_EMPTY_OR_UNPARSEABLE'); return rows;
}
export function parseMemory(text) {
  const total = Number(text.match(/^MemTotal:\s+(\d+)/m)?.[1]); const available = Number(text.match(/^MemAvailable:\s+(\d+)/m)?.[1]);
  if (!(total > 0) || !Number.isFinite(available)) throw new Error('MEMORY_UNAVAILABLE'); return available / total * 100;
}
/** Rule state is deterministic and independent of model classifications. */
export function evaluate(config, store, snapshot) {
  const events = []; const t = config.thresholds;
  const condition = (key, bad, kind, resource, severity, message, immediate = false) => {
    const old = store.get(`rule:${key}`, { count: 0, active: false });
    if (bad === null) return; // Missing data does not resolve a firing condition.
    const count = bad ? old.count + 1 : 0; const active = bad && (immediate || count >= t.consecutiveSamples);
    const integrated = config.executionMode === 'tgagent';
    const confirmed = active || bad === false;
    const transition = (active !== old.active || active && severity === 'critical' && old.severity !== 'critical') && (!integrated || confirmed);
    // TgAgent rejects stale firing observations. Reassert only a freshly measured,
    // confirmed state that has emitted before; never relabel an old queued payload.
    const reassert = integrated && confirmed && Number.isFinite(old.lastEmittedAt) && snapshot.observedAt - old.lastEmittedAt >= 10 * 60_000;
    const emit = transition || reassert;
    store.set(`rule:${key}`, { count, active: active || (bad && old.active), severity, ...(integrated && (emit || Number.isFinite(old.lastEmittedAt)) ? { lastEmittedAt: emit ? snapshot.observedAt : old.lastEmittedAt } : {}) });
    if (emit) events.push({ id: digest(`${key}:${snapshot.observedAt}:${active}:${severity}`), source: 'watch-rules', kind, resource, severity, status: active ? 'firing' : 'resolved', message, evidence: snapshot.evidence, observedAt: snapshot.observedAt });
  };
  for (const f of snapshot.signals.filesystems ?? []) condition(`disk:${f.mount}`, f.usedPercent >= t.diskPercent, 'disk-capacity', f.mount, f.usedPercent >= 98 ? 'critical' : 'warning', `Filesystem ${f.mount}: ${f.usedPercent}% used`, f.usedPercent >= 98);
  for (const f of snapshot.signals.inodes ?? []) condition(`inodes:${f.mount}`, f.usedPercent >= t.inodePercent, 'inode-capacity', f.mount, 'warning', `Inodes ${f.mount}: ${f.usedPercent}% used`);
  condition('memory', snapshot.signals.memoryAvailablePercent === null ? null : snapshot.signals.memoryAvailablePercent < t.memoryAvailablePercent, 'memory-pressure', 'host', 'warning', 'Available memory below configured threshold');
  condition('native-missing', Object.values(snapshot.signals).some(v => v === null), 'telemetry-gap', 'native', 'warning', 'Native resource measurements unavailable');
  for (const s of snapshot.sources) {
    const seen = store.get(`seen:${s.id}`, false); if (s.ok) store.set(`seen:${s.id}`, true);
    condition(`source:${s.id}`, !s.ok && (s.required || seen), 'telemetry-gap', s.id, 'warning', `Source unavailable: ${s.id}`);
    if (s.gaps?.some(g => !g.startsWith('initial-history'))) condition(`gap:${s.id}`, true, 'telemetry-gap', s.id, 'warning', `Incomplete source: ${s.id}`, true);
    if (s.ok && s.evidenceId) {
      const batch = store.evidence(s.evidenceId); let requests = 0; let errors = 0;
      for (const r of batch.records) {
        let status;
        try { const j = JSON.parse(r.text); status = Number(j.status ?? j.http_status ?? j.status_code); } catch { status = Number(r.text.match(/"\s+(\d{3})\s+/)?.[1]); }
        if (Number.isInteger(status) && status >= 100 && status < 600) { requests++; if (status >= 500) errors++; }
        if (/I\/O error|EXT4-fs error|Buffer I\/O|XFS.*(?:corrupt|error)|nvme.*I\/O|read-only file system/i.test(r.text)) events.push({ id: r.id, source: s.id, kind: 'storage-error', resource: 'host', severity: 'critical', message: 'Storage error evidence requires preservation and recovery procedure', evidence: [s.evidenceId], observedAt: snapshot.observedAt });
        else if (/out of memory: killed|oom-kill|heap out of memory|EADDRINUSE|MODULE_NOT_FOUND/i.test(r.text)) events.push({ id: r.id, source: s.id, kind: 'runtime-failure', resource: s.id, severity: 'warning', message: 'Runtime failure evidence', evidence: [s.evidenceId], observedAt: snapshot.observedAt });
      }
      // This is an observed-batch ratio, not an RPS estimate or a proof of DDoS.
      if (requests >= t.nginx5xxMin && errors >= t.nginx5xxMin && errors / requests >= t.nginx5xxRatio) events.push({ id: digest(`http:${s.evidenceId}`), source: s.id, kind: 'http-errors', resource: s.id, severity: 'warning', message: `${errors}/${requests} observed HTTP responses are 5xx; traffic window may be partial`, evidence: [s.evidenceId], observedAt: snapshot.observedAt });
    }
  }
  for (const c of snapshot.checks) {
    const cfg = config.checks.find(x => x.id === c.id);
    if (cfg.monitor !== false) {
      condition(`check-gap:${c.id}`, !!c.coverageGap, 'telemetry-gap', c.id, 'warning', `Check ${c.id}: ${c.coverageGap ?? 'coverage recovered'}`, true);
      const kind = cfg.kind ?? ({ tls: 'tls-certificate', 'domain-expiry': 'domain-expiry', 'domain-whois': 'domain-expiry', 'disk-health': 'storage-error' }[cfg.type] ?? 'availability');
      condition(`check:${c.id}`, c.coverageGap ? null : !c.ok, kind, c.id, cfg.severity ?? c.severity ?? 'critical', `Check ${c.id} ${c.ok ? 'recovered' : 'failed'}${c.daysRemaining !== undefined ? ': ' + c.daysRemaining.toFixed(1) + ' days until expiry' : ''}`, kind === 'storage-error' && !c.ok);
    }
  }
  return events;
}
