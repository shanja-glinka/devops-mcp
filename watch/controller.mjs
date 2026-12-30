import fs from 'node:fs/promises';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { digest, redact } from './store.mjs';
import { WATCH_ROOT, sleep, evaluate } from './observability.mjs';
import { listKnowledge, readKnowledge } from './knowledge.mjs';
import { PROBES, probe } from './diagnostics.mjs';
import { queueEvent } from './tgagent.mjs';

const READ_TOOLS = new Set(['system.health', 'stand.snapshot', 'incident.check', 'nginx.list_sites', 'nginx.tail', 'pm2.list', 'pm2.logs', 'pm2.diagnose', 'docker.ps', 'docker.logs', 'db.check', 'redis.ping', 'diagnostics.collect', 'load.diagnose', 'logs.collect']);
const FROZEN_KINDS = new Set(['storage-error', 'security-compromise', 'quorum-loss']);
const schema = (properties = {}, required = []) => ({ type: 'object', properties, required, additionalProperties: false });
const str = { type: 'string' };
/** Agent tool contract. The core's configurable safety controls are deliberately not forwarded. */
export const TOOLS = [
  { name: 'runbook.list', description: 'Catalog of complete trusted response procedures; fetch the relevant procedure before remediation.', inputSchema: schema({ kind: str }) },
  { name: 'runbook.read', description: 'Read a complete trusted procedure by catalog ID. Text only, never shell execution.', inputSchema: schema({ id: str }, ['id']) },
  { name: 'devops.catalog', description: 'Actual enabled diagnostic tool schemas from the connected MCP. Do not guess arguments.', inputSchema: schema() },
  { name: 'diagnostic.run', description: 'Bounded read-only host probe through MCP only; no arbitrary command field.', inputSchema: schema({ id: { type: 'string', enum: Object.keys(PROBES) } }, ['id']) },
  { name: 'watch.status', description: 'Current bound stand, incident and durable watch state.', inputSchema: schema() },
  { name: 'observability.discover', description: 'List discovered and configured log/journal sources, coverage and fallback.', inputSchema: schema() },
  { name: 'observability.read', description: 'Read latest observations without advancing ingestion cursors. Use evidence.read for records.', inputSchema: schema() },
  { name: 'evidence.read', description: 'Read a retained evidence bundle from this stand. Missing history is explicit.', inputSchema: schema({ id: str, offset: { type: 'integer', minimum: 0 }, limit: { type: 'integer', minimum: 1000, maximum: 16000 } }, ['id']) },
  { name: 'devops.inspect', description: 'Bounded diagnostics through the existing DevOps MCP only. No raw shell or safety changes.', inputSchema: schema({ tool: { type: 'string', enum: [...READ_TOOLS] }, args: { type: 'object' } }, ['tool']) },
  { name: 'check.run', description: 'Run an operator-registered health or diagnostic check by ID. URLs/commands cannot be overridden.', inputSchema: schema({ id: str }, ['id']) },
  { name: 'project.read', description: 'Read a non-secret file or list an allowed folder in the local project repository.', inputSchema: schema({ path: str, startLine: { type: 'integer', minimum: 1 }, lines: { type: 'integer', minimum: 1, maximum: 200 } }, ['path']) },
  { name: 'skill.read', description: 'Read a trusted on-call skill: triage, network, storage, runtime, recovery.', inputSchema: schema({ name: { type: 'string', enum: ['triage', 'network', 'storage', 'runtime', 'recovery'] } }, ['name']) },
  { name: 'remediation.execute', description: 'Execute an enabled preapproved action for this incident. Fresh checks, cooldown and ledger are enforced. No argument overrides.', inputSchema: schema({ actionId: str, reason: str }, ['actionId', 'reason']) },
  { name: 'remediation.status', description: 'Inspect execution outcomes for the bound incident. UNKNOWN blocks further mutations.', inputSchema: schema() },
  { name: 'incident.report', description: 'Record findings, evidence IDs and next step. A model claim of recovery requires independent verification.', inputSchema: schema({ outcome: { type: 'string', enum: ['noise', 'resolved', 'monitoring', 'escalate'] }, summary: str, evidence: { type: 'array', items: str }, next: str }, ['outcome', 'summary', 'evidence', 'next']) }
].map(t => ({ ...t, annotations: { readOnlyHint: !['remediation.execute', 'incident.report'].includes(t.name), destructiveHint: t.name === 'remediation.execute', openWorldHint: false } }));

/** Enforce a small JSON-Schema subset at the broker, not merely in model-visible descriptions. */
export function validateArgs(definition, args) {
  const s = definition.inputSchema;
  if (!args || typeof args !== 'object' || Array.isArray(args)) throw new Error('ARGUMENTS_MUST_BE_OBJECT');
  if (JSON.stringify(args).length > 16000) throw new Error('ARGUMENT_LIMIT');
  for (const name of s.required ?? []) if (!(name in args)) throw new Error(`ARGUMENT_REQUIRED:${name}`);
  for (const [name, value] of Object.entries(args)) {
    const p = s.properties[name]; if (!p) throw new Error(`ARGUMENT_NOT_ALLOWED:${name}`);
    if (p.type === 'integer' ? !Number.isInteger(value) : p.type === 'array' ? !Array.isArray(value) : typeof value !== p.type || value === null) throw new Error(`ARGUMENT_TYPE:${name}`);
    if (p.enum && !p.enum.includes(value)) throw new Error(`ARGUMENT_ENUM:${name}`);
    if (p.minimum !== undefined && value < p.minimum || p.maximum !== undefined && value > p.maximum) throw new Error(`ARGUMENT_RANGE:${name}`);
    if (p.type === 'array' && (value.length > 30 || value.some(v => typeof v !== 'string'))) throw new Error('ARGUMENT_ARRAY_INVALID');
  }
}
/** Controller is the authorization boundary; the LLM has no reference to the underlying MCP process. */
export class Controller {
  constructor(config, core, store, observations, options = {}) {
    this.cfg = config; this.core = core; this.store = store; this.obs = observations;
    this.sleep = options.sleep ?? sleep; this.busy = false;
  }
  /** Persist rule transitions and pending-batch acknowledgements in one transaction. */
  evaluate(snapshot) {
    return this.store.tx(() => {
      const pending = this.store.pendingBatches();
      const enriched = { ...snapshot, sources: [...snapshot.sources.filter(s => !s.evidenceId), ...pending.map(b => ({ id: b.source, ok: true, evidenceId: b.id, gaps: this.store.evidence(b.id).gaps ?? [] }))] };
      const events = evaluate(this.cfg, this.store, enriched);
      for (const event of events) this.ingest(event);
      for (const b of pending) this.store.db.prepare('UPDATE batches SET processed=1 WHERE id=?').run(b.id);
      return events;
    });
  }
  /** Alert transport is not a grant of permissions. External events are pinned to this stand. */
  ingest(event) {
    if (event.stand && event.stand !== this.cfg.stand) throw new Error('CROSS_STAND_DENIED');
    const normalized = { id: String(event.id ?? randomUUID()).slice(0, 160), source: String(event.source ?? 'webhook').slice(0, 100), kind: String(event.kind ?? 'external-alert').slice(0, 100), resource: String(event.resource ?? 'host').slice(0, 200), severity: ['critical', 'crit', 'page', 'SEV0', 'SEV1'].includes(event.severity) ? 'critical' : 'warning', status: event.status === 'resolved' ? 'resolved' : 'firing', message: String(event.message ?? '').slice(0, 4000), evidence: Array.isArray(event.evidence) ? event.evidence.slice(0, 30) : [], observedAt: Number(event.observedAt) || Date.now() };
    return this.store.tx(() => {
      const result = this.store.ingest(normalized);
      if (this.cfg.executionMode === 'tgagent') queueEvent(this.cfg, this.store, normalized, result);
      else if (result && normalized.severity === 'critical' && normalized.status !== 'resolved') {
        const immediate = FROZEN_KINDS.has(normalized.kind);
        this.store.notify(`${result.incidentId}:critical`, immediate ? 'page' : 'attention', { incidentId: result.incidentId, message: normalized.message });
      }
      return result;
    });
  }
  /** Reject calls outside the currently leased incident and reject unknown fields before dispatch. */
  async call(session, name, args = {}) {
    const def = TOOLS.find(t => t.name === name); if (!def) throw new Error('TOOL_DENIED'); validateArgs(def, args);
    const incident = this.store.incident(session.id);
    if (!incident || incident.status !== 'running' || Date.now() > session.expiresAt) throw new Error('INCIDENT_LEASE_EXPIRED');
    session.calls = (session.calls ?? 0) + 1; if (session.calls > 50) throw new Error('TOOL_CALL_BUDGET');
    let result;
    if (name === 'runbook.list') result = await listKnowledge(args.kind);
    else if (name === 'runbook.read') { result = await readKnowledge(args.id); (session.runbooksRead ??= []).push(args.id); }
    else if (name === 'devops.catalog') { const catalog = await this.core.request('tools/list'); result = { tools: catalog.tools.filter(t => READ_TOOLS.has(t.name)), probes: PROBES }; }
    else if (name === 'diagnostic.run') { const output = await probe(this.core, this.cfg.stand, args.id); const evidenceId = this.store.batch(`diagnostic:${args.id}`, null, output); this.store.db.prepare('UPDATE batches SET processed=1 WHERE id=?').run(evidenceId); result = { evidenceId, ...output }; }
    else if (name === 'watch.status') result = { stand: this.cfg.stand, incident: incident.payload, previousDecision: incident.decision ? JSON.parse(incident.decision) : null, actions: this.cfg.actions.map(a => ({ id: a.id, enabled: !!a.enabled, preapproved: !!a.preapproved, resources: a.resources, description: a.description, blockedReason: a.blockedReason, kinds: a.kinds, prechecks: a.prechecks, postchecks: a.postchecks, cooldownSeconds: a.cooldownSeconds })), checks: this.cfg.checks.map(c => ({ id: c.id, type: c.type, kind: c.kind })), state: this.store.summary() };
    else if (name === 'observability.discover') result = this.store.get('registry') ?? await this.obs.discover();
    else if (name === 'observability.read') result = this.store.get('latest', { coverage: 'unknown' });
    else if (name === 'evidence.read') { const text = JSON.stringify(this.store.evidence(args.id), null, 2); const offset = args.offset ?? 0; result = { id: args.id, offset, totalCharacters: text.length, content: text.slice(offset, offset + (args.limit ?? 10000)) }; }
    else if (name === 'devops.inspect') {
      const a = { ...args.args };
      if ('stand' in a && a.stand !== this.cfg.stand) throw new Error('CROSS_STAND_DENIED');
      if (Object.keys(a).some(k => ['confirm', 'output_dir', 'before_path', 'after_path'].includes(k))) throw new Error('DIAGNOSTIC_ARGUMENT_DENIED');
      if (args.tool === 'diagnostics.collect' && !['pm2-crash-loop', 'high-load', 'logs', 'disk-growth', 'network-availability'].includes(a.profile)) throw new Error('PROFILE_DENIED');
      if (a.lines !== undefined && (!Number.isInteger(a.lines) || a.lines < 1 || a.lines > 300)) throw new Error('LOG_BUDGET');
      if (a.duration_seconds !== undefined && (!Number.isInteger(a.duration_seconds) || a.duration_seconds < 5 || a.duration_seconds > 15)) throw new Error('SAMPLING_BUDGET');
      a.stand = this.cfg.stand;
      if (['diagnostics.collect', 'pm2.diagnose', 'load.diagnose', 'logs.collect'].includes(args.tool)) { a.save = true;
        if (args.tool !== 'load.diagnose') a.lines ??= 100;
        if (['diagnostics.collect', 'load.diagnose'].includes(args.tool)) a.duration_seconds ??= 5; }
      result = await this.core.call(args.tool, a, 120000);
      result = { ...redact(result), caveat: 'Tool execution is not service health. Legacy incident.check/network profile may disable TLS validation. Do not use them to verify a certificate.' };
      const evidenceId = this.store.batch(`diagnostic:${args.tool}`, null, result);
      // Diagnostic bundles are not log ingestion batches.
      this.store.db.prepare('UPDATE batches SET processed=1 WHERE id=?').run(evidenceId);
      result = { evidenceId, result: JSON.stringify(result).length > 12000 ? { truncated: true, summary: result.summary, next: 'Use evidence.read with pagination' } : result };
    }
    else if (name === 'check.run') result = await this.obs.check(args.id);
    else if (name === 'project.read') result = await this.readProject(args);
    else if (name === 'skill.read') result = { name: args.name, content: await fs.readFile(path.join(WATCH_ROOT, 'skills', args.name, 'SKILL.md'), 'utf8') };
    else if (name === 'remediation.execute') result = await this.execute(session, args.actionId, args.reason);
    else if (name === 'remediation.status') result = this.store.db.prepare('SELECT id,action,status,created,payload FROM actions WHERE incident=? ORDER BY created').all(session.id).map(a => ({ ...a, payload: JSON.parse(a.payload) }));
    else if (name === 'incident.report') { for (const id of args.evidence) this.store.evidence(id); session.report = redact(args); result = { recorded: true, recoveryNotYetVerified: args.outcome === 'resolved' }; }
    this.store.audit({ incidentId: session.id, tool: name, arguments: name === 'project.read' ? args : redact(args), completed: true });
    (session.toolsUsed ??= new Set()).add(name);
    return redact(result);
  }
  /** Local source code is available through MCP, without exposing project secrets or traversal. */
  async readProject(args) {
    const p = args.path;
    if (path.isAbsolute(p) || p.split(/[\\/]/).includes('..') || /(?:^|[\\/])(?:\.[^/]*|node_modules|watch-state)(?:[\\/]|$)|(?:credentials|secrets|id_rsa|id_ed25519)|\.(?:pem|key|p12)$/i.test(p)) throw new Error('PROJECT_PATH_DENIED');
    if (!this.cfg.projectFiles.some(root => p === root || p.startsWith(root + '/'))) throw new Error('PROJECT_PATH_NOT_REGISTERED');
    const root = await fs.realpath(this.cfg.projectRoot); const file = await fs.realpath(path.join(root, p));
    if (!file.startsWith(root + path.sep)) throw new Error('PROJECT_SYMLINK_ESCAPE');
    const st = await fs.stat(file);
    if (st.isDirectory()) return { path: p, entries: (await fs.readdir(file, { withFileTypes: true })).filter(e => !e.name.startsWith('.') && !e.isSymbolicLink() && !/secret|credentials|node_modules/i.test(e.name)).slice(0, 150).map(e => ({ name: e.name, directory: e.isDirectory() })) };
    if (!st.isFile() || st.size > 512000) throw new Error('PROJECT_FILE_LIMIT');
    const content = await fs.readFile(file, 'utf8'); if (content.includes('\0')) throw new Error('PROJECT_BINARY_DENIED');
    const lines = content.split('\n'); const start = (args.startLine ?? 1) - 1;
    return { path: p, startLine: start + 1, totalLines: lines.length, content: redact(lines.slice(start, start + (args.lines ?? 120)).map((s, i) => `${start + i + 1}: ${s}`).join('\n')) };
  }
  /** Fixed operator-authored actions only; there is deliberately no arbitrary model command field. */
  async execute(session, actionId, reason) {
    const action = this.cfg.actions.find(a => a.id === actionId);
    const incident = this.store.incident(session.id);
    if (session.readOnly || this.cfg.observeOnly || !action?.enabled || !action.preapproved) throw new Error('ACTION_NOT_PREAUTHORIZED');
    if (incident.generation !== session.generation || !action.kinds.includes(incident.kind) || !action.resources.includes(incident.payload.resource) || FROZEN_KINDS.has(incident.kind)) throw new Error('ACTION_INCIDENT_MISMATCH');
    const key = digest(`${session.id}:${action.id}`); const prior = this.store.action(key); if (prior) return prior;
    if (this.store.db.prepare('SELECT 1 FROM actions WHERE incident=? LIMIT 1').get(session.id)) throw new Error('ONE_MUTATION_PER_INCIDENT');
    if (this.store.db.prepare("SELECT 1 FROM incidents WHERE kind IN ('storage-error','security-compromise','quorum-loss') AND status NOT IN ('resolved','dismissed') LIMIT 1").get()) throw new Error('HIGH_RISK_INCIDENT_ACTIVE');
    if (this.busy || this.store.freeze()) throw new Error('MUTATIONS_FROZEN_OR_BUSY');
    const recent = this.store.db.prepare('SELECT created FROM actions WHERE action=? ORDER BY created DESC LIMIT 1').get(actionId);
    const daily = this.store.db.prepare('SELECT count(*) AS n FROM actions WHERE action=? AND created>?').get(actionId, Date.now() - 86400000).n;
    if (recent && Date.now() - recent.created < action.cooldownSeconds * 1000 || daily >= action.maxPerDay) throw new Error('ACTION_RATE_LIMIT');
    this.busy = true;
    try {
      const prechecks = await Promise.all(action.prechecks.map(id => this.obs.check(id)));
      if (prechecks.some(c => !c.ok)) throw new Error('PRECONDITIONS_FAILED');
      if (this.store.incident(session.id).generation !== session.generation || Date.now() > session.expiresAt) throw new Error('ACTION_STALE');
      // Polling/ingress can create a stand-wide barrier while prechecks await MCP.
      // Recheck immediately before the synchronous ledger insert and mutation call.
      if (this.store.db.prepare("SELECT 1 FROM incidents WHERE kind IN ('storage-error','security-compromise','quorum-loss') AND status NOT IN ('resolved','dismissed') LIMIT 1").get()) throw new Error('HIGH_RISK_INCIDENT_ACTIVE');
      if (this.store.freeze()) throw new Error('MUTATIONS_FROZEN_OR_BUSY');
      const payload = { actionDigest: digest(action), postcheckIds: action.postchecks, reason: redact(reason), prechecks };
      this.store.db.prepare('INSERT INTO actions VALUES (?,?,?,?,?,?)').run(key, session.id, action.id, 'running', Date.now(), JSON.stringify(payload));
      let run;
      try { run = await this.core.call(action.tool, { ...action.args, stand: this.cfg.stand, confirm: true }, 120000); }
      catch (e) {
        this.store.db.prepare("UPDATE actions SET status='unknown',payload=? WHERE id=?").run(JSON.stringify({ ...payload, error: 'Execution result unknown; inspect target before operator reconciliation' }), key);
        this.store.notify(`${key}:unknown`, 'page', { incidentId: session.id, message: `Action ${actionId} has UNKNOWN outcome. Mutations frozen.` }); return this.store.action(key);
      }
      if (run.data?.timed_out || run.data?.timedOut || run.timedOut) {
        this.store.db.prepare("UPDATE actions SET status='unknown',payload=? WHERE id=?").run(JSON.stringify({ ...payload, error: 'Backend command timed out; possible partial mutation' }), key);
        this.store.notify(`${key}:unknown`, 'page', { incidentId: session.id, message: `Action ${actionId} has UNKNOWN outcome. Mutations frozen.` });
        return this.store.action(key);
      }
      const samples = [];
      // A configured stabilization delay allows reload/start transitions; all subsequent checks must pass.
      if (run.ok && action.settleSeconds) await this.sleep(action.settleSeconds * 1000);
      // Even an exit-code failure can leave partial changes; do not repeat or improvise rollback.
      if (run.ok) for (let i = 0; i < 3; i++) { if (i) await this.sleep(action.verifySeconds * 1000 / 2); samples.push(await Promise.all(action.postchecks.map(id => this.obs.check(id)))); }
      const verified = run.ok && samples.length === 3 && samples.every(batch => batch.every(c => c.ok));
      const result = { ...payload, execution: redact(run), verification: samples, recoveryVerified: verified };
      this.store.db.prepare('UPDATE actions SET status=?,payload=? WHERE id=?').run(verified ? 'succeeded' : 'failed', JSON.stringify(result), key);
      if (!verified) this.store.notify(`${key}:failed`, 'page', { incidentId: session.id, message: `Action ${actionId} did not pass recovery checks; no automatic retry.` });
      return this.store.action(key);
    } finally { this.busy = false; }
  }
  /** Reconcile UNKNOWN using fresh postchecks; only an operator CLI can release this barrier. */
  async reconcile(id) {
    const row = this.store.action(id); if (!row || row.status !== 'unknown') throw new Error('ACTION_NOT_UNKNOWN');
    const action = this.cfg.actions.find(a => a.id === row.action);
    if (!action || digest(action) !== row.payload.actionDigest) throw new Error('ACTION_CONFIG_CHANGED');
    const results = await Promise.all(action.postchecks.map(id => this.obs.check(id)));
    if (results.some(r => !r.ok)) throw new Error('RECONCILIATION_CHECKS_FAILED');
    this.store.db.prepare("UPDATE actions SET status='succeeded',payload=? WHERE id=?").run(JSON.stringify({ ...row.payload, reconciledAt: Date.now(), verification: results }), id);
    this.store.audit({ operatorReconciledAction: id }); return this.store.action(id);
  }
}
