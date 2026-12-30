import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { TOOLS } from './controller.mjs';
import { runAgent } from './agent.mjs';
import { sleep, parseDf, parseMemory } from './observability.mjs';
import { TgAgentBridge, ensureForwardQueue } from './tgagent.mjs';
import { sendTelegram } from './notifications.mjs';

/** Constant-time token comparison; the ingress token and per-job MCP token are distinct. */
function authorized(header, token) { if (!token || typeof header !== 'string') return false; const a = Buffer.from(header); const b = Buffer.from(`Bearer ${token}`); return a.length === b.length && timingSafeEqual(a, b); }
/** Consume bounded JSON, not an unbounded webhook body. */
async function body(request) { let size = 0; const parts = []; for await (const chunk of request) { size += chunk.length; if (size > 128 * 1024) throw new Error('BODY_LIMIT'); parts.push(chunk); } return JSON.parse(Buffer.concat(parts).toString('utf8')); }

/** Durable scheduler + webhook ingress. The core MCP is never exposed directly to the agent. */
export class Runner {
  constructor(config, controller, store, observations, options = {}) {
    this.cfg = config; this.control = controller; this.store = store; this.obs = observations;
    this.agent = options.agent ?? runAgent; this.sessions = new Map(); this.stopped = false; this.active = null; this.abort = new AbortController();
    this.bridge = options.bridge ?? new TgAgentBridge(config);
    if (config.executionMode === 'tgagent') ensureForwardQueue(store);
    this.instance = randomBytes(16).toString('hex');
    this.lastPoll = 0; this.polling = false; this.ingressWindow = { at: Date.now(), n: 0 }; this.draining = false; this.pendingRpc = new Set();
  }
  async listen() {
    this.server = http.createServer(async (req, res) => {
      const reply = (code, value) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(value)); };
      try {
        if (req.method === 'GET' && req.url === '/health') { reply(200, { runner: 'alive', pid: process.pid, instance: this.instance, executionMode: this.cfg.executionMode ?? 'local-agent', remoteControl: this.remoteControl, lastForward: this.store.get('lastForward'), coverage: this.store.get('latest')?.coverage, lastPoll: this.lastPoll, polling: this.polling, activeAgent: !!this.active, mutationsFrozen: this.store.freeze() }); return; }
        if (req.method === 'GET' && req.url === '/ready') { const paused = this.checksPaused() && this.remoteControl?.available === true && Date.now() - this.remoteControl.checkedAt < 15000; const fresh = paused || this.lastPoll > 0 && Date.now() - this.lastPoll < this.cfg.pollSeconds * 2000; reply(fresh ? 200 : 503, { ready: fresh, paused, lastPoll: this.lastPoll }); return; }
        if (req.method !== 'POST') { reply(404, { error: 'NOT_FOUND' }); return; }
        if (req.url === '/rpc') {
          const entry = [...this.sessions.values()].find(s => authorized(req.headers.authorization, s.token));
          if (!entry || Date.now() > entry.expiresAt) { reply(401, { error: 'CAPABILITY_EXPIRED' }); return; }
          const request = await body(req);
          if (request.method === 'tools/list') { reply(200, { result: { tools: TOOLS } }); return; }
          if (request.method !== 'tools/call') { reply(400, { error: 'METHOD_DENIED' }); return; }
          let task;
          try { task = this.control.call(entry, request.params?.name, request.params?.arguments ?? {}); this.pendingRpc.add(task); const data = await task; reply(200, { result: { content: [{ type: 'text', text: JSON.stringify(data) }], ...(data && typeof data === 'object' && !Array.isArray(data) ? { structuredContent: data } : {}) } }); }
          catch (error) { reply(200, { result: { isError: true, content: [{ type: 'text', text: error.message }] } }); } finally { if (task) this.pendingRpc.delete(task); }
          return;
        }
        if (req.url !== '/alerts') { reply(404, { error: 'NOT_FOUND' }); return; }
        if (!authorized(req.headers.authorization, process.env[this.cfg.ingress.tokenEnv])) { reply(401, { error: 'AUTH_REQUIRED' }); return; }
        if (Date.now() - this.ingressWindow.at > 60000) this.ingressWindow = { at: Date.now(), n: 0 };
        if (++this.ingressWindow.n > 120) { this.store.notify('ingress-rate-limit', 'page', { message: 'Alert ingress rate limit reached; sender must retry 429 responses.' }); reply(429, { error: 'RETRY_LATER' }); return; }
        const value = await body(req);
        const items = Array.isArray(value.alerts) ? value.alerts.map(a => ({ id: `${a.fingerprint ?? a.labels?.alertname}:${a.startsAt}:${a.status}`, source: 'alertmanager', stand: a.labels?.stand, kind: a.labels?.incident_kind ?? 'external-alert', resource: a.labels?.instance ?? a.labels?.service ?? 'host', severity: a.labels?.severity, status: a.status, message: a.annotations?.summary ?? a.labels?.alertname, observedAt: Date.parse(a.startsAt) })) : Array.isArray(value) ? value : [value];
        if (items.some(e => e?.stand && e.stand !== this.cfg.stand)) { reply(400, { error: 'CROSS_STAND_DENIED' }); return; }
        if (items.length > 100 || items.some(e => !e || typeof e !== 'object' || typeof e.id !== 'string' || !e.id || typeof e.message !== 'string')) { reply(400, { error: 'INVALID_ALERT_SCHEMA' }); return; }
        if (this.store.db.prepare("SELECT count(*) AS n FROM incidents WHERE status NOT IN ('resolved','dismissed')").get().n >= 1000) { reply(503, { error: 'INCIDENT_CAPACITY' }); return; }
        this.store.tx(() => { for (const event of items) this.control.ingest({ ...event, evidence: [] }); });
        reply(202, { persisted: items.length }); // Not acknowledged until durable commit.
      } catch (error) { reply(error.message === 'BODY_LIMIT' ? 413 : error instanceof SyntaxError ? 400 : 503, { error: 'REQUEST_NOT_PERSISTED' }); }
    });
    this.server.requestTimeout = 200000; this.server.headersTimeout = 10000;
    await new Promise((resolve, reject) => { this.server.once('error', reject); this.server.listen(this.cfg.ingress.port, this.cfg.ingress.host, resolve); });
    const address = this.server.address(); this.url = `http://${this.cfg.ingress.host === '::1' ? '[::1]' : '127.0.0.1'}:${address.port}`;
    return this.url;
  }
  /** The controller remains reachable while native checks are paused from Telegram. */
  async refreshRemoteControl() {
    if (this.cfg.executionMode !== 'tgagent') return;
    try {
      const binding = await this.bridge.ready();
      const c = binding.control;
      if (c && (typeof c.watchEnabled !== 'boolean' || !Number.isInteger(c.revision))) throw Error('TGAGENT_CONTROL_INVALID');
      this.remoteControl = { watchEnabled: c?.watchEnabled ?? true, revision: c?.revision ?? 0, checkedAt: Date.now(), available: true };
    } catch {
      this.remoteControl = { watchEnabled: false, revision: this.remoteControl?.revision ?? 0, checkedAt: Date.now(), available: false };
    }
    this.store.set('remoteControl', this.remoteControl);
  }
  checksPaused() { return this.cfg.executionMode === 'tgagent' && this.remoteControl?.watchEnabled === false; }
  /** Polling continues independently from a slow LLM; notifications are a separate task. */
  async poll() {
    if (this.polling || this.checksPaused()) return;
    this.polling = true;
    try {
      const snapshot = await this.obs.poll(); this.control.evaluate(snapshot); this.lastPoll = Date.now(); this.store.set('lastPoll', this.lastPoll);
      await this.heartbeat();
    } catch (e) {
      this.control.ingest({ id: `poll-failure:${Math.floor(Date.now() / 300000)}`, source: 'runner', kind: 'telemetry-gap', resource: 'stand', severity: 'critical', message: `MCP/observation collection failed: ${e.message}` });
    } finally { this.polling = false; }
  }
  /** Resolve only using authoritative checks; a model's prose is not recovery evidence. */
  async recovered(incident, allowNoise = false) {
    const actions = this.store.db.prepare('SELECT status,payload FROM actions WHERE incident=?').all(incident.id);
    if (actions.some(a => ['unknown', 'running', 'failed'].includes(a.status))) return false;
    // Capacity incidents require a fresh measurement of the affected resource.
    // HTTP, a declared check kind, or old successful action postchecks cannot
    // establish that disk/inode/memory pressure has cleared.
    if (incident.kind === 'disk-capacity' || incident.kind === 'inode-capacity') {
      let rows; try { rows = parseDf(await this.obs.command(incident.kind === 'disk-capacity' ? 'df -Pk' : 'df -Pi')); } catch { return false; }
      const row = rows?.find(x => x.mount === incident.payload.resource); return !!row && row.usedPercent < (incident.kind === 'disk-capacity' ? this.cfg.thresholds.diskPercent : this.cfg.thresholds.inodePercent);
    }
    if (incident.kind === 'memory-pressure') { try { return parseMemory(await this.obs.command('cat /proc/meminfo')) >= this.cfg.thresholds.memoryAvailablePercent; } catch { return false; } }
    if (allowNoise && incident.severity !== 'critical' && !['storage-error','security-compromise','quorum-loss','telemetry-gap'].includes(incident.kind)) {
      const health = this.cfg.checks.filter(c => c.monitor !== false);
      if (health.length && (await Promise.all(health.map(c => this.obs.check(c.id)))).every(c => c.ok)) return true;
    }
    const checks = this.cfg.checks.filter(c => c.monitor !== false && (c.kind === incident.kind || c.id === incident.payload.resource));
    if (checks.length) {
      const result = await Promise.all(checks.map(c => this.obs.check(c.id))); return result.every(c => c.ok);
    }
    const completed = actions.filter(a => a.status === 'succeeded');
    if (completed.length) {
      const ids = [...new Set(completed.flatMap(a => JSON.parse(a.payload).postcheckIds ?? []))];
      if (!ids.length) return false;
      return (await Promise.all(ids.map(id => this.obs.check(id)))).every(c => c.ok);
    }
    return false;
  }
  async dispatchOne() {
    if (this.active || this.stopped || this.checksPaused()) return false;
    if (this.cfg.executionMode === 'tgagent') return this.forwardOne();
    if (!this.store.db.prepare("SELECT 1 FROM incidents WHERE status IN ('queued','monitoring') AND due<=? LIMIT 1").get(Date.now())) return false;
    const incident = this.store.claim({ countAttempt: false }); if (!incident) return false;
    this.active = Promise.resolve().then(async () => {
      try {
        // Recovery is read-only and remains available after either LLM budget is
        // exhausted. Unverified alerts/evidence never reset the episode budget.
        if (incident.payload.status === 'resolved' || incident.attempts >= 3) {
          let verified = false; try { verified = await this.recovered(incident); } catch { /* Missing evidence is not recovery. */ }
          if (verified) { this.store.finish(incident.id, incident.generation, 'resolved', { reason: 'AUTHORITATIVE_RECOVERY_VERIFIED' }); return; }
        }
        if (incident.attempts >= 3) { this.store.finish(incident.id, incident.generation, 'escalated', { reason: 'INVESTIGATION_ATTEMPTS_EXHAUSTED' }); this.store.notify(`${incident.id}:exhausted`, 'page', { incidentId: incident.id, message: 'Investigation did not converge after three runs.' }); return; }
        const history = this.store.get('agentRuns', []).filter(t => Date.now() - t < 3600000);
        if (history.length >= this.cfg.agent.maxRunsPerHour) { this.store.finish(incident.id, incident.generation, 'queued', { reason: 'AGENT_HOURLY_BUDGET_EXHAUSTED' }); this.store.notify(`agent-budget:${Math.floor(Date.now() / 3600000)}`, 'page', { message: 'Agent hourly budget exhausted. Alerts are still persisted and paging remains active.' }); return; }
        history.push(Date.now()); this.store.set('agentRuns', history);
        this.store.db.prepare('UPDATE incidents SET attempts=attempts+1 WHERE id=?').run(incident.id); incident.attempts++;
        const token = randomBytes(32).toString('hex');
        const session = { id: incident.id, generation: incident.generation, token, expiresAt: Date.now() + this.cfg.agent.timeoutSeconds * 1000, calls: 0 };
        this.sessions.set(incident.id, session);
        await this.agent(this.cfg, { url: this.url + '/rpc', token }, incident, this.abort.signal);
        if (!session.report) throw new Error('AGENT_DID_NOT_CALL_INCIDENT_REPORT');
        const report = session.report;
        let status = report.outcome === 'escalate' ? 'escalated' : 'monitoring';
        if (['resolved', 'noise'].includes(report.outcome) && await this.recovered(incident, report.outcome === 'noise')) status = report.outcome === 'noise' ? 'dismissed' : 'resolved';
        if (status === 'escalated') this.store.notify(`${incident.id}:escalated`, 'page', { incidentId: incident.id, message: report.summary, next: report.next });
        this.store.finish(incident.id, incident.generation, status, report, 60);
      } catch (error) {
        this.store.finish(incident.id, incident.generation, 'queued', { error: error.message }, 60);
        this.store.notify(`${incident.id}:agent-error`, 'page', { incidentId: incident.id, message: `Agent failed: ${error.message}. Incident retained for retry.` });
      } finally { this.sessions.delete(incident.id); this.active = null; }
    });
    await this.active; return true;
  }
  /** An accepted queue event is not a claim of recovery or Telegram delivery. */
  async forwardOne() {
    if (this.active || this.stopped || this.checksPaused()) return false;
    ensureForwardQueue(this.store);
    const row = this.store.db.prepare("SELECT t.* FROM tgagent_events t WHERE t.forwarded=0 AND t.due<=? AND NOT EXISTS (SELECT 1 FROM tgagent_events earlier WHERE earlier.forwarded=0 AND earlier.rowid<t.rowid AND json_extract(earlier.payload,'$.signal')=json_extract(t.payload,'$.signal')) ORDER BY t.rowid LIMIT 1").get(Date.now());
    if (!row) return false;
    this.active = Promise.resolve().then(async () => {
      try {
        const payload = JSON.parse(row.payload); const receipt = await this.bridge.event(payload);
        this.store.tx(() => {
          this.store.db.prepare('UPDATE tgagent_events SET forwarded=1 WHERE eventId=?').run(row.eventId);
          this.store.db.prepare("DELETE FROM kv WHERE key='lastForwardError'").run();
          this.store.set('lastForward', { at: Date.now(), eventId: row.eventId, disposition: receipt.disposition, persisted: true });
          // Only this generation is acknowledged; newer observations remain queued.
          const binding = this.store.get(`forward-incident:${row.eventId}`);
          if (binding) this.store.db.prepare("UPDATE incidents SET status='forwarded' WHERE id=? AND generation=?").run(binding.id, binding.generation);
          this.store.db.prepare('DELETE FROM kv WHERE key=?').run(`forward-incident:${row.eventId}`);
        });
      } catch (error) {
        this.store.db.prepare('UPDATE tgagent_events SET attempts=attempts+1,due=? WHERE eventId=?').run(Date.now() + Math.min(3600000, 10000 * 2 ** Math.min(row.attempts, 8)), row.eventId);
        this.store.set('lastForwardError', { at: Date.now(), eventId: row.eventId, reason: error.message });
      } finally { this.active = null; }
    });
    await this.active; return true;
  }
  /** TgAgent is the sole Telegram sink. Failed relay sends remain in the durable outbox. */
  async drain() {
    if (this.draining || this.checksPaused()) return; this.draining = true;
    try {
      for (const row of this.store.db.prepare('SELECT * FROM outbox WHERE due<=? ORDER BY due LIMIT 10').all(Date.now())) {
        const payload = JSON.parse(row.payload);
        try {
          const receipt = await sendTelegram(this.cfg, `[${this.cfg.stand}] ${payload.message ?? JSON.stringify(payload)}`, { bridge: this.bridge, eventId: `watch-outbox:${row.id}`, silent: row.priority !== 'page' });
          this.store.tx(() => { this.store.set('lastNotification', { at: Date.now(), eventId: row.id, ...receipt }); this.store.db.prepare('DELETE FROM outbox WHERE id=?').run(row.id); });
        } catch (error) {
          const delay = Math.min(3600000, 10000 * 2 ** Math.min(row.attempts, 8));
          this.store.db.prepare('UPDATE outbox SET attempts=attempts+1,due=? WHERE id=?').run(Date.now() + delay, row.id);
          this.store.set('lastNotificationError', { at: Date.now(), reason: error.message });
        }
      }
    } finally { this.draining = false; }
  }
  async heartbeat() {
    if (!this.cfg.configFile) return;
    const data = { pid: process.pid, instance: this.instance, configFile: this.cfg.configFile, stand: this.cfg.stand, url: this.url, lastPoll: this.lastPoll, executionMode: this.cfg.executionMode ?? 'local-agent', remoteControl: this.remoteControl, lastForward: this.store.get('lastForward'), coverage: this.store.get('latest')?.coverage, updatedAt: Date.now() };
    const file = path.join(this.cfg.stateDir, 'daemon.json');
    const temporary = `${file}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
    await fs.writeFile(temporary, JSON.stringify(data), { flag: 'wx', mode: 0o600 });
    try { await fs.rename(temporary, file); } finally { await fs.rm(temporary, { force: true }); }
  }
  async run(once = false) {
    this.store.recover(); await this.listen(); await this.refreshRemoteControl();
    if (once) { await this.poll(); await this.dispatchOne(); await this.drain(); return; }
    let nextPoll = 0; let lastPrune = 0; let lastHeartbeat = 0; let lastControl = Date.now();
    while (!this.stopped) {
      const now = Date.now();
      if (now - lastControl >= 5000) { await this.refreshRemoteControl(); lastControl = Date.now(); }
      if (now - lastHeartbeat > 5000) { await this.heartbeat(); lastHeartbeat = now; }
      if (now >= nextPoll && !this.polling) { nextPoll = now + this.cfg.pollSeconds * 1000; this.pollTask = this.poll(); }
      if (!this.active) this.agentTask = this.dispatchOne();
      if (!this.draining) this.drainTask = this.drain();
      const utc = new Date(now); const day = utc.toISOString().slice(0, 10);
      if (!this.checksPaused() && utc.getUTCHours() === 6 && this.store.get('lastDigest') !== day) { this.store.notify(`digest:${day}`, 'digest', { message: `Daily watch summary: ${JSON.stringify(this.store.summary())}` }); this.store.set('lastDigest', day); }
      if (now - lastPrune > 3600000) { this.store.prune(this.cfg.retentionDays); if (this.cfg.executionMode === 'tgagent') this.store.db.prepare('DELETE FROM tgagent_events WHERE forwarded=1 AND due<?').run(now - this.cfg.retentionDays * 86400000); lastPrune = now; }
      await sleep(1000);
    }
  }
  async close() {
    this.stopped = true; this.abort.abort(); this.sessions.clear();
    await Promise.allSettled([this.pollTask, this.agentTask, this.drainTask, this.active].filter(Boolean));
    await Promise.allSettled([...this.pendingRpc]);
    if (this.server) await new Promise(resolve => this.server.close(resolve));
  }
}
