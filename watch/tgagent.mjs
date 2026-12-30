import { createHash } from 'node:crypto';
import { redact } from './store.mjs';

const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
export function validateTgAgent(config) {
  const c = config.tgagent;
  if (!c || typeof c.sourceId !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/.test(c.sourceId) || !/^[A-Z_][A-Z0-9_]*$/.test(c.tokenEnv ?? '')) throw new Error('CONFIG_TGAGENT_BINDING_REQUIRED');
  const url = new URL(c.endpoint);
  if (url.username || url.password || url.search || url.hash || (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname)))) throw new Error('CONFIG_TGAGENT_ENDPOINT_MUST_BE_LOOPBACK_OR_HTTPS');
  return c;
}
export function relayIdentity(config, env = process.env) {
  const c = config.tgagent;
  if (!c || !env[c.tokenEnv]) return null;
  return hash({ endpoint: c.endpoint, sourceId: c.sourceId, stand: config.stand, credential: env[c.tokenEnv] });
}
/** Destination is pinned by TgAgent's source registration; no chat/scope override is sent. */
export class TgAgentBridge {
  constructor(config, options = {}) { this.cfg = config; this.fetch = options.fetch ?? fetch; this.env = options.env ?? process.env; }
  async request(kind, payload) {
    const c = validateTgAgent(this.cfg); const token = this.env[c.tokenEnv];
    if (!token) throw new Error('TGAGENT_TOKEN_NOT_CONFIGURED');
    const target = `${c.endpoint.replace(/\/$/, '')}/local/oncall/${kind}/${encodeURIComponent(c.sourceId)}`;
    const response = await this.fetch(target, { method: payload ? 'POST' : 'GET', headers: { authorization: `Bearer ${token}`, ...(payload ? { 'content-type': 'application/json' } : {}) }, ...(payload ? { body: JSON.stringify(payload) } : {}), redirect: 'error', signal: AbortSignal.timeout(8000) });
    let value;
    if (response.body?.getReader) {
      const reader = response.body.getReader(); const chunks = []; let bytes = 0;
      try { while (true) { const { done, value: chunk } = await reader.read(); if (done) break; bytes += chunk.length; if (bytes > 65536) throw new Error('TGAGENT_RESPONSE_LIMIT'); chunks.push(Buffer.from(chunk)); } value = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
      finally { await reader.cancel(); }
    } else { value = await response.json(); if (JSON.stringify(value).length > 65536) throw new Error('TGAGENT_RESPONSE_LIMIT'); }
    if (!response.ok) throw new Error(`TGAGENT_REQUEST_REJECTED:${response.status}`);
    return { status: response.status, value };
  }
  async ready() {
    const { value } = await this.request('sources');
    if (value.ready !== true || value.sourceId !== this.cfg.tgagent.sourceId || value.stand !== this.cfg.stand || !value.scopeKey || !value.botKey || typeof value.sessionName !== 'string' || value.projectPath !== this.cfg.projectRoot) throw new Error('TGAGENT_SOURCE_BINDING_MISMATCH');
    return value;
  }
  async event(payload) {
    const { status, value } = await this.request('events', payload);
    if (status !== 202 || value.persisted !== true || typeof value.disposition !== 'string' || value.eventId !== payload.eventId) throw new Error('TGAGENT_EVENT_NOT_PERSISTED');
    return value;
  }
  async notification(payload) {
    const { status, value } = await this.request('notifications', payload);
    if (status === 202 && value.persisted === true && value.suppressed === true && ['deployment_quiet', 'source_paused'].includes(value.reason) && value.eventId === payload.eventId) return value;
    if (value.acceptedByTelegram !== true || !Array.isArray(value.messageIds) || !value.messageIds.length || !value.messageIds.every(Number.isInteger) || !value.scopeKey || !value.botKey) throw new Error('TGAGENT_TELEGRAM_RECEIPT_MISSING');
    return value;
  }
}
export function ensureForwardQueue(store) {
  store.db.exec(`CREATE TABLE IF NOT EXISTS tgagent_events (eventId TEXT PRIMARY KEY, payload TEXT NOT NULL, due INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, forwarded INTEGER NOT NULL DEFAULT 0)`);
}
/** Persist immutable events inside the same transaction as ingestion; each generation retries exactly. */
export function queueEvent(config, store, event, incident) {
  if (config.executionMode !== 'tgagent' || !incident) return;
  ensureForwardQueue(store);
  const identity = { source: config.tgagent.sourceId, incident: incident.incidentId, generation: incident.generation };
  const signalHash = hash({ kind: event.kind, resource: event.resource }).slice(0, 20);
  const prefix = `${event.kind}_${event.resource}`.toLowerCase().replace(/[^a-z0-9_]/g, '_').slice(0, 48);
  const severity = event.status === 'resolved' ? 'resolved' : event.severity === 'critical' ? 'critical' : ['bot-scan', 'security-noise'].includes(event.kind) ? 'warning' : 'alert';
  const payload = { eventId: `watch:${hash(identity)}`, stand: config.stand, signal: `watch_${prefix}_${signalHash}`, severity, observedAt: new Date(event.observedAt).toISOString(), text: redact(`[${event.kind} / ${event.resource}] ${event.message}`).slice(0, 4000) };
  store.set(`forward-incident:${payload.eventId}`, { id: incident.incidentId, generation: incident.generation });
  store.db.prepare('INSERT OR IGNORE INTO tgagent_events(eventId,payload,due) VALUES (?,?,?)').run(payload.eventId, JSON.stringify(payload), Date.now());
  return payload;
}
