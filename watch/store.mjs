import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import { randomUUID, createHash } from 'node:crypto';

/** Stable identity, never a model-supplied idempotency key. */
export const digest = value => createHash('sha256').update(typeof value === 'string' ? value : JSON.stringify(value)).digest('hex');
/** Redact common credentials and cap untrusted data before persisting or prompting. */
export function redact(value) {
  const clean = text => text.replace(/(authorization["'\s:=]+(?:Bearer\s+|Basic\s+)?)[^\s,;"']+/gi, '$1[REDACTED]')
    .replace(/((?:password|passwd|token|secret|api[_-]?key|cookie)["'\s:=]+)[^\s,;"']+/gi, '$1[REDACTED]')
    .replace(/:\/\/[^\s/@]+:[^\s/@]+@/g, '://[REDACTED]@')
    .replace(/-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----/g, '[REDACTED PRIVATE KEY]');
  if (typeof value === 'string') return clean(value).slice(0, 64000);
  if (Array.isArray(value)) return value.slice(0, 500).map(redact);
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, /password|secret|token|authorization|cookie|private.key/i.test(k) ? '[REDACTED]' : redact(v)]));
  return value;
}
/** Private durable state. One runner holds the OS process lock for this directory. */
export class Store {
  constructor(directory, { readOnly = false } = {}) {
    if (readOnly) {
      const file = path.join(directory, 'watch.sqlite');
      if (fs.lstatSync(directory).isSymbolicLink() || fs.lstatSync(file).isSymbolicLink()) throw new Error('STATE_FILE_UNSAFE');
      this.directory = directory; this.db = new DatabaseSync(file, { readOnly: true }); this.db.exec('PRAGMA busy_timeout=5000'); return;
    }
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    const st = fs.lstatSync(directory);
    if (!st.isDirectory() || st.isSymbolicLink()) throw new Error('STATE_DIRECTORY_UNSAFE');
    fs.chmodSync(directory, 0o700); this.directory = directory;
    const file = path.join(directory, 'watch.sqlite');
    if (fs.existsSync(file) && (fs.lstatSync(file).isSymbolicLink() || !fs.lstatSync(file).isFile())) throw new Error('STATE_FILE_UNSAFE');
    this.db = new DatabaseSync(file);
    fs.chmodSync(file, 0o600);
    this.db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;
      CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS evidence (id TEXT PRIMARY KEY, created INTEGER NOT NULL, payload TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS batches (id TEXT PRIMARY KEY, source TEXT NOT NULL, processed INTEGER NOT NULL DEFAULT 0);
      CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, created INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS incidents (id TEXT PRIMARY KEY, fingerprint TEXT UNIQUE NOT NULL, generation INTEGER NOT NULL, status TEXT NOT NULL, severity TEXT NOT NULL, kind TEXT NOT NULL, updated INTEGER NOT NULL, due INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, payload TEXT NOT NULL, decision TEXT);
      CREATE TABLE IF NOT EXISTS actions (id TEXT PRIMARY KEY, incident TEXT NOT NULL, action TEXT NOT NULL, status TEXT NOT NULL, created INTEGER NOT NULL, payload TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS outbox (id TEXT PRIMARY KEY, priority TEXT NOT NULL, due INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, payload TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, created INTEGER NOT NULL, payload TEXT NOT NULL);`);
  }
  /** Execute one atomic transaction; no awaits are permitted in callback. */
  tx(fn) { if (this.inTransaction) return fn(); this.db.exec('BEGIN IMMEDIATE'); this.inTransaction = true; try { const v = fn(); this.db.exec('COMMIT'); return v; } catch (e) { this.db.exec('ROLLBACK'); throw e; } finally { this.inTransaction = false; } }
  get(key, fallback = null) { const r = this.db.prepare('SELECT value FROM kv WHERE key=?').get(key); return r ? JSON.parse(r.value) : fallback; }
  set(key, value) { this.db.prepare('INSERT INTO kv VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run(key, JSON.stringify(value)); }
  /** Cursor advance and evidence persistence happen together, BEFORE model processing. */
  batch(source, cursor, payload) {
    return this.tx(() => {
      const id = randomUUID();
      this.db.prepare('INSERT INTO evidence VALUES (?,?,?)').run(id, Date.now(), JSON.stringify(redact(payload)));
      this.db.prepare('INSERT INTO batches(id,source) VALUES (?,?)').run(id, source);
      this.set(`cursor:${source}`, cursor); this.set(`latest:${source}`, id); return id;
    });
  }
  pendingBatches() { return this.db.prepare('SELECT id,source FROM batches WHERE processed=0 LIMIT 256').all(); }
  evidence(id) { const r = this.db.prepare('SELECT payload FROM evidence WHERE id=?').get(id); if (!r) throw new Error('EVIDENCE_NOT_FOUND'); return JSON.parse(r.payload); }
  audit(payload) { this.db.prepare('INSERT INTO audit(created,payload) VALUES (?,?)').run(Date.now(), JSON.stringify(redact(payload))); }
  /** Deduplicate delivery, but keep a new generation when meaningful evidence changes. */
  ingest(event) {
    return this.tx(() => {
      if (this.db.prepare('SELECT 1 FROM events WHERE id=?').get(event.id)) return null;
      this.db.prepare('INSERT INTO events VALUES (?,?)').run(event.id, Date.now());
      const fp = `${event.kind}:${event.resource}`;
      let old = this.db.prepare('SELECT * FROM incidents WHERE fingerprint=?').get(fp);
      if (old && ['resolved', 'dismissed'].includes(old.status)) {
        if (event.status === 'resolved') return null;
        this.db.prepare('UPDATE incidents SET fingerprint=? WHERE id=?').run(`${fp}#${old.id}`, old.id); old = null;
      }
      const id = old?.id ?? randomUUID();
      const generation = (old?.generation ?? 0) + 1;
      const payload = { ...event, incidentId: id, generation, firstSeen: old ? JSON.parse(old.payload).firstSeen : Date.now() };
      const status = event.status === 'resolved' ? 'queued' : old?.status === 'running' ? 'running' : 'queued';
      // A resolved alert requests verification, it does not close an incident.
      this.db.prepare(`INSERT INTO incidents(id,fingerprint,generation,status,severity,kind,updated,due,payload) VALUES (?,?,?,?,?,?,?,?,?)
        ON CONFLICT(fingerprint) DO UPDATE SET generation=excluded.generation,status=excluded.status,severity=excluded.severity,kind=excluded.kind,updated=excluded.updated,due=excluded.due,payload=excluded.payload`).run(id, fp, generation, status, event.severity, event.kind, Date.now(), Date.now(), JSON.stringify(redact(payload)));
      return payload;
    });
  }
  /** Read authoritative incident generation. */
  incident(id) { const r = this.db.prepare('SELECT * FROM incidents WHERE id=?').get(id); return r ? { ...r, payload: JSON.parse(r.payload) } : null; }
  claim({ countAttempt = true } = {}) {
    return this.tx(() => {
      const r = this.db.prepare("SELECT * FROM incidents WHERE status IN ('queued','monitoring') AND due<=? ORDER BY CASE severity WHEN 'critical' THEN 0 ELSE 1 END,updated LIMIT 1").get(Date.now());
      if (!r) return null;
      // Runner recovery verification does not consume an investigation attempt.
      this.db.prepare("UPDATE incidents SET status='running',attempts=attempts+? WHERE id=?").run(countAttempt ? 1 : 0, r.id); return this.incident(r.id);
    });
  }
  finish(id, generation, status, decision, nextSeconds = 60) {
    const r = this.incident(id); if (!r) return;
    this.db.prepare('UPDATE incidents SET status=?,decision=?,due=? WHERE id=?').run(r.generation === generation ? status : 'queued', JSON.stringify(redact(decision)), Date.now() + nextSeconds * 1000, id);
  }
  /** An interrupted action has an UNKNOWN outcome and freezes later mutations. */
  recover() {
    this.db.exec("UPDATE incidents SET status='queued' WHERE status='running'; UPDATE actions SET status='unknown' WHERE status='running';");
  }
  action(id) { const r = this.db.prepare('SELECT * FROM actions WHERE id=?').get(id); return r ? { ...r, payload: JSON.parse(r.payload) } : null; }
  freeze() { return Boolean(this.db.prepare("SELECT 1 FROM actions WHERE status IN ('unknown','running') LIMIT 1").get()); }
  notify(id, priority, payload) { this.db.prepare('INSERT OR IGNORE INTO outbox(id,priority,due,payload) VALUES (?,?,?,?)').run(id, priority, Date.now(), JSON.stringify(redact(payload))); }
  /** Keep a bounded evidence history; preserve action ledger and incident identities. */
  prune(days = 7) {
    const cutoff = Date.now() - days * 86400000;
    this.db.prepare(`DELETE FROM evidence WHERE created<? AND id NOT IN (SELECT id FROM batches WHERE processed=0)
      AND id NOT IN (SELECT json_extract(value,'$') FROM kv WHERE key LIKE 'latest:%')
      AND id NOT IN (SELECT j.value FROM incidents i, json_each(i.payload,'$.evidence') j WHERE i.status NOT IN ('resolved','dismissed'))`).run(cutoff);
    this.db.exec('DELETE FROM batches WHERE processed=1 AND id NOT IN (SELECT id FROM evidence)');
    this.db.prepare('DELETE FROM events WHERE created<?').run(cutoff);
    this.db.prepare('DELETE FROM audit WHERE created<?').run(cutoff);
  }
  summary() { return { incidents: this.db.prepare('SELECT id,generation,status,severity,kind,updated FROM incidents ORDER BY updated DESC LIMIT 50').all(), pendingNotifications: this.db.prepare('SELECT count(*) AS n FROM outbox').get().n, mutationsFrozen: this.freeze() }; }
  close() { this.db.close(); }
}

/** Exclusive PID lock; restart recovers a dead owner's lock without stealing a live one. */
export function acquireLock(directory) {
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  const file = path.join(directory, 'runner.lock');
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const fd = fs.openSync(file, 'wx', 0o600); fs.writeFileSync(fd, String(process.pid)); fs.closeSync(fd);
      return () => { if (fs.readFileSync(file, 'utf8') === String(process.pid)) fs.unlinkSync(file); };
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      if (fs.lstatSync(file).isSymbolicLink()) throw new Error('LOCK_UNSAFE');
      const pid = Number(fs.readFileSync(file, 'utf8'));
      if (!Number.isSafeInteger(pid) || pid <= 0) throw new Error('LOCK_INVALID_REQUIRES_OPERATOR');
      try { process.kill(pid, 0); throw new Error('RUNNER_ALREADY_RUNNING'); } catch (e) { if (e.code !== 'ESRCH') throw e; }
      fs.unlinkSync(file);
    }
  }
  throw new Error('RUNNER_LOCK_FAILED');
}
