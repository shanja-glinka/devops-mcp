import tls from 'node:tls';
import https from 'node:https';
import net from 'node:net';

const quote = value => `'${String(value).replaceAll("'", "'\\''")}'`;
export function validateProactive(check) {
  if (!['tls', 'domain-expiry', 'domain-whois', 'disk-health'].includes(check.type)) return;
  if (check.type === 'disk-health') {
    if (!/^\/dev\/(?:sd[a-z]{1,3}|hd[a-z]{1,3}|nvme\d{1,3}(?:n\d{1,3})?)$/.test(check.device ?? '') || !['smartctl', 'nvme'].includes(check.driver ?? 'smartctl')) throw new Error('CONFIG_DISK_HEALTH_INVALID');
    if (check.driver === 'nvme' && !/^\/dev\/nvme/.test(check.device)) throw new Error('CONFIG_NVME_DEVICE_INVALID');
    return;
  }
  if (!Number.isInteger(check.warnDays ?? 30) || (check.warnDays ?? 30) < 1 || (check.warnDays ?? 30) > 365) throw new Error('CONFIG_EXPIRY_THRESHOLD_INVALID');
  if (check.type === 'domain-whois') {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:ru|xn--p1ai)$/.test(check.domain ?? '')) throw new Error('CONFIG_WHOIS_DOMAIN_INVALID');
    return;
  }
  if (check.type === 'tls') {
    if (!/^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$/.test(check.host ?? '') || !Number.isInteger(check.port ?? 443) || (check.port ?? 443) < 1 || (check.port ?? 443) > 65535) throw new Error('CONFIG_TLS_INVALID');
  } else {
    const url = new URL(check.rdapUrl);
    if (url.protocol !== 'https:' || url.username || url.password || url.hash) throw new Error('CONFIG_RDAP_URL_INVALID');
    if (!/^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$/.test(check.domain ?? '')) throw new Error('CONFIG_RDAP_DOMAIN_INVALID');
  }
}
export function expiryResult(expiresAt, warnDays = 30, now = Date.now()) {
  const expiration = Date.parse(expiresAt);
  if (!Number.isFinite(expiration)) return { ok: false, coverageGap: 'expiry-not-reported' };
  const daysRemaining = (expiration - now) / 86400000;
  return { ok: daysRemaining > warnDays, expiresAt: new Date(expiration).toISOString(), daysRemaining, warnDays, severity: daysRemaining <= 0 ? 'critical' : 'warning' };
}
/** Verify the peer and hostname; never disable certificate validation to call a probe healthy. */
export function tlsExpiry(check, options = {}) {
  return new Promise(resolve => {
    let socket; let settled = false; let timer;
    const finish = value => { if (settled) return; settled = true; clearTimeout(timer); socket?.destroy(); resolve({ vantage: 'runner', tlsVerification: 'required', ...value }); };
    try {
      socket = (options.connect ?? tls.connect)({ host: check.host, port: check.port ?? 443, servername: check.host, rejectUnauthorized: true }, () => {
        const cert = socket.getPeerCertificate();
        if (!socket.authorized) return finish({ ok: false, error: 'TLS_UNAUTHORIZED' });
        finish(expiryResult(cert.valid_to, check.warnDays, options.now));
      });
      timer = setTimeout(() => finish({ ok: false, coverageGap: 'tls-timeout', error: 'TIMEOUT' }), 8000);
      socket.once('error', error => {
        const certificateFault = /CERT|TLS_CERT|SELF_SIGNED|UNABLE_TO_VERIFY|UNABLE_TO_GET_ISSUER/.test(error.code ?? '');
        finish({ ok: false, error: error.code ?? 'TLS_ERROR', ...(certificateFault ? { severity: 'critical' } : { coverageGap: 'tls-peer-unavailable' }) });
      });
    } catch { finish({ ok: false, coverageGap: 'tls-peer-unavailable' }); }
  });
}
/** Only the explicitly configured RDAP provider is contacted, with bounded verified HTTPS. */
export function rdapExpiry(check, options = {}) {
  return new Promise(resolve => {
    let timer; let settled = false; let request;
    const finish = value => { if (settled) return; settled = true; clearTimeout(timer); request?.destroy(); resolve({ vantage: 'runner', provider: new URL(check.rdapUrl).origin, ...value }); };
    request = (options.request ?? https.request)(check.rdapUrl, { method: 'GET', rejectUnauthorized: true, headers: { accept: 'application/rdap+json, application/json', 'user-agent': 'devops-watch/1.0' } }, response => {
      if (response.statusCode !== 200) { response.resume(); return finish({ ok: false, coverageGap: `rdap-http-${response.statusCode}` }); }
      const chunks = []; let bytes = 0;
      response.on('data', chunk => { bytes += chunk.length; if (bytes > 65536) finish({ ok: false, coverageGap: 'rdap-response-limit' }); else chunks.push(chunk); });
      response.on('end', () => { try { finish(parseRdap(JSON.parse(Buffer.concat(chunks).toString('utf8')), check, options.now)); } catch { finish({ ok: false, coverageGap: 'rdap-invalid-json' }); } });
      response.on('error', () => finish({ ok: false, coverageGap: 'rdap-response-error' }));
    });
    timer = setTimeout(() => finish({ ok: false, coverageGap: 'rdap-timeout' }), 8000);
    request.once('error', () => finish({ ok: false, coverageGap: 'rdap-unavailable' })); request.end();
  });
}
export function parseRdap(value, check, now) {
  if (typeof value.ldhName !== 'string' || value.ldhName.toLowerCase().replace(/\.$/, '') !== check.domain.toLowerCase().replace(/\.$/, '')) return { ok: false, coverageGap: 'rdap-domain-mismatch' };
  const expirations = (Array.isArray(value.events) ? value.events : []).filter(e => e.eventAction === 'expiration').map(e => Date.parse(e.eventDate)).filter(Number.isFinite);
  if (!expirations.length) return { ok: false, coverageGap: 'registration-expiry-hidden-or-unavailable' };
  return expiryResult(new Date(Math.min(...expirations)).toISOString(), check.warnDays, now);
}
export function parseDiskHealth(value, driver = 'smartctl') {
  if (driver === 'nvme') {
    const numeric = v => typeof v === 'number' || typeof v === 'string' && /^\d+$/.test(v);
    if (!numeric(value.critical_warning) || !numeric(value.media_errors)) return { ok: false, coverageGap: 'nvme-health-unavailable' };
    const warning = Number(value.critical_warning); const mediaErrors = Number(value.media_errors);
    if (!Number.isInteger(warning) || warning < 0 || !Number.isFinite(mediaErrors) || mediaErrors < 0) return { ok: false, coverageGap: 'nvme-health-unavailable' };
    return { ok: warning === 0 && mediaErrors === 0, criticalWarning: warning, mediaErrors, severity: 'critical' };
  }
  const status = value.smartctl?.exit_status;
  if (Number.isInteger(status) && (status & 7) !== 0) return { ok: false, coverageGap: 'smart-unreadable-or-unsupported' };
  if (typeof value.smart_status?.passed !== 'boolean') return { ok: false, coverageGap: 'smart-health-hidden-or-unavailable' };
  const nvme = value.nvme_smart_health_information_log;
  const reportedFailure = value.smart_status.passed === false || (Number.isInteger(status) && (status & 248) !== 0) || (nvme && (Number(nvme.critical_warning ?? 0) !== 0 || Number(nvme.media_errors ?? 0) > 0));
  return { ok: !reportedFailure, smartPassed: value.smart_status.passed, ...(nvme ? { criticalWarning: nvme.critical_warning, mediaErrors: nvme.media_errors } : {}), severity: 'critical' };
}
export async function diskHealth(check, observations) {
  validateProactive({ ...check, type: 'disk-health' });
  const driver = check.driver ?? 'smartctl';
  const command = driver === 'nvme' ? `nvme smart-log -o json ${quote(check.device)}` : `smartctl -a -j ${quote(check.device)}`;
  try {
    const response = await observations.core.call('ops.run', { command, sudo: check.sudo === true, stand: observations.cfg.stand, timeout_ms: 10000 }, 15000);
    const data = response.data ?? {}; const output = data.stdout ?? data.output ?? '';
    if (data.timedOut || data.timed_out || data.truncated || Buffer.byteLength(output) > 65536) return { ok: false, vantage: 'stand', coverageGap: 'disk-health-unreadable' };
    const value = JSON.parse(output); const result = parseDiskHealth(value, driver);
    // smartctl uses nonzero status for actual degradation; its machine output is authoritative.
    if (!response.ok && result.ok && !(driver === 'smartctl' && Number.isInteger(value.smartctl?.exit_status))) return { ok: false, vantage: 'stand', coverageGap: 'disk-health-command-failed' };
    return { ...result, vantage: 'stand', device: check.device, driver };
  } catch { return { ok: false, vantage: 'stand', coverageGap: 'disk-health-unreadable-or-provider-hidden' }; }
}

/** TCInet registry WHOIS for .RU/.XN--P1AI. No referrals, commands or arbitrary destinations. */
export function parseWhois(text, check, now) {
  const domains = [...text.matchAll(/^domain:\s*(\S+)\s*$/gmi)].map(m => m[1].toLowerCase());
  if (domains.length !== 1 || domains[0] !== check.domain) return { ok: false, coverageGap: 'whois-domain-mismatch' };
  const dates = [...text.matchAll(/^paid-till:\s*(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\s*$/gmi)].map(m => m[1]);
  if (dates.length !== 1) return { ok: false, coverageGap: 'registration-expiry-hidden-or-unavailable' };
  return expiryResult(dates[0], check.warnDays, now);
}
export function whoisExpiry(check, options = {}) {
  validateProactive({ ...check, type: 'domain-whois' });
  return new Promise(resolve => {
    let socket; let timer; let settled = false; let bytes = 0; const chunks = [];
    const finish = value => {
      if (settled) return; settled = true; clearTimeout(timer); socket?.destroy();
      resolve({ vantage: 'runner', provider: 'whois.tcinet.ru:43', transport: 'whois-tcp', authenticated: false, ...value });
    };
    try {
      socket = (options.connect ?? net.connect)({ host: 'whois.tcinet.ru', port: 43 }, () => socket.write(`${check.domain}\r\n`));
      timer = setTimeout(() => finish({ ok: false, coverageGap: 'whois-timeout' }), 8000);
      socket.on('data', chunk => { bytes += chunk.length; if (bytes > 65536) finish({ ok: false, coverageGap: 'whois-response-limit' }); else chunks.push(chunk); });
      socket.once('end', () => finish(parseWhois(Buffer.concat(chunks).toString('utf8'), check, options.now)));
      socket.once('error', () => finish({ ok: false, coverageGap: 'whois-unavailable' }));
      socket.once('close', () => finish({ ok: false, coverageGap: 'whois-incomplete' }));
    } catch { finish({ ok: false, coverageGap: 'whois-unavailable' }); }
  });
}
