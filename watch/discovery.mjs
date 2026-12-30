import path from 'node:path';
import YAML from 'yaml';
import TOML from '@iarna/toml';
import { digest } from './store.mjs';

const quote = value => `'${String(value).replaceAll("'", "'\\''")}'`;
const within = (value, roots) => typeof value === 'string' && path.posix.isAbsolute(value) && !/[\r\n\0]|\.\./.test(value) && roots.some(r => value === r || value.startsWith(r.replace(/\/$/, '') + '/'));
/** Parse Vector configuration locally; never return credentials or complete configuration to the model. */
export function summarizeVector(text, extension) {
  if (Buffer.byteLength(text) > 65536) throw new Error('VECTOR_CONFIG_LIMIT');
  const doc = extension === '.json' ? JSON.parse(text) : extension === '.toml' ? TOML.parse(text) : YAML.parse(text, { maxAliasCount: 30 });
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) throw new Error('VECTOR_CONFIG_INVALID');
  const files = []; const journals = []; const components = [];
  for (const [section, entries] of [['source', doc.sources], ['sink', doc.sinks]]) {
    for (const [id, value] of Object.entries(entries ?? {}).slice(0, 64)) {
      if (!value || typeof value !== 'object') continue;
      const type = String(value.type ?? 'unknown'); components.push({ section, id: String(id).slice(0, 80), type });
      if (type === 'file') {
        const paths = section === 'source' ? value.include : [value.path];
        if (Array.isArray(paths)) for (const p of paths.slice(0, 16)) if (typeof p === 'string') files.push({ path: p, section, component: id, excludes: section === 'source' && Array.isArray(value.exclude) ? value.exclude : [] });
      }
      if (section === 'source' && type === 'journald') for (const unit of value.include_units ?? []) if (/^[a-zA-Z0-9_.@-]+$/.test(unit)) journals.push(unit);
    }
  }
  return { files, journals, components, hostMetrics: Object.values(doc.sources ?? {}).some(s => s?.type === 'host_metrics') };
}
/** Source discovery uses only the existing MCP's bounded read-only command interface. */
export async function discoverVector(obs, add) {
  const settings = obs.cfg.discover?.vector;
  if (settings === false) return { enabled: false };
  const roots = obs.cfg.vectorConfigRoots ?? ['/etc/vector'];
  const candidates = new Set(obs.cfg.vectorConfigs ?? []);
  const gaps = []; const configs = []; const components = [];
  let serviceState = 'unknown'; let serviceLoaded = false;
  try {
    serviceLoaded = (await obs.command('systemctl show vector.service --property=LoadState --value')).trim() === 'loaded';
    serviceState = (await obs.command('systemctl show vector.service --property=ActiveState --value')).trim();
    const exec = await obs.command('systemctl show vector.service --property=ExecStart --value');
    for (const m of exec.matchAll(/(?:--config(?:=|\s+)|-c\s+)([\w/.-]+\.(?:yaml|yml|toml|json))/g)) candidates.add(m[1]);
    for (const m of exec.matchAll(/--config-dir(?:=|\s+)([\w/.-]+)/g)) {
      if (!within(m[1], roots)) { gaps.push('vector-config-directory-outside-approved-roots'); continue; }
      const listing = await obs.command(`find ${quote(m[1])} -maxdepth 1 -type f | head -n 32`);
      for (const p of listing.trim().split('\n')) if (/\.(yaml|yml|toml|json)$/.test(p)) candidates.add(p);
    }
  } catch { gaps.push('vector-service-discovery-unavailable'); }
  for (const p of ['/etc/vector/vector.yaml', '/etc/vector/vector.yml', '/etc/vector/vector.toml', '/etc/vector/vector.json']) candidates.add(p);
  for (const p of [...candidates].slice(0, 16)) {
    if (!within(p, roots)) { gaps.push(`vector-config-path-not-approved:${p}`); continue; }
    try {
      const canonical = (await obs.command(`realpath -- ${quote(p)}`)).trim();
      if (!within(canonical, roots)) throw new Error('VECTOR_CONFIG_SYMLINK_ESCAPE');
      const text = await obs.command(`head -c 65537 -- ${quote(canonical)}`);
      const summary = summarizeVector(text, path.posix.extname(canonical));
      configs.push({ path: canonical, digest: digest(text), hostMetrics: summary.hostMetrics }); components.push(...summary.components);
      for (const item of summary.files) {
        if (item.excludes?.length) { gaps.push(`vector-excluded-source:${item.component}:register-effective-paths`); continue; }
        // A date template, glob or env reference is not a readable file identity.
        if (/[${}%\[\]{}]/.test(item.path)) { gaps.push(`vector-dynamic-path:${item.component}:register-resolved-path`); continue; }
        if (/[*?]/.test(item.path)) {
          const directory = path.posix.dirname(item.path); const pattern = path.posix.basename(item.path);
          if (/[*?]/.test(directory) || !within(directory, obs.cfg.allowedLogRoots)) { gaps.push('vector-glob-directory-not-approved'); continue; }
          try {
            const matches = await obs.command(`find ${quote(directory)} -maxdepth 1 -type f -name ${quote(pattern)} | head -n 16`);
            for (const match of matches.trim().split('\n').filter(Boolean)) add(`vector-${item.section}-file`, match);
            if (matches.trim().split('\n').length >= 16) gaps.push('vector-glob-limit:additional-files-may-exist');
          } catch { gaps.push('vector-glob-discovery-unavailable'); }
          continue;
        }
        const added = add(`vector-${item.section}-${String(item.component).replace(/[^a-zA-Z0-9_.-]/g, '-').slice(0, 35)}`, item.path);
        if (added === false) gaps.push('vector-log-outside-approved-roots');
      }
      for (const unit of summary.journals) add(`vector-journal-${digest(unit).slice(0, 8)}`, null, { type: 'journal', unit, required: false });
    } catch (error) {
      // Nonexistent fallback filenames are expected; explicitly requested configs are not.
      if ((obs.cfg.vectorConfigs ?? []).includes(p) || String(error.message).includes('CONFIG_LIMIT')) gaps.push(`vector-config-unavailable:${p}`);
    }
  }
  return { enabled: true, serviceState, serviceLoaded, configs, components, gaps, note: 'Configuration parsed; delivery/host namespace must be verified separately. No credentials returned. Dynamic paths require explicit registration.' };
}
