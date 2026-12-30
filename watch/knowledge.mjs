import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { digest } from './store.mjs';

const root = path.dirname(fileURLToPath(import.meta.url));
let cached;
/** Load the versioned knowledge catalog, not instructions downloaded during an incident. */
export async function knowledgeCatalog() {
  if (!cached) {
    const text = await fs.readFile(path.join(root, 'knowledge/runbooks.json'), 'utf8');
    const data = JSON.parse(text);
    const ids = new Set();
    for (const entry of data.runbooks) {
      if (!/^[a-z][a-z0-9-]+$/.test(entry.id) || ids.has(entry.id) || !entry.body || !Array.isArray(entry.kinds)) throw new Error('INVALID_KNOWLEDGE_CATALOG');
      ids.add(entry.id);
    }
    cached = { ...data, digest: digest(text) };
  }
  return cached;
}
/** Metadata stays compact; complete procedures are fetched on demand. */
export async function listKnowledge(kind) {
  const catalog = await knowledgeCatalog();
  return { version: catalog.version, digest: catalog.digest, runbooks: catalog.runbooks.filter(r => !kind || r.kinds.includes(kind)).map(({ body, ...meta }) => meta) };
}
/** No arbitrary path and no shell code execution: procedures are read-only text. */
export async function readKnowledge(id) {
  const catalog = await knowledgeCatalog();
  const entry = catalog.runbooks.find(r => r.id === id);
  if (!entry) throw new Error('RUNBOOK_NOT_FOUND');
  const sources = JSON.parse(await fs.readFile(path.join(root, 'knowledge/sources.json'), 'utf8'));
  return { ...entry, catalogDigest: catalog.digest, sources };
}
