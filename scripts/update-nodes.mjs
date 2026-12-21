// Replace only the NODES shards (and, when requested,
// proxyip/proxyip_backup) from the repository IP library. This deliberately
// does not deploy code and does not speed-test: GitHub-hosted runners are not
// a China network vantage point.
//
// Safety model:
//   1. Parse, validate, and shard every local file before any network call.
//   2. GET the live Worker settings and require the D1 and UUID bindings.
//   3. Send one PATCH containing the complete bindings array: every needed
//      NODES shard, no stale NODES_2..NODES_32, and all other bindings.
//      Secret bindings become {type:"inherit"}, so their values are neither
//      read nor supplied by this script.
//   4. GET settings again and verify every shard, stale-shard absence, and
//      unchanged binding identity.
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

export const WORKER_NAME = 'cf-worker-quota';
// Cloudflare allows roughly 5 KB per plain-text variable. Stay well below
// both 5,000 and 5,120 bytes, measured after UTF-8 encoding and including
// the commas that join entries within a shard.
export const NODES_SHARD_MAX_BYTES = 4500;
export const MAX_NODES_SHARDS = 32;
export const NODES_SHARD_NAMES = Array.from({ length: MAX_NODES_SHARDS },
  (_, i) => i === 0 ? 'NODES' : `NODES_${i + 1}`);
const utf8Bytes = value => new TextEncoder().encode(value).length;

function dataLines(text) {
  return text.split(/\r?\n/).map((raw, i) => ({ line: raw.trim(), number: i + 1 }))
    .filter(({ line }) => line && !line.startsWith('#') && !line.startsWith('//'));
}

function validHost(host) {
  if (/^\[[0-9a-f:]+\]$/i.test(host)) return host.includes(':');
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) return host.split('.').every(n => Number(n) <= 255 && String(Number(n)) === n);
  return /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(host);
}

export function parseEndpoint(value, where = 'endpoint') {
  const m = /^(\[[^\]]+\]|[^:\s#]+):(\d{1,5})$/.exec(value || '');
  if (!m || !validHost(m[1]) || Number(m[2]) < 1 || Number(m[2]) > 65535) {
    throw new Error(`${where}: expected host:port, got ${JSON.stringify(value)}`);
  }
  return `${m[1].toLowerCase()}:${Number(m[2])}`;
}

export function parseNodes(text) {
  const byEndpoint = new Map();
  for (const { line, number } of dataLines(text)) {
    const m = /^(.+?)(?:#([A-Za-z]{2}))?$/.exec(line);
    if (!m) throw new Error(`nodes/cloudflare.txt:${number}: expected host:port#CC`);
    const endpoint = parseEndpoint(m[1], `nodes/cloudflare.txt:${number}`);
    const country = (m[2] || '').toUpperCase();
    const old = byEndpoint.get(endpoint);
    if (old && old !== country) throw new Error(`nodes/cloudflare.txt:${number}: ${endpoint} has conflicting countries ${old}/${country}`);
    byEndpoint.set(endpoint, country); // exact duplicates collapse here
  }
  if (!byEndpoint.size) throw new Error('nodes/cloudflare.txt contains no nodes.');
  const nodes = [...byEndpoint].map(([endpoint, cc]) => cc ? `${endpoint}#${cc}` : endpoint);
  return { nodes, value: nodes.join(','), shards: shardNodes(nodes),
    countries: new Set(byEndpoint.values()).size };
}

// Greedily pack whole entries, preserving library order. An entry is never
// split, and the joining comma is part of the byte budget.
export function shardNodes(nodes) {
  const shards = [];
  let entries = [];
  let bytes = 0;
  for (const node of nodes) {
    const nodeBytes = utf8Bytes(node);
    if (nodeBytes > NODES_SHARD_MAX_BYTES) {
      throw new Error(`One node entry is ${nodeBytes} UTF-8 bytes, over the ${NODES_SHARD_MAX_BYTES}-byte shard limit.`);
    }
    const addedBytes = nodeBytes + (entries.length ? 1 : 0); // comma
    if (entries.length && bytes + addedBytes > NODES_SHARD_MAX_BYTES) {
      shards.push(entries.join(','));
      entries = [];
      bytes = 0;
    }
    bytes += nodeBytes + (entries.length ? 1 : 0);
    entries.push(node);
  }
  if (entries.length) shards.push(entries.join(','));
  if (shards.length > MAX_NODES_SHARDS) {
    throw new Error(`Node library needs ${shards.length} shards; the Worker supports at most ${MAX_NODES_SHARDS} (NODES through NODES_${MAX_NODES_SHARDS}).`);
  }
  return shards;
}

export function parseProxyIps(text) {
  const out = {};
  for (const { line, number } of dataLines(text)) {
    const m = /^(proxyip|proxyip_backup)=(.+)$/.exec(line);
    if (!m) throw new Error(`nodes/proxyip.txt:${number}: expected proxyip=host:port or proxyip_backup=host:port`);
    if (out[m[1]]) throw new Error(`nodes/proxyip.txt:${number}: duplicate ${m[1]}`);
    out[m[1]] = parseEndpoint(m[2].trim(), `nodes/proxyip.txt:${number}`);
  }
  if (!out.proxyip) throw new Error('nodes/proxyip.txt must define proxyip when proxy updates are enabled.');
  return out;
}

export function buildBindings(existing, updates, removals = []) {
  if (!Array.isArray(existing)) throw new Error('Cloudflare settings did not contain a bindings array.');
  if (!existing.some(b => b.type === 'd1' && b.name === 'D1' && b.id)) throw new Error('Live D1 binding is missing; refusing to write.');
  if (!existing.some(b => ['UUID', 'uuid'].includes(b.name) && ['plain_text', 'secret_text'].includes(b.type))) {
    throw new Error('Live UUID binding is missing; refusing to write.');
  }
  const remove = new Set(removals);
  if ([...remove].some(name => Object.hasOwn(updates, name))) throw new Error('A binding cannot be both updated and removed.');
  const seen = new Set();
  const bindings = [];
  for (const b of existing) {
    if (!b?.name || !b?.type || seen.has(b.name)) throw new Error('Live bindings are malformed or duplicated; refusing to write.');
    seen.add(b.name);
    // The settings PATCH carries the complete bindings array, so omitting a
    // stale shard here deletes it in the same write as the replacement.
    if (remove.has(b.name)) continue;
    if (Object.hasOwn(updates, b.name)) {
      if (b.type !== 'plain_text') throw new Error(`${b.name} is ${b.type}, not plain_text; refusing to replace it.`);
      bindings.push({ type: 'plain_text', name: b.name, text: updates[b.name] });
    } else if (b.type === 'secret_text' || b.type === 'secret_key') {
      // Reads omit secret values. "inherit" carries the deployed secret into
      // the new version without this workflow ever knowing it.
      bindings.push({ type: 'inherit', name: b.name });
    } else bindings.push(structuredClone(b));
  }
  for (const [name, text] of Object.entries(updates)) {
    if (!seen.has(name)) bindings.push({ type: 'plain_text', name, text });
  }
  return bindings;
}

function identity(bindings) {
  return bindings.map(b => b.type === 'd1' ? `${b.name}:d1:${b.id}` :
    b.type === 'plain_text' ? `${b.name}:plain_text:${b.text}` :
    `${b.name}:${b.type}`).sort();
}

async function api(fetchImpl, url, token, options = {}) {
  const response = await fetchImpl(url, {
    ...options,
    // Never set Content-Type here: for the FormData PATCH, fetch must add
    // multipart/form-data together with its generated boundary.
    headers: { Authorization: `Bearer ${token}`, ...options.headers },
    signal: AbortSignal.timeout(20000),
  });
  const data = await response.json().catch(() => null);
  if (!response.ok || !data?.success) {
    const detail = data?.errors?.map(e => e.message).filter(Boolean).join('; ');
    throw new Error(`Cloudflare API ${options.method || 'GET'} failed (HTTP ${response.status})${detail ? `: ${detail}` : ''}`);
  }
  return data.result;
}

export async function updateNodes({ nodesText, proxyText = '', updateProxy = true, dryRun = false,
  account, token, fetchImpl = fetch }) {
  const parsed = parseNodes(nodesText);
  const shardUpdates = Object.fromEntries(parsed.shards.map((text, i) => [NODES_SHARD_NAMES[i], text]));
  // Every supported shard beyond the ones now needed is stale, whether or
  // not it happens to exist live. NODES itself is always replaced.
  const removals = NODES_SHARD_NAMES.slice(parsed.shards.length);
  const updates = { ...shardUpdates, ...(updateProxy ? parseProxyIps(proxyText) : {}) };
  const summary = { nodes: parsed.nodes.length, countries: parsed.countries,
    shards: parsed.shards.length, updates: Object.keys(updates), dryRun };
  if (dryRun) return summary;
  if (!token || !/^[a-f0-9]{32}$/i.test(account || '')) throw new Error('Cloudflare token and account ID are required.');
  const url = `https://api.cloudflare.com/client/v4/accounts/${account}/workers/scripts/${WORKER_NAME}/settings`;
  const before = await api(fetchImpl, url, token);
  const bindings = buildBindings(before.bindings, updates, removals);
  // Cloudflare's script-and-version settings PATCH is multipart/form-data
  // with one "settings" object part, not a JSON request body. The settings
  // object carries the complete bindings array.
  const form = new FormData();
  form.append('settings',
    new Blob([JSON.stringify({ bindings })], { type: 'application/json' }),
    'settings.json');
  await api(fetchImpl, url, token, { method: 'PATCH', body: form });
  const after = await api(fetchImpl, url, token);
  if (!Array.isArray(after.bindings)) throw new Error('Post-write settings did not contain a bindings array.');
  for (const [name, text] of Object.entries(updates)) {
    const got = after.bindings.find(b => b.name === name);
    if (got?.type !== 'plain_text' || got.text !== text) throw new Error(`Post-write verification failed for ${name}.`);
  }
  const stale = removals.filter(name => after.bindings.some(b => b.name === name));
  if (stale.length) throw new Error(`Post-write verification found stale shard(s) still present: ${stale.join(', ')}.`);
  const changed = new Set([...Object.keys(updates), ...removals]);
  const oldOther = identity(before.bindings.filter(b => !changed.has(b.name)));
  const newOther = identity(after.bindings.filter(b => !changed.has(b.name)));
  if (JSON.stringify(oldOther) !== JSON.stringify(newOther)) throw new Error('Post-write verification found an unchanged binding changed.');
  return summary;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    const updateProxy = process.env.UPDATE_PROXYIP !== 'false';
    const [nodesText, proxyText] = await Promise.all([
      readFile(new URL('../nodes/cloudflare.txt', import.meta.url), 'utf8'),
      updateProxy ? readFile(new URL('../nodes/proxyip.txt', import.meta.url), 'utf8') : '',
    ]);
    const s = await updateNodes({ nodesText, proxyText, updateProxy,
      dryRun: process.env.DRY_RUN === 'true', account: process.env.CLOUDFLARE_ACCOUNT_ID,
      token: process.env.CLOUDFLARE_API_TOKEN });
    console.log(`${s.dryRun ? 'Dry run OK' : 'Updated and verified'}: ${s.nodes} nodes, ${s.countries} countries, ${s.shards} NODES shard(s); variables: ${s.updates.join(', ')}.`);
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
