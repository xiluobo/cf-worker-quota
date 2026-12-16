import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { buildBindings, MAX_NODES_SHARDS, NODES_SHARD_MAX_BYTES, parseNodes,
  parseProxyIps, shardNodes, updateNodes, WORKER_NAME } from '../scripts/update-nodes.mjs';

const utf8Bytes = value => new TextEncoder().encode(value).length;
const manyNodes = count => Array.from({ length: count },
  (_, i) => `104.16.${Math.floor(i / 256)}.${i % 256}:443#US`).join('\n');

const live = () => ([
  { type: 'd1', name: 'D1', id: 'db-id' },
  { type: 'secret_text', name: 'UUID' },
  { type: 'secret_text', name: 'OTHER_SECRET' },
  { type: 'plain_text', name: 'ADMIN', text: 'keep-me' },
  { type: 'plain_text', name: 'NODES', text: 'old' },
  { type: 'plain_text', name: 'proxyip', text: '192.0.2.1:443' },
]);

// Decode and strictly check Cloudflare's multipart settings request:
// FormData with exactly one application/json "settings" part whose JSON
// object contains only the complete bindings array. Fetch owns the outer
// multipart Content-Type/boundary, so the script must not set that header.
async function decodeSettingsPatch(options) {
  assert.ok(options.body instanceof FormData, 'PATCH body must be FormData');
  assert.ok(!Object.keys(options.headers || {}).some(name => name.toLowerCase() === 'content-type'),
    'script must not set Content-Type for FormData');
  assert.deepEqual([...options.body.keys()], ['settings']);
  const part = options.body.get('settings');
  assert.ok(part instanceof Blob, 'settings part must be a Blob');
  assert.equal(part.type, 'application/json');
  assert.equal(part.name, 'settings.json');
  const settings = JSON.parse(await part.text());
  assert.deepEqual(Object.keys(settings), ['bindings']);
  assert.ok(Array.isArray(settings.bindings));
  return settings.bindings;
}

// In-memory Cloudflare settings endpoint. `afterPatch` may corrupt the
// stored state to prove read-back verification catches it.
function settingsApi(initial, afterPatch = bindings => bindings) {
  const state = { calls: [], current: structuredClone(initial), sent: null };
  state.fetchImpl = async (url, options = {}) => {
    state.calls.push(options.method || 'GET');
    if (options.method === 'PATCH') {
      state.sent = await decodeSettingsPatch(options);
      state.current = afterPatch(state.sent.map(b =>
        b.type === 'inherit' ? { type: 'secret_text', name: b.name } : structuredClone(b)));
    }
    return { ok: true, status: 200,
      json: async () => ({ success: true, result: { bindings: structuredClone(state.current) } }) };
  };
  return state;
}

test('node updates target the renamed production Worker', () => {
  assert.equal(WORKER_NAME, 'cf-worker-quota');
});

test('repository library is valid', async () => {
  const nodes = parseNodes(await readFile(new URL('../nodes/cloudflare.txt', import.meta.url), 'utf8'));
  assert.ok(nodes.nodes.length >= 1);
  assert.ok(nodes.countries >= 1);
  assert.ok(nodes.shards.length >= 1 && nodes.shards.length <= MAX_NODES_SHARDS);
  assert.ok(nodes.shards.every(shard => utf8Bytes(shard) <= NODES_SHARD_MAX_BYTES));
  assert.equal(nodes.shards.join(','), nodes.value);
  assert.ok(parseProxyIps(await readFile(new URL('../nodes/proxyip.txt', import.meta.url), 'utf8')).proxyip);
});

test('parser deduplicates and rejects malformed or conflicting rows', () => {
  assert.deepEqual(parseNodes('# x\n104.16.0.1:443#us\n104.16.0.1:443#US\n').nodes, ['104.16.0.1:443#US']);
  assert.throws(() => parseNodes('104.16.0.1#US'), /host:port#CC|host:port/);
  assert.throws(() => parseNodes('999.1.1.1:443#US'), /host:port/);
  assert.throws(() => parseNodes('104.16.0.1:443#US\n104.16.0.1:443#SG'), /conflicting/);
  assert.throws(() => parseNodes(''), /no nodes/);
});

test('sharding uses UTF-8 bytes, counts commas, and never splits an entry', () => {
  assert.equal(NODES_SHARD_MAX_BYTES, 4500);
  // 2,250 two-byte characters exactly fill a shard; the next entry moves on.
  assert.deepEqual(shardNodes(['é'.repeat(2250), 'x']), ['é'.repeat(2250), 'x']);
  assert.equal(shardNodes(['a'.repeat(4498), 'b']).length, 1); // + comma + b = 4,500
  assert.deepEqual(shardNodes(['a'.repeat(4499), 'b']), ['a'.repeat(4499), 'b']);
  assert.throws(() => shardNodes(['a'.repeat(4501)]), /one node entry/i);
  const parsed = parseNodes(manyNodes(300));
  assert.equal(parsed.shards.length, 2);
  assert.ok(parsed.shards.every(shard => utf8Bytes(shard) <= NODES_SHARD_MAX_BYTES));
  assert.deepEqual(parsed.shards.flatMap(shard => shard.split(',')), parsed.nodes);
});

test('more than 32 shards fails before any network call', async () => {
  let calls = 0;
  await assert.rejects(updateNodes({ nodesText: manyNodes(9000), updateProxy: false,
    account: 'a'.repeat(32), token: 't', fetchImpl: async () => { calls++; } }),
    /at most 32.*NODES_32/);
  assert.equal(calls, 0);
});

test('bindings inherit secrets and preserve D1 and unrelated vars', () => {
  const out = buildBindings(live(), { NODES: 'new', proxyip_backup: '192.0.2.2:443' });
  assert.deepEqual(out.find(b => b.name === 'UUID'), { type: 'inherit', name: 'UUID' });
  assert.deepEqual(out.find(b => b.name === 'OTHER_SECRET'), { type: 'inherit', name: 'OTHER_SECRET' });
  assert.deepEqual(out.find(b => b.name === 'D1'), { type: 'd1', name: 'D1', id: 'db-id' });
  assert.equal(out.find(b => b.name === 'ADMIN').text, 'keep-me');
  assert.equal(out.find(b => b.name === 'proxyip').text, '192.0.2.1:443');
  assert.equal(out.find(b => b.name === 'NODES').text, 'new');
  assert.throws(() => buildBindings(live().filter(b => b.name !== 'D1'), { NODES: 'x' }), /D1/);
  assert.throws(() => buildBindings(live().map(b => b.name === 'NODES' ? { type: 'secret_text', name: 'NODES' } : b), { NODES: 'x' }), /not plain_text/);
});

test('invalid local files make no network call', async () => {
  let calls = 0;
  await assert.rejects(updateNodes({ nodesText: 'bad', updateProxy: false,
    account: 'a'.repeat(32), token: 't', fetchImpl: async () => { calls++; } }), /host:port/);
  assert.equal(calls, 0);
});

test('one PATCH, then read-back verification', async () => {
  const calls = [];
  let current = live();
  const fetchImpl = async (url, options = {}) => {
    calls.push(options.method || 'GET');
    if (options.method === 'PATCH') {
      const sent = await decodeSettingsPatch(options);
      assert.deepEqual(sent.find(b => b.name === 'UUID'), { type: 'inherit', name: 'UUID' });
      current = sent.map(b => b.type === 'inherit' ? { type: 'secret_text', name: b.name } : b);
    }
    return { ok: true, status: 200, json: async () => ({ success: true, result: { bindings: structuredClone(current) } }) };
  };
  const s = await updateNodes({ nodesText: '104.16.0.1:443#US\n104.16.0.2:443#SG\n',
    proxyText: 'proxyip=192.0.2.9:443\n', account: 'a'.repeat(32), token: 't', fetchImpl });
  assert.deepEqual(calls, ['GET', 'PATCH', 'GET']);
  assert.deepEqual([s.nodes, s.countries], [2, 2]);
  assert.equal(current.find(b => b.name === 'ADMIN').text, 'keep-me');
});

test('one PATCH writes all shards and deletes stale NODES_2..NODES_32', async () => {
  const initial = [...live(),
    { type: 'plain_text', name: 'NODES_2', text: 'old-2' },
    { type: 'plain_text', name: 'NODES_3', text: 'stale-3' },
    { type: 'plain_text', name: 'NODES_32', text: 'stale-32' },
    { type: 'plain_text', name: 'NODES_33', text: 'outside-supported-range' }];
  const api = settingsApi(initial);
  const nodesText = manyNodes(300);
  const expected = parseNodes(nodesText);
  const s = await updateNodes({ nodesText, updateProxy: false,
    account: 'a'.repeat(32), token: 't', fetchImpl: api.fetchImpl });
  assert.deepEqual(api.calls, ['GET', 'PATCH', 'GET']);
  assert.equal(s.shards, 2);
  assert.deepEqual(s.updates, ['NODES', 'NODES_2']);
  assert.equal(api.sent.find(b => b.name === 'NODES').text, expected.shards[0]);
  assert.equal(api.sent.find(b => b.name === 'NODES_2').text, expected.shards[1]);
  assert.ok(!api.sent.some(b => ['NODES_3', 'NODES_32'].includes(b.name)));
  assert.deepEqual(api.sent.find(b => b.name === 'UUID'), { type: 'inherit', name: 'UUID' });
  assert.deepEqual(api.sent.find(b => b.name === 'OTHER_SECRET'), { type: 'inherit', name: 'OTHER_SECRET' });
  assert.deepEqual(api.sent.find(b => b.name === 'D1'), { type: 'd1', name: 'D1', id: 'db-id' });
  assert.equal(api.sent.find(b => b.name === 'ADMIN').text, 'keep-me');
  assert.equal(api.sent.find(b => b.name === 'proxyip').text, '192.0.2.1:443');
  assert.equal(api.sent.find(b => b.name === 'NODES_33').text, 'outside-supported-range');
});

test('shrinking to one shard removes the old second shard', async () => {
  const api = settingsApi([...live(), { type: 'plain_text', name: 'NODES_2', text: 'stale' }]);
  const s = await updateNodes({ nodesText: '104.16.0.1:443#US\n', updateProxy: false,
    account: 'a'.repeat(32), token: 't', fetchImpl: api.fetchImpl });
  assert.equal(s.shards, 1);
  assert.ok(!api.current.some(b => b.name === 'NODES_2'));
});

test('read-back catches a wrong shard and a surviving stale shard', async () => {
  const wrong = settingsApi(live(), bindings =>
    bindings.map(b => b.name === 'NODES_2' ? { ...b, text: 'tampered' } : b));
  await assert.rejects(updateNodes({ nodesText: manyNodes(300), updateProxy: false,
    account: 'a'.repeat(32), token: 't', fetchImpl: wrong.fetchImpl }),
    /verification failed for NODES_2/);

  const stale = settingsApi([...live(), { type: 'plain_text', name: 'NODES_3', text: 'stale' }],
    bindings => [...bindings, { type: 'plain_text', name: 'NODES_3', text: 'stale' }]);
  await assert.rejects(updateNodes({ nodesText: manyNodes(300), updateProxy: false,
    account: 'a'.repeat(32), token: 't', fetchImpl: stale.fetchImpl }),
    /stale shard\(s\) still present: NODES_3/);
});

test('workflow is manual, reuses existing credentials, and does not speed-test', async () => {
  const yml = await readFile(new URL('../.github/workflows/manual-deploy.yml', import.meta.url), 'utf8');
  assert.match(yml, /workflow_dispatch:/);
  assert.doesNotMatch(yml, /schedule:|push:/);
  assert.ok(yml.includes('secrets.CLOUDFLARE_API_TOKEN'));
  assert.ok(yml.includes('vars.CLOUDFLARE_ACCOUNT_ID'));
  assert.doesNotMatch(yml, /cfst|CloudflareSpeedTest|curl .*443/i);
});
