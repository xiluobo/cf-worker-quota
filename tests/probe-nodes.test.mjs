import test from 'node:test';
import assert from 'node:assert/strict';
import { buildReport, errorCode, nodeIdFor, parseArgs, parseNodeEntries,
  probeNodes, sendReport } from '../scripts/probe-nodes.mjs';

// Fully offline: the probe and fetch are injected, so no real node, secret,
// or Worker is ever contacted.
const SECRET = 'test-health-secret';
const NODES = 'entry-sg.example:443#SG\nentry-jp.example:80#JP\n[2001:db8::1]:8443#US\n';

test('probe-nodes parses the deployed node list shape', () => {
  assert.deepEqual(parseNodeEntries(NODES), [
    { host: 'entry-sg.example', port: 443, country: 'SG', tls: true },
    { host: 'entry-jp.example', port: 80, country: 'JP', tls: false },
    { host: '2001:db8::1', port: 8443, country: 'US', tls: true },
  ]);
  assert.throws(() => parseNodeEntries('not a node\n'));
  assert.throws(() => parseArgs(['--domain', 'https://x/y']), /hostname/);
  assert.throws(() => parseArgs(['--nope']), /Unknown/);
  assert.equal(parseArgs(['--concurrency', '999']).concurrency, 50);
});

test('probe-nodes report carries hashed ids only, never hosts or the secret', async () => {
  const nodes = parseNodeEntries(NODES);
  let live = 0, peak = 0;
  const results = await probeNodes(nodes, { concurrency: 2, now: () => 1700000000000,
    probeImpl: async node => {
      peak = Math.max(peak, ++live);
      await new Promise(r => setTimeout(r, 5));
      live--;
      if (node.country === 'SG') return { ok: true, tlsMs: 40, latencyMs: 90, colo: 'SIN' };
      if (node.country === 'JP') return { ok: false, error: 'timeout', tlsMs: null, latencyMs: 4000 };
      throw Object.assign(new Error('connect ECONNRESET 2001:db8::1'), { code: 'ECONNRESET' });
    } });
  assert.ok(peak <= 2, 'concurrency is bounded');
  const report = buildReport(nodes, results, SECRET, 'github');
  assert.equal(report.source, 'github');
  assert.notEqual(nodeIdFor(SECRET, nodes[0], 'home'), nodeIdFor(SECRET, nodes[0], 'github'), 'ids are salted with the source');
  assert.throws(() => buildReport(nodes, results, SECRET, 'moon'), /source/);
  assert.throws(() => parseArgs(['--source', 'moon']), /source/);
  assert.equal(parseArgs(['--source', 'home']).source, 'home');
  assert.deepEqual(report.nodes.map(n => [n.status, n.tls_ms, n.total_ms, n.colo, n.error, n.checked_ms]), [
    ['ok', 40, 90, 'SIN', '', 1700000000000],
    ['fail', null, 4000, '', 'timeout', 1700000000000],
    ['fail', null, null, '', 'ECONNRESET', 1700000000000],
  ]);
  assert.ok(report.nodes.every(n => /^[0-9a-f]{64}$/.test(n.node_id)));
  const wire = JSON.stringify(report);
  for (const leaked of ['entry-sg.example', 'entry-jp.example', '2001:db8::1', SECRET, 'vless://'])
    assert.ok(!wire.includes(leaked), leaked);
  assert.notEqual(nodeIdFor(SECRET, nodes[0]), nodeIdFor('other-secret', nodes[0]),
    'ids are salted with the secret');
  assert.equal(errorCode('GET https://entry.example/ failed'), 'probe-failed');
  assert.equal(errorCode('http-403'), 'http-403');
});

test('probe-nodes sends one authenticated report and surfaces refusals', async () => {
  const seen = [];
  const ok = await sendReport({ url: 'https://worker.example/', secret: SECRET,
    report: { nodes: [] },
    fetchImpl: async (url, options) => { seen.push([String(url), options]);
      return Response.json({ ok: true, updated: 3 }); } });
  assert.equal(ok.updated, 3);
  assert.equal(seen[0][0], 'https://worker.example/health/report');
  assert.equal(seen[0][1].method, 'POST');
  assert.equal(seen[0][1].headers.Authorization, 'Bearer ' + SECRET);
  assert.ok(!seen[0][0].includes(SECRET), 'the secret is never in the URL');
  await assert.rejects(() => sendReport({ url: 'http://worker.example', secret: SECRET,
    report: {}, fetchImpl: async () => Response.json({}) }), /https/);
  await assert.rejects(() => sendReport({ url: 'https://worker.example', secret: SECRET,
    report: {}, fetchImpl: async () => new Response('Too many requests', { status: 429 }) }), /429/);
});
