import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';

const UUID = '11111111-1111-4111-8111-111111111111';
const original = await readFile(new URL('../worker.js', import.meta.url), 'utf8');
// Test-only wrapper exercises actual workerd + D1 SQL; not included in deployed source.
const defaultExport = 'worker_default as default,';
assert.equal(original.split(defaultExport).length - 1, 1, 'the test wrapper expects one default export alias');
const script = original.replace(defaultExport, '') + `
const app = worker_default;
export default { async fetch(request, env, ctx) {
  if (new URL(request.url).pathname === '/__test/charge') {
    try { await charge(env.D1, { ...readConfig(env), total: 100 }, 10); return new Response('ok'); }
    catch { return new Response('quota', {status:403}); }
  }
  return app.fetch(request, env, ctx);
}};`;

test('real workerd serves direct nodes, disables subscriptions and D1 prevents concurrent overrun', { timeout: 60000 }, async () => {
  const mf = new Miniflare(convertV4MiniflareOptions({ cf: false, modules: true, script, compatibilityDate: '2026-09-30',
    bindings: { UUID, TOTAL_TRAFFIC: '1', EXPIRE_DATE: '2099-12-31', COUNTRY: 'JP', NODE_HEALTH_SECRET: 'test-health-secret' },
    d1Databases: ['D1'] }));
  try {
    const db = await mf.getD1Database('D1');
    const home = await mf.dispatchFetch('https://worker.example/', { redirect: 'manual' });
    assert.equal(home.status, 302, 'the normal root page redirects to the purchase page');
    assert.equal(home.headers.get('Location'), '/buy');
    assert.equal(home.headers.get('Cache-Control'), 'no-store');
    assert.equal((await mf.dispatchFetch('https://worker.example/buy')).status, 200);
    const missingTable = await mf.dispatchFetch('https://worker.example/' + UUID);
    assert.equal(missingTable.status, 503);
    assert.match(await missingTable.text(), /schema\.sql/);
    const qr = await mf.dispatchFetch('https://worker.example/' + UUID + '/qr/n1');
    assert.equal(qr.status, 410, 'subscription QR is disabled without D1');
    assert.equal(await qr.text(), 'Subscription links disabled');
    assert.equal((await mf.dispatchFetch('https://worker.example/' + UUID + '/qr/usage')).status, 404);
    await db.prepare('CREATE TABLE traffic (uuid TEXT PRIMARY KEY, used_bytes INTEGER DEFAULT 0, updated_at INTEGER)').run();
    for (const path of ['', '/usage']) {
      const res = await mf.dispatchFetch('https://worker.example/' + UUID + path);
      assert.equal(res.status, 200, path);
      if (!path) {
        const html = await res.text();
        assert.match(html, /vless:\/\//, 'status page carries direct nodes');
        assert.match(html, /健康（家里）：未检查/, 'a missing node_health table degrades in real workerd too');
      }
    }
    for (const path of ['/ty', '/pty', '/cl', '/pcl', '/sb', '/psb', '/n1', '/qr/ty']) {
      const res = await mf.dispatchFetch('https://worker.example/' + UUID + path);
      assert.equal(res.status, 410, path);
    }
    const results = await Promise.all(Array.from({length:20},()=>mf.dispatchFetch('https://worker.example/__test/charge')));
    assert.equal(results.filter(r=>r.status===200).length,10);
    const row = await db.prepare('SELECT used_bytes FROM traffic WHERE uuid=?').bind(UUID).first();
    assert.equal(row.used_bytes,100);
    const usage = await (await mf.dispatchFetch('https://worker.example/'+UUID+'/usage')).json();
    assert.equal(usage.used,100);
    const head = await mf.dispatchFetch('https://worker.example/' + UUID + '/usage', { method: 'HEAD' });
    assert.equal(head.status, 200);
    assert.equal(await head.text(), '');
    assert.equal((await mf.dispatchFetch('https://worker.example/' + UUID, { method: 'POST' })).status, 405);
    // Node health in the real runtime: apply schema.sql, report one node
    // through the secret-protected endpoint, and see it on the status page.
    // D1 exec takes one statement per line.
    await db.exec((await readFile(new URL('../schema.sql', import.meta.url), 'utf8'))
      .replace(/--.*$/gm, '').split(';').map(q => q.replace(/\s+/g, ' ').trim()).filter(Boolean).join(';\n'));
    const nodeId = createHash('sha256')
      .update('cf-worker-quota:node-health:v2\ntest-health-secret\nhome\nwww.visa.com:80#JP').digest('hex');
    const report = { source: 'home', nodes: [{ node_id: nodeId, status: 'ok', tls_ms: null, total_ms: 90,
      colo: 'NRT', error: '', checked_ms: Date.now() }] };
    const post = secret => mf.dispatchFetch('https://worker.example/health/report', { method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + secret },
      body: JSON.stringify(report) });
    assert.equal((await post('wrong-secret')).status, 401);
    assert.equal((await post('test-health-secret')).status, 200);
    assert.equal((await post('test-health-secret')).status, 429, 'one accepted report a minute');
    const health = await db.prepare('SELECT country, status, colo, checks, successes FROM node_health').first();
    assert.deepEqual({ ...health }, { country: 'JP', status: 'ok', colo: 'NRT', checks: 1, successes: 1 });
    assert.match(await (await mf.dispatchFetch('https://worker.example/' + UUID)).text(),
      /健康（家里）：正常/, 'the status page shows the reported health');
    const wsResponse = await mf.dispatchFetch('https://worker.example/', {headers:{Upgrade:'websocket'}});
    assert.equal(wsResponse.status,101);
    const ws = wsResponse.webSocket;
    ws.accept();
    const closed = new Promise(resolve=>ws.addEventListener('close',resolve,{once:true}));
    // Invalid VLESS UUID must be parsed (not rejected as a Blob/text frame) and closed.
    ws.send(new Uint8Array(24));
    const event = await closed;
    assert.equal(event.code, 1008);
  } finally { await mf.dispose(); }
});
