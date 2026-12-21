import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as sleep } from 'node:timers/promises';
import { nodeIdFor } from '../scripts/probe-nodes.mjs';

const source = await readFile(new URL('../worker.js', import.meta.url), 'utf8');
const socketImport = /\(\{connect:([$\w]+)\}=await import\([^;]*\)\);/;
assert.match(source, socketImport, 'the test adapter must find the obfuscated sockets import');
const moduleSource = source.replace(
  socketImport,
  '($1=globalThis.__connect);'
);
const mod = await import('data:text/javascript;base64,' + Buffer.from(moduleSource).toString('base64'));
const worker = mod.default;
const UUID = '11111111-1111-4111-8111-111111111111';
const UUID2 = '22222222-2222-4222-8222-222222222222';

class D1 {
  constructor() {
    this.sqlite = new DatabaseSync(':memory:');
    this.sqlite.exec('CREATE TABLE traffic(uuid TEXT PRIMARY KEY,used_bytes INTEGER DEFAULT 0,updated_at INTEGER)');
    this.sqlite.exec(`CREATE TABLE users(uuid TEXT PRIMARY KEY,total_bytes INTEGER NOT NULL,used_bytes INTEGER NOT NULL DEFAULT 0,expires_ms INTEGER NOT NULL,country TEXT NOT NULL DEFAULT '',status TEXT NOT NULL DEFAULT 'active',created_ms INTEGER NOT NULL,note TEXT NOT NULL DEFAULT '')`);
    this.sqlite.exec(`CREATE TABLE orders(id TEXT PRIMARY KEY,plan_label TEXT NOT NULL,traffic_gb REAL NOT NULL,days INTEGER NOT NULL,price_cny REAL NOT NULL,amount_cny REAL NOT NULL,country TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',buyer_txn TEXT NOT NULL DEFAULT '',created_ms INTEGER NOT NULL,activated_ms INTEGER,uuid TEXT)`);
    this.sqlite.exec('CREATE TABLE rate_limits(key TEXT PRIMARY KEY,count INTEGER NOT NULL DEFAULT 0,window_start INTEGER NOT NULL)');
    this.sqlite.exec('CREATE TABLE connections(uuid TEXT NOT NULL,conn_id TEXT NOT NULL,last_seen INTEGER NOT NULL,PRIMARY KEY (uuid, conn_id))');
    this.sqlite.exec(`CREATE TABLE user_meta(uuid TEXT PRIMARY KEY,first_ip TEXT NOT NULL DEFAULT '',first_country TEXT NOT NULL DEFAULT '',last_ip TEXT NOT NULL DEFAULT '',last_country TEXT NOT NULL DEFAULT '',rotated_ms INTEGER NOT NULL DEFAULT 0)`);
    this.sqlite.exec('CREATE TABLE usage_marks(uuid TEXT NOT NULL,ts INTEGER NOT NULL,used_bytes INTEGER NOT NULL,PRIMARY KEY (uuid, ts))');
    this.sqlite.exec('CREATE TABLE audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT,ts INTEGER NOT NULL,kind TEXT NOT NULL,uuid TEXT NOT NULL DEFAULT \'\',detail TEXT NOT NULL DEFAULT \'\',ip TEXT NOT NULL DEFAULT \'\')');
    this.calls = 0;
  }
  withSession() { return this; }
  prepare(sql) {
    const stmt = this.sqlite.prepare(sql);
    return { bind: (...args) => ({
      first: async () => { this.calls++; return stmt.get(...args) || null; },
      all: async () => { this.calls++; return { results: stmt.all(...args) }; }
    }) };
  }
  used(uuid = UUID) { return this.sqlite.prepare('SELECT used_bytes FROM traffic WHERE uuid=?').get(uuid)?.used_bytes || 0; }
  userUsed(uuid) { return this.sqlite.prepare('SELECT used_bytes FROM users WHERE uuid=?').get(uuid)?.used_bytes || 0; }
  userCount() { return this.sqlite.prepare('SELECT COUNT(*) AS n FROM users').get().n; }
}
function env(extra = {}) {
  return {
    UUID, TOTAL_TRAFFIC: '1', EXPIRE_DATE: '2099-12-31', D1: new D1(),
    ASSETS: { fetch: async request => {
      const pathname = new URL(request.url).pathname;
      try {
        const bytes = await readFile(new URL('../static' + pathname, import.meta.url));
        return new Response(bytes, { headers: { 'Content-Type': 'image/jpeg' } });
      } catch { return new Response('Not found', { status: 404 }); }
    } },
    ...extra
  };
}
function context() { return { promises: [], waitUntil(p) { this.promises.push(p); } }; }
// A buyer row in the users table. totalGb / days are relative to now.
function addUser(e, uuid, { totalGb = 1, days = 30, country = '', status = 'active' } = {}) {
  e.D1.sqlite.prepare('INSERT INTO users(uuid,total_bytes,used_bytes,expires_ms,country,status,created_ms,note) VALUES(?,?,?,?,?,?,?,?)')
    .run(uuid, totalGb * 1024 ** 3, 0, Date.now() + days * 86400000, country, status, Date.now(), 'test');
  return uuid;
}
const USER1 = '33333333-3333-4333-8333-333333333333';
const USER2 = '44444444-4444-4444-8444-444444444444';
function packet(uuid = UUID, payload = [], command = 1, address = [1, 1, 2, 3, 4], port = 443) {
  const id = Buffer.from(uuid.replaceAll('-', ''), 'hex');
  return Uint8Array.from([0, ...id, 0, command, port >> 8, port & 255, ...address, ...payload]);
}
async function request(e, suffix = '', options = {}) {
  return worker.fetch(new Request('https://worker.example/' + (e.UUID || UUID) + suffix, options), e, context());
}
async function publicRequest(e, path, options = {}) {
  return worker.fetch(new Request('https://worker.example' + path, options), e, context());
}
function directLinks(html) {
  return [...html.matchAll(/value="(vless:\/\/[^"]+)"/g)].map(m => m[1].replaceAll('&amp;', '&'));
}
function formPost(fields) {
  return { method: 'POST', body: new URLSearchParams(fields) };
}

test('direct nodes carry remaining/total traffic and expiry; subscription routes are gone', async () => {
  assert.equal(mod.parseSingleNode('n1'), 0);
  assert.equal(mod.parseSingleNode('n13'), 12);
  assert.equal(mod.parseSingleNode('n0'), -1);
  assert.equal(mod.parseSingleNode('n14'), -1);
  assert.equal(mod.parseSingleNode('ty'), -1);
  assert.equal(mod.parseSingleNode(''), -1);
  const usage = { used: 0, total: 100 * 1024 ** 3, remaining: 100 * 1024 ** 3, expires: Date.parse('2026-12-31T23:59:59.999Z') };
  assert.equal(mod.displayName({ name: '美国🇺🇸-1' }), '美国🇺🇸-1');
  assert.equal(mod.displayName({ name: '美国🇺🇸-1' }, usage), '美国🇺🇸-1 | 剩100.00G/共100.00G | 2026-12-31');
  const e = env();
  const html = await (await request(e)).text();
  const links = directLinks(html);
  assert.equal(links.length, 13, 'owner page lists direct configured nodes only');
  assert.equal(decodeURIComponent(new URL(links[0]).hash.slice(1)), '美国🇺🇸-1 | 剩1.00G/共1.00G | 2099-12-31');
  assert.equal(decodeURIComponent(new URL(links[12]).hash.slice(1)), '美国🇺🇸-13 | 剩1.00G/共1.00G | 2099-12-31');
  assert.ok(html.includes('直接节点'));
  assert.ok(!/\/(?:ty|pty|cl|pcl|sb|psb|n\d+|qr\/)\b/.test(html), 'page contains no subscription or subscription-QR links');
  for (const suffix of ['/n0', '/n1', '/n13', '/n14']) assert.equal((await request(e, suffix)).status, 410, suffix);
});

test('NODES parses a configurable node list with per-country names', async () => {
  const fb = '美国🇺🇸';
  assert.deepEqual(mod.parseNodeList('', fb), []);
  assert.deepEqual(mod.parseNodeList('  ', fb), []);
  const nodes = mod.parseNodeList('www.visa.com.sg:80#SG, www.visa.com.tw:443#台湾, 104.16.0.1:443#US\nwww.visa.com.br:8443#BR; www.visa.com:80', fb);
  assert.equal(nodes.length, 5);
  assert.deepEqual(nodes[0], { host: 'www.visa.com.sg', port: 80, tls: false, name: '新加坡🇸🇬-1', country: 'SG' });
  assert.deepEqual(nodes[1], { host: 'www.visa.com.tw', port: 443, tls: true, name: '台湾🇹🇼-1', country: 'TW' });
  assert.deepEqual(nodes[2], { host: '104.16.0.1', port: 443, tls: true, name: '美国🇺🇸-1', country: 'US' });
  assert.deepEqual(nodes[3], { host: 'www.visa.com.br', port: 8443, tls: true, name: '巴西🇧🇷-1', country: 'BR' });
  assert.deepEqual(nodes[4], { host: 'www.visa.com', port: 80, tls: false, name: '美国🇺🇸-2', country: 'US' });
  assert.deepEqual(mod.parseNodeList('[2001:db8::1]:443#JP', fb)[0], { host: '2001:db8::1', port: 443, tls: true, name: '日本🇯🇵-1', country: 'JP' });
  assert.equal(mod.parseNodeList('example.com#🇰🇷', fb)[0].name, '韩国🇰🇷-1');
  assert.equal(mod.parseNodeList('example.com#MT', fb)[0].name, '马耳他🇲🇹-1');
  assert.equal(mod.parseNodeList('example.com', fb)[0].port, 443);
  for (const bad of ['example.com:0#US', 'example.com:99999#US', 'example.com:abc#US', ':443#US', 'bad host:443#US']) assert.throws(() => mod.parseNodeList(bad, fb));
  assert.equal(mod.parseSingleNode('n3', 3), 2);
  assert.equal(mod.parseSingleNode('n4', 3), -1);
  const e = env({ NODES: 'www.visa.com.sg:80#SG,www.visa.com.tw:443#TW' });
  const cfg = mod.readConfig(e);
  assert.equal(cfg.nodes.length, 2);
  assert.equal(cfg.nodes[0].name, '新加坡🇸🇬-1');
  assert.equal(cfg.nodes[1].name, '台湾🇹🇼-1');
  assert.equal(mod.readConfig(env()).nodes.length, 13, 'NODES unset keeps the 13 defaults');
  const links = directLinks(await (await request(e)).text());
  assert.equal(links.length, 2);
  assert.equal(decodeURIComponent(new URL(links[1]).hash.slice(1)), '台湾🇹🇼-1 | 剩1.00G/共1.00G | 2099-12-31');
  assert.equal((await request(e, '/n2')).status, 410);
  assert.equal((await request(e, '/n3')).status, 410);
});

test('configuration is isolated, validates UUID/date/quota and accepts zero', () => {
  const one = mod.readConfig(env({ COUNTRY: 'JP', ip1: 'first.example' }));
  const two = mod.readConfig(env({ UUID: UUID2, COUNTRY: 'US' }));
  assert.equal(one.country, '日本🇯🇵'); assert.equal(two.country, '美国🇺🇸');
  assert.notEqual(two.nodes[0].host, 'first.example');
  assert.equal(mod.readConfig(env({ TOTAL_TRAFFIC: '0' })).total, 0);
  for (const invalid of ['', 'no', UUID + ',' + UUID2]) assert.throws(() => mod.readConfig(env({ UUID: invalid })));
  for (const date of ['2026-02-30', 'bad', '2026-12-31T23:00:00']) assert.throws(() => mod.expiryMs(date));
  assert.equal(mod.expiryMs('2026-12-31'), Date.parse('2026-12-31T23:59:59.999Z'));
  assert.equal(mod.expiryMs(), Date.parse('2027-12-31T23:59:59.999Z'), 'default expiry is 2027-12-31');
  assert.equal(mod.expiryMs('2026-12-31T23:00:00+08:00'), Date.parse('2026-12-31T15:00:00Z'));
  for (const value of [-1, 'NaN', Infinity]) assert.throws(() => mod.readConfig(env({ TOTAL_TRAFFIC: value })));
});

test('endpoints validate ports and IPv6; Unicode encoding round-trips', () => {
  assert.deepEqual(mod.parseEndpoint('[2001:db8::1]:8443'), { hostname: '2001:db8::1', port: 8443 });
  assert.equal(mod.parseEndpoint('proxy.example').port, 443);
  for (const s of ['https://example.com', 'host:0', 'host:99999', 'a b', '[bad::ip]']) assert.throws(() => mod.parseEndpoint(s));
  assert.equal(Buffer.from(mod.utf8Base64('美国🇺🇸-1'), 'base64').toString('utf8'), '美国🇺🇸-1');
});

test('all subscription formats return 410; direct page honours TLS_ONLY', async () => {
  const e = env();
  for (const kind of ['ty', 'pty', 'cl', 'pcl', 'sb', 'psb', 'n1', 'qr/ty', 'qr/cl', 'qr/sb', 'qr/pty', 'qr/pcl', 'qr/psb', 'qr/n1']) {
    const res = await request(e, '/' + kind);
    assert.equal(res.status, 410, kind);
    assert.equal(await res.text(), 'Subscription links disabled', kind);
    assert.equal(res.headers.get('Cache-Control'), 'no-store', kind);
  }
  assert.equal(directLinks(await (await request(e)).text()).length, 13);
  assert.equal(directLinks(await (await request(env({ TLS_ONLY: 'true' }))).text()).length, 6, 'TLS_ONLY filters direct nodes');
  assert.equal((await request(e, '/usage')).status, 200, 'usage remains available');
});

test('HTML escapes labels and exposes no external scripts; unknown routes do not access D1', async () => {
  const e = env({ COUNTRY: '<img src=x onerror=alert(1)>', ANNOUNCEMENT: '维护通知 <script>alert(1)</script>' });
  const res = await request(e);
  const html = await res.text();
  assert.equal(res.status, 200);
  assert.ok(html.includes('&lt;img')); assert.ok(!html.includes('<img src=x'));
  assert.ok(html.includes('维护通知 &lt;script&gt;alert(1)&lt;/script&gt;'));
  assert.ok(!html.includes('维护通知 <script>alert(1)</script>'));
  assert.match(res.headers.get('Content-Security-Policy'), /frame-ancestors 'none'/);
  const calls = e.D1.calls;
  const home = await worker.fetch(new Request('https://worker.example/'), e, context());
  assert.equal(home.status, 302);
  assert.equal(home.headers.get('Location'), '/buy');
  assert.equal(e.D1.calls, calls);
  assert.equal((await request(e, '', { method: 'POST' })).status, 405);
  const defaultPage = await (await request(env())).text();
  assert.ok(defaultPage.includes('公告</strong><p>暂无公告</p>'));
});

test('missing/broken D1 fails closed; expired usage remains inspectable', async () => {
  assert.equal((await request(env({ D1: null }))).status, 503);
  const outage = await request(env({ D1: {
    prepare() { return { bind() { return { async first() { throw new Error('DB outage'); } }; } }; },
    withSession() { throw new Error('DB outage'); }
  } }));
  assert.equal(outage.status, 503);
  assert.match(await outage.text(), /D1/);
  const res = await request(env({ EXPIRE_DATE: '2000-01-01' }), '/usage');
  assert.equal(res.status, 200); assert.equal((await res.json()).expired, true);
});

test('subscription QR route is disabled without D1 or account disclosure', async () => {
  const res = await request(env({ D1: null }), '/qr/ty');
  assert.equal(res.status, 410);
  assert.equal(await res.text(), 'Subscription links disabled');
  assert.equal((await request(env({ D1: null }), '/qr/n99')).status, 410);
  assert.equal((await request(env({ D1: null }), '/qr/usage')).status, 404);
  const unknown = await worker.fetch(new Request('https://worker.example/' + UUID2 + '/qr/ty'), env({ D1: null }), context());
  assert.equal(unknown.status, 410, 'disabled route reveals nothing about UUID existence');
});

test('atomic SQL enforces concurrent quota and preserves old traffic', async () => {
  const e = env(), cfg = { ...mod.readConfig(e), total: 100 };
  e.D1.sqlite.prepare('INSERT INTO traffic VALUES(?,?,?)').run(UUID, 10, 0);
  const outcomes = await Promise.allSettled(Array.from({ length: 20 }, () => mod.charge(e.D1, cfg, 10)));
  assert.equal(outcomes.filter(o => o.status === 'fulfilled').length, 9);
  assert.equal(e.D1.used(), 100);
  await assert.rejects(() => mod.charge(e.D1, cfg, 1), /Quota/);
  await assert.rejects(() => mod.charge(e.D1, { ...cfg, expires: 0 }, 1), /expired/);
  const empty = new D1();
  await assert.rejects(() => mod.charge(empty, { ...cfg, total: 0 }, 1)); assert.equal(empty.used(), 0);
});

test('batched billing flushes at the byte threshold and on the timer', async () => {
  const e = env();
  const cfg = mod.readConfig(e);
  const ledger = new mod.UsageLedger(e.D1, cfg, 0, { flushBytes: 64, flushMs: 0 });
  await ledger.authorize(40);
  assert.equal(e.D1.used(), 0, 'below the flush threshold nothing is written yet');
  assert.equal(e.D1.calls, 0);
  await ledger.authorize(40);
  assert.equal(e.D1.used(), 80, 'reaching the threshold flushes the buffer');
  await ledger.authorize(10);
  assert.equal(e.D1.used(), 80, 'small amounts stay buffered');
  await ledger.flush();
  assert.equal(e.D1.used(), 90);
  ledger.clearTimer();

  const timed = new mod.UsageLedger(e.D1, cfg, 90, { flushBytes: 1024 * 1024, flushMs: 50 });
  await timed.authorize(10);
  assert.equal(e.D1.used(), 90, 'timer has not fired yet');
  await sleep(150);
  assert.equal(e.D1.used(), 100, 'the timer flushes the buffer');
  timed.clearTimer();
});

test('batched billing refuses the chunk that would exceed the cap and never double-charges a failed flush', async () => {
  const e = env();
  const cfg = { ...mod.readConfig(e), total: 100 };
  const ledger = new mod.UsageLedger(e.D1, cfg, 0, { flushBytes: 1024 * 1024, flushMs: 0 });
  for (let i = 0; i < 10; i++) await ledger.authorize(10);
  assert.equal(e.D1.used(), 0, 'nothing flushed yet');
  await assert.rejects(() => ledger.authorize(10), /Quota/);
  assert.equal(e.D1.used(), 100, 'the flush that hit the cap still recorded the buffered bytes');
  assert.equal(ledger.pending, 0);
  await ledger.flush();
  assert.equal(e.D1.used(), 100, 'flushing again does not re-charge');
  ledger.clearTimer();

  const failingCfg = { ...mod.readConfig(e), total: 1000 };
  const failing = new mod.UsageLedger(e.D1, failingCfg, 100, { flushBytes: 1024 * 1024, flushMs: 0 });
  await failing.authorize(60);
  const callsBefore = e.D1.calls;
  e.D1.sqlite.close();
  await assert.rejects(() => failing.flush(), /not open/);
  assert.equal(failing.pending, 0, 'failed bytes are dropped, not queued for a retry');
  assert.equal(e.D1.calls, callsBefore, 'the failed flush never reached first()');
  await failing.flush();
  assert.equal(e.D1.calls, callsBefore, 'no retry, no second charge attempt');
  failing.clearTimer();
});

test('VLESS parser handles fragmentation, IPv4, domains and IPv6; rejects wrong UUID/UDP', () => {
  const full = packet(UUID, [1, 2, 3]);
  for (let n = 0; n < full.length - 3; n++) assert.equal(mod.parseVless(full.subarray(0, n), UUID), null);
  const parsed = mod.parseVless(full, UUID);
  assert.equal(parsed.host, '1.2.3.4'); assert.deepEqual([...parsed.payload], [1,2,3]);
  const name = Buffer.from('example.com');
  assert.equal(mod.parseVless(packet(UUID, [], 1, [2, name.length, ...name]), UUID).host, 'example.com');
  assert.equal(mod.parseVless(packet(UUID, [], 1, [3, ...Array(16).fill(0)]), UUID).host, '0:0:0:0:0:0:0:0');
  assert.throws(() => mod.parseVless(packet(UUID2), UUID), /Invalid user/);
  assert.throws(() => mod.parseVless(packet(UUID, [], 2), UUID), /Only DNS/);
  assert.equal(mod.parseVless(packet(UUID, [], 2, [1,8,8,8,8], 53), UUID).dns, true);
  assert.throws(() => mod.decodeEarlyData('%%%'));
  assert.deepEqual([...mod.decodeEarlyData(Buffer.from(full).toString('base64url'))], [...full]);
});

class FakeSocket extends EventTarget {
  readyState = 1; sent = []; code = null;
  accept() {}
  send(data) { this.sent.push(new Uint8Array(data)); }
  close(code = 1000) { if (this.readyState === 3) return; this.readyState = 3; this.code = code; this.dispatchEvent(new Event('close')); }
  receive(bytes) { this.dispatchEvent(new MessageEvent('message', { data: bytes })); }
}
let serverWS;
globalThis.WebSocketPair = class { constructor() { this[0] = new FakeSocket(); serverWS = this[1] = new FakeSocket(); } };
const RealResponse = globalThis.Response;
globalThis.Response = class extends RealResponse {
  constructor(body, options = {}) {
    super(body, options.status === 101 ? { ...options, status: 200 } : options);
    if (options.status === 101) { Object.defineProperty(this, 'status', { value: 101 }); this.webSocket = options.webSocket; }
  }
};
function echoConnect() {
  let controller;
  let resolveClosed;
  let closed = false;
  const readable = new ReadableStream({ start(c) { controller = c; } });
  return { readable, opened: Promise.resolve({}), closed: new Promise(r => { resolveClosed = r; }),
    writable: new WritableStream({ write(bytes) { controller.enqueue(bytes.slice()); } }),
    async close() { if (!closed) { closed = true; controller.close(); resolveClosed(); } }
  };
}
async function tunnel(e, header) {
  const ctx = context();
  const res = await worker.fetch(new Request('https://worker.example/?ed=2560', { headers: { Upgrade: 'websocket', ...(header ? { 'sec-websocket-protocol': header } : {}) } }), e, ctx);
  return { res, ctx, ws: serverWS };
}
async function until(fn, tries = 200) { for (let i = 0; i < tries; i++) { if (fn()) return; await sleep(5); } throw new Error('Test condition timed out'); }

test('TCP includes first upload and download, fragmented header and clean shutdown', async () => {
  globalThis.__connect = echoConnect;
  const e = env(); const { res, ws, ctx } = await tunnel(e);
  assert.equal(res.status, 101);
  const first = packet(UUID, [10,20,30]);
  ws.receive(first.slice(0,10)); ws.receive(first.slice(10));
  await until(() => ws.sent.length === 1);
  assert.deepEqual([...ws.sent[0]], [0,0,10,20,30]);
  ws.receive(new Uint8Array([40,50])); await until(() => ws.sent.length === 2);
  assert.deepEqual([...ws.sent[1]], [40,50]);
  // Usage is buffered per connection and flushed on close, so D1 only shows
  // it after the tunnel shuts down.
  ws.close(); await Promise.allSettled(ctx.promises);
  assert.equal(e.D1.used(), 10);
});

test('quota blocks payload BEFORE socket write and rejects new connections', async () => {
  globalThis.__connect = echoConnect;
  const e = env({ TOTAL_TRAFFIC: String(2 / 1024 ** 3) });
  const { ws, ctx } = await tunnel(e);
  ws.receive(packet(UUID, [1,2,3])); await until(() => ws.readyState === 3);
  assert.equal(ws.code, 1008); assert.equal(e.D1.used(), 0); assert.equal(ws.sent.length, 0);
  await Promise.allSettled(ctx.promises);
  e.D1.sqlite.prepare('INSERT INTO traffic VALUES(?,?,?)').run(UUID, 2, 0);
  // The upgrade carries no UUID, so it is accepted; the block happens when the
  // first packet reveals the exhausted owner's UUID. A buyer with quota is
  // unaffected by the owner's exhaustion.
  const blocked = await tunnel(e);
  assert.equal(blocked.res.status, 101, 'upgrade has no UUID yet, so it is accepted');
  blocked.ws.receive(packet(UUID, [1,2,3])); await until(() => blocked.ws.readyState === 3);
  assert.equal(blocked.ws.code, 1008); assert.equal(e.D1.used(), 2, 'nothing new was charged');
  await Promise.allSettled(blocked.ctx.promises);
  addUser(e, USER1, { totalGb: 1 });
  const buyer = await tunnel(e);
  buyer.ws.receive(packet(USER1, [1,2,3])); await until(() => buyer.ws.sent.length === 1);
  assert.deepEqual([...buyer.ws.sent[0]], [0,0,1,2,3]);
  buyer.ws.close(); await Promise.allSettled(buyer.ctx.promises);
  assert.equal(e.D1.userUsed(USER1), 6, 'buyer upload + echo are billed to the buyer row only');
  assert.equal(e.D1.used(), 2, 'owner usage untouched');
  const expired = await tunnel(env({ EXPIRE_DATE: '2000-01-01' }));
  expired.ws.receive(packet(UUID, [1])); await until(() => expired.ws.readyState === 3);
  assert.equal(expired.ws.code, 1008);
});

test('existing connections expire and wrong users never connect upstream', async () => {
  let connections = 0;
  globalThis.__connect = (...args) => { connections++; return echoConnect(...args); };
  const { ws, ctx } = await tunnel(env());
  ws.receive(packet(UUID2, [1])); await until(() => ws.readyState === 3);
  assert.equal(connections, 0); await Promise.allSettled(ctx.promises);
  const active = await tunnel(env({ EXPIRE_DATE: new Date(Date.now() + 500).toISOString() }));
  active.ws.receive(packet(UUID, [1])); await until(() => active.ws.sent.length === 1);
  await until(() => active.ws.readyState === 3); assert.equal(active.ws.code, 1008);
  await Promise.allSettled(active.ctx.promises);
});

test('DNS handles fragmented framing and counts query plus response', async () => {
  const realFetch = globalThis.fetch;
  const answer = Uint8Array.from({ length: 12 }, (_, i) => i);
  let requests = 0;
  globalThis.fetch = async (_url, options) => { requests++; assert.equal(options.body.length, 12); return new Response(answer, { headers: { 'Content-Type': 'application/dns-message' } }); };
  try {
    const e = env(); const { ws, ctx } = await tunnel(e);
    ws.receive(packet(UUID, [0], 2, [1,8,8,8,8], 53));
    ws.receive(Uint8Array.from([12, ...answer.slice(0,4)]));
    ws.receive(answer.slice(4));
    await until(() => ws.sent.length === 1);
    assert.equal(requests, 1);
    assert.deepEqual([...ws.sent[0]], [0,0,0,12,...answer]);
    // Query (12) + response (12) are buffered and flushed on close.
    ws.close(); await Promise.allSettled(ctx.promises);
    assert.equal(e.D1.used(), 24);
  } finally { globalThis.fetch = realFetch; }
});

test('early data works and connect failure falls back once without replay', async () => {
  const attempted = [];
  globalThis.__connect = endpoint => {
    attempted.push(endpoint);
    if (attempted.length === 1) return { opened: Promise.reject(new Error('blocked')), closed: Promise.resolve(), close: async () => {} };
    return echoConnect();
  };
  const e = env({ proxyip: 'backup.example:8443' });
  const { ws, ctx } = await tunnel(e, Buffer.from(packet(UUID,[4,5])).toString('base64url'));
  await until(() => ws.sent.length === 1);
  assert.equal(attempted.length, 2); assert.equal(attempted[1].hostname, 'backup.example');
  ws.close(); await Promise.allSettled(ctx.promises);
  assert.equal(e.D1.used(), 4);
});

test('proxyip_backup is tried after proxyip fails; all-fail closes the tunnel', async () => {
  const attempted = [];
  globalThis.__connect = endpoint => {
    attempted.push(endpoint);
    if (attempted.length < 3) return { opened: Promise.reject(new Error('blocked')), closed: Promise.resolve(), close: async () => {} };
    return echoConnect();
  };
  const e = env({ proxyip: 'primary.example:443', proxyip_backup: 'backup.example:8443' });
  const cfg = mod.readConfig(e);
  assert.equal(cfg.proxies.length, 2);
  assert.equal(cfg.proxies[0].hostname, 'primary.example');
  assert.equal(cfg.proxies[1].hostname, 'backup.example');
  assert.equal(cfg.proxies[1].port, 8443);
  const { ws, ctx } = await tunnel(e, Buffer.from(packet(UUID,[4,5])).toString('base64url'));
  await until(() => ws.sent.length === 1);
  assert.equal(attempted.length, 3);
  assert.equal(attempted[1].hostname, 'primary.example');
  assert.equal(attempted[2].hostname, 'backup.example');
  ws.close(); await Promise.allSettled(ctx.promises);
  assert.equal(e.D1.used(), 4);

  // Every candidate fails: direct, primary and backup all refuse.
  const failed = [];
  globalThis.__connect = endpoint => {
    failed.push(endpoint);
    return { opened: Promise.reject(new Error('blocked')), closed: Promise.resolve(), close: async () => {} };
  };
  const e2 = env({ proxyip: 'primary.example:443', proxyip_backup: 'backup.example:8443' });
  const t2 = await tunnel(e2, Buffer.from(packet(UUID,[4,5])).toString('base64url'));
  await until(() => t2.ws.readyState === 3, 200);
  assert.equal(t2.ws.code, 1011);
  assert.equal(failed.length, 3);
  assert.equal(failed[1].hostname, 'primary.example');
  assert.equal(failed[2].hostname, 'backup.example');
  await Promise.allSettled(t2.ctx.promises);
});

test('proxyip_backup parses, defaults and invalid values', () => {
  const cfg = mod.readConfig(env({ proxyip: 'a.example', proxyip_backup: '[2001:db8::1]:8443' }));
  assert.deepEqual(cfg.proxies, [{ hostname: 'a.example', port: 443 }, { hostname: '2001:db8::1', port: 8443 }]);
  assert.deepEqual(mod.readConfig(env({ proxyip_backup: 'b.example:8443' })).proxies, [{ hostname: 'b.example', port: 8443 }]);
  assert.deepEqual(mod.readConfig(env()).proxies, []);
  assert.throws(() => mod.readConfig(env({ proxyip_backup: 'bad host' })), /proxyip/);
  assert.throws(() => mod.readConfig(env({ proxyip_backup: 'c.example:99999' })), /port/);
});

test('accounting failures, text frames and excessive buffers close the tunnel', async () => {
  globalThis.__connect = echoConnect;
  const e = env(); const first = await tunnel(e);
  e.D1.sqlite.close(); first.ws.receive(packet(UUID,[1]));
  // With batched billing the D1 failure only surfaces at the next flush
  // (the 1 s timer), not on the first chunk, so allow time for the timer.
  await until(() => first.ws.readyState === 3, 600); assert.equal(first.ws.code, 1011);
  await Promise.allSettled(first.ctx.promises);
  const text = await tunnel(env()); text.ws.receive('hello'); assert.equal(text.ws.code, 1003);
  const big = await tunnel(env()); big.ws.receive(new Uint8Array(2*1024**2+1)); assert.equal(big.ws.code, 1009);
});

test('binary frames delivered as Blob (compat >= 2026-03-17) are accepted in order; binaryType forced to arraybuffer', async () => {
  globalThis.__connect = echoConnect;
  const e = env(); const { res, ws, ctx } = await tunnel(e);
  assert.equal(res.status, 101);
  assert.equal(ws.binaryType, 'arraybuffer');
  const first = packet(UUID, [7,8,9]);
  ws.receive(new Blob([first.slice(0, 5)])); ws.receive(new Blob([first.slice(5)]));
  await until(() => ws.sent.length === 1);
  assert.deepEqual([...ws.sent[0]], [0,0,7,8,9]);
  ws.receive(new Blob([new Uint8Array([1,2])])); ws.receive(new Uint8Array([3]).buffer);
  await until(() => ws.sent.length >= 2 && ws.sent.flatMap(b => [...b]).length === 8);
  assert.deepEqual(ws.sent.slice(1).flatMap(b => [...b]), [1,2,3]);
  ws.close(); await Promise.allSettled(ctx.promises);
  // Upload 3+2+1 plus echo 3+2+1, flushed on close.
  assert.equal(e.D1.used(), 12);
});

test('HEAD does not open a tunnel or return a body; logs redact UUIDs', async () => {
  const head = await worker.fetch(new Request('https://worker.example/' + UUID + '/usage', { method: 'HEAD' }), env(), context());
  assert.equal(head.status, 200);
  assert.equal(await head.text(), '');
  assert.match(head.headers.get('Content-Type'), /application\/json/);
  const upgraded = await worker.fetch(new Request('https://worker.example/', { method: 'HEAD', headers: { Upgrade: 'websocket' } }), env(), context());
  assert.notEqual(upgraded.status, 101);
  const errors = [];
  const original = console.error;
  console.error = (...args) => { errors.push(args.join(' ')); };
  try {
    const boom = await worker.fetch(new Request('https://worker.example/' + UUID + '/usage'), { UUID, D1: { prepare() { throw new Error('boom ' + UUID); } } }, context());
    assert.equal(boom.status, 503);
    assert.equal(await boom.text(), 'Service temporarily unavailable');
  } finally { console.error = original; }
  assert.ok(errors.some(line => line.includes('request_failed') && line.includes('<uuid>') && !line.includes(UUID)));
});

test('PLANS parses defaults and custom JSON; PAY_QR_URL must be http(s)', () => {
  assert.deepEqual(mod.parsePlans(''), mod.DEFAULT_PLANS);
  assert.deepEqual(mod.parsePlans(''), [
    { label: '日卡', traffic_gb: 10, days: 1, price_cny: 3 },
    { label: '周卡', traffic_gb: 50, days: 7, price_cny: 6 },
    { label: '轻量', traffic_gb: 100, days: 30, price_cny: 9 },
    { label: '标准', traffic_gb: 200, days: 30, price_cny: 16 },
    { label: '大流量', traffic_gb: 500, days: 30, price_cny: 29 },
    { label: '季卡', traffic_gb: 300, days: 90, price_cny: 26 },
    { label: '年卡', traffic_gb: 1000, days: 365, price_cny: 89 }
  ]);
  assert.deepEqual(mod.parsePlans('[{"label":"测试","traffic_gb":50,"days":7,"price_cny":5}]'),
    [{ label: '测试', traffic_gb: 50, days: 7, price_cny: 5 }]);
  for (const bad of ['not json', '[]', '[{"label":"x"}]', '[{"label":"x","traffic_gb":0,"days":30,"price_cny":1}]',
    '[{"label":"x","traffic_gb":10,"days":0,"price_cny":1}]', '[{"label":"x","traffic_gb":10,"days":30,"price_cny":-1}]'])
    assert.throws(() => mod.parsePlans(bad), 'PLANS: ' + bad);
  assert.equal(mod.readConfig(env()).plans, mod.DEFAULT_PLANS);
  assert.equal(mod.readConfig(env({ PAY_QR_URL: 'https://example.com/pay.png' })).payQrUrl, 'https://example.com/pay.png');
  assert.equal(mod.readConfig(env()).payQrUrl, '');
  for (const bad of ['javascript:alert(1)', 'ftp://example.com/q.png', 'example.com/q.png'])
    assert.throws(() => mod.readConfig(env({ PAY_QR_URL: bad })), 'PAY_QR_URL: ' + bad);
});

test('multi-user auth: buyer served, unknown 404, disabled/expired blocked, owner unchanged', async () => {
  const e = env();
  addUser(e, USER1, { totalGb: 2, days: 30 });
  addUser(e, USER2, { totalGb: 1, status: 'disabled' });
  addUser(e, UUID2, { totalGb: 1, days: -1 });
  const usage = await (await request(e, '/usage', {})).json();
  assert.equal(usage.total, 1024 ** 3, 'owner quota unchanged');
  const buyerUsage = await (await worker.fetch(new Request('https://worker.example/' + USER1 + '/usage'), e, context())).json();
  assert.equal(buyerUsage.total, 2 * 1024 ** 3);
  assert.equal(buyerUsage.used, 0);
  const pageRes = await worker.fetch(new Request('https://worker.example/' + USER1), e, context());
  assert.equal(pageRes.status, 200);
  const links = directLinks(await pageRes.text()).join('\n');
  assert.ok(links.includes(USER1), 'direct nodes carry the buyer UUID');
  assert.ok(!links.includes(UUID), 'buyer nodes never carry the owner UUID');
  assert.equal((await worker.fetch(new Request('https://worker.example/' + USER1 + '/ty'), e, context())).status, 410);
  assert.equal((await worker.fetch(new Request('https://worker.example/' + '55555555-5555-4555-8555-555555555555' + '/usage'), e, context())).status, 404);
  assert.equal((await worker.fetch(new Request('https://worker.example/' + USER2 + '/ty'), e, context())).status, 410);
  assert.equal((await worker.fetch(new Request('https://worker.example/' + USER2 + '/usage'), e, context())).status, 200, 'disabled usage stays inspectable');
  assert.match(await (await worker.fetch(new Request('https://worker.example/' + USER2), e, context())).text(), /已停用/);
  assert.equal((await worker.fetch(new Request('https://worker.example/' + UUID2 + '/ty'), e, context())).status, 410);
  assert.match(await (await worker.fetch(new Request('https://worker.example/' + UUID2), e, context())).text(), /已到期/);
});

test('per-user quota isolation: charging one buyer never touches others or the owner', async () => {
  const e = env();
  addUser(e, USER1, { totalGb: 1 });
  addUser(e, USER2, { totalGb: 1 });
  const cfg1 = { ...mod.readConfig(e), uuid: USER1, total: 1024 ** 3, expires: Date.now() + 86400000, table: 'users' };
  const cfg2 = { ...mod.readConfig(e), uuid: USER2, total: 1024 ** 3, expires: Date.now() + 86400000, table: 'users' };
  await mod.charge(e.D1, cfg1, 100);
  assert.equal(e.D1.userUsed(USER1), 100);
  assert.equal(e.D1.userUsed(USER2), 0);
  assert.equal(e.D1.used(), 0, 'owner traffic untouched');
  await mod.charge(e.D1, cfg1, 1024 ** 3 - 100);
  assert.equal(e.D1.userUsed(USER1), 1024 ** 3);
  await assert.rejects(() => mod.charge(e.D1, cfg1, 1), /Quota/);
  await mod.charge(e.D1, cfg2, 1);
  assert.equal(e.D1.userUsed(USER2), 1, 'the other buyer is unaffected by the first hitting the cap');
  const buyerUsage = await (await worker.fetch(new Request('https://worker.example/' + USER1 + '/usage'), e, context())).json();
  assert.equal(buyerUsage.used, 1024 ** 3);
  assert.equal(buyerUsage.exhausted, true);
});

test('country filtering: buyer sees only their country direct nodes', async () => {
  const e = env({ NODES: 'www.visa.com.sg:80#SG,www.visa.com.tw:443#TW,www.visa.com.sg:443#SG' });
  addUser(e, USER1, { country: 'SG', totalGb: 2 });
  const res = await worker.fetch(new Request('https://worker.example/' + USER1), e, context());
  assert.equal(res.status, 200);
  const page = await res.text();
  const links = directLinks(page);
  assert.equal(links.length, 2, 'only the two SG nodes');
  for (const link of links) {
    const name = decodeURIComponent(new URL(link).hash.slice(1));
    assert.ok(name.startsWith('新加坡🇸🇬-'), 'SG node: ' + name);
    assert.match(name, /剩2\.00G\/共2\.00G/, 'node name carries the buyer shared quota');
  }
  assert.ok(!page.includes('台湾🇹🇼'), 'status page lists only the buyer nodes');
  assert.ok(!/\/(?:ty|pty|cl|pcl|sb|psb|n\d+|qr\/)\b/.test(page));
  for (const suffix of ['/ty', '/pty', '/cl', '/n1', '/n3', '/qr/n1'])
    assert.equal((await worker.fetch(new Request('https://worker.example/' + USER1 + suffix), e, context())).status, 410, suffix);
  assert.equal(directLinks(await (await request(e)).text()).length, 3, 'owner still sees all configured direct nodes');
});

test('/buy shows built-in Alipay and WeChat codes; PAY_QR_URL adds a backup image', async () => {
  const e = env({ NODES: 'www.visa.com.sg:80#SG,www.visa.com.tw:443#TW' });
  const html = await (await publicRequest(e, '/buy')).text();
  assert.equal((await publicRequest(e, '/buy')).status, 200);
  for (const image of ['alipay.jpg', 'wechat.jpg']) {
    const qr = await publicRequest(e, '/payment-qr/' + image);
    assert.equal(qr.status, 200);
    assert.equal(qr.headers.get('content-type'), 'image/jpeg');
    const bytes = Buffer.from(await qr.arrayBuffer());
    assert.ok(bytes.length > 1000);
    assert.equal(bytes[0], 0xff); assert.equal(bytes[1], 0xd8, image + ' remains a JPEG');
    assert.equal(Number(qr.headers.get('content-length')), bytes.length);
  }
  for (const text of ['日卡', '周卡', '轻量', '标准', '大流量', '季卡', '年卡', '10G', '50G', '100G', '200G', '500G', '300G', '1000G', '¥3', '¥6', '¥9', '¥16', '¥29', '¥26', '¥89', '新加坡🇸🇬', '台湾🇹🇼']) assert.ok(html.includes(text), 'buy page shows: ' + text);
  const step2 = await (await publicRequest(e, '/buy?plan=2&country=SG')).text();
  assert.ok(step2.includes('支付宝') && step2.includes('微信支付'), 'step 2 shows both payment methods');
  assert.ok(step2.includes('/payment-qr/alipay.jpg') && step2.includes('/payment-qr/wechat.jpg'), 'step 2 shows both built-in QR images');
  assert.ok(step2.includes('我已付款') && step2.includes('¥9'), 'step 2 shows the amount and the paid button');
  const withQr = await (await publicRequest(env({ NODES: 'www.visa.com.sg:80#SG', PAY_QR_URL: 'https://example.com/pay.png' }), '/buy?plan=2&country=SG')).text();
  assert.ok(withQr.includes('https://example.com/pay.png'), 'step 2 shows the merchant QR image');
  assert.ok(withQr.includes('¥9'), 'step 2 shows the amount');
  assert.ok(withQr.includes('我已付款'));
  assert.equal((await publicRequest(e, '/buy?plan=99&country=SG')).status, 200, 'bad plan falls back to the picker');
});

test('order flow: create, pending page, admin approve provisions once, reject', async () => {
  const e = env({ NODES: 'www.visa.com.sg:80#SG,www.visa.com.tw:443#TW' });
  const created = await publicRequest(e, '/buy/order', formPost({ plan: '3', country: 'SG', buyer_txn: 'WX123456' }));
  assert.equal(created.status, 303);
  const location = created.headers.get('Location');
  assert.match(location, /^\/order\/ORD-[0-9A-F]{32}$/, 'new order ids carry 128 bits of entropy');
  const orderId = location.slice('/order/'.length);
  const pending = await (await publicRequest(e, '/order/' + orderId)).text();
  assert.ok(pending.includes('等待商家确认收款'));
  assert.ok(pending.includes('标准') && pending.includes('¥16') && pending.includes('新加坡🇸🇬') && pending.includes('WX123456'));
  assert.ok(!pending.includes('vless://') && !pending.includes('/qr/'), 'pending page leaks no subscription');
  assert.equal((await publicRequest(e, '/order/ORD-0000000000')).status, 404);
  const list = await (await request(e, '/admin/orders')).text();
  assert.ok(list.includes(orderId) && list.includes('WX123456') && list.includes('pending'));
  const approved = await request(e, '/admin/orders', formPost({ action: 'approve', id: orderId }));
  assert.equal(approved.status, 303);
  const row = e.D1.sqlite.prepare('SELECT * FROM orders WHERE id=?').get(orderId);
  assert.equal(row.status, 'active');
  assert.ok(row.uuid && row.activated_ms);
  assert.equal(e.D1.userCount(), 1);
  const user = e.D1.sqlite.prepare('SELECT * FROM users WHERE uuid=?').get(row.uuid);
  assert.equal(user.total_bytes, 200 * 1024 ** 3);
  assert.equal(user.country, 'SG');
  assert.equal(user.status, 'active');
  assert.ok(Math.abs(user.expires_ms - (row.activated_ms + 30 * 86400000)) < 1000, 'expiry is 30 days from approval');
  const active = await (await publicRequest(e, '/order/' + orderId)).text();
  assert.ok(active.includes('已开通') && active.includes('vless://' + row.uuid + '@'));
  assert.ok(!/\/(?:ty|pty|cl|pcl|sb|psb|n\d+|qr\/)\b/.test(active), 'order page has no subscription links');
  assert.equal(directLinks(active).length, 1, 'order page lists only the purchased country node');
  assert.ok(active.includes('剩200.00G/共200.00G'));
  assert.ok(!active.includes('台湾🇹🇼-1'));
  assert.ok(active.includes('新加坡🇸🇬-1'));
  const again = await request(e, '/admin/orders', formPost({ action: 'approve', id: orderId }));
  assert.equal(again.status, 303);
  assert.equal(e.D1.userCount(), 1, 'approving twice provisions only once');
  assert.equal(e.D1.sqlite.prepare('SELECT uuid FROM orders WHERE id=?').get(orderId).uuid, row.uuid, 'order UUID unchanged');
  const second = await publicRequest(e, '/buy/order', formPost({ plan: '0', country: 'TW', buyer_txn: '' }));
  const secondId = second.headers.get('Location').slice('/order/'.length);
  assert.equal((await request(e, '/admin/orders', formPost({ action: 'reject', id: secondId }))).status, 303);
  assert.equal(e.D1.sqlite.prepare('SELECT status FROM orders WHERE id=?').get(secondId).status, 'rejected');
  assert.ok((await (await publicRequest(e, '/order/' + secondId)).text()).includes('订单未通过'));
  assert.equal(e.D1.userCount(), 1, 'rejected order provisions nobody');
  assert.equal((await request(e, '/admin/orders', formPost({ action: 'approve', id: 'ORD-0000000000' }))).status, 404);
  assert.equal((await request(e, '/admin/orders', formPost({ action: 'bogus', id: orderId }))).status, 400);
});

test('admin users list is owner-only', async () => {
  const e = env();
  addUser(e, USER1, { totalGb: 2, country: 'SG' });
  const list = await (await request(e, '/admin/users')).text();
  assert.equal((await request(e, '/admin/users')).status, 200);
  assert.ok(list.includes(USER1.slice(0, 8)) && list.includes('新加坡🇸🇬') && list.includes('2.00G'));
  assert.ok(!list.includes(USER1), 'full buyer UUID is never shown in admin');
  assert.equal((await worker.fetch(new Request('https://worker.example/' + USER1 + '/admin/users'), e, context())).status, 404);
  assert.equal((await worker.fetch(new Request('https://worker.example/' + USER1 + '/admin/orders'), e, context())).status, 404);
});

test('day and year plans: orders carry the right traffic, days and price', async () => {
  const e = env({ NODES: 'www.visa.com.sg:80#SG' });
  // 日卡: plan 0 = 10G / 1 day / ¥3
  const day = await publicRequest(e, '/buy/order', formPost({ plan: '0', country: 'SG', buyer_txn: '' }));
  assert.equal(day.status, 303);
  const dayId = day.headers.get('Location').slice('/order/'.length);
  await request(e, '/admin/orders', formPost({ action: 'approve', id: dayId }));
  const dayRow = e.D1.sqlite.prepare('SELECT * FROM orders WHERE id=?').get(dayId);
  assert.equal(dayRow.plan_label, '日卡');
  assert.equal(dayRow.traffic_gb, 10);
  assert.equal(dayRow.days, 1);
  assert.equal(dayRow.price_cny, 3);
  const dayUser = e.D1.sqlite.prepare('SELECT * FROM users WHERE uuid=?').get(dayRow.uuid);
  assert.equal(dayUser.total_bytes, 10 * 1024 ** 3);
  assert.ok(Math.abs(dayUser.expires_ms - (dayRow.activated_ms + 1 * 86400000)) < 1000, 'day card expires 1 day after approval');
  // 年卡: plan 6 = 1000G / 365 days / ¥89
  const year = await publicRequest(e, '/buy/order', formPost({ plan: '6', country: 'SG', buyer_txn: '' }));
  const yearId = year.headers.get('Location').slice('/order/'.length);
  await request(e, '/admin/orders', formPost({ action: 'approve', id: yearId }));
  const yearRow = e.D1.sqlite.prepare('SELECT * FROM orders WHERE id=?').get(yearId);
  assert.equal(yearRow.plan_label, '年卡');
  assert.equal(yearRow.traffic_gb, 1000);
  assert.equal(yearRow.days, 365);
  assert.equal(yearRow.price_cny, 89);
  const yearUser = e.D1.sqlite.prepare('SELECT * FROM users WHERE uuid=?').get(yearRow.uuid);
  assert.equal(yearUser.total_bytes, 1000 * 1024 ** 3);
  assert.ok(Math.abs(yearUser.expires_ms - (yearRow.activated_ms + 365 * 86400000)) < 1000, 'year card expires 365 days after approval');
  // A custom PLANS JSON still replaces the defaults.
  const custom = env({ PLANS: '[{"label":"测试","traffic_gb":50,"days":7,"price_cny":5}]' });
  const customHtml = await (await publicRequest(custom, '/buy')).text();
  assert.ok(customHtml.includes('测试') && customHtml.includes('50G'));
  assert.ok(!customHtml.includes('日卡') && !customHtml.includes('年卡'), 'custom PLANS replaces the defaults');
});

test('security settings default gracefully and validate', () => {
  const cfg = mod.readConfig(env());
  assert.equal(cfg.maxConnections, 64, 'one WebSocket per TCP flow needs a default well above a device count');
  assert.equal(cfg.adminPassword, '');
  assert.equal(cfg.turnstileSiteKey, '');
  assert.equal(cfg.turnstileSecretKey, '');
  assert.equal(cfg.orderLimit, 5);
  assert.equal(cfg.orderWindowMs, 3600000);
  assert.equal(cfg.orderPageLimit, 60);
  assert.equal(cfg.orderPageWindowMs, 3600000);
  assert.equal(cfg.subFetchLimit, 48);
  assert.equal(cfg.subFetchWindowMs, 86400000);
  assert.equal(cfg.rotateIntervalDays, 30);
  assert.equal(cfg.spikeThreshold, 0.5);
  assert.equal(cfg.spikeWindowMs, 86400000);
  const custom = mod.readConfig(env({ MAX_CONNECTIONS: '5', ORDER_LIMIT: '10', SUB_FETCH_LIMIT: '100', ROTATE_INTERVAL_DAYS: '7', SPIKE_THRESHOLD: '50', ADMIN: 'pw', TURNSTILE_SITE_KEY: 'sk', TURNSTILE_SECRET_KEY: 'sec' }));
  assert.equal(custom.maxConnections, 5);
  assert.equal(custom.orderLimit, 10);
  assert.equal(custom.subFetchLimit, 100);
  assert.equal(custom.rotateIntervalDays, 7);
  assert.equal(custom.spikeThreshold, 0.5, '50 is read as 50%');
  assert.equal(custom.adminPassword, 'pw');
  assert.equal(custom.turnstileSiteKey, 'sk');
  assert.equal(custom.turnstileSecretKey, 'sec');
  for (const bad of [{ MAX_CONNECTIONS: '0' }, { MAX_CONNECTIONS: '513' }, { MAX_CONNECTIONS: 'abc' }, { ORDER_LIMIT: '0' }, { ORDER_PAGE_LIMIT: '0' }, { SPIKE_THRESHOLD: '0' }, { SPIKE_THRESHOLD: '200' }])
    assert.throws(() => mod.readConfig(env(bad)), JSON.stringify(bad));
});

test('concurrent-connection limit: buyer capped at MAX_CONNECTIONS, owner exempt', async () => {
  globalThis.__connect = echoConnect;
  const e = env({ MAX_CONNECTIONS: '2' });
  addUser(e, USER1, { totalGb: 1 });
  const t1 = await tunnel(e); t1.ws.receive(packet(USER1, [1])); await until(() => t1.ws.sent.length === 1);
  const t2 = await tunnel(e); t2.ws.receive(packet(USER1, [2])); await until(() => t2.ws.sent.length === 1);
  // Third buyer connection is refused (1008, too many connections).
  const t3 = await tunnel(e); t3.ws.receive(packet(USER1, [3])); await until(() => t3.ws.readyState === 3);
  assert.equal(t3.ws.code, 1008);
  await Promise.allSettled(t3.ctx.promises);
  // Closing one frees a slot.
  t1.ws.close(); await Promise.allSettled(t1.ctx.promises);
  const t4 = await tunnel(e); t4.ws.receive(packet(USER1, [4])); await until(() => t4.ws.sent.length === 1);
  // Owner is exempt: three owner connections at once are fine.
  const o1 = await tunnel(e); o1.ws.receive(packet(UUID, [1])); await until(() => o1.ws.sent.length === 1);
  const o2 = await tunnel(e); o2.ws.receive(packet(UUID, [2])); await until(() => o2.ws.sent.length === 1);
  const o3 = await tunnel(e); o3.ws.receive(packet(UUID, [3])); await until(() => o3.ws.sent.length === 1);
  for (const t of [t2, t4, o1, o2, o3]) { t.ws.close(); await Promise.allSettled(t.ctx.promises); }
});

test('admin rotates a buyer UUID: old void, new issued, audit logged', async () => {
  const e = env();
  addUser(e, USER1, { totalGb: 1 });
  assert.equal((await worker.fetch(new Request('https://worker.example/' + USER1 + '/usage'), e, context())).status, 200);
  const res = await request(e, '/admin/users', formPost({ action: 'rotate', prefix: USER1.slice(0, 12) }));
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.ok(html.includes('UUID 已轮换') && html.includes('新节点页') && !html.includes('/ty'));
  const m = html.match(/value="([0-9a-f-]{36})"/);
  assert.ok(m, 'new UUID shown');
  const next = m[1];
  assert.notEqual(next, USER1);
  assert.equal((await worker.fetch(new Request('https://worker.example/' + USER1 + '/usage'), e, context())).status, 404, 'old UUID void');
  assert.equal((await worker.fetch(new Request('https://worker.example/' + next + '/usage'), e, context())).status, 200, 'new UUID works');
  assert.equal(e.D1.userCount(), 1, 'still one user row');
  const log = e.D1.sqlite.prepare("SELECT * FROM audit_log WHERE kind='rotate'").all();
  assert.equal(log.length, 1);
  assert.ok(log[0].detail.includes('admin'));
});

test('/buy order rate limit: per-IP cap returns 429', async () => {
  const e = env({ NODES: 'www.visa.com.sg:80#SG', ORDER_LIMIT: '2', ORDER_WINDOW_MS: '3600000' });
  const mk = () => publicRequest(e, '/buy/order', { ...formPost({ plan: '0', country: 'SG' }), headers: { 'CF-Connecting-IP': '203.0.113.7' } });
  assert.equal((await mk()).status, 303);
  assert.equal((await mk()).status, 303);
  const third = await mk();
  assert.equal(third.status, 429);
  assert.match(await third.text(), /Too many requests/);
  // A different IP is unaffected.
  const other = await publicRequest(e, '/buy/order', { ...formPost({ plan: '0', country: 'SG' }), headers: { 'CF-Connecting-IP': '198.51.100.9' } });
  assert.equal(other.status, 303);
});

test('admin second password: UUID alone is not enough when ADMIN is set', async () => {
  const e = env({ ADMIN: 's3cret' });
  addUser(e, USER1, { totalGb: 1 });
  // Without a password, admin pages redirect to the login form.
  const users = await request(e, '/admin/users');
  assert.equal(users.status, 303);
  assert.equal(users.headers.get('Location'), '/' + UUID + '/admin/login');
  const login = await (await request(e, '/admin/login')).text();
  assert.ok(login.includes('管理员密码'));
  // Wrong password is rejected.
  const wrong = await request(e, '/admin/login', formPost({ password: 'nope' }));
  assert.equal(wrong.status, 403);
  // Right password sets the session cookie and redirects to the users list.
  const ok = await request(e, '/admin/login', formPost({ password: 's3cret' }));
  assert.equal(ok.status, 303);
  const cookie = ok.headers.get('Set-Cookie');
  assert.ok(cookie && cookie.includes('admin_session=') && cookie.includes('HttpOnly'));
  const session = cookie.match(/admin_session=([^;]+)/)[1];
  // The session cookie opens the admin pages.
  const authed = await request(e, '/admin/users', { headers: { Cookie: 'admin_session=' + session } });
  assert.equal(authed.status, 200);
  const adminHtml = await authed.text();
  assert.ok(adminHtml.includes(USER1.slice(0, 8)));
  assert.match(adminHtml, /class="admin"/);
  assert.match(adminHtml, /class="admin-nav"/);
  assert.match(adminHtml, /aria-current="page"/);
  assert.match(adminHtml, /class="metric-grid"/);
  assert.match(adminHtml, /用户总数/);
  assert.ok(!adminHtml.includes('尚未设置 ADMIN'), 'no warning once ADMIN is set');
  // A POST action with the password form field also works (no cookie).
  const disabled = await request(e, '/admin/users', formPost({ action: 'disable', prefix: USER1.slice(0, 12), password: 's3cret' }));
  assert.equal(disabled.status, 303);
  assert.equal(e.D1.sqlite.prepare('SELECT status FROM users WHERE uuid=?').get(USER1).status, 'disabled');
  // A POST action with neither cookie nor password is rejected.
  const denied = await request(e, '/admin/users', formPost({ action: 'enable', prefix: USER1.slice(0, 12) }));
  assert.equal(denied.status, 403);
});

test('disabled subscription routes do not affect status page or usage', async () => {
  const e = env({ SUB_FETCH_LIMIT: '3', SUB_FETCH_WINDOW_MS: '86400000' });
  for (let i = 0; i < 5; i++) assert.equal((await request(e, '/ty')).status, 410);
  assert.equal((await request(e)).status, 200);
  assert.equal((await request(e, '/usage')).status, 200);
});

test('Turnstile: skipped when unset, enforced when keys are set', async () => {
  const e = env({ NODES: 'www.visa.com.sg:80#SG' });
  // No keys: the /buy form has no widget and orders go through.
  const noKeys = await (await publicRequest(e, '/buy?plan=0&country=SG')).text();
  assert.ok(!noKeys.includes('cf-turnstile'), 'no widget without a site key');
  assert.equal((await publicRequest(e, '/buy/order', formPost({ plan: '0', country: 'SG' }))).status, 303);
  // Keys set: the widget appears.
  const withKeys = env({ NODES: 'www.visa.com.sg:80#SG', TURNSTILE_SITE_KEY: 'site-key', TURNSTILE_SECRET_KEY: 'secret-key' });
  const widget = await (await publicRequest(withKeys, '/buy?plan=0&country=SG')).text();
  assert.ok(widget.includes('cf-turnstile') && widget.includes('site-key'));
  assert.match(widget, /challenges\.cloudflare\.com/);
  // Without a token the order is rejected.
  const noToken = await publicRequest(withKeys, '/buy/order', formPost({ plan: '0', country: 'SG' }));
  assert.equal(noToken.status, 400);
  assert.match(await noToken.text(), /verification/i);
  // Mock the siteverify endpoint: success then failure.
  const realFetch = globalThis.fetch;
  try {
    globalThis.fetch = async (url) => {
      assert.ok(String(url).includes('challenges.cloudflare.com/turnstile'));
      return new Response(JSON.stringify({ success: true }), { headers: { 'Content-Type': 'application/json' } });
    };
    const ok = await publicRequest(withKeys, '/buy/order', formPost({ plan: '0', country: 'SG', 'cf-turnstile-response': 'tok123' }));
    assert.equal(ok.status, 303);
    globalThis.fetch = async () => new Response(JSON.stringify({ success: false }), { headers: { 'Content-Type': 'application/json' } });
    const bad = await publicRequest(withKeys, '/buy/order', formPost({ plan: '0', country: 'SG', 'cf-turnstile-response': 'tokbad' }));
    assert.equal(bad.status, 400);
  } finally { globalThis.fetch = realFetch; }
});

test('usage-spike flag: fast burn is flagged in admin, steady use is not', async () => {
  const e = env();
  addUser(e, USER1, { totalGb: 1, days: 30 });
  addUser(e, USER2, { totalGb: 1, days: 30 });
  // USER1 burns 60% quickly: a mark at 0, now at 60%.
  await mod.recordUsageMark(e.D1, USER1, 0);
  e.D1.sqlite.prepare('UPDATE users SET used_bytes=? WHERE uuid=?').run(0.6 * 1024 ** 3, USER1);
  // USER2 burns slowly: a mark at 40%, now at 45% (5% in the window).
  await mod.recordUsageMark(e.D1, USER2, 0.4 * 1024 ** 3);
  e.D1.sqlite.prepare('UPDATE users SET used_bytes=? WHERE uuid=?').run(0.45 * 1024 ** 3, USER2);
  const list = await (await request(e, '/admin/users')).text();
  assert.ok(list.includes('用量激增'), 'fast burner is flagged');
  const rows = list.split('<tr>').slice(1);
  const row1 = rows.find(r => r.includes(USER1.slice(0, 8)));
  const row2 = rows.find(r => r.includes(USER2.slice(0, 8)));
  assert.ok(row1 && row1.includes('用量激增'));
  assert.ok(row2 && !row2.includes('用量激增'), 'slow burner is not flagged');
});

test('IP/region binding: first country recorded, a country change is flagged', async () => {
  const e = env();
  addUser(e, USER1, { totalGb: 1 });
  // First sighting from CN.
  const first = await worker.fetch(new Request('https://worker.example/' + USER1, { headers: { 'CF-Connecting-IP': '1.2.3.4', 'CF-IPCountry': 'CN' } }), e, context());
  assert.equal(first.status, 200);
  let meta = e.D1.sqlite.prepare('SELECT * FROM user_meta WHERE uuid=?').get(USER1);
  assert.equal(meta.first_ip, '1.2.3.4');
  assert.equal(meta.first_country, 'CN');
  assert.equal(meta.last_country, 'CN');
  let list = await (await request(e, '/admin/users')).text();
  assert.ok(!list.includes('IP/地区变化'), 'same country is not flagged');
  // Same country, different IP: last moves, still not flagged.
  await worker.fetch(new Request('https://worker.example/' + USER1, { headers: { 'CF-Connecting-IP': '5.6.7.8', 'CF-IPCountry': 'CN' } }), e, context());
  meta = e.D1.sqlite.prepare('SELECT * FROM user_meta WHERE uuid=?').get(USER1);
  assert.equal(meta.first_ip, '1.2.3.4', 'first IP never moves');
  assert.equal(meta.last_ip, '5.6.7.8');
  list = await (await request(e, '/admin/users')).text();
  assert.ok(!list.includes('IP/地区变化'));
  // Country change: flagged.
  await worker.fetch(new Request('https://worker.example/' + USER1, { headers: { 'CF-Connecting-IP': '9.9.9.9', 'CF-IPCountry': 'US' } }), e, context());
  list = await (await request(e, '/admin/users')).text();
  assert.ok(list.includes('IP/地区变化'), 'country change is flagged');
  assert.ok(list.includes('CN→US'));
});

test('audit log: admin actions and security events are recorded and listed', async () => {
  const e = env({ NODES: 'www.visa.com.sg:80#SG' });
  // Approve + reject write audit rows.
  const created = await publicRequest(e, '/buy/order', formPost({ plan: '0', country: 'SG' }));
  const orderId = created.headers.get('Location').slice('/order/'.length);
  await request(e, '/admin/orders', formPost({ action: 'approve', id: orderId }));
  const second = await publicRequest(e, '/buy/order', formPost({ plan: '0', country: 'SG' }));
  const secondId = second.headers.get('Location').slice('/order/'.length);
  await request(e, '/admin/orders', formPost({ action: 'reject', id: secondId }));
  // A bad UUID guess is logged (once per IP per hour).
  assert.equal((await worker.fetch(new Request('https://worker.example/55555555-5555-4555-8555-555555555555/usage'), e, context())).status, 404);
  const kinds = e.D1.sqlite.prepare('SELECT kind FROM audit_log ORDER BY id').all().map(r => r.kind);
  assert.ok(kinds.includes('approve'), 'approve logged: ' + kinds);
  assert.ok(kinds.includes('reject'), 'reject logged');
  assert.ok(kinds.includes('bad_uuid'), 'bad UUID logged');
  const audit = await (await request(e, '/admin/audit')).text();
  assert.ok(audit.includes('approve') && audit.includes('reject') && audit.includes('bad_uuid'));
  assert.ok(!audit.includes('55555555-5555-4555-8555-555555555555'), 'full UUID never shown in the audit list');
});

test('buyer self-service rotation: works once, then limited; owner cannot', async () => {
  const e = env({ ROTATE_INTERVAL_DAYS: '30' });
  addUser(e, USER1, { totalGb: 1 });
  // The status page offers rotation to buyers.
  const page = await (await worker.fetch(new Request('https://worker.example/' + USER1), e, context())).text();
  assert.ok(page.includes('轮换我的 UUID'), 'buyer status page offers rotation');
  const ownerPage = await (await request(e)).text();
  assert.ok(!ownerPage.includes('轮换我的 UUID'), 'owner page has no rotation form');
  // Rotate once.
  const res = await worker.fetch(new Request('https://worker.example/' + USER1 + '/rotate', formPost({})), e, context());
  assert.equal(res.status, 200);
  const html = await res.text();
  const m = html.match(/value="([0-9a-f-]{36})"/);
  assert.ok(m, 'new UUID shown');
  const next = m[1];
  assert.notEqual(next, USER1);
  assert.equal((await worker.fetch(new Request('https://worker.example/' + USER1 + '/usage'), e, context())).status, 404, 'old UUID void');
  assert.equal((await worker.fetch(new Request('https://worker.example/' + next + '/usage'), e, context())).status, 200, 'new UUID works');
  assert.ok(html.includes('新节点页') && !html.includes('/ty') && !html.includes('/qr/'), 'rotation page has no dead subscription links');
  // A second rotation within 30 days is refused.
  const again = await worker.fetch(new Request('https://worker.example/' + next + '/rotate', formPost({})), e, context());
  assert.equal(again.status, 429);
  assert.match(await again.text(), /once per 30 days/);
  // The owner UUID cannot rotate here.
  const owner = await worker.fetch(new Request('https://worker.example/' + UUID + '/rotate', formPost({})), e, context());
  assert.equal(owner.status, 403);
  // The rotation is in the audit log.
  const log = e.D1.sqlite.prepare("SELECT * FROM audit_log WHERE kind='self_rotate'").all();
  assert.equal(log.length, 1);
});

test('admin disable/enable: a disabled buyer is blocked, re-enable restores them', async () => {
  const e = env();
  addUser(e, USER1, { totalGb: 1 });
  assert.equal((await worker.fetch(new Request('https://worker.example/' + USER1), e, context())).status, 200);
  const off = await request(e, '/admin/users', formPost({ action: 'disable', prefix: USER1.slice(0, 12) }));
  assert.equal(off.status, 303);
  assert.equal(e.D1.sqlite.prepare('SELECT status FROM users WHERE uuid=?').get(USER1).status, 'disabled');
  assert.match(await (await worker.fetch(new Request('https://worker.example/' + USER1), e, context())).text(), /已停用/);
  assert.equal((await worker.fetch(new Request('https://worker.example/' + USER1 + '/ty'), e, context())).status, 410);
  const on = await request(e, '/admin/users', formPost({ action: 'enable', prefix: USER1.slice(0, 12) }));
  assert.equal(on.status, 303);
  assert.equal(e.D1.sqlite.prepare('SELECT status FROM users WHERE uuid=?').get(USER1).status, 'active');
  assert.equal((await worker.fetch(new Request('https://worker.example/' + USER1), e, context())).status, 200);
  const kinds = e.D1.sqlite.prepare('SELECT kind FROM audit_log ORDER BY id').all().map(r => r.kind);
  assert.ok(kinds.includes('disable') && kinds.includes('enable'));
});

test('world country table: all 249 ISO codes, extensions, aliases and mixed forms', () => {
  const codes = Object.keys(mod.COUNTRY_MAP);
  assert.equal(codes.length, 249);
  assert.equal(new Set(codes).size, 249);
  assert.equal(new Set(Object.values(mod.COUNTRY_MAP)).size, 249, 'Chinese names are unambiguous');
  for (const code of codes) {
    const byCode = mod.resolveCountry(code.toLowerCase());
    assert.equal(byCode.code, code, code);
    assert.equal(byCode.cn, mod.COUNTRY_MAP[code], code);
    assert.equal(mod.resolveCountry(byCode.cn).code, code, 'Chinese round-trip ' + code);
    assert.equal(mod.resolveCountry(byCode.flag).code, code, 'flag round-trip ' + code);
  }
  // Small states / territories that the old ~100-entry table missed.
  for (const [code, cn] of [['AD','安道尔'],['LI','列支敦士登'],['MC','摩纳哥'],['SM','圣马力诺'],['VA','梵蒂冈'],['NR','瑙鲁'],['TV','图瓦卢'],['AQ','南极洲'],['BV','布韦岛'],['HM','赫德岛和麦克唐纳群岛'],['UM','美国本土外小岛屿'],['SH','圣赫勒拿'],['SJ','斯瓦尔巴和扬马延'],['BL','圣巴泰勒米'],['MF','法属圣马丁'],['SX','荷属圣马丁'],['BQ','荷属加勒比区'],['CW','库拉索'],['EH','西撒哈拉'],['PS','巴勒斯坦']])
    assert.equal(mod.COUNTRY_MAP[code], cn, code);
  assert.equal(mod.resolveCountry('UK').code, 'GB');
  assert.equal(mod.resolveCountry('🇬🇧').code, 'GB');
  assert.deepEqual(mod.resolveCountry('EU'), { code: 'EU', cn: '欧盟', flag: '🇪🇺' });
  assert.deepEqual(mod.resolveCountry('XK'), { code: 'XK', cn: '科索沃', flag: '🇽🇰' });
  assert.equal(mod.resolveCountry('刚果（布）').code, 'CG');
  assert.equal(mod.resolveCountry('刚果民主共和国').code, 'CD');
  assert.equal(mod.resolveCountry('刚果').code, '', 'ambiguous bare 刚果 is not guessed');
  assert.equal(mod.resolveCountry('朝鲜').code, 'KP');
  assert.equal(mod.resolveCountry('大韩民国').code, 'KR');
  assert.equal(mod.resolveCountry('中国香港特别行政区').code, 'HK');
  for (const mixed of ['US 美国', '美国-US', '🇺🇸US', '🇺🇸 美国', 'us/美国'])
    assert.equal(mod.resolveCountry(mixed).code, 'US', mixed);
});

test('249 nodes across NODES chunks: direct page, disabled subscriptions, /buy and buyer filtering', async () => {
  const codes = Object.keys(mod.COUNTRY_MAP);
  const entries = codes.map((c, i) => `n${i + 1}.example.com:443#${c}`);
  const e = env({ NODES: entries.slice(0, 100).join(','), NODES_2: entries.slice(100, 200).join('\n'), NODES_3: entries.slice(200).join(';') });
  const cfg = mod.readConfig(e);
  assert.equal(cfg.nodes.length, 249);
  assert.equal(mod.nodeCountries(cfg.nodes).length, 249);
  assert.equal(cfg.nodes[248].country, 'ZW');
  assert.equal(directLinks(await (await request(e)).text()).length, 249);
  for (const suffix of ['/ty', '/cl', '/sb', '/n249', '/n250', '/qr/n249'])
    assert.equal((await request(e, suffix)).status, 410, suffix);
  const buy = await (await publicRequest(e, '/buy')).text();
  assert.equal((buy.match(/<option /g) || []).length, 249);
  addUser(e, USER1, { country: 'ZW' });
  const buyer = await worker.fetch(new Request('https://worker.example/' + USER1), e, context());
  assert.equal(directLinks(await buyer.text()).length, 1, 'buyer still sees only their purchased country');
  const small = env({ NODES: 'a.example.com:443#JP,b.example.com:443#JP' });
  const smallBuy = await (await publicRequest(small, '/buy')).text();
  assert.equal((smallBuy.match(/<option /g) || []).length, 1);
  assert.ok(smallBuy.includes('value="JP"') && !smallBuy.includes('value="ZW"'));
});

test('order page: legacy short ids still work, lookups are rate-limited per IP', async () => {
  const e = env({ NODES: 'www.visa.com.sg:80#SG', ORDER_PAGE_LIMIT: '3', ORDER_PAGE_WINDOW_MS: '3600000' });
  e.D1.sqlite.prepare(`INSERT INTO orders(id,plan_label,traffic_gb,days,price_cny,amount_cny,country,status,buyer_txn,created_ms,activated_ms,uuid)
    VALUES(?,?,?,?,?,?,?,?,?,?,NULL,NULL)`).run('ORD-0123456789', '日卡', 10, 1, 3, 3, 'SG', 'pending', '', Date.now());
  const headers = { 'CF-Connecting-IP': '198.51.100.20' };
  assert.equal((await publicRequest(e, '/order/ORD-UNKNOWN', { headers })).status, 404, 'unknown ids spend the same budget');
  for (let i = 0; i < 2; i++) {
    const res = await publicRequest(e, '/order/ORD-0123456789', { headers });
    assert.equal(res.status, 200, 'an id issued before the longer format still resolves');
    assert.ok((await res.text()).includes('等待商家确认收款'));
  }
  const over = await publicRequest(e, '/order/ORD-0123456789', { headers });
  assert.equal(over.status, 429);
  assert.match(await over.text(), /Too many requests/);
  // Another IP is unaffected.
  assert.equal((await publicRequest(e, '/order/ORD-0123456789', { headers: { 'CF-Connecting-IP': '198.51.100.21' } })).status, 200);
});

test('admin orders metric counts active orders and warns when ADMIN is unset', async () => {
  const e = env();
  const insert = e.D1.sqlite.prepare(`INSERT INTO orders(id,plan_label,traffic_gb,days,price_cny,amount_cny,country,status,buyer_txn,created_ms,activated_ms,uuid)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`);
  insert.run('ORD-ACTIVE', '日卡', 10, 1, 3, 3, 'SG', 'active', '', Date.now(), Date.now(), USER1);
  insert.run('ORD-PENDING', '日卡', 10, 1, 3, 3, 'SG', 'pending', '', Date.now(), null, null);
  const html = await (await request(e, '/admin/orders')).text();
  assert.ok(html.includes('<span>已开通</span><strong>1</strong>'), 'approved orders are stored as active');
  assert.ok(html.includes('尚未设置 ADMIN 管理员密码'), 'admin warns while the owner UUID is the only protection');
});

test('charging a disabled buyer fails as disabled, not as quota exhausted', async () => {
  const e = env();
  addUser(e, USER1, { totalGb: 1 });
  const cfg = { ...mod.readConfig(e), uuid: USER1, total: 1024 ** 3, expires: Date.now() + 86400000, table: 'users' };
  await mod.charge(e.D1, cfg, 100);
  e.D1.sqlite.prepare('UPDATE users SET status=? WHERE uuid=?').run('disabled', USER1);
  await assert.rejects(() => mod.charge(e.D1, cfg, 100), /Account disabled/);
  assert.equal(e.D1.userUsed(USER1), 100, 'a connection open at disable time records no further usage');
  e.D1.sqlite.prepare('UPDATE users SET status=? WHERE uuid=?').run('active', USER1);
  await mod.charge(e.D1, cfg, 100);
  assert.equal(e.D1.userUsed(USER1), 200, 're-enabling allows charging again');
});

// ---- Node health checks ----
const HEALTH_SECRET = 'test-health-secret';
const HEALTH_NODES = 'entry-sg.example:443#SG,entry-jp.example:443#JP';
function healthEnv(extra = {}) {
  return env({ NODES: HEALTH_NODES, NODE_HEALTH_SECRET: HEALTH_SECRET, ...extra });
}
async function applySchema(e) {
  e.D1.sqlite.exec(await readFile(new URL('../schema.sql', import.meta.url), 'utf8'));
}
async function healthIds(e, source = 'home') {
  const cfg = mod.readConfig(e);
  return Promise.all(cfg.nodes.map(n => mod.nodeHealthId(HEALTH_SECRET, n, source)));
}
function postReport(e, body, secret = HEALTH_SECRET) {
  return publicRequest(e, '/health/report', { method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(secret ? { Authorization: 'Bearer ' + secret } : {}) },
    body: typeof body === 'string' ? body : JSON.stringify('source' in body ? body : { source: 'home', ...body }) });
}
async function reportBoth(e, checked = Date.now(), source = 'home') {
  const [sg, jp] = await healthIds(e, source);
  return postReport(e, { source, nodes: [
    { node_id: sg, status: 'ok', tls_ms: 8765, total_ms: 9876, colo: 'SIN', error: '', checked_ms: checked },
    { node_id: jp, status: 'fail', tls_ms: null, total_ms: 4000, colo: 'NRT', error: 'jp-down', checked_ms: checked },
  ] });
}
const healthLines = html => [...html.matchAll(/<p class="health-line">[^<]*(?:&[^;]+;[^<]*)*<\/p>/g)].map(m => m[0]);

test('health report: 503 unconfigured, 401 wrong secret, malformed/oversized rejected, then stored without sensitive fields', async () => {
  assert.equal((await postReport(env({ NODES: HEALTH_NODES }), { nodes: [] })).status, 503,
    'no NODE_HEALTH_SECRET, no endpoint');
  const e = healthEnv({ ADMIN: 'admin-pw-test' });
  await applySchema(e);
  assert.deepEqual(e.D1.sqlite.prepare('PRAGMA table_info(node_health)').all().map(c => c.name),
    ['node_id', 'country', 'status', 'tls_ms', 'total_ms', 'colo', 'error', 'checked_ms', 'checks', 'successes'],
    'the table has exactly the ten health columns');
  const [sg, jp] = await healthIds(e);
  const cfg = mod.readConfig(e);
  assert.equal(nodeIdFor(HEALTH_SECRET, cfg.nodes[0]), sg, 'prober and Worker hash node ids identically');
  assert.equal((await postReport(e, { nodes: [] }, '')).status, 401);
  assert.equal((await postReport(e, { nodes: [] }, 'wrong-secret')).status, 401);
  assert.equal((await publicRequest(e, '/health/report')).status, 405);
  const good = { node_id: sg, status: 'ok', tls_ms: 40, total_ms: 90, colo: 'SIN', error: '', checked_ms: Date.now() };
  const bad = [
    'not json',
    { nodes: [] },
    { nodes: [good], host: 'entry-sg.example' },
    { nodes: [{ ...good, host: 'entry-sg.example' }] },
    { nodes: [{ ...good, node_id: '0'.repeat(64) }] },
    { nodes: [good, good] },
    { nodes: [{ ...good, status: 'great' }] },
    { nodes: [{ ...good, colo: 'Singapore' }] },
    { nodes: [{ ...good, status: 'fail', error: 'vless://leak' }] },
    { nodes: [{ ...good, status: 'fail', error: UUID }] },
    { nodes: [{ ...good, status: 'fail', error: HEALTH_SECRET }] },
    { nodes: [{ ...good, checked_ms: Date.now() - 2 * 86400000 }] },
    { nodes: [{ ...good, total_ms: -1 }] },
    { source: 'moon', nodes: [good] },
    { source: 'github', nodes: [good] },
  ];
  for (const body of bad) assert.equal((await postReport(e, body)).status, 400, JSON.stringify(body).slice(0, 80));
  assert.equal((await postReport(e, 'x'.repeat(262145))).status, 413, 'oversized body');
  assert.equal(e.D1.sqlite.prepare('SELECT COUNT(*) AS n FROM node_health').get().n, 0,
    'rejected reports write nothing and spend no rate-limit budget');
  const res = await reportBoth(e);
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true, source: 'home', updated: 2 });
  const rows = e.D1.sqlite.prepare('SELECT * FROM node_health ORDER BY country').all();
  assert.deepEqual(rows.map(r => [r.country, r.status, r.colo, r.checks, r.successes]),
    [['JP', 'fail', 'NRT', 1, 0], ['SG', 'ok', 'SIN', 1, 1]],
    'country comes from the Worker configuration');
  const stored = JSON.stringify(rows);
  for (const leaked of ['entry-sg.example', 'entry-jp.example', 'vless://', UUID, 'admin-pw-test', HEALTH_SECRET])
    assert.ok(!stored.includes(leaked), leaked);
  assert.equal((await reportBoth(e)).status, 429, 'a rapid repeat report is rate-limited');
  assert.equal(e.D1.sqlite.prepare('SELECT MAX(checks) AS n FROM node_health').get().n, 1,
    'the rate-limited report wrote nothing');
  // A later report (window passed) accumulates checks/successes in place.
  e.D1.sqlite.prepare("UPDATE rate_limits SET window_start = window_start - 61000 WHERE key = 'health-report-home'").run();
  assert.equal((await postReport(e, { nodes: [{ ...good, checked_ms: Date.now() }] })).status, 200);
  const sgRow = e.D1.sqlite.prepare('SELECT * FROM node_health WHERE node_id = ?').get(sg);
  assert.deepEqual([sgRow.checks, sgRow.successes, sgRow.total_ms], [2, 2, 90]);
  assert.ok(jp !== sg);
});

test('admin node health: logged-in admin sees every node without hosts, unauthenticated sees none', async () => {
  const e = healthEnv({ ADMIN: 's3cret' });
  await applySchema(e);
  assert.equal((await reportBoth(e)).status, 200);
  const anon = await request(e, '/admin/nodes');
  assert.equal(anon.status, 303);
  assert.equal(anon.headers.get('Location'), '/' + UUID + '/admin/login');
  assert.ok(!(await anon.text()).includes('SIN'), 'no health data before login');
  assert.equal((await worker.fetch(new Request('https://worker.example/' + USER1 + '/admin/nodes'), e, context())).status, 404,
    'a buyer UUID has no admin');
  const login = await request(e, '/admin/login', formPost({ password: 's3cret' }));
  const session = login.headers.get('Set-Cookie').match(/admin_session=([^;]+)/)[1];
  const res = await request(e, '/admin/nodes', { headers: { Cookie: 'admin_session=' + session } });
  assert.equal(res.status, 200);
  const html = await res.text();
  for (const shown of ['新加坡', '日本', '健康（家里）：正常', '健康（家里）：异常', 'SIN', 'NRT', 'jp-down', '成功 1/1', '成功 0/1', '最近入口检查'])
    assert.ok(html.includes(shown), shown);
  for (const leaked of ['entry-sg.example', 'entry-jp.example', HEALTH_SECRET])
    assert.ok(!html.includes(leaked), leaked);
});

test('buyer status page: own country only, missing table degrades, stale expires, values escaped, nonce CSP', async () => {
  const e = healthEnv();
  addUser(e, USER1, { country: 'SG' });
  const buyer = () => worker.fetch(new Request('https://worker.example/' + USER1), e, context());
  // No node_health table yet (schema.sql not applied): still 200, 未检查.
  let res = await buyer();
  assert.equal(res.status, 200, 'a missing health table never breaks the customer page');
  assert.ok((await res.text()).includes('健康（家里）：未检查'));
  await applySchema(e);
  assert.equal((await reportBoth(e)).status, 200);
  res = await buyer();
  assert.equal(res.status, 200);
  const csp = res.headers.get('Content-Security-Policy');
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /style-src 'nonce-[0-9a-f]+'/);
  assert.match(csp, /script-src 'nonce-[0-9a-f]+'/);
  assert.match(csp, /frame-ancestors 'none'/);
  let html = await res.text();
  assert.ok(html.includes('健康（家里）：正常') && html.includes('SIN') && html.includes('9876 ms'));
  for (const leaked of ['日本', 'NRT', 'jp-down', '订单管理', '审计日志', '节点健康</a>', HEALTH_SECRET])
    assert.ok(!html.includes(leaked), leaked + ' must not reach an SG buyer');
  // The direct node link itself necessarily carries the entry host; the
  // health line must not add it (or any other host) again.
  assert.ok(healthLines(html).every(line => !line.includes('example')), healthLines(html).join(' '));
  e.D1.sqlite.prepare('UPDATE node_health SET checked_ms = ?').run(Date.now() - 25 * 3600000);
  html = await (await buyer()).text();
  assert.ok(html.includes('健康（家里）：已过期'), 'a record older than 24 h is expired, not current');
  assert.ok(!healthLines(html).join(' ').includes('正常'));
  // Defense in depth: even a hand-edited row cannot inject markup.
  e.D1.sqlite.prepare("UPDATE node_health SET status = 'fail', colo = ?, error = ?, checked_ms = ? WHERE country = 'SG'")
    .run('<img src=x onerror=alert(1)>', '<img src=x onerror=alert(1)>', Date.now());
  html = await (await buyer()).text();
  assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
  assert.ok(!html.includes('<img src=x'));
});

test('paid order page: missing health table degrades; a record shows status and time, no milliseconds', async () => {
  const e = healthEnv();
  addUser(e, USER1, { country: 'SG' });
  e.D1.sqlite.prepare(`INSERT INTO orders(id,plan_label,traffic_gb,days,price_cny,amount_cny,country,status,buyer_txn,created_ms,activated_ms,uuid)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run('ORD-HEALTH', '日卡', 10, 1, 3, 3, 'SG', 'active', '', Date.now(), Date.now(), USER1);
  let res = await publicRequest(e, '/order/ORD-HEALTH');
  assert.equal(res.status, 200, 'a missing health table never breaks the order page');
  assert.ok((await res.text()).includes('健康（家里）：未检查'));
  await applySchema(e);
  const checked = Date.now();
  assert.equal((await reportBoth(e, checked)).status, 200);
  res = await publicRequest(e, '/order/ORD-HEALTH');
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.ok(html.includes('健康（家里）：正常'));
  assert.ok(html.includes('最近入口检查 ' + new Date(checked).toISOString().slice(0, 19).replace('T', ' ') + ' UTC'));
  for (const leaked of ['9876', '8765', ' ms', 'NRT', 'jp-down', '日本'])
    assert.ok(!html.includes(leaked), leaked);
});

test('health checks enabled: old subscription paths stay 410, usage and status stay 200', async () => {
  const e = healthEnv();
  await applySchema(e);
  assert.equal((await reportBoth(e)).status, 200);
  for (const kind of ['ty', 'pty', 'cl', 'pcl', 'sb', 'psb', 'n1', 'n13', 'qr/ty', 'qr/pty', 'qr/cl', 'qr/pcl', 'qr/sb', 'qr/psb', 'qr/n1', 'qr/n13']) {
    const res = await request(e, '/' + kind);
    assert.equal(res.status, 410, kind);
    assert.equal(await res.text(), 'Subscription links disabled', kind);
    assert.equal(res.headers.get('Cache-Control'), 'no-store', kind);
  }
  assert.equal((await request(e, '/usage')).status, 200);
  const page = await request(e);
  assert.equal(page.status, 200);
  assert.ok((await page.text()).includes('健康（家里）：正常'), 'the owner status page shows health too');
});

test('dual-source health: home and GitHub coexist, separate counters and rate limits, both displayed', async () => {
  const e = healthEnv({ ADMIN: 's3cret' });
  addUser(e, USER1, { country: 'SG' });
  await applySchema(e);
  const checked = Date.now();
  assert.equal((await reportBoth(e, checked, 'home')).status, 200);
  // Same minute, other source: not rate-limited by the home report.
  const [gsg] = await healthIds(e, 'github');
  assert.equal((await postReport(e, { source: 'github', nodes: [
    { node_id: gsg, status: 'fail', tls_ms: null, total_ms: 4000, colo: '', error: 'gh-timeout', checked_ms: checked }] })).status, 200);
  assert.equal((await reportBoth(e, checked, 'home')).status, 429, 'home still limited to one a minute');
  const rows = e.D1.sqlite.prepare("SELECT * FROM node_health WHERE country='SG' ORDER BY status").all();
  assert.equal(rows.length, 2, 'one row per source, neither overwrote the other');
  assert.deepEqual(rows.map(x => [x.status, x.checks, x.successes]), [['fail',1,0],['ok',1,1]]);
  const html = await (await worker.fetch(new Request('https://worker.example/' + USER1), e, context())).text();
  assert.ok(html.includes('健康（家里）：正常') && html.includes('健康（GitHub）：异常') && html.includes('gh-timeout'));
  assert.ok(html.indexOf('健康（家里）') < html.indexOf('健康（GitHub）'), 'home first');
  for (const leaked of ['NRT','jp-down','日本']) assert.ok(!html.includes(leaked), leaked);
  const login = await request(e, '/admin/login', formPost({ password: 's3cret' }));
  const session = login.headers.get('Set-Cookie').match(/admin_session=([^;]+)/)[1];
  const admin = await (await request(e, '/admin/nodes', { headers: { Cookie: 'admin_session=' + session } })).text();
  assert.ok(admin.includes('健康（家里）') && admin.includes('健康（GitHub）') && admin.includes('gh-timeout'));
});
