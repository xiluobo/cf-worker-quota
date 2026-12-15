// VLESS over WebSocket; derived from the user-provided GAMFC/43fad05 source.
// Batched quota mode: each tunnel buffers forwarded payload bytes in memory
// and flushes them to D1 every 1 MiB or 1 s (see UsageLedger), instead of one
// D1 write per 64 KiB chunk. The flush still uses charge()'s atomic
// conditional write, so the *recorded* usage can never exceed the cap. Two
// honest trade-offs, also stated in the README billing section:
//  - bytes are forwarded before they are flushed, so concurrent connections
//    can forward up to ~1 MiB each past the cap before their next flush fails
//    and the connection is closed;
//  - up to 1 MiB / 1 s of usage is lost if the isolate is evicted before flush.
// UUID and D1 are required. Run schema.sql once before deployment (the deploy
// workflow runs it on every deploy; it is idempotent). Multi-user model: the
// owner UUID in env keeps the global quota; buyers get one row each in the
// `users` table with their own quota, expiry and country, and orders in the
// `orders` table are confirmed manually by the owner until a payment webhook
// replaces that step. No payment API code exists in this file.

// NOTE: cloudflare:sockets is imported lazily inside openSocket only, so plain
// HTTP routes never depend on it. The fetch handler catches every error and
// returns a clear 4xx/5xx text response; unexpected errors are logged with a
// stack trace to Workers Logs instead of surfacing as Cloudflare error 1101.
// compatibility_date >= 2026-09-15 reports exceptions thrown by WebSocket and
// abort listeners instead of propagating them (spec_compliant_dispatch_exceptions).
// Those reported exceptions are uncaught and can still become error 1101, so
// listeners and timers must not throw.



const GIB = 1024 ** 3;
const MAX_QUEUE = 2 * 1024 ** 2;
const CHUNK = 64 * 1024;
// Batched billing: flush buffered usage to D1 at this many bytes or after
// this many ms, whichever comes first. 1 MiB / 1 s keeps D1 writes 16x below
// the old per-chunk rate while bounding unflushed usage per connection.
const FLUSH_BYTES = 1024 * 1024;
const FLUSH_MS = 1000;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false });
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const DEFAULT_HOSTS = ['www.visa.com', 'cis.visa.com', 'africa.visa.com', 'www.visa.com.sg', 'www.visaeurope.at', 'www.visa.com.mt', 'qa.visamiddleeast.com', 'usa.visa.com', 'myanmar.visa.com', 'www.visa.com.tw', 'www.visaeurope.ch', 'www.visa.com.br', 'www.visasoutheasteurope.com'];
const DEFAULT_PORTS = [80, 8080, 8880, 2052, 2082, 2086, 2095, 443, 8443, 2053, 2083, 2087, 2096];
// Ports that imply TLS for a configurable node entry (Cloudflare HTTPS ports).
const TLS_PORTS = new Set([443, 8443, 2053, 2083, 2087, 2096]);
const SUBSCRIPTION_TYPES = new Set(['ty', 'pty', 'cl', 'pcl', 'sb', 'psb']);

class PublicError extends Error {
  constructor(message, status = 400) { super(message); this.name = 'PublicError'; this.status = status; }
}

export function validHost(value) {
  const s = String(value).trim().replace(/^\[|\]$/g, '');
  if (!s || s.length > 253 || /[\s/?#@\\]/.test(s)) throw new PublicError('Invalid host', 503);
  if (s.includes(':')) {
    try { new URL('http://[' + s + ']/'); } catch { throw new PublicError('Invalid IPv6 address', 503); }
  } else if (!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/i.test(s) || s.split('.').some(p => !p || p.length > 63 || p.startsWith('-') || p.endsWith('-'))) {
    throw new PublicError('Invalid hostname', 503);
  }
  return s;
}

export function parseEndpoint(value) {
  if (!value) return null;
  const match = String(value).trim().match(/^(?:\[([0-9a-f:]+)\]|([^:\s]+))(?::(\d+))?$/i);
  if (!match) throw new PublicError('Invalid proxyip; use host:port or [IPv6]:port', 503);
  return { hostname: validHost(match[1] || match[2]), port: portNumber(match[3] || 443) };
}

function portNumber(value) {
  const p = Number(value);
  if (!Number.isInteger(p) || p < 1 || p > 65535) throw new PublicError('Invalid port', 503);
  return p;
}

export function expiryMs(value = '2027-12-31') {
  const s = String(value).trim();
  const dateOnly = /^\d{4}-\d{2}-\d{2}$/.test(s);
  if (!dateOnly && !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/.test(s)) throw new PublicError('EXPIRE_DATE requires a date or an ISO timestamp with timezone', 503);
  const calendar = new Date(s.slice(0, 10) + 'T00:00:00Z');
  if (!Number.isFinite(calendar.getTime()) || calendar.toISOString().slice(0, 10) !== s.slice(0, 10)) throw new PublicError('Invalid EXPIRE_DATE', 503);
  const t = Date.parse(dateOnly ? s + 'T23:59:59.999Z' : s);
  if (!Number.isFinite(t)) throw new PublicError('Invalid EXPIRE_DATE', 503);
  return t;
}

// Parse a configurable node list (NODES env var) into node entries.
// Format: entries separated by newlines, commas, or semicolons; each entry is
// `host:port#country` where port defaults to 443 and country (a code, Chinese
// name, flag emoji, or mixed, as resolveCountry accepts) defaults to the
// fallback country label. IPv6 must be bracketed, as in `[2001:db8::1]:443`.
// Names are numbered within each country label. Each node also carries its
// 2-letter country code ('' when it cannot be resolved); buyers are filtered
// by that code, so a country only sells when at least one node resolves to it.
// Returns [] when unset/empty; throws PublicError (503) on a malformed entry.
export function parseNodeList(input, fallbackCountry, fallbackCode = '') {
  const raw = String(input || '').trim();
  if (!raw) return [];
  const entries = raw.split(/[\n,;]+/).map(s => s.trim()).filter(Boolean);
  const fallback = fallbackCode || resolveCountry(fallbackCountry).code;
  const perCountry = new Map();
  const nodes = [];
  for (const entry of entries) {
    const hash = entry.indexOf('#');
    const addr = (hash >= 0 ? entry.slice(0, hash) : entry).trim();
    const countryPart = hash >= 0 ? entry.slice(hash + 1).trim() : '';
    if (!addr) throw new PublicError('Invalid NODES entry: ' + entry, 503);
    const colon = addr.lastIndexOf(':');
    let host = addr;
    let port = 443;
    if (colon > 0) {
      host = addr.slice(0, colon);
      const p = Number(addr.slice(colon + 1));
      if (!Number.isInteger(p) || p < 1 || p > 65535) throw new PublicError('Invalid NODES port: ' + entry, 503);
      port = p;
    }
    const info = countryPart ? resolveCountry(countryPart) : null;
    const label = info ? (info.cn + info.flag) : fallbackCountry;
    const n = (perCountry.get(label) || 0) + 1;
    perCountry.set(label, n);
    nodes.push({ host: validHost(host), port, tls: TLS_PORTS.has(port), name: label + '-' + n, country: info ? info.code : fallback });
  }
  return nodes;
}

// Purchase plans (PLANS env var): a JSON array of {label, traffic_gb, days,
// price_cny}. Unset means the seven default tiers, from a 1-day card to a
// 1-year card. Country does not change the price in this version.
export const DEFAULT_PLANS = Object.freeze([
  Object.freeze({ label: '日卡', traffic_gb: 10, days: 1, price_cny: 3 }),
  Object.freeze({ label: '周卡', traffic_gb: 50, days: 7, price_cny: 6 }),
  Object.freeze({ label: '轻量', traffic_gb: 100, days: 30, price_cny: 9 }),
  Object.freeze({ label: '标准', traffic_gb: 200, days: 30, price_cny: 16 }),
  Object.freeze({ label: '大流量', traffic_gb: 500, days: 30, price_cny: 29 }),
  Object.freeze({ label: '季卡', traffic_gb: 300, days: 90, price_cny: 26 }),
  Object.freeze({ label: '年卡', traffic_gb: 1000, days: 365, price_cny: 89 })
]);
export function parsePlans(input) {
  if (!String(input || '').trim()) return DEFAULT_PLANS;
  let raw;
  try { raw = JSON.parse(input); } catch { throw new PublicError('Invalid PLANS JSON', 503); }
  if (!Array.isArray(raw) || !raw.length) throw new PublicError('PLANS must be a non-empty JSON array', 503);
  return Object.freeze(raw.map((p, i) => {
    const label = String(p?.label || '').trim();
    const traffic = Number(p?.traffic_gb);
    const days = Number(p?.days);
    const price = Number(p?.price_cny);
    if (!label || !Number.isFinite(traffic) || traffic <= 0 || !Number.isInteger(days) || days <= 0 || !Number.isFinite(price) || price < 0)
      throw new PublicError('Invalid PLANS entry ' + (i + 1), 503);
    return Object.freeze({ label: label.slice(0, 50), traffic_gb: traffic, days, price_cny: price });
  }));
}

// Optional extra 收款码 (payment QR) image shown alongside the built-in
// Alipay and WeChat images. Must be an http(s) URL; anything else is a config error.
function parsePayQrUrl(value) {
  const s = String(value || '').trim();
  if (!s) return '';
  if (!/^https?:\/\//i.test(s) || s.length > 2048) throw new PublicError('PAY_QR_URL must be an http(s) URL', 503);
  return s;
}

// Countries buyers can pick: unique 2-letter codes present in the node list.
export function nodeCountries(nodes) {
  const seen = new Map();
  for (const n of nodes || []) {
    const code = String(n.country || '').toUpperCase();
    if (!code || seen.has(code)) continue;
    const info = resolveCountry(code);
    seen.set(code, { code, label: (info.cn + info.flag).slice(0, 100) });
  }
  return [...seen.values()];
}

export function countryLabel(code) {
  const info = resolveCountry(code);
  return (info.cn + info.flag).slice(0, 100) || String(code || '');
}

// Optional integer env var with a default; out-of-range or non-integer values
// are a config error (503), the same as the other validated settings.
function intEnv(value, def, min, max) {
  if (value === undefined || value === null || String(value).trim() === '') return def;
  const n = Number(value);
  if (!Number.isInteger(n) || n < min || n > max) throw new PublicError('Invalid numeric setting', 503);
  return n;
}

// Spike threshold: fraction of quota (0.5 = 50%) burned inside the spike
// window. A value above 1 is read as a percent, so 50 also means 50%.
function parseSpikeThreshold(value, def = 0.5) {
  if (value === undefined || value === null || String(value).trim() === '') return def;
  let n = Number(value);
  if (!Number.isFinite(n) || n <= 0) throw new PublicError('Invalid SPIKE_THRESHOLD', 503);
  if (n > 1) n = n / 100;
  if (n <= 0 || n > 1) throw new PublicError('Invalid SPIKE_THRESHOLD', 503);
  return n;
}

export function readConfig(env) {
  const uuid = String(env.uuid || env.UUID || '').trim().toLowerCase();
  if (!UUID_RE.test(uuid)) throw new PublicError('Configure one valid UUID v4 in UUID', 503);
  const gb = Number(env.TOTAL_TRAFFIC ?? 100);
  const total = Math.floor(gb * GIB);
  if (!Number.isFinite(gb) || gb < 0 || !Number.isSafeInteger(total)) throw new PublicError('Invalid TOTAL_TRAFFIC', 503);
  const info = resolveCountry(env.COUNTRY || 'US');
  const country = (info.cn + info.flag).slice(0, 100);
  const tlsOnly = String(env.TLS_ONLY ?? 'false').toLowerCase() === 'true';
  // Cloudflare caps one Worker variable at 5 KB, so a world-size list may be
  // split across NODES, NODES_2, ... NODES_32. Present chunks are joined in
  // numeric order (gaps are allowed) and parsed as one list, which keeps
  // per-country numbering and n1..nN routes continuous across chunks.
  const nodeChunks = [env.NODES];
  for (let i = 2; i <= 32; i++) nodeChunks.push(env['NODES_' + i]);
  const configuredNodes = parseNodeList(nodeChunks.filter(v => String(v || '').trim()).join('\n'), country, info.code);
  return Object.freeze({
    uuid, total, expires: expiryMs(env.EXPIRE_DATE), country, countryCode: info.code, tlsOnly,
    announcement: String(env.ANNOUNCEMENT || '').trim().slice(0, 1000),
    plans: parsePlans(env.PLANS), payQrUrl: parsePayQrUrl(env.PAY_QR_URL),
    proxies: [parseEndpoint(env.proxyip), parseEndpoint(env.proxyip_backup)].filter(Boolean),
    cdnip: validHost(env.cdnip || 'www.visa.com.sg'),
    // Security settings. Every one degrades gracefully when unset: the
    // defaults keep current behaviour (admin by UUID only, no Turnstile,
    // generous limits), so setting a var only tightens things.
    // One VLESS TCP flow is one WebSocket, and a browser or app opens
    // dozens at once, so the default must be far above a device count.
    maxConnections: intEnv(env.MAX_CONNECTIONS, 64, 1, 512),
    adminPassword: String(env.ADMIN || '').trim(),
    nodeHealthSecret: String(env.NODE_HEALTH_SECRET || '').trim(),
    turnstileSiteKey: String(env.TURNSTILE_SITE_KEY || '').trim(),
    turnstileSecretKey: String(env.TURNSTILE_SECRET_KEY || '').trim(),
    orderLimit: intEnv(env.ORDER_LIMIT, 5, 1, 1000),
    orderWindowMs: intEnv(env.ORDER_WINDOW_MS, 3600000, 60000, 86400000),
    orderPageLimit: intEnv(env.ORDER_PAGE_LIMIT, 60, 1, 10000),
    orderPageWindowMs: intEnv(env.ORDER_PAGE_WINDOW_MS, 3600000, 60000, 86400000),
    subFetchLimit: intEnv(env.SUB_FETCH_LIMIT, 48, 1, 10000),
    subFetchWindowMs: intEnv(env.SUB_FETCH_WINDOW_MS, 86400000, 60000, 604800000),
    rotateIntervalDays: intEnv(env.ROTATE_INTERVAL_DAYS, 30, 1, 365),
    spikeThreshold: parseSpikeThreshold(env.SPIKE_THRESHOLD),
    spikeWindowMs: intEnv(env.SPIKE_WINDOW_MS, 86400000, 3600000, 604800000),
    nodes: configuredNodes.length ? configuredNodes : DEFAULT_HOSTS.map((h, i) => ({
      host: validHost(env['ip' + (i + 1)] || h), port: portNumber(env['pt' + (i + 1)] || DEFAULT_PORTS[i]),
      tls: i >= 7, name: country + '-' + (i + 1), country: info.code
    }))
  });
}

export function utf8Base64(text) {
  const bytes = encoder.encode(text);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 8192) binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(binary);
}

function equalUUID(a, b) {
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return difference === 0;
}

function response(body, status = 200, type = 'text/plain; charset=utf-8', extra = {}) {
  return new Response(body, { status, headers: {
    'Content-Type': type, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer', ...extra
  }});
}

export async function getUsage(db, cfg) {
  const row = await db.prepare('SELECT used_bytes FROM traffic WHERE uuid = ?').bind(cfg.uuid).first();
  const used = Number(row?.used_bytes ?? 0);
  if (!Number.isSafeInteger(used) || used < 0) throw new PublicError('Invalid stored usage', 503);
  return { used, total: cfg.total, remaining: Math.max(0, cfg.total - used), expires: cfg.expires,
    remainingDays: Math.max(0, (cfg.expires - Date.now()) / 86400000),
    expired: Date.now() >= cfg.expires, exhausted: used >= cfg.total };
}

// ---- Multi-user accounts (users table) ----
// Resolve a path UUID to an account: the owner (env UUID, global quota in the
// `traffic` table) or a buyer row in `users`. Returns null for an unknown UUID.
// The returned account carries everything handleRequest and openTunnel need:
// uuid, total, expires, country code ('' = all nodes), status, used, source.
export async function resolveAccount(db, cfg, uuid) {
  const id = String(uuid || '').trim().toLowerCase();
  if (!UUID_RE.test(id)) return null;
  if (equalUUID(id, cfg.uuid)) {
    const usage = await getUsage(db, cfg);
    return { uuid: cfg.uuid, total: cfg.total, expires: cfg.expires, country: '', status: 'active', used: usage.used, source: 'owner' };
  }
  const row = await db.prepare('SELECT total_bytes, used_bytes, expires_ms, country, status FROM users WHERE uuid = ?').bind(id).first();
  if (!row) return null;
  const total = Number(row.total_bytes);
  const used = Number(row.used_bytes ?? 0);
  const expires = Number(row.expires_ms);
  if (!Number.isSafeInteger(total) || total < 0 || !Number.isSafeInteger(used) || used < 0 || !Number.isSafeInteger(expires))
    throw new PublicError('Invalid stored user', 503);
  return { uuid: id, total, expires, country: String(row.country || ''), status: String(row.status || 'active'), used, source: 'user' };
}

// Usage object for a resolved account; same shape as getUsage returns.
export function accountUsage(account) {
  const used = account.used;
  return { used, total: account.total, remaining: Math.max(0, account.total - used), expires: account.expires,
    remainingDays: Math.max(0, (account.expires - Date.now()) / 86400000),
    expired: Date.now() >= account.expires, exhausted: used >= account.total };
}

// Per-request config for a resolved account: the account's UUID/quota/expiry,
// its country label (or the owner's when it has none), and — for buyers with
// a country — only that country's nodes. `table` tells charge()/UsageLedger
// which D1 table the usage is billed to. The owner keeps the global quota.
export function effectiveConfig(cfg, account) {
  if (account.source === 'owner') return { ...cfg, table: 'traffic' };
  const code = String(account.country || '').toUpperCase();
  const nodes = code ? cfg.nodes.filter(n => String(n.country || '').toUpperCase() === code) : cfg.nodes;
  return { ...cfg, uuid: account.uuid, total: account.total, expires: account.expires,
    country: code ? countryLabel(code) : cfg.country, nodes, table: 'users' };
}

// UUID carried by a VLESS header (bytes 1..16); null when the header is too short.
export function uuidFromHeader(data) {
  if (!data || data.length < 17) return null;
  const hex = Array.from(data.subarray(1, 17), b => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}-${hex.slice(16,20)}-${hex.slice(20)}`.toLowerCase();
}

// ---- Orders (orders table) ----
export async function getOrder(db, id) {
  const row = await db.prepare(`SELECT id, plan_label, traffic_gb, days, price_cny, amount_cny,
    country, status, buyer_txn, created_ms, activated_ms, uuid FROM orders WHERE id = ?`).bind(String(id || '').trim()).first();
  if (!row) return null;
  return { id: row.id, plan_label: row.plan_label, traffic_gb: Number(row.traffic_gb), days: Number(row.days),
    price_cny: Number(row.price_cny), amount_cny: Number(row.amount_cny), country: String(row.country || ''),
    status: String(row.status), buyer_txn: String(row.buyer_txn || ''), created_ms: Number(row.created_ms),
    activated_ms: row.activated_ms == null ? null : Number(row.activated_ms), uuid: row.uuid || null };
}

// The order id is the only credential for /order/<id>, which shows the
// subscription after approval, so it needs bearer-token entropy (128 bits).
// Lookup is by exact stored id, so shorter ids issued earlier still work.
function randomOrderId() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return 'ORD-' + Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

export async function createOrderRow(db, plan, country, buyerTxn) {
  let id = null;
  for (let i = 0; i < 5; i++) {
    id = randomOrderId();
    try {
      await db.prepare(`INSERT INTO orders (id, plan_label, traffic_gb, days, price_cny, amount_cny,
        country, status, buyer_txn, created_ms, activated_ms, uuid)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, NULL, NULL)`)
        .bind(id, plan.label, plan.traffic_gb, plan.days, plan.price_cny, plan.price_cny, country, buyerTxn, Date.now()).first();
      break;
    } catch (error) {
      if (/UNIQUE|PRIMARY KEY|constraint/i.test(String(error?.message || '')) && i < 4) continue;
      throw storageError(error);
    }
    id = null;
  }
  if (!id) throw new PublicError('Could not create order; please retry', 503);
  return id;
}

// Approve a pending order: claim it (the UPDATE only matches while pending,
// so a second approve is a no-op), then create the buyer row. Traffic and
// expiry start at approval, not at order time. If a previous approve claimed
// the order but the user insert failed, this re-run heals it (INSERT OR IGNORE).
export async function approveOrder(db, orderId) {
  const order = await getOrder(db, orderId);
  if (!order) throw new PublicError('Order not found', 404);
  if (order.status === 'rejected') throw new PublicError('Order was rejected', 400);
  let uuid = order.uuid;
  let activated = order.activated_ms;
  if (order.status === 'pending') {
    uuid = crypto.randomUUID();
    activated = Date.now();
    const claimed = await db.prepare(`UPDATE orders SET status = 'active', uuid = ?, activated_ms = ?
      WHERE id = ? AND status = 'pending' RETURNING id`).bind(uuid, activated, order.id).first();
    if (!claimed) return { order: await getOrder(db, order.id), provisioned: false };
  }
  const expires = activated + order.days * 86400000;
  await db.prepare(`INSERT OR IGNORE INTO users (uuid, total_bytes, used_bytes, expires_ms, country, status, created_ms, note)
    VALUES (?, ?, 0, ?, ?, 'active', ?, ?)`)
    .bind(uuid, Math.round(order.traffic_gb * GIB), expires, order.country, activated, 'order:' + order.id).first();
  return { order: { ...order, status: 'active', uuid, activated_ms: activated }, provisioned: true };
}

export async function rejectOrder(db, orderId) {
  const order = await getOrder(db, orderId);
  if (!order) throw new PublicError('Order not found', 404);
  if (order.status === 'pending')
    await db.prepare(`UPDATE orders SET status = 'rejected' WHERE id = ? AND status = 'pending'`).bind(order.id).first();
  return { ...order, status: order.status === 'pending' ? 'rejected' : order.status };
}

// ---- Security: rate limits, audit log, IP binding, usage marks, rotation ----
// All of these degrade gracefully: when a table is missing (schema.sql not
// applied yet) the protective check is skipped rather than breaking the
// request, and observability writes never throw into the caller.

// Constant-time string comparison (for passwords and session tokens).
export function timingSafeEqual(a, b) {
  const x = String(a || ''), y = String(b || '');
  if (x.length !== y.length) return false;
  let difference = 0;
  for (let i = 0; i < x.length; i++) difference |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return difference === 0;
}

// Client IP: Cloudflare's connecting-IP header first, then X-Forwarded-For.
// A spoofed XFF only affects the attacker's own rate-limit bucket.
export function clientIP(request) {
  const cf = request?.headers?.get?.('CF-Connecting-IP');
  if (cf && cf.trim()) return cf.trim().slice(0, 100);
  const xff = request?.headers?.get?.('X-Forwarded-For');
  if (xff && xff.trim()) return xff.split(',')[0].trim().slice(0, 100);
  return 'unknown';
}

// Client country: CF-IPCountry header first, then request.cf.country
// (the header is what tests can set; both are set by Cloudflare).
export function clientCountry(request) {
  const h = request?.headers?.get?.('CF-IPCountry');
  if (h && /^[A-Za-z]{2}$/.test(h.trim())) return h.trim().toUpperCase();
  const cf = request?.cf?.country;
  if (cf && /^[A-Za-z]{2}$/.test(String(cf).trim())) return String(cf).trim().toUpperCase();
  return '';
}

// Fixed-window rate limit, one row per key in `rate_limits` (key, count,
// window_start). The count is raised atomically and the window restarts when
// it has passed, so no cleanup job is needed and old rows never accumulate.
// Returns the count after this hit. Throws PublicError 429 when the count
// exceeds `limit`. Other D1 errors propagate to the caller, which decides
// whether to fail open (protective checks) or fail closed (billing).
export async function checkRateLimit(db, key, limit, windowMs) {
  const now = Date.now();
  const row = await db.prepare(`INSERT INTO rate_limits (key, count, window_start) VALUES (?, 1, ?)
    ON CONFLICT(key) DO UPDATE SET
      count = CASE WHEN rate_limits.window_start + ? <= ? THEN 1 ELSE rate_limits.count + 1 END,
      window_start = CASE WHEN rate_limits.window_start + ? <= ? THEN ? ELSE rate_limits.window_start END
    RETURNING count`).bind(key, now, windowMs, now, windowMs, now, now).first();
  const count = Number(row?.count ?? 0);
  if (count > limit) throw new PublicError('Too many requests; please try again later', 429);
  return count;
}

// Audit log (audit_log table). Admin actions are always recorded; security
// events are throttled to one row per (kind, key) per hour so a scanner
// cannot flood the log. Never throws: logging must not break the action.
export async function auditLog(db, kind, uuid, detail, ip, throttleKey) {
  try {
    if (throttleKey) {
      try { await checkRateLimit(db, 'audit:' + kind + ':' + throttleKey, 1, 3600000); }
      catch (error) { if (error instanceof PublicError && error.status === 429) return; throw error; }
    }
    await db.prepare('INSERT INTO audit_log (ts, kind, uuid, detail, ip) VALUES (?, ?, ?, ?, ?)')
      .bind(Date.now(), kind, uuid || '', detail || '', ip || '').first();
  } catch {}
}

// Buyer UUID rotation. The old UUID is void immediately: the users row, any
// orders, the IP-binding row and the usage marks all move to the new UUID,
// and live connection rows for the old UUID are dropped (those clients must
// reconnect with the new UUID). Also stamps rotated_ms so the self-service
// frequency limit applies after an admin rotation too. Returns the new UUID.
export async function rotateUserUuid(db, oldUuid) {
  const id = String(oldUuid || '').trim().toLowerCase();
  if (!UUID_RE.test(id)) throw new PublicError('Invalid UUID', 400);
  const row = await db.prepare('SELECT uuid FROM users WHERE uuid = ?').bind(id).first();
  if (!row) throw new PublicError('User not found', 404);
  const next = crypto.randomUUID();
  const now = Date.now();
  await db.prepare('UPDATE users SET uuid = ? WHERE uuid = ?').bind(next, id).first();
  await db.prepare('UPDATE orders SET uuid = ? WHERE uuid = ?').bind(next, id).first();
  await db.prepare('UPDATE user_meta SET uuid = ?, rotated_ms = ? WHERE uuid = ?').bind(next, now, id).first();
  await db.prepare(`INSERT OR IGNORE INTO user_meta (uuid, first_ip, first_country, last_ip, last_country, rotated_ms)
    VALUES (?, '', '', '', '', ?)`).bind(next, now).first();
  await db.prepare('UPDATE usage_marks SET uuid = ? WHERE uuid = ?').bind(next, id).first();
  await db.prepare('DELETE FROM connections WHERE uuid = ?').bind(id).first();
  return next;
}

// Find a buyer by a UUID prefix (the admin list only ever shows a prefix, so
// actions identify users by it). Returns the full UUID, null when nothing
// matches, and throws when the prefix is ambiguous.
export async function findUserByPrefix(db, prefix) {
  const p = String(prefix || '').trim().toLowerCase();
  if (!/^[0-9a-f-]{8,36}$/.test(p)) return null;
  const rows = await db.prepare('SELECT uuid FROM users WHERE uuid LIKE ?').bind(p + '%').all();
  const list = rows?.results || [];
  if (list.length > 1) throw new PublicError('Ambiguous user prefix', 400);
  return list.length ? list[0].uuid : null;
}

// ---- Concurrent connections (best-effort, D1-backed) ----
// A buyer's live tunnels are rows in `connections` (uuid, conn_id, last_seen).
// The count is best-effort, not exact: two isolates can admit a connection
// at the same instant and briefly exceed the limit, and a row lingers until
// its TTL passes if an isolate dies before deleting it. Registration drops
// stale rows, counts the live ones, and refuses when at/over the limit.
// last_seen is refreshed at most once a minute while data flows, so an open
// connection is never counted stale while it is alive.
const CONN_TTL_MS = 180000;
const CONN_SEEN_MS = 60000;

// Returns a conn_id for the new connection, or null when the limit cannot be
// enforced (missing table / D1 error) — in that case the tunnel proceeds
// without tracking, so the limit never breaks a connection.
export async function registerConnection(db, uuid, maxConnections) {
  const now = Date.now();
  try {
    await db.prepare('DELETE FROM connections WHERE last_seen <= ?').bind(now - CONN_TTL_MS).first();
    const row = await db.prepare('SELECT COUNT(*) AS n FROM connections WHERE uuid = ? AND last_seen > ?')
      .bind(uuid, now - CONN_TTL_MS).first();
    if (Number(row?.n ?? 0) >= maxConnections) throw new PublicError('Too many connections for this account', 403);
    const connId = crypto.randomUUID();
    await db.prepare('INSERT INTO connections (uuid, conn_id, last_seen) VALUES (?, ?, ?)').bind(uuid, connId, now).first();
    return connId;
  } catch (error) {
    if (error instanceof PublicError && error.status === 403) throw error;
    return null;
  }
}

export async function refreshConnectionSeen(db, uuid, connId) {
  try { await db.prepare('UPDATE connections SET last_seen = ? WHERE uuid = ? AND conn_id = ?').bind(Date.now(), uuid, connId).first(); } catch {}
}

export async function removeConnection(db, uuid, connId) {
  try { await db.prepare('DELETE FROM connections WHERE uuid = ? AND conn_id = ?').bind(uuid, connId).first(); } catch {}
}

// ---- IP / region binding (flag only, never blocks) ----
// Records the IP + country a buyer first connects from (user_meta). On later
// sightings only last_ip/last_country move. The admin list flags a buyer
// whose current country differs from the first country — the strong signal
// for account sharing; a bare IP change inside one country is normal
// (dynamic IPs) and is shown but does not flag. Never throws.
export async function recordIpBinding(db, uuid, ip, country) {
  try {
    if (!uuid || !ip || ip === 'unknown') return;
    const row = await db.prepare('SELECT first_ip, first_country, last_ip, last_country FROM user_meta WHERE uuid = ?').bind(uuid).first();
    if (!row) {
      await db.prepare(`INSERT INTO user_meta (uuid, first_ip, first_country, last_ip, last_country, rotated_ms)
        VALUES (?, ?, ?, ?, ?, 0)`).bind(uuid, ip, country || '', ip, country || '').first();
      return;
    }
    if (row.last_ip !== ip || row.last_country !== (country || '')) {
      await db.prepare('UPDATE user_meta SET last_ip = ?, last_country = ? WHERE uuid = ?').bind(ip, country || '', uuid).first();
    }
  } catch {}
}

// Returns the binding row for a buyer (or null). The caller derives the flag:
// current country (last_country) differs from first_country.
export async function getIpBinding(db, uuid) {
  try {
    const row = await db.prepare('SELECT first_ip, first_country, last_ip, last_country FROM user_meta WHERE uuid = ?').bind(uuid).first();
    return row || null;
  } catch { return null; }
}

// ---- Usage marks / spike flag ----
// A mark is a (uuid, ts, used_bytes) snapshot, at most one per user per hour,
// recorded when a buyer fetches a subscription or opens a tunnel. The admin
// list compares current usage against the oldest mark inside the spike
// window: burning >= threshold of quota since that mark flags the buyer for
// manual review. Never throws; marks older than 48 h are pruned on insert.
export async function recordUsageMark(db, uuid, usedBytes) {
  try {
    const now = Date.now();
    const latest = await db.prepare('SELECT MAX(ts) AS t FROM usage_marks WHERE uuid = ?').bind(uuid).first();
    if (now - Number(latest?.t ?? 0) < 3600000) return;
    await db.prepare('INSERT INTO usage_marks (uuid, ts, used_bytes) VALUES (?, ?, ?)').bind(uuid, now, usedBytes).first();
    await db.prepare('DELETE FROM usage_marks WHERE uuid = ? AND ts < ?').bind(uuid, now - 2 * 86400000).first();
  } catch {}
}

// True when the buyer burned >= threshold of their quota since the oldest
// mark inside the window (or since account creation when the account is
// younger than the window and has no mark). Flag only; never disables.
export async function isUsageSpike(db, user, threshold, windowMs) {
  try {
    const now = Date.now();
    const total = Number(user.total_bytes);
    if (!total || total <= 0) return false;
    const used = Number(user.used_bytes ?? 0);
    const mark = await db.prepare(`SELECT used_bytes, ts FROM usage_marks WHERE uuid = ? AND ts >= ?
      ORDER BY ts ASC LIMIT 1`).bind(user.uuid, now - windowMs).first();
    let baseline = 0;
    if (mark) baseline = Number(mark.used_bytes ?? 0);
    else if (Number(user.created_ms) >= now - windowMs) baseline = 0;
    else return false;
    return (used - baseline) / total >= threshold;
  } catch { return false; }
}

// ---- Node health checks (node_health table) ----
// An external prober (scripts/probe-nodes.mjs, run from a network vantage
// point that matters) checks each configured entry and POSTs one report to
// /health/report with `Authorization: Bearer <NODE_HEALTH_SECRET>`. A node is
// identified only by a secret-salted SHA-256 of host:port#country, so the
// table never holds a host, a node link, a UUID, or any secret; the country
// stored is always taken from the Worker's own configuration, never from the
// report. Reads degrade to "未检查" when the table is missing or D1 fails, so
// health display can never break a customer page. Rotating the secret
// orphans old rows (their ids no longer match); the next report refills them.
// Two vantage points report independently -- `home` (a representative home
// network) and `github` (a GitHub Actions runner, US/EU) -- and the source
// is salted into the hashed id, so each source gets its own row in the
// existing ten-column table: no schema migration, and neither prober can
// overwrite or mix into the other's record or counters.
const HEALTH_STALE_MS = 86400000;
const HEALTH_REPORT_MAX_BYTES = 262144;
const HEALTH_REPORT_MAX_NODES = 2000;
const HEALTH_FIELDS = new Set(['node_id', 'status', 'tls_ms', 'total_ms', 'colo', 'error', 'checked_ms']);
// Display order: the home network first (it represents buyers), then GitHub.
const HEALTH_SOURCES = [['home', '家里'], ['github', 'GitHub']];

function nodeHealthKey(node) {
  return String(node.host || '').toLowerCase() + ':' + node.port + '#' + String(node.country || '').toUpperCase();
}

// Secret-salted hashed node id. scripts/probe-nodes.mjs computes the same
// value; keep the two formats in step (a test cross-checks them).
export async function nodeHealthId(secret, node, source = 'home') {
  const hash = await crypto.subtle.digest('SHA-256',
    encoder.encode('cf-worker-quota:node-health:v2\n' + secret + '\n' + source + '\n' + nodeHealthKey(node)));
  return Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, '0')).join('');
}

// Health rows for the given nodes, keyed by nodeHealthKey. Only rows whose id
// matches a given node *and* whose stored country matches that node's
// configured country are returned, so a buyer page (already filtered to the
// purchased country) can never surface another country's health data.
// Returns an empty map when the secret is unset, the table is missing, or
// the D1 read fails. Never throws.
export async function getNodeHealth(db, cfg, nodes) {
  const found = new Map();
  try {
    if (!cfg.nodeHealthSecret || !nodes?.length) return found;
    const byId = new Map();
    for (const [source] of HEALTH_SOURCES) {
      const ids = await Promise.all(nodes.map(n => nodeHealthId(cfg.nodeHealthSecret, n, source)));
      ids.forEach((id, i) => byId.set(id, { node: nodes[i], source }));
    }
    const { results } = await db.prepare(`SELECT node_id, country, status, tls_ms, total_ms, colo, error,
      checked_ms, checks, successes FROM node_health`).bind().all();
    for (const row of results || []) {
      const hit = byId.get(String(row.node_id || ''));
      if (hit && String(row.country || '').toUpperCase() === String(hit.node.country || '').toUpperCase()) {
        const key = nodeHealthKey(hit.node);
        if (!found.has(key)) found.set(key, {});
        found.get(key)[hit.source] = row;
      }
    }
  } catch { return new Map(); }
  return found;
}

// One health line for a node card / table cell. Every dynamic value is
// HTML-escaped here even though the report endpoint validates them, so a
// hand-edited or legacy row cannot inject markup. `showMs` is off for the
// order page, which shows status and check time only.
export function healthLine(rows, options = {}) {
  return HEALTH_SOURCES.map(([source, label]) => healthSourceLine(label, rows?.[source], options)).join('');
}

function healthSourceLine(label, row, { showMs = true, counts = false } = {}) {
  const e = escapeHTML;
  const checked = Number(row?.checked_ms);
  if (!row || !Number.isFinite(checked) || checked <= 0 || checked > 8640000000000000) return '<p class="health-line">健康（' + label + '）：未检查</p>';
  const when = e(new Date(checked).toISOString().slice(0, 19).replace('T', ' ') + ' UTC');
  if (Date.now() - checked > HEALTH_STALE_MS)
    return '<p class="health-line">健康（' + label + '）：已过期 · 最近入口检查 ' + when + '</p>';
  const status = row.status === 'ok' ? '正常' : row.status === 'fail' ? '异常' : e(row.status || '未检查');
  const parts = ['健康（' + label + '）：' + status];
  if (showMs && Number.isFinite(Number(row.total_ms)) && row.total_ms !== null) parts.push(e(row.total_ms) + ' ms');
  if (showMs && Number.isFinite(Number(row.tls_ms)) && row.tls_ms !== null) parts.push('TLS ' + e(row.tls_ms) + ' ms');
  if (row.colo) parts.push('机房 ' + e(row.colo));
  if (row.error) parts.push('错误 ' + e(row.error));
  if (counts) parts.push('成功 ' + e(Number(row.successes ?? 0)) + '/' + e(Number(row.checks ?? 0)));
  parts.push('最近入口检查 ' + when);
  return '<p class="health-line">' + parts.join(' · ') + '</p>';
}

function healthMs(value, field) {
  if (value === undefined || value === null) return null;
  if (!Number.isInteger(value) || value < 0 || value > 600000)
    throw new PublicError('Invalid health report: ' + field, 400);
  return value;
}

// POST /health/report. 503 when NODE_HEALTH_SECRET is unset, 401 on a wrong
// secret, 413 on an oversized body, 400 on anything malformed (unknown
// fields included, so a report cannot smuggle hosts or credentials into the
// table), and at most one accepted report per minute per source (429),
// so the home and GitHub probers never rate-limit each other. Validation runs
// before the rate-limit hit and before any write, so a rejected report
// neither writes rows nor spends the minute. Unlike the protective page
// limits this fails closed: a missing rate_limits/node_health table is a
// 503 telling the operator to run schema.sql, not an unguarded write.
async function handleNodeHealthReport(request, db, cfg) {
  if (!cfg.nodeHealthSecret) throw new PublicError('Node health checks are not configured', 503);
  const auth = request.headers.get('Authorization') || '';
  const given = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (!given || !timingSafeEqual(given, cfg.nodeHealthSecret))
    throw new PublicError('Invalid node health secret', 401);
  if (Number(request.headers.get('Content-Length') || 0) > HEALTH_REPORT_MAX_BYTES)
    throw new PublicError('Health report too large', 413);
  const text = await request.text();
  if (encoder.encode(text).length > HEALTH_REPORT_MAX_BYTES)
    throw new PublicError('Health report too large', 413);
  let body;
  try { body = JSON.parse(text); } catch { throw new PublicError('Invalid health report JSON', 400); }
  if (!body || typeof body !== 'object' || Array.isArray(body)
    || Object.keys(body).some(k => k !== 'nodes' && k !== 'source')
    || !HEALTH_SOURCES.some(([source]) => source === body.source)
    || !Array.isArray(body.nodes) || !body.nodes.length || body.nodes.length > HEALTH_REPORT_MAX_NODES)
    throw new PublicError('Invalid health report', 400);
  const ids = await Promise.all(cfg.nodes.map(n => nodeHealthId(cfg.nodeHealthSecret, n, body.source)));
  const known = new Map(ids.map((id, i) => [id, cfg.nodes[i]]));
  const now = Date.now();
  const seen = new Set();
  const rows = body.nodes.map(entry => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)
      || Object.keys(entry).some(k => !HEALTH_FIELDS.has(k)))
      throw new PublicError('Invalid health report entry', 400);
    const node = known.get(String(entry.node_id || ''));
    if (!node || seen.has(entry.node_id)) throw new PublicError('Unknown or duplicate node in health report', 400);
    seen.add(entry.node_id);
    if (entry.status !== 'ok' && entry.status !== 'fail')
      throw new PublicError('Invalid health report: status', 400);
    const checked = entry.checked_ms;
    if (!Number.isInteger(checked) || checked < now - HEALTH_STALE_MS || checked > now + 300000)
      throw new PublicError('Invalid health report: checked_ms', 400);
    const colo = String(entry.colo || '');
    if (colo && !/^[A-Z]{3}$/.test(colo)) throw new PublicError('Invalid health report: colo', 400);
    const error = String(entry.error || '');
    // Short error codes only (timeout, ECONNRESET, http-403): no URLs, no
    // hosts, no UUIDs, and never a configured secret.
    if (error && (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(error)
      || /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i.test(error)
      || [cfg.nodeHealthSecret, cfg.adminPassword, cfg.uuid].some(v => v && error.includes(v))))
      throw new PublicError('Invalid health report: error', 400);
    if (entry.status === 'ok' && error) throw new PublicError('Invalid health report: error', 400);
    return { node_id: entry.node_id, country: String(node.country || '').toUpperCase(),
      status: entry.status, tls_ms: healthMs(entry.tls_ms, 'tls_ms'),
      total_ms: healthMs(entry.total_ms, 'total_ms'), colo, error, checked_ms: checked };
  });
  try {
    await checkRateLimit(db, 'health-report-' + body.source, 1, 60000);
    for (const r of rows) {
      await db.prepare(`INSERT INTO node_health (node_id, country, status, tls_ms, total_ms, colo, error, checked_ms, checks, successes)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
        ON CONFLICT(node_id) DO UPDATE SET country = excluded.country, status = excluded.status,
          tls_ms = excluded.tls_ms, total_ms = excluded.total_ms, colo = excluded.colo,
          error = excluded.error, checked_ms = excluded.checked_ms,
          checks = node_health.checks + 1, successes = node_health.successes + excluded.successes`)
        .bind(r.node_id, r.country, r.status, r.tls_ms, r.total_ms, r.colo, r.error, r.checked_ms,
          r.status === 'ok' ? 1 : 0).first();
    }
  } catch (error) { throw storageError(error); }
  return response(JSON.stringify({ ok: true, source: body.source, updated: rows.length }), 200, 'application/json; charset=utf-8');
}

// Display name for a node: country-flag base name plus live remaining traffic
// and expiry date when usage is available (e.g. `美国🇺🇸-1 | 剩99.85G/共100.00G | 2027-12-31`).
// Traffic is the account's shared quota, not a separate allowance per node.
// The values are current when the page is rendered. Without usage the plain
// base name is returned.
export function displayName(node, usage) {
  if (!usage) return node.name;
  const date = new Date(usage.expires).toISOString().slice(0, 10);
  return `${node.name} | 剩${(usage.remaining / GIB).toFixed(2)}G/共${(usage.total / GIB).toFixed(2)}G | ${date}`;
}

export function withDisplayNames(nodes, usage) {
  return nodes.map(n => ({ ...n, name: displayName(n, usage) }));
}

// Single-node subscription routes: n1..nN map to node indexes 0..N-1 (N = node count).
export function parseSingleNode(kind, count = DEFAULT_HOSTS.length) {
  const m = /^n(\d+)$/.exec(kind || '');
  if (!m) return -1;
  const i = Number(m[1]);
  return i >= 1 && i <= count ? i - 1 : -1;
}

function isSubscriptionKind(kind) {
  return SUBSCRIPTION_TYPES.has(kind) || /^n\d+$/.test(kind || '');
}

function directNodes(cfg, nodes) {
  return cfg.tlsOnly ? nodes.filter(n => n.tls) : nodes;
}

// Each statement is atomic across concurrent connections and Worker isolates.
// No automatic retry: an ambiguous write must not accidentally charge twice.
// `cfg.table` selects the billing table: 'traffic' for the owner, 'users' for
// buyers (their row is created at approval, so an UPDATE is enough there).
export async function charge(db, cfg, bytes) {
  if (Date.now() >= cfg.expires) throw new PublicError('Subscription expired', 403);
  if (!Number.isSafeInteger(bytes) || bytes < 0) throw new Error('Invalid byte count');
  if (!bytes) return;
  if (bytes > cfg.total) throw new PublicError('Quota exhausted', 403);
  if ((cfg.table || 'traffic') === 'users') {
    const row = await db.prepare(`UPDATE users SET used_bytes = used_bytes + ?
      WHERE uuid = ? AND status = 'active' AND used_bytes <= ? - ? RETURNING used_bytes`).bind(bytes, cfg.uuid, cfg.total, bytes).first();
    if (!row) {
      // Failure path only (the normal path stays one statement): a buyer
      // disabled mid-connection must not be told their quota ran out.
      const account = await db.prepare('SELECT status FROM users WHERE uuid = ?').bind(cfg.uuid).first();
      if (!account) throw new PublicError('Account not found', 403);
      if (account.status !== 'active') throw new PublicError('Account disabled', 403);
      throw new PublicError('Quota exhausted', 403);
    }
    return;
  }
  const row = await db.prepare(`INSERT INTO traffic (uuid, used_bytes, updated_at) VALUES (?, ?, ?)
    ON CONFLICT(uuid) DO UPDATE SET used_bytes = traffic.used_bytes + excluded.used_bytes,
    updated_at = excluded.updated_at WHERE traffic.used_bytes <= ? - excluded.used_bytes
    RETURNING used_bytes`).bind(cfg.uuid, bytes, Date.now(), cfg.total).first();
  if (!row) throw new PublicError('Quota exhausted', 403);
}

// Per-connection batched quota ledger. Usage is buffered in memory and flushed
// to D1 at FLUSH_BYTES or FLUSH_MS, whichever comes first, instead of one D1
// write per 64 KiB chunk. The D1 free tier allows 100k row writes/day, so
// per-chunk writes cap a tunnel at ~6.4 GiB/day and one D1 round-trip per chunk
// caps a single connection at ~1-3 MB/s; batching removes both ceilings.
// The flush still goes through charge()'s atomic conditional write, so the
// recorded usage never exceeds the cap. authorize() also refuses a chunk up
// front when the locally known usage already leaves no room for it, so in the
// common case the connection stops before the cap, not after it.
// `used` is the D1 used_bytes value as last confirmed by a flush (callers pass
// the usage read when the tunnel opened). `onFlushError` runs when a timer
// flush fails, e.g. a D1 outage, so the connection can be closed.
export class UsageLedger {
  constructor(db, cfg, used = 0, options = {}) {
    this.db = db;
    this.cfg = cfg;
    this.used = used;
    this.pending = 0;
    this.flushBytes = options.flushBytes ?? FLUSH_BYTES;
    this.flushMs = options.flushMs ?? FLUSH_MS;
    this.onFlushError = options.onFlushError || (() => {});
    this.timer = null;
    this.tail = Promise.resolve();
  }
  async authorize(n) {
    if (Date.now() >= this.cfg.expires) throw new PublicError('Subscription expired', 403);
    if (!Number.isSafeInteger(n) || n < 0) throw new Error('Invalid byte count');
    if (!n) return;
    if (this.used + this.pending + n > this.cfg.total) {
      await this.flush();
      if (this.used + n > this.cfg.total) throw new PublicError('Quota exhausted', 403);
    }
    this.pending += n;
    if (this.pending >= this.flushBytes) await this.flush();
    else this.armTimer();
  }
  armTimer() {
    if (this.timer !== null || this.flushMs <= 0) return;
    try {
      this.timer = setTimeout(() => {
        this.timer = null;
        this.flush().catch(error => { try { this.onFlushError(error); } catch {} });
      }, this.flushMs);
    } catch {}
  }
  clearTimer() {
    try { clearTimeout(this.timer); } catch {}
    this.timer = null;
  }
  // Flush pending usage with the same atomic conditional write as charge().
  // Flushes are serialized through `tail`: concurrent callers share one
  // in-flight write, and a later caller finds pending already 0. A failed
  // flush drops the pending bytes instead of retrying them, so they are never
  // charged twice; the caller still throws, so the connection is closed.
  flush() {
    const p = this.tail.then(async () => {
      if (!this.pending) return;
      const n = this.pending;
      this.pending = 0;
      await charge(this.db, this.cfg, n);
      this.used += n;
    });
    this.tail = p.catch(() => {});
    return p;
  }
}

const UUID_LOG_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
function redact(value, limit = 500) {
  return String(value ?? '').replace(UUID_LOG_RE, '<uuid>').slice(0, limit);
}

// Map storage failures to clear, non-secret messages. The original error is kept
// on .cause so logs still show the D1 diagnostic after the client message is replaced.
function storageError(error) {
  if (error instanceof PublicError) return error;
  const text = String(error?.message || error || '');
  let message = '';
  if (/no such table/i.test(text)) message = 'A D1 table is missing; run schema.sql on the bound database';
  else if (/D1_ERROR|SQLITE_|SQLITE |D1_TYPE|D1 /i.test(text)) message = 'D1 database error; check the D1 binding and its database';
  if (!message) return error;
  const wrapped = new PublicError(message, 503);
  wrapped.cause = error;
  return wrapped;
}

function logError(error, request, event = 'request_failed') {
  try {
    const known = error instanceof PublicError;
    let path = '';
    try { path = redact(new URL(request.url).pathname.replace(/^\/[^/]+/, '/<uuid>'), 300); } catch {}
    const cause = error?.cause;
    // Path, message, cause and stack are scrubbed of UUID-shaped strings.
    console.error(JSON.stringify({ event, known, path,
      name: error?.name, message: redact(error?.message || error),
      ...(cause ? { cause: redact(cause?.message || cause) } : {}),
      ...(known ? {} : { stack: redact(error?.stack, 2000) }) }));
  } catch {}
}

function errorResponse(error) {
  try {
    const known = error instanceof PublicError;
    const status = known ? error.status : 503;
    return response(known ? error.message : 'Service temporarily unavailable', status >= 400 && status <= 599 ? status : 503);
  } catch {
    return new Response('Service temporarily unavailable', { status: 503 });
  }
}

// HEAD must not carry a body. Copy the headers a GET would have sent.
function asHead(request, res) {
  try {
    if (!request || request.method !== 'HEAD' || !res || res.status === 101) return res;
    const headers = new Headers(res.headers);
    headers.delete('content-length');
    return new Response(null, { status: res.status, statusText: res.statusText, headers });
  } catch {
    return res || new Response('Service temporarily unavailable', { status: 503 });
  }
}

// D1 sessions keep quota reads on the primary; fall back to the plain binding if unsupported.
function database(env) {
  const d1 = env.D1;
  if (!d1 || typeof d1.prepare !== 'function') throw new PublicError('D1 binding required for quota enforcement; bind a D1 database named "D1"', 503);
  if (typeof d1.withSession !== 'function') return d1;
  try {
    const session = d1.withSession('first-primary');
    if (!session || typeof session.prepare !== 'function') return d1;
    return session;
  } catch (error) {
    const mapped = storageError(error);
    if (mapped instanceof PublicError) throw mapped;
    const wrapped = new PublicError('D1 database error; check the D1 binding and its database', 503);
    wrapped.cause = error;
    throw wrapped;
  }
}

async function handleRequest(request, env, ctx) {
  if (!env || typeof env !== 'object') throw new PublicError('Worker environment unavailable', 503);
  const url = new URL(request.url);
  const ws = request.method === 'GET' && request.headers.get('Upgrade')?.toLowerCase() === 'websocket';
  if ((request.method === 'GET' || request.method === 'HEAD') && url.pathname === '/' && !ws) {
    return new Response(null, { status: 302, headers: { Location: '/buy', 'Cache-Control': 'no-store' } });
  }
  const cfg = readConfig(env);
  const parts = url.pathname.split('/');
  // Public purchase routes and static payment QR images (no UUID in the path).
  if (parts[1] === 'buy' || parts[1] === 'order' || parts[1] === 'payment-qr') {
    if (ws) return response('Not found', 404);
    return handlePublic(request, env, cfg, url, parts);
  }
  // Node health report from the external prober (secret in the Authorization
  // header, never in the URL). Checked before the UUID routes.
  if (parts[1] === 'health' && parts[2] === 'report' && parts.length === 3) {
    if (ws) return response('Not found', 404);
    if (request.method !== 'POST') return response('Method not allowed', 405, undefined, { Allow: 'POST' });
    return handleNodeHealthReport(request, database(env), cfg);
  }
  const kind = parts[2] || '';
  // Admin lives under the owner UUID and is checked before the GET/HEAD gate
  // so POST actions are reachable. Any other UUID gets a plain 404.
  if (kind === 'admin') {
    if (parts.length < 2 || !equalUUID(parts[1], cfg.uuid)) return response('Not found', 404);
    return handleAdmin(request, env, cfg, url, parts);
  }
  if (request.method !== 'GET' && request.method !== 'HEAD'
    && !(request.method === 'POST' && kind === 'rotate' && parts.length === 3))
    return response('Method not allowed', 405, undefined, { Allow: 'GET, HEAD' });
  if (ws) {
    // A tunnel carries no UUID in its URL; the user is resolved from the
    // VLESS header inside openTunnel, so no quota check happens here.
    if (url.pathname !== '/' && url.pathname !== '/ws') return response('Not found', 404); // Client-supplied ProxyIP overrides are deliberately removed.
    if (!ctx || typeof ctx.waitUntil !== 'function') throw new PublicError('Execution context unavailable', 503);
    return openTunnel(request, cfg, database(env), ctx);
  }
  if (parts.length < 2 || !UUID_RE.test(parts[1])) return response('Not found', 404);
  // Subscription links are permanently disabled for every account. Return
  // 410 before any account lookup so old client subscriptions fail clearly
  // and this route reveals nothing about whether a UUID exists.
  if ((parts.length === 3 && isSubscriptionKind(kind))
    || (kind === 'qr' && parts.length === 4 && isSubscriptionKind(parts[3])))
    return response('Subscription links disabled', 410);
  if (kind === 'qr') return response('Not found', 404);
  const db = database(env);
  let account;
  try { account = await resolveAccount(db, cfg, parts[1].toLowerCase()); } catch (error) { throw storageError(error); }
  if (!account) {
    await auditLog(db, 'bad_uuid', parts[1].toLowerCase(), 'unknown UUID', clientIP(request), clientIP(request));
    return response('Not found', 404);
  }
  const usage = accountUsage(account);
  const rcfg = effectiveConfig(cfg, account);
  // Buyer self-service UUID rotation: POST /<uuid>/rotate. The owner UUID
  // cannot rotate here (it lives in env); see handleSelfRotate.
  if (kind === 'rotate' && parts.length === 3) {
    if (request.method !== 'POST') return response('Method not allowed', 405, undefined, { Allow: 'POST' });
    return handleSelfRotate(request, db, cfg, account, url);
  }
  if (parts.length > 3 || (kind && kind !== 'usage')) return response('Not found', 404);
  if (kind === 'usage') return response(JSON.stringify(usage), 200, 'application/json; charset=utf-8');
  // The status page stays inspectable when the account is unusable.
  const blocked = account.status !== 'active' ? 'Account disabled'
    : usage.expired ? 'Subscription expired' : usage.exhausted ? 'Quota exhausted' : null;
  if (usage.exhausted && account.status === 'active' && !usage.expired)
    await auditLog(db, 'quota_block', account.uuid, 'quota exhausted', clientIP(request), account.uuid);
  // Buyer observability (owner exempt): an hourly usage mark for the spike
  // flag, and the IP/region binding. This used to run on subscription
  // fetches; the direct-node status page is now the buyer's entry point.
  // Both are best-effort and never throw.
  if (!blocked && account.source === 'user') {
    await recordUsageMark(db, account.uuid, account.used);
    await recordIpBinding(db, account.uuid, clientIP(request), clientCountry(request));
  }
  const displayNodes = withDisplayNames(directNodes(rcfg, rcfg.nodes), usage);
  const health = await getNodeHealth(db, cfg, rcfg.nodes);
  return renderPage(rcfg, usage, url.origin, displayNodes, account.status !== 'active' ? '已停用' : null, account, health);
}

// ---- Buyer self-service UUID rotation (POST /<uuid>/rotate) ----
// Buyer self-service UUID rotation: POST /<uuid>/rotate. The owner UUID
// cannot rotate here (it lives in env). Limited to once per
// ROTATE_INTERVAL_DAYS (default 30) and to a few attempts per hour, so it
// cannot be spammed. Returns a page showing the new UUID and status-page entry.
async function handleSelfRotate(request, db, cfg, account, url) {
  const e = escapeHTML;
  if (account.source !== 'user') throw new PublicError('The owner UUID cannot be rotated here', 403);
  const ip = clientIP(request);
  try {
    await checkRateLimit(db, 'rotate:' + account.uuid, 3, 3600000);
  } catch (error) {
    if (error instanceof PublicError && error.status === 429) throw error;
  }
  const intervalMs = cfg.rotateIntervalDays * 86400000;
  let meta = null;
  try { meta = await db.prepare('SELECT rotated_ms FROM user_meta WHERE uuid = ?').bind(account.uuid).first(); } catch {}
  const last = Number(meta?.rotated_ms ?? 0);
  if (last && Date.now() - last < intervalMs) {
    const days = Math.ceil((intervalMs - (Date.now() - last)) / 86400000);
    throw new PublicError('UUID rotation is limited to once per ' + cfg.rotateIntervalDays + ' days; please try again in ' + days + ' day(s)', 429);
  }
  let next;
  try { next = await rotateUserUuid(db, account.uuid); } catch (error) { throw storageError(error); }
  await auditLog(db, 'self_rotate', account.uuid, 'rotated to ' + next.slice(0, 8) + '…', ip);
  const statusPage = url.origin + '/' + next;
  return simplePage('UUID 已轮换', `<section><p>旧 UUID 已立即失效，请打开新的节点页重新复制直接节点。</p>
  <label>新 UUID</label><input readonly value="${e(next)}">
  <label>新节点页</label><input readonly value="${e(statusPage)}">
  <p><small>下次轮换需间隔 ${cfg.rotateIntervalDays} 天。</small></p></section>`, "'self'");
}

// ---- Public purchase pages (no UUID in the path) ----
// Minimal page shell for form pages (no JavaScript). img-src allows https so
// the merchant's 收款码 image can be hosted anywhere; form-action is self.
function simplePage(title, body, imgSrc = "'none'", cspExtra = '', pageClass = '') {
  const html = [
    '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>',
    escapeHTML(title),
    '</title><style>',
    '*{box-sizing:border-box}',
    ':root{color-scheme:light}',
    'body{min-height:100vh;font:16px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;background:#f4f7fb;color:#172437}',
    'main{width:calc(100% - 32px);max-width:720px;margin:clamp(16px,4vw,36px) auto;padding:0 0 24px}',
    'main>h1{margin:0 0 18px;font-size:clamp(1.55rem,4vw,2rem);line-height:1.2;letter-spacing:-.02em}',
    'section{background:#fff;padding:clamp(16px,3vw,24px);border:1px solid #e1e8f0;border-radius:16px;margin:16px 0;box-shadow:0 8px 24px #1724370a}',
    'h2{font-size:1.15rem;line-height:1.3;margin:0 0 12px}',
    'small{color:#526273}',
    'label{display:block;margin-top:12px;font-weight:600}',
    'input:not([type=hidden]),select{display:block;width:100%;min-height:44px;padding:10px 12px;border:1px solid #bcc8d7;border-radius:8px;background:#fff;color:inherit;font:inherit}',
    'input[type=radio]{display:inline-block;width:auto;min-height:0;margin-right:6px;accent-color:#145ad3}',
    'button{min-height:44px;padding:10px 16px;border:0;border-radius:9px;background:#145ad3;color:#fff;cursor:pointer;font:inherit;font-weight:650;transition:background-color .15s,transform .15s}',
    'button:hover{background:#0e49b2;transform:translateY(-1px)}',
    'a{color:#145ad3}',
    ':focus-visible{outline:3px solid #60a5fa;outline-offset:3px}',
    'table{width:100%;border-collapse:collapse}',
    'td,th{border-bottom:1px solid #e3e9f0;padding:10px 8px;text-align:left;vertical-align:top}',
    '.table-wrap{overflow:auto;overscroll-behavior-x:contain;border:1px solid #e3e9f0;border-radius:10px}',
    '.qr{border:2px dashed #bcc8d7;border-radius:12px;padding:20px;text-align:center;color:#526273}',
    '.qr-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,260px),1fr));gap:14px;margin:18px 0}',
    '.qr-card{min-width:0;border:1px solid #dce5ef;border-radius:12px;padding:14px;background:#f8fafc;text-align:center}',
    '.qr-card h2,.qr-extra h2{margin:0 0 8px;font-size:1.05rem}',
    '.qr-card img{display:block;width:100%;max-width:320px;max-height:420px;object-fit:contain;margin:0 auto;border-radius:8px}',
    '.qr-extra{margin-top:14px}',
    '.qr img{display:block;max-width:260px;width:100%;height:auto;margin:10px auto 0}',
    'details{margin:8px 0}',
    'summary{cursor:pointer;color:#145ad3;font-weight:600}',
    '.admin main{max-width:1200px}',
    '.admin-head{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:18px 22px;background:#10243d;color:#fff;border-radius:16px}',
    '.admin-head .admin-brand{margin:0;color:#fff;font-size:1.1rem;font-weight:750}',
    '.admin-head p{margin:3px 0 0;color:#d4dfeb;font-size:13px}',
    '.admin-nav{display:flex;gap:8px;flex-wrap:wrap;margin:14px 0 20px}',
    '.admin-nav a{display:inline-flex;align-items:center;min-height:44px;text-decoration:none;color:#33465d;background:#fff;border:1px solid #dbe3ed;border-radius:9px;padding:8px 15px;font-weight:650}',
    '.admin-nav a[aria-current=page]{background:#145ad3;border-color:#145ad3;color:#fff}',
    '.admin-section{background:#fff;padding:20px;border:1px solid #e1e8f0;border-radius:14px;margin:14px 0;box-shadow:0 8px 24px #1724370a}',
    '.admin-section h2{font-size:16px;margin:0 0 12px}',
    '.metric-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:14px 0}',
    '.metric{background:#fff;border:1px solid #e0e7f0;border-radius:12px;padding:16px}',
    '.metric span{display:block;color:#526273;font-size:13px}',
    '.metric strong{display:block;color:#172437;font-size:24px;margin-top:4px}',
    '.table-wrap:focus-visible{outline:3px solid #60a5fa;outline-offset:3px}',
    '.admin table{min-width:860px}',
    '.admin th{background:#f6f8fb;color:#526273;font-size:13px;position:sticky;top:0}',
    '.admin td{font-size:14px}',
    '.admin tr:hover td{background:#f8fbff}',
    '.admin form{white-space:nowrap}',
    '.admin form button{min-height:38px;margin:3px 4px;padding:7px 10px;font-size:13px}',
    '.admin .muted{color:#d4dfeb}',
    '.health-line{margin:6px 0 12px;color:#526273;font-size:.9rem}',
    '.admin-warning{background:#fff4e5;border:1px solid #e8a13a;color:#6b3d00;border-radius:12px;padding:14px 16px;margin:14px 0;font-weight:650}',
    '@media(max-width:700px){main{width:calc(100% - 24px);margin:14px auto;padding-bottom:18px}.admin main{margin:14px auto}.admin-head{align-items:flex-start;flex-direction:column;padding:16px}.admin-section{padding:14px}.admin-nav a{padding:8px 11px}.metric-grid{grid-template-columns:repeat(auto-fit,minmax(140px,1fr))}.metric strong{font-size:20px}}',
    '@media(prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;transition-duration:.01ms!important}}',
    '</style></head><body class="',
    escapeHTML(pageClass),
    '"><main><h1>',
    escapeHTML(title),
    '</h1>',
    body,
    '</main></body></html>'
  ].join('');
  return response(html, 200, 'text/html; charset=utf-8', {
    'Content-Security-Policy': "default-src 'none'; img-src " + imgSrc + "; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'" + (cspExtra ? '; ' + cspExtra : '')
  });
}

function adminPage(title, active, body, cfg) {
  const warning = cfg && !cfg.adminPassword
    ? '<p class="admin-warning" role="alert">尚未设置 ADMIN 管理员密码：后台目前只靠 URL 里的站长 UUID 保护。请在 Cloudflare Worker 设置中添加 ADMIN（建议用密钥类型），设置后后台还需要登录密码。</p>'
    : '';
  const nav = [['users', '用户管理'], ['orders', '订单管理'], ['nodes', '节点健康'], ['audit', '审计日志']]
    .map(([key, label]) => '<a href="' + key + '"' + (key === active ? ' aria-current="page"' : '') + '>' + label + '</a>').join('');
  const shell = '<header class="admin-head"><div><p class="admin-brand">cf-worker-quota</p><p>站长控制台 · ' + escapeHTML(title) + '</p></div><span class="muted">Cloudflare Worker</span></header><nav class="admin-nav" aria-label="管理导航">' + nav + '</nav>' + warning + body;
  return simplePage(title, shell, "'none'", '', 'admin');
}

function adminMetrics(items) {
  return `<div class="metric-grid">${items.map(([label, value]) => `<div class="metric"><span>${escapeHTML(label)}</span><strong>${escapeHTML(String(value))}</strong></div>`).join('')}</div>`;
}

function redirect303(location) {
  return new Response(null, { status: 303, headers: { Location: location, 'Cache-Control': 'no-store' } });
}

async function handlePublic(request, env, cfg, url, parts) {
  if (parts[1] === 'payment-qr') {
    if (parts.length !== 3 || !['alipay.jpg', 'wechat.jpg'].includes(parts[2])) return response('Not found', 404);
    if (request.method !== 'GET' && request.method !== 'HEAD') return response('Method not allowed', 405, undefined, { Allow: 'GET, HEAD' });
    return paymentQrResponse(request, env, parts[2] === 'alipay.jpg' ? 'alipay' : 'wechat');
  }
  if (parts[1] === 'buy') {
    if (parts.length === 2 && request.method === 'GET') return renderBuyPage(cfg, url);
    if (parts.length === 3 && parts[2] === 'order' && request.method === 'POST') return createOrderEndpoint(request, cfg, database(env), url);
    if (parts.length === 2 || (parts.length === 3 && parts[2] === 'order')) return response('Method not allowed', 405, undefined, { Allow: 'GET, POST' });
    return response('Not found', 404);
  }
  if (parts[1] === 'order') {
    if (parts.length === 3 && request.method === 'GET') return renderOrderPage(request, cfg, database(env), url, parts[2]);
    if (parts.length === 3) return response('Method not allowed', 405, undefined, { Allow: 'GET' });
    return response('Not found', 404);
  }
  return response('Not found', 404);
}

// /buy step 1: pick a plan and a country (GET form). Step 2 (plan + country in
// the query): show the amount and the 收款码, then the "我已付款" form.
async function paymentQrResponse(request, env, provider) {
  if (!env.ASSETS) return response('Payment images unavailable', 503);
  const assetRequest = new Request(new URL(`/payment-qr/${provider}.jpg`, request.url), { method: 'GET' });
  const asset = await env.ASSETS.fetch(assetRequest);
  if (!asset.ok) return response('Not found', 404);
  const bytes = await asset.arrayBuffer();
  return new Response(request.method === 'HEAD' ? null : bytes, {
    status: 200,
    headers: {
      'Content-Type': 'image/jpeg',
      'Cache-Control': 'public, max-age=3600',
      'Content-Length': String(bytes.byteLength)
    }
  });
}

function renderBuyPage(cfg, url) {
  const e = escapeHTML;
  const countries = nodeCountries(cfg.nodes);
  if (!countries.length) return simplePage('购买流量', `<section><p>暂无可选国家，请稍后再试。</p></section>`);
  const planIndex = Number(url.searchParams.get('plan'));
  const countryCode = String(url.searchParams.get('country') || '').trim().toUpperCase();
  const plan = Number.isInteger(planIndex) ? cfg.plans[planIndex] : undefined;
  const country = countries.find(c => c.code === countryCode) || null;
  if (plan && country) {
    const qr = `<div class="qr-grid" aria-label="选择支付方式">
      <article class="qr-card"><h2>支付宝</h2><img src="/payment-qr/alipay.jpg" alt="支付宝收款码"></article>
      <article class="qr-card"><h2>微信支付</h2><img src="/payment-qr/wechat.jpg" alt="微信支付收款码"></article>
    </div>` + (cfg.payQrUrl
      ? `<div class="qr qr-extra"><h2>备用收款码</h2><img src="${e(cfg.payQrUrl)}" alt="备用收款码"></div>`
      : '');
    // Turnstile widget, only when a site key is set. Its script and iframe
    // need their origins in the page CSP (passed as cspExtra).
    const turnstile = cfg.turnstileSiteKey
      ? `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script><div class="cf-turnstile" data-sitekey="${e(cfg.turnstileSiteKey)}"></div>`
      : '';
    return simplePage('付款', `<section><p>套餐：${e(plan.label)} · ${plan.traffic_gb}G / ${plan.days}天<br>国家：${e(country.label)}<br>应付金额：<strong>¥${plan.price_cny}</strong></p><p><small>请按上方金额付款。流量与有效期自商家确认开通时起算。</small></p>${qr}
    <form method="post" action="/buy/order"><input type="hidden" name="plan" value="${cfg.plans.indexOf(plan)}"><input type="hidden" name="country" value="${country.code}">
    <label>交易单号（可选，填微信/支付宝付款后的单号方便核对）<input name="buyer_txn" maxlength="128" autocomplete="off"></label>
    ${turnstile}
    <button type="submit">我已付款</button></form><p><a href="/buy">重新选择</a></p></section>`, "'self' https:",
    turnstile ? 'script-src https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com' : '');
  }
  const planOptions = cfg.plans.map((p, i) => `<label><input type="radio" name="plan" value="${i}"${i === 0 ? ' checked' : ''}> ${e(p.label)} · ${p.traffic_gb}G / ${p.days}天 · ¥${p.price_cny}</label>`).join('');
  const countryOptions = countries.map(c => `<option value="${c.code}">${e(c.label)}</option>`).join('');
  return simplePage('购买流量', `<section><form method="get" action="/buy"><p>选择套餐：</p>${planOptions}
  <label>国家<select name="country">${countryOptions}</select></label>
  <button type="submit">查看收款码</button></form><p><small>流量与有效期自商家确认开通时起算；国家不加价。</small></p></section>`);
}

async function createOrderEndpoint(request, cfg, db, url) {
  let form;
  try { form = await request.formData(); } catch { throw new PublicError('Invalid form data', 400); }
  const planIndex = Number(form.get('plan'));
  const country = String(form.get('country') || '').trim().toUpperCase();
  const buyerTxn = String(form.get('buyer_txn') || '').trim().slice(0, 128);
  const plan = Number.isInteger(planIndex) ? cfg.plans[planIndex] : undefined;
  if (!plan) throw new PublicError('Invalid plan', 400);
  if (!nodeCountries(cfg.nodes).some(c => c.code === country)) throw new PublicError('Invalid country', 400);
  // Order rate limit per IP (a missing rate_limits table fails open).
  try {
    await checkRateLimit(db, 'buy:' + clientIP(request), cfg.orderLimit, cfg.orderWindowMs);
  } catch (error) {
    if (error instanceof PublicError && error.status === 429) throw error;
  }
  // Turnstile human verification, enforced only when the secret key is set.
  if (cfg.turnstileSecretKey) await verifyTurnstile(cfg, String(form.get('cf-turnstile-response') || ''));
  let id;
  try { id = await createOrderRow(db, plan, country, buyerTxn); } catch (error) { throw storageError(error); }
  return redirect303('/order/' + id);
}

// Verify a Turnstile token against Cloudflare's siteverify endpoint.
// Only called when TURNSTILE_SECRET_KEY is set; otherwise skipped entirely.
async function verifyTurnstile(cfg, token) {
  if (!token) throw new PublicError('Please complete the human verification', 400);
  let res;
  try {
    res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ secret: cfg.turnstileSecretKey, response: token })
    });
  } catch {
    throw new PublicError('Human verification is temporarily unavailable; please retry', 503);
  }
  let data = null;
  try { data = await res.json(); } catch { /* fall through to the failure below */ }
  if (!data?.success) throw new PublicError('Human verification failed; please retry', 400);
}

async function renderOrderPage(request, cfg, db, url, orderId) {
  const e = escapeHTML;
  // The order id is a bearer credential: cap lookups per IP before touching
  // the orders table, so enumeration is slow while a buyer refreshing the
  // page while waiting for approval stays well under the default 60/hour.
  // Like the other protective limits, a missing rate_limits table fails open.
  try {
    await checkRateLimit(db, 'order-page:' + clientIP(request), cfg.orderPageLimit, cfg.orderPageWindowMs);
  } catch (error) {
    if (error instanceof PublicError && error.status === 429) throw error;
  }
  let order;
  try { order = await getOrder(db, orderId); } catch (error) { throw storageError(error); }
  if (!order) return response('Not found', 404);
  const head = `<section><p>订单号：${e(order.id)}<br>套餐：${e(order.plan_label)} · ${order.traffic_gb}G / ${order.days}天<br>国家：${e(countryLabel(order.country))}<br>金额：¥${order.amount_cny}${order.buyer_txn ? '<br>交易单号：' + e(order.buyer_txn) : ''}<br>下单时间：${e(new Date(order.created_ms).toISOString())}</p>`;
  if (order.status === 'pending')
    return simplePage('订单待确认', head + `<p><strong>等待商家确认收款。</strong></p><p><small>请保留此页面；商家确认后刷新即可看到直接节点。</small></p></section>`);
  if (order.status === 'rejected')
    return simplePage('订单未通过', head + `<p><strong>订单未通过审核。</strong></p><p><small>如有疑问请联系商家。</small></p></section>`);
  let account = null;
  try { account = order.uuid ? await resolveAccount(db, cfg, order.uuid) : null; } catch (error) { throw storageError(error); }
  if (!account) return simplePage('订单已开通', head + `<p>账号未找到，请联系商家。</p></section>`);
  const usage = accountUsage(account);
  const rcfg = effectiveConfig(cfg, account);
  const nodes = withDisplayNames(directNodes(rcfg, rcfg.nodes), usage);
  const health = await getNodeHealth(db, cfg, rcfg.nodes);
  const nodeLinks = nodes.map(n => `<label>${e(n.name)} · 节点</label><input readonly value="${e(vlessURI(rcfg, url.hostname, n))}">${healthLine(health.get(nodeHealthKey(n)), { showMs: false })}`).join('');
  return simplePage('订单已开通', head + `<p><strong>已开通：</strong>剩余 ${(usage.remaining / GIB).toFixed(2)}G / 共 ${(usage.total / GIB).toFixed(2)}G · 到期 ${e(new Date(account.expires).toISOString().slice(0, 10))}</p>
  ${nodeLinks || '<p>该国家暂无可用节点，请联系商家。</p>'}</section>`);
}

// ---- Admin (owner UUID only) ----
// Admin second password (ADMIN env var). When unset, the owner UUID alone
// is enough (current behaviour). When set, GET pages need a session cookie
// (set by the login form); POST actions also accept the password as a form
// field, so curl-style calls keep working. The password is never in a URL.
async function adminSessionToken(cfg) {
  const hash = await crypto.subtle.digest('SHA-256', encoder.encode(cfg.adminPassword + ':' + cfg.uuid));
  return Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, '0')).join('');
}

async function adminAuthed(request, cfg) {
  if (!cfg.adminPassword) return true;
  const cookie = request.headers.get('Cookie') || '';
  const m = /(?:^|;\s*)admin_session=([^;]+)/.exec(cookie);
  if (!m) return false;
  return timingSafeEqual(m[1], await adminSessionToken(cfg));
}

// For POST actions: the session cookie, or the password form field.
async function requireAdmin(request, cfg, form) {
  if (!cfg.adminPassword) return;
  if (await adminAuthed(request, cfg)) return;
  const pw = String(form?.get?.('password') || '');
  if (pw && timingSafeEqual(pw, cfg.adminPassword)) return;
  throw new PublicError('Admin password required', 403);
}

function renderAdminLogin() {
  return simplePage('管理员登录', `<section><form method="post" action="login">
  <label>管理员密码<input type="password" name="password" autocomplete="current-password"></label>
  <button type="submit">登录</button></form></section>`);
}

async function adminLogin(request, cfg, url) {
  let form;
  try { form = await request.formData(); } catch { throw new PublicError('Invalid form data', 400); }
  const pw = String(form.get('password') || '');
  if (!pw || !timingSafeEqual(pw, cfg.adminPassword)) throw new PublicError('Admin password incorrect', 403);
  const res = redirect303('/' + cfg.uuid + '/admin/users');
  res.headers.set('Set-Cookie', `admin_session=${await adminSessionToken(cfg)}; HttpOnly; Path=/${cfg.uuid}/admin; SameSite=Lax; Max-Age=86400`);
  return res;
}

async function handleAdmin(request, env, cfg, url, parts) {
  const sub = parts[3] || '';
  const db = database(env);
  if (cfg.adminPassword) {
    if (sub === 'login' && parts.length === 4) {
      if (request.method === 'GET') return renderAdminLogin();
      if (request.method === 'POST') return adminLogin(request, cfg, url);
      return response('Method not allowed', 405, undefined, { Allow: 'GET, POST' });
    }
    // GET pages need the session cookie; POST actions also accept the
    // password as a form field (checked by the action handler).
    if (request.method === 'GET' && !await adminAuthed(request, cfg))
      return redirect303('/' + cfg.uuid + '/admin/login');
  }
  if (sub === 'users' && parts.length === 4) {
    if (request.method === 'GET') {
      let rows;
      try { ({ results: rows } = await db.prepare('SELECT uuid, total_bytes, used_bytes, expires_ms, country, status, created_ms FROM users ORDER BY created_ms DESC').bind().all()); } catch (error) { throw storageError(error); }
      return renderAdminUsers(rows || [], db, cfg);
    }
    if (request.method === 'POST') return adminUserAction(request, db, cfg, url);
    return response('Method not allowed', 405, undefined, { Allow: 'GET, POST' });
  }
  if (sub === 'orders' && parts.length === 4) {
    if (request.method === 'GET') {
      let rows;
      try { ({ results: rows } = await db.prepare('SELECT id, plan_label, traffic_gb, days, price_cny, amount_cny, country, status, buyer_txn, created_ms, activated_ms, uuid FROM orders ORDER BY created_ms DESC').bind().all()); } catch (error) { throw storageError(error); }
      return renderAdminOrders(rows || [], url.pathname, cfg);
    }
    if (request.method === 'POST') return adminOrderAction(request, db, cfg, url);
    return response('Method not allowed', 405, undefined, { Allow: 'GET, POST' });
  }
  if (sub === 'nodes' && parts.length === 4) {
    if (request.method === 'GET') return renderAdminNodes(db, cfg);
    return response('Method not allowed', 405, undefined, { Allow: 'GET' });
  }
  if (sub === 'audit' && parts.length === 4) {
    if (request.method === 'GET') {
      let rows;
      try { ({ results: rows } = await db.prepare('SELECT id, ts, kind, uuid, detail, ip FROM audit_log ORDER BY ts DESC, id DESC LIMIT 100').bind().all()); } catch (error) { throw storageError(error); }
      return renderAdminAudit(rows || [], cfg);
    }
    return response('Method not allowed', 405, undefined, { Allow: 'GET' });
  }
  return response('Not found', 404);
}

// The users list also shows the two flags (usage spike, IP/region change)
// and the per-user actions. UUIDs are still shown truncated; actions
// identify a user by a 12-char prefix, resolved by findUserByPrefix.
async function renderAdminUsers(rows, db, cfg) {
  const e = escapeHTML;
  const enriched = [];
  for (const r of rows) {
    const spike = await isUsageSpike(db, r, cfg.spikeThreshold, cfg.spikeWindowMs);
    const binding = await getIpBinding(db, String(r.uuid));
    const ipChanged = !!(binding && binding.first_country && binding.last_country && binding.first_country !== binding.last_country);
    enriched.push({ ...r, spike, ipChanged, binding });
  }
  const body = enriched.length ? `<section class="admin-section"><h2>客户列表</h2><div class="table-wrap" role="region" tabindex="0" aria-label="数据表格，可横向滚动"><table><tr><th>UUID</th><th>国家</th><th>额度</th><th>已用</th><th>剩余</th><th>到期</th><th>状态</th><th>提醒</th><th>操作</th></tr>${enriched.map(r => {
    const total = Number(r.total_bytes), used = Number(r.used_bytes ?? 0);
    const prefix = String(r.uuid).slice(0, 12);
    const warn = [];
    if (r.spike) warn.push('用量激增');
    if (r.ipChanged) warn.push('IP/地区变化' + (r.binding ? `（${e(r.binding.first_country || '?')}→${e(r.binding.last_country || '?')}）` : ''));
    const action = r.status === 'active'
      ? `<form method="post" action="users" style="display:inline"><input type="hidden" name="prefix" value="${e(prefix)}"><input type="hidden" name="action" value="rotate"><button type="submit">轮换UUID</button></form> <form method="post" action="users" style="display:inline"><input type="hidden" name="prefix" value="${e(prefix)}"><input type="hidden" name="action" value="disable"><button type="submit">停用</button></form>`
      : `<form method="post" action="users" style="display:inline"><input type="hidden" name="prefix" value="${e(prefix)}"><input type="hidden" name="action" value="enable"><button type="submit">启用</button></form>`;
    return `<tr><td>${e(String(r.uuid).slice(0, 8))}…</td><td>${e(countryLabel(r.country))}</td><td>${(total / GIB).toFixed(2)}G</td><td>${(used / GIB).toFixed(2)}G</td><td>${(Math.max(0, total - used) / GIB).toFixed(2)}G</td><td>${e(new Date(Number(r.expires_ms)).toISOString().slice(0, 10))}</td><td>${e(r.status)}</td><td>${e(warn.join('；'))}</td><td>${action}</td></tr>`;
  }).join('')}</table></div></section>` : `<section class="admin-section"><p>暂无用户。</p></section>`;
  const active = enriched.filter(r => r.status === 'active').length;
  const remaining = enriched.reduce((sum, r) => sum + Math.max(0, Number(r.total_bytes) - Number(r.used_bytes ?? 0)), 0);
  return adminPage('用户管理', 'users', adminMetrics([['用户总数', enriched.length], ['正常用户', active], ['剩余总流量', (remaining / GIB).toFixed(2) + ' GB']]) + body, cfg);
}

function renderAdminOrders(rows, path, cfg) {
  const e = escapeHTML;
  const body = rows.length ? `<section class="admin-section"><h2>订单列表</h2><div class="table-wrap" role="region" tabindex="0" aria-label="数据表格，可横向滚动"><table><tr><th>订单号</th><th>套餐</th><th>国家</th><th>金额</th><th>交易单号</th><th>状态</th><th>下单时间</th><th>操作</th></tr>${rows.map(r => {
    const action = r.status === 'pending'
      ? `<form method="post" action="${e(path)}" style="display:inline"><input type="hidden" name="id" value="${e(r.id)}"><input type="hidden" name="action" value="approve"><button type="submit">通过</button></form> <form method="post" action="${e(path)}" style="display:inline"><input type="hidden" name="id" value="${e(r.id)}"><input type="hidden" name="action" value="reject"><button type="submit">拒绝</button></form>`
      : `<a href="/order/${e(r.id)}">查看</a>`;
    return `<tr><td>${e(r.id)}</td><td>${e(r.plan_label)} · ${r.traffic_gb}G/${r.days}天</td><td>${e(countryLabel(r.country))}</td><td>¥${r.amount_cny}</td><td>${e(r.buyer_txn || '')}</td><td>${e(r.status)}</td><td>${e(new Date(Number(r.created_ms)).toISOString().slice(0, 10))}</td><td>${action}</td></tr>`;
  }).join('')}</table></div></section>` : `<section class="admin-section"><p>暂无订单。</p></section>`;
  const pending = rows.filter(r => r.status === 'pending').length;
  const approved = rows.filter(r => r.status === 'active').length;
  return adminPage('订单管理', 'orders', adminMetrics([['订单总数', rows.length], ['待处理', pending], ['已开通', approved]]) + body, cfg);
}

// All configured nodes with their latest health. Names and countries only:
// no host or port, so the page adds nothing an attacker could aim at beyond
// what the configuration already holds. Unconfigured / missing table simply
// shows 未检查 for every node.
async function renderAdminNodes(db, cfg) {
  const e = escapeHTML;
  const health = await getNodeHealth(db, cfg, cfg.nodes);
  const rows = cfg.nodes.map(n => ({ node: n, row: health.get(nodeHealthKey(n)) }));
  const fresh = rows.filter(r => r.row && Date.now() - Number(r.row.checked_ms) <= HEALTH_STALE_MS);
  const body = `<section class="admin-section"><h2>节点健康</h2><div class="table-wrap" role="region" tabindex="0" aria-label="数据表格，可横向滚动"><table><tr><th>节点</th><th>国家</th><th>健康状态</th></tr>${rows.map(({ node, row }) =>
    `<tr><td>${e(node.name)}</td><td>${e(countryLabel(node.country))}</td><td>${healthLine(row, { counts: true })}</td></tr>`).join('')}</table></div></section>`;
  return adminPage('节点健康', 'nodes', adminMetrics([['节点总数', rows.length],
    ['24 小时内正常', fresh.filter(r => r.row.status === 'ok').length],
    ['24 小时内异常', fresh.filter(r => r.row.status === 'fail').length]]) + body, cfg);
}

function renderAdminAudit(rows, cfg) {
  const e = escapeHTML;
  const body = rows.length ? `<section class="admin-section"><h2>最近 100 条记录</h2><div class="table-wrap" role="region" tabindex="0" aria-label="数据表格，可横向滚动"><table><tr><th>时间</th><th>事件</th><th>UUID</th><th>详情</th><th>IP</th></tr>${rows.map(r => `<tr><td>${e(new Date(Number(r.ts)).toISOString().slice(0, 19).replace('T', ' '))}</td><td>${e(r.kind)}</td><td>${r.uuid ? e(String(r.uuid).slice(0, 8)) + '…' : ''}</td><td>${e(r.detail || '')}</td><td>${e(r.ip || '')}</td></tr>`).join('')}</table></div></section>` : `<section class="admin-section"><p>暂无审计记录。</p></section>`;
  return adminPage('审计日志', 'audit', adminMetrics([['记录数', rows.length], ['显示范围', '最近 100 条']]) + body, cfg);
}

// Admin user actions: rotate (one-click UUID rotation), disable / enable.
// Identifies the user by the 12-char prefix from the list page. Rotation
// renders the new UUID directly (the admin must copy it to the buyer);
// disable/enable redirect back to the list.
async function adminUserAction(request, db, cfg, url) {
  let form;
  try { form = await request.formData(); } catch { throw new PublicError('Invalid form data', 400); }
  await requireAdmin(request, cfg, form);
  const action = String(form.get('action') || '');
  const prefix = String(form.get('prefix') || '').trim();
  const ip = clientIP(request);
  let uuid = null;
  try { uuid = await findUserByPrefix(db, prefix); } catch (error) { throw storageError(error); }
  if (!uuid) throw new PublicError('User not found', 404);
  try {
    if (action === 'rotate') {
      const next = await rotateUserUuid(db, uuid);
      await auditLog(db, 'rotate', uuid, 'rotated to ' + next.slice(0, 8) + '… (admin)', ip);
      const e = escapeHTML;
      return simplePage('UUID 已轮换', `<section><p>用户 ${e(uuid.slice(0, 8))}… 的 UUID 已轮换，旧 UUID 立即失效。</p>
      <label>新 UUID</label><input readonly value="${e(next)}">
      <label>新节点页</label><input readonly value="${e(url.origin + '/' + next)}"></section>
      <p><small>请把新 UUID / 节点页发给买家。刷新此页会再次轮换。</small></p><p><a href="users">返回用户管理</a></p>`);
    }
    if (action === 'disable' || action === 'enable') {
      const status = action === 'disable' ? 'disabled' : 'active';
      await db.prepare('UPDATE users SET status = ? WHERE uuid = ?').bind(status, uuid).first();
      await auditLog(db, action, uuid, 'status -> ' + status, ip);
    } else throw new PublicError('Invalid action', 400);
  } catch (error) { throw storageError(error); }
  return redirect303(url.pathname);
}

async function adminOrderAction(request, db, cfg, url) {
  let form;
  try { form = await request.formData(); } catch { throw new PublicError('Invalid form data', 400); }
  await requireAdmin(request, cfg, form);
  const action = String(form.get('action') || '');
  const id = String(form.get('id') || '').trim();
  const ip = clientIP(request);
  try {
    if (action === 'approve') {
      const { order } = await approveOrder(db, id);
      await auditLog(db, 'approve', order?.uuid || '', 'order ' + id + ' approved', ip);
    } else if (action === 'reject') {
      await rejectOrder(db, id);
      await auditLog(db, 'reject', '', 'order ' + id + ' rejected', ip);
    } else throw new PublicError('Invalid action', 400);
  } catch (error) { throw storageError(error); }
  return redirect303(url.pathname);
}

export default {
  // Every path is caught here: errors become clear 4xx/5xx responses instead of Cloudflare error 1101.
  async fetch(request, env, ctx) {
    try {
      return asHead(request, await handleRequest(request, env, ctx));
    } catch (error) {
      logError(error, request);
      try { return asHead(request, errorResponse(error)); }
      catch { return new Response('Service temporarily unavailable', { status: 503 }); }
    }
  }
};

// Returns null until the entire header is available, including fragmented headers.
export function parseVless(data, uuid) {
  if (data.length < 18) return null;
  if (data[0] !== 0) throw new PublicError('Unsupported VLESS version');
  const hex = Array.from(data.subarray(1, 17), b => b.toString(16).padStart(2, '0')).join('');
  const supplied = `${hex.slice(0,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}-${hex.slice(16,20)}-${hex.slice(20)}`;
  if (!equalUUID(supplied, uuid)) throw new PublicError('Invalid user', 403);
  let p = 18 + data[17];
  if (data.length < p + 4) return null;
  const command = data[p++];
  if (command !== 1 && command !== 2) throw new PublicError('Unsupported command');
  const port = (data[p++] << 8) | data[p++];
  if (!port) throw new PublicError('Invalid destination port');
  if (command === 2 && port !== 53) throw new PublicError('Only DNS UDP is supported');
  const type = data[p++];
  let host;
  if (type === 1) {
    if (data.length < p + 4) return null;
    host = Array.from(data.subarray(p, p + 4)).join('.'); p += 4;
  } else if (type === 2) {
    if (data.length < p + 1) return null;
    const n = data[p++];
    if (!n) throw new PublicError('Empty destination');
    if (data.length < p + n) return null;
    host = validHost(decoder.decode(data.subarray(p, p + n))); p += n;
  } else if (type === 3) {
    if (data.length < p + 16) return null;
    const groups = [];
    for (let i = 0; i < 16; i += 2) groups.push(((data[p + i] << 8) | data[p + i + 1]).toString(16));
    host = groups.join(':'); p += 16;
  } else throw new PublicError('Unsupported address type');
  return { host, port, dns: command === 2, payload: data.subarray(p) };
}

/** Copy the frame. consume() awaits D1, and the runtime may reuse the original buffer after the listener returns. */
function toBytes(data) {
  const view = data instanceof ArrayBuffer ? new Uint8Array(data) : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  return view.slice();
}

// Close reasons are limited to 123 bytes. A too-long reason makes ws.close() throw.
function closeReason(reason) {
  let text = String(reason || 'Connection closed');
  while (text && encoder.encode(text).length > 123) text = text.slice(0, -1);
  return text || 'Connection closed';
}

function concat(a, b) {
  const out = new Uint8Array(a.length + b.length); out.set(a); out.set(b, a.length); return out;
}

export function decodeEarlyData(value) {
  if (!value) return new Uint8Array();
  if (value.length > 8192 || !/^[A-Za-z0-9_-]+={0,2}$/.test(value)) throw new PublicError('Invalid early data');
  try { return Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)); }
  catch { throw new PublicError('Invalid early data'); }
}

function openTunnel(request, cfg, db, ctx) {
  const early = decodeEarlyData(request.headers.get('sec-websocket-protocol'));
  const pair = new WebSocketPair();
  const client = pair[0], ws = pair[1];
  // Compatibility dates >= 2026-03-17 deliver binary frames as Blob by default
  // (websocket_standard_binary_type). Ask for ArrayBuffer before accept(); Blob is still handled below.
  try { ws.binaryType = 'arraybuffer'; } catch {}
  ws.accept();
  let stopped = false, pending = 0, header = new Uint8Array(), dnsBuffer = new Uint8Array();
  let destination = null, socket = null, writer = null, sentHeader = false;
  let chain = Promise.resolve(), expiryTimer, idleTimer;
  const abort = new AbortController();
  // The tunnel URL carries no UUID, so the account is resolved from the VLESS
  // header the first time consume() has 17+ bytes. effCfg/ledger are set then;
  // until that point authorize() refuses and stop() skips the flush.
  // connId tracks this tunnel in the `connections` table for buyers (owner
  // exempt); lastSeenUpdate throttles the keep-alive write to once a minute.
  let account = null, effCfg = cfg, ledger = null, connId = null, lastSeenUpdate = 0;
  function stop(code = 1000, reason = 'Connection closed') {
    if (stopped) return;
    stopped = true;
    try { clearTimeout(expiryTimer); clearTimeout(idleTimer); } catch {}
    // Flush whatever usage is still buffered so a clean close does not lose
    // up to 1 MiB / 1 s of accounting. Failures are swallowed here: the
    // connection is already stopping, and the timer flush is the path that
    // surfaces a mid-connection D1 failure.
    if (ledger) { try { ledger.clearTimer(); keep(ledger.flush().catch(() => {})); } catch {} }
    // Drop this tunnel's connection row (best-effort; a stale row expires
    // on its own when the next connection for this user registers).
    if (connId && account) { try { keep(removeConnection(db, account.uuid, connId)); } catch {} }
    try { abort.abort(); } catch {}
    try {
      if (socket && typeof socket.close === 'function') void Promise.resolve(socket.close()).catch(() => {});
    } catch {}
    try { ws.close(code, closeReason(reason)); } catch {}
  }
  function touch() {
    try { clearTimeout(idleTimer); } catch {}
    try { idleTimer = setTimeout(() => { try { stop(1000, 'Idle timeout'); } catch {} }, 120000); } catch {}
  }
  function scheduleExpiry() {
    try {
      const left = effCfg.expires - Date.now();
      if (left <= 0) return stop(1008, 'Subscription expired');
      expiryTimer = setTimeout(() => { try { scheduleExpiry(); } catch {} }, Math.min(left, 2147483647));
    } catch {}
  }
  function fail(error) {
    try {
      if (!(error instanceof PublicError)) logError(error, request, 'tunnel_failed');
      stop(error instanceof PublicError ? 1008 : 1011, error instanceof PublicError ? error.message : 'Upstream or accounting failure');
    } catch {}
  }
  function keep(promise) {
    try { ctx.waitUntil(promise); }
    catch (error) { logError(error, request); }
  }
  async function authorize(n) {
    if (stopped) throw new PublicError('Connection closed');
    if (!ledger) throw new PublicError('Connection not ready');
    await ledger.authorize(n);
    if (stopped || Date.now() >= effCfg.expires) throw new PublicError('Subscription expired or connection closed');
    touch();
    // Keep the connection row alive (at most once a minute) so the
    // concurrent-connection count does not drop a live tunnel.
    if (connId && account && Date.now() - lastSeenUpdate > 60000) {
      lastSeenUpdate = Date.now();
      keep(refreshConnectionSeen(db, account.uuid, connId));
    }
  }
  async function send(data, dns = false) {
    for (let p = 0; p < data.length; p += CHUNK) {
      const bytes = data.subarray(p, p + CHUNK);
      await authorize(bytes.length);
      let framed = bytes;
      if (dns) framed = concat(new Uint8Array([bytes.length >> 8, bytes.length & 255]), bytes);
      if (!sentHeader) { framed = concat(new Uint8Array([0, 0]), framed); sentHeader = true; }
      ws.send(framed);
    }
  }
  async function openSocket(host, port) {
    // Lazy import: only WebSocket tunnel requests need TCP sockets. HTTP
    // subscription/page/usage requests must never fail on this import.
    let connect;
    try { ({ connect } = await import('cloudflare:sockets')); }
    catch { throw new PublicError('TCP sockets unavailable in this runtime', 503); }
    if (typeof connect !== 'function') throw new PublicError('TCP sockets unavailable in this runtime', 503);
    const candidate = connect({ hostname: host, port });
    socket = candidate;
    try {
      if (candidate?.closed && typeof candidate.closed.then === 'function') void Promise.resolve(candidate.closed).catch(() => {});
    } catch {}
    let timer;
    try {
      await Promise.race([candidate.opened, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('Connect timeout')), 10000); })]);
      if (stopped) throw new Error('Connection closed');
      return candidate;
    } catch (error) { void candidate.close().catch(() => {}); throw error; }
    finally { clearTimeout(timer); }
  }
  async function startTCP() {
    try { await openSocket(destination.host, destination.port); }
    catch (error) {
      if (stopped || !cfg.proxies.length) throw error;
      let lastError = error;
      let connected = false;
      for (const p of cfg.proxies) {
        if (stopped) throw lastError;
        try { await openSocket(p.hostname, p.port); connected = true; break; }
        catch (e) { lastError = e; }
      }
      if (!connected) throw lastError;
    }
    writer = socket.writable.getWriter();
    const pump = (async () => {
      const reader = socket.readable.getReader();
      try {
        while (!stopped) {
          const { value, done } = await reader.read();
          if (done) break;
          await send(value);
        }
        stop();
      } finally { reader.releaseLock(); }
    })().catch(fail);
    keep(pump);
  }
  async function dnsData(bytes) {
    dnsBuffer = concat(dnsBuffer, bytes);
    while (dnsBuffer.length >= 2) {
      const length = (dnsBuffer[0] << 8) | dnsBuffer[1];
      if (length < 12) throw new PublicError('Invalid DNS packet');
      if (dnsBuffer.length < length + 2) return;
      const packet = dnsBuffer.slice(2, length + 2);
      dnsBuffer = dnsBuffer.slice(length + 2);
      await authorize(packet.length);
      const controller = new AbortController();
      const cancel = () => { try { controller.abort(); } catch {} };
      abort.signal.addEventListener('abort', cancel, { once: true });
      const timer = setTimeout(cancel, 10000);
      try {
        const result = await fetch('https://cloudflare-dns.com/dns-query', {
          method: 'POST', headers: { 'Content-Type': 'application/dns-message', Accept: 'application/dns-message' },
          body: packet, signal: controller.signal, redirect: 'error'
        });
        if (!result.ok || !result.body || !result.headers.get('Content-Type')?.includes('application/dns-message')) throw new Error('DNS upstream failed');
        const reader = result.body.getReader();
        let answer = new Uint8Array();
        try {
          while (true) {
            const { value, done } = await reader.read(); if (done) break;
            if (answer.length + value.length > 65535) { await reader.cancel(); throw new Error('DNS response too large'); }
            answer = concat(answer, value);
          }
        } finally { reader.releaseLock(); }
        if (answer.length < 12) throw new Error('Invalid DNS response');
        await send(answer, true);
      } finally { clearTimeout(timer); abort.signal.removeEventListener('abort', cancel); }
    }
  }
  async function consume(bytes) {
    if (stopped) return;
    if (!destination) {
      header = concat(header, bytes);
      if (!account) {
        if (header.length < 17) { if (header.length > 1024) throw new PublicError('Header too large'); return; }
        let resolved;
        try { resolved = await resolveAccount(db, cfg, uuidFromHeader(header)); } catch (error) { throw storageError(error); }
        if (!resolved) {
          await auditLog(db, 'bad_uuid', uuidFromHeader(header) || '', 'invalid VLESS user', clientIP(request), clientIP(request));
          throw new PublicError('Invalid user', 403);
        }
        if (resolved.status !== 'active') throw new PublicError('Account disabled', 403);
        const usage = accountUsage(resolved);
        if (usage.expired) throw new PublicError('Subscription expired', 403);
        if (usage.exhausted) {
          await auditLog(db, 'quota_block', resolved.uuid, 'quota exhausted at connect', clientIP(request), resolved.uuid);
          throw new PublicError('Quota exhausted', 403);
        }
        account = resolved;
        effCfg = effectiveConfig(cfg, account);
        // Batched billing for this connection; a timer-flush failure (e.g. D1
        // outage) closes the tunnel instead of letting traffic run unaccounted.
        ledger = new UsageLedger(db, effCfg, account.used, { onFlushError: error => fail(error) });
        scheduleExpiry();
        if (account.source === 'user') {
          // Concurrent-connection limit (owner exempt). Throws 403 when
          // at/over the limit; a missing table or D1 error returns null and
          // the tunnel proceeds untracked, so the limit never breaks a
          // connection.
          connId = await registerConnection(db, account.uuid, cfg.maxConnections);
          if (connId) lastSeenUpdate = Date.now();
          await recordUsageMark(db, account.uuid, account.used);
          await recordIpBinding(db, account.uuid, clientIP(request), clientCountry(request));
        }
      }
      destination = parseVless(header, effCfg.uuid);
      if (!destination) { if (header.length > 1024) throw new PublicError('Header too large'); return; }
      bytes = destination.payload; header = new Uint8Array();
      if (!destination.dns) await startTCP();
    }
    if (destination.dns) return dnsData(bytes);
    for (let i = 0; i < bytes.length; i += CHUNK) {
      const part = bytes.subarray(i, i + CHUNK);
      await authorize(part.length);
      await writer.write(part);
    }
  }
  /** @param {any} data */
  function enqueue(data) {
    if (stopped) return;
    const isBlob = typeof Blob !== 'undefined' && data instanceof Blob;
    if (!isBlob && !(data instanceof ArrayBuffer) && !ArrayBuffer.isView(data)) return stop(1003, 'Binary frames required');
    const size = isBlob ? data.size : /** @type {ArrayBufferView | ArrayBuffer} */ (data).byteLength;
    if (!Number.isSafeInteger(size) || size < 0) return stop(1003, 'Binary frames required');
    if (pending + size > MAX_QUEUE) return stop(1009, 'Receive queue limit exceeded');
    pending += size;
    // ArrayBuffer views are copied now. Blob bytes are read inside the chain so frame order stays intact.
    const immediate = isBlob ? null : toBytes(data);
    chain = chain.then(async () => consume(immediate || new Uint8Array(await /** @type {Blob} */ (data).arrayBuffer()))).catch(fail).finally(() => { pending -= size; });
    keep(chain);
  }

  function listen(type, fn) {
    ws.addEventListener(type, event => { try { fn(event); } catch (error) { fail(error); } });
  }
  // Listeners must not throw. On this compatibility date a thrown listener is reported
  // as an uncaught exception instead of propagating into the caller's try/catch.
  try {
    listen('message', event => enqueue(event.data));
    listen('close', () => stop());
    listen('error', () => stop(1011, 'WebSocket error'));
    touch();
    if (early.length) enqueue(early);
  } catch (error) { fail(error); }
  return new Response(null, { status: 101, webSocket: client });
}

export function vlessURI(cfg, host, node) {
  const params = new URLSearchParams({ encryption: 'none', security: node.tls ? 'tls' : 'none', type: 'ws', host, path: '/?ed=2560' });
  if (node.tls) { params.set('sni', host); params.set('fp', 'chrome'); }
  const address = node.host.includes(':') ? '[' + node.host + ']' : node.host;
  return `vless://${cfg.uuid}@${address}:${node.port}?${params}#${encodeURIComponent(node.name)}`;
}

export function clashConfig(cfg, host, nodes) {
  // JSON is also valid YAML; avoids interpolation/escaping bugs in node names.
  const names = nodes.map(n => n.name);
  return JSON.stringify({
    'mixed-port': 7890, 'allow-lan': false, mode: 'rule', 'log-level': 'info',
    'unified-delay': true, 'global-client-fingerprint': 'chrome',
    // DNS mirrors the Sing-box config: China domains resolve locally
    // (223.5.5.5), everything else falls back to resolvers reached through
    // the proxy, so DNS does not leak to the local network.
    dns: { enable: true, ipv6: false, 'use-hosts': true,
      'default-nameserver': ['223.5.5.5', '119.29.29.29'],
      nameserver: ['https://223.5.5.5/dns-query', 'https://1.1.1.1/dns-query'],
      fallback: ['https://1.1.1.1/dns-query', 'https://dns.google/dns-query'],
      'nameserver-policy': { 'geosite:cn': '223.5.5.5' },
      'fallback-filter': { 'geoip-code': 'CN', ipcidr: ['240.0.0.0/4', '0.0.0.0/32'] } },
    // UDP relay is enabled: the Worker carries UDP only for DNS (port 53),
    // so DNS queries from apps can use the tunnel while other UDP traffic is
    // rejected by the Worker instead of silently failing at the client.
    proxies: nodes.map(n => ({ name: n.name, type: 'vless', server: n.host, port: n.port, uuid: cfg.uuid,
      udp: true, tls: n.tls, network: 'ws', ...(n.tls ? { servername: host } : {}),
      'ws-opts': { path: '/?ed=2560', headers: { Host: host } } })),
    'proxy-groups': [
      { name: '自动选择', type: 'url-test', url: 'https://www.gstatic.com/generate_204', interval: 300, tolerance: 50, proxies: names },
      { name: '负载均衡', type: 'load-balance', strategy: 'consistent-hashing', url: 'https://www.gstatic.com/generate_204', interval: 300, proxies: names },
      { name: '选择代理', type: 'select', proxies: ['自动选择', '负载均衡', 'DIRECT', ...names] }
    ],
    rules: ['IP-CIDR,127.0.0.0/8,DIRECT,no-resolve', 'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
      'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve', 'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve', 'GEOIP,CN,DIRECT', 'MATCH,选择代理']
  }, null, 2);
}

export function singboxConfig(cfg, host, nodes) {
  const tags = nodes.map(n => n.name);
  const ruleBase = 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/';
  return {
    log: { level: 'info', timestamp: true },
    dns: { servers: [{ type: 'https', tag: 'localdns', server: '223.5.5.5', path: '/dns-query', detour: 'direct' },
      { type: 'https', tag: 'proxydns', server: '1.1.1.1', path: '/dns-query', detour: 'select' }],
      rules: [{ rule_set: 'geosite-cn', server: 'localdns' }], final: 'proxydns' },
    inbounds: [{ type: 'tun', tag: 'tun-in', address: ['172.19.0.1/30', 'fd00::1/126'], auto_route: true, strict_route: true }],
    outbounds: [{ type: 'selector', tag: 'select', default: 'auto', outbounds: ['auto', ...tags] },
      { type: 'urltest', tag: 'auto', outbounds: tags, url: 'https://www.gstatic.com/generate_204', interval: '5m', tolerance: 50 },
      ...nodes.map(n => ({ type: 'vless', tag: n.name, server: n.host, server_port: n.port, uuid: cfg.uuid,
        network: 'tcp', transport: { type: 'ws', path: '/?ed=2560', headers: { Host: host } },
        ...(n.tls ? { tls: { enabled: true, server_name: host, utls: { enabled: true, fingerprint: 'chrome' } } } : {}) })),
      { type: 'direct', tag: 'direct' }],
    route: { auto_detect_interface: true, default_domain_resolver: 'localdns', final: 'select',
      rule_set: [{ type: 'remote', tag: 'geoip-cn', format: 'binary', url: ruleBase + 'geoip/cn.srs', download_detour: 'select', update_interval: '1d' },
        { type: 'remote', tag: 'geosite-cn', format: 'binary', url: ruleBase + 'geosite/cn.srs', download_detour: 'select', update_interval: '1d' }],
      rules: [{ action: 'sniff' }, { protocol: 'dns', action: 'hijack-dns' },
        { network: 'udp', action: 'reject' }, { ip_is_private: true, outbound: 'direct' },
        { rule_set: ['geoip-cn', 'geosite-cn'], outbound: 'direct' }]
    }
  };
}

function escapeHTML(value) { return String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]); }

// ---- 本地二维码（QR Model 2，字节模式，纠错等级 L，全程本地算，不请求任何外部服务）----
// 版本容量（L 级）：[数据码字数, 每块纠错码字数, 块结构 [块数, 每块数据码字数], 对齐坐标]
/** @type {Array<null | [number, number, Array<[number, number]>, number[]]>} */
const QR_VERSIONS = [
  null,
  [19, 7, [[1, 19]], []],
  [34, 10, [[1, 34]], [6, 18]],
  [55, 15, [[1, 55]], [6, 22]],
  [80, 20, [[1, 80]], [6, 26]],
  [108, 26, [[1, 108]], [6, 30]],
  [136, 18, [[2, 68]], [6, 34]],
  [156, 20, [[2, 78]], [6, 22, 38]],
  [194, 24, [[2, 97]], [6, 24, 42]],
  [232, 30, [[2, 116]], [6, 26, 46]],
  [274, 18, [[2, 68], [2, 69]], [6, 28, 50]],
];
const QR_GF_EXP = new Uint8Array(512);
const QR_GF_LOG = new Uint8Array(256);
{ let x = 1; for (let i = 0; i < 255; i++) { QR_GF_EXP[i] = x; QR_GF_LOG[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11D; } for (let i = 255; i < 512; i++) QR_GF_EXP[i] = QR_GF_EXP[i - 255]; }
function qrGFMul(a, b) { return a === 0 || b === 0 ? 0 : QR_GF_EXP[QR_GF_LOG[a] + QR_GF_LOG[b]]; }
function qrRSDivisor(degree) {
  const result = new Uint8Array(degree);
  result[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < result.length; j++) {
      result[j] = qrGFMul(result[j], root);
      if (j + 1 < result.length) result[j] ^= result[j + 1];
    }
    root = qrGFMul(root, 0x02);
  }
  return result;
}
function qrRSECC(data, degree) {
  const divisor = qrRSDivisor(degree);
  const result = new Uint8Array(degree);
  for (const b of data) {
    const factor = b ^ result[0];
    result.copyWithin(0, 1);
    result[degree - 1] = 0;
    for (let i = 0; i < degree; i++) result[i] ^= qrGFMul(divisor[i], factor);
  }
  return result;
}
function qrBCH(value, poly, bits) {
  let rem = value;
  for (let i = 0; i < bits; i++) rem = (rem << 1) ^ ((rem >> (bits - 1)) * poly);
  return rem;
}
export function qrEncodeBytes(text) {
  const bytes = new TextEncoder().encode(text);
  let version = 0;
  for (let v = 1; v <= 10; v++) {
    const lenBits = v <= 9 ? 8 : 16;
    const bits = 4 + lenBits + bytes.length * 8;
    if (bits <= QR_VERSIONS[v][0] * 8) { version = v; break; }
  }
  if (!version) throw new Error('QR text too long');
  const [dataLen, ecLen, blocks] = QR_VERSIONS[version];
  const lenBits = version <= 9 ? 8 : 16;
  const bits = [];
  const push = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
  push(0b0100, 4);
  push(bytes.length, lenBits);
  for (const b of bytes) push(b, 8);
  const capacity = dataLen * 8;
  const term = Math.min(4, capacity - bits.length);
  for (let i = 0; i < term; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);
  const data = new Uint8Array(dataLen);
  for (let i = 0; i < bits.length; i++) data[i >> 3] |= bits[i] << (7 - (i & 7));
  for (let i = bits.length >> 3; i < dataLen; i++) data[i] = (i - (bits.length >> 3)) % 2 === 0 ? 0xEC : 0x11;
  // 分块 + 交织
  const blockData = [];
  let off = 0;
  for (const [count, len] of blocks) for (let k = 0; k < count; k++) { blockData.push(data.slice(off, off + len)); off += len; }
  const blockEC = blockData.map(d => qrRSECC(d, ecLen));
  const out = [];
  const maxData = Math.max(...blockData.map(d => d.length));
  for (let i = 0; i < maxData; i++) for (const d of blockData) if (i < d.length) out.push(d[i]);
  for (let i = 0; i < ecLen; i++) for (const e of blockEC) out.push(e[i]);
  return { version, codewords: new Uint8Array(out) };
}
function qrBuildMatrix(version, codewords) {
  const size = 21 + 4 * (version - 1);
  const mod = Array.from({ length: size }, () => new Array(size).fill(0));
  const fn = Array.from({ length: size }, () => new Array(size).fill(false));
  const set = (r, c, v, isFn = true) => { if (r >= 0 && r < size && c >= 0 && c < size) { mod[r][c] = v; fn[r][c] = fn[r][c] || isFn; } };
  // 定位图案 + 分隔
  for (const [fr, fc] of [[0, 0], [0, size - 7], [size - 7, 0]]) {
    for (let dr = -1; dr <= 7; dr++) for (let dc = -1; dc <= 7; dc++) {
      const r = fr + dr, c = fc + dc;
      if (r < 0 || r >= size || c < 0 || c >= size) continue;
      const inFinder = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
      const v = inFinder && (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)) ? 1 : 0;
      set(r, c, v);
    }
  }
  // 时序
  for (let i = 8; i < size - 8; i++) { set(6, i, i % 2 === 0 ? 1 : 0); set(i, 6, i % 2 === 0 ? 1 : 0); }
  // 对齐（只跳过三个定位图案角，其余即使压在时序线上也要画）
  const align = QR_VERSIONS[version][3];
  for (let i = 0; i < align.length; i++) for (let j = 0; j < align.length; j++) {
    if ((i === 0 && j === 0) || (i === 0 && j === align.length - 1) || (i === align.length - 1 && j === 0)) continue;
    const r = align[i], c = align[j];
    for (let dr = -2; dr <= 2; dr++) for (let dc = -2; dc <= 2; dc++)
      set(r + dr, c + dc, (Math.max(Math.abs(dr), Math.abs(dc)) !== 1) ? 1 : 0);
  }
  // 格式信息占位（行列按规范：竖直在第 8 列、水平在第 8 行；暗模块在 (size-8, 8)，不与格式位重叠）
  for (let i = 0; i <= 5; i++) set(i, 8, 0);
  set(7, 8, 0); set(8, 8, 0); set(8, 7, 0);
  for (let i = 9; i < 15; i++) set(8, 14 - i, 0);
  for (let i = 0; i < 8; i++) set(8, size - 1 - i, 0);
  for (let i = 8; i < 15; i++) set(size - 15 + i, 8, 0);
  set(size - 8, 8, 1);
  // 版本信息（v>=7）
  if (version >= 7) {
    const rem = qrBCH(version, 0x1F25, 12);
    const bits = (version << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const bit = (bits >>> i) & 1;
      set(i / 3 | 0, size - 11 + i % 3, bit);
      set(size - 11 + i % 3, i / 3 | 0, bit);
    }
  }
  // 数据区（之字形）
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    const upward = ((right + 1) & 2) === 0;
    for (let vert = 0; vert < size; vert++) {
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        const r = upward ? size - 1 - vert : vert;
        if (!fn[r][c] && bitIdx < totalBits) {
          mod[r][c] = (codewords[bitIdx >> 3] >>> (7 - (bitIdx & 7))) & 1;
          bitIdx++;
        }
      }
    }
  }
  return { size, mod, fn };
}
function qrMaskBit(mask, r, c) {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2 + (r * c) % 3) === 0;
    case 6: return (((r * c) % 2 + (r * c) % 3) % 2) === 0;
    default: return (((r + c) % 2 + (r * c) % 3) % 2) === 0;
  }
}
function qrApplyFormat(mod, size, mask) {
  const data = (0b01 << 3) | mask;
  const rem = qrBCH(data, 0x537, 10);
  const bits = ((data << 10) | rem) ^ 0x5412;
  const bit = i => (bits >>> i) & 1;
  const set = (r, c, v) => { mod[r][c] = v; };
  for (let i = 0; i <= 5; i++) set(i, 8, bit(i));
  set(7, 8, bit(6)); set(8, 8, bit(7)); set(8, 7, bit(8));
  for (let i = 9; i < 15; i++) set(8, 14 - i, bit(i));
  for (let i = 0; i < 8; i++) set(8, size - 1 - i, bit(i));
  for (let i = 8; i < 15; i++) set(size - 15 + i, 8, bit(i));
}
export function qrMatrix(text) {
  const { version, codewords } = qrEncodeBytes(text);
  const { size, mod, fn } = qrBuildMatrix(version, codewords);
  const mask = 0;
  const m = mod.map(row => row.slice());
  for (let r = 0; r < size; r++) for (let c = 0; c < size; c++)
    if (!fn[r][c] && qrMaskBit(mask, r, c)) m[r][c] ^= 1;
  qrApplyFormat(m, size, mask);
  return { size, rows: m.map(row => row.join('')) };
}
export function qrToSVG(text, px = 160) {
  const { size, rows } = qrMatrix(text);
  const total = size + 8;
  let path = '';
  for (let r = 0; r < size; r++) {
    let c = 0;
    while (c < size) {
      if (rows[r][c] !== '1') { c++; continue; }
      let len = 1;
      while (c + len < size && rows[r][c + len] === '1') len++;
      path += `M${c + 4} ${r + 4}h${len}v1H${c + 4}z`;
      c += len;
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${px}" height="${px}" viewBox="0 0 ${total} ${total}" shape-rendering="crispEdges"><rect width="${total}" height="${total}" fill="#fff"/><path d="${path}" fill="#000"/></svg>`;
}

function renderPage(cfg, usage, origin, displayNodes, statusOverride = null, account = null, health = null) {
  const nonce = crypto.randomUUID().replaceAll('-', '');
  const e = escapeHTML;
  const status = statusOverride || (usage.expired ? '已到期' : usage.exhausted ? '流量已用尽' : '可用');
  const statusClass = statusOverride || usage.expired || usage.exhausted ? 'status-pill status-pill--warning' : 'status-pill';
  const host = new URL(origin).hostname;
  const nodeFields = (displayNodes || directNodes(cfg, cfg.nodes)).map(n => ({
    name: n.name, uri: vlessURI(cfg, host, n), health: healthLine(health?.get(nodeHealthKey(n)))
  }));
  const copyField = (id, label, value) => '<div class="copy-item"><label for="' + e(id) + '">' + e(label) +
    '</label><div class="copy-row"><input id="' + e(id) + '" readonly spellcheck="false" value="' + e(value) +
    '"><button type="button" data-copy="' + e(id) + '" aria-label="复制' + e(label) + '">复制</button></div></div>';
  const nodesHtml = nodeFields.length ? nodeFields.map((f, i) =>
    '<article class="node-card"><h3>' + e(f.name) + '</h3>' +
    copyField('nuri-' + i, f.name + ' · 节点', f.uri) + f.health + '</article>'
  ).join('') : '<p class="helper">该国家暂无可用节点，请联系商家。</p>';
  const html = [
    '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>直接节点</title>',
    '<style nonce="' + nonce + '">',
    '*{box-sizing:border-box}',
    ':root{color-scheme:light}',
    'body{min-height:100vh;font:16px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;background:radial-gradient(circle at top left,#e0f2fe 0,transparent 34%),#f4f7fb;color:#172437}',
    'main{width:calc(100% - 32px);max-width:1040px;margin:clamp(16px,4vw,36px) auto;padding:0 0 24px}',
    'h1,h2,h3,p{margin-top:0}',
    'h1{margin-bottom:0;font-size:clamp(1.65rem,4vw,2.25rem);line-height:1.15;letter-spacing:-.025em}',
    'h2{font-size:1.2rem;line-height:1.3;margin-bottom:0}',
    'h3{font-size:1rem;line-height:1.3;margin:0 0 12px}',
    '.eyebrow{margin:0 0 6px;color:#526273;font-size:.75rem;font-weight:750;letter-spacing:.1em;text-transform:uppercase}',
    '.panel-header{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;margin:0 0 20px}',
    '.status-pill{display:inline-flex;align-items:center;min-height:32px;padding:4px 12px;border-radius:999px;background:#ecfdf5;color:#166534;font-size:.875rem;font-weight:700;white-space:nowrap}',
    '.status-pill--warning{background:#fff7ed;color:#9a3412}',
    '.announcement{display:flex;gap:12px;align-items:flex-start;background:linear-gradient(135deg,#eff6ff,#f0fdf4);border:1px solid #c7ddf7;border-radius:14px;padding:14px 18px;margin:0 0 18px}',
    '.announcement strong{flex:none;color:#145ad3}',
    '.announcement p{margin:0;white-space:pre-wrap;overflow-wrap:anywhere}',
    'section{background:#fff;padding:clamp(16px,3vw,24px);border:1px solid #e1e8f0;border-radius:18px;margin:16px 0;box-shadow:0 8px 24px #1724370a}',
    '.summary-card{background:linear-gradient(145deg,#fff,#f8fbff)}',
    '.section-heading{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;margin-bottom:18px}',
    '.section-lead{max-width:42ch;margin:0;color:#526273;font-size:.9rem}',
    '.stats-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:16px 0}',
    '.stat-card{min-width:0;padding:14px;border:1px solid #e2e8f0;border-radius:12px;background:#fff}',
    '.stat-card span{display:block;color:#526273;font-size:.82rem}',
    '.stat-card strong{display:block;margin-top:4px;color:#172437;font-size:clamp(1rem,2vw,1.3rem);overflow-wrap:anywhere}',
    '.stat-card--primary{background:#eff6ff;border-color:#bfdbfe}',
    '.usage-progress{display:block;width:100%;height:14px;margin:14px 0 8px;accent-color:#2563eb}',
    '.helper{margin:0;color:#526273;font-size:.86rem}',
    '.health-line{margin:10px 0 0;color:#526273;font-size:.86rem}',
    '.copy-grid,.node-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}',
    '.subscription-card,.node-card{min-width:0;padding:14px;border:1px solid #e1e8f0;border-radius:14px;background:#fbfdff}',
    '.copy-item label{display:block;margin:0 0 7px;font-size:.9rem;font-weight:650}',
    '.copy-row{display:flex;align-items:stretch;gap:8px;min-width:0}',
    '.copy-row input{flex:1 1 auto;min-width:0;width:0;min-height:44px;padding:10px 11px;border:1px solid #bcc8d7;border-radius:8px;background:#fff;color:#172437;font:inherit;font-size:.88rem}',
    '.copy-row button{flex:0 0 auto;min-width:68px;min-height:44px;padding:9px 13px;border:0;border-radius:8px;background:#145ad3;color:#fff;font:inherit;font-weight:650;cursor:pointer;transition:background-color .15s,transform .15s}',
    '.copy-row button:hover{background:#0e49b2;transform:translateY(-1px)}',
    'details{margin:8px 0 0}',
    'details summary{color:#145ad3;font-size:.875rem;font-weight:600;cursor:pointer}',
    'details img{display:block;width:160px;height:160px;margin:10px 0 0;background:#fff;border:1px solid #e1e8f0;border-radius:10px}',
    '#notice{min-height:26px;margin:12px 0 0;color:#166534;font-weight:600}',
    '.rotate-form button{min-height:44px;padding:10px 16px;border:0;border-radius:9px;background:#145ad3;color:#fff;font:inherit;font-weight:650;cursor:pointer}',
    ':focus-visible{outline:3px solid #60a5fa;outline-offset:3px}',
    '@media(max-width:760px){main{width:calc(100% - 24px);margin:16px auto}.stats-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.copy-grid,.node-grid{grid-template-columns:1fr}.panel-header{align-items:flex-start;flex-direction:column}.section-heading{flex-direction:column}.section-lead{max-width:none}}',
    '@media(max-width:420px){main{width:calc(100% - 20px)}section{padding:16px}.announcement{padding:12px}.copy-row{flex-direction:column}.copy-row button{width:100%}}',
    '@media(prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;transition-duration:.01ms!important}}',
    '</style></head><body><main class="panel-shell">',
    '<aside class="announcement" aria-label="服务公告"><strong>公告</strong><p>',
    e(cfg.announcement || '暂无公告'),
    '</p></aside><header class="panel-header"><div><p class="eyebrow">CF WORKER · 服务面板</p><h1>',
    e(cfg.country),
    '</h1></div><span class="' + statusClass + '">' + e(status) + '</span></header>',
    '<section class="summary-card" aria-labelledby="usage-title"><div class="section-heading"><div><p class="eyebrow">账号概览</p><h2 id="usage-title">流量与有效期</h2></div><p class="section-lead">统计已转发的有效载荷；流量为整个账号共用额度。</p></div>',
    '<div class="stats-grid"><div class="stat-card stat-card--primary"><span>剩余流量</span><strong>',
    (usage.remaining / GIB).toFixed(2),
    ' GiB</strong></div><div class="stat-card"><span>总流量</span><strong>',
    (cfg.total / GIB).toFixed(2),
    ' GiB</strong></div><div class="stat-card"><span>剩余时间</span><strong>',
    usage.remainingDays.toFixed(1),
    ' 天</strong></div><div class="stat-card"><span>到期时间</span><strong>',
    e(new Date(cfg.expires).toISOString()),
    '</strong></div></div><label class="sr-only" for="usage-progress">流量使用进度</label><progress id="usage-progress" class="usage-progress" max="',
    Math.max(cfg.total, 1),
    '" value="',
    Math.min(usage.used, cfg.total),
    '" aria-label="流量使用情况"></progress><p class="helper">额度按实际转发的有效载荷统计。</p></section>',
    '<section aria-labelledby="nodes-heading"><div class="section-heading"><div><p class="eyebrow">节点列表</p><h2 id="nodes-heading">直接节点</h2></div><p class="section-lead">按账号国家生成的直接节点链接，请像密码一样保管。</p></div><div class="node-grid">',
    nodesHtml,
    '</div><p id="notice" role="status" aria-live="polite"></p></section>',
    account?.source === 'user'
      ? '<section aria-labelledby="rotate-heading"><div class="section-heading"><div><p class="eyebrow">账号安全</p><h2 id="rotate-heading">轮换 UUID</h2></div><p class="section-lead">怀疑 UUID 泄露时可立即作废旧链接；新的链接仅显示一次。</p></div><p class="helper">下次轮换需间隔 ' + cfg.rotateIntervalDays + ' 天。</p><form class="rotate-form" method="post" action="' +
        e(origin + '/' + cfg.uuid + '/rotate') + '"><button type="submit">轮换我的 UUID</button></form></section>'
      : '',
    '</main><script nonce="' + nonce + '">',
    "document.addEventListener('click',async event=>{const button=event.target instanceof Element?event.target.closest('button[data-copy]'):null;if(!button)return;const input=document.getElementById(button.dataset.copy);const notice=document.getElementById('notice');if(!input||!notice)return;try{await navigator.clipboard.writeText(input.value);notice.textContent=button.getAttribute('aria-label')+'成功';}catch{input.focus();input.select();notice.textContent='复制未自动完成，内容已选中，请按 Ctrl+C 复制';}});",
    '</script></body></html>'
  ].join('');
  return response(html, 200, 'text/html; charset=utf-8', { 'Content-Security-Policy': "default-src 'none'; style-src 'nonce-" + nonce + "'; script-src 'nonce-" + nonce + "'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'" });
}



// All 249 officially assigned ISO 3166-1 alpha-2 country/territory codes,
// with common Simplified Chinese names. Flags are generated from the code by
// codeToFlag(), so no flag table is needed. This table only supplies labels:
// /buy still offers solely the codes actually present in NODES.
export const COUNTRY_MAP = Object.freeze({
  AD: "安道尔", AE: "阿联酋", AF: "阿富汗", AG: "安提瓜和巴布达", AI: "安圭拉",
  AL: "阿尔巴尼亚", AM: "亚美尼亚", AO: "安哥拉", AQ: "南极洲", AR: "阿根廷",
  AS: "美属萨摩亚", AT: "奥地利", AU: "澳大利亚", AW: "阿鲁巴", AX: "奥兰群岛",
  AZ: "阿塞拜疆", BA: "波斯尼亚和黑塞哥维那", BB: "巴巴多斯", BD: "孟加拉国", BE: "比利时",
  BF: "布基纳法索", BG: "保加利亚", BH: "巴林", BI: "布隆迪", BJ: "贝宁",
  BL: "圣巴泰勒米", BM: "百慕大", BN: "文莱", BO: "玻利维亚", BQ: "荷属加勒比区",
  BR: "巴西", BS: "巴哈马", BT: "不丹", BV: "布韦岛", BW: "博茨瓦纳",
  BY: "白俄罗斯", BZ: "伯利兹", CA: "加拿大", CC: "科科斯（基林）群岛", CD: "刚果（金）",
  CF: "中非共和国", CG: "刚果（布）", CH: "瑞士", CI: "科特迪瓦", CK: "库克群岛",
  CL: "智利", CM: "喀麦隆", CN: "中国", CO: "哥伦比亚", CR: "哥斯达黎加",
  CU: "古巴", CV: "佛得角", CW: "库拉索", CX: "圣诞岛", CY: "塞浦路斯",
  CZ: "捷克", DE: "德国", DJ: "吉布提", DK: "丹麦", DM: "多米尼克",
  DO: "多米尼加共和国", DZ: "阿尔及利亚", EC: "厄瓜多尔", EE: "爱沙尼亚", EG: "埃及",
  EH: "西撒哈拉", ER: "厄立特里亚", ES: "西班牙", ET: "埃塞俄比亚", FI: "芬兰",
  FJ: "斐济", FK: "福克兰群岛", FM: "密克罗尼西亚", FO: "法罗群岛", FR: "法国",
  GA: "加蓬", GB: "英国", GD: "格林纳达", GE: "格鲁吉亚", GF: "法属圭亚那",
  GG: "根西岛", GH: "加纳", GI: "直布罗陀", GL: "格陵兰", GM: "冈比亚",
  GN: "几内亚", GP: "瓜德罗普", GQ: "赤道几内亚", GR: "希腊", GS: "南乔治亚和南桑威奇群岛",
  GT: "危地马拉", GU: "关岛", GW: "几内亚比绍", GY: "圭亚那", HK: "香港",
  HM: "赫德岛和麦克唐纳群岛", HN: "洪都拉斯", HR: "克罗地亚", HT: "海地", HU: "匈牙利",
  ID: "印度尼西亚", IE: "爱尔兰", IL: "以色列", IM: "马恩岛", IN: "印度",
  IO: "英属印度洋领地", IQ: "伊拉克", IR: "伊朗", IS: "冰岛", IT: "意大利",
  JE: "泽西岛", JM: "牙买加", JO: "约旦", JP: "日本", KE: "肯尼亚",
  KG: "吉尔吉斯斯坦", KH: "柬埔寨", KI: "基里巴斯", KM: "科摩罗", KN: "圣基茨和尼维斯",
  KP: "朝鲜", KR: "韩国", KW: "科威特", KY: "开曼群岛", KZ: "哈萨克斯坦",
  LA: "老挝", LB: "黎巴嫩", LC: "圣卢西亚", LI: "列支敦士登", LK: "斯里兰卡",
  LR: "利比里亚", LS: "莱索托", LT: "立陶宛", LU: "卢森堡", LV: "拉脱维亚",
  LY: "利比亚", MA: "摩洛哥", MC: "摩纳哥", MD: "摩尔多瓦", ME: "黑山",
  MF: "法属圣马丁", MG: "马达加斯加", MH: "马绍尔群岛", MK: "北马其顿", ML: "马里",
  MM: "缅甸", MN: "蒙古", MO: "澳门", MP: "北马里亚纳群岛", MQ: "马提尼克",
  MR: "毛里塔尼亚", MS: "蒙特塞拉特", MT: "马耳他", MU: "毛里求斯", MV: "马尔代夫",
  MW: "马拉维", MX: "墨西哥", MY: "马来西亚", MZ: "莫桑比克", NA: "纳米比亚",
  NC: "新喀里多尼亚", NE: "尼日尔", NF: "诺福克岛", NG: "尼日利亚", NI: "尼加拉瓜",
  NL: "荷兰", NO: "挪威", NP: "尼泊尔", NR: "瑙鲁", NU: "纽埃",
  NZ: "新西兰", OM: "阿曼", PA: "巴拿马", PE: "秘鲁", PF: "法属波利尼西亚",
  PG: "巴布亚新几内亚", PH: "菲律宾", PK: "巴基斯坦", PL: "波兰", PM: "圣皮埃尔和密克隆群岛",
  PN: "皮特凯恩群岛", PR: "波多黎各", PS: "巴勒斯坦", PT: "葡萄牙", PW: "帕劳",
  PY: "巴拉圭", QA: "卡塔尔", RE: "留尼汪", RO: "罗马尼亚", RS: "塞尔维亚",
  RU: "俄罗斯", RW: "卢旺达", SA: "沙特阿拉伯", SB: "所罗门群岛", SC: "塞舌尔",
  SD: "苏丹", SE: "瑞典", SG: "新加坡", SH: "圣赫勒拿", SI: "斯洛文尼亚",
  SJ: "斯瓦尔巴和扬马延", SK: "斯洛伐克", SL: "塞拉利昂", SM: "圣马力诺", SN: "塞内加尔",
  SO: "索马里", SR: "苏里南", SS: "南苏丹", ST: "圣多美和普林西比", SV: "萨尔瓦多",
  SX: "荷属圣马丁", SY: "叙利亚", SZ: "埃斯瓦蒂尼", TC: "特克斯和凯科斯群岛", TD: "乍得",
  TF: "法属南部领地", TG: "多哥", TH: "泰国", TJ: "塔吉克斯坦", TK: "托克劳",
  TL: "东帝汶", TM: "土库曼斯坦", TN: "突尼斯", TO: "汤加", TR: "土耳其",
  TT: "特立尼达和多巴哥", TV: "图瓦卢", TW: "台湾", TZ: "坦桑尼亚", UA: "乌克兰",
  UG: "乌干达", UM: "美国本土外小岛屿", US: "美国", UY: "乌拉圭", UZ: "乌兹别克斯坦",
  VA: "梵蒂冈", VC: "圣文森特和格林纳丁斯", VE: "委内瑞拉", VG: "英属维尔京群岛", VI: "美属维尔京群岛",
  VN: "越南", VU: "瓦努阿图", WF: "瓦利斯和富图纳", WS: "萨摩亚", YE: "也门",
  YT: "马约特", ZA: "南非", ZM: "赞比亚", ZW: "津巴布韦"
});

// Common codes outside the 249 officially assigned ISO 3166-1 alpha-2 codes:
// EU is exceptionally reserved for the European Union and XK is the widely
// used user-assigned code for Kosovo. UK is handled as an alias of GB below.
export const COUNTRY_EXTENSIONS = Object.freeze({ EU: "欧盟", XK: "科索沃" });

const ALL_COUNTRIES = { ...COUNTRY_MAP, ...COUNTRY_EXTENSIONS };
// Full/older/common Chinese aliases. Bare 刚果 is deliberately absent: it is
// ambiguous between 刚果（布）/CG and 刚果（金）/CD, so it is not guessed.
const COUNTRY_ALIASES = {
  "阿拉伯联合酋长国": "AE", "中国香港特别行政区": "HK", "中国澳门特别行政区": "MO",
  "刚果共和国": "CG", "刚果布": "CG", "刚果民主共和国": "CD", "民主刚果": "CD", "刚果金": "CD",
  "朝鲜民主主义人民共和国": "KP", "大韩民国": "KR", "大不列颠及北爱尔兰联合王国": "GB",
  "印尼": "ID", "沙特": "SA", "捷克共和国": "CZ", "马其顿": "MK", "斯威士兰": "SZ",
  "梵蒂冈城": "VA", "巴勒斯坦领土": "PS", "波黑": "BA", "中非": "CF", "多米尼加": "DO"
};
const CN_TO_CODE = {};
for (const [code, cn] of Object.entries(ALL_COUNTRIES)) {
  if (!CN_TO_CODE[cn]) CN_TO_CODE[cn] = code;
}
Object.assign(CN_TO_CODE, COUNTRY_ALIASES);
// Longest first, so 中国香港特别行政区 beats 中国 and 刚果民主共和国 beats shorter names.
const CN_NAMES = Object.keys(CN_TO_CODE).sort((a, b) => b.length - a.length);

function codeToFlag(code) {
  if (!/^[A-Za-z]{2}$/.test(code)) return "";
  const c = code.toUpperCase();
  return String.fromCodePoint(
    0x1F1E6 + c.charCodeAt(0) - 65,
    0x1F1E6 + c.charCodeAt(1) - 65
  );
}
function flagToCode(flag) {
  const points = [...flag].map(ch => ch.codePointAt(0));
  if (points.length !== 2 || points.some(n => n < 0x1F1E6 || n > 0x1F1FF)) return "";
  return String.fromCharCode(...points.map(n => 65 + n - 0x1F1E6));
}

// 解析国家：代码（大小写）、中文名/别名、国旗 emoji 或混合写法均可，
// 如 US、美国、🇺🇸、US 美国、美国-US、🇺🇸US。混合写法冲突时以明确代码为准，
// 其次最长中文名，最后国旗。UK 归一为 GB；未知两字母代码沿用旧行为保留，
// 未知文字只作标签、代码为空（因此不会进入 /buy 可售国家）。
export function resolveCountry(input) {
  if (!input) return { code: "US", cn: "美国", flag: "🇺🇸" };
  const raw = String(input).trim();
  const flagEmoji = raw.match(/[\u{1F1E6}-\u{1F1FF}]{2}/u)?.[0] || "";
  const rest = raw.replace(/[\u{1F1E6}-\u{1F1FF}]{2}/gu, "").trim();

  const tokens = [...rest.matchAll(/(?<![A-Za-z])[A-Za-z]{2}(?![A-Za-z])/g)]
    .map(m => m[0].toUpperCase());
  let code = tokens.find(c => c === "UK" || ALL_COUNTRIES[c]) || "";
  if (!code && /^[A-Za-z]{2}$/.test(rest)) code = rest.toUpperCase();
  if (!code && rest) {
    const name = CN_TO_CODE[rest] ? rest : CN_NAMES.find(n => rest.includes(n));
    if (name) code = CN_TO_CODE[name];
  }
  if (!code && flagEmoji) code = flagToCode(flagEmoji);
  if (code === "UK") code = "GB";

  const cn = ALL_COUNTRIES[code] || code || rest;
  return { code, cn: cn || flagEmoji, flag: code ? codeToFlag(code) : flagEmoji };
}
