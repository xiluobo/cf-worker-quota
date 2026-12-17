var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// ../worker.js
var GIB = 1024 ** 3;
var MAX_QUEUE = 2 * 1024 ** 2;
var CHUNK = 64 * 1024;
var FLUSH_BYTES = 1024 * 1024;
var FLUSH_MS = 1e3;
var encoder = new TextEncoder();
var decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });
var UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
var DEFAULT_HOSTS = ["www.visa.com", "cis.visa.com", "africa.visa.com", "www.visa.com.sg", "www.visaeurope.at", "www.visa.com.mt", "qa.visamiddleeast.com", "usa.visa.com", "myanmar.visa.com", "www.visa.com.tw", "www.visaeurope.ch", "www.visa.com.br", "www.visasoutheasteurope.com"];
var DEFAULT_PORTS = [80, 8080, 8880, 2052, 2082, 2086, 2095, 443, 8443, 2053, 2083, 2087, 2096];
var TLS_PORTS = /* @__PURE__ */ new Set([443, 8443, 2053, 2083, 2087, 2096]);
var SUBSCRIPTION_TYPES = /* @__PURE__ */ new Set(["ty", "pty", "cl", "pcl", "sb", "psb"]);
var PublicError = class extends Error {
  static {
    __name(this, "PublicError");
  }
  constructor(message, status = 400) {
    super(message);
    this.name = "PublicError";
    this.status = status;
  }
};
function validHost(value) {
  const s = String(value).trim().replace(/^\[|\]$/g, "");
  if (!s || s.length > 253 || /[\s/?#@\\]/.test(s)) throw new PublicError("Invalid host", 503);
  if (s.includes(":")) {
    try {
      new URL("http://[" + s + "]/");
    } catch {
      throw new PublicError("Invalid IPv6 address", 503);
    }
  } else if (!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/i.test(s) || s.split(".").some((p) => !p || p.length > 63 || p.startsWith("-") || p.endsWith("-"))) {
    throw new PublicError("Invalid hostname", 503);
  }
  return s;
}
__name(validHost, "validHost");
function parseEndpoint(value) {
  if (!value) return null;
  const match = String(value).trim().match(/^(?:\[([0-9a-f:]+)\]|([^:\s]+))(?::(\d+))?$/i);
  if (!match) throw new PublicError("Invalid proxyip; use host:port or [IPv6]:port", 503);
  return { hostname: validHost(match[1] || match[2]), port: portNumber(match[3] || 443) };
}
__name(parseEndpoint, "parseEndpoint");
function portNumber(value) {
  const p = Number(value);
  if (!Number.isInteger(p) || p < 1 || p > 65535) throw new PublicError("Invalid port", 503);
  return p;
}
__name(portNumber, "portNumber");
function expiryMs(value = "2027-12-31") {
  const s = String(value).trim();
  const dateOnly = /^\d{4}-\d{2}-\d{2}$/.test(s);
  if (!dateOnly && !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/.test(s)) throw new PublicError("EXPIRE_DATE requires a date or an ISO timestamp with timezone", 503);
  const calendar = /* @__PURE__ */ new Date(s.slice(0, 10) + "T00:00:00Z");
  if (!Number.isFinite(calendar.getTime()) || calendar.toISOString().slice(0, 10) !== s.slice(0, 10)) throw new PublicError("Invalid EXPIRE_DATE", 503);
  const t = Date.parse(dateOnly ? s + "T23:59:59.999Z" : s);
  if (!Number.isFinite(t)) throw new PublicError("Invalid EXPIRE_DATE", 503);
  return t;
}
__name(expiryMs, "expiryMs");
function parseNodeList(input, fallbackCountry, fallbackCode = "") {
  const raw = String(input || "").trim();
  if (!raw) return [];
  const entries = raw.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean);
  const fallback = fallbackCode || resolveCountry(fallbackCountry).code;
  const perCountry = /* @__PURE__ */ new Map();
  const nodes = [];
  for (const entry of entries) {
    const hash = entry.indexOf("#");
    const addr = (hash >= 0 ? entry.slice(0, hash) : entry).trim();
    const countryPart = hash >= 0 ? entry.slice(hash + 1).trim() : "";
    if (!addr) throw new PublicError("Invalid NODES entry: " + entry, 503);
    const colon = addr.lastIndexOf(":");
    let host = addr;
    let port = 443;
    if (colon > 0) {
      host = addr.slice(0, colon);
      const p = Number(addr.slice(colon + 1));
      if (!Number.isInteger(p) || p < 1 || p > 65535) throw new PublicError("Invalid NODES port: " + entry, 503);
      port = p;
    }
    const info = countryPart ? resolveCountry(countryPart) : null;
    const label = info ? info.cn + info.flag : fallbackCountry;
    const n = (perCountry.get(label) || 0) + 1;
    perCountry.set(label, n);
    nodes.push({ host: validHost(host), port, tls: TLS_PORTS.has(port), name: label + "-" + n, country: info ? info.code : fallback });
  }
  return nodes;
}
__name(parseNodeList, "parseNodeList");
var DEFAULT_PLANS = Object.freeze([
  Object.freeze({ label: "\u65E5\u5361", traffic_gb: 10, days: 1, price_cny: 3 }),
  Object.freeze({ label: "\u5468\u5361", traffic_gb: 50, days: 7, price_cny: 6 }),
  Object.freeze({ label: "\u8F7B\u91CF", traffic_gb: 100, days: 30, price_cny: 9 }),
  Object.freeze({ label: "\u6807\u51C6", traffic_gb: 200, days: 30, price_cny: 16 }),
  Object.freeze({ label: "\u5927\u6D41\u91CF", traffic_gb: 500, days: 30, price_cny: 29 }),
  Object.freeze({ label: "\u5B63\u5361", traffic_gb: 300, days: 90, price_cny: 26 }),
  Object.freeze({ label: "\u5E74\u5361", traffic_gb: 1e3, days: 365, price_cny: 89 })
]);
function parsePlans(input) {
  if (!String(input || "").trim()) return DEFAULT_PLANS;
  let raw;
  try {
    raw = JSON.parse(input);
  } catch {
    throw new PublicError("Invalid PLANS JSON", 503);
  }
  if (!Array.isArray(raw) || !raw.length) throw new PublicError("PLANS must be a non-empty JSON array", 503);
  return Object.freeze(raw.map((p, i) => {
    const label = String(p?.label || "").trim();
    const traffic = Number(p?.traffic_gb);
    const days = Number(p?.days);
    const price = Number(p?.price_cny);
    if (!label || !Number.isFinite(traffic) || traffic <= 0 || !Number.isInteger(days) || days <= 0 || !Number.isFinite(price) || price < 0)
      throw new PublicError("Invalid PLANS entry " + (i + 1), 503);
    return Object.freeze({ label: label.slice(0, 50), traffic_gb: traffic, days, price_cny: price });
  }));
}
__name(parsePlans, "parsePlans");
function parsePayQrUrl(value) {
  const s = String(value || "").trim();
  if (!s) return "";
  if (!/^https?:\/\//i.test(s) || s.length > 2048) throw new PublicError("PAY_QR_URL must be an http(s) URL", 503);
  return s;
}
__name(parsePayQrUrl, "parsePayQrUrl");
function nodeCountries(nodes) {
  const seen = /* @__PURE__ */ new Map();
  for (const n of nodes || []) {
    const code = String(n.country || "").toUpperCase();
    if (!code || seen.has(code)) continue;
    const info = resolveCountry(code);
    seen.set(code, { code, label: (info.cn + info.flag).slice(0, 100) });
  }
  return [...seen.values()];
}
__name(nodeCountries, "nodeCountries");
function countryLabel(code) {
  const info = resolveCountry(code);
  return (info.cn + info.flag).slice(0, 100) || String(code || "");
}
__name(countryLabel, "countryLabel");
function intEnv(value, def, min, max) {
  if (value === void 0 || value === null || String(value).trim() === "") return def;
  const n = Number(value);
  if (!Number.isInteger(n) || n < min || n > max) throw new PublicError("Invalid numeric setting", 503);
  return n;
}
__name(intEnv, "intEnv");
function parseSpikeThreshold(value, def = 0.5) {
  if (value === void 0 || value === null || String(value).trim() === "") return def;
  let n = Number(value);
  if (!Number.isFinite(n) || n <= 0) throw new PublicError("Invalid SPIKE_THRESHOLD", 503);
  if (n > 1) n = n / 100;
  if (n <= 0 || n > 1) throw new PublicError("Invalid SPIKE_THRESHOLD", 503);
  return n;
}
__name(parseSpikeThreshold, "parseSpikeThreshold");
function readConfig(env) {
  const uuid = String(env.uuid || env.UUID || "").trim().toLowerCase();
  if (!UUID_RE.test(uuid)) throw new PublicError("Configure one valid UUID v4 in UUID", 503);
  const gb = Number(env.TOTAL_TRAFFIC ?? 100);
  const total = Math.floor(gb * GIB);
  if (!Number.isFinite(gb) || gb < 0 || !Number.isSafeInteger(total)) throw new PublicError("Invalid TOTAL_TRAFFIC", 503);
  const info = resolveCountry(env.COUNTRY || "US");
  const country = (info.cn + info.flag).slice(0, 100);
  const tlsOnly = String(env.TLS_ONLY ?? "false").toLowerCase() === "true";
  const nodeChunks = [env.NODES];
  for (let i = 2; i <= 32; i++) nodeChunks.push(env["NODES_" + i]);
  const configuredNodes = parseNodeList(nodeChunks.filter((v) => String(v || "").trim()).join("\n"), country, info.code);
  return Object.freeze({
    uuid,
    total,
    expires: expiryMs(env.EXPIRE_DATE),
    country,
    countryCode: info.code,
    tlsOnly,
    announcement: String(env.ANNOUNCEMENT || "").trim().slice(0, 1e3),
    plans: parsePlans(env.PLANS),
    payQrUrl: parsePayQrUrl(env.PAY_QR_URL),
    proxies: [parseEndpoint(env.proxyip), parseEndpoint(env.proxyip_backup)].filter(Boolean),
    cdnip: validHost(env.cdnip || "www.visa.com.sg"),
    // Security settings. Every one degrades gracefully when unset: the
    // defaults keep current behaviour (admin by UUID only, no Turnstile,
    // generous limits), so setting a var only tightens things.
    // One VLESS TCP flow is one WebSocket, and a browser or app opens
    // dozens at once, so the default must be far above a device count.
    maxConnections: intEnv(env.MAX_CONNECTIONS, 64, 1, 512),
    adminPassword: String(env.ADMIN || "").trim(),
    nodeHealthSecret: String(env.NODE_HEALTH_SECRET || "").trim(),
    turnstileSiteKey: String(env.TURNSTILE_SITE_KEY || "").trim(),
    turnstileSecretKey: String(env.TURNSTILE_SECRET_KEY || "").trim(),
    orderLimit: intEnv(env.ORDER_LIMIT, 5, 1, 1e3),
    orderWindowMs: intEnv(env.ORDER_WINDOW_MS, 36e5, 6e4, 864e5),
    orderPageLimit: intEnv(env.ORDER_PAGE_LIMIT, 60, 1, 1e4),
    orderPageWindowMs: intEnv(env.ORDER_PAGE_WINDOW_MS, 36e5, 6e4, 864e5),
    subFetchLimit: intEnv(env.SUB_FETCH_LIMIT, 48, 1, 1e4),
    subFetchWindowMs: intEnv(env.SUB_FETCH_WINDOW_MS, 864e5, 6e4, 6048e5),
    rotateIntervalDays: intEnv(env.ROTATE_INTERVAL_DAYS, 30, 1, 365),
    spikeThreshold: parseSpikeThreshold(env.SPIKE_THRESHOLD),
    spikeWindowMs: intEnv(env.SPIKE_WINDOW_MS, 864e5, 36e5, 6048e5),
    nodes: configuredNodes.length ? configuredNodes : DEFAULT_HOSTS.map((h, i) => ({
      host: validHost(env["ip" + (i + 1)] || h),
      port: portNumber(env["pt" + (i + 1)] || DEFAULT_PORTS[i]),
      tls: i >= 7,
      name: country + "-" + (i + 1),
      country: info.code
    }))
  });
}
__name(readConfig, "readConfig");
function utf8Base64(text) {
  const bytes = encoder.encode(text);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 8192) binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(binary);
}
__name(utf8Base64, "utf8Base64");
function equalUUID(a, b) {
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return difference === 0;
}
__name(equalUUID, "equalUUID");
function response(body, status = 200, type = "text/plain; charset=utf-8", extra = {}) {
  return new Response(body, { status, headers: {
    "Content-Type": type,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    ...extra
  } });
}
__name(response, "response");
async function getUsage(db, cfg) {
  const row = await db.prepare("SELECT used_bytes FROM traffic WHERE uuid = ?").bind(cfg.uuid).first();
  const used = Number(row?.used_bytes ?? 0);
  if (!Number.isSafeInteger(used) || used < 0) throw new PublicError("Invalid stored usage", 503);
  return {
    used,
    total: cfg.total,
    remaining: Math.max(0, cfg.total - used),
    expires: cfg.expires,
    remainingDays: Math.max(0, (cfg.expires - Date.now()) / 864e5),
    expired: Date.now() >= cfg.expires,
    exhausted: used >= cfg.total
  };
}
__name(getUsage, "getUsage");
async function resolveAccount(db, cfg, uuid) {
  const id = String(uuid || "").trim().toLowerCase();
  if (!UUID_RE.test(id)) return null;
  if (equalUUID(id, cfg.uuid)) {
    const usage = await getUsage(db, cfg);
    return { uuid: cfg.uuid, total: cfg.total, expires: cfg.expires, country: "", status: "active", used: usage.used, source: "owner" };
  }
  const row = await db.prepare("SELECT total_bytes, used_bytes, expires_ms, country, status FROM users WHERE uuid = ?").bind(id).first();
  if (!row) return null;
  const total = Number(row.total_bytes);
  const used = Number(row.used_bytes ?? 0);
  const expires = Number(row.expires_ms);
  if (!Number.isSafeInteger(total) || total < 0 || !Number.isSafeInteger(used) || used < 0 || !Number.isSafeInteger(expires))
    throw new PublicError("Invalid stored user", 503);
  return { uuid: id, total, expires, country: String(row.country || ""), status: String(row.status || "active"), used, source: "user" };
}
__name(resolveAccount, "resolveAccount");
function accountUsage(account) {
  const used = account.used;
  return {
    used,
    total: account.total,
    remaining: Math.max(0, account.total - used),
    expires: account.expires,
    remainingDays: Math.max(0, (account.expires - Date.now()) / 864e5),
    expired: Date.now() >= account.expires,
    exhausted: used >= account.total
  };
}
__name(accountUsage, "accountUsage");
function effectiveConfig(cfg, account) {
  if (account.source === "owner") return { ...cfg, table: "traffic" };
  const code = String(account.country || "").toUpperCase();
  const nodes = code ? cfg.nodes.filter((n) => String(n.country || "").toUpperCase() === code) : cfg.nodes;
  return {
    ...cfg,
    uuid: account.uuid,
    total: account.total,
    expires: account.expires,
    country: code ? countryLabel(code) : cfg.country,
    nodes,
    table: "users"
  };
}
__name(effectiveConfig, "effectiveConfig");
function uuidFromHeader(data) {
  if (!data || data.length < 17) return null;
  const hex = Array.from(data.subarray(1, 17), (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`.toLowerCase();
}
__name(uuidFromHeader, "uuidFromHeader");
async function getOrder(db, id) {
  const row = await db.prepare(`SELECT id, plan_label, traffic_gb, days, price_cny, amount_cny,
    country, status, buyer_txn, created_ms, activated_ms, uuid FROM orders WHERE id = ?`).bind(String(id || "").trim()).first();
  if (!row) return null;
  return {
    id: row.id,
    plan_label: row.plan_label,
    traffic_gb: Number(row.traffic_gb),
    days: Number(row.days),
    price_cny: Number(row.price_cny),
    amount_cny: Number(row.amount_cny),
    country: String(row.country || ""),
    status: String(row.status),
    buyer_txn: String(row.buyer_txn || ""),
    created_ms: Number(row.created_ms),
    activated_ms: row.activated_ms == null ? null : Number(row.activated_ms),
    uuid: row.uuid || null
  };
}
__name(getOrder, "getOrder");
function randomOrderId() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return "ORD-" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}
__name(randomOrderId, "randomOrderId");
async function createOrderRow(db, plan, country, buyerTxn) {
  let id = null;
  for (let i = 0; i < 5; i++) {
    id = randomOrderId();
    try {
      await db.prepare(`INSERT INTO orders (id, plan_label, traffic_gb, days, price_cny, amount_cny,
        country, status, buyer_txn, created_ms, activated_ms, uuid)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, NULL, NULL)`).bind(id, plan.label, plan.traffic_gb, plan.days, plan.price_cny, plan.price_cny, country, buyerTxn, Date.now()).first();
      break;
    } catch (error) {
      if (/UNIQUE|PRIMARY KEY|constraint/i.test(String(error?.message || "")) && i < 4) continue;
      throw storageError(error);
    }
    id = null;
  }
  if (!id) throw new PublicError("Could not create order; please retry", 503);
  return id;
}
__name(createOrderRow, "createOrderRow");
async function approveOrder(db, orderId) {
  const order = await getOrder(db, orderId);
  if (!order) throw new PublicError("Order not found", 404);
  if (order.status === "rejected") throw new PublicError("Order was rejected", 400);
  let uuid = order.uuid;
  let activated = order.activated_ms;
  if (order.status === "pending") {
    uuid = crypto.randomUUID();
    activated = Date.now();
    const claimed = await db.prepare(`UPDATE orders SET status = 'active', uuid = ?, activated_ms = ?
      WHERE id = ? AND status = 'pending' RETURNING id`).bind(uuid, activated, order.id).first();
    if (!claimed) return { order: await getOrder(db, order.id), provisioned: false };
  }
  const expires = activated + order.days * 864e5;
  await db.prepare(`INSERT OR IGNORE INTO users (uuid, total_bytes, used_bytes, expires_ms, country, status, created_ms, note)
    VALUES (?, ?, 0, ?, ?, 'active', ?, ?)`).bind(uuid, Math.round(order.traffic_gb * GIB), expires, order.country, activated, "order:" + order.id).first();
  return { order: { ...order, status: "active", uuid, activated_ms: activated }, provisioned: true };
}
__name(approveOrder, "approveOrder");
async function rejectOrder(db, orderId) {
  const order = await getOrder(db, orderId);
  if (!order) throw new PublicError("Order not found", 404);
  if (order.status === "pending")
    await db.prepare(`UPDATE orders SET status = 'rejected' WHERE id = ? AND status = 'pending'`).bind(order.id).first();
  return { ...order, status: order.status === "pending" ? "rejected" : order.status };
}
__name(rejectOrder, "rejectOrder");
function timingSafeEqual(a, b) {
  const x = String(a || ""), y = String(b || "");
  if (x.length !== y.length) return false;
  let difference = 0;
  for (let i = 0; i < x.length; i++) difference |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return difference === 0;
}
__name(timingSafeEqual, "timingSafeEqual");
function clientIP(request) {
  const cf = request?.headers?.get?.("CF-Connecting-IP");
  if (cf && cf.trim()) return cf.trim().slice(0, 100);
  const xff = request?.headers?.get?.("X-Forwarded-For");
  if (xff && xff.trim()) return xff.split(",")[0].trim().slice(0, 100);
  return "unknown";
}
__name(clientIP, "clientIP");
function clientCountry(request) {
  const h = request?.headers?.get?.("CF-IPCountry");
  if (h && /^[A-Za-z]{2}$/.test(h.trim())) return h.trim().toUpperCase();
  const cf = request?.cf?.country;
  if (cf && /^[A-Za-z]{2}$/.test(String(cf).trim())) return String(cf).trim().toUpperCase();
  return "";
}
__name(clientCountry, "clientCountry");
async function checkRateLimit(db, key, limit, windowMs) {
  const now = Date.now();
  const row = await db.prepare(`INSERT INTO rate_limits (key, count, window_start) VALUES (?, 1, ?)
    ON CONFLICT(key) DO UPDATE SET
      count = CASE WHEN rate_limits.window_start + ? <= ? THEN 1 ELSE rate_limits.count + 1 END,
      window_start = CASE WHEN rate_limits.window_start + ? <= ? THEN ? ELSE rate_limits.window_start END
    RETURNING count`).bind(key, now, windowMs, now, windowMs, now, now).first();
  const count = Number(row?.count ?? 0);
  if (count > limit) throw new PublicError("Too many requests; please try again later", 429);
  return count;
}
__name(checkRateLimit, "checkRateLimit");
async function auditLog(db, kind, uuid, detail, ip, throttleKey) {
  try {
    if (throttleKey) {
      try {
        await checkRateLimit(db, "audit:" + kind + ":" + throttleKey, 1, 36e5);
      } catch (error) {
        if (error instanceof PublicError && error.status === 429) return;
        throw error;
      }
    }
    await db.prepare("INSERT INTO audit_log (ts, kind, uuid, detail, ip) VALUES (?, ?, ?, ?, ?)").bind(Date.now(), kind, uuid || "", detail || "", ip || "").first();
  } catch {
  }
}
__name(auditLog, "auditLog");
async function rotateUserUuid(db, oldUuid) {
  const id = String(oldUuid || "").trim().toLowerCase();
  if (!UUID_RE.test(id)) throw new PublicError("Invalid UUID", 400);
  const row = await db.prepare("SELECT uuid FROM users WHERE uuid = ?").bind(id).first();
  if (!row) throw new PublicError("User not found", 404);
  const next = crypto.randomUUID();
  const now = Date.now();
  await db.prepare("UPDATE users SET uuid = ? WHERE uuid = ?").bind(next, id).first();
  await db.prepare("UPDATE orders SET uuid = ? WHERE uuid = ?").bind(next, id).first();
  await db.prepare("UPDATE user_meta SET uuid = ?, rotated_ms = ? WHERE uuid = ?").bind(next, now, id).first();
  await db.prepare(`INSERT OR IGNORE INTO user_meta (uuid, first_ip, first_country, last_ip, last_country, rotated_ms)
    VALUES (?, '', '', '', '', ?)`).bind(next, now).first();
  await db.prepare("UPDATE usage_marks SET uuid = ? WHERE uuid = ?").bind(next, id).first();
  await db.prepare("DELETE FROM connections WHERE uuid = ?").bind(id).first();
  return next;
}
__name(rotateUserUuid, "rotateUserUuid");
async function findUserByPrefix(db, prefix) {
  const p = String(prefix || "").trim().toLowerCase();
  if (!/^[0-9a-f-]{8,36}$/.test(p)) return null;
  const rows = await db.prepare("SELECT uuid FROM users WHERE uuid LIKE ?").bind(p + "%").all();
  const list = rows?.results || [];
  if (list.length > 1) throw new PublicError("Ambiguous user prefix", 400);
  return list.length ? list[0].uuid : null;
}
__name(findUserByPrefix, "findUserByPrefix");
var CONN_TTL_MS = 18e4;
async function registerConnection(db, uuid, maxConnections) {
  const now = Date.now();
  try {
    await db.prepare("DELETE FROM connections WHERE last_seen <= ?").bind(now - CONN_TTL_MS).first();
    const row = await db.prepare("SELECT COUNT(*) AS n FROM connections WHERE uuid = ? AND last_seen > ?").bind(uuid, now - CONN_TTL_MS).first();
    if (Number(row?.n ?? 0) >= maxConnections) throw new PublicError("Too many connections for this account", 403);
    const connId = crypto.randomUUID();
    await db.prepare("INSERT INTO connections (uuid, conn_id, last_seen) VALUES (?, ?, ?)").bind(uuid, connId, now).first();
    return connId;
  } catch (error) {
    if (error instanceof PublicError && error.status === 403) throw error;
    return null;
  }
}
__name(registerConnection, "registerConnection");
async function refreshConnectionSeen(db, uuid, connId) {
  try {
    await db.prepare("UPDATE connections SET last_seen = ? WHERE uuid = ? AND conn_id = ?").bind(Date.now(), uuid, connId).first();
  } catch {
  }
}
__name(refreshConnectionSeen, "refreshConnectionSeen");
async function removeConnection(db, uuid, connId) {
  try {
    await db.prepare("DELETE FROM connections WHERE uuid = ? AND conn_id = ?").bind(uuid, connId).first();
  } catch {
  }
}
__name(removeConnection, "removeConnection");
async function recordIpBinding(db, uuid, ip, country) {
  try {
    if (!uuid || !ip || ip === "unknown") return;
    const row = await db.prepare("SELECT first_ip, first_country, last_ip, last_country FROM user_meta WHERE uuid = ?").bind(uuid).first();
    if (!row) {
      await db.prepare(`INSERT INTO user_meta (uuid, first_ip, first_country, last_ip, last_country, rotated_ms)
        VALUES (?, ?, ?, ?, ?, 0)`).bind(uuid, ip, country || "", ip, country || "").first();
      return;
    }
    if (row.last_ip !== ip || row.last_country !== (country || "")) {
      await db.prepare("UPDATE user_meta SET last_ip = ?, last_country = ? WHERE uuid = ?").bind(ip, country || "", uuid).first();
    }
  } catch {
  }
}
__name(recordIpBinding, "recordIpBinding");
async function getIpBinding(db, uuid) {
  try {
    const row = await db.prepare("SELECT first_ip, first_country, last_ip, last_country FROM user_meta WHERE uuid = ?").bind(uuid).first();
    return row || null;
  } catch {
    return null;
  }
}
__name(getIpBinding, "getIpBinding");
async function recordUsageMark(db, uuid, usedBytes) {
  try {
    const now = Date.now();
    const latest = await db.prepare("SELECT MAX(ts) AS t FROM usage_marks WHERE uuid = ?").bind(uuid).first();
    if (now - Number(latest?.t ?? 0) < 36e5) return;
    await db.prepare("INSERT INTO usage_marks (uuid, ts, used_bytes) VALUES (?, ?, ?)").bind(uuid, now, usedBytes).first();
    await db.prepare("DELETE FROM usage_marks WHERE uuid = ? AND ts < ?").bind(uuid, now - 2 * 864e5).first();
  } catch {
  }
}
__name(recordUsageMark, "recordUsageMark");
async function isUsageSpike(db, user, threshold, windowMs) {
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
  } catch {
    return false;
  }
}
__name(isUsageSpike, "isUsageSpike");
var HEALTH_STALE_MS = 864e5;
var HEALTH_REPORT_MAX_BYTES = 262144;
var HEALTH_REPORT_MAX_NODES = 2e3;
var HEALTH_FIELDS = /* @__PURE__ */ new Set(["node_id", "status", "tls_ms", "total_ms", "colo", "error", "checked_ms"]);
var HEALTH_SOURCES = [["home", "\u5BB6\u91CC"], ["github", "GitHub"]];
function nodeHealthKey(node) {
  return String(node.host || "").toLowerCase() + ":" + node.port + "#" + String(node.country || "").toUpperCase();
}
__name(nodeHealthKey, "nodeHealthKey");
async function nodeHealthId(secret, node, source = "home") {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode("cf-worker-quota:node-health:v2\n" + secret + "\n" + source + "\n" + nodeHealthKey(node))
  );
  return Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, "0")).join("");
}
__name(nodeHealthId, "nodeHealthId");
async function getNodeHealth(db, cfg, nodes) {
  const found = /* @__PURE__ */ new Map();
  try {
    if (!cfg.nodeHealthSecret || !nodes?.length) return found;
    const byId = /* @__PURE__ */ new Map();
    for (const [source] of HEALTH_SOURCES) {
      const ids = await Promise.all(nodes.map((n) => nodeHealthId(cfg.nodeHealthSecret, n, source)));
      ids.forEach((id, i) => byId.set(id, { node: nodes[i], source }));
    }
    const { results } = await db.prepare(`SELECT node_id, country, status, tls_ms, total_ms, colo, error,
      checked_ms, checks, successes FROM node_health`).bind().all();
    for (const row of results || []) {
      const hit = byId.get(String(row.node_id || ""));
      if (hit && String(row.country || "").toUpperCase() === String(hit.node.country || "").toUpperCase()) {
        const key = nodeHealthKey(hit.node);
        if (!found.has(key)) found.set(key, {});
        found.get(key)[hit.source] = row;
      }
    }
  } catch {
    return /* @__PURE__ */ new Map();
  }
  return found;
}
__name(getNodeHealth, "getNodeHealth");
function healthLine(rows, options = {}) {
  return HEALTH_SOURCES.map(([source, label]) => healthSourceLine(label, rows?.[source], options)).join("");
}
__name(healthLine, "healthLine");
function healthSourceLine(label, row, { showMs = true, counts = false } = {}) {
  const e = escapeHTML;
  const checked = Number(row?.checked_ms);
  if (!row || !Number.isFinite(checked) || checked <= 0 || checked > 864e13) return '<p class="health-line">\u5065\u5EB7\uFF08' + label + "\uFF09\uFF1A\u672A\u68C0\u67E5</p>";
  const when = e(new Date(checked).toISOString().slice(0, 19).replace("T", " ") + " UTC");
  if (Date.now() - checked > HEALTH_STALE_MS)
    return '<p class="health-line">\u5065\u5EB7\uFF08' + label + "\uFF09\uFF1A\u5DF2\u8FC7\u671F \xB7 \u6700\u8FD1\u5165\u53E3\u68C0\u67E5 " + when + "</p>";
  const status = row.status === "ok" ? "\u6B63\u5E38" : row.status === "fail" ? "\u5F02\u5E38" : e(row.status || "\u672A\u68C0\u67E5");
  const parts = ["\u5065\u5EB7\uFF08" + label + "\uFF09\uFF1A" + status];
  if (showMs && Number.isFinite(Number(row.total_ms)) && row.total_ms !== null) parts.push(e(row.total_ms) + " ms");
  if (showMs && Number.isFinite(Number(row.tls_ms)) && row.tls_ms !== null) parts.push("TLS " + e(row.tls_ms) + " ms");
  if (row.colo) parts.push("\u673A\u623F " + e(row.colo));
  if (row.error) parts.push("\u9519\u8BEF " + e(row.error));
  if (counts) parts.push("\u6210\u529F " + e(Number(row.successes ?? 0)) + "/" + e(Number(row.checks ?? 0)));
  parts.push("\u6700\u8FD1\u5165\u53E3\u68C0\u67E5 " + when);
  return '<p class="health-line">' + parts.join(" \xB7 ") + "</p>";
}
__name(healthSourceLine, "healthSourceLine");
function healthMs(value, field) {
  if (value === void 0 || value === null) return null;
  if (!Number.isInteger(value) || value < 0 || value > 6e5)
    throw new PublicError("Invalid health report: " + field, 400);
  return value;
}
__name(healthMs, "healthMs");
async function handleNodeHealthReport(request, db, cfg) {
  if (!cfg.nodeHealthSecret) throw new PublicError("Node health checks are not configured", 503);
  const auth = request.headers.get("Authorization") || "";
  const given = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!given || !timingSafeEqual(given, cfg.nodeHealthSecret))
    throw new PublicError("Invalid node health secret", 401);
  if (Number(request.headers.get("Content-Length") || 0) > HEALTH_REPORT_MAX_BYTES)
    throw new PublicError("Health report too large", 413);
  const text = await request.text();
  if (encoder.encode(text).length > HEALTH_REPORT_MAX_BYTES)
    throw new PublicError("Health report too large", 413);
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    throw new PublicError("Invalid health report JSON", 400);
  }
  if (!body || typeof body !== "object" || Array.isArray(body) || Object.keys(body).some((k) => k !== "nodes" && k !== "source") || !HEALTH_SOURCES.some(([source]) => source === body.source) || !Array.isArray(body.nodes) || !body.nodes.length || body.nodes.length > HEALTH_REPORT_MAX_NODES)
    throw new PublicError("Invalid health report", 400);
  const ids = await Promise.all(cfg.nodes.map((n) => nodeHealthId(cfg.nodeHealthSecret, n, body.source)));
  const known = new Map(ids.map((id, i) => [id, cfg.nodes[i]]));
  const now = Date.now();
  const seen = /* @__PURE__ */ new Set();
  const rows = body.nodes.map((entry) => {
    if (!entry || typeof entry !== "object" || Array.isArray(entry) || Object.keys(entry).some((k) => !HEALTH_FIELDS.has(k)))
      throw new PublicError("Invalid health report entry", 400);
    const node = known.get(String(entry.node_id || ""));
    if (!node || seen.has(entry.node_id)) throw new PublicError("Unknown or duplicate node in health report", 400);
    seen.add(entry.node_id);
    if (entry.status !== "ok" && entry.status !== "fail")
      throw new PublicError("Invalid health report: status", 400);
    const checked = entry.checked_ms;
    if (!Number.isInteger(checked) || checked < now - HEALTH_STALE_MS || checked > now + 3e5)
      throw new PublicError("Invalid health report: checked_ms", 400);
    const colo = String(entry.colo || "");
    if (colo && !/^[A-Z]{3}$/.test(colo)) throw new PublicError("Invalid health report: colo", 400);
    const error = String(entry.error || "");
    if (error && (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(error) || /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i.test(error) || [cfg.nodeHealthSecret, cfg.adminPassword, cfg.uuid].some((v) => v && error.includes(v))))
      throw new PublicError("Invalid health report: error", 400);
    if (entry.status === "ok" && error) throw new PublicError("Invalid health report: error", 400);
    return {
      node_id: entry.node_id,
      country: String(node.country || "").toUpperCase(),
      status: entry.status,
      tls_ms: healthMs(entry.tls_ms, "tls_ms"),
      total_ms: healthMs(entry.total_ms, "total_ms"),
      colo,
      error,
      checked_ms: checked
    };
  });
  try {
    await checkRateLimit(db, "health-report-" + body.source, 1, 6e4);
    for (const r of rows) {
      await db.prepare(`INSERT INTO node_health (node_id, country, status, tls_ms, total_ms, colo, error, checked_ms, checks, successes)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
        ON CONFLICT(node_id) DO UPDATE SET country = excluded.country, status = excluded.status,
          tls_ms = excluded.tls_ms, total_ms = excluded.total_ms, colo = excluded.colo,
          error = excluded.error, checked_ms = excluded.checked_ms,
          checks = node_health.checks + 1, successes = node_health.successes + excluded.successes`).bind(
        r.node_id,
        r.country,
        r.status,
        r.tls_ms,
        r.total_ms,
        r.colo,
        r.error,
        r.checked_ms,
        r.status === "ok" ? 1 : 0
      ).first();
    }
  } catch (error) {
    throw storageError(error);
  }
  return response(JSON.stringify({ ok: true, source: body.source, updated: rows.length }), 200, "application/json; charset=utf-8");
}
__name(handleNodeHealthReport, "handleNodeHealthReport");
function displayName(node, usage) {
  if (!usage) return node.name;
  const date = new Date(usage.expires).toISOString().slice(0, 10);
  return `${node.name} | \u5269${(usage.remaining / GIB).toFixed(2)}G/\u5171${(usage.total / GIB).toFixed(2)}G | ${date}`;
}
__name(displayName, "displayName");
function withDisplayNames(nodes, usage) {
  return nodes.map((n) => ({ ...n, name: displayName(n, usage) }));
}
__name(withDisplayNames, "withDisplayNames");
function parseSingleNode(kind, count = DEFAULT_HOSTS.length) {
  const m = /^n(\d+)$/.exec(kind || "");
  if (!m) return -1;
  const i = Number(m[1]);
  return i >= 1 && i <= count ? i - 1 : -1;
}
__name(parseSingleNode, "parseSingleNode");
function isSubscriptionKind(kind) {
  return SUBSCRIPTION_TYPES.has(kind) || /^n\d+$/.test(kind || "");
}
__name(isSubscriptionKind, "isSubscriptionKind");
function directNodes(cfg, nodes) {
  return cfg.tlsOnly ? nodes.filter((n) => n.tls) : nodes;
}
__name(directNodes, "directNodes");
async function charge(db, cfg, bytes) {
  if (Date.now() >= cfg.expires) throw new PublicError("Subscription expired", 403);
  if (!Number.isSafeInteger(bytes) || bytes < 0) throw new Error("Invalid byte count");
  if (!bytes) return;
  if (bytes > cfg.total) throw new PublicError("Quota exhausted", 403);
  if ((cfg.table || "traffic") === "users") {
    const row2 = await db.prepare(`UPDATE users SET used_bytes = used_bytes + ?
      WHERE uuid = ? AND status = 'active' AND used_bytes <= ? - ? RETURNING used_bytes`).bind(bytes, cfg.uuid, cfg.total, bytes).first();
    if (!row2) {
      const account = await db.prepare("SELECT status FROM users WHERE uuid = ?").bind(cfg.uuid).first();
      if (!account) throw new PublicError("Account not found", 403);
      if (account.status !== "active") throw new PublicError("Account disabled", 403);
      throw new PublicError("Quota exhausted", 403);
    }
    return;
  }
  const row = await db.prepare(`INSERT INTO traffic (uuid, used_bytes, updated_at) VALUES (?, ?, ?)
    ON CONFLICT(uuid) DO UPDATE SET used_bytes = traffic.used_bytes + excluded.used_bytes,
    updated_at = excluded.updated_at WHERE traffic.used_bytes <= ? - excluded.used_bytes
    RETURNING used_bytes`).bind(cfg.uuid, bytes, Date.now(), cfg.total).first();
  if (!row) throw new PublicError("Quota exhausted", 403);
}
__name(charge, "charge");
var UsageLedger = class {
  static {
    __name(this, "UsageLedger");
  }
  constructor(db, cfg, used = 0, options = {}) {
    this.db = db;
    this.cfg = cfg;
    this.used = used;
    this.pending = 0;
    this.flushBytes = options.flushBytes ?? FLUSH_BYTES;
    this.flushMs = options.flushMs ?? FLUSH_MS;
    this.onFlushError = options.onFlushError || (() => {
    });
    this.timer = null;
    this.tail = Promise.resolve();
  }
  async authorize(n) {
    if (Date.now() >= this.cfg.expires) throw new PublicError("Subscription expired", 403);
    if (!Number.isSafeInteger(n) || n < 0) throw new Error("Invalid byte count");
    if (!n) return;
    if (this.used + this.pending + n > this.cfg.total) {
      await this.flush();
      if (this.used + n > this.cfg.total) throw new PublicError("Quota exhausted", 403);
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
        this.flush().catch((error) => {
          try {
            this.onFlushError(error);
          } catch {
          }
        });
      }, this.flushMs);
    } catch {
    }
  }
  clearTimer() {
    try {
      clearTimeout(this.timer);
    } catch {
    }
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
    this.tail = p.catch(() => {
    });
    return p;
  }
};
var UUID_LOG_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
function redact(value, limit = 500) {
  return String(value ?? "").replace(UUID_LOG_RE, "<uuid>").slice(0, limit);
}
__name(redact, "redact");
function storageError(error) {
  if (error instanceof PublicError) return error;
  const text = String(error?.message || error || "");
  let message = "";
  if (/no such table/i.test(text)) message = "A D1 table is missing; run schema.sql on the bound database";
  else if (/D1_ERROR|SQLITE_|SQLITE |D1_TYPE|D1 /i.test(text)) message = "D1 database error; check the D1 binding and its database";
  if (!message) return error;
  const wrapped = new PublicError(message, 503);
  wrapped.cause = error;
  return wrapped;
}
__name(storageError, "storageError");
function logError(error, request, event = "request_failed") {
  try {
    const known = error instanceof PublicError;
    let path = "";
    try {
      path = redact(new URL(request.url).pathname.replace(/^\/[^/]+/, "/<uuid>"), 300);
    } catch {
    }
    const cause = error?.cause;
    console.error(JSON.stringify({
      event,
      known,
      path,
      name: error?.name,
      message: redact(error?.message || error),
      ...cause ? { cause: redact(cause?.message || cause) } : {},
      ...known ? {} : { stack: redact(error?.stack, 2e3) }
    }));
  } catch {
  }
}
__name(logError, "logError");
function errorResponse(error) {
  try {
    const known = error instanceof PublicError;
    const status = known ? error.status : 503;
    return response(known ? error.message : "Service temporarily unavailable", status >= 400 && status <= 599 ? status : 503);
  } catch {
    return new Response("Service temporarily unavailable", { status: 503 });
  }
}
__name(errorResponse, "errorResponse");
function asHead(request, res) {
  try {
    if (!request || request.method !== "HEAD" || !res || res.status === 101) return res;
    const headers = new Headers(res.headers);
    headers.delete("content-length");
    return new Response(null, { status: res.status, statusText: res.statusText, headers });
  } catch {
    return res || new Response("Service temporarily unavailable", { status: 503 });
  }
}
__name(asHead, "asHead");
function database(env) {
  const d1 = env.D1;
  if (!d1 || typeof d1.prepare !== "function") throw new PublicError('D1 binding required for quota enforcement; bind a D1 database named "D1"', 503);
  if (typeof d1.withSession !== "function") return d1;
  try {
    const session = d1.withSession("first-primary");
    if (!session || typeof session.prepare !== "function") return d1;
    return session;
  } catch (error) {
    const mapped = storageError(error);
    if (mapped instanceof PublicError) throw mapped;
    const wrapped = new PublicError("D1 database error; check the D1 binding and its database", 503);
    wrapped.cause = error;
    throw wrapped;
  }
}
__name(database, "database");
async function handleRequest(request, env, ctx) {
  if (!env || typeof env !== "object") throw new PublicError("Worker environment unavailable", 503);
  const url = new URL(request.url);
  const ws = request.method === "GET" && request.headers.get("Upgrade")?.toLowerCase() === "websocket";
  if ((request.method === "GET" || request.method === "HEAD") && url.pathname === "/" && !ws) {
    return new Response(null, { status: 302, headers: { Location: "/buy", "Cache-Control": "no-store" } });
  }
  const cfg = readConfig(env);
  const parts = url.pathname.split("/");
  if (parts[1] === "buy" || parts[1] === "order" || parts[1] === "payment-qr") {
    if (ws) return response("Not found", 404);
    return handlePublic(request, env, cfg, url, parts);
  }
  if (parts[1] === "health" && parts[2] === "report" && parts.length === 3) {
    if (ws) return response("Not found", 404);
    if (request.method !== "POST") return response("Method not allowed", 405, void 0, { Allow: "POST" });
    return handleNodeHealthReport(request, database(env), cfg);
  }
  const kind = parts[2] || "";
  if (kind === "admin") {
    if (parts.length < 2 || !equalUUID(parts[1], cfg.uuid)) return response("Not found", 404);
    return handleAdmin(request, env, cfg, url, parts);
  }
  if (request.method !== "GET" && request.method !== "HEAD" && !(request.method === "POST" && kind === "rotate" && parts.length === 3))
    return response("Method not allowed", 405, void 0, { Allow: "GET, HEAD" });
  if (ws) {
    if (url.pathname !== "/" && url.pathname !== "/ws") return response("Not found", 404);
    if (!ctx || typeof ctx.waitUntil !== "function") throw new PublicError("Execution context unavailable", 503);
    return openTunnel(request, cfg, database(env), ctx);
  }
  if (parts.length < 2 || !UUID_RE.test(parts[1])) return response("Not found", 404);
  if (parts.length === 3 && isSubscriptionKind(kind) || kind === "qr" && parts.length === 4 && isSubscriptionKind(parts[3]))
    return response("Subscription links disabled", 410);
  if (kind === "qr") return response("Not found", 404);
  const db = database(env);
  let account;
  try {
    account = await resolveAccount(db, cfg, parts[1].toLowerCase());
  } catch (error) {
    throw storageError(error);
  }
  if (!account) {
    await auditLog(db, "bad_uuid", parts[1].toLowerCase(), "unknown UUID", clientIP(request), clientIP(request));
    return response("Not found", 404);
  }
  const usage = accountUsage(account);
  const rcfg = effectiveConfig(cfg, account);
  if (kind === "rotate" && parts.length === 3) {
    if (request.method !== "POST") return response("Method not allowed", 405, void 0, { Allow: "POST" });
    return handleSelfRotate(request, db, cfg, account, url);
  }
  if (parts.length > 3 || kind && kind !== "usage") return response("Not found", 404);
  if (kind === "usage") return response(JSON.stringify(usage), 200, "application/json; charset=utf-8");
  const blocked = account.status !== "active" ? "Account disabled" : usage.expired ? "Subscription expired" : usage.exhausted ? "Quota exhausted" : null;
  if (usage.exhausted && account.status === "active" && !usage.expired)
    await auditLog(db, "quota_block", account.uuid, "quota exhausted", clientIP(request), account.uuid);
  if (!blocked && account.source === "user") {
    await recordUsageMark(db, account.uuid, account.used);
    await recordIpBinding(db, account.uuid, clientIP(request), clientCountry(request));
  }
  const displayNodes = withDisplayNames(directNodes(rcfg, rcfg.nodes), usage);
  const health = await getNodeHealth(db, cfg, rcfg.nodes);
  return renderPage(rcfg, usage, url.origin, displayNodes, account.status !== "active" ? "\u5DF2\u505C\u7528" : null, account, health);
}
__name(handleRequest, "handleRequest");
async function handleSelfRotate(request, db, cfg, account, url) {
  const e = escapeHTML;
  if (account.source !== "user") throw new PublicError("The owner UUID cannot be rotated here", 403);
  const ip = clientIP(request);
  try {
    await checkRateLimit(db, "rotate:" + account.uuid, 3, 36e5);
  } catch (error) {
    if (error instanceof PublicError && error.status === 429) throw error;
  }
  const intervalMs = cfg.rotateIntervalDays * 864e5;
  let meta = null;
  try {
    meta = await db.prepare("SELECT rotated_ms FROM user_meta WHERE uuid = ?").bind(account.uuid).first();
  } catch {
  }
  const last = Number(meta?.rotated_ms ?? 0);
  if (last && Date.now() - last < intervalMs) {
    const days = Math.ceil((intervalMs - (Date.now() - last)) / 864e5);
    throw new PublicError("UUID rotation is limited to once per " + cfg.rotateIntervalDays + " days; please try again in " + days + " day(s)", 429);
  }
  let next;
  try {
    next = await rotateUserUuid(db, account.uuid);
  } catch (error) {
    throw storageError(error);
  }
  await auditLog(db, "self_rotate", account.uuid, "rotated to " + next.slice(0, 8) + "\u2026", ip);
  const statusPage = url.origin + "/" + next;
  return simplePage("UUID \u5DF2\u8F6E\u6362", `<section><p>\u65E7 UUID \u5DF2\u7ACB\u5373\u5931\u6548\uFF0C\u8BF7\u6253\u5F00\u65B0\u7684\u8282\u70B9\u9875\u91CD\u65B0\u590D\u5236\u76F4\u63A5\u8282\u70B9\u3002</p>
  <label>\u65B0 UUID</label><input readonly value="${e(next)}">
  <label>\u65B0\u8282\u70B9\u9875</label><input readonly value="${e(statusPage)}">
  <p><small>\u4E0B\u6B21\u8F6E\u6362\u9700\u95F4\u9694 ${cfg.rotateIntervalDays} \u5929\u3002</small></p></section>`, "'self'");
}
__name(handleSelfRotate, "handleSelfRotate");
function simplePage(title, body, imgSrc = "'none'", cspExtra = "", pageClass = "") {
  const html = [
    '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>',
    escapeHTML(title),
    "</title><style>",
    "*{box-sizing:border-box}",
    ":root{color-scheme:light}",
    'body{min-height:100vh;font:16px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;background:#f4f7fb;color:#172437}',
    "main{width:calc(100% - 32px);max-width:720px;margin:clamp(16px,4vw,36px) auto;padding:0 0 24px}",
    "main>h1{margin:0 0 18px;font-size:clamp(1.55rem,4vw,2rem);line-height:1.2;letter-spacing:-.02em}",
    "section{background:#fff;padding:clamp(16px,3vw,24px);border:1px solid #e1e8f0;border-radius:16px;margin:16px 0;box-shadow:0 8px 24px #1724370a}",
    "h2{font-size:1.15rem;line-height:1.3;margin:0 0 12px}",
    "small{color:#526273}",
    "label{display:block;margin-top:12px;font-weight:600}",
    "input:not([type=hidden]),select{display:block;width:100%;min-height:44px;padding:10px 12px;border:1px solid #bcc8d7;border-radius:8px;background:#fff;color:inherit;font:inherit}",
    "input[type=radio]{display:inline-block;width:auto;min-height:0;margin-right:6px;accent-color:#145ad3}",
    "button{min-height:44px;padding:10px 16px;border:0;border-radius:9px;background:#145ad3;color:#fff;cursor:pointer;font:inherit;font-weight:650;transition:background-color .15s,transform .15s}",
    "button:hover{background:#0e49b2;transform:translateY(-1px)}",
    "a{color:#145ad3}",
    ":focus-visible{outline:3px solid #60a5fa;outline-offset:3px}",
    "table{width:100%;border-collapse:collapse}",
    "td,th{border-bottom:1px solid #e3e9f0;padding:10px 8px;text-align:left;vertical-align:top}",
    ".table-wrap{overflow:auto;overscroll-behavior-x:contain;border:1px solid #e3e9f0;border-radius:10px}",
    ".qr{border:2px dashed #bcc8d7;border-radius:12px;padding:20px;text-align:center;color:#526273}",
    ".qr-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,260px),1fr));gap:14px;margin:18px 0}",
    ".qr-card{min-width:0;border:1px solid #dce5ef;border-radius:12px;padding:14px;background:#f8fafc;text-align:center}",
    ".qr-card h2,.qr-extra h2{margin:0 0 8px;font-size:1.05rem}",
    ".qr-card img{display:block;width:100%;max-width:320px;max-height:420px;object-fit:contain;margin:0 auto;border-radius:8px}",
    ".qr-extra{margin-top:14px}",
    ".qr img{display:block;max-width:260px;width:100%;height:auto;margin:10px auto 0}",
    "details{margin:8px 0}",
    "summary{cursor:pointer;color:#145ad3;font-weight:600}",
    ".admin main{max-width:1200px}",
    ".admin-head{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:18px 22px;background:#10243d;color:#fff;border-radius:16px}",
    ".admin-head .admin-brand{margin:0;color:#fff;font-size:1.1rem;font-weight:750}",
    ".admin-head p{margin:3px 0 0;color:#d4dfeb;font-size:13px}",
    ".admin-nav{display:flex;gap:8px;flex-wrap:wrap;margin:14px 0 20px}",
    ".admin-nav a{display:inline-flex;align-items:center;min-height:44px;text-decoration:none;color:#33465d;background:#fff;border:1px solid #dbe3ed;border-radius:9px;padding:8px 15px;font-weight:650}",
    ".admin-nav a[aria-current=page]{background:#145ad3;border-color:#145ad3;color:#fff}",
    ".admin-section{background:#fff;padding:20px;border:1px solid #e1e8f0;border-radius:14px;margin:14px 0;box-shadow:0 8px 24px #1724370a}",
    ".admin-section h2{font-size:16px;margin:0 0 12px}",
    ".metric-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:14px 0}",
    ".metric{background:#fff;border:1px solid #e0e7f0;border-radius:12px;padding:16px}",
    ".metric span{display:block;color:#526273;font-size:13px}",
    ".metric strong{display:block;color:#172437;font-size:24px;margin-top:4px}",
    ".table-wrap:focus-visible{outline:3px solid #60a5fa;outline-offset:3px}",
    ".admin table{min-width:860px}",
    ".admin th{background:#f6f8fb;color:#526273;font-size:13px;position:sticky;top:0}",
    ".admin td{font-size:14px}",
    ".admin tr:hover td{background:#f8fbff}",
    ".admin form{white-space:nowrap}",
    ".admin form button{min-height:38px;margin:3px 4px;padding:7px 10px;font-size:13px}",
    ".admin .muted{color:#d4dfeb}",
    ".health-line{margin:6px 0 12px;color:#526273;font-size:.9rem}",
    ".admin-warning{background:#fff4e5;border:1px solid #e8a13a;color:#6b3d00;border-radius:12px;padding:14px 16px;margin:14px 0;font-weight:650}",
    "@media(max-width:700px){main{width:calc(100% - 24px);margin:14px auto;padding-bottom:18px}.admin main{margin:14px auto}.admin-head{align-items:flex-start;flex-direction:column;padding:16px}.admin-section{padding:14px}.admin-nav a{padding:8px 11px}.metric-grid{grid-template-columns:repeat(auto-fit,minmax(140px,1fr))}.metric strong{font-size:20px}}",
    "@media(prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;transition-duration:.01ms!important}}",
    '</style></head><body class="',
    escapeHTML(pageClass),
    '"><main><h1>',
    escapeHTML(title),
    "</h1>",
    body,
    "</main></body></html>"
  ].join("");
  return response(html, 200, "text/html; charset=utf-8", {
    "Content-Security-Policy": "default-src 'none'; img-src " + imgSrc + "; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'" + (cspExtra ? "; " + cspExtra : "")
  });
}
__name(simplePage, "simplePage");
function adminPage(title, active, body, cfg) {
  const warning = cfg && !cfg.adminPassword ? '<p class="admin-warning" role="alert">\u5C1A\u672A\u8BBE\u7F6E ADMIN \u7BA1\u7406\u5458\u5BC6\u7801\uFF1A\u540E\u53F0\u76EE\u524D\u53EA\u9760 URL \u91CC\u7684\u7AD9\u957F UUID \u4FDD\u62A4\u3002\u8BF7\u5728 Cloudflare Worker \u8BBE\u7F6E\u4E2D\u6DFB\u52A0 ADMIN\uFF08\u5EFA\u8BAE\u7528\u5BC6\u94A5\u7C7B\u578B\uFF09\uFF0C\u8BBE\u7F6E\u540E\u540E\u53F0\u8FD8\u9700\u8981\u767B\u5F55\u5BC6\u7801\u3002</p>' : "";
  const nav = [["users", "\u7528\u6237\u7BA1\u7406"], ["orders", "\u8BA2\u5355\u7BA1\u7406"], ["nodes", "\u8282\u70B9\u5065\u5EB7"], ["audit", "\u5BA1\u8BA1\u65E5\u5FD7"]].map(([key, label]) => '<a href="' + key + '"' + (key === active ? ' aria-current="page"' : "") + ">" + label + "</a>").join("");
  const shell = '<header class="admin-head"><div><p class="admin-brand">cf-worker-quota</p><p>\u7AD9\u957F\u63A7\u5236\u53F0 \xB7 ' + escapeHTML(title) + '</p></div><span class="muted">Cloudflare Worker</span></header><nav class="admin-nav" aria-label="\u7BA1\u7406\u5BFC\u822A">' + nav + "</nav>" + warning + body;
  return simplePage(title, shell, "'none'", "", "admin");
}
__name(adminPage, "adminPage");
function adminMetrics(items) {
  return `<div class="metric-grid">${items.map(([label, value]) => `<div class="metric"><span>${escapeHTML(label)}</span><strong>${escapeHTML(String(value))}</strong></div>`).join("")}</div>`;
}
__name(adminMetrics, "adminMetrics");
function redirect303(location) {
  return new Response(null, { status: 303, headers: { Location: location, "Cache-Control": "no-store" } });
}
__name(redirect303, "redirect303");
async function handlePublic(request, env, cfg, url, parts) {
  if (parts[1] === "payment-qr") {
    if (parts.length !== 3 || !["alipay.jpg", "wechat.jpg"].includes(parts[2])) return response("Not found", 404);
    if (request.method !== "GET" && request.method !== "HEAD") return response("Method not allowed", 405, void 0, { Allow: "GET, HEAD" });
    return paymentQrResponse(request, env, parts[2] === "alipay.jpg" ? "alipay" : "wechat");
  }
  if (parts[1] === "buy") {
    if (parts.length === 2 && request.method === "GET") return renderBuyPage(cfg, url);
    if (parts.length === 3 && parts[2] === "order" && request.method === "POST") return createOrderEndpoint(request, cfg, database(env), url);
    if (parts.length === 2 || parts.length === 3 && parts[2] === "order") return response("Method not allowed", 405, void 0, { Allow: "GET, POST" });
    return response("Not found", 404);
  }
  if (parts[1] === "order") {
    if (parts.length === 3 && request.method === "GET") return renderOrderPage(request, cfg, database(env), url, parts[2]);
    if (parts.length === 3) return response("Method not allowed", 405, void 0, { Allow: "GET" });
    return response("Not found", 404);
  }
  return response("Not found", 404);
}
__name(handlePublic, "handlePublic");
async function paymentQrResponse(request, env, provider) {
  if (!env.ASSETS) return response("Payment images unavailable", 503);
  const assetRequest = new Request(new URL(`/payment-qr/${provider}.jpg`, request.url), { method: "GET" });
  const asset = await env.ASSETS.fetch(assetRequest);
  if (!asset.ok) return response("Not found", 404);
  const bytes = await asset.arrayBuffer();
  return new Response(request.method === "HEAD" ? null : bytes, {
    status: 200,
    headers: {
      "Content-Type": "image/jpeg",
      "Cache-Control": "public, max-age=3600",
      "Content-Length": String(bytes.byteLength)
    }
  });
}
__name(paymentQrResponse, "paymentQrResponse");
function renderBuyPage(cfg, url) {
  const e = escapeHTML;
  const countries = nodeCountries(cfg.nodes);
  if (!countries.length) return simplePage("\u8D2D\u4E70\u6D41\u91CF", `<section><p>\u6682\u65E0\u53EF\u9009\u56FD\u5BB6\uFF0C\u8BF7\u7A0D\u540E\u518D\u8BD5\u3002</p></section>`);
  const planIndex = url.searchParams.has("plan") ? Number(url.searchParams.get("plan")) : -1;
  const countryCode = String(url.searchParams.get("country") || "").trim().toUpperCase();
  const plan = Number.isInteger(planIndex) ? cfg.plans[planIndex] : void 0;
  const country = countries.find((c) => c.code === countryCode) || null;
  if (plan && country) {
    const qr = `<div class="qr-grid" aria-label="\u9009\u62E9\u652F\u4ED8\u65B9\u5F0F">
      <article class="qr-card"><h2>\u652F\u4ED8\u5B9D</h2><img src="/payment-qr/alipay.jpg" alt="\u652F\u4ED8\u5B9D\u6536\u6B3E\u7801"></article>
      <article class="qr-card"><h2>\u5FAE\u4FE1\u652F\u4ED8</h2><img src="/payment-qr/wechat.jpg" alt="\u5FAE\u4FE1\u652F\u4ED8\u6536\u6B3E\u7801"></article>
    </div>` + (cfg.payQrUrl ? `<div class="qr qr-extra"><h2>\u5907\u7528\u6536\u6B3E\u7801</h2><img src="${e(cfg.payQrUrl)}" alt="\u5907\u7528\u6536\u6B3E\u7801"></div>` : "");
    const turnstile = cfg.turnstileSiteKey ? `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer><\/script><div class="cf-turnstile" data-sitekey="${e(cfg.turnstileSiteKey)}"></div>` : "";
    return simplePage(
      "\u4ED8\u6B3E",
      `<section><p>\u5957\u9910\uFF1A${e(plan.label)} \xB7 ${plan.traffic_gb}G / ${plan.days}\u5929<br>\u56FD\u5BB6\uFF1A${e(country.label)}<br>\u5E94\u4ED8\u91D1\u989D\uFF1A<strong>\xA5${plan.price_cny}</strong></p><p><small>\u8BF7\u6309\u4E0A\u65B9\u91D1\u989D\u4ED8\u6B3E\u3002\u6D41\u91CF\u4E0E\u6709\u6548\u671F\u81EA\u5546\u5BB6\u786E\u8BA4\u5F00\u901A\u65F6\u8D77\u7B97\u3002</small></p>${qr}
    <form method="post" action="/buy/order"><input type="hidden" name="plan" value="${cfg.plans.indexOf(plan)}"><input type="hidden" name="country" value="${country.code}">
    <label>\u4EA4\u6613\u5355\u53F7\uFF08\u53EF\u9009\uFF0C\u586B\u5FAE\u4FE1/\u652F\u4ED8\u5B9D\u4ED8\u6B3E\u540E\u7684\u5355\u53F7\u65B9\u4FBF\u6838\u5BF9\uFF09<input name="buyer_txn" maxlength="128" autocomplete="off"></label>
    ${turnstile}
    <button type="submit">\u6211\u5DF2\u4ED8\u6B3E</button></form><p><a href="/buy">\u91CD\u65B0\u9009\u62E9</a></p></section>`,
      "'self' https:",
      turnstile ? "script-src https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com" : ""
    );
  }
  const planOptions = cfg.plans.map((p, i) => `<label><input type="radio" name="plan" value="${i}"${i === 0 ? " checked" : ""}> ${e(p.label)} \xB7 ${p.traffic_gb}G / ${p.days}\u5929 \xB7 \xA5${p.price_cny}</label>`).join("");
  const countryOptions = countries.map((c) => `<option value="${c.code}">${e(c.label)}</option>`).join("");
  return simplePage("\u8D2D\u4E70\u6D41\u91CF", `<section><form method="get" action="/buy"><p>\u9009\u62E9\u5957\u9910\uFF1A</p>${planOptions}
  <label>\u56FD\u5BB6<select name="country">${countryOptions}</select></label>
  <button type="submit">\u67E5\u770B\u6536\u6B3E\u7801</button></form><p><small>\u6D41\u91CF\u4E0E\u6709\u6548\u671F\u81EA\u5546\u5BB6\u786E\u8BA4\u5F00\u901A\u65F6\u8D77\u7B97\uFF1B\u56FD\u5BB6\u4E0D\u52A0\u4EF7\u3002</small></p></section>`);
}
__name(renderBuyPage, "renderBuyPage");
async function createOrderEndpoint(request, cfg, db, url) {
  let form;
  try {
    form = await request.formData();
  } catch {
    throw new PublicError("Invalid form data", 400);
  }
  const planIndex = Number(form.get("plan"));
  const country = String(form.get("country") || "").trim().toUpperCase();
  const buyerTxn = String(form.get("buyer_txn") || "").trim().slice(0, 128);
  const plan = Number.isInteger(planIndex) ? cfg.plans[planIndex] : void 0;
  if (!plan) throw new PublicError("Invalid plan", 400);
  if (!nodeCountries(cfg.nodes).some((c) => c.code === country)) throw new PublicError("Invalid country", 400);
  try {
    await checkRateLimit(db, "buy:" + clientIP(request), cfg.orderLimit, cfg.orderWindowMs);
  } catch (error) {
    if (error instanceof PublicError && error.status === 429) throw error;
  }
  if (cfg.turnstileSecretKey) await verifyTurnstile(cfg, String(form.get("cf-turnstile-response") || ""));
  if (buyerTxn) { const dup = await db.prepare("SELECT id FROM orders WHERE buyer_txn = ? LIMIT 1").bind(buyerTxn).first(); if (dup) throw new PublicError("该交易单号已提交过订单，请勿重复下单", 409); }
  let id;
  try {
    id = await createOrderRow(db, plan, country, buyerTxn);
  } catch (error) {
    throw storageError(error);
  }
  return redirect303("/order/" + id);
}
__name(createOrderEndpoint, "createOrderEndpoint");
async function verifyTurnstile(cfg, token) {
  if (!token) throw new PublicError("Please complete the human verification", 400);
  let res;
  try {
    res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ secret: cfg.turnstileSecretKey, response: token })
    });
  } catch {
    throw new PublicError("Human verification is temporarily unavailable; please retry", 503);
  }
  let data = null;
  try {
    data = await res.json();
  } catch {
  }
  if (!data?.success) throw new PublicError("Human verification failed; please retry", 400);
}
__name(verifyTurnstile, "verifyTurnstile");
async function renderOrderPage(request, cfg, db, url, orderId) {
  const e = escapeHTML;
  try {
    await checkRateLimit(db, "order-page:" + clientIP(request), cfg.orderPageLimit, cfg.orderPageWindowMs);
  } catch (error) {
    if (error instanceof PublicError && error.status === 429) throw error;
  }
  let order;
  try {
    order = await getOrder(db, orderId);
  } catch (error) {
    throw storageError(error);
  }
  if (!order) return response("Not found", 404);
  const head = `<section><p>\u8BA2\u5355\u53F7\uFF1A${e(order.id)}<br>\u5957\u9910\uFF1A${e(order.plan_label)} \xB7 ${order.traffic_gb}G / ${order.days}\u5929<br>\u56FD\u5BB6\uFF1A${e(countryLabel(order.country))}<br>\u91D1\u989D\uFF1A\xA5${order.amount_cny}${order.buyer_txn ? "<br>\u4EA4\u6613\u5355\u53F7\uFF1A" + e(order.buyer_txn) : ""}<br>\u4E0B\u5355\u65F6\u95F4\uFF1A${e(new Date(order.created_ms).toISOString())}</p>`;
  if (order.status === "pending")
    return simplePage("\u8BA2\u5355\u5F85\u786E\u8BA4", head + `<p><strong>\u7B49\u5F85\u5546\u5BB6\u786E\u8BA4\u6536\u6B3E\u3002</strong></p><p><small>\u8BF7\u4FDD\u7559\u6B64\u9875\u9762\uFF1B\u5546\u5BB6\u786E\u8BA4\u540E\u5237\u65B0\u5373\u53EF\u770B\u5230\u76F4\u63A5\u8282\u70B9\u3002</small></p></section>`);
  if (order.status === "rejected")
    return simplePage("\u8BA2\u5355\u672A\u901A\u8FC7", head + `<p><strong>\u8BA2\u5355\u672A\u901A\u8FC7\u5BA1\u6838\u3002</strong></p><p><small>\u5982\u6709\u7591\u95EE\u8BF7\u8054\u7CFB\u5546\u5BB6\u3002</small></p></section>`);
  let account = null;
  try {
    account = order.uuid ? await resolveAccount(db, cfg, order.uuid) : null;
  } catch (error) {
    throw storageError(error);
  }
  if (!account) return simplePage("\u8BA2\u5355\u5DF2\u5F00\u901A", head + `<p>\u8D26\u53F7\u672A\u627E\u5230\uFF0C\u8BF7\u8054\u7CFB\u5546\u5BB6\u3002</p></section>`);
  const usage = accountUsage(account);
  const rcfg = effectiveConfig(cfg, account);
  const nodes = withDisplayNames(directNodes(rcfg, rcfg.nodes), usage);
  const health = await getNodeHealth(db, cfg, rcfg.nodes);
  const nodeLinks = nodes.map((n) => `<label>${e(n.name)} \xB7 \u8282\u70B9</label><input readonly value="${e(vlessURI(rcfg, url.hostname, n))}">${healthLine(health.get(nodeHealthKey(n)), { showMs: false })}`).join("");
  return simplePage("\u8BA2\u5355\u5DF2\u5F00\u901A", head + `<p><strong>\u5DF2\u5F00\u901A\uFF1A</strong>\u5269\u4F59 ${(usage.remaining / GIB).toFixed(2)}G / \u5171 ${(usage.total / GIB).toFixed(2)}G \xB7 \u5230\u671F ${e(new Date(account.expires).toISOString().slice(0, 10))}</p>
  ${nodeLinks || "<p>\u8BE5\u56FD\u5BB6\u6682\u65E0\u53EF\u7528\u8282\u70B9\uFF0C\u8BF7\u8054\u7CFB\u5546\u5BB6\u3002</p>"}</section>`);
}
__name(renderOrderPage, "renderOrderPage");
async function adminSessionToken(cfg) {
  const hash = await crypto.subtle.digest("SHA-256", encoder.encode(cfg.adminPassword + ":" + cfg.uuid));
  return Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, "0")).join("");
}
__name(adminSessionToken, "adminSessionToken");
async function adminAuthed(request, cfg) {
  if (!cfg.adminPassword) return true;
  const cookie = request.headers.get("Cookie") || "";
  const m = /(?:^|;\s*)admin_session=([^;]+)/.exec(cookie);
  if (!m) return false;
  return timingSafeEqual(m[1], await adminSessionToken(cfg));
}
__name(adminAuthed, "adminAuthed");
async function requireAdmin(request, cfg, form) {
  if (!cfg.adminPassword) return;
  if (await adminAuthed(request, cfg)) return;
  const pw = String(form?.get?.("password") || "");
  if (pw && timingSafeEqual(pw, cfg.adminPassword)) return;
  throw new PublicError("Admin password required", 403);
}
__name(requireAdmin, "requireAdmin");
function renderAdminLogin() {
  return simplePage("\u7BA1\u7406\u5458\u767B\u5F55", `<section><form method="post" action="login">
  <label>\u7BA1\u7406\u5458\u5BC6\u7801<input type="password" name="password" autocomplete="current-password"></label>
  <button type="submit">\u767B\u5F55</button></form></section>`);
}
__name(renderAdminLogin, "renderAdminLogin");
async function adminLogin(request, cfg, url, db) {
  let form;
  try {
    form = await request.formData();
  } catch {
    throw new PublicError("Invalid form data", 400);
  }
  try { await checkRateLimit(db, "admin-login:" + clientIP(request), 10, 36e5); } catch (e) { if (e instanceof PublicError && e.status === 429) throw e; }
  const pw = String(form.get("password") || "");
  if (!pw || !timingSafeEqual(pw, cfg.adminPassword)) throw new PublicError("Admin password incorrect", 403);
  const res = redirect303("/" + cfg.uuid + "/admin/users");
  res.headers.set("Set-Cookie", `admin_session=${await adminSessionToken(cfg)}; HttpOnly; Path=/${cfg.uuid}/admin; SameSite=Lax; Secure; Max-Age=86400`);
  return res;
}
__name(adminLogin, "adminLogin");
async function handleAdmin(request, env, cfg, url, parts) {
  const sub = parts[3] || "";
  const db = database(env);
  if (cfg.adminPassword) {
    if (sub === "login" && parts.length === 4) {
      if (request.method === "GET") return renderAdminLogin();
      if (request.method === "POST") return adminLogin(request, cfg, url, db);
      return response("Method not allowed", 405, void 0, { Allow: "GET, POST" });
    }
    if (request.method === "GET" && !await adminAuthed(request, cfg))
      return redirect303("/" + cfg.uuid + "/admin/login");
  }
  if (sub === "users" && parts.length === 4) {
    if (request.method === "GET") {
      let rows;
      try {
        ({ results: rows } = await db.prepare("SELECT uuid, total_bytes, used_bytes, expires_ms, country, status, created_ms FROM users ORDER BY created_ms DESC").bind().all());
      } catch (error) {
        throw storageError(error);
      }
      return renderAdminUsers(rows || [], db, cfg);
    }
    if (request.method === "POST") return adminUserAction(request, db, cfg, url);
    return response("Method not allowed", 405, void 0, { Allow: "GET, POST" });
  }
  if (sub === "orders" && parts.length === 4) {
    if (request.method === "GET") {
      let rows;
      try {
        ({ results: rows } = await db.prepare("SELECT id, plan_label, traffic_gb, days, price_cny, amount_cny, country, status, buyer_txn, created_ms, activated_ms, uuid FROM orders ORDER BY created_ms DESC").bind().all());
      } catch (error) {
        throw storageError(error);
      }
      return renderAdminOrders(rows || [], url.pathname, cfg);
    }
    if (request.method === "POST") return adminOrderAction(request, db, cfg, url);
    return response("Method not allowed", 405, void 0, { Allow: "GET, POST" });
  }
  if (sub === "nodes" && parts.length === 4) {
    if (request.method === "GET") return renderAdminNodes(db, cfg);
    return response("Method not allowed", 405, void 0, { Allow: "GET" });
  }
  if (sub === "audit" && parts.length === 4) {
    if (request.method === "GET") {
      let rows;
      try {
        ({ results: rows } = await db.prepare("SELECT id, ts, kind, uuid, detail, ip FROM audit_log ORDER BY ts DESC, id DESC LIMIT 100").bind().all());
      } catch (error) {
        throw storageError(error);
      }
      return renderAdminAudit(rows || [], cfg);
    }
    return response("Method not allowed", 405, void 0, { Allow: "GET" });
  }
  return response("Not found", 404);
}
__name(handleAdmin, "handleAdmin");
async function renderAdminUsers(rows, db, cfg) {
  const e = escapeHTML;
  const enriched = [];
  for (const r of rows) {
    const spike = await isUsageSpike(db, r, cfg.spikeThreshold, cfg.spikeWindowMs);
    const binding = await getIpBinding(db, String(r.uuid));
    const ipChanged = !!(binding && binding.first_country && binding.last_country && binding.first_country !== binding.last_country);
    enriched.push({ ...r, spike, ipChanged, binding });
  }
  const body = enriched.length ? `<section class="admin-section"><h2>\u5BA2\u6237\u5217\u8868</h2><div class="table-wrap" role="region" tabindex="0" aria-label="\u6570\u636E\u8868\u683C\uFF0C\u53EF\u6A2A\u5411\u6EDA\u52A8"><table><tr><th>UUID</th><th>\u56FD\u5BB6</th><th>\u989D\u5EA6</th><th>\u5DF2\u7528</th><th>\u5269\u4F59</th><th>\u5230\u671F</th><th>\u72B6\u6001</th><th>\u63D0\u9192</th><th>\u64CD\u4F5C</th></tr>${enriched.map((r) => {
    const total = Number(r.total_bytes), used = Number(r.used_bytes ?? 0);
    const prefix = String(r.uuid).slice(0, 12);
    const warn = [];
    if (r.spike) warn.push("\u7528\u91CF\u6FC0\u589E");
    if (r.ipChanged) warn.push("IP/\u5730\u533A\u53D8\u5316" + (r.binding ? `\uFF08${e(r.binding.first_country || "?")}\u2192${e(r.binding.last_country || "?")}\uFF09` : ""));
    const action = r.status === "active" ? `<form method="post" action="users" style="display:inline"><input type="hidden" name="prefix" value="${e(prefix)}"><input type="hidden" name="action" value="rotate"><button type="submit">\u8F6E\u6362UUID</button></form> <form method="post" action="users" style="display:inline"><input type="hidden" name="prefix" value="${e(prefix)}"><input type="hidden" name="action" value="disable"><button type="submit">\u505C\u7528</button></form>` : `<form method="post" action="users" style="display:inline"><input type="hidden" name="prefix" value="${e(prefix)}"><input type="hidden" name="action" value="enable"><button type="submit">\u542F\u7528</button></form>`;
    return `<tr><td>${e(String(r.uuid).slice(0, 8))}\u2026</td><td>${e(countryLabel(r.country))}</td><td>${(total / GIB).toFixed(2)}G</td><td>${(used / GIB).toFixed(2)}G</td><td>${(Math.max(0, total - used) / GIB).toFixed(2)}G</td><td>${e(new Date(Number(r.expires_ms)).toISOString().slice(0, 10))}</td><td>${e(r.status)}</td><td>${e(warn.join("\uFF1B"))}</td><td>${action}</td></tr>`;
  }).join("")}</table></div></section>` : `<section class="admin-section"><p>\u6682\u65E0\u7528\u6237\u3002</p></section>`;
  const active = enriched.filter((r) => r.status === "active").length;
  const remaining = enriched.reduce((sum, r) => sum + Math.max(0, Number(r.total_bytes) - Number(r.used_bytes ?? 0)), 0);
  return adminPage("\u7528\u6237\u7BA1\u7406", "users", adminMetrics([["\u7528\u6237\u603B\u6570", enriched.length], ["\u6B63\u5E38\u7528\u6237", active], ["\u5269\u4F59\u603B\u6D41\u91CF", (remaining / GIB).toFixed(2) + " GB"]]) + body, cfg);
}
__name(renderAdminUsers, "renderAdminUsers");
function renderAdminOrders(rows, path, cfg) {
  const e = escapeHTML;
  const body = rows.length ? `<section class="admin-section"><h2>\u8BA2\u5355\u5217\u8868</h2><div class="table-wrap" role="region" tabindex="0" aria-label="\u6570\u636E\u8868\u683C\uFF0C\u53EF\u6A2A\u5411\u6EDA\u52A8"><table><tr><th>\u8BA2\u5355\u53F7</th><th>\u5957\u9910</th><th>\u56FD\u5BB6</th><th>\u91D1\u989D</th><th>\u4EA4\u6613\u5355\u53F7</th><th>\u72B6\u6001</th><th>\u4E0B\u5355\u65F6\u95F4</th><th>\u64CD\u4F5C</th></tr>${rows.map((r) => {
    const action = r.status === "pending" ? `<form method="post" action="${e(path)}" style="display:inline"><input type="hidden" name="id" value="${e(r.id)}"><input type="hidden" name="action" value="approve"><button type="submit">\u901A\u8FC7</button></form> <form method="post" action="${e(path)}" style="display:inline"><input type="hidden" name="id" value="${e(r.id)}"><input type="hidden" name="action" value="reject"><button type="submit">\u62D2\u7EDD</button></form>` : `<a href="/order/${e(r.id)}">\u67E5\u770B</a>`;
    return `<tr><td>${e(r.id)}</td><td>${e(r.plan_label)} \xB7 ${r.traffic_gb}G/${r.days}\u5929</td><td>${e(countryLabel(r.country))}</td><td>\xA5${r.amount_cny}</td><td>${e(r.buyer_txn || "")}</td><td>${e(r.status)}</td><td>${e(new Date(Number(r.created_ms)).toISOString().slice(0, 10))}</td><td>${action}</td></tr>`;
  }).join("")}</table></div></section>` : `<section class="admin-section"><p>\u6682\u65E0\u8BA2\u5355\u3002</p></section>`;
  const pending = rows.filter((r) => r.status === "pending").length;
  const approved = rows.filter((r) => r.status === "active").length;
  return adminPage("\u8BA2\u5355\u7BA1\u7406", "orders", adminMetrics([["\u8BA2\u5355\u603B\u6570", rows.length], ["\u5F85\u5904\u7406", pending], ["\u5DF2\u5F00\u901A", approved]]) + body, cfg);
}
__name(renderAdminOrders, "renderAdminOrders");
async function renderAdminNodes(db, cfg) {
  const e = escapeHTML;
  const health = await getNodeHealth(db, cfg, cfg.nodes);
  const rows = cfg.nodes.map((n) => ({ node: n, row: health.get(nodeHealthKey(n)) }));
  const fresh = rows.filter((r) => r.row && Date.now() - Number(r.row.checked_ms) <= HEALTH_STALE_MS);
  const body = `<section class="admin-section"><h2>\u8282\u70B9\u5065\u5EB7</h2><div class="table-wrap" role="region" tabindex="0" aria-label="\u6570\u636E\u8868\u683C\uFF0C\u53EF\u6A2A\u5411\u6EDA\u52A8"><table><tr><th>\u8282\u70B9</th><th>\u56FD\u5BB6</th><th>\u5065\u5EB7\u72B6\u6001</th></tr>${rows.map(({ node, row }) => `<tr><td>${e(node.name)}</td><td>${e(countryLabel(node.country))}</td><td>${healthLine(row, { counts: true })}</td></tr>`).join("")}</table></div></section>`;
  return adminPage("\u8282\u70B9\u5065\u5EB7", "nodes", adminMetrics([
    ["\u8282\u70B9\u603B\u6570", rows.length],
    ["24 \u5C0F\u65F6\u5185\u6B63\u5E38", fresh.filter((r) => r.row.status === "ok").length],
    ["24 \u5C0F\u65F6\u5185\u5F02\u5E38", fresh.filter((r) => r.row.status === "fail").length]
  ]) + body, cfg);
}
__name(renderAdminNodes, "renderAdminNodes");
function renderAdminAudit(rows, cfg) {
  const e = escapeHTML;
  const body = rows.length ? `<section class="admin-section"><h2>\u6700\u8FD1 100 \u6761\u8BB0\u5F55</h2><div class="table-wrap" role="region" tabindex="0" aria-label="\u6570\u636E\u8868\u683C\uFF0C\u53EF\u6A2A\u5411\u6EDA\u52A8"><table><tr><th>\u65F6\u95F4</th><th>\u4E8B\u4EF6</th><th>UUID</th><th>\u8BE6\u60C5</th><th>IP</th></tr>${rows.map((r) => `<tr><td>${e(new Date(Number(r.ts)).toISOString().slice(0, 19).replace("T", " "))}</td><td>${e(r.kind)}</td><td>${r.uuid ? e(String(r.uuid).slice(0, 8)) + "\u2026" : ""}</td><td>${e(r.detail || "")}</td><td>${e(r.ip || "")}</td></tr>`).join("")}</table></div></section>` : `<section class="admin-section"><p>\u6682\u65E0\u5BA1\u8BA1\u8BB0\u5F55\u3002</p></section>`;
  return adminPage("\u5BA1\u8BA1\u65E5\u5FD7", "audit", adminMetrics([["\u8BB0\u5F55\u6570", rows.length], ["\u663E\u793A\u8303\u56F4", "\u6700\u8FD1 100 \u6761"]]) + body, cfg);
}
__name(renderAdminAudit, "renderAdminAudit");
async function adminUserAction(request, db, cfg, url) {
  let form;
  try {
    form = await request.formData();
  } catch {
    throw new PublicError("Invalid form data", 400);
  }
  await requireAdmin(request, cfg, form);
  const action = String(form.get("action") || "");
  const prefix = String(form.get("prefix") || "").trim();
  const ip = clientIP(request);
  let uuid = null;
  try {
    uuid = await findUserByPrefix(db, prefix);
  } catch (error) {
    throw storageError(error);
  }
  if (!uuid) throw new PublicError("User not found", 404);
  try {
    if (action === "rotate") {
      const next = await rotateUserUuid(db, uuid);
      await auditLog(db, "rotate", uuid, "rotated to " + next.slice(0, 8) + "\u2026 (admin)", ip);
      const e = escapeHTML;
      return simplePage("UUID \u5DF2\u8F6E\u6362", `<section><p>\u7528\u6237 ${e(uuid.slice(0, 8))}\u2026 \u7684 UUID \u5DF2\u8F6E\u6362\uFF0C\u65E7 UUID \u7ACB\u5373\u5931\u6548\u3002</p>
      <label>\u65B0 UUID</label><input readonly value="${e(next)}">
      <label>\u65B0\u8282\u70B9\u9875</label><input readonly value="${e(url.origin + "/" + next)}"></section>
      <p><small>\u8BF7\u628A\u65B0 UUID / \u8282\u70B9\u9875\u53D1\u7ED9\u4E70\u5BB6\u3002\u5237\u65B0\u6B64\u9875\u4F1A\u518D\u6B21\u8F6E\u6362\u3002</small></p><p><a href="users">\u8FD4\u56DE\u7528\u6237\u7BA1\u7406</a></p>`);
    }
    if (action === "disable" || action === "enable") {
      const status = action === "disable" ? "disabled" : "active";
      await db.prepare("UPDATE users SET status = ? WHERE uuid = ?").bind(status, uuid).first();
      await auditLog(db, action, uuid, "status -> " + status, ip);
    } else throw new PublicError("Invalid action", 400);
  } catch (error) {
    throw storageError(error);
  }
  return redirect303(url.pathname);
}
__name(adminUserAction, "adminUserAction");
async function adminOrderAction(request, db, cfg, url) {
  let form;
  try {
    form = await request.formData();
  } catch {
    throw new PublicError("Invalid form data", 400);
  }
  await requireAdmin(request, cfg, form);
  const action = String(form.get("action") || "");
  const id = String(form.get("id") || "").trim();
  const ip = clientIP(request);
  try {
    if (action === "approve") {
      const { order } = await approveOrder(db, id);
      await auditLog(db, "approve", order?.uuid || "", "order " + id + " approved", ip);
    } else if (action === "reject") {
      await rejectOrder(db, id);
      await auditLog(db, "reject", "", "order " + id + " rejected", ip);
    } else throw new PublicError("Invalid action", 400);
  } catch (error) {
    throw storageError(error);
  }
  return redirect303(url.pathname);
}
__name(adminOrderAction, "adminOrderAction");
var worker_default = {
  // Every path is caught here: errors become clear 4xx/5xx responses instead of Cloudflare error 1101.
  async fetch(request, env, ctx) {
    try {
      return asHead(request, await handleRequest(request, env, ctx));
    } catch (error) {
      logError(error, request);
      try {
        return asHead(request, errorResponse(error));
      } catch {
        return new Response("Service temporarily unavailable", { status: 503 });
      }
    }
  }
};
function parseVless(data, uuid) {
  if (data.length < 18) return null;
  if (data[0] !== 0) throw new PublicError("Unsupported VLESS version");
  const hex = Array.from(data.subarray(1, 17), (b) => b.toString(16).padStart(2, "0")).join("");
  const supplied = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  if (!equalUUID(supplied, uuid)) throw new PublicError("Invalid user", 403);
  let p = 18 + data[17];
  if (data.length < p + 4) return null;
  const command = data[p++];
  if (command !== 1 && command !== 2) throw new PublicError("Unsupported command");
  const port = data[p++] << 8 | data[p++];
  if (!port) throw new PublicError("Invalid destination port");
  if (command === 2 && port !== 53) throw new PublicError("Only DNS UDP is supported");
  if (command === 1 && [23,25,135,137,138,139,445,465,587].includes(port)) throw new PublicError("Port blocked", 403);
  const type = data[p++];
  let host;
  if (type === 1) {
    if (data.length < p + 4) return null;
    host = Array.from(data.subarray(p, p + 4)).join(".");
    p += 4;
  } else if (type === 2) {
    if (data.length < p + 1) return null;
    const n = data[p++];
    if (!n) throw new PublicError("Empty destination");
    if (data.length < p + n) return null;
    host = validHost(decoder.decode(data.subarray(p, p + n)));
    p += n;
  } else if (type === 3) {
    if (data.length < p + 16) return null;
    const groups = [];
    for (let i = 0; i < 16; i += 2) groups.push((data[p + i] << 8 | data[p + i + 1]).toString(16));
    host = groups.join(":");
    p += 16;
  } else throw new PublicError("Unsupported address type");
  return { host, port, dns: command === 2, payload: data.subarray(p) };
}
__name(parseVless, "parseVless");
function toBytes(data) {
  const view = data instanceof ArrayBuffer ? new Uint8Array(data) : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  return view.slice();
}
__name(toBytes, "toBytes");
function closeReason(reason) {
  let text = String(reason || "Connection closed");
  while (text && encoder.encode(text).length > 123) text = text.slice(0, -1);
  return text || "Connection closed";
}
__name(closeReason, "closeReason");
function concat(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}
__name(concat, "concat");
function decodeEarlyData(value) {
  if (!value) return new Uint8Array();
  if (value.length > 8192 || !/^[A-Za-z0-9_-]+={0,2}$/.test(value)) throw new PublicError("Invalid early data");
  try {
    return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  } catch {
    throw new PublicError("Invalid early data");
  }
}
__name(decodeEarlyData, "decodeEarlyData");
function openTunnel(request, cfg, db, ctx) {
  const early = decodeEarlyData(request.headers.get("sec-websocket-protocol"));
  const pair = new WebSocketPair();
  const client = pair[0], ws = pair[1];
  try {
    ws.binaryType = "arraybuffer";
  } catch {
  }
  ws.accept();
  let stopped = false, pending = 0, header = new Uint8Array(), dnsBuffer = new Uint8Array();
  let destination = null, socket = null, writer = null, sentHeader = false;
  let chain = Promise.resolve(), expiryTimer, idleTimer;
  const abort = new AbortController();
  let account = null, effCfg = cfg, ledger = null, connId = null, lastSeenUpdate = 0;
  function stop(code = 1e3, reason = "Connection closed") {
    if (stopped) return;
    stopped = true;
    try {
      clearTimeout(expiryTimer);
      clearTimeout(idleTimer);
    } catch {
    }
    if (ledger) {
      try {
        ledger.clearTimer();
        keep(ledger.flush().catch(() => {
        }));
      } catch {
      }
    }
    if (connId && account) {
      try {
        keep(removeConnection(db, account.uuid, connId));
      } catch {
      }
    }
    try {
      abort.abort();
    } catch {
    }
    try {
      if (socket && typeof socket.close === "function") void Promise.resolve(socket.close()).catch(() => {
      });
    } catch {
    }
    try {
      ws.close(code, closeReason(reason));
    } catch {
    }
  }
  __name(stop, "stop");
  function touch() {
    try {
      clearTimeout(idleTimer);
    } catch {
    }
    try {
      idleTimer = setTimeout(() => {
        try {
          stop(1e3, "Idle timeout");
        } catch {
        }
      }, 12e4);
    } catch {
    }
  }
  __name(touch, "touch");
  function scheduleExpiry() {
    try {
      const left = effCfg.expires - Date.now();
      if (left <= 0) return stop(1008, "Subscription expired");
      expiryTimer = setTimeout(() => {
        try {
          scheduleExpiry();
        } catch {
        }
      }, Math.min(left, 2147483647));
    } catch {
    }
  }
  __name(scheduleExpiry, "scheduleExpiry");
  function fail(error) {
    try {
      if (!(error instanceof PublicError)) logError(error, request, "tunnel_failed");
      stop(error instanceof PublicError ? 1008 : 1011, error instanceof PublicError ? error.message : "Upstream or accounting failure");
    } catch {
    }
  }
  __name(fail, "fail");
  function keep(promise) {
    try {
      ctx.waitUntil(promise);
    } catch (error) {
      logError(error, request);
    }
  }
  __name(keep, "keep");
  async function authorize(n) {
    if (stopped) throw new PublicError("Connection closed");
    if (!ledger) throw new PublicError("Connection not ready");
    await ledger.authorize(n);
    if (stopped || Date.now() >= effCfg.expires) throw new PublicError("Subscription expired or connection closed");
    touch();
    if (connId && account && Date.now() - lastSeenUpdate > 6e4) {
      lastSeenUpdate = Date.now();
      keep(refreshConnectionSeen(db, account.uuid, connId));
    }
  }
  __name(authorize, "authorize");
  async function send(data, dns = false) {
    for (let p = 0; p < data.length; p += CHUNK) {
      const bytes = data.subarray(p, p + CHUNK);
      await authorize(bytes.length);
      let framed = bytes;
      if (dns) framed = concat(new Uint8Array([bytes.length >> 8, bytes.length & 255]), bytes);
      if (!sentHeader) {
        framed = concat(new Uint8Array([0, 0]), framed);
        sentHeader = true;
      }
      ws.send(framed);
    }
  }
  __name(send, "send");
  async function openSocket(host, port) {
    let connect;
    try {
      ({ connect } = await import("cloudflare:sockets"));
    } catch {
      throw new PublicError("TCP sockets unavailable in this runtime", 503);
    }
    if (typeof connect !== "function") throw new PublicError("TCP sockets unavailable in this runtime", 503);
    const candidate = connect({ hostname: host, port });
    socket = candidate;
    try {
      if (candidate?.closed && typeof candidate.closed.then === "function") void Promise.resolve(candidate.closed).catch(() => {
      });
    } catch {
    }
    let timer;
    try {
      await Promise.race([candidate.opened, new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error("Connect timeout")), 1e4);
      })]);
      if (stopped) throw new Error("Connection closed");
      return candidate;
    } catch (error) {
      void candidate.close().catch(() => {
      });
      throw error;
    } finally {
      clearTimeout(timer);
    }
  }
  __name(openSocket, "openSocket");
  async function startTCP() {
    try {
      await openSocket(destination.host, destination.port);
    } catch (error) {
      if (stopped || !cfg.proxies.length) throw error;
      let lastError = error;
      let connected = false;
      for (const p of cfg.proxies) {
        if (stopped) throw lastError;
        try {
          await openSocket(p.hostname, p.port);
          connected = true;
          break;
        } catch (e) {
          lastError = e;
        }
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
      } finally {
        reader.releaseLock();
      }
    })().catch(fail);
    keep(pump);
  }
  __name(startTCP, "startTCP");
  async function dnsData(bytes) {
    dnsBuffer = concat(dnsBuffer, bytes);
    while (dnsBuffer.length >= 2) {
      const length = dnsBuffer[0] << 8 | dnsBuffer[1];
      if (length < 12) throw new PublicError("Invalid DNS packet");
      if (dnsBuffer.length < length + 2) return;
      const packet = dnsBuffer.slice(2, length + 2);
      dnsBuffer = dnsBuffer.slice(length + 2);
      await authorize(packet.length);
      const controller = new AbortController();
      const cancel = /* @__PURE__ */ __name(() => {
        try {
          controller.abort();
        } catch {
        }
      }, "cancel");
      abort.signal.addEventListener("abort", cancel, { once: true });
      const timer = setTimeout(cancel, 1e4);
      try {
        const result = await fetch("https://cloudflare-dns.com/dns-query", {
          method: "POST",
          headers: { "Content-Type": "application/dns-message", Accept: "application/dns-message" },
          body: packet,
          signal: controller.signal,
          redirect: "error"
        });
        if (!result.ok || !result.body || !result.headers.get("Content-Type")?.includes("application/dns-message")) throw new Error("DNS upstream failed");
        const reader = result.body.getReader();
        let answer = new Uint8Array();
        try {
          while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            if (answer.length + value.length > 65535) {
              await reader.cancel();
              throw new Error("DNS response too large");
            }
            answer = concat(answer, value);
          }
        } finally {
          reader.releaseLock();
        }
        if (answer.length < 12) throw new Error("Invalid DNS response");
        await send(answer, true);
      } finally {
        clearTimeout(timer);
        abort.signal.removeEventListener("abort", cancel);
      }
    }
  }
  __name(dnsData, "dnsData");
  async function consume(bytes) {
    if (stopped) return;
    if (!destination) {
      header = concat(header, bytes);
      if (!account) {
        if (header.length < 17) {
          if (header.length > 1024) throw new PublicError("Header too large");
          return;
        }
        let resolved;
        try {
          resolved = await resolveAccount(db, cfg, uuidFromHeader(header));
        } catch (error) {
          throw storageError(error);
        }
        if (!resolved) {
          await auditLog(db, "bad_uuid", uuidFromHeader(header) || "", "invalid VLESS user", clientIP(request), clientIP(request));
          throw new PublicError("Invalid user", 403);
        }
        if (resolved.status !== "active") throw new PublicError("Account disabled", 403);
        const usage = accountUsage(resolved);
        if (usage.expired) throw new PublicError("Subscription expired", 403);
        if (usage.exhausted) {
          await auditLog(db, "quota_block", resolved.uuid, "quota exhausted at connect", clientIP(request), resolved.uuid);
          throw new PublicError("Quota exhausted", 403);
        }
        account = resolved;
        effCfg = effectiveConfig(cfg, account);
        ledger = new UsageLedger(db, effCfg, account.used, { onFlushError: /* @__PURE__ */ __name((error) => fail(error), "onFlushError") });
        scheduleExpiry();
        if (account.source === "user") {
          connId = await registerConnection(db, account.uuid, cfg.maxConnections);
          if (connId) lastSeenUpdate = Date.now();
          await recordUsageMark(db, account.uuid, account.used);
          await recordIpBinding(db, account.uuid, clientIP(request), clientCountry(request));
        }
      }
      destination = parseVless(header, effCfg.uuid);
      if (!destination) {
        if (header.length > 1024) throw new PublicError("Header too large");
        return;
      }
      bytes = destination.payload;
      header = new Uint8Array();
      if (!destination.dns) await startTCP();
    }
    if (destination.dns) return dnsData(bytes);
    for (let i = 0; i < bytes.length; i += CHUNK) {
      const part = bytes.subarray(i, i + CHUNK);
      await authorize(part.length);
      await writer.write(part);
    }
  }
  __name(consume, "consume");
  function enqueue(data) {
    if (stopped) return;
    const isBlob = typeof Blob !== "undefined" && data instanceof Blob;
    if (!isBlob && !(data instanceof ArrayBuffer) && !ArrayBuffer.isView(data)) return stop(1003, "Binary frames required");
    const size = isBlob ? data.size : (
      /** @type {ArrayBufferView | ArrayBuffer} */
      data.byteLength
    );
    if (!Number.isSafeInteger(size) || size < 0) return stop(1003, "Binary frames required");
    if (pending + size > MAX_QUEUE) return stop(1009, "Receive queue limit exceeded");
    pending += size;
    const immediate = isBlob ? null : toBytes(data);
    chain = chain.then(async () => consume(immediate || new Uint8Array(await /** @type {Blob} */
    data.arrayBuffer()))).catch(fail).finally(() => {
      pending -= size;
    });
    keep(chain);
  }
  __name(enqueue, "enqueue");
  function listen(type, fn) {
    ws.addEventListener(type, (event) => {
      try {
        fn(event);
      } catch (error) {
        fail(error);
      }
    });
  }
  __name(listen, "listen");
  try {
    listen("message", (event) => enqueue(event.data));
    listen("close", () => stop());
    listen("error", () => stop(1011, "WebSocket error"));
    touch();
    if (early.length) enqueue(early);
  } catch (error) {
    fail(error);
  }
  return new Response(null, { status: 101, webSocket: client });
}
__name(openTunnel, "openTunnel");
function vlessURI(cfg, host, node) {
  const params = new URLSearchParams({ encryption: "none", security: node.tls ? "tls" : "none", type: "ws", host, path: "/?ed=2560" });
  if (node.tls) {
    params.set("sni", host);
    params.set("fp", "chrome");
  }
  const address = node.host.includes(":") ? "[" + node.host + "]" : node.host;
  return `vless://${cfg.uuid}@${address}:${node.port}?${params}#${encodeURIComponent(node.name)}`;
}
__name(vlessURI, "vlessURI");
function clashConfig(cfg, host, nodes) {
  const names = nodes.map((n) => n.name);
  return JSON.stringify({
    "mixed-port": 7890,
    "allow-lan": false,
    mode: "rule",
    "log-level": "info",
    "unified-delay": true,
    "global-client-fingerprint": "chrome",
    // DNS mirrors the Sing-box config: China domains resolve locally
    // (223.5.5.5), everything else falls back to resolvers reached through
    // the proxy, so DNS does not leak to the local network.
    dns: {
      enable: true,
      ipv6: false,
      "use-hosts": true,
      "default-nameserver": ["223.5.5.5", "119.29.29.29"],
      nameserver: ["https://223.5.5.5/dns-query", "https://1.1.1.1/dns-query"],
      fallback: ["https://1.1.1.1/dns-query", "https://dns.google/dns-query"],
      "nameserver-policy": { "geosite:cn": "223.5.5.5" },
      "fallback-filter": { "geoip-code": "CN", ipcidr: ["240.0.0.0/4", "0.0.0.0/32"] }
    },
    // UDP relay is enabled: the Worker carries UDP only for DNS (port 53),
    // so DNS queries from apps can use the tunnel while other UDP traffic is
    // rejected by the Worker instead of silently failing at the client.
    proxies: nodes.map((n) => ({
      name: n.name,
      type: "vless",
      server: n.host,
      port: n.port,
      uuid: cfg.uuid,
      udp: true,
      tls: n.tls,
      network: "ws",
      ...n.tls ? { servername: host } : {},
      "ws-opts": { path: "/?ed=2560", headers: { Host: host } }
    })),
    "proxy-groups": [
      { name: "\u81EA\u52A8\u9009\u62E9", type: "url-test", url: "https://www.gstatic.com/generate_204", interval: 300, tolerance: 50, proxies: names },
      { name: "\u8D1F\u8F7D\u5747\u8861", type: "load-balance", strategy: "consistent-hashing", url: "https://www.gstatic.com/generate_204", interval: 300, proxies: names },
      { name: "\u9009\u62E9\u4EE3\u7406", type: "select", proxies: ["\u81EA\u52A8\u9009\u62E9", "\u8D1F\u8F7D\u5747\u8861", "DIRECT", ...names] }
    ],
    rules: [
      "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
      "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
      "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
      "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
      "GEOIP,CN,DIRECT",
      "MATCH,\u9009\u62E9\u4EE3\u7406"
    ]
  }, null, 2);
}
__name(clashConfig, "clashConfig");
function singboxConfig(cfg, host, nodes) {
  const tags = nodes.map((n) => n.name);
  const ruleBase = "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/";
  return {
    log: { level: "info", timestamp: true },
    dns: {
      servers: [
        { type: "https", tag: "localdns", server: "223.5.5.5", path: "/dns-query", detour: "direct" },
        { type: "https", tag: "proxydns", server: "1.1.1.1", path: "/dns-query", detour: "select" }
      ],
      rules: [{ rule_set: "geosite-cn", server: "localdns" }],
      final: "proxydns"
    },
    inbounds: [{ type: "tun", tag: "tun-in", address: ["172.19.0.1/30", "fd00::1/126"], auto_route: true, strict_route: true }],
    outbounds: [
      { type: "selector", tag: "select", default: "auto", outbounds: ["auto", ...tags] },
      { type: "urltest", tag: "auto", outbounds: tags, url: "https://www.gstatic.com/generate_204", interval: "5m", tolerance: 50 },
      ...nodes.map((n) => ({
        type: "vless",
        tag: n.name,
        server: n.host,
        server_port: n.port,
        uuid: cfg.uuid,
        network: "tcp",
        transport: { type: "ws", path: "/?ed=2560", headers: { Host: host } },
        ...n.tls ? { tls: { enabled: true, server_name: host, utls: { enabled: true, fingerprint: "chrome" } } } : {}
      })),
      { type: "direct", tag: "direct" }
    ],
    route: {
      auto_detect_interface: true,
      default_domain_resolver: "localdns",
      final: "select",
      rule_set: [
        { type: "remote", tag: "geoip-cn", format: "binary", url: ruleBase + "geoip/cn.srs", download_detour: "select", update_interval: "1d" },
        { type: "remote", tag: "geosite-cn", format: "binary", url: ruleBase + "geosite/cn.srs", download_detour: "select", update_interval: "1d" }
      ],
      rules: [
        { action: "sniff" },
        { protocol: "dns", action: "hijack-dns" },
        { network: "udp", action: "reject" },
        { ip_is_private: true, outbound: "direct" },
        { rule_set: ["geoip-cn", "geosite-cn"], outbound: "direct" }
      ]
    }
  };
}
__name(singboxConfig, "singboxConfig");
function escapeHTML(value) {
  return String(value).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}
__name(escapeHTML, "escapeHTML");
var QR_VERSIONS = [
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
  [274, 18, [[2, 68], [2, 69]], [6, 28, 50]]
];
var QR_GF_EXP = new Uint8Array(512);
var QR_GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    QR_GF_EXP[i] = x;
    QR_GF_LOG[x] = i;
    x <<= 1;
    if (x & 256) x ^= 285;
  }
  for (let i = 255; i < 512; i++) QR_GF_EXP[i] = QR_GF_EXP[i - 255];
}
function qrGFMul(a, b) {
  return a === 0 || b === 0 ? 0 : QR_GF_EXP[QR_GF_LOG[a] + QR_GF_LOG[b]];
}
__name(qrGFMul, "qrGFMul");
function qrRSDivisor(degree) {
  const result = new Uint8Array(degree);
  result[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < result.length; j++) {
      result[j] = qrGFMul(result[j], root);
      if (j + 1 < result.length) result[j] ^= result[j + 1];
    }
    root = qrGFMul(root, 2);
  }
  return result;
}
__name(qrRSDivisor, "qrRSDivisor");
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
__name(qrRSECC, "qrRSECC");
function qrBCH(value, poly, bits) {
  let rem = value;
  for (let i = 0; i < bits; i++) rem = rem << 1 ^ (rem >> bits - 1) * poly;
  return rem;
}
__name(qrBCH, "qrBCH");
function qrEncodeBytes(text) {
  const bytes = new TextEncoder().encode(text);
  let version = 0;
  for (let v = 1; v <= 10; v++) {
    const lenBits2 = v <= 9 ? 8 : 16;
    const bits2 = 4 + lenBits2 + bytes.length * 8;
    if (bits2 <= QR_VERSIONS[v][0] * 8) {
      version = v;
      break;
    }
  }
  if (!version) throw new Error("QR text too long");
  const [dataLen, ecLen, blocks] = QR_VERSIONS[version];
  const lenBits = version <= 9 ? 8 : 16;
  const bits = [];
  const push = /* @__PURE__ */ __name((val, n) => {
    for (let i = n - 1; i >= 0; i--) bits.push(val >>> i & 1);
  }, "push");
  push(4, 4);
  push(bytes.length, lenBits);
  for (const b of bytes) push(b, 8);
  const capacity = dataLen * 8;
  const term = Math.min(4, capacity - bits.length);
  for (let i = 0; i < term; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);
  const data = new Uint8Array(dataLen);
  for (let i = 0; i < bits.length; i++) data[i >> 3] |= bits[i] << 7 - (i & 7);
  for (let i = bits.length >> 3; i < dataLen; i++) data[i] = (i - (bits.length >> 3)) % 2 === 0 ? 236 : 17;
  const blockData = [];
  let off = 0;
  for (const [count, len] of blocks) for (let k = 0; k < count; k++) {
    blockData.push(data.slice(off, off + len));
    off += len;
  }
  const blockEC = blockData.map((d) => qrRSECC(d, ecLen));
  const out = [];
  const maxData = Math.max(...blockData.map((d) => d.length));
  for (let i = 0; i < maxData; i++) for (const d of blockData) if (i < d.length) out.push(d[i]);
  for (let i = 0; i < ecLen; i++) for (const e of blockEC) out.push(e[i]);
  return { version, codewords: new Uint8Array(out) };
}
__name(qrEncodeBytes, "qrEncodeBytes");
function qrBuildMatrix(version, codewords) {
  const size = 21 + 4 * (version - 1);
  const mod = Array.from({ length: size }, () => new Array(size).fill(0));
  const fn = Array.from({ length: size }, () => new Array(size).fill(false));
  const set = /* @__PURE__ */ __name((r, c, v, isFn = true) => {
    if (r >= 0 && r < size && c >= 0 && c < size) {
      mod[r][c] = v;
      fn[r][c] = fn[r][c] || isFn;
    }
  }, "set");
  for (const [fr, fc] of [[0, 0], [0, size - 7], [size - 7, 0]]) {
    for (let dr = -1; dr <= 7; dr++) for (let dc = -1; dc <= 7; dc++) {
      const r = fr + dr, c = fc + dc;
      if (r < 0 || r >= size || c < 0 || c >= size) continue;
      const inFinder = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
      const v = inFinder && (dr === 0 || dr === 6 || dc === 0 || dc === 6 || dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4) ? 1 : 0;
      set(r, c, v);
    }
  }
  for (let i = 8; i < size - 8; i++) {
    set(6, i, i % 2 === 0 ? 1 : 0);
    set(i, 6, i % 2 === 0 ? 1 : 0);
  }
  const align = QR_VERSIONS[version][3];
  for (let i = 0; i < align.length; i++) for (let j = 0; j < align.length; j++) {
    if (i === 0 && j === 0 || i === 0 && j === align.length - 1 || i === align.length - 1 && j === 0) continue;
    const r = align[i], c = align[j];
    for (let dr = -2; dr <= 2; dr++) for (let dc = -2; dc <= 2; dc++)
      set(r + dr, c + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1 ? 1 : 0);
  }
  for (let i = 0; i <= 5; i++) set(i, 8, 0);
  set(7, 8, 0);
  set(8, 8, 0);
  set(8, 7, 0);
  for (let i = 9; i < 15; i++) set(8, 14 - i, 0);
  for (let i = 0; i < 8; i++) set(8, size - 1 - i, 0);
  for (let i = 8; i < 15; i++) set(size - 15 + i, 8, 0);
  set(size - 8, 8, 1);
  if (version >= 7) {
    const rem = qrBCH(version, 7973, 12);
    const bits = version << 12 | rem;
    for (let i = 0; i < 18; i++) {
      const bit = bits >>> i & 1;
      set(i / 3 | 0, size - 11 + i % 3, bit);
      set(size - 11 + i % 3, i / 3 | 0, bit);
    }
  }
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    const upward = (right + 1 & 2) === 0;
    for (let vert = 0; vert < size; vert++) {
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        const r = upward ? size - 1 - vert : vert;
        if (!fn[r][c] && bitIdx < totalBits) {
          mod[r][c] = codewords[bitIdx >> 3] >>> 7 - (bitIdx & 7) & 1;
          bitIdx++;
        }
      }
    }
  }
  return { size, mod, fn };
}
__name(qrBuildMatrix, "qrBuildMatrix");
function qrMaskBit(mask, r, c) {
  switch (mask) {
    case 0:
      return (r + c) % 2 === 0;
    case 1:
      return r % 2 === 0;
    case 2:
      return c % 3 === 0;
    case 3:
      return (r + c) % 3 === 0;
    case 4:
      return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5:
      return r * c % 2 + r * c % 3 === 0;
    case 6:
      return (r * c % 2 + r * c % 3) % 2 === 0;
    default:
      return ((r + c) % 2 + r * c % 3) % 2 === 0;
  }
}
__name(qrMaskBit, "qrMaskBit");
function qrApplyFormat(mod, size, mask) {
  const data = 1 << 3 | mask;
  const rem = qrBCH(data, 1335, 10);
  const bits = (data << 10 | rem) ^ 21522;
  const bit = /* @__PURE__ */ __name((i) => bits >>> i & 1, "bit");
  const set = /* @__PURE__ */ __name((r, c, v) => {
    mod[r][c] = v;
  }, "set");
  for (let i = 0; i <= 5; i++) set(i, 8, bit(i));
  set(7, 8, bit(6));
  set(8, 8, bit(7));
  set(8, 7, bit(8));
  for (let i = 9; i < 15; i++) set(8, 14 - i, bit(i));
  for (let i = 0; i < 8; i++) set(8, size - 1 - i, bit(i));
  for (let i = 8; i < 15; i++) set(size - 15 + i, 8, bit(i));
}
__name(qrApplyFormat, "qrApplyFormat");
function qrMatrix(text) {
  const { version, codewords } = qrEncodeBytes(text);
  const { size, mod, fn } = qrBuildMatrix(version, codewords);
  const mask = 0;
  const m = mod.map((row) => row.slice());
  for (let r = 0; r < size; r++) for (let c = 0; c < size; c++)
    if (!fn[r][c] && qrMaskBit(mask, r, c)) m[r][c] ^= 1;
  qrApplyFormat(m, size, mask);
  return { size, rows: m.map((row) => row.join("")) };
}
__name(qrMatrix, "qrMatrix");
function qrToSVG(text, px = 160) {
  const { size, rows } = qrMatrix(text);
  const total = size + 8;
  let path = "";
  for (let r = 0; r < size; r++) {
    let c = 0;
    while (c < size) {
      if (rows[r][c] !== "1") {
        c++;
        continue;
      }
      let len = 1;
      while (c + len < size && rows[r][c + len] === "1") len++;
      path += `M${c + 4} ${r + 4}h${len}v1H${c + 4}z`;
      c += len;
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${px}" height="${px}" viewBox="0 0 ${total} ${total}" shape-rendering="crispEdges"><rect width="${total}" height="${total}" fill="#fff"/><path d="${path}" fill="#000"/></svg>`;
}
__name(qrToSVG, "qrToSVG");
function renderPage(cfg, usage, origin, displayNodes, statusOverride = null, account = null, health = null) {
  const nonce = crypto.randomUUID().replaceAll("-", "");
  const e = escapeHTML;
  const status = statusOverride || (usage.expired ? "\u5DF2\u5230\u671F" : usage.exhausted ? "\u6D41\u91CF\u5DF2\u7528\u5C3D" : "\u53EF\u7528");
  const statusClass = statusOverride || usage.expired || usage.exhausted ? "status-pill status-pill--warning" : "status-pill";
  const host = new URL(origin).hostname;
  const nodeFields = (displayNodes || directNodes(cfg, cfg.nodes)).map((n) => ({
    name: n.name,
    uri: vlessURI(cfg, host, n),
    health: healthLine(health?.get(nodeHealthKey(n)))
  }));
  const copyField = /* @__PURE__ */ __name((id, label, value) => '<div class="copy-item"><label for="' + e(id) + '">' + e(label) + '</label><div class="copy-row"><input id="' + e(id) + '" readonly spellcheck="false" value="' + e(value) + '"><button type="button" data-copy="' + e(id) + '" aria-label="\u590D\u5236' + e(label) + '">\u590D\u5236</button></div></div>', "copyField");
  const nodesHtml = nodeFields.length ? nodeFields.map(
    (f, i) => '<article class="node-card"><h3>' + e(f.name) + "</h3>" + copyField("nuri-" + i, f.name + " \xB7 \u8282\u70B9", f.uri) + f.health + "</article>"
  ).join("") : '<p class="helper">\u8BE5\u56FD\u5BB6\u6682\u65E0\u53EF\u7528\u8282\u70B9\uFF0C\u8BF7\u8054\u7CFB\u5546\u5BB6\u3002</p>';
  const html = [
    '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>\u76F4\u63A5\u8282\u70B9</title>',
    '<style nonce="' + nonce + '">',
    "*{box-sizing:border-box}",
    ":root{color-scheme:light}",
    'body{min-height:100vh;font:16px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;background:radial-gradient(circle at top left,#e0f2fe 0,transparent 34%),#f4f7fb;color:#172437}',
    "main{width:calc(100% - 32px);max-width:1040px;margin:clamp(16px,4vw,36px) auto;padding:0 0 24px}",
    "h1,h2,h3,p{margin-top:0}",
    "h1{margin-bottom:0;font-size:clamp(1.65rem,4vw,2.25rem);line-height:1.15;letter-spacing:-.025em}",
    "h2{font-size:1.2rem;line-height:1.3;margin-bottom:0}",
    "h3{font-size:1rem;line-height:1.3;margin:0 0 12px}",
    ".eyebrow{margin:0 0 6px;color:#526273;font-size:.75rem;font-weight:750;letter-spacing:.1em;text-transform:uppercase}",
    ".panel-header{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;margin:0 0 20px}",
    ".status-pill{display:inline-flex;align-items:center;min-height:32px;padding:4px 12px;border-radius:999px;background:#ecfdf5;color:#166534;font-size:.875rem;font-weight:700;white-space:nowrap}",
    ".status-pill--warning{background:#fff7ed;color:#9a3412}",
    ".announcement{display:flex;gap:12px;align-items:flex-start;background:linear-gradient(135deg,#eff6ff,#f0fdf4);border:1px solid #c7ddf7;border-radius:14px;padding:14px 18px;margin:0 0 18px}",
    ".announcement strong{flex:none;color:#145ad3}",
    ".announcement p{margin:0;white-space:pre-wrap;overflow-wrap:anywhere}",
    "section{background:#fff;padding:clamp(16px,3vw,24px);border:1px solid #e1e8f0;border-radius:18px;margin:16px 0;box-shadow:0 8px 24px #1724370a}",
    ".summary-card{background:linear-gradient(145deg,#fff,#f8fbff)}",
    ".section-heading{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;margin-bottom:18px}",
    ".section-lead{max-width:42ch;margin:0;color:#526273;font-size:.9rem}",
    ".stats-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:16px 0}",
    ".stat-card{min-width:0;padding:14px;border:1px solid #e2e8f0;border-radius:12px;background:#fff}",
    ".stat-card span{display:block;color:#526273;font-size:.82rem}",
    ".stat-card strong{display:block;margin-top:4px;color:#172437;font-size:clamp(1rem,2vw,1.3rem);overflow-wrap:anywhere}",
    ".stat-card--primary{background:#eff6ff;border-color:#bfdbfe}",
    ".usage-progress{display:block;width:100%;height:14px;margin:14px 0 8px;accent-color:#2563eb}",
    ".helper{margin:0;color:#526273;font-size:.86rem}",
    ".health-line{margin:10px 0 0;color:#526273;font-size:.86rem}",
    ".copy-grid,.node-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}",
    ".subscription-card,.node-card{min-width:0;padding:14px;border:1px solid #e1e8f0;border-radius:14px;background:#fbfdff}",
    ".copy-item label{display:block;margin:0 0 7px;font-size:.9rem;font-weight:650}",
    ".copy-row{display:flex;align-items:stretch;gap:8px;min-width:0}",
    ".copy-row input{flex:1 1 auto;min-width:0;width:0;min-height:44px;padding:10px 11px;border:1px solid #bcc8d7;border-radius:8px;background:#fff;color:#172437;font:inherit;font-size:.88rem}",
    ".copy-row button{flex:0 0 auto;min-width:68px;min-height:44px;padding:9px 13px;border:0;border-radius:8px;background:#145ad3;color:#fff;font:inherit;font-weight:650;cursor:pointer;transition:background-color .15s,transform .15s}",
    ".copy-row button:hover{background:#0e49b2;transform:translateY(-1px)}",
    "details{margin:8px 0 0}",
    "details summary{color:#145ad3;font-size:.875rem;font-weight:600;cursor:pointer}",
    "details img{display:block;width:160px;height:160px;margin:10px 0 0;background:#fff;border:1px solid #e1e8f0;border-radius:10px}",
    "#notice{min-height:26px;margin:12px 0 0;color:#166534;font-weight:600}",
    ".rotate-form button{min-height:44px;padding:10px 16px;border:0;border-radius:9px;background:#145ad3;color:#fff;font:inherit;font-weight:650;cursor:pointer}",
    ":focus-visible{outline:3px solid #60a5fa;outline-offset:3px}",
    "@media(max-width:760px){main{width:calc(100% - 24px);margin:16px auto}.stats-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.copy-grid,.node-grid{grid-template-columns:1fr}.panel-header{align-items:flex-start;flex-direction:column}.section-heading{flex-direction:column}.section-lead{max-width:none}}",
    "@media(max-width:420px){main{width:calc(100% - 20px)}section{padding:16px}.announcement{padding:12px}.copy-row{flex-direction:column}.copy-row button{width:100%}}",
    "@media(prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;transition-duration:.01ms!important}}",
    '</style></head><body><main class="panel-shell">',
    '<aside class="announcement" aria-label="\u670D\u52A1\u516C\u544A"><strong>\u516C\u544A</strong><p>',
    e(cfg.announcement || "\u6682\u65E0\u516C\u544A"),
    '</p></aside><header class="panel-header"><div><p class="eyebrow">CF WORKER \xB7 \u670D\u52A1\u9762\u677F</p><h1>',
    e(cfg.country),
    '</h1></div><span class="' + statusClass + '">' + e(status) + "</span></header>",
    '<section class="summary-card" aria-labelledby="usage-title"><div class="section-heading"><div><p class="eyebrow">\u8D26\u53F7\u6982\u89C8</p><h2 id="usage-title">\u6D41\u91CF\u4E0E\u6709\u6548\u671F</h2></div><p class="section-lead">\u7EDF\u8BA1\u5DF2\u8F6C\u53D1\u7684\u6709\u6548\u8F7D\u8377\uFF1B\u6D41\u91CF\u4E3A\u6574\u4E2A\u8D26\u53F7\u5171\u7528\u989D\u5EA6\u3002</p></div>',
    '<div class="stats-grid"><div class="stat-card stat-card--primary"><span>\u5269\u4F59\u6D41\u91CF</span><strong>',
    (usage.remaining / GIB).toFixed(2),
    ' GiB</strong></div><div class="stat-card"><span>\u603B\u6D41\u91CF</span><strong>',
    (cfg.total / GIB).toFixed(2),
    ' GiB</strong></div><div class="stat-card"><span>\u5269\u4F59\u65F6\u95F4</span><strong>',
    usage.remainingDays.toFixed(1),
    ' \u5929</strong></div><div class="stat-card"><span>\u5230\u671F\u65F6\u95F4</span><strong>',
    e(new Date(cfg.expires).toISOString()),
    '</strong></div></div><label class="sr-only" for="usage-progress">\u6D41\u91CF\u4F7F\u7528\u8FDB\u5EA6</label><progress id="usage-progress" class="usage-progress" max="',
    Math.max(cfg.total, 1),
    '" value="',
    Math.min(usage.used, cfg.total),
    '" aria-label="\u6D41\u91CF\u4F7F\u7528\u60C5\u51B5"></progress><p class="helper">\u989D\u5EA6\u6309\u5B9E\u9645\u8F6C\u53D1\u7684\u6709\u6548\u8F7D\u8377\u7EDF\u8BA1\u3002</p></section>',
    '<section aria-labelledby="nodes-heading"><div class="section-heading"><div><p class="eyebrow">\u8282\u70B9\u5217\u8868</p><h2 id="nodes-heading">\u76F4\u63A5\u8282\u70B9</h2></div><p class="section-lead">\u6309\u8D26\u53F7\u56FD\u5BB6\u751F\u6210\u7684\u76F4\u63A5\u8282\u70B9\u94FE\u63A5\uFF0C\u8BF7\u50CF\u5BC6\u7801\u4E00\u6837\u4FDD\u7BA1\u3002</p></div><div class="node-grid">',
    nodesHtml,
    '</div><p id="notice" role="status" aria-live="polite"></p></section>',
    account?.source === "user" ? '<section aria-labelledby="rotate-heading"><div class="section-heading"><div><p class="eyebrow">\u8D26\u53F7\u5B89\u5168</p><h2 id="rotate-heading">\u8F6E\u6362 UUID</h2></div><p class="section-lead">\u6000\u7591 UUID \u6CC4\u9732\u65F6\u53EF\u7ACB\u5373\u4F5C\u5E9F\u65E7\u94FE\u63A5\uFF1B\u65B0\u7684\u94FE\u63A5\u4EC5\u663E\u793A\u4E00\u6B21\u3002</p></div><p class="helper">\u4E0B\u6B21\u8F6E\u6362\u9700\u95F4\u9694 ' + cfg.rotateIntervalDays + ' \u5929\u3002</p><form class="rotate-form" method="post" action="' + e(origin + "/" + cfg.uuid + "/rotate") + '"><button type="submit">\u8F6E\u6362\u6211\u7684 UUID</button></form></section>' : "",
    '</main><script nonce="' + nonce + '">',
    "document.addEventListener('click',async event=>{const button=event.target instanceof Element?event.target.closest('button[data-copy]'):null;if(!button)return;const input=document.getElementById(button.dataset.copy);const notice=document.getElementById('notice');if(!input||!notice)return;try{await navigator.clipboard.writeText(input.value);notice.textContent=button.getAttribute('aria-label')+'\u6210\u529F';}catch{input.focus();input.select();notice.textContent='\u590D\u5236\u672A\u81EA\u52A8\u5B8C\u6210\uFF0C\u5185\u5BB9\u5DF2\u9009\u4E2D\uFF0C\u8BF7\u6309 Ctrl+C \u590D\u5236';}});",
    "<\/script></body></html>"
  ].join("");
  return response(html, 200, "text/html; charset=utf-8", { "Content-Security-Policy": "default-src 'none'; style-src 'nonce-" + nonce + "'; script-src 'nonce-" + nonce + "'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'" });
}
__name(renderPage, "renderPage");
var COUNTRY_MAP = Object.freeze({
  AD: "\u5B89\u9053\u5C14",
  AE: "\u963F\u8054\u914B",
  AF: "\u963F\u5BCC\u6C57",
  AG: "\u5B89\u63D0\u74DC\u548C\u5DF4\u5E03\u8FBE",
  AI: "\u5B89\u572D\u62C9",
  AL: "\u963F\u5C14\u5DF4\u5C3C\u4E9A",
  AM: "\u4E9A\u7F8E\u5C3C\u4E9A",
  AO: "\u5B89\u54E5\u62C9",
  AQ: "\u5357\u6781\u6D32",
  AR: "\u963F\u6839\u5EF7",
  AS: "\u7F8E\u5C5E\u8428\u6469\u4E9A",
  AT: "\u5965\u5730\u5229",
  AU: "\u6FB3\u5927\u5229\u4E9A",
  AW: "\u963F\u9C81\u5DF4",
  AX: "\u5965\u5170\u7FA4\u5C9B",
  AZ: "\u963F\u585E\u62DC\u7586",
  BA: "\u6CE2\u65AF\u5C3C\u4E9A\u548C\u9ED1\u585E\u54E5\u7EF4\u90A3",
  BB: "\u5DF4\u5DF4\u591A\u65AF",
  BD: "\u5B5F\u52A0\u62C9\u56FD",
  BE: "\u6BD4\u5229\u65F6",
  BF: "\u5E03\u57FA\u7EB3\u6CD5\u7D22",
  BG: "\u4FDD\u52A0\u5229\u4E9A",
  BH: "\u5DF4\u6797",
  BI: "\u5E03\u9686\u8FEA",
  BJ: "\u8D1D\u5B81",
  BL: "\u5723\u5DF4\u6CF0\u52D2\u7C73",
  BM: "\u767E\u6155\u5927",
  BN: "\u6587\u83B1",
  BO: "\u73BB\u5229\u7EF4\u4E9A",
  BQ: "\u8377\u5C5E\u52A0\u52D2\u6BD4\u533A",
  BR: "\u5DF4\u897F",
  BS: "\u5DF4\u54C8\u9A6C",
  BT: "\u4E0D\u4E39",
  BV: "\u5E03\u97E6\u5C9B",
  BW: "\u535A\u8328\u74E6\u7EB3",
  BY: "\u767D\u4FC4\u7F57\u65AF",
  BZ: "\u4F2F\u5229\u5179",
  CA: "\u52A0\u62FF\u5927",
  CC: "\u79D1\u79D1\u65AF\uFF08\u57FA\u6797\uFF09\u7FA4\u5C9B",
  CD: "\u521A\u679C\uFF08\u91D1\uFF09",
  CF: "\u4E2D\u975E\u5171\u548C\u56FD",
  CG: "\u521A\u679C\uFF08\u5E03\uFF09",
  CH: "\u745E\u58EB",
  CI: "\u79D1\u7279\u8FEA\u74E6",
  CK: "\u5E93\u514B\u7FA4\u5C9B",
  CL: "\u667A\u5229",
  CM: "\u5580\u9EA6\u9686",
  CN: "\u4E2D\u56FD",
  CO: "\u54E5\u4F26\u6BD4\u4E9A",
  CR: "\u54E5\u65AF\u8FBE\u9ECE\u52A0",
  CU: "\u53E4\u5DF4",
  CV: "\u4F5B\u5F97\u89D2",
  CW: "\u5E93\u62C9\u7D22",
  CX: "\u5723\u8BDE\u5C9B",
  CY: "\u585E\u6D66\u8DEF\u65AF",
  CZ: "\u6377\u514B",
  DE: "\u5FB7\u56FD",
  DJ: "\u5409\u5E03\u63D0",
  DK: "\u4E39\u9EA6",
  DM: "\u591A\u7C73\u5C3C\u514B",
  DO: "\u591A\u7C73\u5C3C\u52A0\u5171\u548C\u56FD",
  DZ: "\u963F\u5C14\u53CA\u5229\u4E9A",
  EC: "\u5384\u74DC\u591A\u5C14",
  EE: "\u7231\u6C99\u5C3C\u4E9A",
  EG: "\u57C3\u53CA",
  EH: "\u897F\u6492\u54C8\u62C9",
  ER: "\u5384\u7ACB\u7279\u91CC\u4E9A",
  ES: "\u897F\u73ED\u7259",
  ET: "\u57C3\u585E\u4FC4\u6BD4\u4E9A",
  FI: "\u82AC\u5170",
  FJ: "\u6590\u6D4E",
  FK: "\u798F\u514B\u5170\u7FA4\u5C9B",
  FM: "\u5BC6\u514B\u7F57\u5C3C\u897F\u4E9A",
  FO: "\u6CD5\u7F57\u7FA4\u5C9B",
  FR: "\u6CD5\u56FD",
  GA: "\u52A0\u84EC",
  GB: "\u82F1\u56FD",
  GD: "\u683C\u6797\u7EB3\u8FBE",
  GE: "\u683C\u9C81\u5409\u4E9A",
  GF: "\u6CD5\u5C5E\u572D\u4E9A\u90A3",
  GG: "\u6839\u897F\u5C9B",
  GH: "\u52A0\u7EB3",
  GI: "\u76F4\u5E03\u7F57\u9640",
  GL: "\u683C\u9675\u5170",
  GM: "\u5188\u6BD4\u4E9A",
  GN: "\u51E0\u5185\u4E9A",
  GP: "\u74DC\u5FB7\u7F57\u666E",
  GQ: "\u8D64\u9053\u51E0\u5185\u4E9A",
  GR: "\u5E0C\u814A",
  GS: "\u5357\u4E54\u6CBB\u4E9A\u548C\u5357\u6851\u5A01\u5947\u7FA4\u5C9B",
  GT: "\u5371\u5730\u9A6C\u62C9",
  GU: "\u5173\u5C9B",
  GW: "\u51E0\u5185\u4E9A\u6BD4\u7ECD",
  GY: "\u572D\u4E9A\u90A3",
  HK: "\u9999\u6E2F",
  HM: "\u8D6B\u5FB7\u5C9B\u548C\u9EA6\u514B\u5510\u7EB3\u7FA4\u5C9B",
  HN: "\u6D2A\u90FD\u62C9\u65AF",
  HR: "\u514B\u7F57\u5730\u4E9A",
  HT: "\u6D77\u5730",
  HU: "\u5308\u7259\u5229",
  ID: "\u5370\u5EA6\u5C3C\u897F\u4E9A",
  IE: "\u7231\u5C14\u5170",
  IL: "\u4EE5\u8272\u5217",
  IM: "\u9A6C\u6069\u5C9B",
  IN: "\u5370\u5EA6",
  IO: "\u82F1\u5C5E\u5370\u5EA6\u6D0B\u9886\u5730",
  IQ: "\u4F0A\u62C9\u514B",
  IR: "\u4F0A\u6717",
  IS: "\u51B0\u5C9B",
  IT: "\u610F\u5927\u5229",
  JE: "\u6CFD\u897F\u5C9B",
  JM: "\u7259\u4E70\u52A0",
  JO: "\u7EA6\u65E6",
  JP: "\u65E5\u672C",
  KE: "\u80AF\u5C3C\u4E9A",
  KG: "\u5409\u5C14\u5409\u65AF\u65AF\u5766",
  KH: "\u67EC\u57D4\u5BE8",
  KI: "\u57FA\u91CC\u5DF4\u65AF",
  KM: "\u79D1\u6469\u7F57",
  KN: "\u5723\u57FA\u8328\u548C\u5C3C\u7EF4\u65AF",
  KP: "\u671D\u9C9C",
  KR: "\u97E9\u56FD",
  KW: "\u79D1\u5A01\u7279",
  KY: "\u5F00\u66FC\u7FA4\u5C9B",
  KZ: "\u54C8\u8428\u514B\u65AF\u5766",
  LA: "\u8001\u631D",
  LB: "\u9ECE\u5DF4\u5AE9",
  LC: "\u5723\u5362\u897F\u4E9A",
  LI: "\u5217\u652F\u6566\u58EB\u767B",
  LK: "\u65AF\u91CC\u5170\u5361",
  LR: "\u5229\u6BD4\u91CC\u4E9A",
  LS: "\u83B1\u7D22\u6258",
  LT: "\u7ACB\u9676\u5B9B",
  LU: "\u5362\u68EE\u5821",
  LV: "\u62C9\u8131\u7EF4\u4E9A",
  LY: "\u5229\u6BD4\u4E9A",
  MA: "\u6469\u6D1B\u54E5",
  MC: "\u6469\u7EB3\u54E5",
  MD: "\u6469\u5C14\u591A\u74E6",
  ME: "\u9ED1\u5C71",
  MF: "\u6CD5\u5C5E\u5723\u9A6C\u4E01",
  MG: "\u9A6C\u8FBE\u52A0\u65AF\u52A0",
  MH: "\u9A6C\u7ECD\u5C14\u7FA4\u5C9B",
  MK: "\u5317\u9A6C\u5176\u987F",
  ML: "\u9A6C\u91CC",
  MM: "\u7F05\u7538",
  MN: "\u8499\u53E4",
  MO: "\u6FB3\u95E8",
  MP: "\u5317\u9A6C\u91CC\u4E9A\u7EB3\u7FA4\u5C9B",
  MQ: "\u9A6C\u63D0\u5C3C\u514B",
  MR: "\u6BDB\u91CC\u5854\u5C3C\u4E9A",
  MS: "\u8499\u7279\u585E\u62C9\u7279",
  MT: "\u9A6C\u8033\u4ED6",
  MU: "\u6BDB\u91CC\u6C42\u65AF",
  MV: "\u9A6C\u5C14\u4EE3\u592B",
  MW: "\u9A6C\u62C9\u7EF4",
  MX: "\u58A8\u897F\u54E5",
  MY: "\u9A6C\u6765\u897F\u4E9A",
  MZ: "\u83AB\u6851\u6BD4\u514B",
  NA: "\u7EB3\u7C73\u6BD4\u4E9A",
  NC: "\u65B0\u5580\u91CC\u591A\u5C3C\u4E9A",
  NE: "\u5C3C\u65E5\u5C14",
  NF: "\u8BFA\u798F\u514B\u5C9B",
  NG: "\u5C3C\u65E5\u5229\u4E9A",
  NI: "\u5C3C\u52A0\u62C9\u74DC",
  NL: "\u8377\u5170",
  NO: "\u632A\u5A01",
  NP: "\u5C3C\u6CCA\u5C14",
  NR: "\u7459\u9C81",
  NU: "\u7EBD\u57C3",
  NZ: "\u65B0\u897F\u5170",
  OM: "\u963F\u66FC",
  PA: "\u5DF4\u62FF\u9A6C",
  PE: "\u79D8\u9C81",
  PF: "\u6CD5\u5C5E\u6CE2\u5229\u5C3C\u897F\u4E9A",
  PG: "\u5DF4\u5E03\u4E9A\u65B0\u51E0\u5185\u4E9A",
  PH: "\u83F2\u5F8B\u5BBE",
  PK: "\u5DF4\u57FA\u65AF\u5766",
  PL: "\u6CE2\u5170",
  PM: "\u5723\u76AE\u57C3\u5C14\u548C\u5BC6\u514B\u9686\u7FA4\u5C9B",
  PN: "\u76AE\u7279\u51EF\u6069\u7FA4\u5C9B",
  PR: "\u6CE2\u591A\u9ECE\u5404",
  PS: "\u5DF4\u52D2\u65AF\u5766",
  PT: "\u8461\u8404\u7259",
  PW: "\u5E15\u52B3",
  PY: "\u5DF4\u62C9\u572D",
  QA: "\u5361\u5854\u5C14",
  RE: "\u7559\u5C3C\u6C6A",
  RO: "\u7F57\u9A6C\u5C3C\u4E9A",
  RS: "\u585E\u5C14\u7EF4\u4E9A",
  RU: "\u4FC4\u7F57\u65AF",
  RW: "\u5362\u65FA\u8FBE",
  SA: "\u6C99\u7279\u963F\u62C9\u4F2F",
  SB: "\u6240\u7F57\u95E8\u7FA4\u5C9B",
  SC: "\u585E\u820C\u5C14",
  SD: "\u82CF\u4E39",
  SE: "\u745E\u5178",
  SG: "\u65B0\u52A0\u5761",
  SH: "\u5723\u8D6B\u52D2\u62FF",
  SI: "\u65AF\u6D1B\u6587\u5C3C\u4E9A",
  SJ: "\u65AF\u74E6\u5C14\u5DF4\u548C\u626C\u9A6C\u5EF6",
  SK: "\u65AF\u6D1B\u4F10\u514B",
  SL: "\u585E\u62C9\u5229\u6602",
  SM: "\u5723\u9A6C\u529B\u8BFA",
  SN: "\u585E\u5185\u52A0\u5C14",
  SO: "\u7D22\u9A6C\u91CC",
  SR: "\u82CF\u91CC\u5357",
  SS: "\u5357\u82CF\u4E39",
  ST: "\u5723\u591A\u7F8E\u548C\u666E\u6797\u897F\u6BD4",
  SV: "\u8428\u5C14\u74E6\u591A",
  SX: "\u8377\u5C5E\u5723\u9A6C\u4E01",
  SY: "\u53D9\u5229\u4E9A",
  SZ: "\u57C3\u65AF\u74E6\u8482\u5C3C",
  TC: "\u7279\u514B\u65AF\u548C\u51EF\u79D1\u65AF\u7FA4\u5C9B",
  TD: "\u4E4D\u5F97",
  TF: "\u6CD5\u5C5E\u5357\u90E8\u9886\u5730",
  TG: "\u591A\u54E5",
  TH: "\u6CF0\u56FD",
  TJ: "\u5854\u5409\u514B\u65AF\u5766",
  TK: "\u6258\u514B\u52B3",
  TL: "\u4E1C\u5E1D\u6C76",
  TM: "\u571F\u5E93\u66FC\u65AF\u5766",
  TN: "\u7A81\u5C3C\u65AF",
  TO: "\u6C64\u52A0",
  TR: "\u571F\u8033\u5176",
  TT: "\u7279\u7ACB\u5C3C\u8FBE\u548C\u591A\u5DF4\u54E5",
  TV: "\u56FE\u74E6\u5362",
  TW: "\u53F0\u6E7E",
  TZ: "\u5766\u6851\u5C3C\u4E9A",
  UA: "\u4E4C\u514B\u5170",
  UG: "\u4E4C\u5E72\u8FBE",
  UM: "\u7F8E\u56FD\u672C\u571F\u5916\u5C0F\u5C9B\u5C7F",
  US: "\u7F8E\u56FD",
  UY: "\u4E4C\u62C9\u572D",
  UZ: "\u4E4C\u5179\u522B\u514B\u65AF\u5766",
  VA: "\u68B5\u8482\u5188",
  VC: "\u5723\u6587\u68EE\u7279\u548C\u683C\u6797\u7EB3\u4E01\u65AF",
  VE: "\u59D4\u5185\u745E\u62C9",
  VG: "\u82F1\u5C5E\u7EF4\u5C14\u4EAC\u7FA4\u5C9B",
  VI: "\u7F8E\u5C5E\u7EF4\u5C14\u4EAC\u7FA4\u5C9B",
  VN: "\u8D8A\u5357",
  VU: "\u74E6\u52AA\u963F\u56FE",
  WF: "\u74E6\u5229\u65AF\u548C\u5BCC\u56FE\u7EB3",
  WS: "\u8428\u6469\u4E9A",
  YE: "\u4E5F\u95E8",
  YT: "\u9A6C\u7EA6\u7279",
  ZA: "\u5357\u975E",
  ZM: "\u8D5E\u6BD4\u4E9A",
  ZW: "\u6D25\u5DF4\u5E03\u97E6"
});
var COUNTRY_EXTENSIONS = Object.freeze({ EU: "\u6B27\u76DF", XK: "\u79D1\u7D22\u6C83" });
var ALL_COUNTRIES = { ...COUNTRY_MAP, ...COUNTRY_EXTENSIONS };
var COUNTRY_ALIASES = {
  "\u963F\u62C9\u4F2F\u8054\u5408\u914B\u957F\u56FD": "AE",
  "\u4E2D\u56FD\u9999\u6E2F\u7279\u522B\u884C\u653F\u533A": "HK",
  "\u4E2D\u56FD\u6FB3\u95E8\u7279\u522B\u884C\u653F\u533A": "MO",
  "\u521A\u679C\u5171\u548C\u56FD": "CG",
  "\u521A\u679C\u5E03": "CG",
  "\u521A\u679C\u6C11\u4E3B\u5171\u548C\u56FD": "CD",
  "\u6C11\u4E3B\u521A\u679C": "CD",
  "\u521A\u679C\u91D1": "CD",
  "\u671D\u9C9C\u6C11\u4E3B\u4E3B\u4E49\u4EBA\u6C11\u5171\u548C\u56FD": "KP",
  "\u5927\u97E9\u6C11\u56FD": "KR",
  "\u5927\u4E0D\u5217\u98A0\u53CA\u5317\u7231\u5C14\u5170\u8054\u5408\u738B\u56FD": "GB",
  "\u5370\u5C3C": "ID",
  "\u6C99\u7279": "SA",
  "\u6377\u514B\u5171\u548C\u56FD": "CZ",
  "\u9A6C\u5176\u987F": "MK",
  "\u65AF\u5A01\u58EB\u5170": "SZ",
  "\u68B5\u8482\u5188\u57CE": "VA",
  "\u5DF4\u52D2\u65AF\u5766\u9886\u571F": "PS",
  "\u6CE2\u9ED1": "BA",
  "\u4E2D\u975E": "CF",
  "\u591A\u7C73\u5C3C\u52A0": "DO"
};
var CN_TO_CODE = {};
for (const [code, cn] of Object.entries(ALL_COUNTRIES)) {
  if (!CN_TO_CODE[cn]) CN_TO_CODE[cn] = code;
}
Object.assign(CN_TO_CODE, COUNTRY_ALIASES);
var CN_NAMES = Object.keys(CN_TO_CODE).sort((a, b) => b.length - a.length);
function codeToFlag(code) {
  if (!/^[A-Za-z]{2}$/.test(code)) return "";
  const c = code.toUpperCase();
  return String.fromCodePoint(
    127462 + c.charCodeAt(0) - 65,
    127462 + c.charCodeAt(1) - 65
  );
}
__name(codeToFlag, "codeToFlag");
function flagToCode(flag) {
  const points = [...flag].map((ch) => ch.codePointAt(0));
  if (points.length !== 2 || points.some((n) => n < 127462 || n > 127487)) return "";
  return String.fromCharCode(...points.map((n) => 65 + n - 127462));
}
__name(flagToCode, "flagToCode");
function resolveCountry(input) {
  if (!input) return { code: "US", cn: "\u7F8E\u56FD", flag: "\u{1F1FA}\u{1F1F8}" };
  const raw = String(input).trim();
  const flagEmoji = raw.match(/[\u{1F1E6}-\u{1F1FF}]{2}/u)?.[0] || "";
  const rest = raw.replace(/[\u{1F1E6}-\u{1F1FF}]{2}/gu, "").trim();
  const tokens = [...rest.matchAll(/(?<![A-Za-z])[A-Za-z]{2}(?![A-Za-z])/g)].map((m) => m[0].toUpperCase());
  let code = tokens.find((c) => c === "UK" || ALL_COUNTRIES[c]) || "";
  if (!code && /^[A-Za-z]{2}$/.test(rest)) code = rest.toUpperCase();
  if (!code && rest) {
    const name = CN_TO_CODE[rest] ? rest : CN_NAMES.find((n) => rest.includes(n));
    if (name) code = CN_TO_CODE[name];
  }
  if (!code && flagEmoji) code = flagToCode(flagEmoji);
  if (code === "UK") code = "GB";
  const cn = ALL_COUNTRIES[code] || code || rest;
  return { code, cn: cn || flagEmoji, flag: code ? codeToFlag(code) : flagEmoji };
}
__name(resolveCountry, "resolveCountry");
export {
  COUNTRY_EXTENSIONS,
  COUNTRY_MAP,
  DEFAULT_PLANS,
  UsageLedger,
  accountUsage,
  approveOrder,
  auditLog,
  charge,
  checkRateLimit,
  clashConfig,
  clientCountry,
  clientIP,
  countryLabel,
  createOrderRow,
  decodeEarlyData,
  worker_default as default,
  displayName,
  effectiveConfig,
  expiryMs,
  findUserByPrefix,
  getIpBinding,
  getNodeHealth,
  getOrder,
  getUsage,
  healthLine,
  isUsageSpike,
  nodeCountries,
  nodeHealthId,
  parseEndpoint,
  parseNodeList,
  parsePlans,
  parseSingleNode,
  parseVless,
  qrEncodeBytes,
  qrMatrix,
  qrToSVG,
  readConfig,
  recordIpBinding,
  recordUsageMark,
  refreshConnectionSeen,
  registerConnection,
  rejectOrder,
  removeConnection,
  resolveAccount,
  resolveCountry,
  rotateUserUuid,
  singboxConfig,
  timingSafeEqual,
  utf8Base64,
  uuidFromHeader,
  validHost,
  vlessURI,
  withDisplayNames
};
//# sourceMappingURL=worker.js.map
