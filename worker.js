// worker.js — 完善版源码（非打包产物）。依赖的表结构变更见 schema-additions.sql
const GIB = 1024 ** 3;
const MAX_QUEUE = 2 * 1024 ** 2;
const CHUNK = 64 * 1024;
const FLUSH_BYTES = 1024 * 1024;
const FLUSH_MS = 1000;
const PAGE_SIZE = 100;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const DEFAULT_HOSTS = ["www.visa.com", "cis.visa.com", "africa.visa.com", "www.visa.com.sg", "www.visaeurope.at", "www.visa.com.mt", "qa.visamiddleeast.com", "usa.visa.com", "myanmar.visa.com", "www.visa.com.tw", "www.visaeurope.ch", "www.visa.com.br", "www.visasoutheasteurope.com"];
const DEFAULT_PORTS = [80, 8080, 8880, 2052, 2082, 2086, 2095, 443, 8443, 2053, 2083, 2087, 2096];
const TLS_PORTS = new Set([443, 8443, 2053, 2083, 2087, 2096]);
const SUBSCRIPTION_TYPES = new Set(["ty", "pty", "cl", "pcl", "sb", "psb"]);
// 常见滥用端口（SMTP、Telnet、NetBIOS、SMB 等），VLESS TCP 请求直接拒绝
const BLOCKED_PORTS = new Set([23, 25, 135, 137, 138, 139, 445, 465, 587]);
const CONN_TTL_MS = 180000;
const toHex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");

class PublicError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.name = "PublicError";
    this.status = status;
  }
}

// ---------- 配置解析 ----------
function validHost(value, status = 503) {
  const s = String(value).trim().replace(/^\[|\]$/g, "");
  if (!s || s.length > 253 || /[\s/?#@\\]/.test(s)) throw new PublicError("Invalid host", status);
  if (s.includes(":")) {
    try {
      new URL("http://[" + s + "]/");
    } catch {
      throw new PublicError("Invalid IPv6 address", status);
    }
  } else if (!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/i.test(s) || s.split(".").some((p) => !p || p.length > 63 || p.startsWith("-") || p.endsWith("-"))) {
    throw new PublicError("Invalid hostname", status);
  }
  return s;
}
function portNumber(value) {
  const p = Number(value);
  if (!Number.isInteger(p) || p < 1 || p > 65535) throw new PublicError("Invalid port", 503);
  return p;
}
function parseEndpoint(value) {
  if (!value) return null;
  const match = String(value).trim().match(/^(?:\[([0-9a-f:]+)\]|([^:\s]+))(?::(\d+))?$/i);
  if (!match) throw new PublicError("Invalid proxyip; use host:port or [IPv6]:port", 503);
  return { hostname: validHost(match[1] || match[2]), port: portNumber(match[3] || 443) };
}
function expiryMs(value = "2027-12-31") {
  const s = String(value).trim();
  const dateOnly = /^\d{4}-\d{2}-\d{2}$/.test(s);
  if (!dateOnly && !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/.test(s)) throw new PublicError("EXPIRE_DATE requires a date or an ISO timestamp with timezone", 503);
  const calendar = new Date(s.slice(0, 10) + "T00:00:00Z");
  if (!Number.isFinite(calendar.getTime()) || calendar.toISOString().slice(0, 10) !== s.slice(0, 10)) throw new PublicError("Invalid EXPIRE_DATE", 503);
  const t = Date.parse(dateOnly ? s + "T23:59:59.999Z" : s);
  if (!Number.isFinite(t)) throw new PublicError("Invalid EXPIRE_DATE", 503);
  return t;
}
function parseNodeList(input, fallbackCountry, fallbackCode = "") {
  const raw = String(input || "").trim();
  if (!raw) return [];
  const entries = raw.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean);
  const fallback = fallbackCode || resolveCountry(fallbackCountry).code;
  const perCountry = new Map();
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
const DEFAULT_PLANS = Object.freeze([
  Object.freeze({ label: "日卡", traffic_gb: 10, days: 1, price_cny: 3 }),
  Object.freeze({ label: "周卡", traffic_gb: 50, days: 7, price_cny: 6 }),
  Object.freeze({ label: "轻量", traffic_gb: 100, days: 30, price_cny: 9 }),
  Object.freeze({ label: "标准", traffic_gb: 200, days: 30, price_cny: 16 }),
  Object.freeze({ label: "大流量", traffic_gb: 500, days: 30, price_cny: 29 }),
  Object.freeze({ label: "季卡", traffic_gb: 300, days: 90, price_cny: 26 }),
  Object.freeze({ label: "年卡", traffic_gb: 1000, days: 365, price_cny: 89 })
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
function parsePayQrUrl(value) {
  const s = String(value || "").trim();
  if (!s) return "";
  if (!/^https?:\/\//i.test(s) || s.length > 2048) throw new PublicError("PAY_QR_URL must be an http(s) URL", 503);
  return s;
}
// 套餐下标：只接受纯数字，缺失/空值/非法一律返回 -1（修复 Number(null) === 0 的问题）
function parsePlanIndex(v) {
  const s = String(v ?? "").trim();
  return /^\d{1,3}$/.test(s) ? Number(s) : -1;
}
function nodeCountries(nodes) {
  const seen = new Map();
  for (const n of nodes || []) {
    const code = String(n.country || "").toUpperCase();
    if (!code || seen.has(code)) continue;
    const info = resolveCountry(code);
    seen.set(code, { code, label: (info.cn + info.flag).slice(0, 100) });
  }
  return [...seen.values()];
}
function countryLabel(code) {
  const info = resolveCountry(code);
  return (info.cn + info.flag).slice(0, 100) || String(code || "");
}
function intEnv(value, def, min, max) {
  if (value === undefined || value === null || String(value).trim() === "") return def;
  const n = Number(value);
  if (!Number.isInteger(n) || n < min || n > max) throw new PublicError("Invalid numeric setting", 503);
  return n;
}
function parseSpikeThreshold(value, def = 0.5) {
  if (value === undefined || value === null || String(value).trim() === "") return def;
  let n = Number(value);
  if (!Number.isFinite(n) || n <= 0) throw new PublicError("Invalid SPIKE_THRESHOLD", 503);
  if (n > 1) n = n / 100;
  if (n <= 0 || n > 1) throw new PublicError("Invalid SPIKE_THRESHOLD", 503);
  return n;
}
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
    announcement: String(env.ANNOUNCEMENT || "").trim().slice(0, 1000),
    plans: parsePlans(env.PLANS),
    payQrUrl: parsePayQrUrl(env.PAY_QR_URL),
    proxies: [parseEndpoint(env.proxyip), parseEndpoint(env.proxyip_backup)].filter(Boolean),
    cdnip: validHost(env.cdnip || "www.visa.com.sg"),
    // 一条 VLESS TCP 流 = 一个 WebSocket，浏览器会同时开几十条；0 表示不限制（并省去 D1 写入）
    maxConnections: intEnv(env.MAX_CONNECTIONS, 64, 0, 512),
    // 空闲超时（秒）。SSH 等长时间静默的连接可调大
    idleMs: intEnv(env.IDLE_TIMEOUT_SEC, 120, 30, 3600) * 1000,
    adminPassword: String(env.ADMIN || "").trim(),
    nodeHealthSecret: String(env.NODE_HEALTH_SECRET || "").trim(),
    turnstileSiteKey: String(env.TURNSTILE_SITE_KEY || "").trim(),
    turnstileSecretKey: String(env.TURNSTILE_SECRET_KEY || "").trim(),
    tgToken: String(env.TG_BOT_TOKEN || "").trim(),
    tgChat: String(env.TG_CHAT_ID || "").trim(),
    orderLimit: intEnv(env.ORDER_LIMIT, 5, 1, 1000),
    orderWindowMs: intEnv(env.ORDER_WINDOW_MS, 3600000, 60000, 86400000),
    orderPageLimit: intEnv(env.ORDER_PAGE_LIMIT, 60, 1, 10000),
    orderPageWindowMs: intEnv(env.ORDER_PAGE_WINDOW_MS, 3600000, 60000, 86400000),
    orderExpireDays: intEnv(env.ORDER_EXPIRE_DAYS, 3, 1, 90),
    subFetchLimit: intEnv(env.SUB_FETCH_LIMIT, 48, 1, 10000),
    subFetchWindowMs: intEnv(env.SUB_FETCH_WINDOW_MS, 86400000, 60000, 604800000),
    rotateIntervalDays: intEnv(env.ROTATE_INTERVAL_DAYS, 30, 1, 365),
    spikeThreshold: parseSpikeThreshold(env.SPIKE_THRESHOLD),
    spikeWindowMs: intEnv(env.SPIKE_WINDOW_MS, 86400000, 3600000, 604800000),
    nodes: configuredNodes.length ? configuredNodes : DEFAULT_HOSTS.map((h, i) => ({
      host: validHost(env["ip" + (i + 1)] || h),
      port: portNumber(env["pt" + (i + 1)] || DEFAULT_PORTS[i]),
      tls: i >= 7,
      name: country + "-" + (i + 1),
      country: info.code
    }))
  });
}
// 配置只依赖 env（部署期不变），按 isolate 缓存，避免每个请求重复解析
const cfgCache = new WeakMap();
function getConfig(env) {
  let c = cfgCache.get(env);
  if (!c) {
    c = readConfig(env);
    cfgCache.set(env, c);
  }
  return c;
}

// ---------- 通用工具 ----------
function equalUUID(a, b) {
  a = String(a);
  b = String(b);
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return difference === 0;
}
function timingSafeEqual(a, b) {
  const x = String(a || ""), y = String(b || "");
  if (x.length !== y.length) return false;
  let difference = 0;
  for (let i = 0; i < x.length; i++) difference |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return difference === 0;
}
function response(body, status = 200, type = "text/plain; charset=utf-8", extra = {}) {
  return new Response(body, { status, headers: {
    "Content-Type": type,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Robots-Tag": "noindex, nofollow",
    "Referrer-Policy": "no-referrer",
    ...extra
  } });
}
function escapeHTML(value) {
  return String(value).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}
function redirect303(location) {
  return new Response(null, { status: 303, headers: { Location: location, "Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow" } });
}
function clientIP(request) {
  const cf = request?.headers?.get?.("CF-Connecting-IP");
  if (cf && cf.trim()) return cf.trim().slice(0, 100);
  const xff = request?.headers?.get?.("X-Forwarded-For");
  if (xff && xff.trim()) return xff.split(",")[0].trim().slice(0, 100);
  return "unknown";
}
function clientCountry(request) {
  const h = request?.headers?.get?.("CF-IPCountry");
  if (h && /^[A-Za-z]{2}$/.test(h.trim())) return h.trim().toUpperCase();
  const cf = request?.cf?.country;
  if (cf && /^[A-Za-z]{2}$/.test(String(cf).trim())) return String(cf).trim().toUpperCase();
  return "";
}
function pageParam(url) {
  const n = parseInt(url.searchParams.get("page") || "1", 10);
  return Number.isInteger(n) && n >= 1 ? Math.min(n, 10000) : 1;
}
function defer(ctx, promise) {
  try {
    ctx.waitUntil(Promise.resolve(promise).catch(() => {}));
  } catch {
  }
}

// ---------- 账号与用量 ----------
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
function uuidFromHeader(data) {
  if (!data || data.length < 17) return null;
  const hex = toHex(data.subarray(1, 17));
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`.toLowerCase();
}

// ---------- 订单 ----------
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
function randomOrderId() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return "ORD-" + toHex(bytes).toUpperCase();
}
async function createOrderRow(db, plan, country, buyerTxn) {
  for (let i = 0; i < 5; i++) {
    const id = randomOrderId();
    try {
      await db.prepare(`INSERT INTO orders (id, plan_label, traffic_gb, days, price_cny, amount_cny,
        country, status, buyer_txn, created_ms, activated_ms, uuid)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, NULL, NULL)`).bind(id, plan.label, plan.traffic_gb, plan.days, plan.price_cny, plan.price_cny, country, buyerTxn, Date.now()).first();
      return id;
    } catch (error) {
      const msg = String(error?.message || "");
      if (/UNIQUE|PRIMARY KEY|constraint/i.test(msg)) {
        // 交易单号冲突不是订单号碰撞，不能重试
        if (/buyer_txn|idx_orders_txn/i.test(msg)) throw new PublicError("该交易单号已提交过订单，请勿重复提交", 409);
        if (i < 4) continue;
      }
      throw storageError(error);
    }
  }
  throw new PublicError("Could not create order; please retry", 503);
}
async function approveOrder(db, orderId) {
  const order = await getOrder(db, orderId);
  if (!order) throw new PublicError("Order not found", 404);
  if (order.status === "rejected") throw new PublicError("Order was rejected", 400);
  let uuid = order.uuid;
  let activated = order.activated_ms;
  // pending 和已过期（expired）的订单都可以通过（买家可能迟付款）
  if (order.status === "pending" || order.status === "expired") {
    uuid = crypto.randomUUID();
    activated = Date.now();
    const claimed = await db.prepare(`UPDATE orders SET status = 'active', uuid = ?, activated_ms = ?
      WHERE id = ? AND status IN ('pending', 'expired') RETURNING id`).bind(uuid, activated, order.id).first();
    if (!claimed) return { order: await getOrder(db, order.id), provisioned: false };
  }
  if (!uuid || activated == null) throw new PublicError("Order is in an invalid state", 409);
  const expires = activated + order.days * 864e5;
  await db.prepare(`INSERT OR IGNORE INTO users (uuid, total_bytes, used_bytes, expires_ms, country, status, created_ms, note)
    VALUES (?, ?, 0, ?, ?, 'active', ?, ?)`).bind(uuid, Math.round(order.traffic_gb * GIB), expires, order.country, activated, "order:" + order.id).first();
  return { order: { ...order, status: "active", uuid, activated_ms: activated }, provisioned: true };
}
async function rejectOrder(db, orderId) {
  const order = await getOrder(db, orderId);
  if (!order) throw new PublicError("Order not found", 404);
  if (order.status === "pending" || order.status === "expired")
    await db.prepare(`UPDATE orders SET status = 'rejected' WHERE id = ? AND status IN ('pending', 'expired')`).bind(order.id).first();
  const changed = order.status === "pending" || order.status === "expired";
  return { ...order, status: changed ? "rejected" : order.status };
}
function notifyNewOrder(cfg, ctx, id, plan, countryCode) {
  if (!cfg.tgToken || !cfg.tgChat) return;
  const text = `新订单 ${id}\n套餐：${plan.label} · ${plan.traffic_gb}G/${plan.days}天 · ¥${plan.price_cny}\n国家：${countryLabel(countryCode)}`;
  defer(ctx, fetch(`https://api.telegram.org/bot${cfg.tgToken}/sendMessage`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ chat_id: cfg.tgChat, text })
  }));
}

// ---------- 限速 / 审计 / 连接 / 轮换 ----------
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
async function auditLog(db, kind, uuid, detail, ip, throttleKey) {
  try {
    if (throttleKey) {
      try {
        await checkRateLimit(db, "audit:" + kind + ":" + throttleKey, 1, 3600000);
      } catch (error) {
        if (error instanceof PublicError && error.status === 429) return;
        throw error;
      }
    }
    await db.prepare("INSERT INTO audit_log (ts, kind, uuid, detail, ip) VALUES (?, ?, ?, ?, ?)").bind(Date.now(), kind, uuid || "", detail || "", ip || "").first();
  } catch {
  }
}
// 6 条 SQL 用 batch 原子提交，避免中途失败留下半更新的数据
async function rotateUserUuid(db, oldUuid) {
  const id = String(oldUuid || "").trim().toLowerCase();
  if (!UUID_RE.test(id)) throw new PublicError("Invalid UUID", 400);
  const row = await db.prepare("SELECT uuid FROM users WHERE uuid = ?").bind(id).first();
  if (!row) throw new PublicError("User not found", 404);
  const next = crypto.randomUUID();
  const now = Date.now();
  await db.batch([
    db.prepare("UPDATE users SET uuid = ? WHERE uuid = ?").bind(next, id),
    db.prepare("UPDATE orders SET uuid = ? WHERE uuid = ?").bind(next, id),
    db.prepare("UPDATE user_meta SET uuid = ?, rotated_ms = ? WHERE uuid = ?").bind(next, now, id),
    db.prepare(`INSERT OR IGNORE INTO user_meta (uuid, first_ip, first_country, last_ip, last_country, rotated_ms)
      VALUES (?, '', '', '', '', ?)`).bind(next, now),
    db.prepare("UPDATE usage_marks SET uuid = ? WHERE uuid = ?").bind(next, id),
    db.prepare("DELETE FROM connections WHERE uuid = ?").bind(id)
  ]);
  return next;
}
async function findUserByPrefix(db, prefix) {
  const p = String(prefix || "").trim().toLowerCase();
  if (!/^[0-9a-f-]{8,36}$/.test(p)) return null;
  const rows = await db.prepare("SELECT uuid FROM users WHERE uuid LIKE ?").bind(p + "%").all();
  const list = rows?.results || [];
  if (list.length > 1) throw new PublicError("Ambiguous user prefix", 400);
  return list.length ? list[0].uuid : null;
}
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
async function refreshConnectionSeen(db, uuid, connId) {
  try {
    await db.prepare("UPDATE connections SET last_seen = ? WHERE uuid = ? AND conn_id = ?").bind(Date.now(), uuid, connId).first();
  } catch {
  }
}
async function removeConnection(db, uuid, connId) {
  try {
    await db.prepare("DELETE FROM connections WHERE uuid = ? AND conn_id = ?").bind(uuid, connId).first();
  } catch {
  }
}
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
async function getIpBinding(db, uuid) {
  try {
    const row = await db.prepare("SELECT first_ip, first_country, last_ip, last_country FROM user_meta WHERE uuid = ?").bind(uuid).first();
    return row || null;
  } catch {
    return null;
  }
}
async function recordUsageMark(db, uuid, usedBytes) {
  try {
    const now = Date.now();
    const latest = await db.prepare("SELECT MAX(ts) AS t FROM usage_marks WHERE uuid = ?").bind(uuid).first();
    if (now - Number(latest?.t ?? 0) < 3600000) return;
    await db.prepare("INSERT INTO usage_marks (uuid, ts, used_bytes) VALUES (?, ?, ?)").bind(uuid, now, usedBytes).first();
    await db.prepare("DELETE FROM usage_marks WHERE uuid = ? AND ts < ?").bind(uuid, now - 2 * 864e5).first();
  } catch {
  }
}
// markUsed: 窗口内最早一条标记的已用量（没有则 undefined/null）
function spikeFor(user, markUsed, threshold, windowMs, now = Date.now()) {
  const total = Number(user.total_bytes);
  if (!total || total <= 0) return false;
  const used = Number(user.used_bytes ?? 0);
  let baseline;
  if (markUsed !== undefined && markUsed !== null) baseline = Number(markUsed);
  else if (Number(user.created_ms) >= now - windowMs) baseline = 0;
  else return false;
  return (used - baseline) / total >= threshold;
}
async function isUsageSpike(db, user, threshold, windowMs) {
  try {
    const now = Date.now();
    const mark = await db.prepare(`SELECT used_bytes, ts FROM usage_marks WHERE uuid = ? AND ts >= ?
      ORDER BY ts ASC LIMIT 1`).bind(user.uuid, now - windowMs).first();
    return spikeFor(user, mark ? mark.used_bytes : null, threshold, windowMs, now);
  } catch {
    return false;
  }
}

// ---------- 节点健康 ----------
const HEALTH_STALE_MS = 86400000;
const HEALTH_REPORT_MAX_BYTES = 262144;
const HEALTH_REPORT_MAX_NODES = 2000;
const HEALTH_FIELDS = new Set(["node_id", "status", "tls_ms", "total_ms", "colo", "error", "checked_ms"]);
const HEALTH_SOURCES = [["home", "家里"], ["github", "GitHub"]];
function nodeHealthKey(node) {
  return String(node.host || "").toLowerCase() + ":" + node.port + "#" + String(node.country || "").toUpperCase();
}
// SHA-256 结果按 (secret, source, node) 缓存，页面渲染不再每次重算
const healthIdCache = new Map();
function nodeHealthId(secret, node, source = "home") {
  const cacheKey = source + "|" + nodeHealthKey(node) + "|" + secret;
  let p = healthIdCache.get(cacheKey);
  if (!p) {
    p = crypto.subtle.digest("SHA-256", encoder.encode("cf-worker-quota:node-health:v2\n" + secret + "\n" + source + "\n" + nodeHealthKey(node))).then(toHex);
    if (healthIdCache.size > 5000) healthIdCache.clear();
    healthIdCache.set(cacheKey, p);
  }
  return p;
}
async function getNodeHealth(db, cfg, nodes) {
  const found = new Map();
  try {
    if (!cfg.nodeHealthSecret || !nodes?.length) return found;
    const byId = new Map();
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
    return new Map();
  }
  return found;
}
function healthLine(rows, options = {}) {
  return HEALTH_SOURCES.map(([source, label]) => healthSourceLine(label, rows?.[source], options)).join("");
}
function healthSourceLine(label, row, { showMs = true, counts = false } = {}) {
  const e = escapeHTML;
  const checked = Number(row?.checked_ms);
  if (!row || !Number.isFinite(checked) || checked <= 0 || checked > 864e13) return '<p class="health-line">健康（' + label + "）：未检查</p>";
  const when = e(new Date(checked).toISOString().slice(0, 19).replace("T", " ") + " UTC");
  if (Date.now() - checked > HEALTH_STALE_MS)
    return '<p class="health-line">健康（' + label + "）：已过期 · 最近入口检查 " + when + "</p>";
  const status = row.status === "ok" ? "正常" : row.status === "fail" ? "异常" : e(row.status || "未检查");
  const parts = ["健康（" + label + "）：" + status];
  if (showMs && Number.isFinite(Number(row.total_ms)) && row.total_ms !== null) parts.push(e(row.total_ms) + " ms");
  if (showMs && Number.isFinite(Number(row.tls_ms)) && row.tls_ms !== null) parts.push("TLS " + e(row.tls_ms) + " ms");
  if (row.colo) parts.push("机房 " + e(row.colo));
  if (row.error) parts.push("错误 " + e(row.error));
  if (counts) parts.push("成功 " + e(Number(row.successes ?? 0)) + "/" + e(Number(row.checks ?? 0)));
  parts.push("最近入口检查 " + when);
  return '<p class="health-line">' + parts.join(" · ") + "</p>";
}
function healthMs(value, field) {
  if (value === undefined || value === null) return null;
  if (!Number.isInteger(value) || value < 0 || value > 600000)
    throw new PublicError("Invalid health report: " + field, 400);
  return value;
}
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
  const seen = new Set();
  const rows = body.nodes.map((entry) => {
    if (!entry || typeof entry !== "object" || Array.isArray(entry) || Object.keys(entry).some((k) => !HEALTH_FIELDS.has(k)))
      throw new PublicError("Invalid health report entry", 400);
    const node = known.get(String(entry.node_id || ""));
    if (!node || seen.has(entry.node_id)) throw new PublicError("Unknown or duplicate node in health report", 400);
    seen.add(entry.node_id);
    if (entry.status !== "ok" && entry.status !== "fail")
      throw new PublicError("Invalid health report: status", 400);
    const checked = entry.checked_ms;
    if (!Number.isInteger(checked) || checked < now - HEALTH_STALE_MS || checked > now + 300000)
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
    await checkRateLimit(db, "health-report-" + body.source, 1, 60000);
    const stmt = `INSERT INTO node_health (node_id, country, status, tls_ms, total_ms, colo, error, checked_ms, checks, successes)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
        ON CONFLICT(node_id) DO UPDATE SET country = excluded.country, status = excluded.status,
          tls_ms = excluded.tls_ms, total_ms = excluded.total_ms, colo = excluded.colo,
          error = excluded.error, checked_ms = excluded.checked_ms,
          checks = node_health.checks + 1, successes = node_health.successes + excluded.successes`;
    // 一次 batch 提交，减少往返
    await db.batch(rows.map((r) => db.prepare(stmt).bind(r.node_id, r.country, r.status, r.tls_ms, r.total_ms, r.colo, r.error, r.checked_ms, r.status === "ok" ? 1 : 0)));
  } catch (error) {
    throw storageError(error);
  }
  return response(JSON.stringify({ ok: true, source: body.source, updated: rows.length }), 200, "application/json; charset=utf-8");
}

// ---------- 展示辅助 ----------
function displayName(node, usage) {
  if (!usage) return node.name;
  const date = new Date(usage.expires).toISOString().slice(0, 10);
  return `${node.name} | 剩${(usage.remaining / GIB).toFixed(2)}G/共${(usage.total / GIB).toFixed(2)}G | ${date}`;
}
function withDisplayNames(nodes, usage) {
  return nodes.map((n) => ({ ...n, name: displayName(n, usage) }));
}
function isSubscriptionKind(kind) {
  return SUBSCRIPTION_TYPES.has(kind) || /^n\d+$/.test(kind || "");
}
function directNodes(cfg, nodes) {
  return cfg.tlsOnly ? nodes.filter((n) => n.tls) : nodes;
}

// ---------- 扣费 ----------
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
class UsageLedger {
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
  // 与 charge() 相同的原子条件写入；flush 串行化，失败时丢弃 pending（不重试，避免重复扣费）并让调用方关闭连接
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

// ---------- 错误与日志 ----------
const UUID_LOG_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
function redact(value, limit = 500) {
  return String(value ?? "").replace(UUID_LOG_RE, "<uuid>").slice(0, limit);
}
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
      ...known ? {} : { stack: redact(error?.stack, 2000) }
    }));
  } catch {
  }
}
function errorResponse(error) {
  try {
    const known = error instanceof PublicError;
    const status = known ? error.status : 503;
    return response(known ? error.message : "Service temporarily unavailable", status >= 400 && status <= 599 ? status : 503);
  } catch {
    return new Response("Service temporarily unavailable", { status: 503 });
  }
}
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

// ---------- 路由 ----------
async function handleRequest(request, env, ctx) {
  if (!env || typeof env !== "object") throw new PublicError("Worker environment unavailable", 503);
  const url = new URL(request.url);
  const ws = request.method === "GET" && request.headers.get("Upgrade")?.toLowerCase() === "websocket";
  if ((request.method === "GET" || request.method === "HEAD") && url.pathname === "/" && !ws) {
    return new Response(null, { status: 302, headers: { Location: "/buy", "Cache-Control": "no-store" } });
  }
  const cfg = getConfig(env);
  const parts = url.pathname.split("/");
  if (parts[1] === "buy" || parts[1] === "order" || parts[1] === "payment-qr") {
    if (ws) return response("Not found", 404);
    return handlePublic(request, env, cfg, url, parts, ctx);
  }
  if (parts[1] === "health" && parts[2] === "report" && parts.length === 3) {
    if (ws) return response("Not found", 404);
    if (request.method !== "POST") return response("Method not allowed", 405, undefined, { Allow: "POST" });
    return handleNodeHealthReport(request, database(env), cfg);
  }
  const kind = parts[2] || "";
  if (kind === "admin") {
    // 站长 UUID 大小写不敏感
    if (parts.length < 2 || !equalUUID(String(parts[1]).toLowerCase(), cfg.uuid)) return response("Not found", 404);
    return handleAdmin(request, env, cfg, url, parts);
  }
  if (request.method !== "GET" && request.method !== "HEAD" && !(request.method === "POST" && kind === "rotate" && parts.length === 3))
    return response("Method not allowed", 405, undefined, { Allow: "GET, HEAD" });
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
    if (request.method !== "POST") return response("Method not allowed", 405, undefined, { Allow: "POST" });
    return handleSelfRotate(request, db, cfg, account, url);
  }
  if (parts.length > 3 || kind && kind !== "usage") return response("Not found", 404);
  if (kind === "usage") return response(JSON.stringify(usage), 200, "application/json; charset=utf-8");
  const blocked = account.status !== "active" ? "Account disabled" : usage.expired ? "Subscription expired" : usage.exhausted ? "Quota exhausted" : null;
  if (usage.exhausted && account.status === "active" && !usage.expired)
    await auditLog(db, "quota_block", account.uuid, "quota exhausted", clientIP(request), account.uuid);
  if (!blocked && account.source === "user") {
    // 统计类写入不阻塞页面响应
    defer(ctx, Promise.all([
      recordUsageMark(db, account.uuid, account.used),
      recordIpBinding(db, account.uuid, clientIP(request), clientCountry(request))
    ]));
  }
  const displayNodes = withDisplayNames(directNodes(rcfg, rcfg.nodes), usage);
  const health = await getNodeHealth(db, cfg, rcfg.nodes);
  return renderPage(rcfg, usage, url.origin, displayNodes, account.status !== "active" ? "已停用" : null, account, health);
}
async function handleSelfRotate(request, db, cfg, account, url) {
  const e = escapeHTML;
  if (account.source !== "user") throw new PublicError("The owner UUID cannot be rotated here", 403);
  const ip = clientIP(request);
  try {
    await checkRateLimit(db, "rotate:" + account.uuid, 3, 3600000);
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
  await auditLog(db, "self_rotate", account.uuid, "rotated to " + next.slice(0, 8) + "…", ip);
  const statusPage = url.origin + "/" + next;
  return simplePage("UUID 已轮换", `<section><p>旧 UUID 已立即失效，请打开新的节点页重新复制直接节点。请立即保存下面的新地址。</p>
  <label>新 UUID</label><input readonly value="${e(next)}">
  <label>新节点页</label><input readonly value="${e(statusPage)}">
  <p><small>下次轮换需间隔 ${cfg.rotateIntervalDays} 天。</small></p></section>`, "'self'");
}

// ---------- 页面外壳 ----------
function simplePage(title, body, imgSrc = "'none'", cspExtra = "", pageClass = "", headExtra = "") {
  const html = [
    '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>',
    escapeHTML(title),
    "</title>",
    headExtra,
    "<style>",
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
    ".pager{display:flex;gap:16px;margin:12px 0 0}",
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
function adminPage(title, active, body, cfg) {
  const warning = cfg && !cfg.adminPassword ? '<p class="admin-warning" role="alert">尚未设置 ADMIN 管理员密码：后台目前只靠 URL 里的站长 UUID 保护（UUID 会留在浏览器历史和代理日志里）。请在 Cloudflare Worker 设置中添加 ADMIN（建议用密钥类型），设置后后台还需要登录密码。</p>' : "";
  const nav = [["users", "用户管理"], ["orders", "订单管理"], ["nodes", "节点健康"], ["audit", "审计日志"]].map(([key, label]) => '<a href="' + key + '"' + (key === active ? ' aria-current="page"' : "") + ">" + label + "</a>").join("");
  const shell = '<header class="admin-head"><div><p class="admin-brand">cf-worker-quota</p><p>站长控制台 · ' + escapeHTML(title) + '</p></div><span class="muted">Cloudflare Worker</span></header><nav class="admin-nav" aria-label="管理导航">' + nav + "</nav>" + warning + body;
  return simplePage(title, shell, "'none'", "", "admin");
}
function adminMetrics(items) {
  return `<div class="metric-grid">${items.map(([label, value]) => `<div class="metric"><span>${escapeHTML(label)}</span><strong>${escapeHTML(String(value))}</strong></div>`).join("")}</div>`;
}
function pager(page, hasNext) {
  if (page <= 1 && !hasNext) return "";
  return `<div class="pager">${page > 1 ? `<a href="?page=${page - 1}">上一页</a>` : ""}<span>第 ${page} 页</span>${hasNext ? `<a href="?page=${page + 1}">下一页</a>` : ""}</div>`;
}

// ---------- 公开页面：购买 / 订单 ----------
async function handlePublic(request, env, cfg, url, parts, ctx) {
  if (parts[1] === "payment-qr") {
    const m = parts.length === 3 ? /^(alipay|wechat)\.(?:jpg|png|webp)$/.exec(parts[2]) : null;
    if (!m) return response("Not found", 404);
    if (request.method !== "GET" && request.method !== "HEAD") return response("Method not allowed", 405, undefined, { Allow: "GET, HEAD" });
    return paymentQrResponse(request, env, m[1]);
  }
  if (parts[1] === "buy") {
    if (parts.length === 2 && request.method === "GET") return renderBuyPage(cfg, url);
    if (parts.length === 3 && parts[2] === "order" && request.method === "POST") return createOrderEndpoint(request, cfg, database(env), url, ctx);
    if (parts.length === 2 || parts.length === 3 && parts[2] === "order") return response("Method not allowed", 405, undefined, { Allow: "GET, POST" });
    return response("Not found", 404);
  }
  if (parts[1] === "order") {
    if (parts.length === 3 && request.method === "GET") return renderOrderPage(request, cfg, database(env), url, parts[2]);
    if (parts.length === 3) return response("Method not allowed", 405, undefined, { Allow: "GET" });
    return response("Not found", 404);
  }
  return response("Not found", 404);
}
// 收款码按 jpg / png / webp 依次尝试，URL 仍沿用 /payment-qr/alipay.jpg
async function paymentQrResponse(request, env, provider) {
  if (!env.ASSETS) return response("Payment images unavailable", 503);
  for (const [ext, type] of [["jpg", "image/jpeg"], ["png", "image/png"], ["webp", "image/webp"]]) {
    const asset = await env.ASSETS.fetch(new Request(new URL(`/payment-qr/${provider}.${ext}`, request.url), { method: "GET" }));
    if (!asset.ok || !String(asset.headers.get("Content-Type") || "").startsWith("image/")) continue;
    const bytes = await asset.arrayBuffer();
    return new Response(request.method === "HEAD" ? null : bytes, {
      status: 200,
      headers: {
        "Content-Type": type,
        "Cache-Control": "public, max-age=3600",
        "X-Content-Type-Options": "nosniff",
        "X-Robots-Tag": "noindex, nofollow",
        "Content-Length": String(bytes.byteLength)
      }
    });
  }
  return response("Not found", 404);
}
function renderBuyPage(cfg, url) {
  const e = escapeHTML;
  const countries = nodeCountries(cfg.nodes);
  if (!countries.length) return simplePage("购买流量", `<section><p>暂无可选国家，请稍后再试。</p></section>`);
  const planIndex = parsePlanIndex(url.searchParams.get("plan"));
  const countryCode = String(url.searchParams.get("country") || "").trim().toUpperCase();
  const plan = cfg.plans[planIndex];
  const country = countries.find((c) => c.code === countryCode) || null;
  if (plan && country) {
    const qr = `<div class="qr-grid" aria-label="选择支付方式">
      <article class="qr-card"><h2>支付宝</h2><img src="/payment-qr/alipay.jpg" alt="支付宝收款码"></article>
      <article class="qr-card"><h2>微信支付</h2><img src="/payment-qr/wechat.jpg" alt="微信支付收款码"></article>
    </div>` + (cfg.payQrUrl ? `<div class="qr qr-extra"><h2>备用收款码</h2><img src="${e(cfg.payQrUrl)}" alt="备用收款码"></div>` : "");
    const turnstile = cfg.turnstileSiteKey ? `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script><div class="cf-turnstile" data-sitekey="${e(cfg.turnstileSiteKey)}"></div>` : "";
    return simplePage(
      "付款",
      `<section><p>套餐：${e(plan.label)} · ${plan.traffic_gb}G / ${plan.days}天<br>国家：${e(country.label)}<br>应付金额：<strong>¥${plan.price_cny}</strong></p><p><small>请按上方金额付款。流量与有效期自商家确认开通时起算。</small></p>${qr}
    <form method="post" action="/buy/order"><input type="hidden" name="plan" value="${planIndex}"><input type="hidden" name="country" value="${country.code}">
    <label>交易单号（可选，填微信/支付宝付款后的单号方便核对；同一单号只能提交一次）<input name="buyer_txn" maxlength="128" autocomplete="off"></label>
    ${turnstile}
    <button type="submit">我已付款</button></form><p><a href="/buy">重新选择</a></p></section>`,
      "'self' https:",
      turnstile ? "script-src https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com" : ""
    );
  }
  const planOptions = cfg.plans.map((p, i) => `<label><input type="radio" name="plan" value="${i}"${i === 0 ? " checked" : ""}> ${e(p.label)} · ${p.traffic_gb}G / ${p.days}天 · ¥${p.price_cny}</label>`).join("");
  const countryOptions = countries.map((c) => `<option value="${c.code}">${e(c.label)}</option>`).join("");
  return simplePage("购买流量", `<section><form method="get" action="/buy"><p>选择套餐：</p>${planOptions}
  <label>国家<select name="country">${countryOptions}</select></label>
  <button type="submit">查看收款码</button></form><p><small>流量与有效期自商家确认开通时起算；国家不加价。</small></p></section>`);
}
async function createOrderEndpoint(request, cfg, db, url, ctx) {
  let form;
  try {
    form = await request.formData();
  } catch {
    throw new PublicError("Invalid form data", 400);
  }
  const planIndex = parsePlanIndex(form.get("plan"));
  const country = String(form.get("country") || "").trim().toUpperCase();
  const buyerTxn = String(form.get("buyer_txn") || "").trim().slice(0, 128);
  const plan = cfg.plans[planIndex];
  if (!plan) throw new PublicError("Invalid plan", 400);
  if (!nodeCountries(cfg.nodes).some((c) => c.code === country)) throw new PublicError("Invalid country", 400);
  try {
    await checkRateLimit(db, "buy:" + clientIP(request), cfg.orderLimit, cfg.orderWindowMs);
  } catch (error) {
    if (error instanceof PublicError && error.status === 429) throw error;
  }
  if (cfg.turnstileSecretKey) await verifyTurnstile(cfg, String(form.get("cf-turnstile-response") || ""));
  let id;
  try {
    id = await createOrderRow(db, plan, country, buyerTxn);
  } catch (error) {
    throw storageError(error);
  }
  notifyNewOrder(cfg, ctx, id, plan, country);
  return redirect303("/order/" + id);
}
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
  const head = `<section><p>订单号：${e(order.id)}<br>套餐：${e(order.plan_label)} · ${order.traffic_gb}G / ${order.days}天<br>国家：${e(countryLabel(order.country))}<br>金额：¥${order.amount_cny}${order.buyer_txn ? "<br>交易单号：" + e(order.buyer_txn) : ""}<br>下单时间：${e(new Date(order.created_ms).toISOString())}</p>`;
  if (order.status === "pending")
    // 待确认时每 20 秒自动刷新，买家不用手动刷新
    return simplePage("订单待确认", head + `<p><strong>等待商家确认收款。</strong></p><p><small>本页每 20 秒自动刷新；请保留此页面，商家确认后即可看到直接节点。</small></p></section>`, "'none'", "", "", '<meta http-equiv="refresh" content="20">');
  if (order.status === "expired")
    return simplePage("订单已过期", head + `<p><strong>订单因长时间未确认已过期。</strong></p><p><small>如已付款，请联系商家并提供订单号。</small></p></section>`);
  if (order.status === "rejected")
    return simplePage("订单未通过", head + `<p><strong>订单未通过审核。</strong></p><p><small>如有疑问请联系商家。</small></p></section>`);
  let account = null;
  try {
    account = order.uuid ? await resolveAccount(db, cfg, order.uuid) : null;
  } catch (error) {
    throw storageError(error);
  }
  if (!account) return simplePage("订单已开通", head + `<p>账号未找到，请联系商家。</p></section>`);
  const usage = accountUsage(account);
  const rcfg = effectiveConfig(cfg, account);
  const nodes = withDisplayNames(directNodes(rcfg, rcfg.nodes), usage);
  const health = await getNodeHealth(db, cfg, rcfg.nodes);
  const nodeLinks = nodes.map((n) => `<label>${e(n.name)} · 节点</label><input readonly value="${e(vlessURI(rcfg, url.hostname, n))}">${healthLine(health.get(nodeHealthKey(n)), { showMs: false })}`).join("");
  return simplePage("订单已开通", head + `<p><strong>已开通：</strong>剩余 ${(usage.remaining / GIB).toFixed(2)}G / 共 ${(usage.total / GIB).toFixed(2)}G · 到期 ${e(new Date(account.expires).toISOString().slice(0, 10))}</p>
  ${nodeLinks || "<p>该国家暂无可用节点，请联系商家。</p>"}</section>`);
}

// ---------- 管理后台 ----------
// 会话令牌：HMAC-SHA256(密码, uuid:过期时间)，自带过期，改 ADMIN 密码即全部失效
async function adminSessionToken(cfg, exp) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(cfg.adminPassword), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return exp + "." + toHex(await crypto.subtle.sign("HMAC", key, encoder.encode(cfg.uuid + ":" + exp)));
}
async function adminAuthed(request, cfg) {
  if (!cfg.adminPassword) return true;
  const m = /(?:^|;\s*)admin_session=(\d+)\.([0-9a-f]+)/.exec(request.headers.get("Cookie") || "");
  if (!m || Number(m[1]) < Date.now()) return false;
  return timingSafeEqual(m[1] + "." + m[2], await adminSessionToken(cfg, m[1]));
}
async function requireAdmin(request, cfg, form) {
  if (!cfg.adminPassword) return;
  if (await adminAuthed(request, cfg)) return;
  const pw = String(form?.get?.("password") || "");
  if (pw && timingSafeEqual(pw, cfg.adminPassword)) return;
  throw new PublicError("Admin password required", 403);
}
function renderAdminLogin() {
  return simplePage("管理员登录", `<section><form method="post" action="login">
  <label>管理员密码<input type="password" name="password" autocomplete="current-password"></label>
  <button type="submit">登录</button></form></section>`);
}
async function adminLogin(request, cfg, db) {
  let form;
  try {
    form = await request.formData();
  } catch {
    throw new PublicError("Invalid form data", 400);
  }
  // 登录限速：每 IP 15 分钟 10 次，防暴力破解
  try {
    await checkRateLimit(db, "admin-login:" + clientIP(request), 10, 15 * 60000);
  } catch (error) {
    if (error instanceof PublicError && error.status === 429) throw error;
  }
  const pw = String(form.get("password") || "");
  if (!pw || !timingSafeEqual(pw, cfg.adminPassword)) {
    await auditLog(db, "admin_login_fail", "", "wrong admin password", clientIP(request));
    throw new PublicError("Admin password incorrect", 403);
  }
  const exp = Date.now() + 864e5;
  const res = redirect303("/" + cfg.uuid + "/admin/users");
  res.headers.set("Set-Cookie", `admin_session=${await adminSessionToken(cfg, exp)}; HttpOnly; Secure; Path=/${cfg.uuid}/admin; SameSite=Strict; Max-Age=86400`);
  return res;
}
async function handleAdmin(request, env, cfg, url, parts) {
  const sub = parts[3] || "";
  const db = database(env);
  if (cfg.adminPassword) {
    if (sub === "login" && parts.length === 4) {
      if (request.method === "GET") return renderAdminLogin();
      if (request.method === "POST") return adminLogin(request, cfg, db);
      return response("Method not allowed", 405, undefined, { Allow: "GET, POST" });
    }
    if (request.method === "GET" && !await adminAuthed(request, cfg))
      return redirect303("/" + cfg.uuid + "/admin/login");
  }
  if (sub === "users" && parts.length === 4) {
    if (request.method === "GET") {
      const page = pageParam(url);
      const now = Date.now();
      let rows, stats, marks;
      try {
        // 一条 JOIN 取用户 + IP 绑定，一条分组查询取各用户窗口内最早的用量标记，不再 N+1
        ({ results: rows } = await db.prepare(`SELECT u.uuid, u.total_bytes, u.used_bytes, u.expires_ms, u.country, u.status, u.created_ms,
          m.first_country, m.last_country FROM users u LEFT JOIN user_meta m ON m.uuid = u.uuid
          ORDER BY u.created_ms DESC LIMIT ? OFFSET ?`).bind(PAGE_SIZE + 1, (page - 1) * PAGE_SIZE).all());
        stats = await db.prepare(`SELECT COUNT(*) AS n, COALESCE(SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END), 0) AS active,
          COALESCE(SUM(MAX(0, total_bytes - used_bytes)), 0) AS remaining FROM users`).bind().first();
        ({ results: marks } = await db.prepare(`SELECT m.uuid, m.used_bytes FROM usage_marks m
          JOIN (SELECT uuid, MIN(ts) AS t FROM usage_marks WHERE ts >= ? GROUP BY uuid) x ON m.uuid = x.uuid AND m.ts = x.t`).bind(now - cfg.spikeWindowMs).all());
      } catch (error) {
        throw storageError(error);
      }
      const markMap = new Map((marks || []).map((r) => [String(r.uuid), r.used_bytes]));
      const list = rows || [];
      const hasNext = list.length > PAGE_SIZE;
      return renderAdminUsers(list.slice(0, PAGE_SIZE), stats, markMap, page, hasNext, cfg);
    }
    if (request.method === "POST") return adminUserAction(request, db, cfg, url);
    return response("Method not allowed", 405, undefined, { Allow: "GET, POST" });
  }
  if (sub === "orders" && parts.length === 4) {
    if (request.method === "GET") {
      const page = pageParam(url);
      let rows, stats;
      try {
        ({ results: rows } = await db.prepare(`SELECT id, plan_label, traffic_gb, days, price_cny, amount_cny, country, status, buyer_txn, created_ms, activated_ms, uuid
          FROM orders ORDER BY created_ms DESC LIMIT ? OFFSET ?`).bind(PAGE_SIZE + 1, (page - 1) * PAGE_SIZE).all());
        stats = await db.prepare(`SELECT COUNT(*) AS n, COALESCE(SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END), 0) AS pending,
          COALESCE(SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END), 0) AS active FROM orders`).bind().first();
      } catch (error) {
        throw storageError(error);
      }
      const list = rows || [];
      return renderAdminOrders(list.slice(0, PAGE_SIZE), stats, page, list.length > PAGE_SIZE, url.pathname, cfg);
    }
    if (request.method === "POST") return adminOrderAction(request, db, cfg, url);
    return response("Method not allowed", 405, undefined, { Allow: "GET, POST" });
  }
  if (sub === "nodes" && parts.length === 4) {
    if (request.method === "GET") return renderAdminNodes(db, cfg);
    return response("Method not allowed", 405, undefined, { Allow: "GET" });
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
    return response("Method not allowed", 405, undefined, { Allow: "GET" });
  }
  return response("Not found", 404);
}
function renderAdminUsers(rows, stats, markMap, page, hasNext, cfg) {
  const e = escapeHTML;
  const now = Date.now();
  const body = rows.length ? `<section class="admin-section"><h2>客户列表</h2><div class="table-wrap" role="region" tabindex="0" aria-label="数据表格，可横向滚动"><table><tr><th>UUID</th><th>国家</th><th>额度</th><th>已用</th><th>剩余</th><th>到期</th><th>状态</th><th>提醒</th><th>操作</th></tr>${rows.map((r) => {
    const total = Number(r.total_bytes), used = Number(r.used_bytes ?? 0);
    const prefix = String(r.uuid).slice(0, 12);
    const warn = [];
    if (spikeFor(r, markMap.get(String(r.uuid)), cfg.spikeThreshold, cfg.spikeWindowMs, now)) warn.push("用量激增");
    if (r.first_country && r.last_country && r.first_country !== r.last_country)
      warn.push(`IP/地区变化（${e(r.first_country)}→${e(r.last_country)}）`);
    const f = (act, label) => `<form method="post" action="users" style="display:inline"><input type="hidden" name="prefix" value="${e(prefix)}"><input type="hidden" name="action" value="${act}"><button type="submit">${label}</button></form>`;
    const action = r.status === "active" ? f("rotate", "轮换UUID") + " " + f("disable", "停用") : f("enable", "启用");
    return `<tr><td>${e(String(r.uuid).slice(0, 8))}…</td><td>${e(countryLabel(r.country))}</td><td>${(total / GIB).toFixed(2)}G</td><td>${(used / GIB).toFixed(2)}G</td><td>${(Math.max(0, total - used) / GIB).toFixed(2)}G</td><td>${e(new Date(Number(r.expires_ms)).toISOString().slice(0, 10))}</td><td>${e(r.status)}</td><td>${warn.join("；")}</td><td>${action}</td></tr>`;
  }).join("")}</table></div>${pager(page, hasNext)}</section>` : `<section class="admin-section"><p>暂无用户。</p></section>`;
  return adminPage("用户管理", "users", adminMetrics([
    ["用户总数", Number(stats?.n ?? 0)],
    ["正常用户", Number(stats?.active ?? 0)],
    ["剩余总流量", (Number(stats?.remaining ?? 0) / GIB).toFixed(2) + " GB"]
  ]) + body, cfg);
}
function renderAdminOrders(rows, stats, page, hasNext, path, cfg) {
  const e = escapeHTML;
  const body = rows.length ? `<section class="admin-section"><h2>订单列表</h2><div class="table-wrap" role="region" tabindex="0" aria-label="数据表格，可横向滚动"><table><tr><th>订单号</th><th>套餐</th><th>国家</th><th>金额</th><th>交易单号</th><th>状态</th><th>下单时间</th><th>操作</th></tr>${rows.map((r) => {
    const f = (act, label) => `<form method="post" action="${e(path)}" style="display:inline"><input type="hidden" name="id" value="${e(r.id)}"><input type="hidden" name="action" value="${act}"><button type="submit">${label}</button></form>`;
    const action = r.status === "pending" ? f("approve", "通过") + " " + f("reject", "拒绝")
      : r.status === "expired" ? f("approve", "补开通") + " " + f("reject", "拒绝")
      : `<a href="/order/${e(r.id)}">查看</a>`;
    return `<tr><td>${e(r.id)}</td><td>${e(r.plan_label)} · ${r.traffic_gb}G/${r.days}天</td><td>${e(countryLabel(r.country))}</td><td>¥${r.amount_cny}</td><td>${e(r.buyer_txn || "")}</td><td>${e(r.status)}</td><td>${e(new Date(Number(r.created_ms)).toISOString().slice(0, 10))}</td><td>${action}</td></tr>`;
  }).join("")}</table></div>${pager(page, hasNext)}</section>` : `<section class="admin-section"><p>暂无订单。</p></section>`;
  return adminPage("订单管理", "orders", adminMetrics([
    ["订单总数", Number(stats?.n ?? 0)],
    ["待处理", Number(stats?.pending ?? 0)],
    ["已开通", Number(stats?.active ?? 0)]
  ]) + body, cfg);
}
async function renderAdminNodes(db, cfg) {
  const e = escapeHTML;
  const health = await getNodeHealth(db, cfg, cfg.nodes);
  const rows = cfg.nodes.map((n) => ({ node: n, row: health.get(nodeHealthKey(n)) }));
  const fresh = rows.filter((r) => r.row && Date.now() - Number(r.row.checked_ms) <= HEALTH_STALE_MS);
  const body = `<section class="admin-section"><h2>节点健康</h2><div class="table-wrap" role="region" tabindex="0" aria-label="数据表格，可横向滚动"><table><tr><th>节点</th><th>国家</th><th>健康状态</th></tr>${rows.map(({ node, row }) => `<tr><td>${e(node.name)}</td><td>${e(countryLabel(node.country))}</td><td>${healthLine(row, { counts: true })}</td></tr>`).join("")}</table></div></section>`;
  return adminPage("节点健康", "nodes", adminMetrics([
    ["节点总数", rows.length],
    ["24 小时内正常", fresh.filter((r) => r.row.status === "ok").length],
    ["24 小时内异常", fresh.filter((r) => r.row.status === "fail").length]
  ]) + body, cfg);
}
function renderAdminAudit(rows, cfg) {
  const e = escapeHTML;
  const body = rows.length ? `<section class="admin-section"><h2>最近 100 条记录</h2><div class="table-wrap" role="region" tabindex="0" aria-label="数据表格，可横向滚动"><table><tr><th>时间</th><th>事件</th><th>UUID</th><th>详情</th><th>IP</th></tr>${rows.map((r) => `<tr><td>${e(new Date(Number(r.ts)).toISOString().slice(0, 19).replace("T", " "))}</td><td>${e(r.kind)}</td><td>${r.uuid ? e(String(r.uuid).slice(0, 8)) + "…" : ""}</td><td>${e(r.detail || "")}</td><td>${e(r.ip || "")}</td></tr>`).join("")}</table></div></section>` : `<section class="admin-section"><p>暂无审计记录。</p></section>`;
  return adminPage("审计日志", "audit", adminMetrics([["记录数", rows.length], ["显示范围", "最近 100 条"]]) + body, cfg);
}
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
      await auditLog(db, "rotate", uuid, "rotated to " + next.slice(0, 8) + "… (admin)", ip);
      const e = escapeHTML;
      return simplePage("UUID 已轮换", `<section><p>用户 ${e(uuid.slice(0, 8))}… 的 UUID 已轮换，旧 UUID 立即失效。</p>
      <label>新 UUID</label><input readonly value="${e(next)}">
      <label>新节点页</label><input readonly value="${e(url.origin + "/" + next)}"></section>
      <p><small>请立即复制并发给买家：离开此页后无法再次查看新 UUID。刷新此页只会提示用户不存在（旧 UUID 已失效），不会再次轮换。</small></p><p><a href="users">返回用户管理</a></p>`);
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

// ---------- 定时清理（需要 wrangler.toml 配置 [triggers] crons） ----------
async function runCleanup(env) {
  const db = env.D1;
  if (!db || typeof db.prepare !== "function") return;
  const now = Date.now();
  let expireDays = 3;
  try {
    expireDays = getConfig(env).orderExpireDays;
  } catch {
  }
  try {
    await db.batch([
      db.prepare("DELETE FROM rate_limits WHERE window_start < ?").bind(now - 8 * 864e5),
      db.prepare("DELETE FROM audit_log WHERE ts < ?").bind(now - 90 * 864e5),
      db.prepare("DELETE FROM connections WHERE last_seen < ?").bind(now - CONN_TTL_MS),
      db.prepare("DELETE FROM usage_marks WHERE ts < ?").bind(now - 2 * 864e5)
    ]);
  } catch (error) {
    console.error(JSON.stringify({ event: "cleanup_failed", message: redact(error?.message || error) }));
  }
  // 单独 try：如果 orders.status 有 CHECK 约束不允许 'expired'，这里失败也不影响上面的清理
  try {
    await db.prepare("UPDATE orders SET status = 'expired' WHERE status = 'pending' AND created_ms < ?").bind(now - expireDays * 864e5).run();
  } catch (error) {
    console.error(JSON.stringify({ event: "order_expire_failed", message: redact(error?.message || error) }));
  }
}

const worker = {
  // 所有路径在此兜底：错误变成清晰的 4xx/5xx，而不是 Cloudflare 1101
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
  },
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(runCleanup(env));
  }
};

// ---------- VLESS ----------
function parseVless(data, uuid) {
  if (data.length < 18) return null;
  if (data[0] !== 0) throw new PublicError("Unsupported VLESS version");
  const hex = toHex(data.subarray(1, 17));
  const supplied = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  if (!equalUUID(supplied, uuid)) throw new PublicError("Invalid user", 403);
  let p = 18 + data[17];
  if (data.length < p + 4) return null;
  const command = data[p++];
  if (command !== 1 && command !== 2) throw new PublicError("Unsupported command");
  const port = data[p++] << 8 | data[p++];
  if (!port) throw new PublicError("Invalid destination port");
  if (command === 2 && port !== 53) throw new PublicError("Only DNS UDP is supported");
  if (command === 1 && BLOCKED_PORTS.has(port)) throw new PublicError("Port blocked", 403);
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
    // 客户端给的非法目标是 400，不是服务端故障
    host = validHost(decoder.decode(data.subarray(p, p + n)), 400);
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
function toBytes(data) {
  const view = data instanceof ArrayBuffer ? new Uint8Array(data) : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  return view.slice();
}
function closeReason(reason) {
  let text = String(reason || "Connection closed");
  while (text && encoder.encode(text).length > 123) text = text.slice(0, -1);
  return text || "Connection closed";
}
function concat(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}
function decodeEarlyData(value) {
  if (!value) return new Uint8Array();
  if (value.length > 8192 || !/^[A-Za-z0-9_-]+={0,2}$/.test(value)) throw new PublicError("Invalid early data");
  try {
    return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  } catch {
    throw new PublicError("Invalid early data");
  }
}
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
  function stop(code = 1000, reason = "Connection closed") {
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
        keep(ledger.flush().catch(() => {}));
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
      if (socket && typeof socket.close === "function") void Promise.resolve(socket.close()).catch(() => {});
    } catch {
    }
    try {
      ws.close(code, closeReason(reason));
    } catch {
    }
  }
  function touch() {
    try {
      clearTimeout(idleTimer);
    } catch {
    }
    try {
      idleTimer = setTimeout(() => {
        try {
          stop(1000, "Idle timeout");
        } catch {
        }
      }, cfg.idleMs);
    } catch {
    }
  }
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
  function fail(error) {
    try {
      if (!(error instanceof PublicError)) logError(error, request, "tunnel_failed");
      stop(error instanceof PublicError ? 1008 : 1011, error instanceof PublicError ? error.message : "Upstream or accounting failure");
    } catch {
    }
  }
  function keep(promise) {
    try {
      ctx.waitUntil(promise);
    } catch (error) {
      logError(error, request);
    }
  }
  async function authorize(n) {
    if (stopped) throw new PublicError("Connection closed");
    if (!ledger) throw new PublicError("Connection not ready");
    await ledger.authorize(n);
    if (stopped || Date.now() >= effCfg.expires) throw new PublicError("Subscription expired or connection closed");
    touch();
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
      if (!sentHeader) {
        framed = concat(new Uint8Array([0, 0]), framed);
        sentHeader = true;
      }
      ws.send(framed);
    }
  }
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
      if (candidate?.closed && typeof candidate.closed.then === "function") void Promise.resolve(candidate.closed).catch(() => {});
    } catch {
    }
    let timer;
    try {
      await Promise.race([candidate.opened, new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error("Connect timeout")), 10000);
      })]);
      if (stopped) throw new Error("Connection closed");
      return candidate;
    } catch (error) {
      void candidate.close().catch(() => {});
      throw error;
    } finally {
      clearTimeout(timer);
    }
  }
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
      const cancel = () => {
        try {
          controller.abort();
        } catch {
        }
      };
      abort.signal.addEventListener("abort", cancel, { once: true });
      const timer = setTimeout(cancel, 10000);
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
        ledger = new UsageLedger(db, effCfg, account.used, { onFlushError: (error) => fail(error) });
        scheduleExpiry();
        if (account.source === "user") {
          // 只有并发限制需要同步等待；统计类写入放到后台，不阻塞首包
          if (cfg.maxConnections > 0) {
            connId = await registerConnection(db, account.uuid, cfg.maxConnections);
            if (connId) lastSeenUpdate = Date.now();
          }
          keep(recordUsageMark(db, account.uuid, account.used));
          keep(recordIpBinding(db, account.uuid, clientIP(request), clientCountry(request)));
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
  function enqueue(data) {
    if (stopped) return;
    const isBlob = typeof Blob !== "undefined" && data instanceof Blob;
    if (!isBlob && !(data instanceof ArrayBuffer) && !ArrayBuffer.isView(data)) return stop(1003, "Binary frames required");
    const size = "byteLength" in data ? data.byteLength : data.size;
    if (!Number.isSafeInteger(size) || size < 0) return stop(1003, "Binary frames required");
    if (pending + size > MAX_QUEUE) return stop(1009, "Receive queue limit exceeded");
    pending += size;
    const immediate = isBlob ? null : toBytes(data);
    chain = chain.then(async () => {
      if (immediate) return consume(immediate);
      if (typeof Blob !== "undefined" && data instanceof Blob) return consume(new Uint8Array(await data.arrayBuffer()));
      throw new TypeError("Binary frame could not be decoded");
    }).catch(fail).finally(() => {
      pending -= size;
    });
    keep(chain);
  }
  function listen(type, fn) {
    ws.addEventListener(type, (event) => {
      try {
        fn(event);
      } catch (error) {
        fail(error);
      }
    });
  }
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
function vlessURI(cfg, host, node) {
  const params = new URLSearchParams({ encryption: "none", security: node.tls ? "tls" : "none", type: "ws", host, path: "/?ed=2560" });
  if (node.tls) {
    params.set("sni", host);
    params.set("fp", "chrome");
  }
  const address = node.host.includes(":") ? "[" + node.host + "]" : node.host;
  return `vless://${cfg.uuid}@${address}:${node.port}?${params}#${encodeURIComponent(node.name)}`;
}

// ---------- 状态页 ----------
function renderPage(cfg, usage, origin, displayNodes, statusOverride = null, account = null, health = null) {
  const nonce = crypto.randomUUID().replaceAll("-", "");
  const e = escapeHTML;
  const status = statusOverride || (usage.expired ? "已到期" : usage.exhausted ? "流量已用尽" : "可用");
  const statusClass = statusOverride || usage.expired || usage.exhausted ? "status-pill status-pill--warning" : "status-pill";
  const host = new URL(origin).hostname;
  const nodeFields = (displayNodes || directNodes(cfg, cfg.nodes)).map((n) => ({
    name: n.name,
    uri: vlessURI(cfg, host, n),
    health: healthLine(health?.get(nodeHealthKey(n)))
  }));
  const copyField = (id, label, value) => '<div class="copy-item"><label for="' + e(id) + '">' + e(label) + '</label><div class="copy-row"><input id="' + e(id) + '" readonly spellcheck="false" value="' + e(value) + '"><button type="button" data-copy="' + e(id) + '" aria-label="复制' + e(label) + '">复制</button></div></div>';
  const nodesHtml = nodeFields.length ? nodeFields.map(
    (f, i) => '<article class="node-card"><h3>' + e(f.name) + "</h3>" + copyField("nuri-" + i, f.name + " · 节点", f.uri) + f.health + "</article>"
  ).join("") : '<p class="helper">该国家暂无可用节点，请联系商家。</p>';
  const html = [
    '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>直接节点</title>',
    '<style nonce="' + nonce + '">',
    "*{box-sizing:border-box}",
    ":root{color-scheme:light}",
    ".sr-only{position:absolute;width:1px;height:1px;margin:-1px;padding:0;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap;border:0}",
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
    "#notice{min-height:26px;margin:12px 0 0;color:#166534;font-weight:600}",
    ".rotate-form button{min-height:44px;padding:10px 16px;border:0;border-radius:9px;background:#145ad3;color:#fff;font:inherit;font-weight:650;cursor:pointer}",
    ":focus-visible{outline:3px solid #60a5fa;outline-offset:3px}",
    "@media(max-width:760px){main{width:calc(100% - 24px);margin:16px auto}.stats-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.copy-grid,.node-grid{grid-template-columns:1fr}.panel-header{align-items:flex-start;flex-direction:column}.section-heading{flex-direction:column}.section-lead{max-width:none}}",
    "@media(max-width:420px){main{width:calc(100% - 20px)}section{padding:16px}.announcement{padding:12px}.copy-row{flex-direction:column}.copy-row button{width:100%}}",
    "@media(prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;transition-duration:.01ms!important}}",
    '</style></head><body><main class="panel-shell">',
    '<aside class="announcement" aria-label="服务公告"><strong>公告</strong><p>',
    e(cfg.announcement || "暂无公告"),
    '</p></aside><header class="panel-header"><div><p class="eyebrow">CF WORKER · 服务面板</p><h1>',
    e(cfg.country),
    '</h1></div><span class="' + statusClass + '">' + e(status) + "</span></header>",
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
    account?.source === "user" ? '<section aria-labelledby="rotate-heading"><div class="section-heading"><div><p class="eyebrow">账号安全</p><h2 id="rotate-heading">轮换 UUID</h2></div><p class="section-lead">怀疑 UUID 泄露时可立即作废旧链接；新的链接仅显示一次。</p></div><p class="helper">下次轮换需间隔 ' + cfg.rotateIntervalDays + ' 天。</p><form class="rotate-form" method="post" action="' + e(origin + "/" + cfg.uuid + "/rotate") + '"><button type="submit">轮换我的 UUID</button></form></section>' : "",
    '</main><script nonce="' + nonce + '">',
    "document.addEventListener('click',async event=>{const button=event.target instanceof Element?event.target.closest('button[data-copy]'):null;if(!button)return;const input=document.getElementById(button.dataset.copy);const notice=document.getElementById('notice');if(!input||!notice)return;try{await navigator.clipboard.writeText(input.value);notice.textContent=button.getAttribute('aria-label')+'成功';}catch{input.focus();input.select();notice.textContent='复制未自动完成，内容已选中，请按 Ctrl+C 复制';}});",
    "</script></body></html>"
  ].join("");
  return response(html, 200, "text/html; charset=utf-8", { "Content-Security-Policy": "default-src 'none'; style-src 'nonce-" + nonce + "'; script-src 'nonce-" + nonce + "'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'" });
}

// ---------- 国家名称 ----------
const COUNTRY_MAP = Object.freeze({
  AD: "安道尔", AE: "阿联酋", AF: "阿富汗", AG: "安提瓜和巴布达", AI: "安圭拉", AL: "阿尔巴尼亚", AM: "亚美尼亚", AO: "安哥拉",
  AQ: "南极洲", AR: "阿根廷", AS: "美属萨摩亚", AT: "奥地利", AU: "澳大利亚", AW: "阿鲁巴", AX: "奥兰群岛", AZ: "阿塞拜疆",
  BA: "波斯尼亚和黑塞哥维那", BB: "巴巴多斯", BD: "孟加拉国", BE: "比利时", BF: "布基纳法索", BG: "保加利亚", BH: "巴林",
  BI: "布隆迪", BJ: "贝宁", BL: "圣巴泰勒米", BM: "百慕大", BN: "文莱", BO: "玻利维亚", BQ: "荷属加勒比区", BR: "巴西",
  BS: "巴哈马", BT: "不丹", BV: "布韦岛", BW: "博茨瓦纳", BY: "白俄罗斯", BZ: "伯利兹", CA: "加拿大", CC: "科科斯（基林）群岛",
  CD: "刚果（金）", CF: "中非共和国", CG: "刚果（布）", CH: "瑞士", CI: "科特迪瓦", CK: "库克群岛", CL: "智利", CM: "喀麦隆",
  CN: "中国", CO: "哥伦比亚", CR: "哥斯达黎加", CU: "古巴", CV: "佛得角", CW: "库拉索", CX: "圣诞岛", CY: "塞浦路斯",
  CZ: "捷克", DE: "德国", DJ: "吉布提", DK: "丹麦", DM: "多米尼克", DO: "多米尼加共和国", DZ: "阿尔及利亚", EC: "厄瓜多尔",
  EE: "爱沙尼亚", EG: "埃及", EH: "西撒哈拉", ER: "厄立特里亚", ES: "西班牙", ET: "埃塞俄比亚", FI: "芬兰", FJ: "斐济",
  FK: "福克兰群岛", FM: "密克罗尼西亚", FO: "法罗群岛", FR: "法国", GA: "加蓬", GB: "英国", GD: "格林纳达", GE: "格鲁吉亚",
  GF: "法属圭亚那", GG: "根西岛", GH: "加纳", GI: "直布罗陀", GL: "格陵兰", GM: "冈比亚", GN: "几内亚", GP: "瓜德罗普",
  GQ: "赤道几内亚", GR: "希腊", GS: "南乔治亚和南桑威奇群岛", GT: "危地马拉", GU: "关岛", GW: "几内亚比绍", GY: "圭亚那",
  HK: "香港", HM: "赫德岛和麦克唐纳群岛", HN: "洪都拉斯", HR: "克罗地亚", HT: "海地", HU: "匈牙利", ID: "印度尼西亚",
  IE: "爱尔兰", IL: "以色列", IM: "马恩岛", IN: "印度", IO: "英属印度洋领地", IQ: "伊拉克", IR: "伊朗", IS: "冰岛",
  IT: "意大利", JE: "泽西岛", JM: "牙买加", JO: "约旦", JP: "日本", KE: "肯尼亚", KG: "吉尔吉斯斯坦", KH: "柬埔寨",
  KI: "基里巴斯", KM: "科摩罗", KN: "圣基茨和尼维斯", KP: "朝鲜", KR: "韩国", KW: "科威特", KY: "开曼群岛", KZ: "哈萨克斯坦",
  LA: "老挝", LB: "黎巴嫩", LC: "圣卢西亚", LI: "列支敦士登", LK: "斯里兰卡", LR: "利比里亚", LS: "莱索托", LT: "立陶宛",
  LU: "卢森堡", LV: "拉脱维亚", LY: "利比亚", MA: "摩洛哥", MC: "摩纳哥", MD: "摩尔多瓦", ME: "黑山", MF: "法属圣马丁",
  MG: "马达加斯加", MH: "马绍尔群岛", MK: "北马其顿", ML: "马里", MM: "缅甸", MN: "蒙古", MO: "澳门", MP: "北马里亚纳群岛",
  MQ: "马提尼克", MR: "毛里塔尼亚", MS: "蒙特塞拉特", MT: "马耳他", MU: "毛里求斯", MV: "马尔代夫", MW: "马拉维", MX: "墨西哥",
  MY: "马来西亚", MZ: "莫桑比克", NA: "纳米比亚", NC: "新喀里多尼亚", NE: "尼日尔", NF: "诺福克岛", NG: "尼日利亚",
  NI: "尼加拉瓜", NL: "荷兰", NO: "挪威", NP: "尼泊尔", NR: "瑙鲁", NU: "纽埃", NZ: "新西兰", OM: "阿曼", PA: "巴拿马",
  PE: "秘鲁", PF: "法属波利尼西亚", PG: "巴布亚新几内亚", PH: "菲律宾", PK: "巴基斯坦", PL: "波兰", PM: "圣皮埃尔和密克隆群岛",
  PN: "皮特凯恩群岛", PR: "波多黎各", PS: "巴勒斯坦", PT: "葡萄牙", PW: "帕劳", PY: "巴拉圭", QA: "卡塔尔", RE: "留尼汪",
  RO: "罗马尼亚", RS: "塞尔维亚", RU: "俄罗斯", RW: "卢旺达", SA: "沙特阿拉伯", SB: "所罗门群岛", SC: "塞舌尔", SD: "苏丹",
  SE: "瑞典", SG: "新加坡", SH: "圣赫勒拿", SI: "斯洛文尼亚", SJ: "斯瓦尔巴和扬马延", SK: "斯洛伐克", SL: "塞拉利昂",
  SM: "圣马力诺", SN: "塞内加尔", SO: "索马里", SR: "苏里南", SS: "南苏丹", ST: "圣多美和普林西比", SV: "萨尔瓦多",
  SX: "荷属圣马丁", SY: "叙利亚", SZ: "埃斯瓦蒂尼", TC: "特克斯和凯科斯群岛", TD: "乍得", TF: "法属南部领地", TG: "多哥",
  TH: "泰国", TJ: "塔吉克斯坦", TK: "托克劳", TL: "东帝汶", TM: "土库曼斯坦", TN: "突尼斯", TO: "汤加", TR: "土耳其",
  TT: "特立尼达和多巴哥", TV: "图瓦卢", TW: "台湾", TZ: "坦桑尼亚", UA: "乌克兰", UG: "乌干达", UM: "美国本土外小岛屿",
  US: "美国", UY: "乌拉圭", UZ: "乌兹别克斯坦", VA: "梵蒂冈", VC: "圣文森特和格林纳丁斯", VE: "委内瑞拉", VG: "英属维尔京群岛",
  VI: "美属维尔京群岛", VN: "越南", VU: "瓦努阿图", WF: "瓦利斯和富图纳", WS: "萨摩亚", YE: "也门", YT: "马约特",
  ZA: "南非", ZM: "赞比亚", ZW: "津巴布韦"
});
const COUNTRY_EXTENSIONS = Object.freeze({ EU: "欧盟", XK: "科索沃" });
const ALL_COUNTRIES = { ...COUNTRY_MAP, ...COUNTRY_EXTENSIONS };
const COUNTRY_ALIASES = {
  "阿拉伯联合酋长国": "AE",
  "中国香港特别行政区": "HK",
  "中国澳门特别行政区": "MO",
  "刚果共和国": "CG",
  "刚果布": "CG",
  "刚果民主共和国": "CD",
  "民主刚果": "CD",
  "刚果金": "CD",
  "朝鲜民主主义人民共和国": "KP",
  "大韩民国": "KR",
  "大不列颠及北爱尔兰联合王国": "GB",
  "印尼": "ID",
  "沙特": "SA",
  "捷克共和国": "CZ",
  "马其顿": "MK",
  "斯威士兰": "SZ",
  "梵蒂冈城": "VA",
  "巴勒斯坦领土": "PS",
  "波黑": "BA",
  "中非": "CF",
  "多米尼加": "DO"
};
const CN_TO_CODE = {};
for (const [code, cn] of Object.entries(ALL_COUNTRIES)) {
  if (!CN_TO_CODE[cn]) CN_TO_CODE[cn] = code;
}
Object.assign(CN_TO_CODE, COUNTRY_ALIASES);
const CN_NAMES = Object.keys(CN_TO_CODE).sort((a, b) => b.length - a.length);
function codeToFlag(code) {
  if (!/^[A-Za-z]{2}$/.test(code)) return "";
  const c = code.toUpperCase();
  return String.fromCodePoint(127462 + c.charCodeAt(0) - 65, 127462 + c.charCodeAt(1) - 65);
}
function flagToCode(flag) {
  const points = [...flag].map((ch) => ch.codePointAt(0));
  if (points.length !== 2 || points.some((n) => n < 127462 || n > 127487)) return "";
  return String.fromCharCode(...points.map((n) => 65 + n - 127462));
}
function resolveCountry(input) {
  if (!input) return { code: "US", cn: "美国", flag: "🇺🇸" };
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
  clientCountry,
  clientIP,
  countryLabel,
  createOrderRow,
  decodeEarlyData,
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
  parsePlanIndex,
  parsePlans,
  parseVless,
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
  timingSafeEqual,
  uuidFromHeader,
  validHost,
  vlessURI,
  withDisplayNames
};
export default worker;
