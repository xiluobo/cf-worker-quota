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
// v62：按国家自动分配反代IP，不再依赖主 proxyip。
// PROXYIPS（及分片 PROXYIPS_2..32）每行一条「IP:端口#国家代码」，如 1.2.3.4:443#JP，
// 解析成按国家分组的反代列表，每国保留配置顺序（自动筛选后每国3个，代码不硬限）。
function parseProxyList(input) {
  const raw = String(input || "").trim();
  const byCountry = {};
  if (!raw) return byCountry;
  const entries = raw.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean);
  for (const entry of entries) {
    const hash = entry.indexOf("#");
    const addr = (hash >= 0 ? entry.slice(0, hash) : "").trim();
    const countryPart = hash >= 0 ? entry.slice(hash + 1).trim() : "";
    if (!addr || !countryPart) throw new PublicError("Invalid PROXYIPS entry: " + entry + " (use IP:port#CC)", 503);
    const info = resolveCountry(countryPart);
    if (!/^[A-Z]{2}$/.test(info.code || "")) throw new PublicError("Invalid PROXYIPS country: " + entry, 503);
    const endpoint = parseEndpoint(addr);
    if (!byCountry[info.code]) byCountry[info.code] = [];
    byCountry[info.code].push({ hostname: endpoint.hostname, port: endpoint.port, country: info.code });
  }
  return byCountry;
}
__name(parseProxyList, "parseProxyList");
// 同一国家多个客户不要全挤第一个反代IP：按客户 UUID 哈希决定起始顺序，
// 轮转分散到该国全部反代上；同一客户每次连接顺序稳定，不通再按轮转顺序切换下一个。
function rotateProxiesForUuid(list, uuid) {
  const arr = [...(list || [])];
  if (arr.length < 2) return arr;
  const s = String(uuid || "").trim().toLowerCase();
  let hash = 2166136261;
  for (let i = 0; i < s.length; i++) {
    hash ^= s.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  const start = (hash >>> 0) % arr.length;
  return [...arr.slice(start), ...arr.slice(0, start)];
}
__name(rotateProxiesForUuid, "rotateProxiesForUuid");
// 客户选哪个国家就自动给哪个国家的反代IP；该国没有 PROXYIPS 时才回退旧主/备 proxyip。
function proxiesForCountry(cfg, code, uuid) {
  const byCountry = cfg?.proxyipsByCountry || {};
  const wanted = String(code || "").trim().toUpperCase();
  if (wanted === "WORLD" || wanted === "GLOBAL") {
    const all = Object.values(byCountry).flat();
    if (all.length) return rotateProxiesForUuid(all, uuid);
  } else if (wanted && Array.isArray(byCountry[wanted]) && byCountry[wanted].length) {
    return rotateProxiesForUuid(byCountry[wanted], uuid);
  }
  return [...(cfg?.legacyProxies || cfg?.proxies || [])];
}
__name(proxiesForCountry, "proxiesForCountry");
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
  if (!(nodes || []).length) return [];
  const preferred = ["US", "HK", "JP", "SG", "GB", "DE", "FR", "NL", "CA", "AU", "KR", "TW", "CH", "SE", "IN", "BR", "AE", "TR", "RU", "ES", "IT"];
  const nodeCodes=new Set((nodes||[]).map(n=>String(n.country||"").toUpperCase())); const entries = Object.entries(ALL_COUNTRIES).filter(([code]) => /^[A-Z]{2}$/.test(code)&&nodeCodes.has(code));
  const byCode = new Map(entries);
  const list = [];
  const seen = new Set();
  for (const code of preferred) {
    if (!byCode.has(code) || seen.has(code)) continue;
    seen.add(code);
    const info = resolveCountry(code);
    list.push({ code, label: (info.cn + info.flag).slice(0, 100) });
  }
  const rest = entries.filter(([code]) => !seen.has(code)).sort((a, b) => a[1].localeCompare(b[1], "zh-Hans-CN") || a[0].localeCompare(b[0]));
  for (const [code] of rest) {
    const info = resolveCountry(code);
    list.push({ code, label: (info.cn + info.flag).slice(0, 100) });
  }
  return list;
}
__name(nodeCountries, "nodeCountries");
// v57：购买页恢复常用国家选项（preferred 顺序，约21个，不用200+下拉），
// 按节点+健康状态判定可售：无节点或健康全不通 => 已售罄禁用；
// 有节点但健康未检查/已过期 => 仍可售（探针未跑通时不能锁死唯一能卖的国家），后台提醒管理员。
var PREFERRED_COUNTRIES = ["US", "HK", "JP", "SG", "GB", "DE", "FR", "NL", "CA", "AU", "KR", "TW", "CH", "SE", "IN", "BR", "AE", "TR", "RU", "ES", "IT"];
function countryAvailability(nodes, health, proxyipsByCountry) {
  const byCountry = new Map();
  for (const n of nodes || []) {
    const code = String(n.country || "").toUpperCase();
    if (!/^[A-Z]{2}$/.test(code)) continue;
    if (!byCountry.has(code)) byCountry.set(code, []);
    byCountry.get(code).push(n);
  }
  // v62：配了 PROXYIPS 时，有该国反代才算有货；没配时保持原判定不变。
  const proxyMap = proxyipsByCountry && typeof proxyipsByCountry === "object" ? proxyipsByCountry : {};
  const proxyConfigured = Object.values(proxyMap).some((v) => Array.isArray(v) && v.length);
  const codes = [...PREFERRED_COUNTRIES];
  for (const code of byCountry.keys()) if (!codes.includes(code)) codes.push(code);
  for (const code of Object.keys(proxyMap)) if (/^[A-Z]{2}$/.test(code) && !codes.includes(code)) codes.push(code);
  const now = Date.now();
  const staleMs = typeof HEALTH_STALE_MS === "number" ? HEALTH_STALE_MS : 864e5;
  return codes.map((code) => {
    const info = resolveCountry(code);
    const label = (info.cn + info.flag).slice(0, 100) || code;
    const list = byCountry.get(code) || [];
    const proxyCount = Array.isArray(proxyMap[code]) ? proxyMap[code].length : 0;
    const base = { code, label, nodeCount: list.length, proxyCount, proxyConfigured };
    if (!list.length) return { ...base, soldOut: true, reason: "no-node", healthState: "none" };
    if (proxyConfigured && !proxyCount) return { ...base, soldOut: true, reason: "no-proxy", healthState: "none" };
    // health: Map<nodeHealthKey, {home:row, github:row}>；拿不到健康数据(null/空)按未检查降级，不误杀
    let freshOk = false, freshFail = 0, nodesWithFresh = 0;
    for (const n of list) {
      const entry = health && typeof health.get === "function" ? health.get(nodeHealthKey(n)) : null;
      const rows = entry ? (entry.status ? [entry] : Object.values(entry)) : [];
      let nodeFresh = false;
      for (const row of rows) {
        const checked = Number(row?.checked_ms);
        if (!row || !Number.isFinite(checked) || checked <= 0 || now - checked > staleMs || checked > now + 3e5) continue;
        nodeFresh = true;
        if (row.status === "ok") freshOk = true;
        else if (row.status === "fail") freshFail++;
      }
      if (nodeFresh) nodesWithFresh++;
    }
    if (freshOk) return { ...base, soldOut: false, reason: "", healthState: "ok" };
    if (freshFail > 0 && nodesWithFresh === list.length)
      return { ...base, soldOut: true, reason: "health-fail", healthState: "fail" };
    return { ...base, soldOut: false, reason: "", healthState: "unchecked" };
  });
}
__name(countryAvailability, "countryAvailability");
// v60：国家改格子按钮排版（radio 语义，字段名仍为 country、必填、不默认选中）；
// 选中样式用 radio:checked + label，不依赖 :has()；售罄格子灰色禁用并显示已售罄。
function countryTilesHtml(countries, selectedCountry, idPrefix) {
  const e = escapeHTML;
  const prefix = /^[a-z][a-z0-9-]*$/i.test(String(idPrefix || "")) ? String(idPrefix) : "country";
  const tiles = (countries || []).map((c) => {
    const info = resolveCountry(c.code);
    const id = prefix + "-" + c.code;
    const checked = !c.soldOut && c.code === selectedCountry;
    return `<span class="country-tile-wrap"><input class="country-radio" type="radio" id="${id}" name="country" value="${c.code}"${c.soldOut ? " disabled" : " required"}${checked ? " checked" : ""} aria-label="${e(info.cn)}${c.soldOut ? "，已售罄" : ""}"><label class="country-tile${c.soldOut ? " country-tile--soldout" : ""}" for="${id}"${c.soldOut ? ' aria-disabled="true"' : ""}><span class="country-flag" aria-hidden="true">${e(info.flag)}</span><span class="country-name">${e(info.cn)}</span><span class="country-code">${c.code}</span>${c.soldOut ? '<span class="country-soldout-tag">已售罄</span>' : ""}</label></span>`;
  }).join("");
  return `<div class="country-grid" role="radiogroup" aria-label="节点国家">${tiles}</div>`;
}
__name(countryTilesHtml, "countryTilesHtml");
function countrySoldOutHintHtml(countries, requestedCode) {
  const e = escapeHTML;
  const soldOut = (countries || []).filter((c) => c.soldOut);
  if (!soldOut.length) return "";
  const requested = requestedCode ? soldOut.find((c) => c.code === requestedCode) : null;
  return (requested ? `<p class="country-soldout-hint" role="alert">你选择的${e(requested.label)}已售罄，请选择其他国家。</p>` : "")
    + `<p class="country-soldout-hint" role="status">灰色国家已售罄，请选择其他国家。</p>`;
}
__name(countrySoldOutHintHtml, "countrySoldOutHintHtml");
function countryLabel(code) {
  const info = resolveCountry(code);
  return (info.cn + info.flag).slice(0, 100) || String(code || "");
}
__name(countryLabel, "countryLabel");
function normalizeCountryLabel(value) {
  const raw = String(value || "").trim();
  if (!raw) return "";
  const info = resolveCountry(raw);
  if (info.code) return (info.cn + info.flag).slice(0, 100);
  return raw.replace(/\s*[A-Za-z]{2}$/, "").trim() || raw;
}
__name(normalizeCountryLabel, "normalizeCountryLabel");
function formatBeijing(ms) {
  const t = Number(ms);
  if (!Number.isFinite(t)) return "";
  const d = new Date(t + 8 * 36e5);
  const pad = (n) => String(n).padStart(2, "0");
  return d.getUTCFullYear() + "-" + pad(d.getUTCMonth() + 1) + "-" + pad(d.getUTCDate()) + " " + pad(d.getUTCHours()) + ":" + pad(d.getUTCMinutes());
}
__name(formatBeijing, "formatBeijing");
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
  const proxyChunks = [env.PROXYIPS];
  for (let i = 2; i <= 32; i++) proxyChunks.push(env["PROXYIPS_" + i]);
  const proxyipsByCountry = parseProxyList(proxyChunks.filter((v) => String(v || "").trim()).join("\n"));
  const legacyProxies = [parseEndpoint(env.proxyip), parseEndpoint(env.proxyip_backup)].filter(Boolean);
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
    // v62：默认（站长）反代自动用默认国家那组；没有该国 PROXYIPS 才回退旧主/备。
    proxies: proxiesForCountry({ proxyipsByCountry, legacyProxies }, info.code, uuid),
    legacyProxies,
    proxyipsByCountry,
    cdnip: validHost(env.cdnip || "www.visa.com.sg"),
    // Security settings. Every one degrades gracefully when unset: the
    // defaults keep current behaviour (admin by UUID only, no Turnstile,
    // generous limits), so setting a var only tightens things.
    // One VLESS TCP flow is one WebSocket, and a browser or app opens
    // dozens at once, so the default must be far above a device count.
    maxConnections: intEnv(env.MAX_CONNECTIONS, 64, 1, 512),
    adminPassword: String(env.ADMIN || "").trim(),
    notifyUrl: String(env.NOTIFY_URL||""), nodeHealthSecret: String(env.NODE_HEALTH_SECRET || "").trim(),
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
  if (account.source === "owner") return { ...cfg, country: normalizeCountryLabel(cfg.country), proxies: proxiesForCountry(cfg, cfg.countryCode, account.uuid || cfg.uuid), table: "traffic" };
  const rawCode = String(account.country || "").trim().toUpperCase();
  const isWorld = rawCode === "WORLD" || rawCode === "GLOBAL" || rawCode.includes("\u4E16\u754C") || rawCode.includes("\u5168\u7403");
  const code = isWorld ? "WORLD" : rawCode;
  const matched = isWorld || !code ? cfg.nodes : cfg.nodes.filter((n) => String(n.country || "").toUpperCase() === code);
  const baseNodes = matched;
  const country = code ? countryLabel(code) : normalizeCountryLabel(cfg.country);
  const nodes = baseNodes.map((n, i) => ({ ...n, name: country + "-" + (i + 1) }));
  return {
    ...cfg,
    uuid: account.uuid,
    total: account.total,
    expires: account.expires,
    country,
    countryCode: code || cfg.countryCode,
    // v62：客户选哪个国家就自动给哪个国家的反代IP（按 UUID 哈希轮转分散），
    // 该国没有 PROXYIPS 时 proxiesForCountry 才回退旧主/备 proxyip。
    proxies: proxiesForCountry(cfg, code || cfg.countryCode, account.uuid),
    nodes,
    table: "users"
  };
}
__name(effectiveConfig, "effectiveConfig");
async function getNodeIndex(db, uuid, total) {
  try {
    await db.prepare("CREATE TABLE IF NOT EXISTS node_rotation (uuid TEXT PRIMARY KEY, idx INTEGER NOT NULL DEFAULT 0, updated_ms INTEGER NOT NULL DEFAULT 0)").bind().first();
    const row = await db.prepare("SELECT idx FROM node_rotation WHERE uuid = ?").bind(uuid).first();
    let idx = Number(row?.idx ?? 0);
    if (!Number.isInteger(idx) || idx < 0) idx = 0;
    if (total > 0 && idx >= total) idx = total - 1;
    return idx;
  } catch { return 0; }
}
__name(getNodeIndex, "getNodeIndex");
async function singleNodeView(db, cfg, account) {
  const rcfg = effectiveConfig(cfg, account);
  if (account.source !== "user") return { rcfg, nodes: withDisplayNames(directNodes(rcfg, rcfg.nodes), accountUsage(account), rcfg.country) };
  const pool = directNodes(rcfg, rcfg.nodes);
  const idx = pool.length ? await getNodeIndex(db, account.uuid, pool.length) : 0;
  const node = pool[idx] ? [{ ...pool[idx], name: normalizeCountryLabel(rcfg.country) + "-" + (idx + 1) }] : [];
  return { rcfg: { ...rcfg, nodeIndex: idx, nodeTotal: pool.length, nodeRemaining: Math.max(0, pool.length - 1 - idx) }, nodes: node, pool };
}
__name(singleNodeView, "singleNodeView");
async function handleRotateNode(request, db, cfg, account, url) {
  if (account.source !== "user") throw new PublicError("Owner cannot rotate node here", 403);
  const usage = accountUsage(account);
  if (account.status !== "active" || usage.expired || usage.exhausted) throw new PublicError("账号当前不可用，无法轮换节点", 403);
  try { await checkRateLimit(db, "rotate-node:" + account.uuid, 10, 36e5); }
  catch (e) { if (e instanceof PublicError && e.status === 429) throw e; }
  const rcfg = effectiveConfig(cfg, account);
  const pool = directNodes(rcfg, rcfg.nodes);
  const idx = await getNodeIndex(db, account.uuid, pool.length);
  if (idx >= pool.length - 1) throw new PublicError("备用节点已用完，请联系商家", 400);
  await db.prepare(`INSERT INTO node_rotation (uuid, idx, updated_ms) VALUES (?, ?, ?)
    ON CONFLICT(uuid) DO UPDATE SET idx = excluded.idx, updated_ms = excluded.updated_ms`).bind(account.uuid, idx + 1, Date.now()).first();
  let next;
  try {
    next = await rotateUserUuid(db, account.uuid);
  } catch (error) {
    throw storageError(error);
  }
  await auditLog(db, "rotate_node", account.uuid, "node " + (idx + 1) + " -> " + (idx + 2) + " of " + pool.length + "; uuid rotated to " + next.slice(0, 8) + "\u2026", clientIP(request));
  const res = redirect303("/" + next + "#nodes");
  try {
    const { results } = await db.prepare("SELECT id FROM orders WHERE uuid = ? ORDER BY created_ms DESC").bind(next).all();
    const linked = (results || []).map((r) => String(r.id || "").toUpperCase()).filter((id) => /^ORD-[0-9A-F]{32}$/.test(id));
    const ids = [...linked, ...parseMyOrders(request)].filter((id, i, a) => a.indexOf(id) === i).slice(0, 20);
    if (ids.length) res.headers.set("Set-Cookie", myOrdersCookie(ids));
  } catch {}
  return res;
}
__name(handleRotateNode, "handleRotateNode");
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
async function createOrderRow(db, plan, country, buyerTxn, renewUuid=null) {
  let id = null;
  for (let i = 0; i < 5; i++) {
    id = randomOrderId();
    try {
      await db.prepare(`INSERT INTO orders (id, plan_label, traffic_gb, days, price_cny, amount_cny,
        country, status, buyer_txn, created_ms, activated_ms, uuid)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, NULL, ?)`).bind(id, plan.label, plan.traffic_gb, plan.days, plan.price_cny, plan.price_cny, country, buyerTxn, Date.now(), renewUuid).first();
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
    uuid = order.uuid || crypto.randomUUID();
    activated = Date.now();
    const claimed = await db.prepare(`UPDATE orders SET status = 'active', uuid = ?, activated_ms = ?
      WHERE id = ? AND status = 'pending' RETURNING id`).bind(uuid, activated, order.id).first();
    if (!claimed) return { order: await getOrder(db, order.id), provisioned: false };
  }
  if (order.status !== "pending") {
    const existing = uuid ? await db.prepare("SELECT uuid FROM users WHERE uuid = ?").bind(uuid).first() : null;
    if (!existing) throw new PublicError("Order account no longer exists", 410);
    return { order: { ...order, status: "active", uuid, activated_ms: activated }, provisioned: false };
  }
  const prev = await db.prepare("SELECT expires_ms,total_bytes FROM users WHERE uuid=?").bind(uuid).first();
  const expires = Math.max(activated, Number(prev?.expires_ms||0)) + order.days * 864e5;
  await db.prepare(`INSERT INTO users (uuid, total_bytes, used_bytes, expires_ms, country, status, created_ms, note) VALUES (?, ?, 0, ?, ?, 'active', ?, ?) ON CONFLICT(uuid) DO UPDATE SET total_bytes=total_bytes+excluded.total_bytes, expires_ms=excluded.expires_ms, country=excluded.country, status='active'`).bind(uuid, Math.round(order.traffic_gb * GIB), expires, order.country, activated, "order:" + order.id).first();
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
  try {
    await db.prepare("CREATE TABLE IF NOT EXISTS node_rotation (uuid TEXT PRIMARY KEY, idx INTEGER NOT NULL DEFAULT 0, updated_ms INTEGER NOT NULL DEFAULT 0)").bind().first();
    await db.prepare("UPDATE node_rotation SET uuid = ?, updated_ms = ? WHERE uuid = ?").bind(next, now, id).first();
  } catch {}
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
async function deleteUserAccount(db, uuidRaw, ownerUuid = "") {
  const uuid = String(uuidRaw || "").trim().toLowerCase();
  if (!UUID_RE.test(uuid)) throw new PublicError("Invalid UUID", 400);
  const owner = String(ownerUuid || "").trim().toLowerCase();
  if (owner && equalUUID(uuid, owner)) throw new PublicError("Owner account cannot be deleted", 403);
  // node_rotation is created lazily elsewhere; make sure the batch below
  // cannot fail (and leave the user half-deleted) on a database without it.
  await db.prepare("CREATE TABLE IF NOT EXISTS node_rotation (uuid TEXT PRIMARY KEY, idx INTEGER NOT NULL DEFAULT 0, updated_ms INTEGER NOT NULL DEFAULT 0)").bind().first();
  const statements = [
    db.prepare("DELETE FROM orders WHERE uuid = ?").bind(uuid),
    db.prepare("DELETE FROM traffic WHERE uuid = ?").bind(uuid),
    db.prepare("DELETE FROM user_meta WHERE uuid = ?").bind(uuid),
    db.prepare("DELETE FROM node_rotation WHERE uuid = ?").bind(uuid),
    db.prepare("DELETE FROM connections WHERE uuid = ?").bind(uuid),
    db.prepare("DELETE FROM usage_marks WHERE uuid = ?").bind(uuid),
    db.prepare("DELETE FROM users WHERE uuid = ?").bind(uuid)
  ];
  // D1 batch is atomic: either every linked row (including orders, so the
  // account cannot be re-provisioned from a stale order) and the user row
  // are gone, or nothing is. Once users is gone, resolveAccount() returns
  // null and the UUID is rejected for new VLESS connections.
  if (typeof db.batch === "function") await db.batch(statements);
  else for (const statement of statements) await statement.first();
  const remaining = await db.prepare("SELECT uuid FROM users WHERE uuid = ?").bind(uuid).first();
  if (remaining) throw new PublicError("User deletion did not take effect", 503);
  return uuid;
}
__name(deleteUserAccount, "deleteUserAccount");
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
const _healthCache={t:0,v:null,k:""};
async function getNodeHealth(db, cfg, nodes) { const _k=(nodes||[]).map(nodeHealthKey).join("|"); if(_healthCache.v&&_healthCache.k===_k&&Date.now()-_healthCache.t<60000) return _healthCache.v;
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
  _healthCache.t=Date.now();_healthCache.v=found;_healthCache.k=_k; return found;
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

// v63：IP 列表改存 D1，更新不部署。定时任务调 POST /ip-pool/update 全量替换
// ip_pool（kind=proxy 反代IP / node 优选入口IP），Worker 读取优先用 D1，
// D1 为空或读失败回退 env NODES/PROXYIPS/proxyip，不弄断现有客户。
// 读结果约60秒内存缓存，避免每请求查库；更新成功后本 isolate 立即失效缓存。
var IP_POOL_UPDATE_MAX_BYTES = 1048576;
var IP_POOL_MAX_PER_KIND = 5000;
const _ipPoolCache = { t: 0, v: null };
async function ensureIpPool(db) {
  await db.prepare("CREATE TABLE IF NOT EXISTS ip_pool (kind TEXT NOT NULL, country TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL, sort INTEGER NOT NULL DEFAULT 0, updated_ms INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(kind, country, host, port))").bind().first();
}
__name(ensureIpPool, "ensureIpPool");
async function loadIpPool(db, force = false) {
  if (!force && _ipPoolCache.v && Date.now() - _ipPoolCache.t < 60000) return _ipPoolCache.v;
  await ensureIpPool(db);
  const { results } = await db.prepare("SELECT kind, country, host, port, sort FROM ip_pool ORDER BY kind ASC, sort ASC, country ASC, host ASC, port ASC").bind().all();
  const pool = { proxy: [], node: [] };
  for (const row of results || []) {
    const kind = String(row.kind || "");
    if (kind !== "proxy" && kind !== "node") continue;
    const country = String(row.country || "").trim().toUpperCase();
    const port = Number(row.port);
    if (!/^[A-Z]{2}$/.test(country) || !Number.isInteger(port) || port < 1 || port > 65535) continue;
    let host;
    try { host = validHost(row.host); } catch { continue; }
    pool[kind].push({ country, host, port });
  }
  _ipPoolCache.t = Date.now();
  _ipPoolCache.v = pool;
  return pool;
}
__name(loadIpPool, "loadIpPool");
function ipPoolNodes(rows) {
  const perCountry = /* @__PURE__ */ new Map();
  return (rows || []).map((r) => {
    const info = resolveCountry(r.country);
    const label = (info.cn + info.flag).slice(0, 100);
    const n = (perCountry.get(r.country) || 0) + 1;
    perCountry.set(r.country, n);
    return { host: r.host, port: r.port, tls: TLS_PORTS.has(r.port), name: label + "-" + n, country: r.country };
  });
}
__name(ipPoolNodes, "ipPoolNodes");
function ipPoolProxiesByCountry(rows) {
  const byCountry = {};
  for (const r of rows || []) {
    if (!byCountry[r.country]) byCountry[r.country] = [];
    byCountry[r.country].push({ hostname: r.host, port: r.port, country: r.country });
  }
  return byCountry;
}
__name(ipPoolProxiesByCountry, "ipPoolProxiesByCountry");
// 把 D1 ip_pool 套到 cfg 上：某 kind 有数据就用 D1 的，没有就保留 env 的。
// 读失败直接返回原 cfg（env 兜底），绝不因 ip_pool 挡住购买/隧道/后台。
async function withIpPool(db, cfg) {
  try {
    const pool = await loadIpPool(db);
    if (!pool.proxy.length && !pool.node.length) return cfg;
    const next = { ...cfg };
    if (pool.node.length) next.nodes = ipPoolNodes(pool.node);
    if (pool.proxy.length) next.proxyipsByCountry = ipPoolProxiesByCountry(pool.proxy);
    next.proxies = proxiesForCountry(next, next.countryCode, next.uuid);
    return next;
  } catch {
    return cfg;
  }
}
__name(withIpPool, "withIpPool");
function validateIpPoolEntries(kind, list) {
  if (!Array.isArray(list)) throw new PublicError("Invalid ip-pool update: " + kind + " must be an array", 400);
  if (list.length > IP_POOL_MAX_PER_KIND) throw new PublicError("Invalid ip-pool update: " + kind + " too many entries", 400);
  const seen = /* @__PURE__ */ new Set();
  const entries = [];
  for (const [i, entry] of list.entries()) {
    const bad = (msg) => new PublicError("Invalid ip-pool update: " + kind + "[" + i + "] " + msg, 400);
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) throw bad("must be an object");
    if (Object.keys(entry).some((k) => k !== "country" && k !== "host" && k !== "port")) throw bad("unknown field");
    const info = resolveCountry(String(entry.country || "").trim());
    if (!/^[A-Z]{2}$/.test(info.code || "") || !ALL_COUNTRIES[info.code]) throw bad("invalid country");
    let host;
    try { host = validHost(entry.host).toLowerCase(); } catch { throw bad("invalid host"); }
    const port = entry.port === void 0 || entry.port === null ? 443 : Number(entry.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw bad("invalid port");
    const key = info.code + "|" + host + "|" + port;
    if (seen.has(key)) continue;
    seen.add(key);
    entries.push({ country: info.code, host, port });
  }
  return entries;
}
__name(validateIpPoolEntries, "validateIpPoolEntries");
async function handleIpPoolUpdate(request, db, cfg) {
  if (!cfg.nodeHealthSecret) throw new PublicError("IP pool update is not configured", 503);
  const auth = request.headers.get("Authorization") || "";
  const given = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!given || !timingSafeEqual(given, cfg.nodeHealthSecret))
    throw new PublicError("Invalid ip-pool update secret", 401);
  if (Number(request.headers.get("Content-Length") || 0) > IP_POOL_UPDATE_MAX_BYTES)
    throw new PublicError("IP pool update too large", 413);
  const text = await request.text();
  if (encoder.encode(text).length > IP_POOL_UPDATE_MAX_BYTES)
    throw new PublicError("IP pool update too large", 413);
  let body;
  try { body = JSON.parse(text); } catch { throw new PublicError("Invalid ip-pool update JSON", 400); }
  if (!body || typeof body !== "object" || Array.isArray(body)
    || Object.keys(body).some((k) => k !== "proxy" && k !== "node")
    || (body.proxy === void 0 && body.node === void 0))
    throw new PublicError("Invalid ip-pool update", 400);
  // 先校验全部条目，非法整批拒绝、不写一半。
  const updates = {};
  for (const kind of ["proxy", "node"]) {
    if (body[kind] !== void 0) updates[kind] = validateIpPoolEntries(kind, body[kind]);
  }
  const counts = {};
  for (const kind of Object.keys(updates)) counts[kind] = updates[kind].length;
  try {
    const current = await loadIpPool(db, true);
    const sameList = (a, b) => a.length === b.length && a.every((r, i) => r.country === b[i].country && r.host === b[i].host && r.port === b[i].port);
    if (Object.keys(updates).every((kind) => sameList(current[kind], updates[kind])))
      return response(JSON.stringify({ ok: true, unchanged: true, ...counts }), 200, "application/json; charset=utf-8");
    // 有变化才写库；1分钟内只接受一次全量更新，避免频繁写触发阈值。
    await checkRateLimit(db, "ip-pool-update", 1, 6e4);
    const now = Date.now();
    const statements = [];
    for (const kind of Object.keys(updates)) {
      statements.push(db.prepare("DELETE FROM ip_pool WHERE kind = ?").bind(kind));
      updates[kind].forEach((r, i) => {
        statements.push(db.prepare("INSERT INTO ip_pool (kind, country, host, port, sort, updated_ms) VALUES (?, ?, ?, ?, ?, ?)")
          .bind(kind, r.country, r.host, r.port, i, now));
      });
    }
    if (typeof db.batch === "function") await db.batch(statements);
    else for (const statement of statements) await statement.first();
  } catch (error) {
    throw storageError(error);
  }
  _ipPoolCache.t = 0;
  _ipPoolCache.v = null;
  return response(JSON.stringify({ ok: true, unchanged: false, ...counts }), 200, "application/json; charset=utf-8");
}
__name(handleIpPoolUpdate, "handleIpPoolUpdate");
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
  const base = String(node.name || "").split(" | ")[0].trim();
  const m = /^(.*?)-(\d+)$/.exec(base);
  if (m) return normalizeCountryLabel(m[1]) + "-" + m[2];
  return normalizeCountryLabel(base) || base;
}
__name(displayName, "displayName");
function withDisplayNames(nodes, usage, country = "") {
  const label = country ? normalizeCountryLabel(country) : "";
  return nodes.map((n, i) => {
    const renamed = label ? { ...n, name: label + "-" + (i + 1) } : n;
    return { ...renamed, name: displayName(renamed, usage) };
  });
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
  const list = cfg.tlsOnly ? nodes.filter((n) => n.tls) : nodes;
  const label = normalizeCountryLabel(cfg.country);
  if (!label) return list;
  return list.map((n, i) => ({ ...n, name: label + "-" + (i + 1) }));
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
    return response("<!doctype html><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\"><p>"+escapeHTML(known?error.message:"服务暂时不可用，请稍后重试")+"</p><p><a href=\"/buy\">返回购买页</a> <a href=\"javascript:history.back()\">返回上一页</a></p>", status>=400&&status<=599?status:503, "text/html; charset=utf-8");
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
  // v54 安全：裸 /admin* 一律 404，绝不跳转暴露隐藏 UUID 管理员入口；
  // 管理员只能经 /<站长UUID>/admin/* 进入（下方 kind==="admin" 且 UUID 匹配才放行）。
  if (url.pathname === "/admin" || url.pathname.startsWith("/admin/")) return response("Not found", 404);
  if ((request.method === "GET" || request.method === "HEAD") && url.pathname === "/" && !ws) {
    return new Response(null, { status: 302, headers: { Location: "/buy", "Cache-Control": "no-store" } });
  }
  let cfg = readConfig(env);
  const parts = url.pathname.split("/");
  if (parts[1] === "ip-pool" && parts[2] === "update" && parts.length === 3) {
    if (ws) return response("Not found", 404);
    if (request.method !== "POST") return response("Method not allowed", 405, void 0, { Allow: "POST" });
    return handleIpPoolUpdate(request, database(env), cfg);
  }
  // v63：优先用 D1 ip_pool 的节点/反代列表（60秒缓存），为空/读失败回退 env。
  try { cfg = await withIpPool(database(env), cfg); } catch { /* env 兜底 */ }
  // 路由整合：客户面板 /dashboard*；管理员仅隐藏 UUID 路径 /<uuid>/admin/*，裸 /admin 已在上方 404
  if (!ws && (request.method === "GET" || request.method === "HEAD")) {
    // 客户一页：订单 + 流量 + 节点都在 /<uuid> 流量页，顶部按钮锚点跳段；
    // /dashboard* 只做入口，按 Cookie 订单直达该页对应锚点段。
    if (url.pathname === "/dashboard") return renderCustomerEntry(request, database(env), "overview");
    if (url.pathname === "/dashboard/buy") return renderCustomerEntry(request, database(env), "buy");
    if (url.pathname === "/dashboard/orders") return renderCustomerEntry(request, database(env), "orders");
    if (url.pathname === "/dashboard/subscription") return renderCustomerEntry(request, database(env), "nodes");
  }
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
  if (request.method !== "GET" && request.method !== "HEAD" && !(request.method === "POST" && (kind === "rotate" || kind === "rotate-node") && parts.length === 3))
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
  if (kind === "rotate-node" && parts.length === 3) {
    if (request.method !== "POST") return response("Method not allowed", 405, void 0, { Allow: "POST" });
    return handleRotateNode(request, db, cfg, account, url);
  }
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
  const view = await singleNodeView(db, cfg, account);
  const rcfg = view.rcfg;
  const displayNodes = view.nodes;
  const health = await getNodeHealth(db, cfg, cfg.nodes);
  const orders = await loadAccountOrders(request, db, account);
  return renderPage(rcfg, usage, url.origin, displayNodes, account.status !== "active" ? "\u5DF2\u505C\u7528" : null, account, health, orders, countryAvailability(cfg.nodes, health, cfg.proxyipsByCountry));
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
function simplePage(title, body, imgSrc = "'none'", cspExtra = "", pageClass = "", headExtra = "") {
  const isAdmin = pageClass === "admin";
  const topbar = isAdmin
    ? '<header class="topbar"><a class="brand" href="https://xiluobo.dpdns.org/buy"><span class="brand-mark" aria-hidden="true">◆</span><span>全球优选节点</span></a><nav class="topnav" aria-label="管理导航"><span class="topnav-label">管理后台</span></nav></header>'
    : '<header class="topbar"><a class="brand" href="/dashboard"><span class="brand-mark" aria-hidden="true">◆</span><span>全球优选节点</span></a><nav class="topnav" aria-label="用户导航"><a href="/dashboard">概览</a><a href="https://xiluobo.dpdns.org/buy">购买流量</a><a href="/dashboard/subscription">我的节点</a><a href="/dashboard/orders">我的订单</a></nav></header>';
  const html = `<!doctype html><html lang="zh-CN"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">${headExtra}
<title>${escapeHTML(title)} · 全球优选节点</title>
<style>
:root{
  --bg:#f8fafc; --bg-elevated:#ffffff; --bg-subtle:#f1f5f9; --bg-hover:#e2e8f0;
  --text:#0f172a; --text-secondary:#475569; --text-muted:#64748b;
  --border:#e2e8f0; --border-strong:#cbd5e1;
  --primary:#4f46e5; --primary-hover:#4338ca; --primary-soft:#eef2ff; --primary-fg:#ffffff;
  --success:#10b981; --success-soft:#ecfdf5; --success-fg:#065f46;
  --warning:#f59e0b; --warning-soft:#fffbeb; --warning-fg:#92400e;
  --danger:#ef4444; --danger-soft:#fef2f2; --danger-fg:#991b1b;
  --shadow-sm:0 1px 2px 0 rgb(15 23 42 / .05);
  --shadow-md:0 4px 6px -1px rgb(15 23 42 / .08),0 2px 4px -2px rgb(15 23 42 / .05);
  --shadow-lg:0 10px 15px -3px rgb(15 23 42 / .08),0 4px 6px -4px rgb(15 23 42 / .05);
  --radius-sm:6px; --radius-md:10px; --radius-lg:14px; --radius-xl:20px; --radius-full:9999px;
}
@media (prefers-color-scheme:dark){
  :root{
    --bg:#0b1220; --bg-elevated:#111a2e; --bg-subtle:#1a2440; --bg-hover:#24305a;
    --text:#f1f5f9; --text-secondary:#cbd5e1; --text-muted:#94a3b8;
    --border:#1e293b; --border-strong:#334155;
    --primary:#818cf8; --primary-hover:#a5b4fc; --primary-soft:#1e1b4b; --primary-fg:#0f172a;
    --success:#34d399; --success-soft:#064e3b; --success-fg:#d1fae5;
    --warning:#fbbf24; --warning-soft:#78350f; --warning-fg:#fef3c7;
    --danger:#f87171; --danger-soft:#7f1d1d; --danger-fg:#fee2e2;
    --shadow-sm:0 1px 2px 0 rgb(0 0 0 / .3);
    --shadow-md:0 4px 6px -1px rgb(0 0 0 / .4);
    --shadow-lg:0 10px 15px -3px rgb(0 0 0 / .5);
  }
}
*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;scroll-behavior:smooth}
section[id]{scroll-margin-top:128px}
body{margin:0;min-height:100vh;font:15px/1.6 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,"Noto Sans SC","PingFang SC","Microsoft YaHei",sans-serif;color:var(--text);background:var(--bg);-webkit-font-smoothing:antialiased}
body::before{content:"";position:fixed;inset:0;z-index:-1;pointer-events:none;background:radial-gradient(ellipse 80% 50% at 50% -20%,rgb(79 70 229 / .12),transparent),radial-gradient(ellipse 60% 40% at 100% 0%,rgb(139 92 246 / .08),transparent)}
main{width:calc(100% - 32px);max-width:1120px;margin:0 auto;padding:28px 0 64px}
.admin main{max-width:1280px}
main>h1{margin:0 0 24px;font-size:clamp(1.5rem,4vw,1.875rem);font-weight:700;line-height:1.2;letter-spacing:-.02em}
.topbar{position:sticky;top:0;z-index:50;display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;padding:12px 0;margin:0 auto 8px;width:calc(100% - 32px);max-width:1120px;background:color-mix(in srgb,var(--bg) 85%,transparent);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);border-bottom:1px solid var(--border)}
.admin .topbar{max-width:1280px}
.brand{display:inline-flex;align-items:center;gap:8px;font-weight:700;font-size:1.0625rem;text-decoration:none;color:var(--text);letter-spacing:-.01em}
.brand-mark{display:inline-grid;place-items:center;width:28px;height:28px;border-radius:8px;background:linear-gradient(135deg,var(--primary),#8b5cf6);color:#fff;font-size:12px;box-shadow:0 4px 12px rgb(79 70 229 / .35)}
.topnav{display:flex;align-items:center;gap:4px;flex-wrap:wrap}
.topnav a{display:inline-flex;align-items:center;min-height:36px;padding:6px 12px;border-radius:var(--radius-md);text-decoration:none;font-weight:500;font-size:.875rem;color:var(--text-secondary);transition:background .15s,color .15s}
.topnav a:hover{background:var(--bg-subtle);color:var(--text)}
.topnav-label{padding:6px 12px;font-size:.8125rem;color:var(--text-muted);font-weight:500}
section{background:var(--bg-elevated);border:1px solid var(--border);border-radius:var(--radius-lg);padding:clamp(18px,3vw,28px);margin:18px 0;box-shadow:var(--shadow-sm)}
h2{margin:0 0 14px;font-size:1.125rem;font-weight:650;line-height:1.3;letter-spacing:-.01em}
h3{margin:0 0 10px;font-size:1rem;font-weight:650}
small{color:var(--text-muted);font-size:.875em}
p{margin:0 0 12px} p:last-child{margin-bottom:0}
a{color:var(--primary);text-decoration:none} a:hover{text-decoration:underline}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
label{display:block;margin:14px 0 6px;font-weight:600;font-size:.875rem;color:var(--text)}
label:first-child{margin-top:0}
input:not([type=hidden]):not([type=radio]):not([type=checkbox]),select,textarea{display:block;width:100%;min-height:42px;padding:9px 12px;border:1px solid var(--border-strong);border-radius:var(--radius-md);background:var(--bg-elevated);color:var(--text);font:inherit;font-size:.9375rem;transition:border-color .15s,box-shadow .15s}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--primary);box-shadow:0 0 0 3px rgb(79 70 229 / .15)}
input[readonly]{background:var(--bg-subtle);color:var(--text-secondary);cursor:default}
input[type=radio],input[type=checkbox]{display:inline-block;width:auto;min-height:0;margin-right:8px;accent-color:var(--primary)}
button,.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;min-height:42px;padding:9px 18px;border:1px solid transparent;border-radius:var(--radius-md);background:linear-gradient(135deg,var(--primary),#7c3aed);color:#fff;font:inherit;font-weight:600;font-size:.9375rem;cursor:pointer;transition:filter .15s,transform .1s,box-shadow .15s;box-shadow:var(--shadow-sm);text-decoration:none}
button:hover,.btn:hover{filter:brightness(1.08);box-shadow:var(--shadow-md);text-decoration:none}
button:active,.btn:active{transform:translateY(1px)}
button:focus-visible,.btn:focus-visible,a:focus-visible,summary:focus-visible{outline:none;box-shadow:0 0 0 3px rgb(79 70 229 / .35)}
button[type=submit]{min-width:120px}
button.danger,.btn.danger{background:var(--danger);color:#fff}
button.danger:hover,.btn.danger:hover{background:#dc2626;filter:none}
button.secondary,.btn.secondary{background:var(--bg-elevated);color:var(--text);border-color:var(--border-strong)}
button.secondary:hover,.btn.secondary:hover{background:var(--bg-subtle);filter:none}
details{margin:8px 0} summary{cursor:pointer;color:var(--primary);font-weight:600}
table{width:100%;border-collapse:collapse;font-size:.875rem}
th,td{padding:11px 12px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top}
th{font-weight:600;font-size:.8125rem;color:var(--text-muted);text-transform:uppercase;letter-spacing:.03em;background:var(--bg-subtle);white-space:nowrap}
thead th:first-child{border-top-left-radius:var(--radius-sm)} thead th:last-child{border-top-right-radius:var(--radius-sm)}
tbody tr:hover{background:var(--bg-subtle)} tbody tr:last-child td{border-bottom:none}
.table-wrap{overflow-x:auto;border:1px solid var(--border);border-radius:var(--radius-md);-webkit-overflow-scrolling:touch}
.table-wrap table{min-width:720px}
.steps{display:flex;gap:8px;flex-wrap:wrap;margin:0 0 20px;padding:0;list-style:none}
.steps li{display:inline-flex;align-items:center;gap:6px;padding:8px 14px;border-radius:var(--radius-full);font-size:.8125rem;font-weight:600;background:var(--bg-subtle);color:var(--text-secondary)}
.steps li[aria-current=step]{background:linear-gradient(135deg,var(--primary),#7c3aed);color:#fff;box-shadow:0 4px 12px rgb(79 70 229 / .3)}
.trust-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,200px),1fr));gap:14px;margin:0 0 20px}
.trust-item{display:flex;gap:12px;align-items:flex-start;padding:16px;border:1px solid var(--border);border-radius:var(--radius-md);background:var(--bg-elevated)}
.trust-icon{flex:none;display:grid;place-items:center;width:40px;height:40px;border-radius:var(--radius-md);background:linear-gradient(135deg,var(--primary),#8b5cf6);color:#fff;font-size:18px;box-shadow:0 4px 12px rgb(79 70 229 / .25)}
.trust-item strong{display:block;font-size:.9375rem;font-weight:650;line-height:1.35}
.trust-item small{display:block;margin-top:2px;font-size:.8125rem;line-height:1.45}
.plan-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,240px),1fr));gap:14px;margin:12px 0 20px}
.plan-card{position:relative;display:flex;gap:12px;align-items:flex-start;margin:0;padding:18px;border:1.5px solid var(--border);border-radius:var(--radius-lg);background:var(--bg-elevated);cursor:pointer;font-weight:600;transition:border-color .15s,box-shadow .15s,transform .15s}
.plan-card:hover{border-color:var(--primary);box-shadow:var(--shadow-md);transform:translateY(-2px)}
.plan-card:has(input:checked){border-color:var(--primary);background:var(--primary-soft);box-shadow:0 0 0 3px rgb(79 70 229 / .15),var(--shadow-md)}
.plan-card--hot{border-color:#8b5cf6;background:linear-gradient(160deg,var(--primary-soft),var(--bg-elevated))}
.plan-badge{position:absolute;top:-10px;right:14px;padding:3px 10px;border-radius:var(--radius-full);background:linear-gradient(135deg,#f59e0b,#ef4444);color:#fff;font-size:.6875rem;font-weight:700;box-shadow:0 4px 12px rgb(239 68 68 / .35)}
.plan-tag{display:inline-block;margin-top:6px;padding:2px 10px;border-radius:var(--radius-full);background:var(--success-soft);color:var(--success-fg);font-size:.75rem;font-weight:600}
.plan-card input{margin-top:3px;flex:none}
.qr-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,240px),1fr));gap:16px;margin:18px 0}
.qr-card{min-width:0;padding:16px;border:1px solid var(--border);border-radius:var(--radius-md);background:var(--bg-subtle);text-align:center}
.qr-card h2,.qr-extra h2{margin:0 0 10px;font-size:1rem}
.qr-card img{display:block;width:100%;max-width:280px;max-height:380px;object-fit:contain;margin:0 auto;border-radius:var(--radius-sm);background:#fff}
.qr{border:2px dashed var(--border-strong);border-radius:var(--radius-lg);padding:24px;text-align:center;color:var(--text-muted)}
.qr-extra{margin-top:14px}
.qr img{display:block;max-width:240px;width:100%;height:auto;margin:12px auto 0;border-radius:var(--radius-sm)}
.node-qr{max-width:340px;margin:14px auto;padding:18px 18px 16px;border:2px solid transparent;border-radius:20px;background:linear-gradient(#fff,#fff) padding-box,linear-gradient(135deg,#2563eb,#7c3aed) border-box;box-shadow:0 16px 36px rgb(79 70 229 / .18);text-align:center;color:#172437}
.node-qr-head{display:flex;align-items:center;justify-content:center;gap:10px;text-align:left}
.node-qr-mark{flex:none;display:grid;place-items:center;width:40px;height:40px;border-radius:12px;background:linear-gradient(135deg,#2563eb,#7c3aed);font-size:20px;box-shadow:0 8px 18px rgb(37 99 235 / .35)}
.node-qr-head strong{display:block;font-size:1.05rem;line-height:1.3;background:linear-gradient(90deg,#2563eb,#7c3aed);-webkit-background-clip:text;background-clip:text;color:transparent}
.node-qr-head small{display:block;color:#64748b;font-size:.85rem}
.node-qr-img{width:fit-content;max-width:100%;margin:14px auto 10px;padding:10px;background:#fff;border:1px solid #e0e7ff;border-radius:16px;box-shadow:inset 0 0 0 1px #f1f5f9}
.node-qr-img svg{display:block;width:min(220px,72vw);height:auto}
.node-qr-hint{margin:0;font-weight:650;color:#334155;line-height:1.5}
.node-qr-hint small{font-weight:400;color:#64748b}
.kv-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,180px),1fr));gap:14px;margin:0}
.kv-grid dt{font-size:.75rem;color:var(--text-muted);text-transform:uppercase;letter-spacing:.04em;font-weight:600;margin-bottom:4px}
.kv-grid dd{margin:0;font-weight:600;overflow-wrap:anywhere}
.kv-grid dd.big{font-weight:700;font-size:1.25rem}
.kv-grid dd.sub{font-size:.8125rem;color:var(--text-muted);font-weight:400}
.admin-head{display:flex;flex-direction:column;align-items:flex-start;gap:4px;padding:14px 16px;background:var(--bg-elevated);border:1px solid var(--border);border-radius:var(--radius-lg);box-shadow:var(--shadow-sm)}
.admin-head .admin-brand{margin:0;font-size:1.125rem;font-weight:700;color:var(--text)}
.admin-head p{margin:2px 0 0;color:var(--text-muted);font-size:.8125rem}
.admin-layout{display:grid;grid-template-columns:220px minmax(0,1fr);gap:20px;align-items:start}
.admin-sidebar{position:sticky;top:76px;display:flex;flex-direction:column;gap:14px;min-width:0}
.admin-content{min-width:0}
.admin-nav{display:flex;flex-direction:column;gap:4px;margin:0;padding:10px;background:var(--bg-elevated);border:1px solid var(--border);border-radius:var(--radius-lg);box-shadow:var(--shadow-sm)}
.admin-nav a{display:flex;align-items:center;gap:8px;width:100%;min-height:40px;padding:8px 12px;border-radius:var(--radius-md);text-decoration:none;font-weight:500;font-size:.875rem;color:var(--text-secondary);transition:background .15s,color .15s}
.admin-nav a:hover{background:var(--bg-subtle);color:var(--text)}
.admin-nav a[aria-current=page]{background:linear-gradient(135deg,var(--primary),#7c3aed);color:#fff;font-weight:600;box-shadow:0 4px 12px rgb(79 70 229 / .25)}
.admin-section{background:var(--bg-elevated);padding:22px;border:1px solid var(--border);border-radius:var(--radius-lg);margin:16px 0;box-shadow:var(--shadow-sm)}
.admin-section h2{font-size:1rem;margin:0 0 14px}
.admin-section-meta{color:var(--text-muted);font-size:.8125rem;font-weight:500;margin:-6px 0 12px}
.metric-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:14px;margin:0}
.metric{position:relative;padding:18px;background:var(--bg-elevated);border:1px solid var(--border);border-radius:var(--radius-lg);box-shadow:var(--shadow-sm);overflow:hidden}
.metric::before{content:"";position:absolute;inset:0 auto 0 0;width:3px;background:linear-gradient(180deg,var(--primary),#8b5cf6)}
.metric-icon{display:inline-grid;place-items:center;width:36px;height:36px;margin-bottom:8px;border-radius:var(--radius-md);background:var(--primary-soft);font-size:18px}
.metric span{display:block;color:var(--text-muted);font-size:.8125rem;font-weight:500}
.metric strong{display:block;color:var(--text);font-size:1.5rem;font-weight:700;margin-top:2px;letter-spacing:-.02em}
.admin .table-wrap{overflow-x:auto}
.admin table{width:100%;min-width:1100px;table-layout:auto;font-size:.875rem;line-height:1.5}
.admin th,.admin td{padding:11px 12px;white-space:nowrap;vertical-align:top}
.admin th{position:sticky;top:0}
.admin td.wrap{white-space:normal;overflow-wrap:anywhere;min-width:220px}
.admin .actions{white-space:nowrap}
.admin form{white-space:nowrap}
.admin form button{min-height:34px;min-width:0;margin:2px 3px;padding:5px 10px;font-size:.8125rem}
.admin .detail-link{font-weight:650}
.admin .detail-actions{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin:16px 0}
.admin .detail-form{max-width:520px}
.admin .danger-zone{border-color:var(--danger)}
.admin .back-link{display:inline-block;margin:0 0 14px;font-weight:600}
.admin-users-table{min-width:1420px}
.admin-orders-table{min-width:1320px}
.admin-nodes-table{min-width:920px}
.admin-audit-table{min-width:1080px}
.admin .muted{color:var(--text-muted)}
.admin-warning{background:var(--warning-soft);border:1px solid var(--warning);color:var(--warning-fg);border-radius:var(--radius-md);padding:14px 16px;margin:16px 0;font-weight:500;font-size:.875rem}
.health-line{margin:2px 0 6px;color:var(--text-muted);font-size:.75rem;overflow-wrap:anywhere}
.empty-state{text-align:center;padding:48px 24px;color:var(--text-muted)}
.empty-state-icon{display:inline-grid;place-items:center;width:64px;height:64px;margin-bottom:14px;border-radius:var(--radius-full);background:var(--bg-subtle);font-size:28px}
@media (max-width:900px){.admin-layout{grid-template-columns:minmax(0,1fr)}.admin-sidebar{position:static}.admin-nav{flex-direction:row;flex-wrap:wrap}.admin-nav a{width:auto}}
@media (max-width:640px){main{width:calc(100% - 24px);padding:20px 0 48px}.topbar{width:calc(100% - 24px);padding:10px 0}.topnav{gap:2px}.topnav a{padding:6px 10px;font-size:.8125rem}.admin-head{padding:16px}.admin-section{padding:16px}.metric-grid{grid-template-columns:repeat(auto-fit,minmax(140px,1fr))}.metric strong{font-size:1.25rem}.empty-state{padding:32px 16px}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms!important;transition-duration:.01ms!important;scroll-behavior:auto!important}}

/* ===== v39 浅色排版美化（间距/对齐） ===== */
main{padding:24px 0 56px}
section{margin:16px 0;padding:24px}
main>h1{margin-bottom:18px}
.topbar{gap:12px 16px;padding:12px 0}
.kv-grid{gap:16px 20px}
.kv-grid>div{min-width:0;padding:14px 16px;border:1px solid var(--border);border-radius:var(--radius-md);background:var(--bg-subtle)}
.kv-grid dd{line-height:1.5}
.metric-grid{gap:14px;align-items:stretch}
.metric{display:flex;flex-direction:column;align-items:flex-start;min-height:132px;padding:18px}
.metric-icon{margin-bottom:10px}
.metric span{line-height:1.45}
.metric strong{margin-top:auto;padding-top:6px;line-height:1.15}
.metric--alert{border-color:#fca5a5;background:linear-gradient(160deg,#fff1f2,var(--bg-elevated));box-shadow:0 0 0 1px rgb(239 68 68/.18),0 12px 28px -14px rgb(239 68 68/.45)}
.metric--alert::before{background:#ef4444;width:4px}
.metric--alert strong{color:#dc2626}
.metric--alert .metric-icon{background:#fee2e2}
.metric-alert-badge{display:inline-block;margin-left:8px;padding:2px 9px;border-radius:999px;background:#fee2e2;border:1px solid #fca5a5;color:#b91c1c;font-size:.72rem;font-weight:700;line-height:1.5;vertical-align:middle;animation:metric-pulse 2.4s ease-in-out infinite}
@keyframes metric-pulse{0%,100%{box-shadow:0 0 0 3px rgb(239 68 68/.14)}50%{box-shadow:0 0 0 7px rgb(239 68 68/.03)}}
.admin-section{margin:16px 0;padding:22px}
.admin-section h2{margin-bottom:16px}
.admin th,.admin td{vertical-align:middle}
.trust-grid,.plan-grid{align-items:stretch}
.trust-item,.plan-card{height:100%}
.order-detail-link{display:inline-flex;align-items:center;min-height:38px;padding:7px 16px;border-radius:999px;background:#eff6ff;border:1px solid #bfdbfe;color:#2563eb;text-decoration:none;font-weight:700;font-size:.9rem;white-space:nowrap}
.order-detail-link:hover{background:#dbeafe;text-decoration:none}
@media (max-width:640px){section{padding:18px}.metric{min-height:118px;padding:16px}}
/* ===== v42 参考稿排版布局（只改布局间距，不换底色配色） ===== */
main{max-width:1120px;display:flex;flex-direction:column;gap:24px}
main>h1{margin:0}
main>section,main>.admin-section{margin:0}
section{padding:24px 26px;scroll-margin-top:16px}
.metric-grid{grid-template-columns:repeat(auto-fit,minmax(160px,1fr))}
@media (max-width:760px){main{gap:18px}section{padding:20px 18px}}
@media (max-width:560px){main{gap:16px}}
/* ===== v43 对称布局重构：只改布局，不改内容/配色/文案 ===== */
/* 顶栏与主内容同一居中轴 */
.topbar,main{width:calc(100% - 32px);max-width:1120px;margin-inline:auto}
.admin .topbar,.admin main{max-width:1280px}
/* 主内容纵向流与区块等宽 */
main{display:flex;flex-direction:column;gap:24px}
main>section,main>.admin-section{width:100%;margin:0;padding:24px 26px}
/* 步骤条居中 */
.steps{justify-content:center}
/* 服务保障 2x2 等宽 */
.trust-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}
/* 套餐桌面 4 列等宽（7 项为 4+3，列宽一致） */
.plan-grid{grid-template-columns:repeat(4,minmax(0,1fr));gap:16px}
/* 收款二维码等宽双栏整体居中 */
.qr-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;max-width:720px;margin-inline:auto}
/* 订单/账号信息 3 列 */
.kv-grid{grid-template-columns:repeat(3,minmax(0,1fr));gap:16px 20px}
/* 后台指标卡 4 列 */
.metric-grid{grid-template-columns:repeat(4,minmax(0,1fr));gap:14px}
/* 后台 240px 侧栏 + 自适应内容，整体居中 */
.admin-layout{grid-template-columns:240px minmax(0,1fr);gap:24px;align-items:start;max-width:1280px;margin-inline:auto;width:100%}
/* 响应式断点：列数整数退化 */
@media (max-width:1080px){
  .plan-grid{grid-template-columns:repeat(3,minmax(0,1fr))}
}
@media (max-width:900px){
  .admin-layout{grid-template-columns:minmax(0,1fr)}
  .metric-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
  .kv-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
}
@media (max-width:760px){
  main{gap:18px}
  main>section,main>.admin-section{padding:20px 18px}
  .plan-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
  .trust-grid{grid-template-columns:minmax(0,1fr)}
  .qr-grid{grid-template-columns:minmax(0,1fr);max-width:420px}
  .metric-grid{grid-template-columns:minmax(0,1fr)}
  .kv-grid{grid-template-columns:minmax(0,1fr)}
}
@media (max-width:560px){
  main{gap:16px}
  .plan-grid{grid-template-columns:minmax(0,1fr)}
}
/* ===== v44 重新设计：信息层级 / 商业转化 / 操作效率（保留原配色与功能） ===== */
main>h1{font-size:clamp(1.6rem,4vw,2.1rem)}
section{border-radius:20px}
.buy-hero{padding:28px 30px;border-radius:24px;color:#fff;background:linear-gradient(135deg,#2563eb,#7c3aed);box-shadow:0 20px 44px -18px rgb(79 70 229/.55)}
.buy-hero .eyebrow{margin:0 0 8px;font-size:.78rem;font-weight:800;letter-spacing:.12em;opacity:.85}
.buy-hero h2{margin:0 0 10px;font-size:clamp(1.5rem,4vw,2.2rem);line-height:1.2;letter-spacing:-.02em}
.buy-hero p{margin:0;max-width:56ch;color:rgb(255 255 255/.88)}
.buy-hero .steps{margin:20px 0 0}
.buy-hero .steps li{background:rgb(255 255 255/.16);color:#fff;border:1px solid rgb(255 255 255/.28)}
.buy-hero .steps li[aria-current=step]{background:#fff;color:#4338ca;box-shadow:none}
.trust-grid{grid-template-columns:repeat(4,minmax(0,1fr))}
.checkout-layout{display:grid;grid-template-columns:minmax(0,1.55fr) minmax(300px,.95fr);gap:24px;align-items:start}
.checkout-main{min-width:0}
.checkout-side{position:sticky;top:84px;min-width:0;padding:22px;border:1.5px solid var(--primary);border-radius:20px;background:var(--primary-soft);box-shadow:var(--shadow-md)}
.checkout-side h2{font-size:1.05rem}
.checkout-side .qr-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin:14px 0}
.checkout-side .qr-card{padding:12px;background:var(--bg-elevated)}
.checkout-side .qr-card h2{font-size:.92rem;margin-bottom:8px}
.checkout-side button[type=submit]{width:100%;min-height:52px;font-size:1rem}
.step-block{margin:0 0 26px}
.step-block:last-child{margin-bottom:0}
.step-title{display:flex;align-items:center;gap:10px;margin:0 0 14px;font-size:1.02rem;font-weight:750}
.step-no{flex:none;display:grid;place-items:center;width:28px;height:28px;border-radius:50%;background:linear-gradient(135deg,var(--primary),#7c3aed);color:#fff;font-size:.85rem;font-weight:800}
.step-hint{margin:-6px 0 14px 38px;color:var(--text-muted);font-size:.875rem}
.plan-grid{grid-template-columns:repeat(3,minmax(0,1fr))}
.plan-card{flex-direction:column;gap:6px;padding:20px 18px 16px}
.plan-card input{position:absolute;top:14px;right:14px;margin:0;width:18px;height:18px}
.plan-name{font-size:.95rem;font-weight:750;padding-right:26px}
.plan-traffic{font-size:1.7rem;font-weight:850;letter-spacing:-.03em;line-height:1.1}
.plan-traffic small{font-size:.85rem;font-weight:650;color:var(--text-muted)}
.plan-meta{color:var(--text-secondary);font-size:.85rem;font-weight:500}
.plan-price{margin-top:auto;padding-top:10px;font-size:1.35rem;font-weight:850;color:var(--primary)}
.plan-price small{font-size:.8rem;font-weight:600;color:var(--text-muted)}
.assurance{margin:14px 0 0;padding:0;list-style:none;color:var(--text-secondary);font-size:.85rem;line-height:1.9}
.order-hero{padding:28px 30px;border-radius:24px;text-align:center;border:1px solid var(--border);background:var(--bg-elevated);box-shadow:var(--shadow-sm)}
.order-hero .order-hero-icon{font-size:44px;line-height:1.2}
.order-hero h2{margin:8px 0;font-size:1.45rem}
.order-hero p{color:var(--text-secondary);max-width:52ch;margin:0 auto}
.order-timeline{display:flex;justify-content:center;gap:8px;flex-wrap:wrap;margin:20px 0 0;padding:0;list-style:none}
.order-timeline li{padding:7px 14px;border-radius:999px;background:var(--bg-subtle);color:var(--text-muted);font-size:.82rem;font-weight:650}
.order-timeline li.done{background:var(--success-soft);color:var(--success-fg)}
.order-timeline li.now{background:linear-gradient(135deg,var(--primary),#7c3aed);color:#fff}
.status-chip{display:inline-flex;align-items:center;gap:6px;padding:3px 11px;border-radius:999px;font-size:.8rem;font-weight:700;white-space:nowrap;background:var(--bg-subtle);color:var(--text-secondary)}
.status-chip::before{content:"";width:7px;height:7px;border-radius:50%;background:currentColor}
.status-chip--pending{background:#fee2e2;color:#b91c1c}
.status-chip--active,.status-chip--approved{background:var(--success-soft);color:var(--success-fg)}
.status-chip--disabled,.status-chip--rejected{background:var(--warning-soft);color:var(--warning-fg)}
.admin .actions a,.admin .actions button{vertical-align:middle}
@media (max-width:1080px){.trust-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.plan-grid{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media (max-width:900px){.checkout-layout{grid-template-columns:minmax(0,1fr)}.checkout-side{position:static}.plan-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media (max-width:760px){.buy-hero,.order-hero{padding:22px 20px}.trust-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.checkout-side .qr-grid{grid-template-columns:repeat(2,minmax(0,1fr));max-width:none}}
@media (max-width:560px){.plan-grid{grid-template-columns:minmax(0,1fr)}.trust-grid{grid-template-columns:minmax(0,1fr)}.checkout-side .qr-grid{grid-template-columns:minmax(0,1fr)}}
/* ===== v46 整体重设计（克制版）：层级清楚、间距统一、国家适中突出 ===== */
main{gap:20px;padding:24px 0 56px}
main>section{padding:24px;border-radius:16px}
.buy-hero{padding:24px 28px;border-radius:18px;box-shadow:0 14px 32px -18px rgb(79 70 229/.45)}
.buy-hero h2{font-size:clamp(1.35rem,3vw,1.75rem);margin-bottom:6px}
.buy-hero .steps{justify-content:flex-start;margin-top:16px}
.trust-grid{gap:12px;margin:0}
.trust-item{padding:14px;gap:10px;border-radius:12px}
.trust-icon{width:36px;height:36px;font-size:16px;border-radius:10px}
.trust-item strong{font-size:.9rem}
.trust-item small{font-size:.8rem}
.checkout-layout{grid-template-columns:minmax(0,1.5fr) minmax(300px,.9fr);gap:20px}
.checkout-side{padding:20px;border:1px solid var(--border-strong);border-radius:16px;background:var(--bg-subtle)}
.checkout-side button[type=submit]{min-height:48px}
.step-block{margin:0 0 22px}
.step-title{margin-bottom:12px;font-size:1rem}
.step-no{width:26px;height:26px;font-size:.8rem}
.step-hint{margin-left:36px}
.plan-grid{gap:12px;margin:0}
.plan-card{padding:16px 16px 14px;border-radius:14px}
.plan-traffic{font-size:1.45rem}
.plan-price{font-size:1.2rem;padding-top:8px}
.country-field{max-width:520px}
.country-label{display:flex;align-items:baseline;justify-content:space-between;gap:12px;flex-wrap:wrap;margin:0 0 8px}
.country-label label{margin:0;font-size:.92rem;font-weight:700}
.country-label span{color:var(--text-muted);font-size:.82rem;font-weight:500}
.country-select{min-height:52px;padding:12px 40px 12px 14px;border:1.5px solid var(--border-strong);border-radius:12px;background:var(--bg-elevated);font-size:1.05rem;font-weight:650;line-height:1.35;cursor:pointer}
.country-select:invalid{color:var(--text-muted);font-weight:600}
.country-select:focus{border-color:var(--primary);box-shadow:0 0 0 3px rgb(79 70 229/.16)}
.country-soldout-hint{background:var(--warning-soft,#fff7ed);border:1px solid var(--warning,#f59e0b);color:var(--warning-fg,#92400e);border-radius:10px;padding:10px 12px;margin:10px 0 0;font-weight:650;font-size:.92rem;line-height:1.5}
.order-hero{padding:24px;border-radius:18px}
.assurance{line-height:1.75}
@media(max-width:760px){main{gap:16px}main>section{padding:20px 18px}.buy-hero{padding:20px}.country-field{max-width:none}}

/* ===== v48 板块拆分重排：订单摘要/订单卡分区/后台分组与决策区（配色沿用 v46） ===== */
.order-summary{margin:0 0 18px;padding:16px;border:1px solid var(--border-strong);border-radius:14px;background:var(--bg-elevated)}
.order-summary h3{margin:0 0 10px;font-size:.95rem}
.sum-plan{display:none}
.sum-plan--default{display:block}
.sum-row{display:flex;justify-content:space-between;align-items:baseline;gap:14px;padding:7px 0;border-bottom:1px dashed var(--border);font-size:.9rem}
.sum-row span{color:var(--text-muted);flex:none}
.sum-row strong{text-align:right;overflow-wrap:anywhere}
.sum-total strong{font-size:1.35rem;color:var(--primary)}
.sum-country-ok{display:none}
.order-summary--country-ok .sum-country-none{display:none}
.order-summary--country-ok .sum-country-ok{display:flex}
.checkout-form:has(input.country-radio:checked) .sum-country-none{display:none}
.checkout-form:has(input.country-radio:checked) .sum-country-ok{display:flex}
.sum-note{margin:10px 0 0;color:var(--text-muted);font-size:.82rem;line-height:1.55}
.trust-grid--after{margin:20px 0 0}
.order-detail-card .eyebrow{margin:0 0 4px;color:var(--text-muted);font-size:.75rem;font-weight:750;letter-spacing:.08em}
.order-detail-head{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap;margin-bottom:16px}
.order-detail-head h2{margin:0;font-size:1.2rem}
.order-detail-amount{text-align:right}
.order-detail-amount span{display:block;color:var(--text-muted);font-size:.8rem}
.order-detail-amount strong{font-size:1.5rem;color:var(--primary)}
.order-list{display:flex;flex-direction:column;gap:14px}
.order-entry{padding:18px;border:1px solid var(--border);border-radius:14px;background:var(--bg-elevated)}
.admin-nav-group{margin:10px 6px 2px;color:var(--text-muted);font-size:.72rem;font-weight:750;letter-spacing:.08em}
.admin-nav-group:first-child{margin-top:2px}
.admin-subhead{margin:20px 0 10px;font-size:.95rem}
.admin-subhead:first-of-type{margin-top:6px}
.admin-clear{margin:6px 0 0;padding:12px 14px;border:1px solid var(--border);border-radius:10px;background:var(--success-soft);color:var(--success-fg);font-weight:600;font-size:.9rem}
.decision-panel{border-color:var(--danger)}
.decision-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:0 0 16px}
.decision-grid>div{padding:12px 14px;border:1px solid var(--border);border-radius:10px;background:var(--bg-subtle)}
.decision-grid dt{color:var(--text-muted);font-size:.78rem;font-weight:650;margin-bottom:3px}
.decision-grid dd{margin:0;font-weight:700;overflow-wrap:anywhere}
.decision-actions{display:flex;flex-wrap:wrap;gap:10px;align-items:center}
.summary-strip{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:0}
.summary-strip>div{padding:14px 16px;border:1px solid var(--border);border-radius:12px;background:var(--bg-subtle)}
.summary-strip dt{color:var(--text-muted);font-size:.78rem;font-weight:650;margin-bottom:3px}
.summary-strip dd{margin:0;font-weight:750;font-size:1.05rem;overflow-wrap:anywhere}
.summary-strip dd.sub{font-size:.82rem;color:var(--text-muted);font-weight:500}
@media(max-width:760px){.order-detail-amount{text-align:left}}

/* ===== v49：整体底色按 v45（浅底+靛紫光晕）/ 国家选择在套餐上面 ===== */
body{background:#f8fafc;color:#0f172a}
body::before{background:radial-gradient(ellipse 80% 50% at 50% -20%,rgb(79 70 229 / .12),transparent),radial-gradient(ellipse 60% 40% at 100% 0%,rgb(139 92 246 / .08),transparent)}
section{background:#ffffff;border-color:#e2e8f0}
.checkout-side{border:1.5px solid #2563eb;background:#eff6ff}
.checkout-side .qr-card{background:#ffffff}
.step-block--country{padding:18px;border:1.5px solid #bfdbfe;border-radius:16px;background:linear-gradient(145deg,#eff6ff,#f5f3ff)}
.step-block--country .country-field{max-width:none}
.step-block--country .country-select{border-color:#93c5fd;background:#ffffff}
.order-summary{background:#ffffff}
@media(prefers-color-scheme:dark){body{background:#0b1220;color:#f1f5f9}section{background:#111a2e;border-color:#1e293b}.checkout-side{background:#1e1b4b;border-color:#4338ca}.checkout-side .qr-card{background:#111a2e}.step-block--country{background:linear-gradient(145deg,#1e1b4b,#111a2e);border-color:#4338ca}.step-block--country .country-select{background:#111a2e;border-color:#475569}.order-summary{background:#111a2e}}
/* ===== v50 全球500强式商业化：企业级层级/信任/转化（底色沿用 v45） ===== */
:root{--shadow-card:0 1px 2px rgb(15 23 42/.05),0 12px 32px -16px rgb(15 23 42/.18);--shadow-cta:0 12px 24px -10px rgb(79 70 229/.65)}
body{letter-spacing:.01em}
.topbar{border-bottom:1px solid rgb(226 232 240/.9)}
.brand{font-weight:850;letter-spacing:-.02em}
main>section{border-radius:18px;box-shadow:var(--shadow-card)}
main>h1{font-weight:850;letter-spacing:-.03em}
.buy-hero{position:relative;overflow:hidden;padding:32px 34px;border-radius:22px;background:radial-gradient(560px 260px at 92% -30%,rgb(255 255 255/.28),transparent 60%),radial-gradient(420px 220px at -10% 120%,rgb(56 189 248/.35),transparent 60%),linear-gradient(135deg,#1d4ed8,#6d28d9 62%,#9333ea);box-shadow:0 24px 48px -20px rgb(79 70 229/.6)}
.buy-hero h2{font-weight:850}
.country-banner{display:grid;grid-template-columns:minmax(190px,.72fr) minmax(0,1.28fr);column-gap:30px;align-items:center;margin:0 0 22px;padding:20px 22px;border:1.5px solid #93c5fd;border-radius:18px;background:linear-gradient(120deg,#eff6ff,#eef2ff 55%,#f5f3ff);box-shadow:0 14px 30px -18px rgb(37 99 235/.55)}
.country-banner .step-title{margin:0;font-size:1.08rem;font-weight:850}
.country-banner .step-hint{grid-column:1;margin:6px 0 0 38px}
.country-banner .country-field{grid-column:2;grid-row:1/span 2;max-width:none;width:100%}
.country-banner .country-select{min-height:56px;font-size:1.08rem;font-weight:750;border-color:#93c5fd;border-radius:14px;box-shadow:inset 0 1px 0 #fff,0 8px 20px -12px rgb(37 99 235/.5)}
.country-banner .country-select:focus{border-color:#2563eb;box-shadow:0 0 0 4px rgb(37 99 235/.18)}
.plan-card{border-radius:16px;transition:border-color .18s,box-shadow .18s,transform .18s}
.plan-card:hover{transform:translateY(-3px);box-shadow:0 16px 32px -18px rgb(79 70 229/.45)}
.plan-card:has(input:checked){border-color:#4f46e5;box-shadow:0 0 0 3px rgb(79 70 229/.18),0 16px 32px -18px rgb(79 70 229/.5)}
.plan-price{font-variant-numeric:tabular-nums}
.checkout-side{border-radius:18px;box-shadow:var(--shadow-card)}
.checkout-side button[type=submit]{border-radius:14px;font-weight:800;box-shadow:var(--shadow-cta)}
.order-summary{border-radius:16px}
.trust-item{border-radius:14px;transition:transform .18s,box-shadow .18s}
.trust-item:hover{transform:translateY(-2px);box-shadow:var(--shadow-card)}
button,.btn{font-weight:750}
button:focus-visible,.btn:focus-visible,a:focus-visible,select:focus-visible,input:focus-visible{outline:3px solid rgb(79 70 229/.35);outline-offset:2px}
.metric{border-radius:16px;box-shadow:var(--shadow-card)}
.admin-nav a[aria-current=page]{box-shadow:var(--shadow-cta)}
@media(max-width:760px){.country-banner{grid-template-columns:minmax(0,1fr);row-gap:12px;padding:18px}.country-banner .step-hint{grid-column:1;margin-left:38px}.country-banner .country-field{grid-column:1;grid-row:auto}.buy-hero{padding:24px 20px}}
@media(prefers-color-scheme:dark){.country-banner{background:linear-gradient(120deg,#1e1b4b,#111a2e);border-color:#4338ca}.country-banner .country-select{background:#111a2e;border-color:#475569}}
@media(prefers-reduced-motion:reduce){.plan-card,.trust-item{transition:none}.plan-card:hover,.trust-item:hover{transform:none}}
/* v52 手机端修复：导航四等分/防横溢/单列堆叠 */
@media(max-width:760px){
html,body{overflow-x:hidden}
.topbar{flex-direction:column;align-items:stretch;gap:10px}
.topbar nav,.topnav{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px;width:100%}
.topbar nav a,.topnav a{display:flex;align-items:center;justify-content:center;text-align:center;white-space:nowrap;padding:9px 2px;font-size:.85rem;min-height:40px}
main{width:calc(100% - 20px)!important;max-width:100%}
section{padding:16px 14px}
.section-heading,.panel-header,.page-header{flex-direction:column;align-items:flex-start;gap:8px}
.section-lead{text-align:left;max-width:none}
.stats-grid,.overview-layout,.checkout-layout,.two-col,.node-main,.node-grid,.copy-grid{grid-template-columns:minmax(0,1fr)!important}
.plan-grid{grid-template-columns:repeat(2,minmax(0,1fr))!important}
.trust-grid,.metric-grid,.kv-grid{grid-template-columns:repeat(2,minmax(0,1fr))!important}
.qr-grid,.checkout-side .qr-grid{grid-template-columns:repeat(2,minmax(0,1fr))!important}
.checkout-side{position:static}
.country-banner{grid-template-columns:minmax(0,1fr)!important}
.country-field{max-width:none}
.steps{flex-wrap:wrap;justify-content:flex-start}
table{display:block;overflow-x:auto;max-width:100%}
input,select,button{max-width:100%}
.copy-row{flex-direction:column}.copy-row button{width:100%}
.quick-actions a{flex:1 1 100%;justify-content:center}
.order-meta,.order-head,.orders-head-side{flex-wrap:wrap}
img{max-width:100%;height:auto}
}
@media(max-width:420px){
.plan-grid,.trust-grid,.metric-grid,.kv-grid,.qr-grid,.checkout-side .qr-grid{grid-template-columns:minmax(0,1fr)!important}
.topbar nav a,.topnav a{font-size:.8rem}
.overview-orbs{gap:10px}.orb{width:min(140px,42vw)}
}
input,select{font-size:16px!important}.qr-card img{width:min(320px,90vw);height:auto}.plan-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr))}@media(max-width:760px){.topbar{max-height:64px;overflow:hidden}.cap-row{display:none}.admin-users-table,.admin-orders-table{min-width:0;width:100%}.table-wrap{overflow-x:auto}button{min-height:44px}.orb{width:140px;height:140px}.orb-text{font-size:14px}}
/* v60 国家格子按钮排版 */
.country-banner{grid-template-columns:minmax(0,1fr);align-items:start}
.country-banner .step-hint{grid-column:1}
.country-banner .country-field{grid-column:1;grid-row:auto;max-width:none;width:100%}
.country-label-title{font-size:.92rem;font-weight:700}
.country-grid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:10px}
.country-tile-wrap{position:relative;display:block;min-width:0}
.country-radio{position:absolute;inset:0;width:100%;height:100%;margin:0;opacity:0;cursor:pointer}
.country-radio:disabled{cursor:not-allowed}
.country-tile{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;min-height:76px;height:100%;box-sizing:border-box;padding:10px 6px;border:1.5px solid #cbd5e1;border-radius:14px;background:#ffffff;color:#0f172a;text-align:center;cursor:pointer;transition:border-color .15s,box-shadow .15s,background .15s}
.country-tile:hover{border-color:#93c5fd}
.country-flag{font-size:1.45rem;line-height:1.15}
.country-name{font-size:.95rem;font-weight:750;line-height:1.25;overflow-wrap:anywhere}
.country-code{font-size:.72rem;font-weight:650;letter-spacing:.06em;color:#64748b}
.country-soldout-tag{margin-top:2px;padding:1px 8px;border-radius:999px;background:#e2e8f0;color:#64748b;font-size:.72rem;font-weight:750;line-height:1.5}
.country-tile--soldout{background:#f1f5f9;color:#94a3b8;cursor:not-allowed}
.country-tile--soldout .country-flag{filter:grayscale(1);opacity:.55}
.country-tile--soldout .country-code{color:#94a3b8}
.country-radio:checked + .country-tile{border-color:#2563eb;background:#eff6ff;box-shadow:0 0 0 3px rgb(37 99 235/.18)}
.country-radio:focus-visible + .country-tile{outline:3px solid rgb(79 70 229/.35);outline-offset:2px}
@media(max-width:900px){.country-grid{grid-template-columns:repeat(4,minmax(0,1fr))}}
@media(max-width:760px){.country-grid{grid-template-columns:repeat(3,minmax(0,1fr));gap:8px}.country-tile{min-height:70px;padding:8px 4px}.country-name{font-size:.88rem}}
@media(prefers-color-scheme:dark){.country-tile{background:#111a2e;border-color:#334155;color:#f1f5f9}.country-code{color:#94a3b8}.country-tile--soldout{background:#0b1220;color:#64748b}.country-soldout-tag{background:#1e293b;color:#94a3b8}.country-radio:checked + .country-tile{border-color:#60a5fa;background:#1e3a8a}}
/* v61 管理员提醒已解决按钮 */
.admin-reminder-list{margin:8px 0 0;padding-left:20px}
.admin-reminder-item{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;margin:6px 0}
.admin-reminder-item>span{flex:1;min-width:0}
.admin-reminder-dismiss{flex:none;margin:0}
.reminder-dismiss-btn{min-height:36px;padding:6px 14px;border:1px solid var(--warning);border-radius:999px;background:#ffffff;color:var(--warning-fg);font-size:.82rem;font-weight:700;cursor:pointer;white-space:nowrap}
.reminder-dismiss-btn:hover{background:var(--warning-soft)}
@media(max-width:760px){.reminder-dismiss-btn{min-height:44px;padding:8px 16px}}
@media(prefers-color-scheme:dark){.reminder-dismiss-btn{background:#1e293b;color:#fcd34d}}
</style>
</head><body class="${escapeHTML(pageClass)}">
${topbar}
<main>
<h1>${escapeHTML(title)}</h1>
${body}
</main>
</body></html>`;
  return response(html, 200, "text/html; charset=utf-8", {
    "Content-Security-Policy": "default-src 'none'; img-src " + imgSrc + "; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'" + (cspExtra ? "; " + cspExtra : "")
  });
}
__name(simplePage, "simplePage");
// v61：管理员提醒「已解决」按钮。已解决记录存 D1，key 区分类型+国家；
// 状态指纹变化、国家恢复正常（旧记录被清理）或已解决超过7天仍异常时，提醒重新出现。
var REMINDER_DISMISS_TTL_MS = 7 * 864e5;
function reminderFingerprint(c) {
  return c.soldOut ? "soldout:" + c.reason + ":" + c.nodeCount + ":" + (c.proxyCount || 0) : "unchecked:" + c.healthState + ":" + c.nodeCount + ":" + (c.proxyCount || 0);
}
__name(reminderFingerprint, "reminderFingerprint");
async function ensureReminderDismissals(db) {
  await db.prepare("CREATE TABLE IF NOT EXISTS admin_reminder_dismissals (reminder_key TEXT PRIMARY KEY, fingerprint TEXT NOT NULL DEFAULT '', dismissed_ms INTEGER NOT NULL)").bind().first();
}
__name(ensureReminderDismissals, "ensureReminderDismissals");
async function loadReminderDismissals(db) {
  try {
    await ensureReminderDismissals(db);
    const { results } = await db.prepare("SELECT reminder_key, fingerprint, dismissed_ms FROM admin_reminder_dismissals").bind().all();
    return new Map((results || []).map((r) => [String(r.reminder_key), r]));
  } catch { return new Map(); }
}
__name(loadReminderDismissals, "loadReminderDismissals");
async function adminCountryNotice(db, cfg) {
  let health = null;
  try { health = await getNodeHealth(db, cfg, cfg.nodes); } catch { health = null; }
  const countries = countryAvailability(cfg.nodes, health, cfg.proxyipsByCountry);
  const soldOutAll = countries.filter((c) => c.soldOut);
  const uncheckedAll = countries.filter((c) => !c.soldOut && c.healthState === "unchecked");
  if (!soldOutAll.length && !uncheckedAll.length) return "";
  const dismissals = db ? await loadReminderDismissals(db) : new Map();
  const now = Date.now();
  const isDismissed = (key, c) => {
    const d = dismissals.get(key);
    if (!d) return false;
    if (String(d.fingerprint || "") !== reminderFingerprint(c)) return false;
    return now - Number(d.dismissed_ms || 0) < REMINDER_DISMISS_TTL_MS;
  };
  // 清理已恢复正常国家的旧已解决记录，之后再异常时提醒重新出现
  if (db && dismissals.size) {
    const currentKeys = new Set([
      ...soldOutAll.map((c) => "soldout:" + c.code),
      ...uncheckedAll.map((c) => "health-unchecked:" + c.code)
    ]);
    for (const key of dismissals.keys()) {
      if (!currentKeys.has(key)) {
        try { await db.prepare("DELETE FROM admin_reminder_dismissals WHERE reminder_key = ?").bind(key).first(); } catch {}
      }
    }
  }
  const soldOut = soldOutAll.filter((c) => !isDismissed("soldout:" + c.code, c));
  const unchecked = uncheckedAll.filter((c) => !isDismissed("health-unchecked:" + c.code, c));
  if (!soldOut.length && !unchecked.length) return "";
  const e = escapeHTML;
  const dismissForm = (key, c) => `<form class="admin-reminder-dismiss" method="post" action="/${cfg.uuid}/admin/reminders/dismiss"><input type="hidden" name="key" value="${e(key)}"><input type="hidden" name="fingerprint" value="${e(reminderFingerprint(c))}"><button class="reminder-dismiss-btn" type="submit">已解决</button></form>`;
  const items = soldOut.map((c) => {
    // v62：节点与反代提醒合并成一条，不重复刷屏。
    const needsProxy = c.proxyConfigured && !(c.proxyCount > 0);
    let text;
    if (c.reason === "health-fail") {
      text = `请管理员添加节点：${e(c.label)}（${c.code}）已售罄，现有节点健康检查全部不通。请通过定时任务更新接口（/ip-pool/update）添加该国家节点，或修复现有节点；NODES 变量可作兜底（地址后加 #${c.code}）。`;
    } else if (c.reason === "no-proxy") {
      text = `请管理员添加反代IP：${e(c.label)}（${c.code}）已售罄，该国家暂无反代IP。请通过定时任务更新接口（/ip-pool/update）添加该国家反代IP；PROXYIPS 变量可作兜底（地址后加 #${c.code}）。`;
    } else if (needsProxy) {
      text = `请管理员添加节点和反代IP：${e(c.label)}（${c.code}）已售罄，该国家暂无节点和反代IP。请通过定时任务更新接口（/ip-pool/update）添加该国家节点和反代IP；NODES/PROXYIPS 变量可作兜底（地址后加 #${c.code}）。`;
    } else {
      text = `请管理员添加节点：${e(c.label)}（${c.code}）已售罄，该国家暂无节点。请通过定时任务更新接口（/ip-pool/update）添加该国家节点；NODES 变量可作兜底（地址后加 #${c.code}）。`;
    }
    return `<li class="admin-reminder-item"><span>${text}</span>${dismissForm("soldout:" + c.code, c)}</li>`;
  }).join("");
  const uncheckedItems = unchecked.map((c) =>
    `<li class="admin-reminder-item"><span>健康未检查/已过期（仍可售，请修复健康探针）：${e(c.label)}（${c.code}）。</span>${dismissForm("health-unchecked:" + c.code, c)}</li>`
  ).join("");
  return `<div class="admin-warning" role="alert"><strong>管理员提醒</strong><ul class="admin-reminder-list">${items}${uncheckedItems}</ul></div>`;
}
__name(adminCountryNotice, "adminCountryNotice");
async function adminReminderDismiss(request, db, cfg, url) {
  let form;
  try { form = await request.formData(); } catch { throw new PublicError("Invalid form data", 400); }
  await requireAdmin(request, cfg, form);
  const key = String(form.get("key") || "").trim();
  if (!/^(soldout|health-unchecked):[A-Z]{2}$/.test(key)) throw new PublicError("Invalid reminder key", 400);
  const fingerprint = String(form.get("fingerprint") || "").trim().slice(0, 100);
  try {
    await ensureReminderDismissals(db);
    await db.prepare(`INSERT INTO admin_reminder_dismissals (reminder_key, fingerprint, dismissed_ms) VALUES (?, ?, ?)
      ON CONFLICT(reminder_key) DO UPDATE SET fingerprint = excluded.fingerprint, dismissed_ms = excluded.dismissed_ms`)
      .bind(key, fingerprint, Date.now()).first();
  } catch (error) { throw storageError(error); }
  let back = "/" + cfg.uuid + "/admin/users";
  try {
    const ref = new URL(request.headers.get("Referer") || "");
    if (ref.origin === url.origin && ref.pathname.startsWith("/" + cfg.uuid + "/admin/")) back = ref.pathname;
  } catch {}
  return redirect303(back);
}
__name(adminReminderDismiss, "adminReminderDismiss");
function adminPage(title, active, body, cfg, notice = "") {
  const warning = cfg && !cfg.adminPassword ? '<p class="admin-warning" role="alert">\u5C1A\u672A\u8BBE\u7F6E ADMIN \u7BA1\u7406\u5458\u5BC6\u7801\uFF1A\u540E\u53F0\u76EE\u524D\u53EA\u9760 URL \u91CC\u7684\u7AD9\u957F UUID \u4FDD\u62A4\u3002\u8BF7\u5728 Cloudflare Worker \u8BBE\u7F6E\u4E2D\u6DFB\u52A0 ADMIN\uFF08\u5EFA\u8BAE\u7528\u5BC6\u94A5\u7C7B\u578B\uFF09\uFF0C\u8BBE\u7F6E\u540E\u540E\u53F0\u8FD8\u9700\u8981\u767B\u5F55\u5BC6\u7801\u3002</p>' : "";
  const base = cfg && cfg.uuid ? "/" + cfg.uuid + "/admin/" : "";
  const navItem = ([key, label]) => '<a href="' + base + key + '"' + (key === active ? ' aria-current="page"' : "") + ">" + label + "</a>";
  const nav = '<p class="admin-nav-group">经营</p>' + [["users", "用户与订单"]].map(navItem).join("")
    + '<p class="admin-nav-group">系统</p>' + [["nodes", "节点健康"], ["audit", "审计日志"]].map(navItem).join("");
  const shell = '<div class="admin-layout"><aside class="admin-sidebar"><header class="admin-head"><div><p class="admin-brand">全球优选节点</p><p>\u7AD9\u957F\u63A7\u5236\u53F0 \xB7 ' + escapeHTML(title) + '</p></div><span class="muted">Cloudflare Worker</span></header><nav class="admin-nav" aria-label="\u7BA1\u7406\u5BFC\u822A">' + nav + '</nav></aside><div class="admin-content">' + warning + notice + body + "</div></div>";
  return simplePage(title, shell, "'none'", "", "admin");
}
__name(adminPage, "adminPage");
function adminMetrics(items) {
  const rank = { "待处理": 0, "收入统计": 1, "订单总数": 2, "已开通": 3, "用户总数": 4, "正常用户": 5, "剩余总流量": 6 };
  const sorted = [...items].sort((a, b) => (rank[a[0]] ?? 99) - (rank[b[0]] ?? 99));
  const icons = { "用户总数": "👥", "正常用户": "✅", "剩余总流量": "📊", "订单总数": "🧾", "待处理": "⏳", "已开通": "🚀", "收入统计": "💰", "节点总数": "🌐", "24 小时内正常": "🟢", "24 小时内异常": "🔴", "记录数": "📝", "显示范围": "📅" };
  const card = ([label, value]) => { const alert = label === "待处理" && Number(value) > 0; return `<div class="metric${alert ? " metric--alert" : ""}"${alert ? ' role="alert"' : ""}><span class="metric-icon" aria-hidden="true">${alert ? "🚨" : icons[label] || "📈"}</span><span>${escapeHTML(label)}${alert ? '<span class="metric-alert-badge">需处理</span>' : ""}</span><strong>${escapeHTML(String(value))}</strong></div>`; };
  const groups = [["经营概览", ["待处理", "收入统计", "订单总数", "已开通"]], ["客户概览", ["用户总数", "正常用户", "剩余总流量"]], ["系统概览", ["节点总数", "24 小时内正常", "24 小时内异常", "记录数", "显示范围"]]];
  const used = new Set();
  const sections = [];
  for (const [title, labels] of groups) {
    const groupItems = sorted.filter(([label]) => labels.includes(label));
    if (!groupItems.length) continue;
    groupItems.forEach(([label]) => used.add(label));
    sections.push(`<section class="admin-section"><h2>${title}</h2><div class="metric-grid">${groupItems.map(card).join("")}</div></section>`);
  }
  const rest = sorted.filter(([label]) => !used.has(label));
  if (rest.length) sections.push(`<section class="admin-section"><h2>数据统计</h2><div class="metric-grid">${rest.map(card).join("")}</div></section>`);
  return sections.join("");
}
__name(adminMetrics, "adminMetrics");
function redirect303(location) {
  return new Response(null, { status: 303, headers: { Location: location, "Cache-Control": "no-store" } });
}
__name(redirect303, "redirect303");

var MY_ORDERS_COOKIE = "my_orders";
var MY_ORDERS_MAX_AGE = 90 * 86400;
function parseMyOrders(request) {
  const cookie = request.headers.get("Cookie") || "";
  const m = /(?:^|;\s*)my_orders=([^;]+)/.exec(cookie);
  if (!m) return [];
  let raw = m[1];
  try { raw = decodeURIComponent(raw); } catch {}
  const seen = new Set();
  const ids = [];
  for (const part of raw.split(",")) {
    const id = part.trim().toUpperCase();
    if (/^ORD-[0-9A-F]{32}$/.test(id) && !seen.has(id)) { seen.add(id); ids.push(id); }
    if (ids.length >= 20) break;
  }
  return ids;
}
__name(parseMyOrders, "parseMyOrders");
function myOrdersCookie(ids) {
  const value = encodeURIComponent(ids.slice(0, 20).join(","));
  return MY_ORDERS_COOKIE + "=" + value + "; HttpOnly; Path=/; SameSite=Lax; Secure; Max-Age=" + MY_ORDERS_MAX_AGE;
}
__name(myOrdersCookie, "myOrdersCookie");
var ORDER_STATUS_TEXT = { pending: "待确认", active: "已开通", approved: "已开通", rejected: "已拒绝" };
function orderStatusText(status) {
  return ORDER_STATUS_TEXT[status] || String(status || "");
}
__name(orderStatusText, "orderStatusText");
function normalizeOrderRow(row) {
  if (!row) return null;
  return {
    id: String(row.id || ""),
    plan_label: String(row.plan_label || ""),
    traffic_gb: Number(row.traffic_gb),
    days: Number(row.days),
    price_cny: Number(row.price_cny),
    amount_cny: Number(row.amount_cny),
    country: String(row.country || ""),
    status: String(row.status || ""),
    buyer_txn: String(row.buyer_txn || ""),
    created_ms: Number(row.created_ms),
    activated_ms: row.activated_ms == null ? null : Number(row.activated_ms),
    uuid: row.uuid || null
  };
}
__name(normalizeOrderRow, "normalizeOrderRow");
async function loadOrdersByIds(db, ids) {
  const orders = [];
  for (const id of ids) {
    let order = null;
    try { order = await getOrder(db, id); } catch (error) { throw storageError(error); }
    if (order) orders.push(order);
  }
  return orders;
}
__name(loadOrdersByIds, "loadOrdersByIds");
// 流量页「我的订单」段的数据：本账号关联订单 + 本浏览器 Cookie 记住的订单
// （含待确认的续费单），按订单号去重、新单在前。查不到订单不挡流量/节点显示。
async function loadAccountOrders(request, db, account) {
  if (!account || account.source !== "user") return [];
  const byId = new Map();
  try {
    const { results } = await db.prepare(`SELECT id, plan_label, traffic_gb, days, price_cny, amount_cny,
      country, status, buyer_txn, created_ms, activated_ms, uuid FROM orders WHERE uuid = ? ORDER BY created_ms DESC`).bind(account.uuid).all();
    for (const row of results || []) {
      const order = normalizeOrderRow(row);
      if (order && order.id) byId.set(order.id, order);
    }
  } catch {}
  try {
    for (const order of await loadOrdersByIds(db, parseMyOrders(request))) {
      if (!byId.has(order.id)) byId.set(order.id, order);
    }
  } catch {}
  return [...byId.values()].sort((a, b) => (b.created_ms || 0) - (a.created_ms || 0)).slice(0, 20);
}
__name(loadAccountOrders, "loadAccountOrders");
// 客户一页入口：已开通直达流量页对应锚点段（概览/购买流量/我的节点/我的订单）；
// 只有待确认订单时进订单等待页（自动刷新，开通后自动跳流量页）；
// 还没有账号时购买段进购买页，订单/节点段显示空状态说明。
async function renderCustomerEntry(request, db, anchor) {
  const e = escapeHTML;
  const target = ["overview", "buy", "nodes", "orders"].includes(anchor) ? anchor : "overview";
  const orders = await loadOrdersByIds(db, parseMyOrders(request));
  const renew = (res) => {
    if (orders.length) res.headers.set("Set-Cookie", myOrdersCookie(orders.map((o) => o.id)));
    return res;
  };
  const jump = (location) => renew(new Response(null, { status: 302, headers: { Location: location, "Cache-Control": "no-store" } }));
  const active = orders.find((o) => (o.status === "active" || o.status === "approved") && o.uuid && UUID_RE.test(String(o.uuid).toLowerCase()));
  if (active) return jump("/" + String(active.uuid).toLowerCase() + "#" + target);
  if (target === "buy") return jump("/buy");
  const pending = orders.find((o) => o.status === "pending");
  if (pending) return jump("/order/" + pending.id);
  if (orders.length) {
    const rows = orders.map((o) => '<section class="order-entry"><div class="order-detail-head"><div><p class="eyebrow">' + e(orderStatusText(o.status)) + '</p><h2>' + e(o.plan_label) + ' · ' + o.traffic_gb + 'G / ' + o.days + '天</h2></div><div class="order-detail-amount"><span>金额</span><strong>¥' + o.amount_cny + '</strong></div></div><dl class="kv-grid">'
      + '<div><dt>国家</dt><dd>' + e(countryLabel(o.country)) + '</dd></div>'
      + '<div><dt>下单时间</dt><dd>' + e(formatBeijing(o.created_ms)) + '</dd></div>'
      + '<div><dt>订单号</dt><dd>' + e(o.id.slice(0, 10)) + '…' + e(o.id.slice(-6)) + '</dd></div>'
      + '</dl><p style="margin-top:14px"><a class="btn" href="/order/' + e(o.id) + '">查看订单</a> <a class="btn secondary" href="https://xiluobo.dpdns.org/buy">重新购买</a></p></section>').join("");
    return renew(simplePage("我的订单", rows + '<p><small>订单记录保存在本浏览器 90 天；换设备请使用下单后的订单链接。</small></p>'));
  }
  if (target === "orders")
    return simplePage("我的订单", '<section style="text-align:center;padding:40px 24px"><div style="font-size:40px" aria-hidden="true">🔒</div><h2>暂无订单记录</h2><p><small>购买后订单会保存在本浏览器，开通后订单、流量与节点都在同一个页面查看。</small></p><p><a href="https://xiluobo.dpdns.org/buy"><button type="button">去购买流量</button></a></p></section>');
  if (target === "nodes")
    return simplePage("我的节点", '<section style="text-align:center;padding:40px 24px"><div style="font-size:40px" aria-hidden="true">🔒</div><h2>暂无已开通的订阅节点</h2><p><small>购买并开通后，会直接进入流量页，订单、流量与节点都在同一个页面。订单记录保存在本浏览器 90 天；换设备请使用下单后的订单链接。</small></p><p><a href="https://xiluobo.dpdns.org/buy"><button type="button">去购买流量</button></a> <a href="/dashboard/orders"><button type="button" class="secondary">我的订单</button></a></p></section>');
  return jump("/buy");
}
__name(renderCustomerEntry, "renderCustomerEntry");
async function renderMyOrders(request, db) {
  return renderCustomerEntry(request, db, "orders");
}
__name(renderMyOrders, "renderMyOrders");
async function renderMySubscription(request, db) {
  return renderCustomerEntry(request, db, "nodes");
}
__name(renderMySubscription, "renderMySubscription");
async function handlePublic(request, env, cfg, url, parts) {
  if (parts[1] === "payment-qr") {
    if (parts.length !== 3 || !["alipay.jpg", "wechat.jpg"].includes(parts[2])) return response("Not found", 404);
    if (request.method !== "GET" && request.method !== "HEAD") return response("Method not allowed", 405, void 0, { Allow: "GET, HEAD" });
    return paymentQrResponse(request, env, parts[2] === "alipay.jpg" ? "alipay" : "wechat");
  }
  if (parts[1] === "buy") {
    if (parts.length === 2 && request.method === "GET") return renderBuyPage(cfg, url, env);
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

// 购买板块订单摘要：付款面板顶部回显套餐/国家/应付金额。
// 纯 CSS :has() 随套餐单选与国家下拉切换（无 JS，不改 CSP）；
// 不支持 :has 的浏览器显示服务端默认套餐/国家状态。
function orderSummaryHtml(plans, selectedPlan, countrySelected) {
  const e = escapeHTML;
  const rows = (plans || []).map((p, i) => `<div class="sum-plan sum-plan-${i}${i === selectedPlan ? " sum-plan--default" : ""}"><div class="sum-row"><span>套餐</span><strong>${e(p.label)} · ${p.traffic_gb}G / ${p.days}天</strong></div><div class="sum-row sum-total"><span>应付金额</span><strong>¥${p.price_cny}</strong></div></div>`).join("");
  return `<div class="order-summary${countrySelected ? " order-summary--country-ok" : ""}" aria-label="订单摘要"><h3>订单摘要</h3>${rows}<div class="sum-row sum-country-none"><span>节点国家</span><strong>尚未选择（第 1 步）</strong></div><div class="sum-row sum-country-ok"><span>节点国家</span><strong>已选择（见第 1 步）</strong></div><p class="sum-note">扫码时请按应付金额付款；金额与所选套餐不一致会影响商家确认。</p></div>`;
}
__name(orderSummaryHtml, "orderSummaryHtml");
function orderSummaryCss(plans) {
  return (plans || []).map((p, i) => `.checkout-form:has(input[name="plan"][value="${i}"]:checked) .sum-plan{display:none}.checkout-form:has(input[name="plan"][value="${i}"]:checked) .sum-plan-${i}{display:block}`).join("");
}
__name(orderSummaryCss, "orderSummaryCss");
async function renderBuyPage(cfg, url, env = null) {
  const e = escapeHTML;
  let health = null;
  try { if (env) health = await getNodeHealth(database(env), cfg, cfg.nodes); } catch { health = null; }
  const countries = countryAvailability(cfg.nodes, health, cfg.proxyipsByCountry);
  const planIndex = url.searchParams.has("plan") ? Number(url.searchParams.get("plan")) : 0;
  const selectedPlan = Number.isInteger(planIndex) && cfg.plans[planIndex] ? planIndex : 0;
  const countryCode = String(url.searchParams.get("country") || "").trim().toUpperCase();
  const selectedCountry = countries.some((c) => c.code === countryCode && !c.soldOut) ? countryCode : "";
  const planTags = cfg.plans.map(p=>p.days+"天 · "+p.traffic_gb+"GB");
  const planOptions = cfg.plans.map((p, i) => `<label class="plan-card${i === 3 ? " plan-card--hot" : ""}">${i === 3 ? '<span class="plan-badge">推荐</span>' : ""}<input type="radio" name="plan" value="${i}"${i === selectedPlan ? " checked" : ""} aria-label="${e(p.label)} ${p.traffic_gb}G ${p.days}天 ¥${p.price_cny}"><span class="plan-name">${e(p.label)}</span><span class="plan-traffic">${p.traffic_gb}<small> GB</small></span><span class="plan-meta">有效期 ${p.days} 天 · 约 ¥${p.traffic_gb ? (p.price_cny / p.traffic_gb).toFixed(2) : p.price_cny}/GB</span><span><small class="plan-tag">${planTags[i] || "⚡高速线路"}</small></span><span class="plan-price">¥${p.price_cny}<small> / ${p.days}天</small></span></label>`).join("");
  const countryOptions = countryTilesHtml(countries, selectedCountry, "buy-country");
  const countryHint = countrySoldOutHintHtml(countries, countryCode);
  const qr = `<div class="qr-grid" aria-label="选择支付方式">
      <article class="qr-card"><h2>支付宝</h2><img src="/payment-qr/alipay.jpg" alt="支付宝收款码"></article>
      <article class="qr-card"><h2>微信支付</h2><img src="/payment-qr/wechat.jpg" alt="微信支付收款码"></article>
    </div>` + (cfg.payQrUrl ? `<div class="qr qr-extra"><h2>备用收款码</h2><img src="${e(cfg.payQrUrl)}" alt="备用收款码"></div>` : "");
  const turnstile = cfg.turnstileSiteKey ? `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer><\/script><div class="cf-turnstile" data-sitekey="${e(cfg.turnstileSiteKey)}"></div>` : "";
  return simplePage("购买流量", `<header class="buy-hero"><p class="eyebrow">全球优选节点</p><h2>选国家与套餐，扫码付款，确认后开通</h2><p>流媒体与 AI 解锁、高速线路、国家不加价。流量与有效期自商家确认开通时起算。</p><ol class="steps" aria-label="购买步骤"><li>1. 选择国家</li><li>2. 选择套餐</li><li>3. 扫码付款</li><li>4. 填写交易单号</li></ol></header><section id="buy"><style>${orderSummaryCss(cfg.plans)}</style><form class="checkout-form" method="post" action="/buy/order"><div class="step-block step-block--country country-banner"><h2 class="step-title"><span class="step-no">1</span>选择国家</h2><p class="step-hint">先选国家，节点按此生成；国家不加价。</p><div class="country-field"><div class="country-label"><span class="country-label-title" id="buy-country-label">节点国家</span><span>必填 · 不会默认美国</span></div>${countryOptions}${countryHint}</div></div><div class="checkout-layout"><div class="checkout-main"><div class="step-block"><h2 class="step-title"><span class="step-no">2</span>选择套餐</h2><p class="step-hint">按流量与有效期选，推荐款已标出；价格为套餐总价。</p><div class="plan-grid">${planOptions}</div></div></div><aside class="checkout-side" aria-label="付款与提交">${orderSummaryHtml(cfg.plans, selectedPlan, Boolean(selectedCountry))}<h2 class="step-title"><span class="step-no">3</span>扫码付款</h2><p><small>请按所选套餐金额扫码付款，支付宝或微信任选其一。手机上长按保存图片→打开支付宝/微信→扫一扫→相册。</small></p>${qr}<h2 class="step-title"><span class="step-no">4</span>填写交易单号</h2><label>交易单号（必填）<input name="buyer_txn" inputmode="numeric" style="font-size:16px" maxlength="128" autocomplete="off" required placeholder="填写微信/支付宝付款后的单号"></label><p><small>填付款后的单号方便商家核对，提交后进入待确认页并自动刷新，开通后自动显示节点。</small></p>${turnstile}<button type="submit">我已付款，提交订单</button><ul class="assurance"><li>✓ 提交后保留订单页，开通自动跳转</li><li>✓ 订单记录保存在本浏览器 90 天</li><li>✓ 节点异常可联系商家处理</li></ul></aside></div></form></section><div class="trust-grid trust-grid--after" aria-label="服务保障"><div class="trust-item"><span class="trust-icon" aria-hidden="true">🚀</span><span><strong>即时开通</strong><small>付款提交单号，商家确认后快速开通</small></span></div><div class="trust-item"><span class="trust-icon" aria-hidden="true">🎬</span><span><strong>流媒体解锁</strong><small>Netflix / YouTube 等流媒体流畅观看</small></span></div><div class="trust-item"><span class="trust-icon" aria-hidden="true">🤖</span><span><strong>AI 解锁</strong><small>ChatGPT 等 AI 服务稳定访问</small></span></div><div class="trust-item"><span class="trust-icon" aria-hidden="true">🛡️</span><span><strong>售后保障</strong><small>节点异常可联系商家处理，国家不加价</small></span></div></div>`, "'self' https:", turnstile ? "script-src https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com" : "");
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
  if (!country) throw new PublicError("请选择国家", 400);
  let orderHealth = null;
  try { orderHealth = await getNodeHealth(db, cfg, cfg.nodes); } catch { orderHealth = null; }
  const countryEntry = countryAvailability(cfg.nodes, orderHealth, cfg.proxyipsByCountry).find((c) => c.code === country);
  if (!countryEntry) {
    if (/^[A-Z]{2}$/.test(country)) throw new PublicError(countryLabel(country) + "已售罄，请选择其他国家", 400);
    throw new PublicError("请选择国家", 400);
  }
  if (countryEntry.soldOut) throw new PublicError(countryEntry.label + "已售罄，请选择其他国家", 400);
  if (!buyerTxn) throw new PublicError("请填写交易单号（微信/支付宝付款后的单号）", 400);
  try {
    await checkRateLimit(db, "buy:" + clientIP(request), cfg.orderLimit, cfg.orderWindowMs);
  } catch (error) {
    if (error instanceof PublicError && error.status === 429) throw error;
  }
  if (cfg.turnstileSecretKey) await verifyTurnstile(cfg, String(form.get("cf-turnstile-response") || ""));
  { const dup = await db.prepare("SELECT id FROM orders WHERE buyer_txn = ? LIMIT 1").bind(buyerTxn).first(); if (dup) return redirect303("/order/"+dup.id); }
  let id;
  try {
    const renewUuid=UUID_RE.test(String(form.get("renew_uuid")||""))?String(form.get("renew_uuid")).toLowerCase():null; id = await createOrderRow(db, plan, country, buyerTxn, renewUuid); if(cfg.notifyUrl){try{await fetch(cfg.notifyUrl,{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({text:"新订单 "+id+" ¥"+plan.price_cny})})}catch{}}
  } catch (error) {
    throw storageError(error);
  }
  const res = redirect303("/order/" + id);
  const ids = [id, ...parseMyOrders(request).filter((x) => x !== id)].slice(0, 20);
  res.headers.set("Set-Cookie", myOrdersCookie(ids));
  return res;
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
  const head = `<section class="order-detail-card"><div class="order-detail-head"><div><p class="eyebrow">订单</p><h2>${e(order.plan_label)} · ${order.traffic_gb}G / ${order.days}天</h2></div><div class="order-detail-amount"><span>应付金额</span><strong>¥${order.amount_cny}</strong></div></div><dl class="kv-grid">
      <div><dt>状态</dt><dd>${e(orderStatusText(order.status))}</dd></div>
      <div><dt>国家</dt><dd>${e(countryLabel(order.country))}</dd></div>
      ${order.buyer_txn ? `<div><dt>交易单号</dt><dd>${e(order.buyer_txn)}</dd></div>` : ""}
      <div><dt>下单时间</dt><dd>${e(formatBeijing(order.created_ms))}</dd></div>
      ${order.activated_ms ? `<div><dt>开通时间</dt><dd>${e(formatBeijing(order.activated_ms))}</dd></div>` : ""}
      <div><dt>订单号</dt><dd>${e(order.id)}</dd></div>
    </dl></section>`;
  if (order.status === "pending")
    return simplePage("订单待确认", `<section class="order-hero"><div class="order-hero-icon" aria-hidden="true">⏳</div><h2>等待商家确认收款</h2><p>请保留此页面，页面每 10 秒自动刷新；商家确认开通后将自动进入我的流量页，订单、流量与节点都在同一个页面，无需手动刷新。</p><ol class="order-timeline" aria-label="订单进度"><li class="done">✓ 已提交订单</li><li class="now">商家确认收款</li><li>开通并显示节点</li></ol></section>` + head, "'none'", "", "", '<meta http-equiv="refresh" content="10">');
  if (order.status === "rejected")
    return simplePage("订单未通过", `<section class="order-hero"><div class="order-hero-icon" aria-hidden="true">❌</div><h2>订单未通过审核</h2><p>如有疑问请联系商家，并提供下方订单号与交易单号方便核对。</p><p style="margin-top:16px"><a class="btn" href="https://xiluobo.dpdns.org/buy">重新购买</a></p></section>` + head);
  let account = null;
  try {
    account = order.uuid ? await resolveAccount(db, cfg, order.uuid) : null;
  } catch (error) {
    throw storageError(error);
  }
  if (!account) return simplePage("订单已开通", head + `<section><div class="empty-state"><div class="empty-state-icon" aria-hidden="true">⚠️</div><h2>账号未找到</h2><p><small>请联系商家处理。</small></p></div></section>`);
  // 已开通直接显示流量页：订单 + 流量 + 节点一页看完，不再停留在中间页。
  // 待确认页每 10 秒自动刷新，刷新到已开通时即自动跳到流量页。
  const uuid = String(order.uuid || "").toLowerCase();
  if (!UUID_RE.test(uuid)) return simplePage("订单已开通", head + `<section><div class="empty-state"><div class="empty-state-icon" aria-hidden="true">⚠️</div><h2>账号未找到</h2><p><small>请联系商家处理。</small></p></div></section>`);
  if (url.searchParams.get("detail") === "1")
    return simplePage("订单详情", `<section class="order-hero"><div class="order-hero-icon" aria-hidden="true">✅</div><h2>订单已开通</h2><p>流量与节点已生效，打开流量页即可复制节点或扫码导入。</p><ol class="order-timeline" aria-label="订单进度"><li class="done">✓ 已提交订单</li><li class="done">✓ 商家已确认</li><li class="done">✓ 已开通</li></ol></section>` + head + `<section><p><a class="btn" href="/${e(uuid)}#overview">打开我的流量页</a> <a class="btn secondary" href="/${e(uuid)}#orders">返回订单记录</a></p></section>`);
  const res = new Response(null, { status: 302, headers: { Location: "/" + uuid + "#overview", "Cache-Control": "no-store" } });
  const orderIdUpper = String(order.id).toUpperCase();
  const ids = [orderIdUpper, ...parseMyOrders(request).filter((x) => x !== orderIdUpper)].slice(0, 20);
  res.headers.set("Set-Cookie", myOrdersCookie(ids));
  return res;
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
  return simplePage("\u7BA1\u7406\u5458\u767B\u5F55", `<section style="max-width:420px;margin:40px auto"><form method="post" action="login">
  <label>\u7BA1\u7406\u5458\u5BC6\u7801<input type="password" name="password" autocomplete="current-password" required></label>
  <button type="submit" style="margin-top:16px;width:100%">\u767B\u5F55</button></form></section>`);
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
  if (sub === "reminders" && parts[4] === "dismiss" && parts.length === 5) {
    if (request.method !== "POST") return response("Method not allowed", 405, void 0, { Allow: "POST" });
    return adminReminderDismiss(request, db, cfg, url);
  }
  if ((sub === "users" || sub === "orders") && parts.length === 5) {
    if (request.method !== "GET") return response("Method not allowed", 405, void 0, { Allow: "GET" });
    return sub === "users" ? renderAdminUserDetail(db, cfg, parts[4]) : renderAdminOrderDetail(db, cfg, parts[4]);
  }
  if ((sub === "users" || sub === "orders") && parts.length === 4) {
    if (request.method === "GET") {
      let userRows, orderRows;
      try {
        ({ results: userRows } = await db.prepare("SELECT uuid, total_bytes, used_bytes, expires_ms, country, status, created_ms, note FROM users ORDER BY created_ms DESC").bind().all());
        ({ results: orderRows } = await db.prepare("SELECT id, plan_label, traffic_gb, days, price_cny, amount_cny, country, status, buyer_txn, created_ms, activated_ms, uuid FROM orders ORDER BY created_ms DESC").bind().all());
      } catch (error) {
        throw storageError(error);
      }
      return renderAdminUsersOrders(userRows || [], orderRows || [], db, cfg, "/" + cfg.uuid + "/admin/orders");
    }
    if (request.method === "POST") return sub === "users" ? adminUserAction(request, db, cfg, url) : adminOrderAction(request, db, cfg, url);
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
      return renderAdminAudit(rows || [], cfg, db);
    }
    return response("Method not allowed", 405, void 0, { Allow: "GET" });
  }
  return response("Not found", 404);
}
__name(handleAdmin, "handleAdmin");
function statusLabel(status) {
  return { pending: "待处理", active: "已开通", rejected: "已拒绝", disabled: "已停用", approved: "已开通" }[String(status || "")] || String(status || "");
}
__name(statusLabel, "statusLabel");
async function adminUsersSection(rows, db, cfg, orderRows = []) {
  const orderCounts = {}; for (const o of orderRows || []) if (o.uuid) orderCounts[o.uuid] = (orderCounts[o.uuid] || 0) + 1;
  const e = escapeHTML;
  const _b=await db.prepare("SELECT uuid,first_country,last_country FROM user_meta").bind().all().catch(()=>({results:[]}));
  const _bm=new Map((_b.results||[]).map(x=>[x.uuid,x]));
  const enriched = rows.map(r=>{const binding=_bm.get(String(r.uuid))||null;return {...r,spike:false,ipChanged:!!(binding&&binding.first_country&&binding.last_country&&binding.first_country!==binding.last_country),binding};});
  const activeCount = enriched.filter((r) => r.status === "active").length;
  const warnUsers = enriched.filter((r) => r.spike || r.ipChanged);
  const restUsers = enriched.filter((r) => !(r.spike || r.ipChanged));
  const rowHtml = (r) => {
    const total = Number(r.total_bytes), used = Number(r.used_bytes ?? 0);
    const prefix = String(r.uuid).slice(0, 12);
    const warn = [];
    if (r.spike) warn.push("用量激增");
    if (r.ipChanged) warn.push("IP/地区变化" + (r.binding ? `（${r.binding.first_country || "?"}→${r.binding.last_country || "?"}）` : ""));
    const action = r.status === "active"
      ? `<form method="post" action="users" style="display:inline"><input type="hidden" name="prefix" value="${e(prefix)}"><input type="hidden" name="action" value="rotate"><button type="submit">轮换 UUID</button></form> <form method="post" action="users" style="display:inline"><input type="hidden" name="prefix" value="${e(prefix)}"><input type="hidden" name="action" value="disable"><button type="submit" class="secondary">停用</button></form>`
      : `<form method="post" action="users" style="display:inline"><input type="hidden" name="prefix" value="${e(prefix)}"><input type="hidden" name="action" value="enable"><button type="submit">启用</button></form>`;
    return `<tr><td><code>${e(r.uuid)}</code></td><td>${e(countryLabel(r.country))}</td><td class="wrap">${e(r.note || "")}</td><td>${orderCounts[r.uuid] || 0}</td><td>${Number((total / GIB).toFixed(2))}G</td><td>${Number((used / GIB).toFixed(2))}G</td><td>${Number((Math.max(0, total - used) / GIB).toFixed(2))}G</td><td>${e(new Date(Number(r.expires_ms)).toISOString().slice(0, 10))}</td><td><span class="status-chip status-chip--${e(r.status)}">${e(statusLabel(r.status))}</span></td><td>${e(warn.join("；"))}</td><td class="actions"><a class="detail-link" href="users/${e(r.uuid)}">详情</a> ${action}</td></tr>`;
  };
  const table = (list, label) => `<div class="table-wrap" role="region" tabindex="0" aria-label="${label}，可横向滚动"><table class="admin-users-table"><thead><tr><th>UUID</th><th>国家</th><th>备注</th><th>订单数</th><th>额度</th><th>已用</th><th>剩余</th><th>到期</th><th>状态</th><th>提醒</th><th>操作</th></tr></thead><tbody>${list.map(rowHtml).join("")}</tbody></table></div>`;
  const body = enriched.length ? `<section class="admin-section"><h2>客户管理</h2><p class="admin-section-meta">共 ${enriched.length} 位 · 正常 ${activeCount} 位${warnUsers.length ? ` · 需关注 ${warnUsers.length} 位` : ""} · 点「详情」打开新页面看完整信息</p>`
    + (warnUsers.length ? `<h3 class="admin-subhead">需关注客户（${warnUsers.length}）</h3>${table(warnUsers, "需关注客户")}` : "")
    + (restUsers.length ? `<h3 class="admin-subhead">${warnUsers.length ? "其他客户" : "全部客户"}（${restUsers.length}）</h3>${table(restUsers, "客户列表")}` : "")
    + `</section>`
    : `<section class="admin-section"><h2>客户管理</h2><p>暂无用户。</p></section>`;
  const remaining = enriched.reduce((sum, r) => sum + Math.max(0, Number(r.total_bytes) - Number(r.used_bytes ?? 0)), 0);
  return { metrics: [["用户总数", enriched.length], ["正常用户", activeCount], ["剩余总流量", (remaining / GIB).toFixed(2) + " GB"]], body };
}
__name(adminUsersSection, "adminUsersSection");
function adminOrdersSection(rows, path) {
  const e = escapeHTML;
  const pending = rows.filter((r) => r.status === "pending");
  const handled = rows.filter((r) => r.status !== "pending");
  const approvedCount = rows.filter((r) => r.status === "active").length;
  const rowHtml = (r) => {
    const action = r.status === "pending"
      ? `<form method="post" action="${e(path)}" style="display:inline"><input type="hidden" name="id" value="${e(r.id)}"><input type="hidden" name="action" value="approve"><button type="submit">通过</button></form> <form method="post" action="${e(path)}" style="display:inline"><input type="hidden" name="id" value="${e(r.id)}"><input type="hidden" name="action" value="reject"><button type="submit" class="secondary">拒绝</button></form>`
      : `<a href="/order/${e(r.id)}">客户订单页</a>`;
    return `<tr><td><code>${e(r.id)}</code></td><td>${r.uuid ? `<a href="users/${e(r.uuid)}"><code>${e(r.uuid)}</code></a>` : "—"}</td><td>${e(r.plan_label)} · ${r.traffic_gb}G/${r.days}天</td><td>${e(countryLabel(r.country))}</td><td>¥${r.amount_cny}</td><td class="wrap">${e(r.buyer_txn || "")}</td><td><span class="status-chip status-chip--${e(r.status)}">${e(statusLabel(r.status))}</span></td><td>${e(formatBeijing(r.created_ms))}</td><td class="actions"><a class="detail-link" href="orders/${e(r.id)}">详情</a> ${action}</td></tr>`;
  };
  const table = (list, label) => `<div class="table-wrap" role="region" tabindex="0" aria-label="${label}，可横向滚动"><table class="admin-orders-table"><thead><tr><th>订单号</th><th>用户</th><th>套餐</th><th>国家</th><th>金额</th><th>交易单号</th><th>状态</th><th>下单时间</th><th>操作</th></tr></thead><tbody>${list.map(rowHtml).join("")}</tbody></table></div>`;
  const body = rows.length ? `<section class="admin-section"><h2>订单处理</h2><p class="admin-section-meta">待处理 ${pending.length} 单优先处理 · 共 ${rows.length} 单 · 已开通 ${approvedCount} 单 · 点「详情」打开新页面看完整信息</p>`
    + (pending.length ? `<h3 class="admin-subhead">待处理订单（${pending.length}）</h3>${table(pending, "待处理订单")}` : `<p class="admin-clear">✓ 暂无待处理订单</p>`)
    + (handled.length ? `<h3 class="admin-subhead">已处理订单（${handled.length}）</h3>${table(handled, "已处理订单")}` : "")
    + `</section>`
    : `<section class="admin-section"><h2>订单处理</h2><p>暂无订单。</p></section>`;
  const revenue = rows.filter((r) => r.status === "active" || r.status === "approved").reduce((sum, r) => sum + (Number(r.amount_cny) || 0), 0);
  return { metrics: [["订单总数", rows.length], ["待处理", pending.length], ["已开通", approvedCount], ["收入统计", "¥" + revenue.toFixed(2)]], body };
}
__name(adminOrdersSection, "adminOrdersSection");
async function renderAdminUserDetail(db, cfg, uuidRaw) {
  const e = escapeHTML;
  const uuid = String(uuidRaw || "").trim().toLowerCase();
  if (!UUID_RE.test(uuid)) return response("Not found", 404);
  let user, orderRows;
  try {
    user = await db.prepare("SELECT uuid, total_bytes, used_bytes, expires_ms, country, status, created_ms, note FROM users WHERE uuid = ?").bind(uuid).first();
    if (!user) return response("Not found", 404);
    ({ results: orderRows } = await db.prepare("SELECT id, plan_label, traffic_gb, days, amount_cny, country, status, buyer_txn, created_ms, activated_ms, uuid FROM orders WHERE uuid = ? ORDER BY created_ms DESC").bind(uuid).all());
  } catch (error) { throw storageError(error); }
  const orders = orderRows || [];
  const total = Number(user.total_bytes), used = Number(user.used_bytes ?? 0);
  const prefix = uuid.slice(0, 12);
  const binding = await getIpBinding(db, uuid);
  const spike = await isUsageSpike(db, user, cfg.spikeThreshold, cfg.spikeWindowMs);
  const warn = [];
  if (spike) warn.push("用量激增");
  if (binding && binding.first_country && binding.last_country && binding.first_country !== binding.last_country)
    warn.push(`IP/地区变化（${binding.first_country}→${binding.last_country}）`);
  const toggle = user.status === "active"
    ? `<form method="post" action="../users" style="display:inline"><input type="hidden" name="prefix" value="${e(prefix)}"><input type="hidden" name="action" value="disable"><button type="submit" class="secondary">停用</button></form>`
    : `<form method="post" action="../users" style="display:inline"><input type="hidden" name="prefix" value="${e(prefix)}"><input type="hidden" name="action" value="enable"><button type="submit">启用</button></form>`;
  const ordersHtml = orders.length
    ? `<div class="table-wrap" role="region" tabindex="0" aria-label="该客户订单，可横向滚动"><table class="admin-orders-table"><thead><tr><th>订单号</th><th>套餐</th><th>国家</th><th>金额</th><th>交易单号</th><th>状态</th><th>下单时间</th><th>操作</th></tr></thead><tbody>${orders.map((o) => `<tr><td><code>${e(o.id)}</code></td><td>${e(o.plan_label)} · ${o.traffic_gb}G/${o.days}天</td><td>${e(countryLabel(o.country))}</td><td>¥${o.amount_cny}</td><td class="wrap">${e(o.buyer_txn || "")}</td><td>${e(statusLabel(o.status))}</td><td>${e(formatBeijing(o.created_ms))}</td><td class="actions"><a class="detail-link" href="../orders/${e(o.id)}">详情</a></td></tr>`).join("")}</tbody></table></div>`
    : "<p>暂无关联订单。</p>";
  const body = `<a class="back-link" href="../users">← 返回用户与订单</a>
  <section class="admin-section"><h2>客户概览</h2><dl class="summary-strip">
    <div><dt>状态</dt><dd>${e(statusLabel(user.status))}</dd></div>
    <div><dt>剩余流量</dt><dd>${(Math.max(0, total - used) / GIB).toFixed(2)} GB</dd><dd class="sub">总 ${(total / GIB).toFixed(2)} GB · 已用 ${(used / GIB).toFixed(2)} GB</dd></div>
    <div><dt>到期时间</dt><dd>${e(formatBeijing(user.expires_ms))}</dd></div>
    <div><dt>国家</dt><dd>${e(countryLabel(user.country))}</dd></div>
  </dl><div class="detail-actions"><a class="btn" href="/${e(uuid)}">打开客户节点页</a></div></section>
  <section class="admin-section"><h2>客户完整信息</h2><dl class="kv-grid">
    <div><dt>UUID</dt><dd><code>${e(uuid)}</code></dd></div>
    <div><dt>状态</dt><dd>${e(statusLabel(user.status))}</dd></div>
    <div><dt>国家</dt><dd>${e(countryLabel(user.country))}（${e(user.country || "")}）</dd></div>
    <div><dt>备注</dt><dd>${e(user.note || "—")}</dd></div>
    <div><dt>总流量</dt><dd class="big">${(total / GIB).toFixed(2)} GB</dd><dd class="sub">${total} 字节</dd></div>
    <div><dt>已用流量</dt><dd class="big">${(used / GIB).toFixed(2)} GB</dd><dd class="sub">${used} 字节</dd></div>
    <div><dt>剩余流量</dt><dd class="big">${(Math.max(0, total - used) / GIB).toFixed(2)} GB</dd></div>
    <div><dt>到期时间</dt><dd>${e(formatBeijing(user.expires_ms))}</dd></div>
    <div><dt>创建时间</dt><dd>${user.created_ms ? e(formatBeijing(user.created_ms)) : "—"}</dd></div>
    <div><dt>订单数</dt><dd>${orders.length}</dd></div>
    <div><dt>首次 IP / 地区</dt><dd>${e(binding?.first_ip || "—")} / ${e(binding?.first_country || "—")}</dd></div>
    <div><dt>最近 IP / 地区</dt><dd>${e(binding?.last_ip || "—")} / ${e(binding?.last_country || "—")}</dd></div>
    <div><dt>提醒</dt><dd>${e(warn.join("；") || "无")}</dd></div>
  </dl>
  <div class="detail-actions"><a class="btn" href="/${e(uuid)}">打开客户节点页</a>
    <form method="post" action="../users" style="display:inline"><input type="hidden" name="prefix" value="${e(prefix)}"><input type="hidden" name="action" value="rotate"><button type="submit">轮换 UUID</button></form>
    ${toggle}</div></section>
  <section class="admin-section"><h2>客服调整</h2>
    <form class="detail-form" method="post" action="../users"><input type="hidden" name="prefix" value="${e(prefix)}"><input type="hidden" name="action" value="service">
    <label>加流量 GB<input name="add_gb" type="number" step="any" min="0" placeholder="0"></label>
    <label>延期天数<input name="add_days" type="number" step="1" min="0" placeholder="0"></label>
    <label>国家代码<input name="country" value="${e(user.country || "")}" placeholder="US" maxlength="20"></label>
    <label>备注<input name="note" value="${e(user.note || "")}" maxlength="200"></label>
    <p style="margin-top:16px"><button type="submit">保存调整</button></p></form></section>
  <section class="admin-section"><h2>关联订单</h2>${ordersHtml}</section>
  <section class="admin-section danger-zone"><h2>删除客户</h2><p><small>删除后该客户节点立即失效，关联订单记录保留。</small></p>
    <form method="post" action="../users"><input type="hidden" name="prefix" value="${e(prefix)}"><input type="hidden" name="action" value="delete"><button type="submit" class="danger">确认删除该用户</button></form></section>`;
  return adminPage("客户详情", "users", body, cfg, await adminCountryNotice(db, cfg));
}
__name(renderAdminUserDetail, "renderAdminUserDetail");
async function renderAdminOrderDetail(db, cfg, orderId) {
  const e = escapeHTML;
  let order;
  try { order = await getOrder(db, String(orderId || "").trim()); } catch (error) { throw storageError(error); }
  if (!order) return response("Not found", 404);
  const orderPath = "/" + cfg.uuid + "/admin/orders";
  const decide = order.status === "pending"
    ? `<form method="post" action="${e(orderPath)}" style="display:inline"><input type="hidden" name="id" value="${e(order.id)}"><input type="hidden" name="action" value="approve"><button type="submit">通过并开通</button></form>
       <form method="post" action="${e(orderPath)}" style="display:inline"><input type="hidden" name="id" value="${e(order.id)}"><input type="hidden" name="action" value="reject"><button type="submit" class="secondary">拒绝</button></form>`
    : "";
  const decision = order.status === "pending" ? `<section class="admin-section decision-panel"><h2>待处理：核对收款后决定</h2><dl class="decision-grid">
    <div><dt>应付金额</dt><dd>¥${order.amount_cny}</dd></div>
    <div><dt>交易单号</dt><dd>${e(order.buyer_txn || "—")}</dd></div>
    <div><dt>套餐</dt><dd>${e(order.plan_label)} · ${order.traffic_gb}G / ${order.days}天</dd></div>
    <div><dt>国家</dt><dd>${e(countryLabel(order.country))}</dd></div>
  </dl><div class="decision-actions">${decide}</div></section>` : "";
  const body = `<a class="back-link" href="../orders">← 返回用户与订单</a>
  ${decision}
  <section class="admin-section"><h2>订单完整信息</h2><dl class="kv-grid">
    <div><dt>订单号</dt><dd><code>${e(order.id)}</code></dd></div>
    <div><dt>状态</dt><dd>${e(statusLabel(order.status))}</dd></div>
    <div><dt>套餐</dt><dd>${e(order.plan_label)} · ${order.traffic_gb}G / ${order.days}天</dd></div>
    <div><dt>国家</dt><dd>${e(countryLabel(order.country))}（${e(order.country || "")}）</dd></div>
    <div><dt>套餐价</dt><dd>¥${order.price_cny}</dd></div>
    <div><dt>应付金额</dt><dd class="big">¥${order.amount_cny}</dd></div>
    <div><dt>交易单号</dt><dd>${e(order.buyer_txn || "—")}</dd></div>
    <div><dt>下单时间</dt><dd>${e(formatBeijing(order.created_ms))}</dd></div>
    <div><dt>开通时间</dt><dd>${order.activated_ms ? e(formatBeijing(order.activated_ms)) : "—"}</dd></div>
    <div><dt>用户 UUID</dt><dd>${order.uuid ? `<code>${e(order.uuid)}</code>` : "—"}</dd></div>
  </dl>
  <div class="detail-actions"><a class="btn" href="/order/${e(order.id)}">打开客户订单页</a>
    ${order.uuid ? `<a class="btn secondary" href="../users/${e(order.uuid)}">客户详情</a><a class="btn secondary" href="/${e(order.uuid)}">客户节点页</a>` : ""}</div></section>
  <section class="admin-section danger-zone"><h2>删除订单</h2><p><small>只删订单记录，不删除已开通的客户账号。</small></p>
    <form method="post" action="${e(orderPath)}"><input type="hidden" name="id" value="${e(order.id)}"><input type="hidden" name="action" value="delete"><button type="submit" class="danger">确认删除该订单</button></form></section>`;
  return adminPage("订单详情", "users", body, cfg, await adminCountryNotice(db, cfg));
}
__name(renderAdminOrderDetail, "renderAdminOrderDetail");
async function renderAdminUsersOrders(userRows, orderRows, db, cfg, orderPath) {
  const users = await adminUsersSection(userRows, db, cfg, orderRows);
  const orders = adminOrdersSection(orderRows, orderPath);
  return adminPage("\u7528\u6237\u4E0E\u8BA2\u5355", "users", adminMetrics([...orders.metrics, ...users.metrics]) + orders.body + users.body, cfg, await adminCountryNotice(db, cfg));
}
__name(renderAdminUsersOrders, "renderAdminUsersOrders");
async function renderAdminUsers(rows, db, cfg) {
  const section = await adminUsersSection(rows, db, cfg);
  return adminPage("\u7528\u6237\u4E0E\u8BA2\u5355", "users", adminMetrics(section.metrics) + section.body, cfg, await adminCountryNotice(db, cfg));
}
__name(renderAdminUsers, "renderAdminUsers");
function renderAdminOrders(rows, path, cfg) {
  const section = adminOrdersSection(rows, path);
  return adminPage("\u7528\u6237\u4E0E\u8BA2\u5355", "users", adminMetrics(section.metrics) + section.body, cfg);
}
__name(renderAdminOrders, "renderAdminOrders");
async function renderAdminNodes(db, cfg) {
  const e = escapeHTML;
  const health = await getNodeHealth(db, cfg, cfg.nodes);
  const rows = cfg.nodes.map((n) => ({ node: n, row: health.get(nodeHealthKey(n)) }));
  const fresh = rows.filter((r) => r.row && Date.now() - Number(r.row.checked_ms) <= HEALTH_STALE_MS);
  const body = `<section class="admin-section"><h2>\u8282\u70B9\u5065\u5EB7</h2><div class="table-wrap" role="region" tabindex="0" aria-label="\u6570\u636E\u8868\u683C"><table class="admin-nodes-table"><tr><th>\u8282\u70B9</th><th>\u56FD\u5BB6</th><th>\u5065\u5EB7\u72B6\u6001</th></tr>${rows.map(({ node, row }) => `<tr><td>${e(node.name)}</td><td>${e(countryLabel(node.country))}</td><td>${healthLine(row, { counts: true })}</td></tr>`).join("")}</table></div></section>`;
  return adminPage("\u8282\u70B9\u5065\u5EB7", "nodes", adminMetrics([
    ["\u8282\u70B9\u603B\u6570", rows.length],
    ["24 \u5C0F\u65F6\u5185\u6B63\u5E38", fresh.filter((r) => r.row.status === "ok").length],
    ["24 \u5C0F\u65F6\u5185\u5F02\u5E38", fresh.filter((r) => r.row.status === "fail").length]
  ]) + body, cfg, await adminCountryNotice(db, cfg));
}
__name(renderAdminNodes, "renderAdminNodes");
async function renderAdminAudit(rows, cfg, db = null) {
  const e = escapeHTML;
  const body = rows.length ? `<section class="admin-section"><h2>\u6700\u8FD1 100 \u6761\u8BB0\u5F55</h2><div class="table-wrap" role="region" tabindex="0" aria-label="\u6570\u636E\u8868\u683C"><table class="admin-audit-table"><tr><th>\u65F6\u95F4</th><th>\u4E8B\u4EF6</th><th>UUID</th><th>\u8BE6\u60C5</th><th>IP</th></tr>${rows.map((r) => `<tr><td>${e(new Date(Number(r.ts)).toISOString().slice(0, 19).replace("T", " "))}</td><td>${e(r.kind)}</td><td>${r.uuid ? "<code>" + e(r.uuid) + "</code>" : ""}</td><td class="wrap">${e(r.detail || "")}</td><td>${e(r.ip || "")}</td></tr>`).join("")}</table></div></section>` : `<section class="admin-section"><p>\u6682\u65E0\u5BA1\u8BA1\u8BB0\u5F55\u3002</p></section>`;
  return adminPage("\u5BA1\u8BA1\u65E5\u5FD7", "audit", adminMetrics([["\u8BB0\u5F55\u6570", rows.length], ["\u663E\u793A\u8303\u56F4", "\u6700\u8FD1 100 \u6761"]]) + body, cfg, db ? await adminCountryNotice(db, cfg) : "");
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
      <p><small>\u8BF7\u628A\u65B0 UUID / \u8282\u70B9\u9875\u53D1\u7ED9\u4E70\u5BB6\u3002\u5237\u65B0\u6B64\u9875\u4F1A\u518D\u6B21\u8F6E\u6362\u3002</small></p><p><a href="users">\u8FD4\u56DE\u7528\u6237\u4E0E\u8BA2\u5355</a></p>`);
    }
    if (action === "service") {
      const addGb = Number(form.get("add_gb") || 0);
      const addDays = Number(form.get("add_days") || 0);
      if (!Number.isFinite(addGb) || addGb < 0 || addGb > 100000) throw new PublicError("加流量 GB 无效", 400);
      if (!Number.isInteger(addDays) || addDays < 0 || addDays > 36500) throw new PublicError("延期天数无效", 400);
      const countryRaw = String(form.get("country") || "").trim();
      const country = countryRaw ? resolveCountry(countryRaw).code : "";
      if (countryRaw && !country) throw new PublicError("国家代码无效", 400);
      const note = String(form.get("note") || "").trim().slice(0, 200);
      const cur = await db.prepare("SELECT total_bytes, expires_ms, country FROM users WHERE uuid = ?").bind(uuid).first();
      if (!cur) throw new PublicError("User not found", 404);
      const newTotal = Math.max(0, Number(cur.total_bytes || 0) + Math.round(addGb * GIB));
      const baseExpiry = Math.max(Number(cur.expires_ms || 0), addDays ? Date.now() : 0);
      const newExpiry = addDays ? baseExpiry + addDays * 864e5 : Number(cur.expires_ms || 0);
      await db.prepare("UPDATE users SET total_bytes = ?, expires_ms = ?, country = ?, note = ? WHERE uuid = ?").bind(newTotal, newExpiry, country || cur.country || "", note, uuid).first();
      await auditLog(db, "service", uuid, `add_gb=${addGb} add_days=${addDays} country=${country || cur.country || ""} note=${note}`, ip);
    } else if (action === "delete") {
      await deleteUserAccount(db, uuid, cfg.uuid);
      await auditLog(db, "delete_user", uuid, "user and linked orders/traffic/meta/rotation deleted by admin; UUID revoked", ip);
    } else if (action === "disable" || action === "enable") {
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
    } else if (action === "delete") {
      if (!id) throw new PublicError("Order id required", 400);
      await db.prepare("DELETE FROM orders WHERE id = ?").bind(id).first();
      await auditLog(db, "delete_order", "", "order " + id + " deleted by admin", ip);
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
  let chain = Promise.resolve(), expiryTimer, idleTimer, accountTimer;
  let lastAccountCheck = 0, accountCheck = null;
  const abort = new AbortController();
  let account = null, effCfg = cfg, ledger = null, connId = null, lastSeenUpdate = 0;
  function stop(code = 1e3, reason = "Connection closed") {
    if (stopped) return;
    stopped = true;
    try {
      clearTimeout(expiryTimer);
      clearTimeout(idleTimer);
      clearTimeout(accountTimer);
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
  // A deleted/disabled customer must lose already-open tunnels too, not
  // just new connections: re-check the users row in D1 every few seconds
  // (and on traffic via authorize) and drop the tunnel if it is gone.
  async function revalidateAccount(force = false) {
    if (!account || account.source !== "user") return;
    const now = Date.now();
    if (!force && now - lastAccountCheck < 5e3) return;
    if (accountCheck) return accountCheck;
    lastAccountCheck = now;
    accountCheck = (async () => {
      let resolved;
      try {
        resolved = await resolveAccount(db, cfg, account.uuid);
      } catch (error) {
        throw storageError(error);
      }
      if (!resolved) throw new PublicError("Invalid user", 403);
      if (resolved.status !== "active") throw new PublicError("Account disabled", 403);
      const usage = accountUsage(resolved);
      if (usage.expired) throw new PublicError("Subscription expired", 403);
      if (usage.exhausted) throw new PublicError("Quota exhausted", 403);
      account = resolved;
      effCfg = { ...effCfg, total: resolved.total, expires: resolved.expires };
      if (ledger) {
        ledger.cfg.total = resolved.total;
        ledger.cfg.expires = resolved.expires;
      }
    })();
    try {
      await accountCheck;
    } finally {
      accountCheck = null;
    }
  }
  __name(revalidateAccount, "revalidateAccount");
  function scheduleAccountCheck() {
    try {
      clearTimeout(accountTimer);
      accountTimer = setTimeout(() => {
        if (stopped) return;
        revalidateAccount(true).then(() => {
          if (!stopped) scheduleAccountCheck();
        }).catch(fail);
      }, 3e4);
    } catch {
    }
  }
  __name(scheduleAccountCheck, "scheduleAccountCheck");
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
    await revalidateAccount();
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
      while(ws.bufferedAmount>1048576) await new Promise(r=>setTimeout(r,50)); ws.send(framed);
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
      // v62：隧道出站用 effectiveConfig 的反代列表（客户所选国家自动分配、UUID 轮转顺序），
      // 不再用全局主 proxyip；按轮转顺序逐个故障切换。
      const proxies = effCfg?.proxies || cfg.proxies || [];
      if (stopped || !proxies.length) throw error;
      let lastError = error;
      let connected = false;
      for (const p of proxies) {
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
        lastAccountCheck = Date.now();
        effCfg = effectiveConfig(cfg, account);
        ledger = new UsageLedger(db, effCfg, account.used, { onFlushError: /* @__PURE__ */ __name((error) => fail(error), "onFlushError") });
        scheduleExpiry();
        if (account.source === "user") scheduleAccountCheck();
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
var qrSvgSeq = 0;
function qrToSVG(text, px = 220) {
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
  const gid = "qr-grad-" + (++qrSvgSeq);
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${px}" height="${px}" viewBox="0 0 ${total} ${total}" shape-rendering="crispEdges" aria-hidden="true" focusable="false"><defs><linearGradient id="${gid}" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#1d4ed8"/><stop offset="1" stop-color="#6d28d9"/></linearGradient></defs><rect width="${total}" height="${total}" rx="2" fill="#fff"/><path d="${path}" fill="url(#${gid})"/></svg>`;
}
__name(qrToSVG, "qrToSVG");
function nodeQrCard(name, uri) {
  let svg;
  try {
    svg = qrToSVG(uri, 220);
  } catch {
    return "";
  }
  const e = escapeHTML;
  return `<div class="node-qr"><div class="node-qr-head"><span class="node-qr-mark" aria-hidden="true">🌐</span><span><strong>全球优选节点</strong><small>${e(name)}</small></span></div><div class="node-qr-img" role="img" aria-label="${e(name)} 节点二维码">${svg}</div><p class="node-qr-hint">📷 打开客户端扫码导入<br><small>扫码失败时，复制节点链接手动导入</small></p></div>`;
}
__name(nodeQrCard, "nodeQrCard");
function renderPage(cfg, usage, origin, displayNodes, statusOverride = null, account = null, health = null, orders = [], buyAvailability = null) {
  const nonce = crypto.randomUUID().replaceAll("-", "");
  const e = escapeHTML;
  const status = statusOverride || (usage.expired ? "\u5DF2\u5230\u671F" : usage.exhausted ? "\u6D41\u91CF\u5DF2\u7528\u5C3D" : "\u53EF\u7528");
  const statusClass = statusOverride || usage.expired || usage.exhausted ? "status-pill status-pill--warning" : "status-pill";
  const host = new URL(origin).hostname;
  const locked = Boolean(statusOverride || usage.expired || usage.exhausted || (account && account.status && account.status !== "active"));
  const nodeFields = locked ? [] : (displayNodes || directNodes(cfg, cfg.nodes)).map((n) => ({
    name: n.name,
    uri: vlessURI(cfg, host, n),
    health: healthLine(health?.get(nodeHealthKey(n)))
  }));
  const copyField = /* @__PURE__ */ __name((id, label, value, hideLabel = false) => '<div class="copy-item"><label' + (hideLabel ? ' class="sr-only"' : '') + ' for="' + e(id) + '">' + e(label) + '</label><div class="copy-row"><input id="' + e(id) + '" readonly spellcheck="false" value="' + e(value) + '"><button type="button" data-copy="' + e(id) + '" aria-label="\u590D\u5236' + e(label) + '">\u590D\u5236</button></div></div>', "copyField");
  const backupLeft = cfg.nodeRemaining ?? 0;
  const rotateHtml = !locked && account?.source === "user" && cfg.nodeTotal ? '<div class="node-rotate' + (backupLeft > 0 ? ' node-rotate--has-backup' : ' node-rotate--no-backup') + '"><div class="rotate-head"><strong>节点不顺畅？申请轮换</strong><span class="rotate-backup' + (backupLeft > 0 ? ' rotate-backup--hot' : ' rotate-backup--empty') + '" role="status">' + (backupLeft > 0 ? '备用 ' + backupLeft + ' 条 · 可轮换' : '备用 0 条 · 已用完') + '</span></div><p class="helper">轮换同时更换 UUID，旧节点链接立即作废；跳转后请收藏新页面。</p>' + ((cfg.nodeRemaining ?? 0) > 0 ? '<form class="rotate-form" method="post" action="' + e(origin + "/" + cfg.uuid + "/rotate-node") + '"><button type="submit" onclick="return confirm(this.dataset.msg)" data-msg="轮换后旧链接立即作废，确认？">申请轮换节点</button></form>' : '<p class="helper">备用节点已用完，请联系商家。</p>') + '</div>' : "";
  const nodesHtml = locked ? '<div class="locked-card"><p class="locked-icon" aria-hidden="true">🔒</p><h3>节点订阅信息已锁定</h3><p class="helper">付款开通 / 续费后显示节点订阅信息。当前状态：' + e(status) + '，开通后刷新本页即可查看节点列表与复制链接。</p><p><a class="locked-btn" href="#buy">去购买 / 续费</a> <a class="locked-btn locked-btn--ghost" href="https://xiluobo.dpdns.org/buy">打开购买页</a></p></div>' : nodeFields.length ? nodeFields.map(
    (f, i) => { const qr = nodeQrCard(f.name, f.uri); const copy = copyField("nuri-" + i, i === 0 ? "节点链接" : f.name, f.uri, i !== 0); if (i === 0 && rotateHtml) return '<article class="node-card node-card--wide"><div class="node-card-head"><h3>' + e(f.name) + '</h3><span class="status-pill">在线</span></div><div class="' + (qr ? "node-main" : "node-main node-main--noqr") + '">' + qr + '<div class="node-side"><div class="node-import"><h4>导入节点</h4><p class="helper">扫左侧二维码，或复制链接在客户端手动导入。</p>' + copy + f.health + '</div>' + rotateHtml + "</div></div></article>"; return '<article class="node-card"><div class="node-card-head"><h3>' + e(f.name) + '</h3><span class="status-pill">在线</span></div>' + qr + copy + f.health + "</article>"; }
  ).join("") : '<p class="helper">\u8BE5\u56FD\u5BB6\u6682\u65E0\u53EF\u7528\u8282\u70B9\uFF0C\u8BF7\u8054\u7CFB\u5546\u5BB6\u3002</p>';
  const buyCountries = buyAvailability || countryAvailability(cfg.nodes, health, cfg.proxyipsByCountry);
  const buyCountryCode = String(account?.country || "").trim().toUpperCase();
  const buySelectedCountry = buyCountries.some((c) => c.code === buyCountryCode && !c.soldOut) ? buyCountryCode : "";
  const buyPlanTags = ["⚡体验卡","🎬流媒体","🤖AI解锁","⭐推荐 🎬流媒体+🤖AI","⚡高速大流量","📅长效优惠","👑全年高速"];
  const buyPlanOptions = (cfg.plans || []).map((pl, i) => `<label class="plan-card${i === 3 ? " plan-card--hot" : ""}">${i === 3 ? '<span class="plan-badge">推荐</span>' : ""}<input type="radio" name="plan" value="${i}"${i === 0 ? " checked" : ""} aria-label="${e(pl.label)} ${pl.traffic_gb}G ${pl.days}天 ¥${pl.price_cny}"><span class="plan-name">${e(pl.label)}</span><span class="plan-traffic">${pl.traffic_gb}<small> GB</small></span><span class="plan-meta">有效期 ${pl.days} 天 · 约 ¥${pl.traffic_gb ? (pl.price_cny / pl.traffic_gb).toFixed(2) : pl.price_cny}/GB</span><span><small class="plan-tag">${buyPlanTags[i] || "⚡高速线路"}</small></span><span class="plan-price">¥${pl.price_cny}<small> / ${pl.days}天</small></span></label>`).join("");
  const buyCountryOptions = countryTilesHtml(buyCountries, buySelectedCountry, "renew-country");
  const buyCountryHint = countrySoldOutHintHtml(buyCountries, buyCountryCode);
  const buyQr = `<div class="qr-grid" aria-label="选择支付方式"><article class="qr-card"><h3>支付宝</h3><img src="/payment-qr/alipay.jpg" alt="支付宝收款码"></article><article class="qr-card"><h3>微信支付</h3><img src="/payment-qr/wechat.jpg" alt="微信支付收款码"></article></div>` + (cfg.payQrUrl ? `<div class="qr qr-extra"><h3>备用收款码</h3><img src="${e(cfg.payQrUrl)}" alt="备用收款码"></div>` : "");
  const buyTurnstile = cfg.turnstileSiteKey ? `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer><\/script><div class="cf-turnstile" data-sitekey="${e(cfg.turnstileSiteKey)}"></div>` : "";
  const buySection = buyCountries.length && (cfg.plans || []).length ? `<section id="buy" aria-labelledby="buy-heading"><div class="section-heading"><div><p class="eyebrow">💳 购买流量</p><h2 id="buy-heading">续费 / 购买流量</h2></div><p class="section-lead">先选国家，再选套餐，扫码付款后提交订单，商家确认后开通。国家不加价。</p></div><form class="checkout-form" method="post" action="/buy/order"><input type="hidden" name="renew_uuid" value="${e(account?.uuid||"")}"><div class="step-block step-block--country country-banner"><h3 class="step-title"><span class="step-no">1</span>选择国家</h3><div class="country-field"><div class="country-label"><span class="country-label-title" id="renew-country-label">节点国家</span><span>先选国家 · 节点按此生成 · 国家不加价</span></div>${buyCountryOptions}${buyCountryHint}</div></div><div class="checkout-layout"><div class="checkout-main"><div class="step-block"><h3 class="step-title"><span class="step-no">2</span>选择套餐</h3><div class="plan-grid">${buyPlanOptions}</div></div></div><aside class="checkout-side" aria-label="付款与提交">${orderSummaryHtml(cfg.plans || [], 0, Boolean(buySelectedCountry))}<h3 class="step-title"><span class="step-no">3</span>扫码付款</h3><p class="helper">请按所选套餐金额扫码付款，支付宝或微信任选其一。手机上长按保存图片→打开支付宝/微信→扫一扫→相册。流量与有效期自商家确认开通时起算。</p>${buyQr}<h3 class="step-title"><span class="step-no">4</span>填写交易单号</h3><label class="buy-label">交易单号（必填）<input name="buyer_txn" inputmode="numeric" style="font-size:16px" maxlength="128" autocomplete="off" required placeholder="填写微信/支付宝付款后的单号"></label>${buyTurnstile}<button class="buy-submit" type="submit">我已付款，提交订单</button><ul class="assurance"><li>✓ 提交后进入待确认页，开通自动显示节点</li><li>✓ 订单记录保存在本浏览器 90 天</li></ul></aside></div></form><div class="trust-grid trust-grid--after" aria-label="服务保障"><div class="trust-item"><span class="trust-icon" aria-hidden="true">🚀</span><span><strong>即时开通</strong><small>付款提交单号，商家确认后快速开通</small></span></div><div class="trust-item"><span class="trust-icon" aria-hidden="true">🎬</span><span><strong>流媒体解锁</strong><small>Netflix / YouTube 等流媒体流畅观看</small></span></div><div class="trust-item"><span class="trust-icon" aria-hidden="true">🤖</span><span><strong>AI 解锁</strong><small>ChatGPT 等 AI 服务稳定访问</small></span></div><div class="trust-item"><span class="trust-icon" aria-hidden="true">🛡️</span><span><strong>售后保障</strong><small>节点异常可联系商家处理，国家不加价</small></span></div></div></section>` : `<section id="buy" aria-labelledby="buy-heading"><div class="section-heading"><div><p class="eyebrow">💳 购买流量</p><h2 id="buy-heading">续费 / 购买流量</h2></div></div><p class="helper">暂无可选套餐或国家，请稍后再试或联系商家。</p></section>`;
  const capBadges = '<div class="cap-row" aria-label="节点能力"><span class="cap">🎬流媒体解锁</span><span class="cap">🤖AI解锁</span><span class="cap">⚡高速线路</span><span class="cap">🌍全球节点</span><span class="cap">📶延迟优化</span></div>';
  const orderDetailHref = (orders || []).length ? "/order/" + e(orders[0].id) + "?detail=1" : "#buy";
  const sortedOrders = [...(orders || [])].sort((a, b) => ((a.status === "pending" ? 0 : 1) - (b.status === "pending" ? 0 : 1)) || ((b.created_ms || 0) - (a.created_ms || 0)));
  const pendingOrders = sortedOrders.filter((o) => o.status === "pending").length;
  const ordersHtml = '<section id="orders" aria-labelledby="orders-heading"><div class="section-heading"><div><p class="eyebrow">🧾 我的订单</p><h2 id="orders-heading">订单记录</h2></div><div class="orders-head-side"><span class="helper">共 ' + sortedOrders.length + ' 单' + (pendingOrders ? ' · 待确认 ' + pendingOrders + ' 单' : '') + '</span><a class="order-detail-link" href="' + orderDetailHref + '">订单详情 →</a></div></div>'
    + (sortedOrders.length ? '<div class="order-list">' + sortedOrders.map((o) => {
        const status = orderStatusText(o.status);
        const statusClass = o.status === "pending" ? "order-status order-status--pending" : "order-status";
        let action = "";
        if (o.status === "pending") action = '<a class="order-action" href="/order/' + e(o.id) + '">等待开通 / 查看订单</a>';
        else if ((o.status === "active" || o.status === "approved") && o.uuid && UUID_RE.test(String(o.uuid).toLowerCase()) && String(o.uuid).toLowerCase() !== String(cfg.uuid).toLowerCase())
          action = '<a class="order-action order-action--ghost" href="/' + e(String(o.uuid).toLowerCase()) + '#overview">打开该订单流量页</a>';
        else if (o.status === "active" || o.status === "approved") action = '<span class="helper">当前账号订单</span>';
        return '<article class="order-card"><div class="order-head"><h3>' + e(o.plan_label) + ' · ' + Number(o.traffic_gb) + 'G / ' + Number(o.days) + '天</h3><span class="' + statusClass + '">' + e(status) + '</span><strong class="order-amount">¥' + Number(o.amount_cny) + '</strong></div>'
      + '<dl class="order-meta-grid"><div><dt>国家</dt><dd>' + e(countryLabel(o.country)) + '</dd></div>'
      + '<div><dt>下单</dt><dd>' + e(formatBeijing(o.created_ms)) + '</dd></div>'
      + (o.activated_ms ? '<div><dt>开通</dt><dd>' + e(formatBeijing(o.activated_ms)) + '</dd></div>' : '')
      + (o.buyer_txn ? '<div><dt>交易单号</dt><dd>' + e(o.buyer_txn) + '</dd></div>' : '')
      + '</dl><div class="order-foot"><span class="order-id">订单号 ' + e(String(o.id).slice(0, 10)) + '…' + e(String(o.id).slice(-6)) + '</span>' + action + '</div></article>';
      }).join("") + '</div>'
      : '<p class="helper">暂无订单记录。购买开通后，订单会显示在这里。</p><p><a class="locked-btn" href="#buy">去购买流量</a></p>')
    + '<p class="helper" style="margin-top:12px">订单记录保存在本浏览器 90 天；换设备请收藏本页链接。</p></section>';

  // v48 板块拆分：概览 = 主指标 + 决策栏；页头只做身份识别；公告无内容不占位。
  const remainingPct = cfg.total ? Math.max(0, Math.min(100, usage.remaining / cfg.total * 100)) : 0;
  const lowTraffic = !locked && cfg.total > 0 && usage.remaining / cfg.total <= 0.2;
  const lowTime = !locked && usage.remainingDays <= 3;
  const nextAction = locked
    ? { href: "#buy", label: "立即续费开通", note: "当前状态：" + status + "，续费开通后节点恢复显示。", altHref: "#orders", altLabel: "我的订单" }
    : (lowTraffic || lowTime)
      ? { href: "#buy", label: "续费避免中断", note: lowTraffic ? "剩余流量已不足 20%，建议提前续费。" : "剩余时间不足 3 天，建议提前续费。", altHref: "#nodes", altLabel: "查看我的节点" }
      : { href: "#nodes", label: "查看 / 复制我的节点", note: "账号可用，节点在下方板块扫码或复制导入。", altHref: "#buy", altLabel: "续费 / 购买流量" };
  const progressColor = cfg.total && usage.remaining / cfg.total <= 0.05 ? "#DC2626" : cfg.total && usage.remaining / cfg.total <= 0.2 ? "#D97706" : "#2563EB";
  const matchedPlan = (cfg.plans || []).find((pl) => Math.abs(Number(pl.traffic_gb) * GIB - cfg.total) < GIB / 2);
  const totalDays = matchedPlan ? Number(matchedPlan.days) : Math.max(usage.remainingDays, 1);
  const timePct = Math.max(0, Math.min(100, totalDays ? usage.remainingDays / totalDays * 100 : 0));
  const trafficLevel = remainingPct <= 5 ? " orb--danger" : remainingPct <= 20 ? " orb--warning" : "";
  const timeLevel = usage.remainingDays <= 1 ? " orb--danger" : usage.remainingDays <= 3 ? " orb--warning" : "";
  const overviewHtml = '<section id="overview" class="summary-card" aria-labelledby="usage-title"><div class="section-heading"><div><p class="eyebrow">📊 账号概览</p><h2 id="usage-title">流量与有效期</h2></div><span class="' + statusClass + '">' + e(status) + '</span></div>'
    + '<div class="overview-layout"><div class="overview-main overview-orbs" role="group" aria-label="剩余流量与剩余有效期">'
    + '<figure class="orb-wrap"><div class="orb orb--traffic' + trafficLevel + '" style="--fill:' + remainingPct.toFixed(1) + '%" role="img" aria-label="剩余流量 ' + (usage.remaining / GIB).toFixed(2) + ' GB，剩余 ' + remainingPct.toFixed(0) + '%"><span class="orb-liquid" aria-hidden="true"></span><span class="orb-shine" aria-hidden="true"></span><span class="orb-text"><small>剩余流量</small><strong>' + (usage.remaining / GIB).toFixed(2) + '<em> GB</em></strong><small>剩余 ' + remainingPct.toFixed(0) + '%</small></span></div><figcaption>已用 ' + (usage.used / GIB).toFixed(2) + ' / 总 ' + (cfg.total / GIB).toFixed(2) + ' GB</figcaption></figure>'
    + '<figure class="orb-wrap"><div class="orb orb--time' + timeLevel + '" style="--fill:' + timePct.toFixed(1) + '%" role="img" aria-label="剩余有效期 ' + usage.remainingDays.toFixed(1) + ' 天，到期 ' + e(new Date(cfg.expires).toISOString().slice(0, 10)) + '"><span class="orb-liquid" aria-hidden="true"></span><span class="orb-shine" aria-hidden="true"></span><span class="orb-text"><small>剩余有效期</small><strong>' + usage.remainingDays.toFixed(1) + '<em> 天</em></strong><small>' + e(new Date(cfg.expires).toISOString().slice(0, 10)) + ' 到期</small></span></div><figcaption>有效期自开通时起算</figcaption></figure>'
    + '<label class="sr-only" for="usage-progress">流量使用进度</label><progress id="usage-progress" class="usage-progress sr-only" style="accent-color:' + progressColor + '" max="' + Math.max(cfg.total, 1) + '" value="' + Math.min(usage.used, cfg.total) + '" aria-label="流量使用情况"></progress>'
    + '<p class="helper orb-note">额度按实际转发的有效载荷统计，整个账号共用。</p></div>'
    + '<aside class="overview-side" aria-label="到期与下一步"><dl class="overview-facts">'
    + '<div><dt>到期时间</dt><dd>' + e(new Date(cfg.expires).toISOString().slice(0, 10)) + '</dd><dd class="sub">剩余 ' + usage.remainingDays.toFixed(1) + ' 天</dd></div>'
    + '<div><dt>节点国家</dt><dd>' + e(normalizeCountryLabel(cfg.country)) + '</dd></div></dl>'
    + '<p class="next-note">' + e(nextAction.note) + '</p><a class="next-cta" href="' + nextAction.href + '">' + e(nextAction.label) + '</a>'
    + '<a class="next-link" href="' + nextAction.altHref + '">' + e(nextAction.altLabel) + '</a></aside></div></section>';
  const headerHtml = '<header class="topbar"><a class="brand" href="#overview">全球优选节点</a><nav aria-label="用户导航"><a href="#overview">概览</a><a href="#buy">购买流量</a><a href="#nodes">我的节点</a><a href="#orders">我的订单</a></nav></header>'
    + '<header class="panel-header page-header"><div class="page-brand"><span class="brand-logo" aria-hidden="true">🌐</span><div><p class="eyebrow">全球优选节点 · 服务面板</p><h1>' + e(normalizeCountryLabel(cfg.country)) + '</h1></div><span class="' + statusClass + '">' + e(status) + '</span></div><div class="header-side">' + capBadges + '</div></header>'
    + (cfg.announcement ? '<aside class="announcement" aria-label="服务公告"><strong>公告</strong><p>' + e(cfg.announcement) + '</p></aside>' : '');
  const nodesSummary = locked ? e(status) : nodeFields.length + ' 条节点' + (account?.source === "user" && cfg.nodeTotal ? ' · <span class="backup-highlight' + (backupLeft > 0 ? '' : ' backup-highlight--empty') + '">' + (backupLeft > 0 ? '备用 ' + backupLeft + ' 条可用' : '备用 0 条') + '</span>' : '');
  const nodesHeadingHtml = '<section id="nodes" aria-labelledby="nodes-heading"><div class="section-heading"><div><p class="eyebrow">📡 节点列表</p><h2 id="nodes-heading">直接节点</h2></div><div class="nodes-head-side"><span class="nodes-summary">' + nodesSummary + '</span><p class="section-lead">按账号国家生成，请像密码一样保管。</p></div></div><div class="node-grid">';
  const v48Css = "/* v48 板块拆分重排：概览主指标+决策栏/节点先导入后轮换/购买摘要/订单分区（配色沿用 v46） */"
    + ".overview-layout{display:grid;grid-template-columns:minmax(0,1.5fr) minmax(260px,.9fr);gap:20px;align-items:stretch}"
    + ".overview-main{min-width:0;padding:18px;border:1px solid #dbeafe;border-radius:14px;background:linear-gradient(145deg,#eff6ff,#f5f3ff)}"
    + ".overview-label{display:block;color:#526273;font-size:.82rem;font-weight:700}"
    + ".overview-remaining{display:block;margin:4px 0 6px;font-size:clamp(2rem,5vw,2.8rem);line-height:1.1;letter-spacing:-.03em}"
    + ".overview-remaining small{font-size:1rem;color:#526273}"
    + ".overview-sub{display:flex;flex-wrap:wrap;gap:6px 18px;margin:0 0 8px;color:#526273;font-size:.88rem;font-weight:600}"
    + ".overview-side{display:flex;flex-direction:column;gap:12px;min-width:0;padding:18px;border:1px solid #e1e8f0;border-radius:14px;background:#f8fafc}"
    + ".overview-facts{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin:0}"
    + ".overview-facts dt{color:#64748b;font-size:.78rem;font-weight:700;margin-bottom:3px}"
    + ".overview-facts dd{margin:0;font-weight:750;overflow-wrap:anywhere}"
    + ".overview-facts dd.sub{color:#64748b;font-size:.82rem;font-weight:500}"
    + ".next-note{margin:0;color:#526273;font-size:.9rem;line-height:1.55}"
    + ".next-cta{display:inline-flex;align-items:center;justify-content:center;min-height:46px;margin-top:auto;padding:11px 18px;border-radius:12px;background:linear-gradient(135deg,#2563EB,#7C3AED);color:#fff;text-decoration:none;font-weight:750}"
    + ".next-link{text-align:center;color:#2563eb;font-weight:650;text-decoration:none;font-size:.92rem}"
    + ".nodes-head-side{display:flex;flex-direction:column;align-items:flex-end;gap:6px}"
    + ".nodes-summary{padding:4px 12px;border-radius:999px;background:#eff6ff;color:#2563eb;font-size:.82rem;font-weight:750;white-space:nowrap}"
    + ".node-import h4{margin:0 0 6px;font-size:1rem}"
    + ".node-import .copy-item{margin-top:12px}"
    + ".node-rotate{margin-top:16px;padding:16px;border:1px solid #e1e8f0;border-radius:14px;background:#f8fafc}"
    + ".node-side .node-rotate{margin-top:0}"
    + ".rotate-head{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:6px}"
    + ".rotate-backup{padding:3px 10px;border-radius:999px;background:#fff;border:1px solid #dbe3ed;color:#526273;font-size:.8rem;font-weight:700}"
    + ".rotate-form{margin-top:12px}"
    + ".order-summary{margin:0 0 18px;padding:16px;border:1px solid #cbd5e1;border-radius:14px;background:#fff}"
    + ".order-summary h3{margin:0 0 10px;font-size:.95rem}"
    + ".sum-plan{display:none}.sum-plan--default{display:block}"
    + ".sum-row{display:flex;justify-content:space-between;align-items:baseline;gap:14px;padding:7px 0;border-bottom:1px dashed #e1e8f0;font-size:.9rem}"
    + ".sum-row span{color:#64748b;flex:none}.sum-row strong{text-align:right;overflow-wrap:anywhere}"
    + ".sum-total strong{font-size:1.35rem;color:#2563eb}"
    + ".sum-country-ok{display:none}"
    + ".order-summary--country-ok .sum-country-none{display:none}.order-summary--country-ok .sum-country-ok{display:flex}"
    + ".checkout-form:has(input.country-radio:checked) .sum-country-none{display:none}.checkout-form:has(input.country-radio:checked) .sum-country-ok{display:flex}"
    + ".sum-note{margin:10px 0 0;color:#64748b;font-size:.82rem;line-height:1.55}"
    + ".trust-grid--after{margin:20px 0 0}"
    + ".orders-head-side{display:flex;align-items:center;gap:12px;flex-wrap:wrap;justify-content:flex-end}"
    + ".order-head{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:12px}"
    + ".order-head h3{margin:0;font-size:1rem}"
    + ".order-amount{margin-left:auto;font-size:1.15rem;color:#2563eb}"
    + ".order-meta-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px 18px;margin:0}"
    + ".order-meta-grid dt{color:#64748b;font-size:.76rem;font-weight:700;margin-bottom:2px}"
    + ".order-meta-grid dd{margin:0;font-weight:650;overflow-wrap:anywhere}"
    + ".order-foot{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-top:14px;padding-top:12px;border-top:1px solid #e1e8f0}"
    + ".order-id{color:#64748b;font-size:.82rem;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere}"
    + ".order-action{display:inline-flex;align-items:center;min-height:38px;padding:7px 16px;border-radius:999px;background:linear-gradient(135deg,#2563EB,#7C3AED);color:#fff;text-decoration:none;font-weight:700;font-size:.9rem}"
    + ".order-action--ghost{background:#eff6ff;color:#2563eb;border:1px solid #bfdbfe}"
    + orderSummaryCss(cfg.plans || [])
    + "@media(max-width:900px){.overview-layout{grid-template-columns:1fr}.nodes-head-side{align-items:flex-start}}"
    + "@media(prefers-color-scheme:dark){.overview-main{background:#1e1b4b;border-color:#4338ca}.overview-side,.node-rotate{background:#111a2e;border-color:#334155}.order-summary{background:#111a2e;border-color:#475569}.sum-row{border-color:#334155}.rotate-backup{background:#1a2440;border-color:#334155;color:#cbd5e1}.nodes-summary{background:#1e1b4b;color:#a5b4fc}.order-foot{border-color:#334155}}";
  const html = [
    '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>\u5168\u7403\u4F18\u9009\u8282\u70B9 \u00B7 \u76F4\u63A5\u8282\u70B9</title>',
    '<style nonce="' + nonce + '">',
    "*{box-sizing:border-box}",
    "html{scroll-behavior:smooth}",
    "section[id]{scroll-margin-top:128px}",
    ".order-list{display:grid;gap:12px}",
    ".order-card{padding:14px;border:1px solid #e1e8f0;border-radius:14px;background:#fbfdff}",
    ".order-card h3{margin:0 0 8px}",
    ".order-meta{display:flex;flex-wrap:wrap;gap:6px 18px;margin:0;color:#526273;font-size:.9rem}",
    ".order-meta strong{color:#172437}",
    ".order-status{font-weight:750;color:#166534}",
    ".order-status--pending{color:#9a3412}",
    ".sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}",
    ":root{color-scheme:light}",
    'body{min-height:100vh;font:16px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;background:radial-gradient(circle at top left,#e0f2fe 0,transparent 34%),#f4f7fb;color:#172437}',
    "main{width:calc(100% - 32px);max-width:1040px;margin:clamp(16px,4vw,36px) auto;padding:0 0 24px}",
    "h1,h2,h3,p{margin-top:0}",
    "h1{margin-bottom:0;font-size:clamp(1.45rem,3.5vw,2rem);line-height:1.15;letter-spacing:-.025em}",
    "h2{font-size:1.2rem;line-height:1.3;margin-bottom:0}",
    "h3{font-size:1rem;line-height:1.3;margin:0 0 12px}",
    ".eyebrow{margin:0 0 4px;color:#526273;font-size:.75rem;font-weight:750;letter-spacing:.1em;text-transform:uppercase}",
    ".panel-header{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:0 0 12px}",
    ".status-pill{display:inline-flex;align-items:center;min-height:32px;padding:4px 12px;border-radius:999px;background:#ecfdf5;color:#166534;font-size:.875rem;font-weight:700;white-space:nowrap}",
    ".status-pill--warning{background:#fff7ed;color:#9a3412}",
    ".announcement{display:flex;gap:10px;align-items:center;background:linear-gradient(135deg,#eff6ff,#f0fdf4);border:1px solid #c7ddf7;border-radius:12px;padding:10px 14px;margin:0 0 12px;font-size:.92rem;line-height:1.5}",
    ".announcement strong{flex:none;color:#2563EB}",
    ".topbar{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;background:#fff;border:1px solid #e1e8f0;border-radius:14px;padding:10px 14px;margin:0 0 12px;box-shadow:0 8px 24px #1724370a}",
    ".topbar .brand{font-weight:850;font-size:1.08rem;text-decoration:none;background:linear-gradient(90deg,#2563EB,#7C3AED);-webkit-background-clip:text;background-clip:text;color:transparent}",
    ".topbar nav{display:flex;gap:8px;flex-wrap:wrap;align-items:center}",
    ".topbar nav a{display:inline-flex;align-items:center;min-height:40px;padding:7px 13px;border:1px solid #dbe3ed;border-radius:9px;background:#fff;text-decoration:none;font-weight:650;color:#33465d}",
    ".topbar nav a:hover{background:#eff6ff;border-color:#bfdbfe}",
    ".announcement p{margin:0;white-space:pre-wrap;overflow-wrap:anywhere}",".cap-row{display:flex;gap:6px;flex-wrap:wrap;margin:0 0 12px}",".locked-card{grid-column:1/-1;text-align:center;background:#f8fafc;border:1px dashed #cbd5e1;border-radius:14px;padding:28px 20px;color:#475569}",".locked-icon{font-size:2rem;margin:0 0 8px}",".locked-btn{display:inline-flex;align-items:center;min-height:42px;padding:9px 18px;border-radius:11px;background:linear-gradient(135deg,#2563EB,#7C3AED);color:#fff;text-decoration:none;font-weight:700;margin:6px 4px 0;box-shadow:0 8px 20px #2563eb33}",".locked-btn--ghost{background:#fff;color:#2563eb;border:1px solid #bfdbfe}",".cap{padding:4px 10px;border-radius:999px;background:#eff6ff;border:1px solid #bfdbfe;color:#1d4ed8;font-size:.8rem;line-height:1.4;font-weight:700}",
    ".plan-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,220px),1fr));gap:12px;margin:12px 0}",
    ".plan-card{position:relative;display:flex;gap:10px;align-items:flex-start;margin:0;padding:16px;border:1.5px solid #dbe3ed;border-radius:16px;background:#fbfdff;cursor:pointer;font-weight:650;transition:border-color .15s,box-shadow .15s,transform .15s}",
    ".plan-card--hot{border-color:#7C3AED;background:linear-gradient(160deg,#eff6ff,#f5f3ff);box-shadow:0 12px 28px #7c3aed26}",
    ".plan-badge{position:absolute;top:-10px;right:12px;padding:2px 10px;border-radius:999px;background:linear-gradient(135deg,#F59E0B,#EF4444);color:#fff;font-size:12px;font-weight:800;box-shadow:0 6px 14px #ef444440}",
    ".plan-card:hover{border-color:#93c5fd;background:#eff6ff;transform:translateY(-2px);box-shadow:0 10px 24px #17243714}",
    ".plan-card:has(input:checked){border-color:#2563EB;background:linear-gradient(160deg,#eff6ff,#ede9fe);box-shadow:0 0 0 3px #bfdbfe,0 12px 28px #2563eb26}",
    ".plan-card input{margin-top:4px;flex:none;accent-color:#2563EB}",
    ".plan-tag{display:inline-block;margin-top:6px;padding:2px 10px;border-radius:999px;background:#ecfdf5;color:#166534;font-size:12px;font-weight:700}",
    ".trust-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,180px),1fr));gap:12px;margin:0 0 16px}",
    ".trust-item{display:flex;gap:10px;align-items:flex-start;padding:14px;border:1px solid #e1e8f0;border-radius:14px;background:linear-gradient(160deg,#fff,#f8fbff);box-shadow:0 8px 20px #1724370a}",
    ".trust-item .trust-icon{flex:none;width:38px;height:38px;display:grid;place-items:center;border-radius:11px;background:linear-gradient(135deg,#2563EB,#7C3AED);font-size:19px;box-shadow:0 8px 18px #2563eb33}",
    ".trust-item strong{display:block;font-size:.95rem;line-height:1.35}",
    ".trust-item small{display:block;margin-top:2px;color:#526273;line-height:1.45}",
    ".buy-label{display:block;margin-top:12px;font-weight:600}",
    ".buy-label input,.buy-label select{display:block;width:100%;min-height:44px;margin-top:6px;padding:10px 12px;border:1px solid #bcc8d7;border-radius:8px;background:#fff;color:inherit;font:inherit}",
    ".qr-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,260px),1fr));gap:14px;margin:18px 0}",
    ".qr-card{min-width:0;border:1px solid #dce5ef;border-radius:12px;padding:14px;background:#f8fafc;text-align:center}",
    ".qr-card img{display:block;width:100%;max-width:320px;max-height:420px;object-fit:contain;margin:0 auto;border-radius:8px}",
    ".qr{border:2px dashed #bcc8d7;border-radius:12px;padding:20px;text-align:center;color:#526273}",
    ".qr img{display:block;max-width:260px;width:100%;height:auto;margin:10px auto 0}",
    ".buy-submit{min-height:46px;margin-top:14px;padding:11px 22px;border:0;border-radius:12px;background:linear-gradient(135deg,#2563EB,#7C3AED);color:#fff;cursor:pointer;font:inherit;font-weight:700;box-shadow:0 8px 20px #2563eb33;transition:filter .15s,transform .15s}",
    ".buy-submit:hover{filter:brightness(1.08);transform:translateY(-1px)}",
    "section{background:#fff;padding:clamp(14px,2.5vw,20px);border:1px solid #e1e8f0;border-radius:16px;margin:12px 0;box-shadow:0 8px 24px #1724370a}",
    ".summary-card{background:linear-gradient(145deg,#fff,#f8fbff)}",
    ".section-heading{display:flex;align-items:flex-start;justify-content:space-between;gap:14px;margin-bottom:14px}",
    ".section-lead{max-width:42ch;margin:0;color:#526273;font-size:.9rem}",
    ".stats-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:16px 0}",
    ".stat-card{position:relative;overflow:hidden;min-width:0;padding:14px;border:1px solid #e2e8f0;border-radius:14px;background:linear-gradient(160deg,#fff,#f8fbff);box-shadow:0 8px 20px #1724370a}",
    ".stat-card::before{content:\"\";position:absolute;inset:0 auto 0 0;width:4px;background:linear-gradient(180deg,#2563EB,#7C3AED)}",
    ".stat-card span{display:block;color:#526273;font-size:.82rem}",
    ".stat-card strong{display:block;margin-top:4px;color:#172437;font-size:clamp(1rem,2vw,1.3rem);overflow-wrap:anywhere}",
    ".stat-card--primary{background:linear-gradient(145deg,#eff6ff,#ede9fe);border-color:#c4b5fd}",
    ".usage-progress{display:block;width:100%;height:14px;margin:14px 0 8px;accent-color:#2563eb}",
    ".helper{margin:0;color:#526273;font-size:.86rem}",
    ".health-line{margin:10px 0 0;color:#526273;font-size:.86rem}",
    ".copy-grid,.node-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}",
    ".subscription-card,.node-card{min-width:0;padding:12px;border:1px solid #e1e8f0;border-radius:14px;background:#fbfdff}",
    ".node-card h3{margin:0 0 8px;font-size:.95rem}",
    ".node-card .health-line{margin-top:8px}",
    ".node-qr{max-width:340px;margin:14px auto;padding:18px 18px 16px;border:2px solid transparent;border-radius:20px;background:linear-gradient(#fff,#fff) padding-box,linear-gradient(135deg,#2563eb,#7c3aed) border-box;box-shadow:0 16px 36px rgb(79 70 229 / .18);text-align:center;color:#172437}",
    ".node-qr-head{display:flex;align-items:center;justify-content:center;gap:10px;text-align:left}",
    ".node-qr-mark{flex:none;display:grid;place-items:center;width:40px;height:40px;border-radius:12px;background:linear-gradient(135deg,#2563eb,#7c3aed);font-size:20px;box-shadow:0 8px 18px rgb(37 99 235 / .35)}",
    ".node-qr-head strong{display:block;font-size:1.05rem;line-height:1.3;background:linear-gradient(90deg,#2563eb,#7c3aed);-webkit-background-clip:text;background-clip:text;color:transparent}",
    ".node-qr-head small{display:block;color:#64748b;font-size:.85rem}",
    ".node-qr-img{width:fit-content;max-width:100%;margin:14px auto 10px;padding:10px;background:#fff;border:1px solid #e0e7ff;border-radius:16px;box-shadow:inset 0 0 0 1px #f1f5f9}",
    ".node-qr-img svg{display:block;width:min(220px,72vw);height:auto}",
    ".node-qr-hint{margin:0;font-weight:650;color:#334155;line-height:1.5}",
    ".node-qr-hint small{font-weight:400;color:#64748b}",
    ".copy-item label{display:block;margin:0 0 7px;font-size:.9rem;font-weight:650}",
    ".copy-row{display:flex;align-items:stretch;gap:8px;min-width:0}",
    ".copy-row input{flex:1 1 auto;min-width:0;width:0;min-height:44px;padding:10px 11px;border:1px solid #bcc8d7;border-radius:8px;background:#fff;color:#172437;font:inherit;font-size:.88rem}",
    ".copy-row button{flex:0 0 auto;min-width:68px;min-height:44px;padding:9px 13px;border:0;border-radius:11px;background:linear-gradient(135deg,#2563EB,#7C3AED);color:#fff;font:inherit;font-weight:700;cursor:pointer;box-shadow:0 6px 16px #2563eb2e;transition:filter .15s,transform .15s}",
    ".copy-row button:hover{filter:brightness(1.08);transform:translateY(-1px)}",
    "details{margin:8px 0 0}",
    "details summary{color:#2563EB;font-size:.875rem;font-weight:600;cursor:pointer}",
    "details img{display:block;width:160px;height:160px;margin:10px 0 0;background:#fff;border:1px solid #e1e8f0;border-radius:10px}",
    "#notice{min-height:26px;margin:12px 0 0;color:#166534;font-weight:600}",
    ".rotate-form button{min-height:46px;padding:11px 20px;border:0;border-radius:12px;background:linear-gradient(135deg,#2563EB,#7C3AED);color:#fff;font:inherit;font-weight:700;cursor:pointer;box-shadow:0 8px 20px #2563eb33}",
    ".node-rotate{margin-top:18px;padding-top:18px;border-top:1px solid #e1e8f0}",
    ".node-rotate .section-heading{margin-bottom:10px}",
    ".node-rotate .helper{margin:0 0 12px}",
    ".node-card--wide{grid-column:1/-1}",
    ".node-main{display:grid;grid-template-columns:minmax(260px,340px) minmax(0,1fr);gap:18px;align-items:start}",
    ".node-main--noqr{grid-template-columns:minmax(0,1fr)}",
    ".node-main .node-qr{margin:0;width:100%}",
    ".node-side{min-width:0}",
    ".node-side .node-rotate{margin-top:0;padding-top:0;border-top:0}",
    ".node-side .node-rotate .section-heading{flex-direction:column;gap:6px}",
    ".node-side .section-lead{max-width:none}",
    ".node-side .copy-item{margin-top:16px}",
    ":focus-visible{outline:3px solid #60a5fa;outline-offset:3px}",
    ".topbar{position:sticky;top:12px;z-index:50;background:rgb(255 255 255 / .85);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px)}",
    "@media(prefers-color-scheme:dark){:root{color-scheme:dark}body{background:radial-gradient(circle at top left,#1e1b4b 0,transparent 34%),#0b1220;color:#f1f5f9}section,.topbar,.stat-card,.node-card,.subscription-card,.plan-card,.trust-item{background:#111a2e;border-color:#1e293b;color:#f1f5f9}.topbar{background:rgb(17 26 46 / .85)}.topbar nav a{background:#1a2440;border-color:#334155;color:#cbd5e1}.topbar nav a:hover{background:#24305a}.eyebrow,.section-lead,.helper,.health-line,.stat-card span,.trust-item small,small{color:#94a3b8}.stat-card strong{color:#f1f5f9}.stat-card--primary{background:linear-gradient(145deg,#1e1b4b,#111a2e);border-color:#4338ca}.summary-card{background:linear-gradient(145deg,#111a2e,#0f172a)}.announcement{background:linear-gradient(135deg,#1e1b4b,#052e22);border-color:#334155}.cap{background:#1e1b4b;border-color:#4338ca;color:#a5b4fc}.status-pill{background:#064e3b;color:#d1fae5}.status-pill--warning{background:#78350f;color:#fef3c7}.plan-card--hot{background:linear-gradient(160deg,#1e1b4b,#111a2e)}.plan-card:hover{background:#1a2440}.plan-card:has(input:checked){background:linear-gradient(160deg,#1e1b4b,#1a2440)}.plan-tag{background:#064e3b;color:#d1fae5}.qr-card{background:#1a2440;border-color:#334155}.qr{border-color:#334155;color:#94a3b8}.buy-label input,.buy-label select,.copy-row input{background:#0b1220;border-color:#334155;color:#f1f5f9}.locked-card{background:#1a2440;border-color:#334155;color:#cbd5e1}.locked-btn--ghost{background:#1a2440;color:#a5b4fc;border-color:#4338ca}.node-rotate{border-top-color:#1e293b}.order-card{background:#1a2440;border-color:#334155}.order-meta{color:#94a3b8}.order-meta strong{color:#f1f5f9}details img{background:#fff;border-color:#334155}}",
    "@media(max-width:760px){main{width:calc(100% - 24px);margin:16px auto}.stats-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.copy-grid,.node-grid,.node-main{grid-template-columns:1fr}.node-main .node-qr{margin:0 auto}.panel-header{align-items:flex-start;flex-direction:column}.section-heading{flex-direction:column}.section-lead{max-width:none}}",
    "@media(max-width:420px){main{width:calc(100% - 20px)}section{padding:16px}.announcement{padding:12px}.copy-row{flex-direction:column}.copy-row button{width:100%}}",
    "@media(prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;transition-duration:.01ms!important}}",
    "/* v39 浅色排版美化 */main{max-width:1080px}section{padding:22px;margin:16px 0}.topbar{padding:12px 16px;margin-bottom:14px}.announcement{padding:12px 16px;margin-bottom:14px}.panel-header{margin-bottom:14px}.cap-row{margin-bottom:14px;gap:8px}.section-heading{align-items:center;margin-bottom:16px}.section-lead{text-align:right}.stats-grid{gap:14px;margin:0}.stat-card{display:flex;flex-direction:column;justify-content:center;min-height:96px;padding:16px 18px}.stat-card strong{margin-top:6px;line-height:1.2}.usage-progress{margin:16px 0 8px}.node-card,.subscription-card{padding:18px}.node-card h3{margin-bottom:14px;font-size:1.05rem}.node-main{grid-template-columns:300px minmax(0,1fr);gap:20px;align-items:stretch}.node-main .node-qr{margin:0;height:100%;display:flex;flex-direction:column;justify-content:center}.node-side{display:flex;flex-direction:column;gap:14px;min-width:0}.node-side .copy-item{margin-top:0}.node-side .health-line{margin:0;padding:10px 14px;border:1px solid #e1e8f0;border-radius:12px;background:#f8fafc;font-size:.86rem;line-height:1.55}.copy-row input{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.8rem}.order-list{display:flex;flex-direction:column;gap:12px}.order-card{padding:16px 18px}.order-card h3{margin-bottom:10px}.order-meta{gap:8px 20px;line-height:1.6}.order-detail-link{display:inline-flex;align-items:center;min-height:38px;padding:7px 16px;border-radius:999px;background:#eff6ff;border:1px solid #bfdbfe;color:#2563eb;text-decoration:none;font-weight:700;font-size:.9rem;white-space:nowrap}.order-detail-link:hover{background:#dbeafe}.trust-grid,.plan-grid{align-items:stretch}.trust-item,.plan-card{height:100%}.buy-label{margin-top:16px}.buy-submit{margin-top:18px}@media(max-width:760px){section{padding:18px}.section-heading{align-items:flex-start}.section-lead{text-align:left}.node-main{grid-template-columns:1fr}.node-main .node-qr{max-width:340px;margin:0 auto;width:100%;height:auto}.stat-card{min-height:84px}}@media(prefers-color-scheme:dark){.node-side .health-line{background:#1a2440;border-color:#334155}.order-detail-link{background:#1e1b4b;border-color:#4338ca;color:#a5b4fc}.order-detail-link:hover{background:#24305a}}",
    "/* v42 参考稿排版布局：只改布局/间距/网格，不换底色配色 */main{max-width:1120px;display:flex;flex-direction:column;gap:24px;padding-bottom:48px}.topbar{margin:0}.announcement{margin:0}section{margin:0;padding:24px 26px;scroll-margin-top:16px}.page-header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:16px;margin:0;padding:2px 2px 6px}.page-brand{display:flex;align-items:center;gap:14px;min-width:0;flex-wrap:wrap}.brand-logo{width:48px;height:48px;flex:none;display:grid;place-items:center;font-size:24px;line-height:1}.page-brand h1{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:0}.header-side{display:flex;flex-direction:column;align-items:flex-end;gap:10px}.cap-row{margin:0;justify-content:flex-end}.stats-grid{grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:14px}.stat-card{padding:16px 18px}.stat-card span{font-size:.72rem;font-weight:700;letter-spacing:.05em}.stat-card strong{font-size:1.5rem}.node-grid{grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));gap:18px}.node-card{padding:20px}.node-card-head{display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:16px}.node-card-head h3{margin:0;font-size:1rem}.node-main{grid-template-columns:280px minmax(0,1fr);gap:20px}.two-col{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:24px;align-items:start}.two-col>section{margin:0;min-width:0}.two-col .plan-grid,.two-col .trust-grid,.two-col .qr-grid{grid-template-columns:repeat(2,minmax(0,1fr))}@media(max-width:900px){.two-col{grid-template-columns:1fr}}@media(max-width:760px){main{gap:18px}section{padding:20px 18px}.header-side{align-items:flex-start}.cap-row{justify-content:flex-start}.node-main{grid-template-columns:1fr}.two-col .plan-grid,.two-col .trust-grid,.two-col .qr-grid{grid-template-columns:1fr}.brand-logo{width:42px;height:42px;font-size:21px}.stat-card strong{font-size:1.3rem}}@media(max-width:560px){main{gap:16px}}",
    "/* v44 重新设计：单列信息流 / 左选右付 / 操作优先 */.checkout-layout{display:grid;grid-template-columns:minmax(0,1.55fr) minmax(300px,.95fr);gap:24px;align-items:start}.checkout-main{min-width:0}.checkout-side{position:sticky;top:84px;min-width:0;padding:22px;border:1.5px solid #2563eb;border-radius:20px;background:#eff6ff}.checkout-side .qr-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin:14px 0}.checkout-side .qr-card{padding:12px;background:#fff}.checkout-side .buy-submit{width:100%;min-height:52px}.step-block{margin:0 0 26px}.step-block:last-child{margin-bottom:0}.step-title{display:flex;align-items:center;gap:10px;margin:0 0 14px;font-size:1.02rem}.step-no{flex:none;display:grid;place-items:center;width:28px;height:28px;border-radius:50%;background:linear-gradient(135deg,#2563eb,#7c3aed);color:#fff;font-size:.85rem;font-weight:800}.plan-grid{grid-template-columns:repeat(3,minmax(0,1fr))}.plan-card{flex-direction:column;gap:6px;padding:20px 18px 16px}.plan-card input{position:absolute;top:14px;right:14px;margin:0;width:18px;height:18px}.plan-name{font-size:.95rem;font-weight:750;padding-right:26px}.plan-traffic{font-size:1.7rem;font-weight:850;letter-spacing:-.03em;line-height:1.1}.plan-traffic small{font-size:.85rem;font-weight:650;color:#526273}.plan-meta{color:#526273;font-size:.85rem;font-weight:500}.plan-price{margin-top:auto;padding-top:10px;font-size:1.35rem;font-weight:850;color:#2563eb}.plan-price small{font-size:.8rem;font-weight:600;color:#526273}.trust-grid{grid-template-columns:repeat(4,minmax(0,1fr))}.assurance{margin:14px 0 0;padding:0;list-style:none;color:#526273;font-size:.85rem;line-height:1.9}.quick-actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:16px}.quick-actions a{display:inline-flex;align-items:center;min-height:44px;padding:10px 18px;border-radius:12px;background:linear-gradient(135deg,#2563eb,#7c3aed);color:#fff;text-decoration:none;font-weight:700}.quick-actions a.ghost{background:#fff;color:#2563eb;border:1px solid #bfdbfe}@media(max-width:1080px){.trust-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(max-width:900px){.checkout-layout{grid-template-columns:1fr}.checkout-side{position:static}.plan-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(max-width:560px){.plan-grid,.trust-grid{grid-template-columns:1fr}.checkout-side .qr-grid{grid-template-columns:1fr}}@media(prefers-color-scheme:dark){.checkout-side{background:#1e1b4b;border-color:#4338ca}.checkout-side .qr-card{background:#111a2e}.plan-price{color:#a5b4fc}.plan-traffic small,.plan-meta,.plan-price small,.assurance{color:#94a3b8}.quick-actions a.ghost{background:#1a2440;border-color:#334155;color:#a5b4fc}}",
    "/* v46 整体重设计（克制版） */main{max-width:1120px;gap:18px;padding-bottom:44px}section{padding:22px 24px;border-radius:16px;box-shadow:0 4px 16px #17243708}.section-heading{align-items:flex-start;margin-bottom:14px}.section-lead{max-width:38ch;text-align:left;font-size:.88rem;line-height:1.55}.quick-actions{gap:8px;margin-top:14px}.quick-actions a{min-height:40px;padding:8px 16px;border-radius:10px;font-size:.92rem}.stats-grid{gap:12px}.stat-card{min-height:88px;padding:14px 16px}.trust-grid{grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:0 0 18px}.trust-item{padding:13px;gap:10px;border-radius:12px;box-shadow:none}.trust-item .trust-icon{width:36px;height:36px;font-size:16px;border-radius:10px;box-shadow:none}.trust-item strong{font-size:.9rem}.trust-item small{font-size:.8rem}.checkout-layout{grid-template-columns:minmax(0,1.5fr) minmax(300px,.9fr);gap:20px}.checkout-side{padding:20px;border:1px solid #cbd5e1;border-radius:16px;background:#f8fafc}.checkout-side .buy-submit{min-height:48px}.step-block{margin:0 0 22px}.step-title{margin-bottom:12px;font-size:1rem}.step-no{width:26px;height:26px;font-size:.8rem}.plan-grid{grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin:0}.plan-card{padding:16px 16px 14px;border-radius:14px}.plan-traffic{font-size:1.45rem}.plan-price{font-size:1.2rem;padding-top:8px}.country-field{max-width:520px}.country-label{display:flex;align-items:baseline;justify-content:space-between;gap:12px;flex-wrap:wrap;margin:0 0 8px}.country-label label{margin:0;font-size:.92rem;font-weight:700}.country-label span{color:#64748b;font-size:.82rem;font-weight:500}.country-select{display:block;width:100%;min-height:52px;padding:12px 40px 12px 14px;border:1.5px solid #94a3b8;border-radius:12px;background:#fff;color:#172437;font:inherit;font-size:1.05rem;font-weight:650;line-height:1.35;cursor:pointer}.country-select:invalid{color:#64748b;font-weight:600}.country-select:focus{outline:none;border-color:#2563eb;box-shadow:0 0 0 3px #bfdbfe}.order-card{padding:16px 18px;border-radius:12px;background:#fff}.order-card h3{margin-bottom:8px;font-size:.98rem}.order-meta{gap:4px 18px;font-size:.88rem;line-height:1.6}.node-card{padding:16px}.node-main{gap:18px}@media(max-width:1080px){.trust-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(max-width:900px){.checkout-layout{grid-template-columns:1fr}.checkout-side{position:static}.plan-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(max-width:760px){section{padding:18px}.section-heading{flex-direction:column;gap:6px}.country-field{max-width:none}}@media(max-width:560px){.plan-grid,.trust-grid{grid-template-columns:1fr}}@media(prefers-color-scheme:dark){.checkout-side{background:#111a2e;border-color:#334155}.country-select{background:#111a2e;border-color:#475569;color:#f1f5f9}.country-select:invalid{color:#94a3b8}.country-label span{color:#94a3b8}.order-card{background:#111a2e}}",
    v48Css,
    "/* v49 国家前置/流量与有效期球体/备用加亮/底色按v45 */"
    + "body{background:radial-gradient(circle at top left,#e0f2fe 0,transparent 34%),#f4f7fb;color:#172437}"
    + "section{background:#fff;border-color:#e1e8f0}.summary-card{background:linear-gradient(145deg,#fff,#f8fbff)}"
    + ".checkout-side{border:1.5px solid #2563eb;background:#eff6ff}.checkout-side .qr-card{background:#fff}"
    + ".step-block--country{padding:18px;border:1.5px solid #bfdbfe;border-radius:16px;background:linear-gradient(145deg,#eff6ff,#f5f3ff)}"
    + ".step-block--country .country-field{max-width:none}.step-block--country .country-select{border-color:#93c5fd;background:#fff}"
    + ".overview-orbs{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px;align-items:start;justify-items:center;padding:22px 18px}"
    + ".orb-wrap{margin:0;text-align:center;min-width:0}"
    + ".orb{--fill:100%;position:relative;width:min(190px,38vw);aspect-ratio:1;border-radius:50%;overflow:hidden;margin:0 auto;border:1px solid rgb(255 255 255/.9);background:radial-gradient(circle at 32% 26%,rgb(255 255 255/.95),rgb(219 234 254/.55) 42%,rgb(191 219 254/.35) 72%,rgb(147 197 253/.45));box-shadow:inset 0 -18px 34px rgb(37 99 235/.18),inset 0 14px 24px rgb(255 255 255/.75),0 22px 38px -18px rgb(37 99 235/.55)}"
    + ".orb-liquid{position:absolute;left:-12%;right:-12%;bottom:0;height:var(--fill);background:linear-gradient(180deg,rgb(96 165 250/.72),rgb(37 99 235/.92) 55%,rgb(124 58 237/.95));border-radius:42% 58% 0 0/18px 22px 0 0;box-shadow:0 -6px 18px rgb(96 165 250/.45)}"
    + ".orb--time .orb-liquid{background:linear-gradient(180deg,rgb(52 211 153/.68),rgb(16 185 129/.9) 55%,rgb(37 99 235/.92))}"
    + ".orb--warning .orb-liquid{background:linear-gradient(180deg,rgb(251 191 36/.78),rgb(245 158 11/.95) 60%,rgb(234 88 12/.95))}"
    + ".orb--danger .orb-liquid{background:linear-gradient(180deg,rgb(248 113 113/.82),rgb(220 38 38/.96) 65%,rgb(153 27 27/.96))}"
    + ".orb-shine{position:absolute;top:9%;left:14%;width:34%;height:22%;border-radius:50%;background:radial-gradient(ellipse at center,rgb(255 255 255/.95),rgb(255 255 255/0) 70%);transform:rotate(-24deg);pointer-events:none}"
    + ".orb-text{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;padding:14%;text-align:center;color:#172437;text-shadow:0 1px 10px rgb(255 255 255/.85)}"
    + ".orb-text small{font-size:.78rem;font-weight:750;color:#33465d;line-height:1.35}"
    + ".orb-text strong{font-size:clamp(1.55rem,4.5vw,2.15rem);line-height:1.05;letter-spacing:-.03em;font-variant-numeric:tabular-nums}"
    + ".orb-text strong em{font-style:normal;font-size:.95rem;font-weight:750}"
    + ".orb-wrap figcaption{margin-top:12px;color:#526273;font-size:.85rem;font-weight:650}"
    + ".orb-note{grid-column:1/-1;text-align:center}"
    + ".backup-highlight{display:inline-block;padding:2px 10px;border-radius:999px;background:linear-gradient(135deg,#f59e0b,#f97316);color:#fff;font-weight:850;box-shadow:0 6px 16px -6px rgb(249 115 22/.8)}"
    + ".backup-highlight--empty{background:#e2e8f0;color:#64748b;box-shadow:none}"
    + ".node-rotate--has-backup{border:1.5px solid #fbbf24;background:linear-gradient(145deg,#fffbeb,#fff7ed);box-shadow:0 12px 28px -16px rgb(245 158 11/.75)}"
    + ".rotate-backup--hot{display:inline-flex;align-items:center;gap:6px;padding:7px 14px;border:0;background:linear-gradient(135deg,#f59e0b,#f97316);color:#fff;font-size:.92rem;font-weight:850;box-shadow:0 10px 22px -8px rgb(249 115 22/.9);animation:backupPulse 1.8s ease-in-out infinite}"
    + ".rotate-backup--empty{background:#fee2e2;border-color:#fecaca;color:#991b1b;font-weight:800}"
    + "@keyframes backupPulse{0%,100%{box-shadow:0 10px 22px -8px rgb(249 115 22/.9)}50%{box-shadow:0 10px 30px -4px rgb(249 115 22/1)}}"
    + "@media(max-width:560px){.overview-orbs{gap:12px;padding:18px 10px}.orb{width:min(150px,40vw)}.orb-text strong{font-size:1.35rem}.orb-text small{font-size:.7rem}}"
    + "@media(prefers-reduced-motion:reduce){.rotate-backup--hot{animation:none}}"
    + "@media(prefers-color-scheme:dark){body{background:radial-gradient(circle at top left,#1e1b4b 0,transparent 34%),#0b1220;color:#f1f5f9}section{background:#111a2e;border-color:#1e293b}.summary-card{background:linear-gradient(145deg,#111a2e,#0f172a)}.checkout-side{background:#1e1b4b;border-color:#4338ca}.checkout-side .qr-card{background:#111a2e}.step-block--country{background:linear-gradient(145deg,#1e1b4b,#111a2e);border-color:#4338ca}.step-block--country .country-select{background:#111a2e;border-color:#475569}.orb{border-color:#334155;background:radial-gradient(circle at 32% 26%,rgb(255 255 255/.35),rgb(30 41 59/.75) 48%,rgb(15 23 42/.9))}.orb-text{color:#f8fafc;text-shadow:0 1px 12px rgb(0 0 0/.65)}.orb-text small{color:#e2e8f0}.orb-wrap figcaption{color:#94a3b8}.node-rotate--has-backup{background:linear-gradient(145deg,#451a03,#111a2e);border-color:#b45309}}",
    "/* v50 全球500强式商业化：球体概览/国家全宽置顶/备用加亮（底色沿用v45） */"
    + "section{border-radius:18px;box-shadow:0 1px 2px rgb(15 23 42/.05),0 12px 32px -16px rgb(15 23 42/.18)}"
    + ".section-heading h2{font-weight:850;letter-spacing:-.02em}.eyebrow{font-weight:850;letter-spacing:.1em}"
    + ".summary-card{background:radial-gradient(640px 300px at 88% -20%,rgb(191 219 254/.55),transparent 60%),linear-gradient(145deg,#fff,#f8fbff)}"
    + ".overview-orbs{gap:24px;padding:28px 20px 24px;border:1px solid #dbeafe;border-radius:20px;background:radial-gradient(420px 220px at 18% 0%,rgb(219 234 254/.8),transparent 65%),radial-gradient(420px 220px at 84% 0%,rgb(209 250 229/.75),transparent 65%),linear-gradient(180deg,#fbfdff,#f4f8ff)}"
    + ".orb{width:min(212px,40vw);border:1px solid rgb(255 255 255/.95);box-shadow:inset 0 -22px 38px rgb(37 99 235/.2),inset 0 16px 26px rgb(255 255 255/.8),0 0 0 8px rgb(255 255 255/.85),0 0 0 10px #dbeafe,0 28px 44px -20px rgb(37 99 235/.6)}"
    + ".orb::after{content:\"\";position:absolute;inset:11px;border-radius:50%;border:1px solid rgb(255 255 255/.55);box-shadow:inset 0 0 24px rgb(255 255 255/.35);pointer-events:none}"
    + ".orb-liquid{animation:orbWave 7s ease-in-out infinite alternate;transform-origin:50% 100%}"
    + "@keyframes orbWave{from{transform:translateX(-1.5%) rotate(-.8deg)}to{transform:translateX(1.5%) rotate(.8deg)}}"
    + ".orb-text{inset:auto;left:50%;top:50%;transform:translate(-50%,-50%);width:74%;padding:15px 10px 13px;border-radius:22px;background:rgb(255 255 255/.8);border:1px solid rgb(255 255 255/.9);box-shadow:0 14px 30px -14px rgb(15 23 42/.45);backdrop-filter:blur(9px);-webkit-backdrop-filter:blur(9px);text-shadow:none}"
    + ".orb-wrap figcaption{margin-top:18px;font-weight:750}"
    + ".country-banner{display:grid;grid-template-columns:minmax(190px,.72fr) minmax(0,1.28fr);column-gap:30px;align-items:center;margin:0 0 22px;padding:20px 22px;border:1.5px solid #93c5fd;border-radius:18px;background:linear-gradient(120deg,#eff6ff,#eef2ff 55%,#f5f3ff);box-shadow:0 14px 30px -18px rgb(37 99 235/.55)}"
    + ".country-banner .step-title{margin:0;font-size:1.08rem;font-weight:850}.country-banner .country-field{grid-column:2;grid-row:1/span 2;max-width:none;width:100%}"
    + ".country-banner .country-select{min-height:56px;font-size:1.08rem;font-weight:750;border-radius:14px}"
    + ".plan-card{border-radius:16px;transition:border-color .18s,box-shadow .18s,transform .18s}.plan-card:hover{transform:translateY(-3px);box-shadow:0 16px 32px -18px rgb(79 70 229/.45)}"
    + ".checkout-side{border-radius:18px;box-shadow:0 1px 2px rgb(15 23 42/.05),0 12px 32px -16px rgb(15 23 42/.18)}.checkout-side .buy-submit{border-radius:14px;font-weight:800;box-shadow:0 12px 24px -10px rgb(79 70 229/.65)}"
    + ".backup-highlight{display:inline-flex;align-items:center;gap:7px;padding:5px 13px;font-size:.92rem;animation:backupPulse 1.8s ease-in-out infinite}"
    + ".backup-highlight::before,.rotate-backup--hot::before{content:\"\";width:8px;height:8px;border-radius:50%;background:#fff;box-shadow:0 0 0 4px rgb(255 255 255/.35);animation:backupDot 1.2s ease-in-out infinite}"
    + "@keyframes backupDot{0%,100%{opacity:1}50%{opacity:.45}}"
    + ".rotate-backup--hot{padding:9px 16px;font-size:.95rem}.node-rotate--has-backup{border-left:6px solid #f97316}"
    + ".trust-item{border-radius:14px;transition:transform .18s,box-shadow .18s}.trust-item:hover{transform:translateY(-2px);box-shadow:0 12px 28px -16px rgb(15 23 42/.3)}"
    + "button:focus-visible,a:focus-visible,select:focus-visible,input:focus-visible{outline:3px solid rgb(79 70 229/.35);outline-offset:2px}"
    + "@media(max-width:760px){.country-banner{grid-template-columns:minmax(0,1fr);row-gap:12px;padding:18px}.country-banner .country-field{grid-column:1;grid-row:auto}.overview-orbs{gap:14px;padding:22px 12px 18px}}"
    + "@media(prefers-reduced-motion:reduce){.orb-liquid,.backup-highlight,.backup-highlight::before,.rotate-backup--hot::before{animation:none}.plan-card,.trust-item{transition:none}.plan-card:hover,.trust-item:hover{transform:none}}"
    + "@media(prefers-color-scheme:dark){.summary-card{background:linear-gradient(145deg,#111a2e,#0f172a)}.overview-orbs{background:linear-gradient(180deg,#111a2e,#0f172a);border-color:#1e293b}.orb{box-shadow:inset 0 -22px 38px rgb(0 0 0/.45),0 0 0 8px rgb(17 26 46/.9),0 0 0 10px #1e293b,0 28px 44px -20px rgb(0 0 0/.8)}.orb-text{background:rgb(15 23 42/.62);border-color:rgb(148 163 184/.35)}.country-banner{background:linear-gradient(120deg,#1e1b4b,#111a2e);border-color:#4338ca}}",
    "/* v51 备用提醒调暗克制：浅琥珀底+深琥珀字，去渐变/发光/呼吸动画 */"
    + ".backup-highlight{padding:3px 10px;background:#fffbeb;border:1px solid #fde68a;color:#92400e;font-size:.85rem;font-weight:700;box-shadow:none;animation:none}"
    + ".backup-highlight::before,.rotate-backup--hot::before{width:6px;height:6px;background:#d97706;box-shadow:none;animation:none}"
    + ".rotate-backup--hot{padding:5px 12px;background:#fffbeb;border:1px solid #fde68a;color:#92400e;font-size:.85rem;font-weight:700;box-shadow:none;animation:none}"
    + ".node-rotate--has-backup{border:1px solid #fde68a;border-left:3px solid #f59e0b;background:#fffdf5;box-shadow:none}"
    + ".backup-highlight--empty{background:#f1f5f9;border-color:#e2e8f0;color:#64748b}.backup-highlight--empty::before{background:#94a3b8}"
    + "@media(prefers-color-scheme:dark){.backup-highlight,.rotate-backup--hot{background:rgb(120 53 15/.35);border-color:rgb(146 64 14/.6);color:#fcd34d}.backup-highlight::before,.rotate-backup--hot::before{background:#f59e0b}.node-rotate--has-backup{background:#111a2e;border-color:#334155;border-left:3px solid #b45309}.backup-highlight--empty{background:rgb(51 65 85/.5);border-color:#334155;color:#94a3b8}.backup-highlight--empty::before{background:#64748b}}",
    "/* v52 手机端修复：导航四等分/防横溢/单列堆叠 */\n@media(max-width:760px){\nhtml,body{overflow-x:hidden}\n.topbar{flex-direction:column;align-items:stretch;gap:10px}\n.topbar nav,.topnav{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px;width:100%}\n.topbar nav a,.topnav a{display:flex;align-items:center;justify-content:center;text-align:center;white-space:nowrap;padding:9px 2px;font-size:.85rem;min-height:40px}\nmain{width:calc(100% - 20px)!important;max-width:100%}\nsection{padding:16px 14px}\n.section-heading,.panel-header,.page-header{flex-direction:column;align-items:flex-start;gap:8px}\n.section-lead{text-align:left;max-width:none}\n.stats-grid,.overview-layout,.checkout-layout,.two-col,.node-main,.node-grid,.copy-grid{grid-template-columns:minmax(0,1fr)!important}\n.plan-grid{grid-template-columns:repeat(2,minmax(0,1fr))!important}\n.trust-grid,.metric-grid,.kv-grid{grid-template-columns:repeat(2,minmax(0,1fr))!important}\n.qr-grid,.checkout-side .qr-grid{grid-template-columns:repeat(2,minmax(0,1fr))!important}\n.checkout-side{position:static}\n.country-banner{grid-template-columns:minmax(0,1fr)!important}\n.country-field{max-width:none}\n.steps{flex-wrap:wrap;justify-content:flex-start}\ntable{display:block;overflow-x:auto;max-width:100%}\ninput,select,button{max-width:100%}\n.copy-row{flex-direction:column}.copy-row button{width:100%}\n.quick-actions a{flex:1 1 100%;justify-content:center}\n.order-meta,.order-head,.orders-head-side{flex-wrap:wrap}\nimg{max-width:100%;height:auto}\n}\n@media(max-width:420px){\n.plan-grid,.trust-grid,.metric-grid,.kv-grid,.qr-grid,.checkout-side .qr-grid{grid-template-columns:minmax(0,1fr)!important}\n.topbar nav a,.topnav a{font-size:.8rem}\n.overview-orbs{gap:10px}.orb{width:min(140px,42vw)}\n}\n",
    "/* v60 国家格子按钮排版 */\n.country-banner{grid-template-columns:minmax(0,1fr);align-items:start}\n.country-banner .step-hint{grid-column:1}\n.country-banner .country-field{grid-column:1;grid-row:auto;max-width:none;width:100%}\n.country-label-title{font-size:.92rem;font-weight:700}\n.country-grid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:10px}\n.country-tile-wrap{position:relative;display:block;min-width:0}\n.country-radio{position:absolute;inset:0;width:100%;height:100%;margin:0;opacity:0;cursor:pointer}\n.country-radio:disabled{cursor:not-allowed}\n.country-tile{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;min-height:76px;height:100%;box-sizing:border-box;padding:10px 6px;border:1.5px solid #cbd5e1;border-radius:14px;background:#ffffff;color:#0f172a;text-align:center;cursor:pointer;transition:border-color .15s,box-shadow .15s,background .15s}\n.country-tile:hover{border-color:#93c5fd}\n.country-flag{font-size:1.45rem;line-height:1.15}\n.country-name{font-size:.95rem;font-weight:750;line-height:1.25;overflow-wrap:anywhere}\n.country-code{font-size:.72rem;font-weight:650;letter-spacing:.06em;color:#64748b}\n.country-soldout-tag{margin-top:2px;padding:1px 8px;border-radius:999px;background:#e2e8f0;color:#64748b;font-size:.72rem;font-weight:750;line-height:1.5}\n.country-tile--soldout{background:#f1f5f9;color:#94a3b8;cursor:not-allowed}\n.country-tile--soldout .country-flag{filter:grayscale(1);opacity:.55}\n.country-tile--soldout .country-code{color:#94a3b8}\n.country-radio:checked + .country-tile{border-color:#2563eb;background:#eff6ff;box-shadow:0 0 0 3px rgb(37 99 235/.18)}\n.country-radio:focus-visible + .country-tile{outline:3px solid rgb(79 70 229/.35);outline-offset:2px}\n@media(max-width:900px){.country-grid{grid-template-columns:repeat(4,minmax(0,1fr))}}\n@media(max-width:760px){.country-grid{grid-template-columns:repeat(3,minmax(0,1fr));gap:8px}.country-tile{min-height:70px;padding:8px 4px}.country-name{font-size:.88rem}}\n@media(prefers-color-scheme:dark){.country-tile{background:#111a2e;border-color:#334155;color:#f1f5f9}.country-code{color:#94a3b8}.country-tile--soldout{background:#0b1220;color:#64748b}.country-soldout-tag{background:#1e293b;color:#94a3b8}.country-radio:checked + .country-tile{border-color:#60a5fa;background:#1e3a8a}}\n",
    '</style></head><body><main class="panel-shell">',
    headerHtml,
    overviewHtml,
    buySection,
    nodesHeadingHtml,
    nodesHtml,
    '</div><p id="notice" role="status" aria-live="polite"></p>',
    "",
    '</section>',
    ordersHtml,
    '</main><script nonce="' + nonce + '">',
    "document.addEventListener('click',async event=>{const button=event.target instanceof Element?event.target.closest('button[data-copy]'):null;if(!button)return;const notice=document.getElementById('notice');if(!notice)return;const input=document.getElementById(button.dataset.copy);if(!input)return;const text=input.value;try{await navigator.clipboard.writeText(text);notice.textContent=button.getAttribute('aria-label')+'\u6210\u529F';}catch{if(input){input.focus();input.select();}notice.textContent='\u590D\u5236\u672A\u81EA\u52A8\u5B8C\u6210\uFF0C\u5185\u5BB9\u5DF2\u9009\u4E2D\uFF0C\u8BF7\u6309 Ctrl+C \u590D\u5236';}});",
    "<\/script></body></html>"
  ].join("");
  return response(html, 200, "text/html; charset=utf-8", { "Content-Security-Policy": "default-src 'none'; img-src 'self' https:; style-src 'nonce-" + nonce + "'; script-src 'nonce-" + nonce + "'" + (cfg.turnstileSiteKey ? " https://challenges.cloudflare.com" : "") + (cfg.turnstileSiteKey ? "; frame-src https://challenges.cloudflare.com" : "") + "; base-uri 'none'; frame-ancestors 'none'; form-action 'self'" });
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
  if (/^(world|global)$/i.test(raw) || raw.includes("\u4E16\u754C") || raw.includes("\u5168\u7403")) return { code: "WORLD", cn: "\u4E16\u754C", flag: "\u{1F310}" };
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
  deleteUserAccount,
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
  countryAvailability,
  PREFERRED_COUNTRIES,
  nodeHealthId,
  parseEndpoint,
  parseNodeList,
  parseProxyList,
  loadIpPool,
  withIpPool,
  handleIpPoolUpdate,
  validateIpPoolEntries,
  proxiesForCountry,
  rotateProxiesForUuid,
  parsePlans,
  parseSingleNode,
  parseVless,
  qrEncodeBytes,
  qrMatrix,
  nodeQrCard,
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
