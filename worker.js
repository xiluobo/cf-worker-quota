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
// 按国家自动分配反代IP，不再依赖主 proxyip。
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
  const legacy = [...(cfg?.legacyProxies || cfg?.proxies || [])];
  if (legacy.length) return legacy;
  // 取消售罄后：该国无反代且无旧主/备时，回退任意可用反代组，不能给客户空列表。
  const any = Object.values(byCountry).flat();
  return any.length ? rotateProxiesForUuid(any, uuid) : [];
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
// 购买页国家选项：常用国家在前 + ALL_COUNTRIES 其余全部（251），更多国家折叠可搜索。
// 已取消售罄：全部国家可点选可下单；健康状态只用于后台提醒，不拦截购买。
var PREFERRED_COUNTRIES = ["US", "HK", "JP", "SG", "GB", "DE", "FR", "NL", "CA", "AU", "KR", "TW", "CH", "SE", "IN", "BR", "AE", "TR", "RU", "ES", "IT"];
function countryAvailability(nodes, health, proxyipsByCountry) {
  const byCountry = new Map();
  for (const n of nodes || []) {
    const code = String(n.country || "").toUpperCase();
    if (!/^[A-Z]{2}$/.test(code)) continue;
    if (!byCountry.has(code)) byCountry.set(code, []);
    byCountry.get(code).push(n);
  }
  const proxyMap = proxyipsByCountry && typeof proxyipsByCountry === "object" ? proxyipsByCountry : {};
  const proxyConfigured = Object.values(proxyMap).some((v) => Array.isArray(v) && v.length);
  // 国家扩充到 ALL_COUNTRIES 全部（251）：常用国家排前面，其余按中文名排序；
  // 常用国家首屏展示，其余折叠在「更多国家」里可搜索，不首屏铺满。
  const codes = [...PREFERRED_COUNTRIES];
  const restCodes = Object.keys(ALL_COUNTRIES).filter((code) => /^[A-Z]{2}$/.test(code) && !codes.includes(code))
    .sort((a, b) => String(ALL_COUNTRIES[a]).localeCompare(String(ALL_COUNTRIES[b]), "zh-Hans-CN") || a.localeCompare(b));
  codes.push(...restCodes);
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
    if (!list.length) return { ...base, soldOut: false, reason: "", healthState: "none" };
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
      return { ...base, soldOut: false, reason: "", healthState: "fail" };
    return { ...base, soldOut: false, reason: "", healthState: "unchecked" };
  });
}
__name(countryAvailability, "countryAvailability");
// 国家改格子按钮排版（radio 语义，字段名仍为 country、必填、不默认选中）；
// 选中样式用 radio:checked + label，不依赖 :has()；全部国家可点选，无禁用格子。
// 国旗小图内嵌（flagcdn w40 png 转 data URI，251国）：预览/离线/外链被拦时也能显示，
// 不再依赖 flagcdn 外链。下载失败的国家不在表中，flagImgHtml 返回空、保留 emoji 兜底。
var FLAG_DATA_URIS = {
AD:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAcCAMAAAAkyw3kAAAAgVBMVEX+3QAQBp/VADLdLChAMX6ykF772QG1lGLVszfsyBblwx7FpUe6mmnmjRL93ADAoFPLrEDeuiaui1vQry7Xty7Bol+8m1/rgA7kcBDkYw/qew/wlgjpogzdfx/Mm0bbqS/faVTbjy7KZETvpX3PrSX41AD50FzRQi/Sf1z+6GTxqmc7DF5SAAAArUlEQVQ4y+3TxxKCUAwFUCxJXoNXKIKCUuz//4HKuMFN0D13feZO8kq0mmQbfWWzniRa4AcqKdU8VM5rICe14iHmxhbB5NbkyMLE9+1QxvudUAkLXeivj9sIwSUMRAr359COkOyFa/Th2HSd8N6R4mfUp+oQy6oUmt86hRGqJhZwZmEGx/LdWNeWMhYKQ8EAEBiT8geeaV0QFVYLnLlrxBQoRfzhUaCUuPyZP+ELj24ONsj0xVwAAAAASUVORK5CYII=",
AE:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUBAMAAAANaGKIAAAAElBMVEUAAAAAhD1UVFRVrX7IEC7///8VlrW7AAAAJElEQVQY02NwAQFBVMBAX0FjVAARDEUFdBZUQgUQQQY0QC9BAGh6Q2h5ljhMAAAAAElFTkSuQmCC",
AF:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAA3lBMVEUAAADgYFXeWE3VLR7cTEDkdmzdUUbTIBEAejbhZVqMFQuNPRzXNSjbRjrUJxnmfXPUIxTWMSLaQjbng3njcGXZPC9rsoneVkrqkoroi4IkjVJcqn3iaV+WTS9oaGfuqKACezcLgD4rKyvEkYSYyayIwaDwsapcXFtUVFMiIiJLoXEzlV6tVk+WKiGDg4K0b2OpbFN1dXSdTjd4uJPsm5P75+MUFBSPj47JopJ8fHsMDAydnZyZLiW9eHLtoZrxtq+4hnGTIxr30cz++vjzwLpDQ0M7OzvPrp+Xl5bPnpn27NEbAAABbElEQVQ4y63Tx04DMRAG4HUdDPb2zfb03jukhw7v/0IcuOTgjZDCnD9prN//GMbl3MPFPNxdjnETtP8CHZdTIZRpX4eOoMpkFCQNnWtwxAlAwFgAYKq8Wgg7kwDABM7BBAjOabUAvu8OAApL6gbIBWg0+3q47jzOARTCrqIhBZg205oW1rvjEXGoj2zgGSckb6UDLez2Onsni3+jJJzM06SvhbNN73m5rPgxRxULR8s8KZW0sLwZP69e2l5IwW37b6u8tdDD7qw8eeVvzI9ds8346zld6FfXt8boxa5YlMZO27dX82ot0a8ufx0URFJKZMUEVKNZ8MZ6edZA5hELJDzmgHhalPTxrB9331aIMRYIY8y9z2ZLH7hRHw8lihgJJGERktNWUvDX2499fPK4IERw6xTlg1pRe3pDKzqyzMsYqyytSVLcx6EQSIXExTQTYnqluA1fMOah0PKY8J+qV2/GphJAUvt/z/Um+AOBSy3XX79tTgAAAABJRU5ErkJggg==",
AG:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAkFBMVEUAAAD88/QZAQTEECT80RZ/uOJ9oW7OESYAcsb///8AOGNSRAYTEAFCNwWghA2eIUB3CRWpDR5nQHXPFio+BAshGwLhuhOzlQ8xKQTGpRHVMUPTKTyFbwt+aArrnqZaFBwRabjplZ69GDLgZ3TdXGr1z9T219rcVWQ1WJyQkrhMeWltlGz1yxXVsRIORGQORWR/4aPcAAAA/UlEQVQ4y43O2ZKCMBRF0YvSfQQSUBAFBed5/P+/64jGJE1QTqUK6tZ62DSnVptTt9PGdbqEgXliRGlaffQNQEDfOKUBBeKlxrGPB8RQXTKiKytKdq1+5YZ4Qi2TFzQOx+JRwbXAF9Qzwzx0LxdXfPRACWUmL4Ns5FYbZUHJ34FvKDP5i1WUq0AFZSbLpcuZFqggIt/376fzr7bz6SaOEUyIuGddjP8QB5s7oA5Xi7pbrCwQUR1GsMEkbgw0IXD8MXZEE5w6njZn2gix1+EezRBL5Zb4BJOtdNvkI8TEsQVaIDZPuME3iNnDzfAdJjvP2yUtoMh0JmgDsV5bjn92Nx8cpimCKwAAAABJRU5ErkJggg==",
AI:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAq1BMVEUBIWnIEC4AIGjByNqrts7///94ia/zytGZzP//58MGJm399PVEWY5aaZjS1+TYVmvelKT/683/3qv/xnLOdYvaX3Rkd6P/+vOdp7/e4uwMK3CStN//9eb/oBP/0Ij/uE//8dxqfahyhKzzyM/t7/XGzd3j5u/y9PjbYXX219z14eYOLnKjzPgcOXmbuuMSMnUxS4Wkzfinx+y0vdOlsMr22N3zydD21tva3ulCcn1IAAAA0UlEQVQoz92Q1xKCMBBFN2ICSehIsyPYe/f/v8xEYPQBRV89D8ns7Jm5sxcs9RaAoIlQU/5Gy1KhCl0s4qAUpZYRgA+qFHOtXa0pAnNx5RghLt5YzpUiquBHkehGFBk6eY2e8jNHCPP54iXaxNSjFJvPY8bqzCbymGCS+vaIQSl63tDF41JTpNbO62HJ5OLbRZjieg7tOcdCVH37UUhROBtlqZ9vTq4zdPuDCOog3d6A9sOkVtyFXRw6eF0rwkETbMqp8Z7tXtNWS/gC1ukw+Efu/hMN+JudVH8AAAAASUVORK5CYII=",
AL:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAdCAMAAADvl95BAAAAPFBMVEX/AABnAACkAABEAAD2AAB/AADgAAABAAB0AABdAACaAACQAAATAADrAAC9AADCAACxAAAuAADKAAAZAAAlx7TxAAAAt0lEQVQYGd3BOXLEMAwEwCEJcACeOv7/VyuwN4NL8Xbja00AdQkgqwKYiPgh+RynyDnOLEdCpCb3ZWOvocs9VUTMjbx8jLRJc0MkNyOtkMVIaxmRSxM/kl6IdHN+uDVEjlT4Z5R0IFKX3fx126qINLXDCx/Fs2lDZBftTfnQ1rVsRGqGOPe4N12QKyLZLFuvZO2Wk2VEap99qpOus89eERE8mpHW8BD8a2opOvGCkIJXUsI7gm/3AyE0B0hs6PPBAAAAAElFTkSuQmCC",
AM:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUBAMAAAANaGKIAAAAD1BMVEUAM6DZABLyqACiDTW2iij28IfTAAAAHklEQVQY02MQxAIY6CZojAUwDCxwwQIYlLAAugkCAEqQITXWYUwoAAAAAElFTkSuQmCC",
AO:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAaVBMVEUAAACnhQD6tAVVRADMogAUEADwvgDMCS9mBBf/ywDxlAzTJChdSgDNDC38xgAIBwDRHCrdSB93XwDVLCbZOyInHwBLOwDqehPjYBm3kgCQcgAEAwAzKQCZRg/eTR7XMyTmahezaAvIgwjRwwjuAAAAnUlEQVQ4y93QyQ4CIRBF0dc0UDI09Dyqrf7/R7pQFxJjsdW7ISEnVQRQZvhRWHdNlQU7YZosWNFZ2DoDXoh241jobLCOJtuzE2cxE7n0mR9gX/VEFGoGds+fEVMCD0nX2+PUp/d7pHmzRAClBFcb5ABIHb8qtQGD1OVaKGacHDfEVRcls1cFbYI04yIHTsL7OAK+OCIvxW5/tbX42+56yhOZI5gfqQAAAABJRU5ErkJggg==",
AQ:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAOVBMVEUAnttYwOgzseKg2/EJod1Ou+ZBt+X///8En9zz+/6N1O/B5/Zhw+nV8Pl6zOwjq+Dk9fwXpt6x4fTZHPaoAAAApElEQVQYGb3BSW7DMBAEwObaM1wl//+xgS0EsDmEfEqq8B+iy1HwXVKS3YngXlO+HPUU3Kn8dTycwPC4nHzXI1bBRTw5vtOIlWP3AGLlhwwjKUMOnZ8GjKbcGLC80hpRYBRuHBOrqdzJWHluRayacmfASNxJsAKtILAGrYQNKVxVj62zpZZT6Q9eNOOORMdLENwbfNGJe/PgU/WCL3wqJU/Bn/oB40gLoTlPkdsAAAAASUVORK5CYII=",
AR:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAZCAMAAAB0BpxXAAAAOVBMVEX////dsWLs1rTw3sb9/Pzlw43qpQ10rN/R4/Tz5tHcr27iuW7q0Kb68+j39fHfmxX79ez78uLani6jcieqAAAAWElEQVQ4y+3SwQ2AMAhAUaCAUmpb3X9YB9AIB4/955cQCLAlgwU/4Z4MHrERGUMYF6lVSgynoKq3M4Tdh+rlPYQH4VBsM55tglUMEtsYlbet03dc//gLvAEAIhV4te0c2QAAAABJRU5ErkJggg==",
AS:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAtFBMVEX///8+Iw/WZnHmo6l2CjqlDinEKTgAAGYYAl1GBkz33+I2HgxJLh7b19TCHy/+/f3SzcbUYWzCJDPknqT//v7z1tn12tzjmqHSXWjo6Ojw7+xuZFjilp3RWWXy0tVVKhG0sq2RiYXJvZqRhXSdeyPBu7hZPCutppdZNiB2OBaReTqBYRiPekfk4tnMwaZ7WBOzmFOVbhOWlpYiFgj59/aRfHODX0xsVEbs3LHCwsJ9ZTh7ZC/NbPN0AAAA1klEQVQoz5XS1xKCMBQE0I1dkwgqFrBQBXvv/v9/aRQZRkHjPuXhTCZ3c1GUSKmcy0MGFTLZCqSQiAQaHt0U+EC1RktcZPCDydQEKFA9RMBuz8Zj0+dv8IE67aaGMMaIUJNQ39pwxFE1jkQ4oYRuCbMDHRHq9wYK3qJ2GSGE6eKcikTOun2ndPgTTizApt2ox8T3QTl5q8lqNh1ZPF74x8RiFkVdzK6BYyCpnqjD+yxLb76YQ9OQUvjrV9T1ejn1nk/E1382HNe9OLrsUuArlF6zvxY3jm+6zRwRogEU6wAAAABJRU5ErkJggg==",
AT:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbAQMAAAA03l8tAAAABlBMVEXIEC7///94b0yLAAAAEklEQVQI12NgIAv8BwGSSbIAADA3LNT5TsD+AAAAAElFTkSuQmCC",
AU:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAdVBMVEUBIWn+/v8LKm8rRoLsS2lZa5sCI2rkACvAyNojP317jLGrtc2qtc3FzN1fc6FBWY/5w83ecIr+8vQRL3P5x9DY3ejU2OVeZpZLVIn709oYNndNZJacqcWLmrra3unVZ4Xy9Pj22uFEXJHIz94VM3XUZYPb3+rlcwqvAAAAz0lEQVQoz7WQyRKDIBBEB2STRHHfTdQs//+JQVxiSlNFDunLAPOomW4gycVnAHDi/KwLoyEJ4EjFgyQpXcBcY54C+IpmdAQNNmxavv8+C62sLyPEeVRGXTbelx72BF5BfqC16bpgB25lRnd6KucoKvuP0UaOdObT4CUkzEczNA3ItZheq2oxhKYUlMHmeNiK4ps3+7jXzFSN0W3g/jMgY5WSwS+i1BLcBrS4c6x+xrJpZGxDtgi1NpwSCAlls44rxG5vfEnxHozjvUFaw//0ApepC3HnUeodAAAAAElFTkSuQmCC",
AW:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAJFBMVEWgsG7/0QBBj95Cj96xkLN9otndaHpbnuLRdo2Wo9DvOUbvNEETIj+yAAAAO0lEQVQoz2MwUsIAygw4BDWDsAiaOGERLGvHFAzJXuFKnKAxNu3YLcLqJOJ9NJCCglgAA1ZAC+2UCQIAROJF5T/oifEAAAAASUVORK5CYII=",
AX:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAaBAMAAAA3YgP4AAAAHlBMVEUAZK3/0wDaDhXscArAuCvlSg7xhwixsDXfKxHsyg27gLtEAAAAO0lEQVQoz2NgAIPCJFVBBnQw+AVdwGAiUNAFDhgEIQAoiAAMxhAQpGGMAAxKWAB2QazasVqE1UlDOZABpKwuV4AH/2sAAAAASUVORK5CYII=",
AZ:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUBAMAAAANaGKIAAAALVBMVEXvM0BQni8AteKFezROiqz6tbrwRVH+8fL4naTxV2HzZW/7x8vvO0f0dX73jZXov+ByAAAAN0lEQVQY02NQwgIY6CboggUwwEDqjmcMGCCUgWsOhmAVA2stcYIRDJyY2lEsMsYCGASxALoJAgC9Mikr8l0ABQAAAABJRU5ErkJggg==",
BA:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAOVBMVEUAI5VBW7DS2OxedLzMqR0GKJc9V67+ywCfjDcTL4o3UqwrSKedqtf9/f4VNZ2yvN8lQqTf4/Jua1TIVZ/nAAAAeElEQVQoz4XPWQ6AIAxF0QKCCjjg/herMYShLfT9NTlpcgH+pQTnvqxkG/Sz1qpLMRLDb+YwQCUD3e1CIJKBAF5rjyULIUZSxEKuiP/IFI0gKRpBUjSGqGgMUdHkY180hW3RFLZFAqxFAqxF0sdSJMNcJMNc9JTzBSoWCO7gk5l3AAAAAElFTkSuQmCC",
BB:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAM1BMVEUAJn/OoB6qhBjhryBIOAplTg4XEgP/xyYCJ4CpkETuuSIxJgapkUSeexf+xiUmHgUDAgAbC4y0AAAAf0lEQVQ4y+XUMRLEIAgF0IAffqIRvf9pt3UbsQ8tbxyBgeu+lni5xLtm7usPPit8vgVFclhI0owkyxZ2V5Y5C9X7FkZrVVqTOlrs/6izEmCdmhQTrgTYR2RVmxGgWdqeDgKEZjDEzd1c0hcLbAxDPZkMwIhDeDbrY/i1Vdhcih8sLQyIZO/6IgAAAABJRU5ErkJggg==",
BD:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYBAMAAAB6qqLzAAAAHlBMVEX0KkEAak6JRUYwXEq2OUPjLUEFZ03GNUPeL0JrTUfISCBBAAAAYklEQVQY02MQxAIYqCNo5BqijC6YxAAEaqiCwgUgQXZDFEEhBjBQRBE0gAgyowgqQASZUAQLIIIsKIIBEEEOFMEGbIIO2LRjtQjqpGAUQUmI4EQUQTGINxMJBwj2oKNqHAEAY1EgMcMScm8AAAAASUVORK5CYII=",
BE:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAjBAMAAAAUF1WdAAAAD1BMVEXvM0AAAAD92iX4oi2okRgdxzYaAAAAGUlEQVQoz2MQBAMRJTAwYICAUcFRwWEhCADCrTMjCu9IjwAAAABJRU5ErkJggg==",
BF:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAKlBMVEUAnknvKy14Yzr7zxX4jx13ti/6vBcKoEWswSQao0PvMSvyTSbWyhykiCwC4BYmAAAARklEQVQoz2MQxAIYhpyg9EYsgiKOWATFEjEEpZyNjU0WwgSVoEDX2PgSjM0AB4dtGDAAp0XzBAxB1gDWAAxBdgaGAobhAAA1VRqi3fctzwAAAABJRU5ErkJggg==",
BG:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYAgMAAAD16ldTAAAACVBMVEXWJhIAlm7///+uJ0PXAAAAFUlEQVQY02NYBQcMVGWGwgF1mTQCAF49T7GuEQs4AAAAAElFTkSuQmCC",
BH:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYCAMAAAC/Wk/yAAAANlBMVEXaKRz52Nb98O/dOS3ysKvbLiH/+vn////odm7hU0n41NHfRjv75ePunJbqhn7voZvri4Tzt7OphiblAAAAaUlEQVQoz52TSw6AMAhES0tLsX7vf1kXJkY35OmsJ8ADJtmtqdcUyB7Ky2BGs9aRUdZCKh6e2IxNncKE4G8YQTB5c9RaK4SxeS8UJgL/Y6StOQxdz3UaZhR0QvwUOigMfdwPUYDhkjCuJ9MHCXu7EJvFAAAAAElFTkSuQmCC",
BI:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYCAMAAAC/Wk/yAAAAh1BMVEVDsCrv9evyx87A5bdWuUB0xWHRNk/IEC7////3/PbnlKLLGzf66Or++vvbYXXG57/89fXsrbfi895GsS3l9OKb1Y1Hsi/Acmno5trif4/LHzvVSWD8/vu2JS3z7+rxwcme1pGd1pDf3MvQMUuMz322MzWn2pvtsLrQopjPnpTcZHjZzLrYy7pVTvwXAAAA80lEQVQoz42T23aCMBBFJ0DIDoiANxBBrfXS2v7/9/Uhtbi0cWU/5eGsOStnzggQpeYlaQSIBchyvyzPAKwkMcDk6tNdJwBxIiJ6htc/jQBmWkREZL60QPHsn2cFYJdzufHrPzXGmM26rtcbY4yZjq4jegGwe+8uAFB36Q5goeWB1d4CRQXbz48tVAVg31byTFK6YWoYlHuVifyPVnCbCEqLlyN3HP06Ke+F8Uth/33ooT989ZQvhGfa4aRAnYaWs1+nFW3TKFBN0/o/4+JRFsBW3njGwB2+wP9WWDvdpXPFeVhhYClCaxZY3OBTCD6u0HP9AVCeGoQ9UDbzAAAAAElFTkSuQmCC",
BJ:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbAgMAAABzfiX9AAAADFBMVEUAh1HoES380RbxcSHPjHYgAAAAG0lEQVQY02NgAIJVYMAwWJj/wQDMDAWDwcAEALB+U62k0OneAAAAAElFTkSuQmCC",
BL:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAA/FBMVEX////+/v7JECPl5OTs7Ozw8fH7+/r9/f3z8/P19fUTUrLODyX28N7p6en05br6+fj058rdvhzgwR3ixy3kzVIsXp307NfVi4R5hGLmySH38+ZHbotehb9CQIhVcZno13jm3boUUa0gWqrn3cXdxqvs4qn39O63mzjr6eG5yd/fx0SHjXOLj1RcdIycmUrBs5Xg1b21p4vaenrTgVmjQ1ulNlg+ZY5ieXLh0a+HnL/q3I3u2trFFCYuZLTVXWqwsXuoY069pBfOIDXOKTzbg43Apxrr3IN4cpDt3o/NN0bPsxzcvy9IRoKrnoTVdFHn1oCqkxa2nRhQS31PS31BVcuRAAAB1ElEQVQYGZ3BVbLbMBQA0KtI8pVkkGMONcyMj5mhfYX976WeTj+SNG5neg4cQgj8AxqRodvt9qlGSyNkIe1q4Ae+7+V9P/AH1VOEDK5/4xUKhYevhdSN34ZMjw+vnpf38nnPe/1WRchk5VNvg8FbPmVBBskBh+Pxp1/G4yECF/AHLQWlBMuNRKlSSamjsIyEUiE17CCMMVGrYjmZlNRkojaTpIyPNcEYI7ANhc1pMXguN0ZKHR0pNQrLz0HR5rYwYJvBqWRaOk+V75XK+3ul8qPy5EhtS8oN2IacCsYlXedSLy+51NqWwhaUIeyQti0k5yvTNG/v7+9M01xzLgWzBexCZjPNxMo0zdvLyzvTNFeCaWYzhD2ScS7kdS51fp5LXQvOBZOwz6Cc14pX9c0oCRvJqFS/Kta4oAbsIZzqnvPBGmG3W1fd7qbBP5yeppzALiIxXiJAv67CUilU9T4ALmOUCPvkYqkRoH8RJkl40Qcg+kus4YAoGLg9BHEyHJ5wwJ4bBBEc0nFacXwGAJwBwFkct5wOHEI6kbsg8Bsu3KgDGSLHtTRCCrXlOhZkQdc5Pp5FlhU1ay3HNSATFmet+ef5dDqfNosE/ga15TabM0sT+E8/AfrzLaO/k0RqAAAAAElFTkSuQmCC",
BM:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAABFFBMVEXIEC6rtc0vjSSqtc3AyNrRcIHbl6IBIWnGDy3////kuL9Zbp3ZWG38/P3z9PfZYHTtvcXzyM8CImphZ5XZ3unLeo6PdFVCV4zFzN3U2ea6HDXTnabfnaawlIT33OB7h1d5TzOhxpPkqLKfsXy4Vj3d1pZ5saTNtk++xtleYZFEUYfNaYDFcYn0ztTcZXjvuMH11Nrus7z65+rPdIXKVmmsSknADyu9cXPjt7778PJDfzpHgDr49Obk8OKEQS1ujVPKQVeyCyeWqJ7fgpGdvLGBtquyq2mOaDWEtcXBy5XNxZK3zrHk3b7Y2bzLzMySxti9XE3HajWgkVWPaU/DpUeYXDe1xH8DI2pDW5DR0uDS0t9EXJHLkLD0AAABD0lEQVQoz73S1W7DMBSAYS9b6jp2mLHcrkxjZmaG93+POZob7SKad7X/JorySUfHDiCahQ0I4RwA8/RhmKKqg7w6PTK08AxS1vfcXAiha5Oxj1PY7g5G3huEuXCB9qFNkAyArCeKT18Xv78UZ4HfW1qTpGokSdKUI0WE0F6wjlChmI32lURPR6OJ9p6NpjAJ9rUMQvjpjQbddroM9sfEdtkyIgqjej0MFQZdr6+KJjseA1tD0usweFRrNo8PZAZ1dWr+OPBXbGmEwdZT7ez2ZKvAW6Z633oox3eHXBhdXMWPN9c2D65uXzYUpVGpxBy4LJSfX85PdwSHczPA2RRoGyXAbUUt7ToB+EP8H+Jf+gKtMRrNqbH0jgAAAABJRU5ErkJggg==",
BN:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAABUFBMVEUAAAD69vbz2RZcBg9RBQ388qD550b34Bf//////foYBAKYig0yLgr67Gz9+MkHBwMNDAj77nlQT0389bXsm6TMEibjc4CrEB1ZFA88OBSJiYnAwMAcHBrKtxJnXQn13hb45Tf//fB1dXX78JF1awr++tX662D34R7U1NSVlZXhlBr44yelpaVABAvkeBvnjS4xAwj1y9DeWx7tqxn86uz+++LaRx9oIirWOSDlfIj4297XOkvTLyHniJJoBxGYMBV4CRbyvsTq6uosLCyllg+wsLCkmTxiYmJuaDTPvBNlYDTZxBTCsBIUEgFDQ0M5OTlGPwaPgg2ukxFcVAjhbh4pJQPYrbGmNUHtqmW5MxrBgRWdIxjHRh353uHyu8GzNBybKxjtpq66JR3vrbXXPE7Hx8f43eCOcQ3ywMaXEBrw8PDmgo23t7eJPEWyIR2ZX2VeHWy3AAABK0lEQVQoz43TVXPCQBAH8CXEcRKSVGgoVtzdoe7u7t5+/7eShIFeplPyf7qH393s7e0BZTDgIg1CmmbshM1nBKqZtQfCPiNQ01wgHKcoLDYOqilyJ+n4H3DaPTllQuQT38wWORc5h0I188vRCKOx2nvd46kLl/1liPilYRjHtj9xVKBN3aZQrV7V6EJW2ceECBuJQiW45P7+eOu+0PQ9w/PDYpQGwtLKhHMkRbwDUP6MPgq3D2jl0D9V9lpmrA4VdvBXFsw4sOfl40RED9VgG7v7h30jfbGtVuZOws0Azi3/Yk8PNX323G43RLFyk2Qzg2oG/UOhTOUbpcrF9WnJk0RuaV0D3QNg+Vw6lUsdxPaCO5uI/W8Q1heCo5aMGy95ddASY2PrtYDRr/AD/uYwPCOo6OkAAAAASUVORK5CYII=",
BO:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAilBMVEUAcC3XeSHLwzfgvzECcS7TIRLp3jrTIBHw5Tzw5T3hkynu40HezzjX0Hfn3lLHYx7RLhOzwUWMViTRXRzORhTPUxpIjnaMmT9PVyNupZbc1zeYp1JUmHxknHrVYh7NeiXklirVYR/csUq6si9tnXfcqTlJjzuHg0xtnyzRp1SStScxhXoxhH3azls8d0O5AAAAgklEQVQ4y+3QSRKCQAwFUJLGBnpgngdRFBTQ+1+PvV1lWLDkL1Ovksq3nH25WCc8Brq/4dp9RMbUMyCXxauMJCeg9GGci1IPvS//bxSpaqqqwfRGnIasXr/6U2dAwHuC7fJuMbkSUISs66YnCwX1NQRxnscB0PWgYkyhWc/O2Cc8Bm4tcRiKrQyBiQAAAABJRU5ErkJggg==",
BQ:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAA3lBMVEUAMIdkaW/h4uRQca36+fpITlUHNor/1wD////VADIRPo/n6u//3iv8/P3HyctZXmStsLP1wc28yeBviryru9cjTZj/+db///v/2Aj19vcwWJ7+9caQpMu5u76WmZ1zd3zS09Pv8vcZRZPq7vXQ2OiBmMP//vU/Y6X/64H/6XDW2Nnb3N4dJSzmaofwobPX3uuhpKfXDz7gQmais9PI0uVhfrT/7Yz/3zf/3CDw8PHAw8X86e2Hi4+IjJDf5fB8gYXrg5vcKlM0O0L40tr3zdZ/g4g8REn3z9h5fYI/RUzsKnUoAAABG0lEQVQ4y43QyVLCQBSF4ZMJTichIUrEGCFREEEGA87zPL3/C7mgiLTVofps7uarf3FRl3e1Q9V6FiS2e9lWupYLCfrq3IEFSHCozm0dQoJVuQtAgsP27X11roR++mBkT0Z2I7NkG5DgKHc6JDlenjIXQ4J+SiMg7yLSdBols9dyAOr10YC5QXL6QrJbrNx5LDlcpyS7TT4LIcSCXqjMARiQPJmMac+FEO/kpEOS/fi/A0kyDDgTQogpk1ebbBzVoIbNLt+ixTyKGHyQ/T2gAiaOR37NSNsxlbkVZB4u3/JdnCpzJaTphEUz+wn2a9gMSdP4zCtz65C2WZ2T4OMxoAM35v6gtzlXwjMXOtCzAB3YcqEDezo5AHo54Bdtfh4iaJEVPQAAAABJRU5ErkJggg==",
BR:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAcCAMAAAAkyw3kAAAAkFBMVEUAlED/ywAwJoEOlzwemjdQSI83oDHjxQZKpC2fthhGN3NAM3VZU5fywAjEmyQ/NYf5yQFoU101K4OVd0OvuRRzdKTSwQuOshx8ryFjqifCvQ+p0MFGP4y8w8q+0tKXrLjwyATrxwXltRC+lyhkXp+JdW12XlWkgji0uM+rqnXr8vDS593K4tmZflSJj7ROQ3x/jyqZAAAA70lEQVQ4y82T2RKCMAxFTaEKBSwUcQEUF9y3//87IwVxpEp9cbyPmTNZbpJO56/U7WphxghgZLRzVg9QPasFM20oZX9MOpmDFwaOE4QeLCbv08UAfUYKsT5AbKq5sY8ceQhJf6zyZIiNeawGmYeB4atThhxiPzsektku4i6SW8VQ0hOAtStE6kZZMkVyI2NPTpmDypOqMo2SLGVVdGA2QAchLtnLKWqAdemAins+eifzaaN0PUzICTYniurpWb2hwp6lQzjFjJzQnC5V9lSGr8ppXC5Wbwx/WeH1wwr1j+KLM9M/XPkKvs4r6D/Xz3QDO1IMs+uu/zEAAAAASUVORK5CYII=",
BS:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUBAMAAAANaGKIAAAAMFBMVEUAAAAAd4tAi3P/xywAHyUAYnIHDAkANkAAcYTptSgASFUpWks3KwmKbBdcSA/InCL9eDfKAAAAUUlEQVQY02NwFcQEDAwV2ATZFmIRZGALxCLIwBKIRZAhvRGLIEO2EgqACDKcN0YGUEGGl9gE2S4TK4hNOzaLsDmJvZE4b7IEEhl02AIZW3QAABLoKr1UEaBeAAAAAElFTkSuQmCC",
BT:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAz1BMVEX/Zx/7z7r+ez39jFf9/f3//v779/P/zQD6+vr7+/v6uZv8rYX45Z/58e372VH83V78k2P81jr+0iH72sj67bj408H6p4D68tH76d7/bxz/aiT71kP+1S77tJP6wqj678f/cCz589/84NP6mWz/hRX/xQH+zAL+0BX55ZP/czH57OT74nz9hEv85Nn71sT62oj6vZ//qgr/rwj/jRP66dH8pHv9h0/9xqz79uT55t354bP/fCH/wgP/xgL6xWX62nb9dTX8qjr7+/r61p/l5eX7JVsLAAABTUlEQVQ4y43R13KDMBAF0BVg0AKiY1woBlxwd9xLevL/35QHe+IqxvdF0uhoZyWB8lQ6bXjKzevwDHxbAPBh9zT2lHkd+LBp6OZx0lkAcGE4NAuv8Lyh0ptqUAJtQ08kpPgrL4kl8KHT9FJZplRKGWlBWUUlQJqkWMtnqmiVwTChVJ8eRn6kaqJQ1qO5xYFbhTzHncCrGBqOoTh6BZnEdnQy5tzaMb3tdzD8ihju1MxfqWrjMTQDpBSRjWnF78/gMtewkBN979ZkRKwC8KEd0OkBQNA0HLTKoBOgtREBYMNcEarnBm/hHtGnWQ4grGNZlsjqAWzaXfuHuWNSw/i4E5EKeQBDI6WMtLIVrE/djYjk38NusRxMYhjNzl8BIPbvYO/DtQQLACwpu32XK/iunQ7H6H/y4Wv7fxlRFbjwpX5eNsQGD3ba8FQuy5XlD92wJZp1hjpwAAAAAElFTkSuQmCC",
BV:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAdBAMAAAAqZzNAAAAAJFBMVEUAIFv///+6DC+/x9bNSmS6wtKircPAIUHGN1T//v56iqmMmrWaaF9zAAAAO0lEQVQoz2NQAoHCAIbEJiU4YBh+ghMFQQAoKAgHkgzGYLCBYbExAjBQCLCaidV2FxBwBAq6IMDwC3kAfHpfnYepGtcAAAAASUVORK5CYII=",
BW:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAD1BMVEU/Pz/t9PkAAABtqdIBAQEjzQezAAAAI0lEQVQoz2MwxgIYhrSgIBbAgBU4KWEAFRIEsQKstg+7QAYAf/dat/DVK4gAAAAASUVORK5CYII=",
BY:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAASFBMVEUAfDDdWmDYQUnniI3rn6PicHbWOUHOFyA0YyzaT1b21dfgaG6Qa1XokJXlgoflf4XeYGbSKzTTLjfQICmdQjWKSzXxvL7xvb+w/E4wAAAAbklEQVQoz63SSRLAIAgEQEXQoHHJ/v+fpsgHnEM4d0kNjhO640jzcbESbwgslKNHoHZphMARuCoC/cEJgrsmxcLkmKEwpTFDqyUE8b/C0sHVcBg7z7nM5zv46oCxL4SglQKCVjMIWnEvBAo90IsvXK4Q3osKdDkAAAAASUVORK5CYII=",
BZ:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYCAMAAAC/Wk/yAAAA1VBMVEXZDxklJJyow57r3NW816y/2bH///93ElcXFpbw7+5YV7PL38CozJStx6eGi7+GuGmuzp7NxbHW5su4vNqfw4/h69p4rkry3ZufqsB0fLI0M6OIkblXX6W206bG3rrAmXXawrKbvnmypY+DV030+PLo08qVuHOLsGPj4N7KuKrs7OvN0blklz5lqXSotr/N28zEn4ddYbCqx6K3voyarqqSgnCyhWRsOi/j2rjn1qCywL6mtL3g6u+1tJDLy+Hh4cDGypW5zd7Dx5W60eAZdMIpfsWWp3FHSSJKAAAAz0lEQVQoz63TVRaDMBRFUYi1CaE41KlL6u4u8x9SZ/BgdXG+91fejaZlXi5lWj5l/0O9MPXNdUFPgsKUFjV8ggQMBbWpbFpWPZACgjoinVavuYo3AUU6AEu1bmNOev1+e+jUSwAsUhxvG4N9a9fGdhGAyGAK4250wJwRBECzxrjCPIoUZwYEPcq4Or8eN8UZ9QBYoZ1vOH5/xiFiVgWAZdt2nftk8ry4claGHnxByNVxRsOjJFX4hNVBaLiBS5YieRSnke8ljyKDPab+Cpn3A9oPI3GSd+DFAAAAAElFTkSuQmCC",
CA:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAASFBMVEX/////ubn/oqL/Z2f/Jib/09P/7e3/AAD/+/v/Gxv/W1v/rq7/eXn/nZ3/DAz/OTn/AwP/Pj7//Pz/QED/PT3/g4P/xsb/xcWY5npoAAAAkUlEQVQoz43TyQ7DIAxFUQbDNZCx4///aTdt00ohsXdPHIFsGce33E79nO5AvRjhGCxQVYs41fMbpUIVw9MzwHwKk4sA0aUj6IdW7iNAGEobfBfmBbgC3IAld6HKllhEuzDwV6HfjJ+2OPmjrlP5pJKOx5PfsuSTOWZZY61xlWxYiufDuD3eG2FrRpiSEe5+hRcblQ+AegtNbgAAAABJRU5ErkJggg==",
CC:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAATlBMVEUAgADGygApjwDz2gAwkgAYiQBNnQD/4AAFgwALhAB4rQCHswA8lwBXoQDn1wD93wAgjADX0QBmpwChvAC2xACjvAC6eADLkwDjtwCNmgBuUTWjAAAAtklEQVQoz7VRSQ7DIBBjN0uAQNLt/x+tFLI2oaKH+uYZY3kMIT9B2SwaZJICITh93uR8oCMSFQ72pDOUmh3tMCpt+pGfHft+z2y0zjOZwQrXQujLiB5Aft0oZDmMh8F121pYtvhHgD8iUtFhmOJJufjE9ZUDnneg8FCMtzukWoNoFyMPqoxRbjLWXgU1gs3jRUhm7n2t/YRDJYzVhB2mcKbh3z/qqaNa+BcI1qYzKZk2pVfkf3gDkUIF0F9uOrsAAAAASUVORK5CYII=",
CD:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAeCAMAAABpA6zvAAAARVBMVEXOECExkNFjoqLqmxoCgP3kzykShu4Af//31hjHxUTTKx/icB320BjxuhnaSh6Us3T11RlFmL5vppevvVqDrYWXtHGMsXvojsoPAAAAx0lEQVQ4y43QWRaDIAxA0agBgyMO7f6XWiFVpDVAfn0n1wBtfrBW4wT5rjJDD/ANcZUyPdumgytcTEqFEO6kE2oI0dCaUDnE3RKPqgQVoGvcxkW5zG5aUqEfjKe1K1+xSkGdRlW3LkTtNm6iaufD8htrMisRSqr/db9xe+PxdXm41am8wG/0CXIYqzSfF4L8wpf6Hwrqb/h061Moq1GYUm9hWg1hRj3DrMphgcphgcphgcphgRqFKfUWptUrzKlnmFU5LFD9fABE0B1XGp1gagAAAABJRU5ErkJggg==",
CF:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAP1BMVEUAMIJAZKFFJWjwsLz///+Ty5PJwQsolyj/zgDSEDTwjxFeai47VWR0eEenjXOMhzrpwAtwSH3MhhcPOnrhuw+OTh29AAAAYklEQVQ4y93OywqAMAxE0diqjW369v+/VTC7QTDr3uVwICGC3PXm6LtqgyIty7TAmzmbTlduth/zTPIHN6gr7LjTDnmFHve14AEVhQV3ClBSmHBfC57QUDhwJ4aiwoj7UvABt9sYC8O/ZhoAAAAASUVORK5CYII=",
CG:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAIVBMVEUAlUPcJB/73kq0yUfdKR/ypTyUwEbthzXvljj0sT+CukYBWftkAAAAbklEQVQoz23KwQmAMBAF0YDgwdu0EBD1agfpwQrswBLswQqsVDSL7JI/x+Gl5Fvz2xRe9718KIiCKIiCKEgDzzArnPHTQRREQSIc8dPgFqbB4mcfoM09QBREQRREQRREQX544WeFS/FzaCHpbiEPghssSdG/PVkAAAAASUVORK5CYII=",
CH:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAoBAMAAAB+0KVeAAAAElBMVEX/AAD/////wMD/gID/YGD/8PBDRn5nAAAANklEQVQoz2NgGLzA2djYBENQUVBQaJALsigBQaCgoCiIdoAKMgsiAQN6C2J10lAJT9yJYfAAAHGvEL146aHXAAAAAElFTkSuQmCC",
CI:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAD1BMVEUAnmD3fwD///+q38r81KoKAU7VAAAAGElEQVQoz2MQBAMRJTAwYICAUcFRQbyCAPRzJ3OsczPTAAAAAElFTkSuQmCC",
CK:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAilBMVEUBIWk6U4t5irAaNnjAyNqrts4KKW/IEC4EJGsfO3tAV43T2OVLYpVkd6NHXZElQX4rRoL79PbcZnne4uz23eL8/P5aaZnzytGCkrUUMnQQL3Kirciwu9Hb3+pxg6vNdYvO1OLYVmvelaUxS4b219zGzd3yxc1qfafn6vHs7vTdlKTXUmjbkaHDytyidXlPAAABC0lEQVQoz7WQ2XKEIBBFG1EWQXEZ9z1jZrLN//9eUIxOpdQ85T40XDjVXX1huDUeAwCHUkcfkHafGezJ7YZbrFEDpt2QvVuwL39GJ9BgZHnHgO+eLou1tcRlDBNKQ13jh/bzB8sbUtekyZkB6Y4mLJDS4hhzS8orOwGhr0rTqaz6bXSop1KahOPlZzTn7rou58syr1n0YtV6GS8eo692WgbZKwfMtdHEPyaMmHjY/W2MPnQ8qrpusaBK6WqwNXDSahQgYGQDCVP7wbI5micwzuFIyuKb4c/md1Ppbcbz2SEItVi7cOEcc6xAQWCugUIFnKgUokAYo0L0JZzKRTJJ08RHLvyp1vdb+Dd9A1X6ES96YANuAAAAAElFTkSuQmCC",
CL:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAALVBMVEUAMqD////aKRzsk41tLV2qut9FabkfS6vEz+mOpdVZesL7/P7Z4PEuV7HBcH2oC8C/AAAAQklEQVQoz2NgAANWQWTAQJJgATbBBkxB9mU70zBVThQ8jinIIY3FTJ6MBZiCBQwXKHI8pqALGPgZIwMGJSxgJAsCAK+OORxJT/LKAAAAAElFTkSuQmCC",
CM:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAJ1BMVEX80RYAel7OESaJMzjdUSDVLSLlbR31tRfeUSDPFiTwmxngWx/OESVruF9xAAAAQUlEQVQoz2MQBANhJTBoYIAAFEGHoSqoGoRFUC0JU3BaelkmhqBqAXsQpvYN3FjMXOKFKagZpHpo6AYdTkFoCgEAscYttExAJbMAAAAASUVORK5CYII=",
CN:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAOVBMVEXuHCX3jRL//wDuISPyURvvLCH6ugrwPh7xSRz0ZxjwNyD1ehX+6QP7wgn/+AH5ow793wX3lhHzXBqicYSuAAAAX0lEQVQYGe3BSRKCQBAAweplVgYB//9YY/QMdHgmk7+kxB1janvhhjD5mzvD+XHn3CKbriIJsG3lXMqqOipTMa4MVSegvo5d+KqdC61gwmQ5GyG9E+ALMS0XYhKPR9wHPPwBnsz8tAoAAAAASUVORK5CYII=",
CO:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAD1BMVEUAMIfIEC7/zQCWGER/fkQonp92AAAAHklEQVQoz2NQwgIYRrKgCxbAMLDAGAtgEMQC6CYIAA/lM811RVp8AAAAAElFTkSuQmCC",
CR:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYCAMAAAC/Wk/yAAAASFBMVEXaKRzmbWTiV03uw7bfRTrpgHg0dVgAFIn////68u/Dv5iNwctUbqT3zMnVsX7bvYWMdFWtydituJGxz9+LdVjl17WnsIzi1rUJ3ngAAAAAVElEQVQoz9XTNxKAMAxEUTkJ1pl8/5tSUrKdx79+jaSRLGQyEK5kI+GXD8ELkcV2wBKwPPt9FQIiphRBwKqqWgnozpy7I6BBazDM2D/rmeHWE/zMC2lRFHFmx68xAAAAAElFTkSuQmCC",
CU:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAV1BMVEXLFRX99PT0zMzRMDDNHR1oHk/cX18AKo////8LJ4ftq6ulGCv55eWCHECRGje/FRu4FiDWR0dOIV8gJnsyJHDli4v209Pqn5/YUVHjf3/vtbXYT0/cY2OqWtszAAAAdElEQVQoz5WTSRaAIAxDg1QU5xHH+59TH+pSid2w6AfaNEXVJ1QAiC0JoulIEMgHEgRMkX7HA0JGxYGAzsLgIv5ooxDo9vvV0n40I+t5QZmLrN9U9dmzOA0GjCZniK8hG2TmmqHl+SE4OULSFKzNSOOyq3AAcaUUYNcc1uUAAAAASUVORK5CYII=",
CV:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYBAMAAAB6qqLzAAAAIVBMVEUAOJP////PICdEYnD//OwVRIhkdWCemkL87J764mz64m8a1oS2AAAASUlEQVQY02NgGFrAGFMoLMCYNRVdkJ2BgbWAkGGCQODhCCREWgRhACzoBWZOQQgqYQHYBYk3EzcID2BgLUUXZAP6PYGoACEGAAAy0xGyW0E67AAAAABJRU5ErkJggg==",
CW:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAMFBMVEX56BQAK38CLIA/WmT35hQ5WpscQo2crM1TcKn///92jboKM4SJncT2+PrN1ebe4+7u8ek4AAAAUklEQVQoz2NQFMQAQgw4BAOxCKY+TcQU3D5dEVNQ6hQW7ULSgtHYbK/AItg78yumoMTcRExBmeWNmIJigonEeZP6gg4MGICFBEFjLIB+jscmCAA1Mi1/wh4uvwAAAABJRU5ErkJggg==",
CX:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAaVBMVEUNsCsBIWn30RYERFkKjDo7VItJuSRcuyM9tyWHwR7kzhYFJWkWsSlwviEgPXwQLnImsyjGyhmpxxvGzd4ZN3dkb0O0yBuXxB3UzBicqMXCqyd8eT+EfjyAkLSxu9Fjd6P9/f5SW01Yoy1F2ar1AAAA1UlEQVQoz43S1xKEIAwFUIgSEMXe3f7/H7lYwXEXzQOjM8dwCRLPJ86K1gdK3bRJN+imvBUGOmkrbfiHihwJB2HBOP5NA8gUoAWLwnQVSgnTMwNQFmRsC9AAQBuY8eQANbcy6grHpZIAMs25mQ/IgOwgeyR6vckUI5JtLXm2fEMTliywK0eYB6jPMMOIK9xuhr3YvO+0M33riFjDh0QCEVMzAN1pAvd4SdDr8LI/DmtNGJfrkaphqMLjFVBH7SilF+ly4ucpnV+7Ijzran6KkwD0Unn+F6iKCC+mqOsFAAAAAElFTkSuQmCC",
CY:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAZlBMVEX////WeQDZgxP4+PT9/Prg4trV2c7459L99evtwovrvH+lrJSfp43lqVrXfQn67dzcjCW8wrC1u6irspzosmzfljfwzqLvyZj13sDekjCFjm+AimnFybrptnTgm0Du7+vv8e3z2La+7HO7AAAAuElEQVQYGb3BV26DQBQF0PumN3oxxTb2/jfpKAqISDPAl8/B9xlcImyHK/oywwW3MrdI0gK/tBupM0hz7Plw1j2JqDQ4YGmVIWl43IaRVg5x2hhGe7lGVEE5/ccMojLa6bjWSOhpp8WBkVZljyNFy4iIte6NM2JAZnFqwY+iwGZBXBU4dnioEKca/8JmCY1CgppriT+ynhVSeB2mSnGAq2oOtUCabLyfOJ+8byROKHm/S4UrhMA3fAAY1AcxAhEI8gAAAABJRU5ErkJggg==",
CZ:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAASFBMVEX////J1eIpV4slP3NiMFTMFR709/nXFBoRRX7rio0SRHx4lrZniK01YZGdITa6ydovPW6lIDIUR4BiXoPr7/SrHi+yHCyJo78AN5mYAAAAgElEQVQ4y43MVw6DMAAEUfouDqGX+98UAoowxfbO99NE1RhpmaTRIMmqECGlKfeE6QGZxCKk+RQaDE5p5Z3akN9YhOzdU96kc8q77BcNbg3lS09oMrz1gO0MBZoshwLbCRCge3eFaQcI0LuzoH93wsDuD9MaUGB4t0Nl94PSbmsFe0sUwB2zTMMAAAAASUVORK5CYII=",
DE:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYAgMAAAD16ldTAAAACVBMVEUAAADdAAD/zgDGIigcAAAAFUlEQVQY02NgoBEIhQPqMlfBAVWZANYST7G6bxb2AAAAAElFTkSuQmCC",
DJ:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAeFBMVEX////a7Pm+3fWo0vH2/PrXFBo3ukwSrStqsuc+r4ggsjdytuj1xMXJ69Tt9v3p+Oz9/f763N3ztbeg3qpbx2y86MOO2Jp9vOqFwOtwzn/++PjpfH/mZ2vZ8t180oqYyu/skpXodnr1xcbqg4bbKzDgSU7bLTPaJSsElXznAAAAsklEQVQ4y43RyRKCMBAE0EYIrQgYNhfAffv/P/QggQJJnD5NVV5lUh14u6UogF6sZRBIfSEEvL0QAn/3GwjtCyGQnoVQa1dVGMVR1QTa9/cmM4Olqh5eb3BW1V0Xx482jutOBr4N1o1S6p0Pb01W05ijVqnBbQ78iTl73Z+NmYuIVpjl0JfvmISkHQ5bS1IAg21ECaxCUgCPJSmAwYmUwCKiBCYhKYBzHzEDHZWMYBVSlA+P4Bt8qdgw0gAAAABJRU5ErkJggg==",
DK:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAeBAMAAACs80HuAAAAElBMVEXIEC7////WTGPYV2zJFjPigZEAQ1emAAAAJ0lEQVQoz2NgAANHQWEGDDDsBZXAQFFQVAkBGASxAEoFsVo0gkMeAIyVE9snzfM0AAAAAElFTkSuQmCC",
DM:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAdVBMVEUEajjVADEqKiopIQD/zQA/Pz8/MwCCtZyCnBz////FAy+1CCuNHC2nDS3AAy2bFy+gFC+OTZ+YhH+YciHURxgGaDfbRmhtNDTbOCJxMTQGWCqPl4rdMlrdKCiPgh9NOy7lY4EhSC21OHF7U2u1eQlGNiq+HF/xxJLbAAAAiElEQVQoz92SyQ7CMAwF/aBQ6rhJm7Sl7Dv//4kcEAe7QjnDXGckS08msqyK+awqKc8vhOng/T5ms35Tc9Nwve4nlzQJwV+fPiAZQYVmFODWAjIaQUsNO6DdMhwbQQvNOzzBsRFUaQYB5PKADEZQqYkIrrtLQDRiss9nnvzgx8658+5PvudL+ALoKAsvXgaHeAAAAABJRU5ErkJggg==",
DO:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAYFBMVEXOESbvsLequcrAyNMzV4Krucvvr7YALWL////YQFHp8ui7nJeIrZHywMa6X2RndneXPDiptJ+0usNmc4Xp3d6rzq2QvpV0NjDu4uO0xbJ+PDZOkmSZkJOPhIeLa4ZCUWdBVNTcAAAAY0lEQVQ4y+3QNxbAIAxEQWwc1uTgHO9/S/eooaLil3rTaNmY1gJAw0gVFoZdGkcI0FMaQxr/YrScnCkUyhopMuDq70ctGfDw5r1UBpSnc5ukkLyndyFmTsagew0A0JN5KywMfxKuFf6lvzb6AAAAAElFTkSuQmCC",
DZ:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAUVBMVEX///8cWjL64ufHEzP0xM1gPTI3TjIAZjPSEDT+8/XgWXInVTKKLTMBZTLwrLncR2O5GTP/+Pr2z9bzu8Z7MjJVQjPVIUL309mmITOEMDPvqLU+mJ1mAAAAjUlEQVQ4y+WTORLDMAwDKcsWVr7kO8f/H5oirUdSnbDeAcgBaLoZu5sfB6ehbSpAN3ogzSWwA382azO3eTDA4mRmFmMOdB6CZGZb3rqDUVIbH30ePKCTtEOKWfAFQZIluN4F66/i1ecVQ+2O0xM/1FwtB8sgM7M15pM5gWMvJyOFBaDfyu2ZXF17/uK5PjeJEYRVDyVJAAAAAElFTkSuQmCC",
EC:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAA7VBMVEX/3QD72wkiYZzpzxqBllAPVqL42QEDTqLtHCSyKETivAhZfWlwi1rdyhyMcTVfgmS2J0DVvTxuVCOvkRrw1iUwaI+IahrduSBARHxrVz2/oQXjsCDIvht7klJiRRuZuhicoTyQoXmqMUifciarxx1rtVWOo0BnhXY7eoaCq4aQrHKv0tx6lo/wzgWFl2I1UoDcwi2pkj68tiZkb2HWuBJ8YRNjV2aAYjPApUVCcXiiWlxcXY9eoIzBtyNWi0I6bHyiY2Gkf4Gdgld4mG6Ao56AoJWgkH9Ch3WBy+Avg5+0oIb0+fpohYGmgYAKcZVq2NRJAAAAwklEQVQ4y+3Mxw6CQBhG0QEElA6KCCIde++99/b+j6MuBcO4Nt7NJPOd/AD8e1YTmwCIGIwRnGoMhi1JSiehlEqv1Z5GERCHKIRmJBFCQaJdCtM9q1xmzS6Wij6Y9WLbUmk3N7OQk1Terlwqx02eCi6x92b0uVqlr3u+HRgA+V5ucfNPU381YgJDCNJO8X4oOjwM8vpkWSiMMywNgShmc67L1VkUAnFUtvodRkZxCCRxEs80Xk8QJsIJwodPEP+yn4IPXesen6UX1vkAAAAASUVORK5CYII=",
EE:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAZBAMAAACx9nFWAAAAD1BMVEUAAAAAHDQAcs5AQED///80rM3yAAAAHklEQVQoz2NQwgIYBqGgIBbAMAiBMRbA4IIFDEJBACXuRRGWf4hoAAAAAElFTkSuQmCC",
EG:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAKlBMVEUAAADOESb////+/frTs0zz6s/8+fDx5cH38uTZvGXt3rLgyYDp2aXexXiDW01ZAAAAR0lEQVQoz2MQxAIYhoqgEgyoNsGZcEFli2YjDEHriNbNGIImc2Y6Ywr6XMEiuDUaQ1A5M2qpG4bK1PLyMAxBtarlSXDBoQwA6zcsph+bWPEAAAAASUVORK5CYII=",
EH:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAYFBMVEUAAAC9EhvaaG/++PhVVVVVpn711NUAej3////EERugJCXONz/qp6vHHCbnm5/jkJRHVDAjAwQhZzahDhZ9Nid6ChBKBgrss7btuLvWXGPyycubRj5YoHr56On55+jxxceEtdQhAAAAf0lEQVQoz43QSQ7CMBBEURODuyqDQyBhHu5/SxYGgoTUqb9+Uqk7TEGM+0GEXB1ESE4qlOZJUprnu3rt94VsEkqn/vLAXzNk1wIAjmckuJCsIoAq902OCmxz99SmU0we/D3m7sDrbeP2efjWFiqw3pkERzMFLs8WKMyamYXRtF5zYBKvMQBhugAAAABJRU5ErkJggg==",
ER:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAATlBMVEXkACvQEkJ/biqoQip+WZqnNW5XmilBj95DsCpVfcfQFivpIirvTCrmCyr6miv4jivsNyrtQCr+uiv0dCr8sCvqKynxWyryZiv2gyvxYir2rxYVAAAAqUlEQVQoz43R2RLDIAgFULovguKCMf//o601aZKO2twngTMMM8LzdLzedwRy9mCY8w/DOj0Mv2nheS4siqWDpxEGj9EH295cuspFIhmjU80zSid5GNEy+NS8uVQ6Aqk0wKihlozLKxjW1ioyoQoPl/Nj2qgZEZ3Vpopu75SKQ1IWrXFcRQsk47SIdoaqaIFAOHg/INXRCua/kSbawg7awB76wn/oA/egnBd9vxIWfGLYdAAAAABJRU5ErkJggg==",
ES:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAApVBMVEX6vQCtFRnBPxP3tgCkSRTxsQC9miCtkjL3ugDcdwrVkwndpwauUEi3k3ecLQyvGx01YomtXy3Zhha+gw+4LiCzn4jKeBKyYgjmoAOkXUK/RhC1kJmmKh+0oKCbYwN5OAWWHxSVi0HypQNcdGsDAgC9g1j6vgSWhnLfsSXCn169cE24eBuaNwzQaiOYagW8bxWIOhqoKhPLdq4yUHR+UgVZLWaBHkAs3esWAAAAk0lEQVQ4y+WTVxLDIAxESQwBAwb33tKc3sv9j5YbWJp8JvurNzsrzYpMkCI/BU6RIt9phqIcJSOpEGBu7c2WA+iXOWmbtTmTACh42PdelSgwp+d2nXdvTjuAc3X5vL6qJo4XQEZ9qd8PXaR7yDE5GFOf6XbNRrmB8cgcKaUraJm5z4NiE4RLH3FyIUaG6Pb85XN9AIg9CvrV7UGSAAAAAElFTkSuQmCC",
ET:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAY1BMVEUHiTAUSqtqgW53iWVEnSbjRhaBkF3aEhr83QkPR69Ha4cnVp0ZUKKnp0POFCEHekuUm1A4YZHKvSuuHTp7KV5TNHtNRoEuPZdfMXMLXYMJamoLYHzw1hAkanVXdXozXpbhRRf5w2YuAAAArElEQVQoz83OyRKCMBBFUbqjjTcDBCdwxP//SrcESty48C7zTnWlqv6o9nq5XNvv7gYAt2/nYhQ6j8Q4P7opeoBHDQ+Pcql20+4CsXPWRZB7MZUwoWbJ5Wzm2K9Ah5g3sKcDW4EKQTMxaQC3ArP40aulpx89aQXuAaeqzmD+x+201xmsCyFkOBfLtqqLml4gBET6plxmsG4GEIFh5hawrg/H0+l4WDwv4Yd+D9+JchLxuc7iKwAAAABJRU5ErkJggg==",
EU:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAANlBMVEUAM5k1Unj4yAJQY2gbQ4dWZ2MmSYEKOJLmvQwBM5dIXm1DW290eFCNh0LvwwedkDqwnC1pclj9NsmTAAAAiklEQVQ4y82TyQ7DIBBDzQyzELL+/8/2kChKGjqt2kPjm8WTEZYBbqWUPoGAPI4ZqDEntADMwEISgjptSXXSAMuh3VUG746+86G0yd5PB+b9i0grFtgvZJdCpBlpTk+NKHmTlGsi/7qG/xa+P9Piwuu83c5zPMhEsi5cKJ65Zl0Xrlnft8R8rz/8AMaKAyoFhDUUAAAAAElFTkSuQmCC",
FI:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYBAMAAAB6qqLzAAAAElBMVEW/ytoAL2z///8bRHw2W4sBL2zkHzVXAAAAKElEQVQY02NQAgFlQUERJQRgGISCYMAMFGRAAoKYQJR+glidNETCEwBPSDATCt0c6gAAAABJRU5ErkJggg==",
FJ:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAA+VBMVEViteVgq9X79PXfeIjAyNrzytFhsd/IEC4BIWmrts5lo85lptDbYHTYVmuIk7J5irCJk7Pf4+zs7vELKm/elaUEJGvLcYX219zJRVpzha3VSmDckpvzydBGWI1neqX9/f5eaJfQd4x5uuDF09nEy92d0LjTYxLESxTWonzfkYfcuADbewfURVyp38HReoTOKUTn6vHY3+by8/XaXXFgdKL14eXU2OW1FSSftMTObwzIVRG9PhrHZ3et1GpktYemw9SR057SjgO4k3jbhH3BeYLAfACJyqXBOhmyonUhqV/K2czLubjCx77KjJLB28x80qPTbVfghZTS79+PfqviAAABA0lEQVQoz9XQ127CMBQGYCcmtnFIIIGEDBpa9qZA6V7QXeh8/4epE6eICwv3tr8sH1n+pKNzgKFNjhxCSBbjLCtk/8DQgCh7rqFZjHIYMzsvhIQkNIohZ0UihBmW43lZrWKssttqsLcQYkGSD2QWzAI7JpJAetF+eGovzk7oVusp64pxVS3Prcxva9pp9Xr9fuucboZpaLlSPh4msiqz0E+HUbqdt9nnc7hU0vUkrMjX40SHlVzJ5/BxOByNPl6aKeRss3DHZ5TD99UrhN9rWwG7o3tBMB4Hnkdl8D78Ggy6d64ugaiuTiG8vaojCQS1iQ3hdbMGpEE37uUpAn8J1cF/yg+lnxmsPLCBHgAAAABJRU5ErkJggg==",
FK:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAABIFBMVEUBIWkxUpECImkxVJgoefSrtc2qtc3IEC4BH2bAyNr9/f7YV2zPbYMofPytra/tvMVfZJLzyM/bX3TVt4n10ddEWI3V2uc7fNnFzN15hq96kLnh4eG0tbs/XE67jkZIkP0/UIZWbJtccJ/a3ulEXZLutb7KeI3S1OLGqX6Ol7LY2dlOaJ8QLnDS4/22l3jBuLrGhi6fez6/l0NjapfFcYncZXj33ODy9Pj65+ozNFwqLFi/bUxkUVe0akx+ZVoNKmrOoWtFYZmrgk7Ju5NWl/plh7zNv5nItae9sIyVjqVHZaK+roi1yuqUqtKucT2CXTfCwsLh6efHx8fs8/qTmImjmYWhlW9HX2Avbo9yeZ+YrtavcCewpKLclCqkh0+Een1WuH0HAAABGElEQVQoz8WSx3KDMBRFZXACoXdTTce91/Tee+/J//9FDIFxFiRa5mw0mntGd94bAZL1PQQAsIBhi7MDGVACD/JwhiSruJnIUYKkyiAfOSJDxY1FjhpJavCLtjSjwk4JAsMIfjypxPfvBE9JRSyHJECLml6MKcDE0mHHNJkaXZhXK5MxH1cTU3ZejdL7dcMw6tmLAASqNKK4eBhXCckomxmlS1c3DMNkoqxKAsWl60E8PySHTiY+Wk+WlYm8EA1+LtzzWTIJTlq3d2/3D9etbfA3Ddvul8t9ey+AiE2zU/7o9dpnTYgIdL37rL1eNmAeUq19vncvjsVNiLix09Zezh1xaw0irqyLB6dHu9XVZVg3nnwLgIP/5gs+uB66Tp9GbAAAAABJRU5ErkJggg==",
FM:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAVBAMAAADGNLEtAAAAIVBMVEV1st2EuuHn8vn8/f57td+/2++s0evF3vCRweSRwuPV5/Xkv4TwAAAARElEQVQY02NgIB1wNmARTFLDIuhsgkVQNJCBbMAIoQRQBJkKQaS4ArIYy2Iwl8nKgZBK7GaSBLD6CKvfsYYSxwQy7AQAsTEGpTY3grgAAAAASUVORK5CYII=",
FO:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAdBAMAAAAqZzNAAAAAIVBMVEVIUZTvM0AAXrj////f6/fO4PJYTYvp8fkBXrh4SHyIRXS5/KFiAAAAQUlEQVQoz2MwBoEiRsGkYGM4YBjSgi4gEAQUDHGBA4YmJRAACirBgQYDBEwUXMCABASxABIEsZqJ1Xas7hx20QEAg6prHYHLQ4QAAAAASUVORK5CYII=",
FR:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAD1BMVEUAJlT////OESbvr7aqtsYrjF9NAAAAGUlEQVQoz2NgAAMWQTAwUgIDhlHBUUG8ggBpKyX5efKDZQAAAABJRU5ErkJggg==",
GA:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAeAgMAAAAjs7ROAAAACVBMVEU6dcQAnmD80RZhpyIpAAAAFUlEQVQY02MIhQMGOjBXwQE9mHQFAH3AY53KCZ8uAAAAAElFTkSuQmCC",
GB:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAANlBMVEX////w8vfyxcx8jbJCWpAOLHFVa5sBIWnIEC7WTGLnv8qAkLTheYpecqHx0digrMfz3+T21dqBS5WQAAAApUlEQVQoz8WTyxpFMAyEpyqOuhTv/7IntImmurAzC59kfsIIhA5wnn6iASMLgzbIT2Fk6joUaAUKBsiJm+kJ0iyuR1mQBam8Cex1dINkZ6EesSZwrR8JfdYWl7AcbCRw5ypytYmPpy6w3X6jL8HXL6PxOODgTPYEcnXmFe94cuBsdJzwpIFrRwK3WPkJLQqL2aUoUVisXjOvLizWWNyMVljrV0gz/wdhEi0lRIbcAAAAAElFTkSuQmCC",
GD:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYCAMAAAC/Wk/yAAAAdVBMVEUAel4KfVrSICPhXh5LU0hKVEnVKyL80RbOESbKtCRknUHiax7vzBn5zxbOESXwnRrwmxkehVT5wRbbxR94pDuhsS8WgleSrDOFqDeroi3lyRwnh1PPTSN6UjxIk0ivMi2oIzDsjht5Tzy0uCp6dju/Wim/WigJFKgCAAAA0UlEQVQoz5WTWxeCIBCEByjYQMu7lZZ2/f8/sYcSS9eyfRnO8J0DCzugvrTmlYiI0C/lJpKcjkByjlcPHnarr7U7vMAlbGomK7VYeBDC7nlsbwXeQUBkwRgLMgEMQEBsB2iwFc+dAQgUZdhjYVl0vgdF5yDOw0RprZIwj73Zg3FqvVnVpBTVFcCAR2My7zanJDk1mADdxbutNka3PCjyq79Rda+dq2/80fhsRsqpZmY/z18PPvML5w7FzDH7ObjnQWaUkpyOMrPeRGtOx+H6GtcH43Ma/s6PrLEAAAAASUVORK5CYII=",
GE:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAPFBMVEX/////AQH/k5P/2tr/VVX/0ND/8PD/AAD/v7//VFT//Pz/o6P/eXn/5OT/6Oj/ra3/QED/bW3/AgL/goIzX1AkAAAAmElEQVQ4y9WUwRKDIAwFMTQsBRGx//+vvWpkKnZ66TsyO0wCmzhn8wR4uOtcgCH6HuhjMKAy98AZPWBJKq2qBbU2qqQ9CUC2YAbgcKN6RBcLLipb0WRqfPVr9LbrUHpgCeH2O0abFWA9HbuJoUx/AQ53fdvH0Z8Z9dEXJJztCcLi9/akTz4eQMk0ORsubcvyrY+jU/i7BfAG2HUPLD1uY6EAAAAASUVORK5CYII=",
GF:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAY1BMVEX83Qn23yqhxlNuskvp3T3T10oplzoHiTDaEhn73xo5nD8YkDVwTCRPpkX81wh+uE+yzFAndSzoZBINjDLwlQ7lVBPvjA+uKh2NvlDy0SwKhi/yng7STSr6zQrbGxjOGBpHZClid4zIAAAAkklEQVQ4y43OyRKCMBRE0UYgdDRBZpzx/7/SRVKUbnzdi6xO3RdUrpEG+LMIgdqJUIoizY5mCF+KEKhPIkRRivB/9AfmaN+bMEVDECCK2KyrANuBJMlws4q4v8jtbZ8GZvIxCvDJYeY12nBagGVCN1qwzU8RrT/u61SI6ihC+IMIv6IW3KOwl6ICTFFIq5wI4S8f57kRnLhWXtsAAAAASUVORK5CYII=",
GG:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAIVBMVEXoES3////tS2D53Rb3r7nxdiHqKCnsPzTuTWL40RbygiCgUPRPAAAAVklEQVQoz2MQhAIHBgYWGJuBDMHQUCyCxeZYBJPNaCvYpAQBBclm7FCmBgMYFABxshmQYGdAgKmhoaGLrYBEJJKgMRwQUoluJlbb6eZ3/CGPNY7IincA+Ms2D9VcnaIAAAAASUVORK5CYII=",
GH:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAJFBMVEXOESYAaz/80RYCAgDXshKAaQuykw+SeQznvxMXEwIyKQR7ZgqdaDYZAAAARklEQVQoz2NgGMpACQZUnOBMhKBqEBZBrUUYgiqhm61DndBVJhsbm2FoV5ls6YQhqGFs3IQhqD4tswhTsEkDISiIBQwVQQCjIylg1HlJ7gAAAABJRU5ErkJggg==",
GI:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAqFBMVEX////8/PzVubrjY2rQAArHAAjx3d7aAAzpZm22Agv39/fDen3VAAsAAADUHwnBNwj+/v6+YQTISE6xOD1fAAAWAADVR06iERmsAAeFAQbQq63EaGy5JizhoaTenqG8Wl+9Vlu+dHeTQEOaAAOTAATQiY21GR/CICm9GyRsAAJ4NAC6RQjITgrDVFoVEADBUFa4Kwbv2tu4Z2nGgYSmSyOhQR9BAAFCAAEU+L9fAAAAy0lEQVQoz53P1xKCMBAF0JBswDQQCNUC2MGK9f//zGcGJzDex+yZ7F2E/oyFEOecI2QNOJzjIgwLnGOznIqgrDabRxmIqfnLBQRivd4GsBjouNSh0Hob6uVAxVm0ur8/1SqaGUtaYp7s9ofDfpfMhfGaFiQFAKASWuNuW1Iqs0xSKm0zpFHGlGJZRM2wZapOlUprxYyr+ZWxNGmaJGXszLuzSSeEkDh+vuKYENKdIKcX1/fd/usP6Fxuzjh48sZB1x8JvbHQPf64xfkCAYAUBtYEu0AAAAAASUVORK5CYII=",
GL:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAPFBMVEXIEC7RNU799vf43uLLHDjvusP76+7////jh5bZWGzkiJfqo67geInNJD/WSWDzydDdaXz109nmk6Dsrrj70GpIAAAAjElEQVQ4y9XSyw6EIAyF4cOlOCgXdd7/XSfEMWK16FL/hQvyaVoDupvhKVDTTO4akkJJDW2oR6x514BaYSs6GQbUeRFm7PtK0DOYJBgZhD6HhjtkDvtPaXnWsZP+/746bJlwHh+pswLkIxnBHf5wkCD2N4FEB2sq5yIacvsmtVyZc1r2GHGZTcFbvLYfbQMQf8oUXdYAAAAASUVORK5CYII=",
GM:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAD1BMVEXOESY6dygMHIyFjcX///9/GnmlAAAAI0lEQVQoz2NgGMrABQtgMMYCGJSwAJoIYrUdqzsFsYChIggAuqIr1Y3sy8UAAAAASUVORK5CYII=",
GN:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAD1BMVEXOESYAlGD80RapvS3tjxqsKpE/AAAAGUlEQVQoz2NgAAMWJTAwFAQDhlHBUUG8ggCW8SXefkN7dgAAAABJRU5ErkJggg==",
GP:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAwFBMVEX83QgDCAD21wiuozAAAAIAI4cANgAAAAAAJIgBAQAAEwAALQADIgBpcFJaZloiPHbZvwevnAZNXGAtJwEAGgAjHwEeGgAWEwDozQuGhkPfxxcMCgBXTQIAPgDHrwYBUgB2agTw0wwtRXDEtCQ1LwEARgCWhAWhjQWBcQRBOQI6TmqimjUGKIQTMn28rSgCaQAAWwACJYa2qCt8f0nOux+PjT6HdgRmWQMfbQG3oAY2XwE+cgJ+kAQjRgFklgMeUQEp0IWZAAABkElEQVQ4y3WS53bDIAyFsWlQ8N57O3s3yeke7/9WTUzi0dL7BwTfkXQFaDRutHoct9K33X6zYusIMVBHand53nX7k7gdgBYKu0sx6vZrVPXA6qghFbOcm/WpPoZr1omKT8g6Vi2olXWEozUDxQjjqNw0AY7w+VxaLThStTq0dFZM03e1rt1sWWGtqQMzQc/MrmdGDfSBmRW22rttGLbzebTwagCOtS7JuKp6gXafIzz8FvUfhD+HgChcRR22AviuW3hL7x7eRRkoSSRVAASI3WJpZvPFzHa5oKAQkiuOotD5QkQIiUZm2zyQygqZHkhKZnPEVBpeQjkgOCTfH/KvD3RXkMWcjEAFWc73359BCyLDnHDAS5uyfHgzOw6JT3wQHEF5M3ogSoAP0suQkj74agtcECB+fhJ74D89XjUxe7WDl5dcbh9sCEKcdbaL9/2UXMUBaeIZ5Y2bm7FEpmnqSLyM8GxnRvOGixn1QVLSKeGWBnDdWbF4NZeF31iWZOkfEMBb+ont+fxvNtDls/09pD+pWy+OXXuEXAAAAABJRU5ErkJggg==",
GQ:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAeFBMVEXjIRj19fXX19cHccT//v4/mgLp6ek+mgAAc87////39/f6+tbKvrXt7bo4kdkpjEbPz89atFoQe9E0lB4rYqsag3fBLDLcIx2bOlF/uOa82vKlyaW/rqHc3Nzj8PoNe6IKeauNQF1jT35cUYTx8Z/x8Z4xpS1FpD+p/g9EAAAApElEQVQ4y43Q2w6CMBBF0SmMdUCE4hUFxLv//4c2pCXGpPTsx8lKc4CqJdSC0i0I5YpC2aNQKhQiM0coAwqBmQ7GZ3q4uWRTK1v2HzsoJfvTa217BqGc/Ekldd2qMJSzh+37U8/B0l1UXxQJ8GKuEwt1Ht1oYdfNwOmr2fRaG8MB+PMfmbVmDm1sKNro7oTB3RGD6YEw2BAGH4RBaKANG2i7ge4LDjkZj7n10c8AAAAASUVORK5CYII=",
GR:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAElBMVEX///8NXq/l7vceabQ5e73T4vEDTXxUAAAAL0lEQVQoz2MQFBRmUBREBQwkCzowIAPiBaEgEMVM4gUptJ1Cv1MIBLEAEgQH1HYACa0Xnvxthh0AAAAASUVORK5CYII=",
GS:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAABaFBMVEUBIWk/U4gHJGYBHWTAyNoCImr9/f7IEC4AIGertc0BCiXIES/tvMVVbJwYMWDzyM9CRUs9PkDZ3ukjPXangBIyQHVKJyH10ddOTFbU2ea/xtfYVmtFV4lccJ/bX3PQb4Xutb7cZHjKd40FImI/OEBdPCoQLnAhJEdYRCw+LTCgeRMhLUZiVj0mJy9RLSVCWpADC65QVVZcfIdDXHhobXheXmJcaG9ojQAQG6Nico48R47YWG1eYZFiaZbNaYBgZZPFcYn33ODDytzy9Pj65+rGzd2AFxKLFA46GEN6Lx+5iQjKkQCGNBYwSYGthBBOU1VNVl5oZFwULFq0u8mirMIGEzV5Y1uJbR4xPR4UK2ghNI1KUFQHBwc3NCYAN0S6p6JURl5MXIF/iqkSEhURIFlKTnwmN11LUFJpfJdqi7Zci5ZNfyBOVq+GnbdXaSMAW0GDmjFyk4p0lUwOEYh6mqTs8u7R0uDS0t+y/IHtAAABSElEQVQoz5WSVXPCQBhFN6RJFkgIwUJwaHF3d6i7u7t7/35DsTww7PQ+7E72ntkz+WZBkdZYCQCAnFLKxY0o220sGBWsJqJMB6REsGp38g2sV6lUapkUtbiKDoHpgKWKk29HB4VsSi3BJsT80C2SpJQkW28K4qep33kjfjgAqRH5K6BHixsM+BIgEKBn03QZMextYBK10KyzHTXZor+HavyxcKWP7Q/l0TbvrJQ6P8MIDrPL0j/X5nJpY+xjV9XDGrzNXu2Nh7BqHOZaVwYz13mjsXB6FOyCrM1Vlg7cqqHN3eGkk5nnh8R5WAHGRx/n8tns09mhAo7l4Gr85vb99U5/gQBlKweh1Ocbg6W2EGqOc/sS918n2yi11x8OHr8kLWtaxI34zPKOLqDTLc4iQOCbD0G4vhCACI7gpsVXNjnnBsjAwfKf/AKVHCq/s5gwNwAAAABJRU5ErkJggg==",
GT:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAZCAMAAAB0BpxXAAAAaVBMVEX///+6yqvv4p39/v309vH6+/nU3shJl9DC3O/u8emer4Pg6NrC0LfK1MGNmVN2lFzt6+qoupeXqn7NxbPn7uKMpHLczqiDjGHl6t+Lfl+itpC8ypf+/Orc4d7k2bKAbE7t3ZHo1oT17LVMH8IaAAAAb0lEQVQ4y+3StxaAMAgFUFINiS2x9/L/H+kaJ3Rw863c4cEBkjgGopjbCH74DgpA9QSmmagKxVISWn3unKFXBJQBZs61HJGAzkLLj6n2FKwbrNq1cYWmOuqNlYsdMnKZMuSO5Z2k7yh7ofB/s6/gBbVpFumu4BL+AAAAAElFTkSuQmCC",
GU:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAVCAMAAAADxFwsAAAAeFBMVEUAKXvGITnBIToPKHYXKHSS2/ydSWuN1O+VU21bNGxnmrtxwryRZXWMWH46ncKMZo2Wv9+i1+9WtZE1pluWuMigkrKYz+uOWXVSOXK5nkfm0V97WYOCVoCLSl6DVH66x3lTodGAooo6kdaci56Zt9eDtbW75PhOm2RmMApHAAAAdUlEQVQoz73TRxaAIAwFQDQEEOy993L/G3qEZOHzr2eRKjxmhC9Y8f+BADwolZIcKJXTRjLglBeFUzQMUv3kLm1JGCFeGnEkYaLPo6rqhIQz3nWZZRFd415au9qA7tpscdyFjPHAsPQhsDbTGPh217/dI/dnXjymBQpqu6PsAAAAAElFTkSuQmCC",
GW:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUBAMAAAANaGKIAAAAHlBMVEXOESb80RYAnkkOAALtkBpFbjySCxrBDiKwDh9VBg8e+vNZAAAAOElEQVQY02NgAAMWQWTAQE/BAmyCE7AJmmEKchgbm2GqZDZuYGBVQgYgwckJmIJt7FgEQWAwCQIAWrwetKTIeyQAAAAASUVORK5CYII=",
GY:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYCAMAAAC/Wk/yAAAAb1BMVEUqk2pJonyjyqM3mXIwlm3U37sdBgW+Hi3/wg728ND/3XiEvJZpsYpfDxaFFB9CIhDp6841CQv/yy//xRn/117/6ae81a//45CvfQv/0Uf5vQ10SQrdpQ2mGiciCwb97bv+8MOvgRvy6MF0UzajtpZJ4in6AAAAnklEQVQoz42T2RKCMBAEUYvMogTEEy/w+v9vVElKEwJm5rmrprPZTcpnnlAp1OOeLmZxENDNbd4up5MoiEtVntebbbbLIyBQqNNR5LDP/kjARDe1vLMal7Bg1/9BZUwC35j+LkMScGL7xUhcfQkX/PUPSMCP09+TQD9a1eLFSoRgFYBtGoJkNfsYcjzkwNkvJJeCXDN2cclToI+LPdcX8pQWlsH90IEAAAAASUVORK5CYII=",
HK:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAVFBMVEXuHCX1eH794+T3mJzyU1rxRUv2io7/////+fn//v7uJC32g4j7vsH5pqn6t7rwOkL81dfzXGL/9PX0bnT3kJX7y8393N3+7e71fYLzY2nwNT35sLPTyISVAAAAmUlEQVQYGe3B13XDMBAEwEXcOyQSzJb679NugBC/9TyDbzeZjieycsIDQUmPBxyrVnwQABS7MPacPe75eWs/zcq188+ccKeTIpdcUeczkxF3JtXK1Znc3xSJBrccRawPoRlXPEaM1aOG1S024YOw+lZWXSrGXgsp+1sOTRiKdMp4SqPHSD94sqRNyAkjYZfZAHjZgme2hH/AL5JVBleYonGCAAAAAElFTkSuQmCC",
HM:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAflBMVEUAAIv+/v8LC5AiIpopKZ5VVbICAoz/AADAwOKrq9n/S0tCQqnZ2e5fX7ZhVKrrbXj/8vIREZL/x8f/w8N9fcTBwePU0+tMPZ//09PDw+TGxuUYGJZ3d8GcnNKLi8riY3T/TEzy8vn52d3IyOZKSqwyMqEVFZTiYXH/wsL/R0e7vyoyAAAA0ElEQVQoz52Q2RKDIAxFAwgo4L5btfv2/z9Ycasd2xnqfUlIDpPcgIiUywDA4dzpAvP8ZwzflN87lE6g54u4lAA/0YxqUGPVEnPdd253yk5FgDgPiuCY6ffUw2WKZ5B/0dwkBMzApfrRx24q5ygoTh+je11ra8xkFR18T5uhWSz2+VDd7SZDaLAnS42N52FUjSg+V6OP24X1MRK+tzy4qx5Cx6Rm8I8oNQQtsi5ZRj/DpGmS0IRsEWpNOGkjZEuTdUiarvbGSuG1lzAk24+zRS+3ugvY9WUw4QAAAABJRU5ErkJggg==",
HN:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUBAMAAAANaGKIAAAAG1BMVEX///8AvOQ/zOrZ9fvp+v33/f+17PiX5PQvyOky4WdkAAAAQ0lEQVQY02MQxAIY6CaohAUwQIEBiGBmQAHMIiDS0QBFkDWAgS0BRKIABwb2AgYWNO0tINIDTXsCiGSDacfqpAENJQDF4xmB6xfoAQAAAABJRU5ErkJggg==",
HR:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAflBMVEUXF5b/i4v/z8//MzP/VFT/bGz/RET/////AABkZLlZk7H/f3//ubn/vLyOi6v1FRhdMoqHZ6isdo5rWaFPcpCmWosrhIr4DA7rsr6tmbGIO3ksFIf/q6v/X1//5OR7DFTgRlC+UVZWSYHnh456M3t+XR/rhozhPkchoeE/gXy+3cuTAAAAjUlEQVQoz9XNxw4DIQxFUQZiQ4Bhem/p5f9/MFGyMwuQssqVV09HMlORsV9g10XArGxGraumzALQteP2rK916wLw/qguWp/c8UDhjjTc4N15oDuTJBQSUQqkuweTxHwuCDlXaao4D0IUK+Ia8RoWC2AXCEL7fW09uCcVZgaYTUF35pX3iH3OYpom9p+9ACjyE1njVuFIAAAAAElFTkSuQmCC",
HT:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYCAMAAAC/Wk/yAAAAxlBMVEXSEDQAIJ////+8xOZdj2E7fUD++/GPuI1mixyVdqEjNpFSjFf25bdAjlD99eHr4MVsXpjOETOly6yDnj////lnlmr86+5moWaost9Zk0fwztW51b4/gUR3p3fo7OPy+PPAwMjd1MvTurKdxKHXeWDPniCRnCsifTW/gSxWZqzQuoU7S5ZIhkxrnVTJ3s2FqoG5kzC6ki/18Nl+sYrw7eVMWZrWm1qOk7eOlbySexqRghnUm2ilTFi9Rk/BcUu+aUdTXpRoWJQbxs7iAAAAqElEQVQoz+XKRRLCQABE0TDEnbi7B3eX+18KAiuoyoQ1/E334iG9L0N+F/afGcZrIRA88uPFhLOb1wHHep4TXjfE5zYR+zzeBfmI8lhhSUU8HOLhrd5W1aYWQ/wDvgUAVdLi+iDSJQUA0h4AAX09JslpRQdQqFnCLC3OlyKdCpYGgQpLkGS222ckSbAKBEryyHQdjnNcU5eldjdgGAxDUVRVmx0OkL/vDmpgDrPnqa/8AAAAAElFTkSuQmCC",
HU:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUBAMAAAANaGKIAAAAD1BMVEVHcFDOKTn///91lHzaXmqHQA4RAAAAHklEQVQY02MQxAIY6CboggUwKGEB9BM0xgIYBhQAADUyITX9PIBgAAAAAElFTkSuQmCC",
ID:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbAgMAAABzfiX9AAAACVBMVEX/AAD/////f3/sDLJDAAAAFUlEQVQY02NgGFxgFRwwhMLBYGACAOpnMc9afqfwAAAAAElFTkSuQmCC",
IE:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUBAMAAAANaGKIAAAAD1BMVEUWm2L/iD7///+y3sv/174BQJ8QAAAAGElEQVQY02NgAANmJTBwFAQDhlHBwSQIALIxHTlPIfkHAAAAAElFTkSuQmCC",
IL:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAdCAMAAADvl95BAAAAM1BMVEUAOLiOpuDe5fZ2k9k+aMn3+f1Kcc3///+/ze1aftEhUsEPQ7xjhdSmueYzX8bCz+7Aze2vtD63AAAAaElEQVQ4y+2TUQ7AIAhDUYGKOt39T7sLLINk/izZ+25KgZQQhMLCGoS+QHiZN3c0iwkr8+kKJZl11W6W5NmRy9Dj4FHYGZ0bARBq2cs4FQB0wneUkOMsgyMZ41sDWMxr72f+Kmyqwi0X1aYXnak9dEQAAAAASUVORK5CYII=",
IM:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAilBMVEXPFCvTfYf19fTMJzzHW2fLRVPRj5fJEijMEinJLkDJhnXHTl3LGi/QzcfCGi/aw8PLZXLf3d3DREfGqJHcxai8OzO9fWfKnqPKUBrFS0i4Xh7KP1HJnpfPdoHRqK7MPE3NlIHd0YLVzJK+US/X1tbWt7vPgo3it7zSsrbt7e3EnFbmvcLMt5P17e7l64v7AAAAeElEQVQYGd3BxwGDMBAAwQUEdyIn55xz/+3ZDRjp5Ydn+F/Kh7WAiDAgm+km6XtB55PU8p0s1801DWswiTCkPYjEt4fIacUwgay7B+XR4GJfxTOsdgsc8kuYtEGwzXGI952CKi5aN2fFS1yZKV7KYoQXO8ZPFPELb/BiBXq10vVZAAAAAElFTkSuQmCC",
IN:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAMFBMVEUEajj/aCD////f3/GpqNhPTa7MzOiOjMthX7f5+fxubLyFg8b4+Py+veF1dMD9/f41r+HyAAAATElEQVQoz2MQxAIYhoqgEhRoloZPgrHhgqZuKcEYgotNnK3QBfXb/J5koAsq722NuG2Ern2Z95YsDDOLTZzNMQRPuKX0YAiiuHMoAwA5/S6KfoLQ6QAAAABJRU5ErkJggg==",
IO:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAA/1BMVEUBIWn////IEC6rtc7AyNpYapoXNXYuSYPl6e/S2OUPLXE+Vo3M0+BNY5by8/dtf6n19vnzyM+ksMnYVmt9jrNEWo/u7/MoRH4IJ22yu9GNm7zEy9x0hanW2+eSoL/a3un7+/cKKm9dcqAqfy9neqW7xNc2TodabpknQHuXpMJDjUpRmFP88/WCkbXQd4w6d1kueDq9qHUdPW6LsprGboXXYy/dv56eqsYfO3r21doxhTKqvsMrYVpBZIBaoFt1mpPD3cPnz67X59c5VHjfdTR+eIVdUGLy3OJRbltqp29ReIG01rRfWGnLzcPlybaLeoGMGTyUfXt6MFO8Wzf21duekd1XAAACDUlEQVQoz21SZ5OqQBCcJSx5QSQIhyiCCfFMp17O4eX8/3/Lm1199b7cFFVTW9NsT3cvtFu9AWDJkiTzrp62WwSrlw55I0ra5c0D6+wAPQA57MSqpkmF/8SZ7zvYw0BOz3lHqKFyoICFABS/PVNUulhrV7psIagABct4u2j6ktRcNMzgZ2LsCbG9PpltPs9s5PVlHaR3yu8yedJZ1FcfN+VNrM2VyFbfBXJRk2y8KJfloqxDECWoWfOnkaR+c/EmqKeVMyWPt3V5eTm7J2QYOC53JDxptU8PYrqt9hleoBOiD55uNrf1rP5EVQXtMcASsH/2jHsIHQHVAEbr5fWH8npZrwE0FH6A/Td8gNBxbKo98njnfFnesXs9sEzQIMor38O7o8AVURjVXESxdwKdPDz057iuSMbEWzphnnWwm6pIAibuPubH8Wr1ZPLxFJMJh0xY73T1HDfrZJGRHZPJfvze/vrKjskQz+aEOtGR0bM9YkSo2RbJPG+3z5EYKzq4BdBA0bsZasttpiC3I5IBcHer1c4EekiGBonL96NTX6gfyXwDVJ/M6fnLyyQQDwmLcUlDNxXK5XEi3mI+MHi3f36PxLjCZIahKaxPYuri1EtNLRXJFJbMdt/s49hAnZwppkDRkWLUAQ0NEcngQq+vUPAxTyZn6LVF4xT/ckeFhdzJIRmSO5N1xghPRnP/Aj6VNP5QC0LnAAAAAElFTkSuQmCC",
IQ:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAMFBMVEXNESUAAAD///9+vJy83Mxkr4lxtpNUp33b7OSHwaMljVjV6d/1+veczLM/nG3k8erANtJ8AAAATUlEQVQoz2NgGMpACQtAETyELqh2aJLSlvtogiFKSUquFiiCh7ZNCU5SCUUVTH/+rrxk1ypjFMGpyca2Vz4be6IINuF2ElxQEAsYKoIAxoYwlops4bIAAAAASUVORK5CYII=",
IR:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAXCAMAAABODP0nAAAAVFBMVEXaAAAjn0D////wkZHkSUme1KtfunRduHOo2bTjRERYtW7xmpriPT2k17DujIzxl5f+9PT96enxnZ30sLBDrVzfJyeKy5nrd3fsfn7tg4P4y8v0s7NKuoUCAAAAkElEQVQoz+WPRxLDMAhFlSBLVrOae+5/zyCcsrAXrBPKvIH/FyBuzBA/ZRyVtlprq9QbloDdoOyhj2LuuxC6nvKF7xw+8yzu58j5Ynk2pr0+9sQwuhpLLQxjWcGtHCNsw7AB58bsfebciF+nq68XBxAhDggAR4jQgI1FAuqLmKSRHkvKBmMaDEHS1hz6JP4ynkIfCksRzajdAAAAAElFTkSuQmCC",
IS:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAdBAMAAAAqZzNAAAAAGFBMVEX///8CUpzcHjXA1Ob40taZudfN3ezt8/jpsXWEAAAAMklEQVQoz2MQBAExJyVWQQRgGH6CxiBg7qTEbowADBDgpMSADJSwABIEsZqJ1faREfIAYs8yr+qW0IYAAAAASUVORK5CYII=",
IT:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAElBMVEXOKzcAkkb///+q28EBkkbvt7tlcfnnAAAAGUlEQVQoz2NwFAQBYSUwCGCAgFHBUUG8ggBTFC/I4rFoIQAAAABJRU5ErkJggg==",
JE:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYCAMAAAC/Wk/yAAAAclBMVEX////0ys/87e/roKnql6HXOUzRHzXPFCvSIjj//f3XPVDicH7ZQ1XrnKbha3nyw8bgZ3b76Ov1zdL76+3rkw/idhT+7ZL0zrzgaRbYVDXtoQr20NX//Oz/867+8af/1w/rqaf+1gD3tgbUMCr76IbxuL//8/ftAAAA90lEQVQoz42T6xqCIAyGR0ITLTHLY0e17v8WQ8icitn3Qx1sz+tOgLjlEka6XMa25FtE2CGiUOQ0u2bZ9UlildAuO5Cer9/x4Xt+u9f1/fY1D7G+9r0ucBMi5edFmhY5pWK4+ZiJ4TNreCeth/1mhnomP0b4Xpk2xWNCHTTwVVWlJzajDkoCy5dl1ZTSUoMEHJL7jh8dVdvmx6ij7iW4Za/5S3HfTR3EOn5gHgx+y/A1FdbExV+OBi3EGrrPVZpkoqVk+vLQEJdfX3AgbXYU3LTQpyPsbKEdCksF1yi6xoxKjcZsMrjzdbH82SrAAn+6XEt8WKRO+G/2xw9YpS/gVQAAAABJRU5ErkJggg==",
JM:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUBAMAAAANaGKIAAAAIVBMVEX/uBwAd0kAAACHYQ6XnS4SDQEZfkT1sBrxrRoef0PWmhdnQ13iAAAAbklEQVQY023RwQ2AMAgF0H+z8eYK7OAKTTx3BQdwBIdwYKEFUhp6fEnD5wPgOsL7ALyLshW0qGInSLSa3WIEmnWYILVHlW1j62hqNnCom2JXN8OuZgH3BbPv2aAs0hy+aHi3ac2skGBWXVpydo4fbqwzeoyE38IAAAAASUVORK5CYII=",
JO:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAP1BMVEXOESaaDBw0XzYxBAlAm21AQECdKywAAAAAej3////aS1vzxMn1yc7ULkD54ePSJDfuq7Lso6tkeFqqHCxiNTpRDpcLAAAAYElEQVQoz43OSQ6AMAxDUTMbaJnvf1YWVFVBCvHf5skKqmaQAqBRQKSASAGRAiJF2Xl1Zng3hdEogejS57ova7E623ALUYPuXv7RYx/YH61ZyWr+JLIMPZagz0iRkSIjb6w1EqPJOIhDAAAAAElFTkSuQmCC",
JP:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAOVBMVEW8AC3dfJPMPF7ILFHQTGvuvcjADzn////55urjkaXyzte9BTHqrbvDHEP++fr77/Hst8PmobHXZ4H4lhdsAAAAcUlEQVQ4y9XTuw6AIAyF4XKVclXf/2FNjDF0OMjgwj9/YWgLbZPRkjA4Zhc+YbB0Z8MYHp6efB7BmOgtRQyroQ6aCmEm0Q6hklBBqCXUEHoJPYRm9kUr4QkhS8gQttK70vBmHM1tRkyS/7me+Xtc+hdeTWcZDIhvaeAAAAAASUVORK5CYII=",
KE:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAb1BMVEUAAAAAZABoAADANjbdf38CZwK7AQEAZgC7AAD////PTk7jmJg5ajnPz88YAAAwAwPfiIgPDw8jVgVRAAA7AACfAADJbm60AgAvLy9wh3A1SADehIQsLCybm5t6enqDg4OWlpa9vb3moKDlnJy6urrsuKwtAAAAsUlEQVQ4y9WR2Q6CMBBFp63AWOhKoSwqbv//jQZNTKgN5cHEeF86OT2ZzLQAf5eue1eHdVMYAKUAjEi0nM7gOHdwPCVEc5dej15eTHizDyIYliUyEXLYBWlxFrENOeS4DG1Qa2xogPMPUVHkHKlKirJGxrCWSREcXm/o4HsdN884bz3Gtt78jpt/JisWIb31WnvbkyXPQrGqioHzYT5XRVKRIrP2Vax2fMIYi4mx/FJ8AA5WGYfXRmywAAAAAElFTkSuQmCC",
KG:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYCAMAAAC/Wk/yAAAATlBMVEX/AAD/BQD/LAD/aQD/DgD/GwD/TAD/igD/ggD/vwD/ngD/JwD/ZAD/dgD/QwD/cAD/WAD/fQD/qwD/kwD/1AD/qAD/ygD/sgD//wD/4QAjtGKkAAAAn0lEQVQoz9WSSRIDMQgDbbAB7+ss+f9H8wMmuSU6d0mFkDF/KWuN/QBzHgDAuyc3l/pgHj053dXWHMPeYeaqgi4hb1wLt+SkpXuaZ5uIRzsP8goIyDFSBYrHQNAcS4gFibDEULwOdpTWBLsOAi5ucl3SeOnRdJxV7lvonOoxLuX4YhHeS6/H2JrnCEHiQ+HGOuiFedDTCz8exRcz+0G9AfIEBreHiPkWAAAAAElFTkSuQmCC",
KH:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAaCAMAAADyku75AAAAXVBMVEXgACXX09TTwMPS0tLke4rW1tbaACJxF2IDLqHj4+PLycreIUDWn6fh4ODLvL7Ozc3XETHZ2dnMxcbEdoHPjJbUq7LVGDjKSV3NtLjSbX3ae4vMsbXQRFu6qqy6pqpccB/uAAAAo0lEQVQ4y+WTOQ4CMQxFs9mQTJw9swL3PyYjqJBIlBpe8eXiFV+Wza6DsJ8SL4OwL8yBjZHzgDQxhsLha+ixCGRBynDat54XLM2YTco4k+01LSI+hDfGi3sUpSNukq9SAkjpON96Fb13xnAwxnm/tD20Lh11TWmtR3IWm+JOAETv4JH25g65jkBaA2h9ipq3djkpVapSytozalHqQxw+ir/8mSd3phfnaLovsAAAAABJRU5ErkJggg==",
KI:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAw1BMVEXIEBD///8YMHCNmLghOHbW2+bFDw340ABaa5krQXw7UIa9xNbehwFicp5vfqaBjrFSZJTORQddbpsoP3rGGQzHHQvHKAqHk7XwwAB2haubpsFVZpZmdqGXor/tvADUagXZfAH8+PfRZgLSXgXRlJu5W2a1Ul7qsgC9Y274+fvWn6by5d3nyMyqs8q1vdLJNwjr0dTlrQDKz97gkwAySIDl6O/1zQDn3qray3dHWo3QvlWIlbbt7/THOwyWob7ny8nenQBQAzDYAAABNElEQVQoz43P6Y6CMBQF4GuLyFKWIiAgAoqKiPuCyzjL+z/VUGjMxB8yJyFfUk7ubQFeI1YfjdNPG97FocmETFLvB1oiupSSslemrthWBZeQ1BHbe2CLru3Y7T1xG8dJ7DptI52YRPt9dIxbis6WRJnnZR6hzvuXJJHXq+JF5H2RHrOSFcssoS+/iuViPpuuxjtucbne79dLMf6ezuaL5W68qi1g02HpBgeumjNzNejWBwfuBpBgGlYfoafo5vs3pmwZQ+EprMM+EiSsfmmNga4gpOiBiiUBydqoMVzDo9Ps7HDzxvx50PAAJA0wZtMspoyQaWBsmNXGEOOPehoTgW5WpaE+8CWuxlZr/kCvLiZLXFOHv2u55/PLARNkC6ujaorCPZnGZm2YJ6SE7CEKVwb0z/wCU9cd3Yx44K8AAAAASUVORK5CYII=",
KM:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYCAMAAAC/Wk/yAAAAYFBMVEUAljkPnUUyq18hoUj/0QAGmD6U06z////vM0AAPaUCjz91xpO24cZMtXSm27oAc2OFzaD3/Pjo9u3OQT/cyQghiDqoUD5MpygASZZ0ZTxHeDvc8eQAV4V8sx34zwGzvxG3WkAgAAAAsUlEQVQoz42RSRaDIBAFvxoEgmg083z/W8ZmiBuGrnU9ig+4nnYsALw/TBHdlykCjD4C1X4Uq30ntf1oBexTFiDvIHuBFhBmLopG9oBdGuoPBbGVi1hPa/xVs30KD3TNMZi5PjBQGZ2J80W6H0UaEzhfVIKY9mNW9nel0qKVc7ONeRxVThQjtf2YdDWI7sHdmFz1L9IXGpGvbqIb8dJFojZpzRGnm+aItWoQ61UvMqqOH+L5GGvbLoAWAAAAAElFTkSuQmCC",
KN:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAA5FBMVEUAAAA3LADitQDWqwAJCAP+zAD///8AlznIEC7/zQD2xwETExMuLi4cFwMTDwBDNwCNcQALmjY1oy39xwDKFiyxjgD1qwj7zAHNHyrwmA0gICDy8vLj4+PFwAy/mQDhxwbpghF6sR1sVwDYRCEYnTNNqCjuyQTqvADTNSXkbxfIoAB3YACNjY3Jycn7vwPvwADQKydhTgAjnzH5uAVURACeuBaCaADUxAmxvBEvJgBZWVkpIwPU1NSysrKYeQDCwsLbUh5paWmiggBEREThZRmTthiIsxpdqySioqJ2dnb39/dBQUFtnvtpAAABT0lEQVQ4y4XS6XKCMBSG4aOS9ARwxRWordal7kutrXvV7r3/+ykgYsxEzN888w5kPrgJObVbFouAf0LcV4OkFLgKa68sGuRCYL1B1gpchW4uyTMFLuTYLq5594cTicpg+tnL9XRz5edSxJDA+h3LJZzrb0q7h1yMlYYgyTUn7rXZ8+GUGO+IIsz4OTA3S9u2VsosxvJDFGH6gwxGwZ8ufwA6htFCFKGTK8dPT9LVFm2Wf0QRpj8LapV/O62jGq0sijDzcpYDiJ9yPKwIOaiqJMidoJNrL85yZT4XwErB6MB8DubWd6MBu8+iCMfOPmfOt9PN795jiRx7ekAUYUUlU++JLWq5Q4BJU8y5cHyc+9ailNq6NOdC9Th3Rdvbf7qedHJFlEBu7koPEjvWl+RcyM9dT0ZZqYhyyM99TfpviFdhSI6Hztwv5zjozr0Y4vAfo3cr7BVgrA0AAAAASUVORK5CYII=",
KP:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAM1BMVEXsHSUDTaLA0uj////tKDD7yMr1hor94eLyZWr6tbj4pqnzcXbuPUT+7/DwTVP2lZj0fIJ79adzAAAAX0lEQVQoz8WSyQnAMBADlWgv3+m/2pSwJhgy70EgIVyb4Lx4b4Iv9GYhG56Riz5TL0gV0tPMotpQVZ/EkxEAILVkIrkAcWYinIYOpeVlptIsL4M6SHocHDxh+xT/HfcFkuMDccy1g+4AAAAASUVORK5CYII=",
KR:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAvVBMVEX///8AR6DNLjrt7e6cnJwKCgoaGhrY2NiMjIxAQEB5eXmvr6+8vLyEhIQdQ5IgICCYmJivMUn59vfExMQ6OjrGxsaJiYlkZGReXl5wcHDQR1P55OYMT6TyyczH1ur+/f0RERGVlZWhoaEhISFoiLzZ4/HmvsZnOWx7n84HRZzlk5rOND/FLj3109XOMT3Ozs5HR0ff398zMzMgXqyFNl3dcXmWkrfkjpVKPXvCgpUmYq65zOXIqLuwvtqfudvB4UIoAAABKklEQVQ4y7WTWXeCMBCFmZCEQEBRW8oiKuC+Vbvv//9nFdLIaRPl+GDvS3KG73CTmRvD+D9Zpl4zLb02vHN6aq3nXOkgawfU/fNT06WsjVVuTzjB5PZ36ZpkJA9UczvahXb0s082XbHe2OFONccFpgGtvifLGCH0mFTeDqe5Yo75yCduuUlXSGiVCnOfcuWUlmeH5TLdIqltKsw9vUGsvHI3RrXiypydaPr0QHXWCG0apvMksRYsZmjZAI4fJFfq5bkBnMNsLTmA1wZwALCQGMDHCai6tfEGtVrDo7eWfRz0a/DzaB/rydTkVxUz4o+UyeQFo5mYtTm/B+iP38WsXZqpQbMjzg7pmUwMmR7GtejuyzT6ah59grU8Gqzw9IR7esLPfzNnv8KL6RtMsRLeZtvj3wAAAABJRU5ErkJggg==",
KW:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUBAMAAAANaGKIAAAALVBMVEUAAAAAej3OESb////eX21Vpn4ALBYAWCuVDBtKBQ0AcTjADyIACwUTAQNBNzGY79eNAAAAU0lEQVQY02PIEsQEDDyFWAQZ2BZiEWQ4jk2QIQubIIaxIEEGvlBUABY8YIwKwIIM9BK854IKQGK8TUqoACQ4WwlT8IYSpiDnJkxBDANBgrMxxZQAsWE4B1ASXQUAAAAASUVORK5CYII=",
KY:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAABC1BMVEUBIWn79PbbYHQEJGsmQH7zytEIJ23IEC7Bydurtc15irDd3+oMK2/AUy7NdYvelaXYV2xjdqPi5e7FwX5OYYT219xHW46zr5/DQj1gg4/zydDr7fTAz9/9/f5eaJd0foYsNXGQlIjQyXGXdHmDj4TnxlsZNnW7u3YdbzQOXyt0hq2dsc2WeYadqrggPHp3lqwsYCZwjnXi0t1dfkDGcCxugapMUoX14eXU2OVJSnzFbFzHb1yJkJ7DvaPFe2GFmnWuudBBeXs6fUufe5e5uo+MWnm0to7Ce1/XzoXBLC0AYCmQW3mffJjXUmjBMiy/l6UATCCviJe8XjOktKWjsqXUy7vUy7pcfovbkaGUd1kVAAABCklEQVQoz8XQZ2/CMBAG4EtIbCABGhIyIOy9V4HuDd3QXf7/L8GR44pKEe63vh8Sne6Rz2fYkxUtBAARjCPkB7n4swxBmcYppTBHqkwUgmOSZlLzIGVqMAuTHMxSQhZjgXwVr2Y9yTgxQ6zAAWE9q1o9RX+Al1fNxjn6NVogUzHOCqnZ9uha4+WhWdtaxpXFRPSCLKMl0+K6xc5AT6vXTuealWbYYyp9HjQhNNHyV1m+7cdi95IPKft5cDTJpEUf2sTZtgS8SMrnaPSl8GHve+A4A6fHhY/d4fvHsDvnsEL51nLHY9c6Kxd2wulx6a7d77f10tHh7iPzRb2+uKnrxTz3kqpRqRgq/Hs2iUAatsDWdJcAAAAASUVORK5CYII=",
KZ:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAANlBMVEUAq8KJznF+y3cbsrFCvJpNv5Qwt6VVwY//7C1gxIgNrrojtKxsx4I4uaHu6DZxyH6X0mm921N+8QkYAAAAn0lEQVQYGa3BOYIDIQwEwJbQgThn///ZtSMDTghchXuigiv8BK4EK644GQ5SLeGLh2NT3D084RSu2HgbOZMXHBoFVsVHfomKgzbDolTNb81QsOHH8VEpycgvbtSxCVJ86J8Ej5yp2WBsdBoW3KuEuKT5dGwaORYmFpKqR2fsYipWPVVhtmQ4+HTsSpg8Eyclw6FIT/gSpLjSWHFFXfBL/4qzBKnNC5pZAAAAAElFTkSuQmCC",
LA:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAKlBMVEUAKGibFzfOESb////i5u4oSX80U4ZyiKsCKWn4+fujschYcpxKZpSQob04Rs0VAAAAVElEQVQoz2NQwgIY6CYoiAUw4AVsS7wSMAQrjY2no4vxGAPBATTBFpCgB5pgMEjQFE1wM0jQmhiVnSDBGWiC7CDBAnQ3XTY2tiXORygAaygNaMQBAGC7Mt+3dAGtAAAAAElFTkSuQmCC",
LB:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAOVBMVEX////TFiTeUVsAjD4Zl1BBqW+FyKIxomKy3cTe8OZyv5TC5NFctYPTU1j1+/ed07VRsXvR6twNkUdhNFpmAAAAh0lEQVQ4y+WTSxLDMAhDaSTAsR1/cv/Ddt+kwetWS+aNGDFCXouSnwK3q46b2SZXNS2ypAx4WuCSK91byO2sJ2B7xBXNTlZY6NgBAsr+jLU6lBgAg+Ul+QkAmR6AJKsCGJYfI/epCkAdfI5jNkWBLiIpOvokFo4jUnKTajdun805vhRI/vK53kLqBdOMrhwwAAAAAElFTkSuQmCC",
LC:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAXVBMVEVmzP/V8f/FxcUxMS2X3P+46P950v/80RaLzsQAAAD4zRVjY2MLCwvm8PSXl5emiQ5pzf+nkz2q3eCL0d7nvxT81CYdGALLqBHOz888MQVnVQn07sX07bmPj4/g6OypKHKlAAAAgElEQVQYGb3BRw7CMBAF0O86jEt6p9z/mIlQhNjEtljwHv5Ca5QRAkXssliUMN4blIghRBTQFXOlkScUsxLIspIP0iLHeN429gY5r7A6t4aIDP2cBqJhqjTShJrpMCuBJCtrequlRYpp6dQaJDQPRyd3b3CtG+lj7HCtv33p8ZMdCPUFbKW0QqQAAAAASUVORK5CYII=",
LI:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYCAMAAAC/Wk/yAAAAS1BMVEUAK38AIG41QkIAHVyFch25nCUML27OESYAJnk9OBRNQgp4cj9wZCWpkSx6bCKdhidjWiTjwDM3Sl5YTSEWLVLLqy0ULFPRsC/Pri4yNTSfAAAAWklEQVQoz+2PSw6AIAwFC7RYkK//+59Ub9C6MTFh1pPJewBvYa1ova5n7MGKqC0thFY2yTNIFCNRkpq+ImKqOIsLcz9zv3ZRhCWGh1VxnJ1zhuFbJiVD/L14A/veD1gDpsctAAAAAElFTkSuQmCC",
LK:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAe1BMVEWNFTrccQXwpir6qh7xqCvwpyvcpyf/vikAU07rdACLEzicKzf9tiTRkyKEEjXuriXcqSn2tSX9vCe9cialVyWGHi6vVyyjRSzoqSSzXynDfSSOHDSbOS+QLi2WQSbcoCJ8ES+eMzKPOiWMKC7loiaxaCSmTirdmSXCiR4lgVLLAAABEElEQVQoz42S2W7DIBBFp2mSaUmAsBjwhhe8/f8X1rh9aGpT5bwgoaPhirmALwKIj8g9IvF8OR8SxetH5O1z5R27vAQAAs+Y7vRXtNwA1P5HYIzFoxJmJ97KibChYswqpT2Vw0QI2JrsxThHtgPnV9osXqtm1DHMoRhkqyk6x5UotNZ5UqxlS6lrOA3tpPuekqR4Z5lv6NL0xhhFFSREonlVDoI7J7efLlIi+KVXv1Yyp54mbSFoNL4H/jMx0FkIiYKrkQvEOpmx51lRUfQMiOMDhuTELI/bwHHNZrC+F8cZuyneE9W4dc12FqMMUNn9Cq3I40sky2I0FrI2lIel6PIb7CjzrWbPxT1dDtka/hpfXzgfThA9A20AAAAASUVORK5CYII=",
LR:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAVCAMAAAADxFwsAAAAPFBMVEX///+/CzFZa5XuwcrfhZjPSGSAlLQAKGjvwsy/CjBTH1Rvhqr7/PwdQHmdrMTh5u7Y3ui2wdSpjaffhJeSW0S8AAAAXUlEQVQoz8XQOQ6AQBADQbMHDexy//+vRKQjE1GxpWmNeC1zZNCnYQNoigEcCUhTJAvSrn6uzumxd2CpIQHb2pLXCFaj+Z7xdZWQbHfxaPYMypMl+43V9GejfdodPg6aE1kxMtWCAAAAAElFTkSuQmCC",
LS:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAOVBMVEUAFInf399qamrQ0NBERESKioqYmJgAmkT///8BAQEmJiarq6tcXFz9/f0wMDDp6elXV1e3t7crKyscxlpRAAAAXElEQVQ4y+3OOxLAIAhFUREw8a/Z/2Jjap1AYektmTPMM+a0pXsOcXFcQGet00Fmt/djJ+oamNl71kD0I5RhDR8MVYK50DMctSxAIKKWUiEQN0JkjjBvvJQd+NsLGG0WcGS4b2QAAAAASUVORK5CYII=",
LT:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYAgMAAAD16ldTAAAACVBMVEUAakTBJy39uROFpPmTAAAAFUlEQVQY02NYBQcMVGXSCoTCAVWZADw2T7GdUBaTAAAAAElFTkSuQmCC",
LU:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYAgMAAAD16ldTAAAACVBMVEUAod7tKTn////17qLaAAAAFUlEQVQY02MIhQMGqjJXwQF1mTQCADw2T7EmcircAAAAAElFTkSuQmCC",
LV:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUAQMAAADFiO34AAAABlBMVEWdIjX///941e63AAAAEklEQVQI12NgIBH8BwEsJIkAAKwEE+3AWvguAAAAAElFTkSuQmCC",
LY:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUBAMAAAANaGKIAAAAIVBMVEXnABMjnkYAAAATExO4uLhlZWUlJSVRUVHMzMx3d3dFRUUUSGyDAAAAN0lEQVQY02NgoBdQwgIICJoWYwoqOysvwhBUnaTskYRF0AVDULlZuQjTotQyYp2ELCiIBdBCEABkKiU2Guy2HwAAAABJRU5ErkJggg==",
MA:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAG1BMVEXBJy1cRS9uPy+kLy1KSi86TzB8Oy6YMy21Ki2izjvYAAAATUlEQVQoz2NgGMSA2QCLIKMAFsEWDyyCReoYQomCIa6CYuiak4NNzTAMSFRgEsO0PNgU03qWVg8HTMvVkjCtVzVgDsIQLGBgYGcYYgAATKUJThC4RpMAAAAASUVORK5CYII=",
MC:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAgAQMAAABaY6hDAAAABlBMVEXOESb///9W4q7JAAAAEElEQVQI12NgoDH4DwK0IwHykk+xonqt7gAAAABJRU5ErkJggg==",
MD:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAbFBMVEXMCS9hSxqTaTrGngeqozpxViCjhAsARq7/0gDujw+BYTdzVi5SPSnUrAXkuwBINhkvR075zQDvxgHCmQR1XS1ETECCLRGmaghAPxpxTyWfNxWPKxVoZy2BHRaXZxaWeBGIbBF3Qw4cRnXZswBOt2JRAAAAeklEQVQoz83SyQ6AIAwEUCm2KiDgvu///49eNTEpR+f8kk4yjZJn4vSRLHrlVzBfZQisyNYqJclCYQiRnODhMLXtNLCw1DAuywi6YODVgyEygJI77Wo/zycg29H0jfeN5qFwnVLdwUMrd6W3yoYsg5iHbV0Wv3+zb3gDqhQRs0dVE9QAAAAASUVORK5CYII=",
ME:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAb1BMVEXjAAD/wADllQ7iJwTomQ7jAwDhLQbkbAv0rAXjUgrkXQrjeQ3wogjsngzgIAXkZAvkWArrggriFQPkSQjriwrnpA1lfXDjOAVypjePi0j4swRrkFKgjES+ii3IdCCZkDnLaR29jS7thwnRWhm8kS/nQ3OfAAAAnUlEQVQoz63SxxHDMAwEQAjMmVSOllP/NboCQ5yx770fHA6aykADVfkNtqwCCgCmnAQQF9ACMEQJYGnIypS9jD7JnpGw4xhLcX3suSGhxbW8HsddrVyRMAf93PdxdDokEpow6PF4L9qHloTSYli27eRo6KuFEXmY5yHFm6B7NB0qrRV3KGnYOZE5TzC1Vy+UYL1XdaOI7N8z+wIr8wEEVwbyZYrUMgAAAABJRU5ErkJggg==",
MF:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAD1BMVEUAJlT////OESbvr7aqtsYrjF9NAAAAGUlEQVQoz2NgAAMWQTAwUgIDhlHBUUG8ggBpKyX5efKDZQAAAABJRU5ErkJggg==",
MG:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAFVBMVEX8PTIAfjr///9+XTZVqXv9fXapk3k3cfOaAAAAHUlEQVQoz2NQAgNVBhQwKqhmjAyggiqCyGAkCwIAcm0nMBAOo7oAAAAASUVORK5CYII=",
MH:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAVCAMAAAADxFwsAAAAulBMVEUAOJMnVqQCOZMFO5XWcgVri8Cdstb////ddQAXSZxSeLZ3lMXw8/kMQZg8Z6xMc7OaYi0yRXIlQXrbdAFDbK/P2es0YKkRRZrD0Ob7+/yCWz3llTsaPoGNXzV5WUITPYbooVMuW6YiUqH78OSUqs7hhByIos3+9/Dy1LTttXf66NXyyp0OO4lzWEfp7fb33cDeeAjvvIS2xuDb4/DqqmGxwt5hhLzffQ/vv4riiSYWPoSpvNqlcT+sh2i1aPJXAAABE0lEQVQoz43T6XKCMBQF4BANYQ9Y1morq6JtsVqXru//Wk1IdBhbIvy6TD7OnAkJAIOe55fzNJKzsXaelX42fxxrmoDQ9m0oYwLqGUF+mEuYlrb9MnMXxKqjX7PPe86qbYHZe0S+MMYBuuo54+w13dBVCkeKjxo2qiTUu+yOsY/3JcYcAmAbMZ0slHdZG7bfcIUtte3oLILEUo1L3uyBpU2fRFhT+mKbYWiWyHAEmzB22q+5Csys0ztSDCXqMBGW7NCfnQjhhZ1Wa17LsP/Z2fbLicvCEqreFg7s/aeUVW1YbCoA9jrP1aY1rXU46rKD5LnVqsCNSmwgZ2ktr8XZ97aIzfzWIfd+6sMxGnAbSjLs1vwCA60WgFUXQBwAAAAASUVORK5CYII=",
MK:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAUVBMVEXYISbtoyvhWCjaKSXxvivgUyfqkSr46S7wuSv0yyzeSCb24C3dPyfiXSjkZyjaMCXneynywizsmirogSn11S335i7lcSnurivYICbphintqCskklz4AAAA2UlEQVQoz42TWRaDIAxFQYYgIKg4tftfaElBbYta34cnObmSgUCEgijKyKYaoN49TzGuRDTf6CC2UA/Qb44YVgxVISrXQx2AyyaTiFX7+aTiMZ/OyQB8snSsgn9iGR1DLjKXGMYSQzUcuEVDSvza6DbkWE1nJsyINUzmFEvozByljs3dL2ZqRWXrhM1N64BzC7kxZoVrJVW1IbAp/RJLi+I2hfdoCXYnYJEaZwyPMnXRjO+V6n3ZTDmeRevlcjwHAz+6l5tXeL4U37tzvWbrNt5c3L9P4ZmewgtmuwzwCdCZ6AAAAABJRU5ErkJggg==",
ML:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAElBMVEUUtTrOESb80RauxyHtkBrskRug5LjsAAAAHUlEQVQoz2NgAANmJTAIFAQDBhRBx1HBUUG0FAIAdEonkwDORPUAAAAASUVORK5CYII=",
MM:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAASFBMVEX+ywDb8tvtRFM6tDnpKDg0sjLM7Ms0sjPqKDn////2naX82Nr+21D8/fVWv1Wr4Kv0jJXp9+n+8PLwZ3PqLDz/7ai147V9znwEGTPiAAAAmElEQVQ4y92Q3Q6DIAxGxermB/KnqO//plOnWWBYuVuycwFNc8LXUlV/Tt8XitNUKGpdmAzksttnigXsV7PNiB7wrEj2sSGwIvbSUv5FmhEx02X0oj+aXrgZjTg9Yfhl6DAF3W3tD/Hue8wZbVKx6SLk6sjtcHG/SUWFYezCOEDxYg1V77dCzYpOhnc/SMe/mC1zM17xS/EFx3gWYdKMbi4AAAAASUVORK5CYII=",
MN:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAM1BMVEXaIDHiRSXwhxPcKC33pwvmWyDzlhAAZrJJTYb/0wDlUyL7uwbteBfqbRvnYB9IT4beNCpZBJz/AAAAZElEQVQoz63TSw6AMAgE0ALTWvqz9z+t2zbRZIzO+gUCgRDW5GPJGZ6zwXwnxDhoKGRFnRwcNRkDDe5CVeypcXAqNYynUtvwSEAASkHRESlYgU62dg5K6/HfYcj1vLnHT3B/hQso5gpTJ2zCGgAAAABJRU5ErkJggg==",
MO:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAVFBMVEUPdWJwraEWeWZXn5ENdGFLmIqfyMAQdmP////E3diy083l0yVMkE4ffFtCk4Srz8gkgXC62NKRwbg+iVNhpJiHurA0inr3+vo3jX1wn0bS5eKHurGHN9OfAAAAuUlEQVQ4y93TSQ7DIAwFUAMOZiYMmdr737NEqrqDROqq/QvYPIyMBRDcCsGPwlLuQW+tv4bFejwOJFuuKjqYW8AhDiB511ahUz1P+EFFZwlWqVTkQNZhH2KrUhuUMwDvX43IJ8FXo5Ths5g4YA9CjdrkE2aj896FAEy1mMcjbW1nfYginXI7mUpi0AywmLQMQeoU6+jBw7JkKYWQMi/PMIAUpk8CjUbImX6H8YtZ7yxqHdn6L3/mO/gCuywIuRD1uVEAAAAASUVORK5CYII=",
MP:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAABZVBMVEUAM6G5xNjFvrwJOqSxtLPHy9O5oJAPPqYBM57a2dcJPpOVq9A1V60hTa62t7lCZ7a4v9L6+vr////VgoWsrq3LqqQMO5hbarWZnZ0OOaQ6ZZZlZm3R1OSkelwzT6rAxc/m5uaRn77T1Nagb00YUnmUtLKOpNHEztzAyePe4OTCd3kZRarcwtLFjIx2j8eHnMyntdd4jbjRam2El8LarqXkqMh7hZrNysl7p4QhQYyEjLhmb7cnb2BIUmuis9QjYWoCNaILYllQb7uWi8Gvk4iucT3ArcuIkqOcgnapkcSzostfgFe7qaThqszFuMmsscDQk7u5qLS1sLQfR59ffb5RkmpIiELTt8I9XKHa0eS4nqqmmcacpbrPk5G5vcBBdYusudre2N04YLVcbpY0fk+QmXBprmPQ1sOsbGlsgrXdsNFNXYLapMHSbnHP3sF/r3PawdnS3MyqnXOBg4fCf3lomomIuIFrCnQpAAAA/ElEQVQYGaXBU4LDUAAF0JvGKtImtW1jbNvu2Ob6ZwUv+eg5GBANK36AdzgiXliJnFxQto+njApzylG73Gi03Xp22g8TfN9d0nO/f92f19IMTMiF27tqs9erULYXJw0SfungLH3j7L99dvD+1aqAaHlNPJfijMfzjNT9gzgJki03ZUDodL8NCLWWroJkpbyLw3rUJdYfDfXyeAok+wW2KDQ1TcsruAptTggg2FvnZAgJl+sayK7mAjwIpFrSntmJJcTTIsXNyiBS5m3J7Q3R7llguXBoFEQ80mx4MW9ngnMcOyzBRCpQjcYYJugcH/HCgiPu840BoGFtCAP4BxqGI0VyCZGwAAAAAElFTkSuQmCC",
MQ:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAOVBMVEXvGSOTTzOUICHRGCENnk1VHR4tHh0jHx4AplARYjfYJiakGiDbGCLNLChFfUM8gkR7XTg0h0Usi0eOMN7hAAAAdklEQVQ4y43M0RJAIABE0ZUUkfD/H6toJpHa+3zmopMjFWBWEgLUNEBqirv2NEIYR8LmNEFYR8L6NIOwOwmBTZIQ9iChn7IQYipUcrrUh/WDpqBQmoF/uzf83eWwsstgbfeAS3WX4Kw0A5u7CNu7CzK7AKmd7wSBEBiBcWRsuAAAAABJRU5ErkJggg==",
MR:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAKlBMVEXQHB9nYz0AqVwCp1v+1wAhr09bujsLq1i+yxd2vjHW0A+uyB0vskrk0gpt/zFEAAAAfklEQVQoz2NgoBcQxAIYjJQwgDIBQdUgNEEQX3MSSAZJMAnIXeIFlFJDEpwOxCGuQKISSTAbiNPSlJTU25AEqzYpKRWpKylpL0cS1PE4BKZaDiE7aYpHqpJSWIsnijvVXFy8lri4JKE6vsIFCFrRfXRs7+1UIv2OLIg1POkFABdEOgpylOQtAAAAAElFTkSuQmCC",
MS:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAA51BMVEUBIWmlPwhIdKPzytGrtc0AIGfAyNrIEC4AntcAot14ia/88/Xe4uzYVmsHJ20MLHDaX3PNdYvelaUvSYL219wqh6ZsgqbzydD9/f5eaJfu8PZvc4UcOXcxTITDytx7hIsDlMlXgJhJaR0Nm6c+oaIKfB0JfjTn6vFGV4xleKTbYXVgdKL14eUyToVEaJkRgKsqWnCJXkOVRxyoZEGRTCUfOnhFdHJnYWKYQgm0YwI8iJGEfmF/maQAjnByqpswk1gNgU5hfmGbgkOuudBDeY9qqXlVWkaBLgDbkaHGzd3T2OVEXJHU2OS2g1/qAAAA7UlEQVQoz83Q13KCQBSA4bOU7FIEJIBYgt3YU9TE9GKiprz/83hwEW5wNpf5L3aH2W/mDAcKsjkCTKFUie9ysSBDXv0ipxzGrKIDHKeDGHJm57MT7HfsGSGlBp5mhN+5kObEX9QkEZQYYxcNPCbZ6O8KTqU0NLxxNlpi2uXtw43Gzg7Df77koauv8GcGZsnZ6hYcoPb43E5hP4qZzddjBeclx9VT+PHS0dgph7Lj7heSLHxPU9j8bKfwaAg7770nMZz692/r3qvvLwSwNidk022RK1UAoU7IHcKqyIFVvybLmdhhdjOowd9S4R+0AzTjFLEqLnNiAAAAAElFTkSuQmCC",
MT:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAIVBMVEX////PFCv5+fn04OPw29758vPl5eX77u/sztLd3d3g4OCFpgNSAAAARUlEQVQoz2NggANBOGBgYHUJwBRkVjLAEGS1mNYcgC7Iohaa5IAhqKWEKcjukdZSQJRFDOzGBZiCDApYHI/VR6OC1BQEABQgGV7i2R6rAAAAAElFTkSuQmCC",
MU:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAFVBMVEUApVEaIG3qKDn/1QBAsj2Meja2JkU2yKbIAAAAJElEQVQoz2NUYsAETAx0EmRxwSLIKDjonMRyb0CdhC1ABhYAAGFXAdtiwNv0AAAAAElFTkSuQmCC",
MV:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAKlBMVEUAfjrSEDSeKzWMNDVUqHoai02j0bfAGDPE4dH///9stI3q9O4Th0gPhUWtQXX4AAAASElEQVQoz2MQxAIY6ClYpIQE1KGCBgxIgJmwIFdLAIYga1sApkqWWVi0s03FIsixAZvKuVgEWaZgc1L2ASLdSZQ3sYbSwEUcAK4BI9JEQwYkAAAAAElFTkSuQmCC",
MW:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAIVBMVEUBAAAznjXOESbMECUxAwhtBxIZAQRVBQ4+AwqECRejDR2m0xluAAAAYklEQVQoz2NgwAdYWiMc0MXYI0NDpxagirFVRrhktE5PQBFkrXBIL2NpD0ARrCzIUlJaxj4dRXe4u5GSknJJKLJ+jgYuJSBYkNqArDIhxQUI3NigfCMlDKA8ZAQFsYChIggA5M83IPkMy8cAAAAASUVORK5CYII=",
MX:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAXCAMAAABODP0nAAAAh1BMVEUAaEfOESb///+qzMHvrrXR0rWKYUHe4dHy7+fW069pPyP8/PnBxKJwra/ur7a2upL19ezm28vRtKOng3HIrHHnzserlmmSblSgelzQ6OJRkpB4VDxkRjXDs4r889m4296Bp6mfZj9/Tie5r6i7083Dtq7b2MLcwpGUlI+Ogmu5iVulyszYwIRdbSBmAAAAfElEQVQoz+XTtxbCMAxAUUMid+P0XihpkPz/92U1A0dkzpvvIh2JEDfv6nS7uJHf0D8TVGH0oOkfUCQfKiVHYTe1RSOfMQYD1c60LmiuEKhTveVNPb4sAsVgljV7xyEgkENpqsrcgWHDMCiTrBeAr4drFtngbNdzHH5/4Q77sAk1toKo3AAAAABJRU5ErkJggg==",
MY:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAP1BMVEUAAGbPNjkWElwtJFPlf3/YPz9mADPyv7/////MAAD+ywBKO0hkUD3tvQd5YTXPpRKZeiiLby4NCmC1kR2kgyQNwyLcAAAAiElEQVQoz62ROw7DQAgFJ2AnMftf+/5nTWFLSYHWW2Q6xBMjABw2h6ulrYZvcHE4Oy0F6F36Wb4cAMhJAYkxylhtFSCUVMJwoloEtJpZ1VFQrAESk6UsQ/VegB5yy2M1Ug4AVb07T99Lvja+OThdfz7zduDp4KofDquDq3HV6yTzwf+rl0mm1R+RJBEw0tYURgAAAABJRU5ErkJggg==",
MZ:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAulBMVEUAAADVHy+pCynncxtAQED98H9/t7P84QDSEDQAcWiVCCPDDS/YLDE7Ag1PUFRvNELaWR7NETR2CBz62AHuoQ31vwfNDDDwqwzX06+mJD4FbmYjYF/BFziIMUXRDzMPaWMZAQbTFTLaNSrstxvmixLfaBprTUjLphxuVwp9fX1ycnL1x3HdRCf4zAUoAwnFKEaNmJzUxlTEgHcVDgBUBBOHcGJMRArq0SbX19asp4BhERCAYgCteAisrKwYLAGlAAAA2ElEQVQ4y43Rx1bDMBBAUckC9JBL4sQtjeD0Ru/t/3+LRSA72fPW94w0kpoML0UpBiMhZJwIIWlnKIPUg6kMpoxHIgikiRByNZkKoAa4u79o6LiMiSAs0s6ZPwW459wELgB6yh849bn+igMAgmsv1Iunzfx1sy5LAxDG3on6+yHZbt/fzN/2t96ji9Uu+dk9Hl3DxDB++aiqalW03BHXK/vLzHZd69Y6n8Eyg7Z3jGqAiGh/3tDpr+n2bVP/sF5YK4F6bkXwcGNF0FgrgTqzIjjLrQi2vMqpXyhaI3u2jbk/AAAAAElFTkSuQmCC",
NA:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAA2FBMVEUANYCLz6rfUWzYME/VI0QPPnj+zQEAlUPSEDSdkjHSEjbUGTtItHgIO4X98/X86u0YRHOQp8j8/v3j6fEJmUr9/P2k2bz1y9NPdKj++frnf5Lo9u6smykJOntEXV7VtBQ0X5vwsLz64eXbQ18QQojf8ufaPFnY4Oztnaw3rGzrk6P42uBAaKDjaoHyusWrvNXhXnaOiTjQ69zvp7UFl0cQnE/0w8zldYrY7+Kfs8/309npiJoVnlPq7vUVRotTZ1Z7fkFlck3Apx/CqR7Q2ugvqWZ+mb+PijjoT8ESAAABNklEQVQ4y4XSa1uCMACGYVJgTuOkomkCoikmKpKlpeW5+v//qLFgB0R8v7E9182XCULutoE2L+Hldw9frli6HW4DNeZIKEm2LUkX3EwspUPnN3T48ClQpzQTXXx4gOHpFMIDy9WWRdoVtBd8akFHlh1oUe5DXTHconr3in8MoYwGoUS4Js99A4Av9M5Rlo8dPeFa7TLJKiPEgTi0dxBtZ+OPCc/13p8BSEJE7vf/oGKkuTpgQkvQdcHC3HpIuX7CkTAe4jYMNzYTLhVOaj7L+QPCcaFimOMKycoblmPDruf3KTdcD+4ByAhTXLvFcyTser0C5YrNNBeHilEdcVyjDrLCrqdx3OMlF4XKj7lg3udKbbyBzPDMcctsLgpdhpte46KQeZ+zqxwXIu4T3A7zORrOtVwO7Q+t8CuibN10JwAAAABJRU5ErkJggg==",
NC:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAnFBMVEUANa3tQTUAlUP65gCHZJdSo2rm1AYFBAD51wTx4AX35ADt2wQ/OgCFegCrnQCSimT2tg/wZSkiTJZnfmUzpTX65QCTmDiTwS9Tb3N3bQBtZADbygCViQDDtABZUgA7dxxBRwUiHwAoNAZiWwBmql31qBPyfyGMaZBWsCv0mRjtRzIQQKL4zAikqDzKwyG1pwDRwQC7rADK1g0cmzoXZHflAAAArElEQVQoz83OORaCMAAAUcxIIqu4IKAgKu77cv+7WaA+i7zQWDj1L8ay/qH+YDTqps0u9fDyCee+mR1OQDAGnIFetOu6MVBkLiA3bU1Wqy4C5FhdANYtTW/YAVzfzwBWBtgDIJxOgLjTCIP5FcAE9zFA5YcAkenxCHjTeQCw00K7LgFkqCTgLG1NlniVgJNXBbhDoesDxVbOlFK3u959QfEoZ4tFKUQjNPd7+AQinwwgeHgVHgAAAABJRU5ErkJggg==",
NE:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAiBAMAAADfS4Y4AAAAIVBMVEX///8NsCvgUgav5bn1xaz86N7unnThWA7neD3xs5Hph1Ob6lYMAAAATElEQVQoz2NQwgIYhp+gCxbAAAOsWcsCGNDBdCWlSnQx1iIlJXV0pWwgCxLQBDlAgg3ECGLVjtUihklKSpoY7kRxvDEWwCCIBQw/QQCYyECeWoc2twAAAABJRU5ErkJggg==",
NF:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAASFBMVEX///9KoG88mWREnGoPgD97uZZgq4AAeTTT6Nw0lF3z+fWp0rpUpXYnjVNtsosXhUbp9O2/3cy12MSEv52kz7bd7eSTxqkHfDkFVTIuAAAAiklEQVQoz43TSQ7EIAwEQMA2YPYtyf9/mjlmpCi4ry71qa3cI179xT9v6g0GIQxDCONsIniwDSJomEkCPWguErgAwOiwhaGAza4eW0jaMV/53EKf+q/RzC08ibO1dmzhooyc6owb6ItGRFcTfcOmK2IylzPUvhsjJIOo1+iSURTpeqwQdpIu/O0VbvF0EmHX5qKNAAAAAElFTkSuQmCC",
NG:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUAgMAAACCKJcoAAAACVBMVEUAh1H///+q18VeAlDgAAAAFUlEQVQI12NgYGBQDQ2NYICAYcUEAOKRFw2YFuXeAAAAAElFTkSuQmCC",
NI:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYBAMAAAB6qqLzAAAALVBMVEX///8AZ8b7+e3+/Pb69uS71y/S6b328dbG4/Ti79Hc8/nS2cfz68apw6ipw6mOpAaKAAAAQUlEQVQY02MQxAIYBqEgHDibMGAAFqvFBzAEVXgfGGEIFuzoZsEQZA4NNcAQZJqWqYAhyK7A7IBpvZIKgj1EwhMA6OYdAQk/YCkAAAAASUVORK5CYII=",
NL:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbAgMAAABzfiX9AAAACVBMVEX///8hRouuHChfbmbQAAAAFUlEQVQY02NYBQcMtGLSAYTCAa2YAJQLWaccQRfwAAAAAElFTkSuQmCC",
NO:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAdBAMAAAAqZzNAAAAAJFBMVEUAIFv///+6DC+/x9bNSmS6wtKircPAIUHGN1T//v56iqmMmrWaaF9zAAAAO0lEQVQoz2NQAoHCAIbEJiU4YBh+ghMFQQAoKAgHkgzGYLCBYbExAjBQCLCaidV2FxBwBAq6IMDwC3kAfHpfnYepGtcAAAAASUVORK5CYII=",
NP:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAxCAMAAACf+RsMAAAAqFBMVEVHcEwAN5IANZoANpMANZEAN5MANpMAOJMANpUAN5IAN5MAN5MAN5QAN5IAN5MAN5PcFDwAOJP///96I2JuJmelHVEjMYTKFkMXM4ngLlLCF0XdGUD85uv/+/z40dnxna7mVnPiOlzeIkjlTWxALXn1usbuip7+9vjnX3rqb4j62N/yp7bRFT+0GktYKXDsfJL98PL74OX2w82VH1eEIV73ydPsgZfzrrwXs67IAAAAEHRSTlMA3ghyLPAhQBjnjtdYtMSiHda7ywAAAblJREFUOMuN1Ol2gjAQBWAXcKnWTlCRGHZkt4K22vd/syYGZREw8/s7WeZOMvicDcQKyWNBqKKVJATX3yr6EIIAazScCkHYH9DXTAQC/GjyUgjC8YRWExEIsFXl8UgEwnGDFpIIBGCdGolAgF80XwpB1qn2+Jvw3qlxHyTkealTW/wFjCLLt3HfpSj0AOw0VBQ9w0A8Tjcv8VMYYIgNhZaJIXPKS9XjpxCb2GdO0QP7UulUPX52xkBPODRDp3L93aEaP4PkqhSV1Tu11cr4+a2t+xl1u9lT2qlH/EV7XC+LHWipZ6cqyey3rXXg8VfgTkVdReOvZk3leNpeUn0odqosCQ1un3xC/EZySDtjeUBwj+QwtXD455hRz5ocBvk5zBPD4bvPpXboXv2UR2hdrE7JVozCkM+EeXaLNSetEKeP6bkR6JJo7aZG8oCJHndJdsbYf0DLJtAh2dbOuXB5+RJ2WkNSSJL8cneGbwTl0DUk2xpDYOqKYeoYKsPbkMVTONuKGRte/RuqSQ5vLvgR2I03Q+XsdXo88vpg9tpw1v2bdch+WJFvYCnfQSoXd4kOmzdFPwsmkUhR+Q/ZIli4rTA2ZgAAAABJRU5ErkJggg==",
NR:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUBAMAAAANaGKIAAAALVBMVEUBIWm/nTv8/P0FJWxGXpJVa5vt7/Q0ToeMmrsXNXYuSIRmeaXY3ei/nTwzTYfGF76PAAAAO0lEQVQY02NgGMpAEAsAC8qiC4JA1TpME9j3nC7AEORMUpuAIWiapBaMIcjSpOGAaWiIKxa3MhuQ60sABkAJxnPiqloAAAAASUVORK5CYII=",
NU:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAeFBMVEX+3QDf4er79PZ5irCrts7zytHbYHQBIWnIEC7BydvNdYtrLkVkeKTYV2zelaVzha3KFizjcxfzydBGWI0HJ23219wMK3CmnCReaJfm6fDs7vT14eXg5O3U2OXMICrQMCbeYxtdGE3QLifp6/LXUmjbkaHcWh3cWx1gsXICAAAAo0lEQVQoz+3Q2Q6DIBAFUMFhUVDEitRqXbv8/x92KK/4AU16H+aG5AQyZBUjWmBASgh9LR8sS+VSRgrvFwRWsVuehEIEOmnYd4isF0lYYO6jo4NSxFFKwjkJpZTLikN5r7DWBccZnC2OzfsNy85n8Ps0pY4oNVA3nj+NyxSM1zk0Deip5U/TpZeJrBdgLYhODy2vTRJGhv+IN2J15mh59s8P5QO5twm9Hur7EgAAAABJRU5ErkJggg==",
NZ:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAclBMVEUBIWn68/artc2qtc0OLXHYVmtbbZzIEC7AyNrPd4z0zdPPZXskQX1dZpT12N3yxs0CImpGV4w+T4bGboXFzN3U2OXVUWja3uk6R4DLRl4wSINtapYjO3nX3Of8/P1EXJFYWovJaYDMJkKkdJGceZnYV2wLvzvsAAAAuElEQVQoz9WQWxOCIBCFlxIIBMRral6yy///iwmK5WQNLz10XnZhvzlndqHgR6IBYEfpfiyasILDluIU85Y4UDIcZTHARzQnBrRY/zIKgmd/GJUrhTpKkUIoN283E8MgFpBuaBkyBn7gWzQaUyntkFKraKtz7bo+45hJswxpI5y6nU+zaRFOtnHG70zO59EWTcz/7SInsiynOrqtD36MsDW8CvgqDX+mpvHjkqpK/Mgw9IwW9Q/3egATpQmIac+/QgAAAABJRU5ErkJggg==",
OM:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAXCAMAAABODP0nAAAANlBMVEXfGiP///8Afjz3xsg4ZTVPWjL0srXjO0PvjpLiMTngIirnUVjsdnvnV13pZmzsfYLypKj0tLfgJj3PAAAAUElEQVQoz+3NSQqAUAwE0XJM/qz3v6wb3QiB3mtBsnrQAOT72KcwACwXigKptZkCm/vRpWk/W1JgdqvKdOoGowiQ5/sSxp/etoa94Bz2TXgB6roEgYPjBDgAAAAASUVORK5CYII=",
PA:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAPFBMVEX////v6+7+/v72xMaCkKr59/ntio7aEhoHI1fsiIzeLDNabI9sfJvjS1Hvlpr62dpCV38aNGSvuMmwucl/ZNIqAAAAdklEQVQ4y8WRSQ6AMAwDm5Qk3aAs//8rPSIRCV+AOY9sKwnBwRzCi6IIKB47KNaKiLSmwUqPInNLqTFS3batIRu5ElUkUYbE8u1nJod8R0NycGs+FnsHRVVEJM2lZKXnxFjMSgSqeTFboI2z5hkRZdRG+engF055BhJCvUli6QAAAABJRU5ErkJggg==",
PE:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbAgMAAABzfiX9AAAACVBMVEXZECP////zsLY4yROxAAAAFklEQVQY02NgYGBQDQ2NYICAUSYuJgAGeB8eIlqm5wAAAABJRU5ErkJggg==",
PF:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAulBMVEX////IDyRohsN0kMn+7tdafL7+/fzOESbbTV329fnn5+/1xofQenn/pSj/tUyzhYjIgontq3W0xONIbrbs7/e7nrX/2qWSkblRdbrBKjn/9un/qzP/uVeoka6+Ymv/zofijWO6kpS+VV/nn3HZgnf/xnW3io3ckn+Lo9CAmc3KlYz/58WFns6iW3qLodH/0pKXY4nDb3Xoo3buwYrEpafajHf0u3L+sELXjI/AHS7kp4forIfwyKbrtZqNOtswAAAAqUlEQVQ4y+WTRxLCMBAEJdkSyDnnHMkZTPz/t3gAlOQz9Llrtmp2F0xGAn5KnI4EfEIoJYBPlJs3SfW4qqi2JrwOicYzh3v9glAuzIQT2J77B4QX5ZBHTHGpNf3TqI5KoYpMcRs3ht51+r6OPfZoWTH0U1lmC5mdKKE0zPy0Cn1EmSJBgbvDeO3aAqceZx5sMBLsGeU1Ti28ErBFRyyRONI3bfT1/OVzvQHoUhrxBQ5NdQAAAABJRU5ErkJggg==",
PG:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAeCAMAAABpA6zvAAAAflBMVEUAAAAkAgbGECQICAiAChepDh9NBg7OESb80RYHAAFPT0/SISPPFiT5wRbzqhjZOyHdTx/m5uYaGhrVKyPneRzpgRvlcR2wsLDkaB5ubm4qKir8zhXgWR/rihqGhoY9PT1CQkJWVla/v780NDQPDw/wmxn////X19fY2NjaRSGeDzEwAAABA0lEQVQ4y42S6VKDMBhFP41KJCskUNbSVury/i9oU4vN2sn9AzOcyZkbLrw9F1kBeHrNBOH9JRMEiOupEj4Y14tRB2BUf8YRMNATVfBxbmUIunrSsY5hjDkJQVtPmkbjazgNwLq+6zn+T+uD5W5XbnrJRsZu4NkHUVWhTU+IVJOhdNNNAViWyG5PjV7Qrg3LeO3pJFlT0DkJWu3J5Tj+Y4MfN2ZZvMtXs9R3EPXVvjYvh++vg6uXgrYWePzc/514Ovl6oZWlXobj9bmuK3L/PRFFugxEp2d/6vtEex8cBu9Qe3rwMJbeWc+jy3fXE8mm99aT1gfrSekhJ0afBRp9HnjR/wJmTxin1TnTWgAAAABJRU5ErkJggg==",
PH:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAhFBMVEX////80RT+8bf95Xj/+dz+7qj9314AOKjOESb//Or93Ej81Sz39PfQGi7++vb+6Y3gaHV5l9LTKj07ZbwRRa4IPquou+LM1+7m6/f75+nplZnXPU7+65r+6Iz///siUrP/9tLtqbDkfon1y9BihMn209dZfcbaS1vvsbjCz+qVqtD20NSywA8qAAAAnUlEQVQoz43QyRaCQAxE0Qc0mICgIiKKCs7T//+fC5WNQnet70kq4d6MnALZo3CCmmh1cprYKiznDvCdsnGDyni2cIAmAKqLDQah2WpkhqsCmChOYn8HUBYD0A8jz/PCjYI/6a36Aw+p/E23OtwB7HORftgdc6xFhuDnPaupiA2iZOtUHCC3XMQCW4XzVWxBEx0u1020lfvCZy1OeQEPchhbsTsymgAAAABJRU5ErkJggg==",
PK:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAASFBMVEUBQRw0Z0ro7era494PTCnE08oIRiL///8AQBsYUzFtknxCclaAoI6dtqjy9fN5m4cjWzpdhm6Pq5v5+vlKd122yL5SfmWovrFMT0WcAAAAqUlEQVQ4y82T2RKDIAxFWQIxgIJr//9Pq8UqrQN0+mReuAlnCAmB4WGsbDcEm81YUwMBdrwM0pAcXAB7Sa9VQ0peQT66XanFn9mvoEQexdKNoXDHCbsoghfYFkCH6r3XAuk8qFAe1actuoDdV+ubHCgR+w8wl/qBKOAX0K8yKZZniwGxakW7ZyD/hHZzxDBpHazipaFwZ8xUpmeOkZmqg0vWGEt3/1x/g0+JGQvLRID/bQAAAABJRU5ErkJggg==",
PL:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAZAgMAAAA+toT2AAAACVBMVEXcFDz////tip5hJkzaAAAAFElEQVQY02MIhQOGAWOuggOGQQAAG50ufcR4g+sAAAAASUVORK5CYII=",
PM:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAABuVBMVEUAkcjpvQDTqgIJZi7MAAAZmssAj8UAksj/zwD///8ln84tpNFdudxArdaQdwNAYDsGh7IHlMooe3kwdGjcswK3lAAOl8s3hqNMsthHnrsDjbsbg5L5yQCegwTkuQDn5+fq6uo2qNSvKzNsgj9vweAZiJywsLBgcCz5+flgaCLPFwDYZQDAmwBSRh4WYTA8mLsfdHsVg6ViXxNDgmVIVCGGfhZEbEbyxADKPwYqVinX19d5xuKnnR25og8PfJ9sikR7jzlLeVJafUVIi2zfbwCHhSBXiFh5dBgnbWxzbBKtjACUjx6EbALn9frPLgDrqgDb4eXmgIDOjIZ6KhOgFgricXHdVFSNjY0qXlGwmAszg3hUWx11YwbfeQBymVI+eV9kVQPRJQDONQDCqhG9IifJsRfqkwDenADihwDktADHAgK1CwpxdnikqKq61MX+/v719fUGk8KxKjOikhIviISS0Oi8IhAmgYSAyORvmImknj1woJKBmGLPgYaijQxYczrWTADJogONrpVeZWiJsJaszLnlf3/Hx8exinyJIg+Yd2O3t7fXTwBFOAAsjY5ljnsql54UEQDNBwBhpV38AAADCUlEQVQ4y32Sh1LbQBCGT7Is3cm25N4r7gWwjW1M753QE3oPHQKEXhLiNJJA6hNnz4bMhCHZmb3V/ffN7u3qkKJmi3tKnnFjNRXC/wyVKyrGAPxcoSh/ePT3jhtVKD6RLwrF6PM/okMIGuZbozzitYYcfwd+HB55/4J8eDsy/KooaA1Tc2Hh5Gt9R1hIlZtMHffgLrm3oaJgMK1k5W4770hPG1JTP/Ry48n+oxl5R3cmGf5pyJRPt2aCba3Nfc3aR++IctmF/i7HRLSn/7Xcs1xwNf2j6yDrZvqCmYUZqdC2kJAKDXaeF5IAPpxjE8ZMlcGNnc6GeTfG1S3abId/GglonOy+i5CdGwjFCvUY9+lhwXjOD0uvvQXoKTjweoiXePf2vKWug5MFtlOmHK6iuL/xW2c4CrNHJFRLhkKR3VDtE+BSjqicbmkqgnqW0nrEh09oKTJeSyLbhIx7AbQf2jNdXelmyjllBjPGqrAkzdCZI4+XQPEI3GBIcLTt6/Wu3h7I6HQbZSPT23flciea6V9HN2Rvx0OuryEI+taqJN+AJ9tYacaV6FzpjzpyLNMQLHY5Tsj2LrkOQYDfkj5oOcBMR64r2Z3OzkXnr5bdTGdp4FCYUPcQ2kzSb3RibHzdY6ix52TJxWCctd+B0LUnFCGlrgXdhMuJq3tZE5swsW4Xdkry/XuktkmXu/c4ITHGDTaRkDYww5j6TcZDodg1Fx9Ye7O0Hh+IlTVqUyleaOyerD43Yuf5SjXz3W9aPvNrLRatFnGxwQKzOrjavvjSVilWWiw2cNF2eWmzXZyJStuFstKiUtoqEXc8u5HPrw+0L5UhM0JmJUJK6iJCOogIHGSkQ9zWZuzX5mKM48pA0ljrrD6ErAH1kVqnPq0LqHVIpVYLgHLx27V4fn0tPgAgmKAxI1EFH6oAzWoOiLQABWOz7GB8cPU2BiAAKo3mNKDz0cpqja/OCoKuBB63zy7m27k83FGsC1iP1CCafRqV0qoRVBofKuVDpTkWjZYWfXcyEq2QUgkXFEr730CdklvQTlAGAAAAAElFTkSuQmCC",
PN:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAABR1BMVEUBIWkBbsYEKV0HJmfzytEBJGQNNFPIEC7Bydurtc3bYHQSP00CI2gKKW/e4uwJL1p5irAuXjJVZEYfVTTNdYvelaVPXUsRLWErZyljdqMmXS/88vSYli8cNmJykxv219xCcihzha3zydDt7/L9/f759ffYVWpGWI1eaJepoywmPWRxfzGJijY2WElQgx4/UFDYyB6DjSxCYDmspSwkYTSfrBWAizAtQlVfakianyVgZHGFok1veF41dB41hZlfixxtfDuIqmp7nkVsYl7YWG3n6vHU2OU3SlMAIWMZSz2+tCYyMF42XldbOEQ4Rm6AhDlbbTgNWnVNVmiuudAJX4t+gzNmjjgnTz9EZjRZdzQcTzs5aVaFoRUXaodSbU1Mj4NmaS5ta1m6tSWeuIeMfnUmf6kQY3yKfHVrfqjbkaH24+fz3uPGzd1R5O/DAAABPUlEQVQoz7XQVXfCMBQH8NuWNkCLtEVLcRjD3R3m7u5u3/95la174YSn/R+Sk+R3ktwLSya7nwMAC0IWZYJF14IJZiXl0qkOVRZ3AmCoCnVmM04cDvqPmZWsfIYDCYSSymhX1wYUtzcNiGZE3fdkKcgcdHYojiFxkNrgSTrY6wU5T9lHGk8nA+EkQolA+OP3aZqURLE1Oj+V5TT989PUl8nqdh4qxfjtMet7VCuG8flY73TaiDRzpSqlMbPKbHp7qLflmNUd1SQ/Kt893bcvmLag3aczo+G2qEK1A+FhcvnauYmcMYDNcTVPEN1n4oWVKljIizVi8DgmrrO7MhYyFZaYxMeDo72GBwubJeF2WB9292vSGv6TreJJ/6pf2Fon8Q44gQ2FChFvHuYlV+TrIUd6dS4MArA0ZLzwT/kG/BMoSaKbofkAAAAASUVORK5CYII=",
PR:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAY1BMVEXuAAAARP/////2gID7wMAJSf1lJpMDQvwvYvs+Mr0cWP/Z4/+QGmXUBxwTPuvfBA/09v9eiP+nvv+9z//CDC/J1/8SUP9Rf/+Qrf/MqMuHZLnyf4J5nP9zmP/5+v98n/9IeP8Vsp8pAAAApUlEQVQ4y42U2xqCIBCEHQs5ZYmmdrb3f8qIz8gLkZkLuOD/ll1ml0LXBSfI6sSBkMcDB3rpMwkCVU2CELf7bksRBFRXbmgBAqMlQYhHkwPdvJs2A/Yqpnrdr2kGTTnF+xNWfak+BG/GH7pqVTi5eM6aRVU6AQ6+WPfH0hHd62m7fI7+agXRDkTVIi7Zd6SdCXpzXpPdQ/ajJDucnBlyCtm5Zn+KD3vCCQEzZfQiAAAAAElFTkSuQmCC",
PS:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAASFBMVEUAAACXUzeUHCMogzhVuXtUVFS+LDUAljntLjj////FPzcqCArlMThWcDjkLDZZERX82930eoH/+PjwUVq1YE9aUlP5s7f4sLQXVqXvAAAAX0lEQVQoz63POQ6AMBBD0SRAbPYd7n9TikTQTVzw6ydZdsGJMfYi5DSLkAwqlOZJUppnLp6N2Qu5L63VB8lbhVy3n+GlTatnjtouw2FEoQS7ChL0gALLswkKswDgPLQeVmUR630QBswAAAAASUVORK5CYII=",
PT:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAA3lBMVEX/AAAAZgDjeAn6AAAEYwDcogDtUwqbtwDmXhr5QT76fHz+/v62xOLf5PJ6pgC/zgCpvAD1LwCYswCjuADuYyutwwD6MC/1ZwDXxADjjADuSgDsAADllgDkqgDo3wDkswDvIwDZ1wDSqQBclgDopwDpxADoaxJ+rADcjwreTADrNwCKqwA1fgBRhgDM0gAZbQDq6gDrOgD8EhLvRAr22M3qk1L6OTbsfip4lMmZrNg7hADjFADRggDyBADkmDXcvzH0dFOTrhryRjl9jiS2ozbcXEvrMwAAWgDz9fry9PltbfP7AAAA0ElEQVQ4y+XTxxKCQBAEUNgl56CIAZUgihkQzDn//w95t8rBs/b5naZ7CPItxKf8MKRGEf4CDstl0+s47SLYNaj7KKqvexUYDjTuhuMY9zkvhOBkOg0ZIcsEJtzYGICKMbZ4UZJE3toiBoAGq3ElUZbFEkdXEQDH7ATNF8vlYo7ajg1AljXz/CnLD4unG1UA+gp11WeSNNMPnaAGQMo1zygVhBTtm806dEdFHVxOScLvWi5d0Iw2JI+9fq1RKep6paoaHbT0b9bjM/j/fuYzfAEwIRPN3DfXmAAAAABJRU5ErkJggg==",
PW:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAZBAMAAACx9nFWAAAALVBMVEX//wAAmf9dvqIQn+/j9Byo3Ff3/Aix4E6U1GvU7is/ssDA5j/I6TcxrM40rcsi6vL+AAAAaUlEQVQoz2MQxAIYaCioOm2qIrqgOQMDA7shqqCUA1CQwQtVUBQkxsCKKqgAFmRQRBHcABHciCLoABF0RBFMgAgmoggegAgeRBFsgAg2ogg+gAheRBGUAItxoLpTGGy9MxF+xx5KtI8jAD/GJpj5o7ufAAAAAElFTkSuQmCC",
PY:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAWBAMAAABAoMODAAAAMFBMVEX////VKx4AOKi/zen1ycbn5+fK1M36+vrd3d3BxsPLy8vL5NPm8cva7Mmixq/wxcJuOnMrAAAAQUlEQVQY02MQxAIYBlbQBQb8v8CZDHAQtpQBA7BOmxmAIVj55lw6hmBV7rV2TO3dWzG1M0S0ItjGWACDEhYwsIIA+cwvu1UljOIAAAAASUVORK5CYII=",
QA:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAQBAMAAACW+SCeAAAAKlBMVEX///+KFTiWLEzPnq3ly9OiRWH+/f2+fJH+/Pz8+PncuMPcucOxY3uwYXgli/3YAAAAQElEQVQY02NgAAE2d0VBJAAWY+CwxSLIMCsQi0ojQSwqWbCoZDPFptIZm0psTsIqiF27KbFOwu742djMtCHsJAAW/xQZyhbn1gAAAABJRU5ErkJggg==",
RE:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAh1BMVEUzZv+6zFZMeeBrkLlhicWCoZ1Ec+r/AAA0Z////wCas379/gLyBhD4+gh2mauLqZCVsIVFXOfPFzzs8RfO2zzl6yCSNog+b/H6Agelu3GBP503afrCHkvH1UZXgdJSVtjy9RBSfdd2RKvZ4y9MWd+swWeft3dYgtDZ4i5bhMyzxl+wrWLZEi7nuyqEAAABQ0lEQVQ4y42Q17aCMBREJ5CQBlICIiIi9vb/33cfKIai687TOZm9dgLQAcMkQTA9YYHGQUqSj4+NGe85kfIA76lldhsVp9NovWVSPz0IPO4yCO2mquwt1PL+gIAABDOysq4nxLq2koYJtCCQF9rQobxchpEaXeTAAAJNqlU34nrtBqF02nRjDwKrLPXaKepe7KXZqm8tEKUybvvX2to1qsQSCDikKAG4LoCyII5VjUGAEgegFHAIHRVTECVz0TRwWYkJGIVs5dK94/VHHnUc+tmcPXVXLIwghwRZSopIKfV6KaWigqRZ8GnnRqw3mzXmxskbUb855/xdA78/Zr3hnHPOLekSWCd8SFJ/B3vdgtQGzwmfJDkvgVufz+JvZ2Cc8MUk8Rhc0o2kLRjv+I/s4h78ruukR0BA/Nb1UoGjz/8R//gHxXQYa0mAl9EAAAAASUVORK5CYII=",
RO:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAD1BMVEXOESYAK3/80RaomTjtjxouJjzTAAAAGElEQVQoz2MQBANhJTBwYICAUcFRQbyCAK7MKQicBg83AAAAAElFTkSuQmCC",
RS:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAABBVBMVEXGNjxJRGvlwMLRbj/jubvhxMXo2dn///8MQHYOQnfTkyLjoqTIUjTOXjT37u/z3d7w5OTHO0FLRm3XhnvNcyvHPDjViFDlrK7IPULTiy3XgobhzM3d1tfXmJvKcXXQkpbQfYD35ebXkmDir3DGRkvKR0vVd1v89vfNayrTf2buycvhqFjflZWgVmfNU1TgsLHMbzrQiCjn0dLCMjjQamvRlTDcvb7Zqqzq4uLTfoLdp6nCW1/TiIrdnmHTaVi1R0mUZ1DRf0XVeC+YRllOSW/etGvEpKrBlZ+7j5nEdhnPbVGteTi0hI6oaHesVEK0gIzYw8TRb3TKV0fTjnawijjcrJjQjZB8qrT0AAAA/ElEQVQ4y8XP1U7EUBCA4dJjS720WzfW3aUrsLi7vf+jcAPZhDQdbgj/7XyZyXDc31aUf+cqm6OKDrNa2TLPUfmgCji9ZMlSe9yWStDGYzREQ+QODsFPrgVBEIQG5HTn1p2+udMHJ3te+Gr3dPLy6vWW6Lm6V8hoC7t1bqCE71LHBuClIo6ptnBUZScfXtA0npE5Sf2zfHjlz6I1DkNCgNN3gR95rSSmT8DpR0rWtrqMNQLAe8pHCV58aDwAu6P+fIVXhMfZkH0nGtYkCJLmjaGwjLZQNeUiTbF80mT5kHUatRHlTWkfgnXDw7jf4xkEGWuJop297wfM6x/hJ8++KS46k8A4AAAAAElFTkSuQmCC",
RU:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbAgMAAABzfiX9AAAACVBMVEUAOabVKx7///95ANL1AAAAFUlEQVQY02NYBQcMtGLSAYTCAa2YAJQLWaccQRfwAAAAAElFTkSuQmCC",
RW:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAJ1BMVEUAo+AgYD360gF8unBXfS0Spc42qaydtUYfpsJUrY7OuxdysHBWfC6ct9/vAAAARklEQVQoz2NgoCpgDQ3AFGybloqpMLt8BoYgx/RVZQFECbJOL9+GaVPGtlQsTmolzQvGWACDEhZAP8EjLhjAh0EQC6CbIADSIS2rhpn94AAAAABJRU5ErkJggg==",
SA:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAQlBMVEUAVDBvnoohakoTYD9bkHkGWDU7e2ACVTFDgWaBq5kmbU95pZJRinFVjXU1d1pLhm2Os6OiwbMtclRkl4EKWje50MYuwG0pAAAAnklEQVQ4y+XTuQ4DMQgEULABj+9r9/9/NV0qK0qRajP1k9AgoEBfJdBDoRJdpD5cpEtTUtJ0HWEraXNp1sCoq0ssUo/QbY3ZyoZUKa5ice9H2GXbkI6SknCrSFHkCCtszlmQMTJ2he98Hg0Doy1nc9y5GXuzcoQ2B3oemfdwbQgyO3feYwruIu+8Nu8V60FHoZ/K+BzfueOUf3iFH8EXincH0Y/Lci4AAAAASUVORK5CYII=",
SB:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAS1BMVEUAUbo4d8kGVbv7/P7Fsx29sD8/cpEhWzP80RZYeStajtIKWLwYYcAjaMOWt+PJ2vCJrt6pxOh5pNtyn9nu8/vk7ffu8/rP3vHk6/aD0F53AAAAm0lEQVQoz43QSw7CMAxF0ZsYeCVJ//z2v1IGRUARTuuZrSNbfkAsAFAiTp2OTQOkaWmn5LPDGZLZDDCbJZdJQH/PALnvfSZBhEwIZIguk5ZJuj5SZdsHcrvUmQTEQm7bvIrnl0kQhjEAhHEILpOgNVugWesyCWLXFYAydNFl72eoHP0DfbaCNfYF6+wNt9gLbjNpJ5N2Mol9THoCt3YO7hGm1Z4AAAAASUVORK5CYII=",
SC:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAbFBMVEX////20NLZQzL1sj7SJzDnio/XPkYAejP+0UEAL2wTO2jTLDCz2MLsxUTukzrf7+XiYzWmmU/9yz81lV1XZl0MgD2FwJ1eq377/Pr31tjZR0+PxKVXp3jkgIX0yMpmr4RpsIeQtJaYe1CujXs19soiAAAAqklEQVQoz33NWRKCMBAA0RFCUEQxErVcUNT739EskzDZ7O9X1bAhdbv1Ul0xGlAoiNtvWRHKhR0PjBUhGUfbCIriNoSyvA2gH2e2Kg7xOLfl0xMgHGe2fFqBLhgnW6c8FLktUQ7KdMsbqhCaMd0mCqEItqka+vMD7NhvI6XJ2OrAjHF7a66UXMZT6wM9NluvYuKg1Furhv6eIQi7ulJKkVeJIPx83/N/YvsBocEWBXkgU0oAAAAASUVORK5CYII=",
SD:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAQlBMVEUAAAAEbShQVDOtITFAQEDdTGcVXygAcinSEDT///8AEwfKEzODNS8ASRoAKQ5epnfT59r3+/gsik3VTWSjzLGfyq6BnxxIAAAAYElEQVQoz63QNxKAMBQD0cWARc7c/6oUpM6oQPUb73wT2soairkJlXUmlJw8kuTkT2jkLyiFtUzugVqmOrUXSrsLNc4/w81Lu8fEIr37wwe+dj7XYMEeHGhkAawsQO8xDm5nEgt4xO+fAAAAAElFTkSuQmCC",
SE:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAZAgMAAAA+toT2AAAACVBMVEUAUpP+ywB/j0kXq4KkAAAAGklEQVQY02NgYGCYmsAAA7RmhsIBSUy6OhIASfMjv9uXrDcAAAAASUVORK5CYII=",
SG:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAPFBMVEXtKTnvRFL5srj3oajvPEryW2fuM0L////2k5vtKjr1hY30doH+6On2lJzzbXjwTlv6wcb7ztL82Nv/9/iW1qa7AAAAe0lEQVQ4y+3RORIDIQxE0Q9IaATMfv+7OnDgyINyu+NXqmo1TijOG3pSicB9DAWZwn6fAi3XCazDNoStPdx0HNRu12OHevRH2OxCSgWaPsJuA/DPD77BZCakkmrRSetimXQKeZtAv6wHl9nXrDUCA1uvSygrFswf/g58AZjBEs/aTMUHAAAAAElFTkSuQmCC",
SH:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAz1BMVEUBIWnIEC7Bydurtc3zytF4irDy0EhEWo/YVmtjd6J4dlSKiWcMK3ExRG6xkIL88vR9iJH219zW3eTe4uzaYHQHJ23elaXt7/X69fjRd4w3R10pPmFGU1zuzEdwcVYAH2iVg4engnFud5RsfqRyhKzzydD9/f7j5u9gapnbYXX14ebJcYl0bYOLmrjF1NezvsEaOX5kY3YkOG68xMeagay+pEHIsExderbAy8+If1aEf5O0nk9we36wpX2Rk32uudDflqXbkaFbZpXaXnL7+/1COL/IAAAA00lEQVQoz93Q1w6CMBSA4VMtZcpGcQuKe++93/+ZBKxREyJ663/TtPmSkx7gsM6DXxKhZHA2sxyGqNgOhw3+AQOWYQA+0ACeQyZFs4Sf3taUOkK2plyN4B4JUUS/wnxJEEr5t9G2otkI1RWt/TI6VyS7OSnmnp9J4FaaOfif4Rve5VSz6HuBkM1qRgpvTLqvx6o2PDNN15MSRUEQxRSF2DyGC6ELt2oZz6Swst6r28UQ4ho7sqpWp1IsLDuy64665VgIFXk5GfDwRYze78FXsSz8ZTc/4Q+PNrhV8wAAAABJRU5ErkJggg==",
SI:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAM1BMVEUAAP/a1/ynp/9uLr+/v/+hcM4qANX/////AAC/AEASEuxtJbiOjv9LS/8SEv9qauLr6/+FJ1TWAAAATElEQVQoz93MOw6AMAwE0XViOyH/+5+WgrSgbRASrx4NEgmvhdLmbEKEhlJgVDjGc6gX6yLd9B4217XUQYghRKaD10oNv3CQkEm/Ck8iCRCF/9URPQAAAABJRU5ErkJggg==",
SJ:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAdBAMAAAAqZzNAAAAAJFBMVEUAIFv///+6DC+/x9bNSmS6wtKircPAIUHGN1T//v56iqmMmrWaaF9zAAAAO0lEQVQoz2NQAoHCAIbEJiU4YBh+ghMFQQAoKAgHkgzGYLCBYbExAjBQCLCaidV2FxBwBAq6IMDwC3kAfHpfnYepGtcAAAAASUVORK5CYII=",
SK:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAYFBMVEULTqLvJi+tepjwNz/6ubyqgqHuICnuHCX////sGyUZTZ394ePzWWAqYqx+c6H7wMPqZG3sSVLJJDn4mJz7ysz4pajoNkFDcLF1gbHog4793t/2h4yfLVCiLU/4pqn5p6vdKimDAAAAqElEQVQ4y93NSQrDMBQE0S8rVkWD59mZ7n/LLAyGQCx5GVKb3jxouZ5M/hD6y56PwkoZY7rOGKOqODRA1wHmCG7l8Oq975+QS6wcQhiGEFIwQ9dhGEKtyRKwWXvv+7VJwFwBtxug4telBpYF0GUUTk37aJ1r720zSfzbiRNx4uLPIsW87VwcCcvWWIqIlCPfsztEZ0WRadIQVdeKM9BayylIxH1CfhS+ARdpGeOgHpAXAAAAAElFTkSuQmCC",
SL:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbAgMAAABzfiX9AAAACVBMVEUAcsYetTr///+8CA/EAAAAFUlEQVQY02MIhQMGWjFXwQHNmLQHAJQLWadZSURAAAAAAElFTkSuQmCC",
SM:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAeCAMAAABpA6zvAAABGlBMVEX////n6OY1RC8/TD1asd5qaEqgdx5etuSFZxJXqdX8/Pxod2SZcR1dbXRmWyZXQgwxV1L39/YsRzAeMyM7UTMxTTrBwr+ffiIjQS9fcnpZZU2XeyqdfTN7nbGDcjd7ZCVmZTRyhI9ctOJ4uduiucXZ0Lw/do9Jjqvi4uJLlbpaWlrDy8pHaETr7Os7bXacpZpRUzVPY0duc3coUmA9WUEnSEWXoaRyeXl6iH2cpalwblJ2obZ4kqFaZm1vbDJvkaZoeYRrhmldfVFxVQW8kyCFd1JdrddNmr7w4seGk4NQo9BNj7Pf4d9FhKfj4t49Yk9Sn8lJQyipsKiuiDQ8PxyFZx6Eq8Nwjp14XAuObReIcjhyVAGKsnJ6omlf9BpFAAABCUlEQVQ4y+XPtXLDQAAEUAtPzBbbkswUMzOHOQrn/38jrV2c5DaTbffNzmwi8TdzkT8R5vWTmCw/uzIT7+4Mw3UdA4mFCOVstw51Fj+Z/tq8b9KxTGd2IkmKO+YpcrPaGKY/KFGkyE+WvYE7pjVmw7GfWhBEyD5qcNhoYQQ5sd4W/IS0sSb8OWKjBJeyltPZK0do6OVRCQ5ST2oSN20vAz7F9ZJm8bA7guWu2fMGfBDMhiGmSjgU4vfqi+2t1uuV11VqEoDCTL2mmIL//TMXkqoC4BCAItrsCP5c6KDYOR4F6cKDPuqP+tVyIRO5SOdKlYHFtyulHB0JAZ3F6dvrKzy7B9EQmv8JfwHE7ytGKnVPPAAAAABJRU5ErkJggg==",
SN:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAKlBMVEX970IAhT/jGyOoy0H0qDc/nz9+uj/V3kHzqDiRwkDr6EEChT4Ehj8Dhj/UOg2ZAAAASElEQVQoz2MQBANhBjBoUgIDBhRBpyEgyF6ARZAtAYsgawCmYGqgaBiGINtG6QRM7YGimNq5rsYswBBknsBpMCSCjjRBaAoBAAKfMFBCmfsZAAAAAElFTkSuQmCC",
SO:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAJFBMVEVBj97///+exu9anuOLu+vb6vlMleDD3PX4+/6GuOrN4vd1ruc9QY5FAAAAT0lEQVQoz2NgGMSA2QCLIJMCFkHWACyChsIYQk5KheJKKmiC6YJAUIau1ENQsAXTckFBTOu5BAUXYAgmds4QwxB0NWCOxBDcwMDAzTDEAADNMwhkSNqHUwAAAABJRU5ErkJggg==",
SR:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAALVBMVEW0Ci27IkE3fj+wzLP////sxhzelyDAMjHNXSXQaSTXgCLgnx/FRCe+KjTCOSjpoBkyAAAAYklEQVQoz2NQwgIYaCFojAUwuGAB2AUFYUAWzhJkgAOeAwyYgGsBFkHWAAwhjrSt0WkN6KKtoaERGErZQ0MLsAlewBDkjJw6AUOQ7QFfApwD84W4oGAh3EfEBwjW8KRXbAIA/25GFliuM9sAAAAASUVORK5CYII=",
SS:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAaVBMVEUAAAAAkUwAtvLiICj////95RwFreEAtfAJuOoAl2rM3EVSxqwAUGsAi7kAcZclvNIAGCAApacAqr8AklQACAum5fscvvMxlcaxQFN6ZITbJC1Sf6nOLTlBwrqb0m8ALTwAn4xzy5Cv1l0HeGoBAAAAhUlEQVQoz43QSRaCMBREUf7TNCAgIvaCzf4X6SAwNNQb35NKUjRdoUVoBw0SfC3CQPNSIABtJ0J8PQgwApxP20wJfiIAl+vmbwlWu7QfHs8MjF/nnJupv90zJ07O7VFgNc3b+WniSBy1x6B+DxAOR8u1wL40E6BfYwn6t5kA1y63wL40qR96/AjaqIiU2gAAAABJRU5ErkJggg==",
ST:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUBAMAAAANaGKIAAAAKlBMVEX/0QDvM0BApisAlzmBaQB4ZDz3gSBzXgD2yQAKCAA/NAAbFgDVrgCYbDXxX1nKAAAAYklEQVQY02MINsYEDKLYBAWDsQmKYhPEohQoKKuEDoCCggkM6AAoKAZm8ByAEWBBiFIWBxgBEQQpbV85qwJCIAkyVE6HEUjavbfACCSLPFpgBAMuJ2F1fDCxARJMbCBjiw4AMXs8Ienu5tkAAAAASUVORK5CYII=",
SV:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAXCAMAAABODP0nAAAASFBMVEU/dL+Bxn5su3/v8ev+/PH/+dzR5rT///8AR6v/+ub65qjk7cCiwqaRyaGRxKSLr8kunKb/99Rysqi43Lb/9tOJy4SCtrScsrAoyayNAAAAV0lEQVQoz+3SOQ7AMAhEUYPBDt6z3/+mOQBScJ/8Er1mJNwymfsmnC6qjsRM6qohe09ebEh7T6kHMaG0gvWuNlxhG+MCG1I4S4NM9hgJiJn1mOn+f3zrATKHGaAVn4jNAAAAAElFTkSuQmCC",
SX:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAA5FBMVEW6DAz///8XPYloJEr+/f2dna6siJHS3unl5eb37tb02cI0VZdcd6z66urFz+Lr46737LL45+PNv1/lz2Xx0zodQoy8EhLbgIDDKyvLSEjPV1fAIiLgkZEZP4ruw8OQo8fu8ff19vjN1ub++OXYyF3133vuxbrhxETz59Lq01Gjhonqs06Kutn134+oj5Xhoyqkkp+wy+CoyOG50eO+ioblo6P88vLz1NSnttKGmcGbrMxQbKYsT5Tp7PTwy8v249712k21r2nXopqQf3jTo5x0q8CBnzOXnnvaq0ykwtvX19fV4OjG+rCKAAAA7ElEQVQ4y43Nx1bCUBRG4fzH25IACUlARFSQ3glgL6hY8f3fx4EDHZCbs8ffWtu5qDq8cFVjQlzWmRBoVJkQjzUmRLHOhECDC3F6nA8HcT92UTzKgeXeeP45H/fK4jAHbj/kTMrRxr4HxOj9zUzSmQBse0CoiW7ppRIAkL1H6KovszNL5YYAAHWwNweJJ1OzMyvp9QGIG9qfg9iVqdbfq8UgAh7uKBOGz97rerF+8ToBSveUDUXQSabTpyQKcHZCFgi0u8No2G03C0R2+FvJJxa0bf9B+/YPnvvEgrcV4sBWgYgDtU8seF1hOfoBFNEVuIt6basAAAAASUVORK5CYII=",
SY:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAKlBMVEX///8AAAAAej3OESb76+3zw8jniZTeW2raSVnRIzf0x8zrnqfidIHsoKljD70uAAAAQElEQVQoz2NQwgIYhoogTsDigEJAAPcFFAIMXCNaQ5AICGAzNk5AIqBg5SwUAgKKzVEICEjgQSFwAEEsYKgIAgCaTzULiSFuhgAAAABJRU5ErkJggg==",
SZ:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAA21BMVEWxDAw+Xrn/2QDrpgMBAQGuCwv///++vr6yOghtbW1AQEC4PAkdHR6SkpJVPTrEaQWRKyuOjo50JEATEhKqDg6rEw9SRX7v7OzV1dVKT4+NGyxQSoZZPXCdDhT+/v43SHedYyi1LQe5YQyDXUJ4XE/Xo6PQj49AV562TRfMkXHAZGS8UVFtOzzVoJWsHBy/V1crKyu2Li5fYG7o3987NDT39vZfMluwJQaxEBDWrZ2sRgOtOAbHhkC0SUm7d2NnST3Gb28PGTA8OWojIDwuLi6qqqrjv793d3e2tracqUo0AAABBUlEQVQ4y92Tx3LDIBBAcSIUUIgRkiXLKpZ77yW99///oixm3CZOzNV+FzE7T8suCyijCToE8UQTdKoJ+gXO2WMPo314vZkhivPP58H/ns3S+O3bBPLDP5TyOfBkvPjR63sgzWIfAqTV6ea2CysTQrKuZaV+6lpnkvwNuWu1O11vQ8MekZ7BKKWTyYiJCyAw27eP9QeMV53hSrVW4rxkrPgwFfec82qtcrU0nShy4EeVkdLRTIhFxgYEw2bTx2uxEMqvrBFggaqxLmOJX4jXezuXat1TO3/NZdeN60UsjJPNrpfn6ILHplvnuHtKgywDVUz7471DhFnbyY4s2rdH+z4e0yv8AUjEGHP/NH2ZAAAAAElFTkSuQmCC",
TC:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAwFBMVEUAKGh4jq/eYW/dV2X0ys9SYGD89PXOESaruM3Ayto1TGMUokT5zhvd4uvQdocLMW4EK2pje6KBgFzvxh39xDZwhqrglqL9/f5GXY1fbJb31tqDg2IaOWY9UWUSNGrarx9KWWSwn0GTrDjtvTnJjAzXpRXvvxHCxiFuc2D8rI9YeDLj5+7s7/TDzNv24eTU2uWBf1q2pED8uEG1oUCuu8/p7PLflaG3cwvoxCbSlwy7WxfCYBj32Nzekp3Cy9vGz901BdqKAAAA0UlEQVQoz93QxxKCMBCA4QViohRFioViRxTF3uv7v5XBIHpgBK/+h2QYvpnMLghIqaoAUCSkSC9olgUEaTXKjDIYsSkH8IVGkLFKOivR5jML1wnB9FRC+p0KSUo/QrHwTPx8GuMLJqSOrZlyS562+/1D2/Ps9zB3xNe4DR2mOkH81XwNo63GhrcfLF4sjFiFrUc1Kd3F69GMsTEcDLUYMpYsXDW3iGd/RrJ8Ph31EWTV0eUgkPVOJmx1fUnyu61MCG5Pknou5EhcL0XIlePAX/YAXfwQwMEnWOsAAAAASUVORK5CYII=",
TD:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAD1BMVEUAJmTGDDD+ywCpkyHrixDAJvFVAAAAGUlEQVQoz2NgAANmJTBwFAQDhlHBUUG8ggBRSidzkDNWIwAAAABJRU5ErkJggg==",
TF:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAVFBMVEUhTZv////rLi47YaePpc3uUlL0iYllg7ovWKKreZWJoMolUZ3tSUlVd7NJba3x9Pne5fD7/P2YrdGnuNfM1ujp7vZ3ksKciqz1mZnwaWl8lsR/mMaIAG3wAAAAfklEQVQ4y+3Ryw4CIQxA0Y5UW0XKsz7//z8NzNakuHAzmbNgdVNIgeC6sgyPa/eEb9w4cQ1Ph+64h9sMabhdhvt5gF+Fqk3szAO/M7IdUgDJ5InM0uWaW/L2SGyaNAX7jSktMWo1Qy6MMQhO3M2inmf2iEzymls5z/5Ngf/5AMSTBjJT56EnAAAAAElFTkSuQmCC",
TG:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAZCAMAAAB0BpxXAAAAM1BMVEUAak7/zgDSEDT///+uHzjXK0vZMCvTFjnldYr+9Pb30Nf75unyucTuo7HohJbfVW7eUWsMWpCZAAAAYUlEQVQ4y93Ruw6AIAxAUaDWUp7+/9dqNTFxIK0Ji96F5aQN4MKjxQ17C8kKmxEikw026Oe5+lECI4OUNw0GTIcrqE6UzXDt1mDKkasBYqWAxXBrut984hdOhN7YJ+Cf2gFhvgQdXAofTAAAAABJRU5ErkJggg==",
TH:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbAgMAAABzfiX9AAAADFBMVEUtKkqlGTHMh5T09fiioZ6bAAAAIElEQVQY02MIhQMGgsxVcMDwHw4IM+kASHEOki9I8DwAW5h3iXM3AMAAAAAASUVORK5CYII=",
TJ:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUBAMAAAANaGKIAAAAIVBMVEX///8AZgDMAABAjUDZQED/9tj+8cT//vb/+un844X97K4r8m64AAAAS0lEQVQY02NQwgIYaCHoggUwwAF7AQMG4FiW1YAhGFHR3oohGM45AUOQPYE1gA3D1IiVszC1l81amY4hyJoaFgDnGGMBDIJYAC0EAf5CKRvcHWyFAAAAAElFTkSuQmCC",
TK:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAXVBMVEUBIWmHfjELKWeikCYXMV+2nh7nwAr/0QBxbjl0cTislyJ7dTWeq8U0TYcFJGmQhC1CTk6ZiilMVUnBpRlsfqjXtBAUMnQfO3taX0Pe4+s0RVP2ygQ7SVDv8fVgdKAV6yacAAAAnElEQVQYGZXBCQKCIAAEwAWBVfNKy+z8/zNDzQNDsxn864J96msKjzJQWJASX24VC/ymAtLAJ0tqjLLoTlJj7nRCL8GoOLMVYy5JsKBi9jQ2lYYfBhtkwInCqtJwJsQaQccZfkpzoYErS2E9DJeMgiN9viAFPWK40kth6CXgyATX5BIT2YQz0eDQiQqFgTwIK7eOrcCKLd2ptMJ+b6wqCdSXJ+ZsAAAAAElFTkSuQmCC",
TL:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAASFBMVEUAAAChfRteSQ/3wCr2nygJBwUsIgfaKRz/xyzjUB/TpSTY2Ng0NDR1dXVbOg7LhCCampr///9WVlbBwcH4+PhOTk6BgYFkZGTLD0Z9AAAAeklEQVQoz5XT2xqAEBAE4CkpohId3v9N0/EO017/n2F3YdQdVUA7aQ5CVo2mIFCLMr0g2l6V6A1jvCpQvFWLPD3NHk+84nP0hGFzwxOfphF4Mxv5xacoYJ2ZF0vAeMewDpKIhrdPL0uPkWx7fjScHSG5FOyasYvLfoUD7jwUBc8QxYoAAAAASUVORK5CYII=",
TM:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAABXFBMVEUAhD3ULS6xVC96QzcGhkE8oWqPYjAzcDcqcDm6aS/SJjCdRS/FNi6pRi9vuZGs18AummDZQC6nUS5SbT6ERTGwZzCHUkvAQS96WzHaRS2EVzitYzBdSDKnWDHSSi1FpXGPyaqGTzGDTDx0UEg6cTbAPTPdTC6/Uy+oMTG5dC+CPjOWXFCNSztZTzSOdD0rbTe1lpmiXV+4Oy2vcDvbWSyZNDCLPi9/OTCne221nZOcdF1oajc9cDZKXjQ3WTUgk1XC4dDH5NQTjUuiPC9/ZEeMUDu6ZDC4YTB5cDSAZ1HXOS+ghYJnVD9QSThAYTaEc2yJZGeBX1O2Vy9+VTHdTy6kej2VSjKkOy/SJi+AZi5WcUC/gzKXjXSaUEJtRjRrXy+lY1TRUS2pXzDFSC6bQEC7Ri2Jb1S2hXani1JaZzNhXzSWg1vqfS3LfS83fz5PZDuHaDN/XFDuiC1hhEtbSmH7AAABMklEQVQYGYXB5VYCURgF0DN57wBDdyupWDQCdndjd3e9/1qO/h759sYvFpHUwka/DxQWLK/7/SNzoPClVGpzrXcWBgVdDA+sFFcXh2ZgSMgKEvhHeqG0Fe4JzMOQlBU47TDHNNu2O5fRAEWZhmEK5liP6lE9QTcAOSkDzkmY44Mda6zW64VBBuCwwxzzqkdhz44Vf5wOhwxz6T6b6M4F+vBLsU/gPyyii6K47wOFec+jZ9FDKyi8Hr1p1geroLDaoyRJLSsoTNNjMVHXQGlHbEJICPhAYfHg++eYeg0K//geaj2/XYEyXBkbl8afLkFhWvzr9SWugdLWSuE7/60GCus8lBv3Jzoo/LRZHCk08qDwzOjoxfGeDRQeslT784ILFJ7dPbAIlWVQuCXrEkIuC7r4AbCnJKjkThDgAAAAAElFTkSuQmCC",
TN:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAS1BMVEXnABPyeILqITHtOkn1jJT+8vP//PznAhT////rKDj83N796erwYm7oBxn4trvvVWHuRlP+9fX94+XycXv4sbb3qK72n6b6xcnoDyBgWeccAAAAk0lEQVQ4y+XTSxIDIQgE0FaRadSJ80/uf9JsUpUd4zph/YqyATFhqCb8OjQbgfGRyfyId7BlPUQOzc2HSbcEayFUTR6cixqElcxaZgd2ChZyL6yZ3YGBCUK2aE8yOPDkC0dJQCd5uh1trOPC/fvGxU29xk/q1U2NpLXDWpCbOQJCbte1kXK/63Vo1wCmsev5i8/1BtjrBvjRzqjcAAAAAElFTkSuQmCC",
TO:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUBAMAAAANaGKIAAAAHlBMVEXBAAD////rq6vwv7/TSkr66OjlkpLFERH++vrbamqQrJ5YAAAAMUlEQVQY02MQhAIFBiQA5Iu4YREU58QUDDZnMW5EF0wAkoFECWLVjtUi7E7CdPywAwD11gmPgQjtfQAAAABJRU5ErkJggg==",
TR:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAARVBMVEXjChf70dPqRlDnMDvnLDflIi383N7jCxj////kFCHmJjL4v8Pwe4LvbnbtZW3sUlv+8PHlHSn0naL3trrpO0XyjZPyiZBeDlMuAAAAjUlEQVQ4y+WTyxKDIAwAw0NYQETR9v8/tQenehHl3ObE7OxAQhLx0hVeflZctOkQ/egAlf2DODhQU1zKdC/6BHk/xVvxBfWgw9AUPRAOapNYcy0aUCfVzC5ciwXWLwsVKI2nI7iTbrNTjRtl7sxRRnj3VC2SYP/qYB86o6BuIY65r9er7pse+4c7cyd+AOKjBXOHX0j9AAAAAElFTkSuQmCC",
TT:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYCAMAAAC/Wk/yAAAAhFBMVEXaGjXn5+cICAj53OD49PX3zNInJycAAAD9+/v////fOlHcKEEQEBDkVmpYWFjwpK9sbGzbIDqTk5PlY3X0v8YzMzP87e/MzMzw8PDdMkpHR0fpeorV1dXhR1399vf75ukbGxu4uLihoaHd3d2tra3rg5Lztb48PDzDw8N8fHztkJ3nbn+KAsnOAAAA2ElEQVQoz4WTSRaCMBAFCQTsgDJG5hkU0Pvfz0WG5bfXtUj9V3E6Wm/q2tqPHHCPcbkrMmBeiMhh6mdFzlU5ILLx2FOR7jIWiIwkb/VDc9EhMkso1WQqEkQ6L5FrMuYyQ2RBu6vIJ/MbOFNZmZn6Cc4UelugyPvJH1Derw8900pfKP+mWCtd4gPlP+Iy8vSG8l9atfzxrxF+GvkNNxJOvZGvSijf+LaRnWAjmeSxbeQF5RNhGyHcSGcbabmE8sW42EY82MhQVuaD9NOAG2FmpmX814j5ICt1P+E1ERBEBy3qAAAAAElFTkSuQmCC",
TV:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAkFBMVEUAnN4Mn9OOwGEpproVocvBydurts7IEC4BIWkHntcdo8S5yzx2uneox0v79PYJKW5NsJv22t/e1B0jpb/zytHYVWp5irBkeKTf4+w2qa9AraZbs4/NdYvFzjLelaXq7PNzha3ebYBGWI39/f7x2gydxFUEndpeaJfbYXXW2ub21dryxc3N0CvbkaH24+fxw8ooucqkAAAA+klEQVQoz42R7XqCMAyF01ItpVAsiEUQxfk9t3n/d2dK/ZgMYedHkvZ5n6Q5hex8Mj5qzPnY5sMim0KXPhbZOTd30GKrWZsREwy+j+glNxZ0WOy3OBYlc4AR6qQ/1YZzhTG353bHkBIA3qHfUEA8V/SCAoS3DV3djFZKK843Sv+8jqZyP5eFaGpcZjQ9Lmd2GZPr9Xf9XIbJpAB2t6fBYmdPbFZ6vaxffbnJYQ/D4xrRTh//IefjW6Wpy5Obj+8kqmpvc7mlondeEIZBk3flwMsINkoZRjEABtgwSkg/ZL+3ksDKndfLFZIyL4oQYgNjvygybNhhwtI/d1dFyhD/fky4vgAAAABJRU5ErkJggg==",
TW:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAPFBMVEX+AAAAAJSAAEqbm9YNDZm2tuH+/v8uLqdOTrQ/P651dcUeHqBtbcHBwebs7PeBAUrn5/Tm5vTT0+3Q0OxOVgUiAAAAaUlEQVQ4y+2RSwqAMAxEq5NpE+vf+9/VunClkgoufQSyeQwkE5obwh1vxdSkMjUi+56+KJ1iGKCdeImJc4zLGfksGhgLhHmJGYeI7B4DchxJuMeIbMBalvseM1XTqmayfFTh1F4JPz817I2ZAvisYi9BAAAAAElFTkSuQmCC",
TZ:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAclBMVEUAAADezR8NptOwkg70yhUiHAIXEwEetToAo9380RZ3YwpHsaTnzRxRvDEDAwDFpBH50BfWyjNfTwjswxQmtjijxiNqWAm9nBCXvmUvJwQttzZivi6SwyY0rbRTRQfNqhEFBACHu3GpwVezxyHnvxR9uno462DgAAAAwklEQVQ4y43M2RaCIBRAUVQ0LjmPaaVW9v+/GGQr9SLgeT5rk5OpawheQOYMW/eCqSfEOq45wyi4YuH0I+JIuz92FRT5ahs5JYe4ATJi52JO0zdTxwhxfgLZnSljWQHF3MNlyhg50Pgqh0fJ1XscGvXcZsQcqSlcXKaMgks2XAPZmTE8lreU8ljL/Ucb9xvt3DxiLmjAQdx3xFxeqJwcHRjaNeftcXKkfLRzcjzEyXHLPV1mHQUX6rj12E8GbhktnOgDZmwc2UAyvogAAAAASUVORK5CYII=",
UA:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbAgMAAABzfiX9AAAACVBMVEUAW7v/1QCAmF1B+3A0AAAAFUlEQVQY02NgGFxgFRwwhMLBYGACAOpnMc9afqfwAAAAAElFTkSuQmCC",
UG:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAV1BMVEXZAACOj47xqqXp5OR+bgJtAAD///8AAAD83ATqbQL59PT9/f2srKvPZ2V5eXkrLCneIyPrenr4zMxbU1CDKCjr6+u8vbwNDQ0MDAzjjVzFppiampril5fUn9XBAAAAcklEQVQ4y9WSOQ6AMBADNwkYyEG47/+/E1oI0m6HmNYjNzYVQuhDMRNCpZAvxZR21S3xNN0YN3QNK2rY3gGaFS1UbxxsEuR3BsBHHwyGR5BMaIEphjCyWysoXx9aseJs3LQ7swjeU1+VL+/5wykqIfQDTpzWF6H0Vt3vAAAAAElFTkSuQmCC",
UM:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAVBAMAAADGNLEtAAAALVBMVEX////GU3LZjKGzGUINM2PsxtAYPWotT3hed5enma46WoBPa46zGkMkR3Jrgp+6ntXWAAAAiklEQVQY02Nwc0lJcQMSxghgw+CRVdaWkVXWooQEGFxaPLxKWjxcGJCBn1fJExAWRAJglUuAKlEEPdyXgA1A0e62LTu9bFt2CopF3iCh9LItKE5yX5tVe31tVgmq9pL0NLcy95RQJMAAdiUQo2ifCQUoKrECY0xgw6CEBWDXLogFYBfECrBahM1JAItMTcEiMDpsAAAAAElFTkSuQmCC",
US:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAVBAMAAADGNLEtAAAALVBMVEX////GU3LZjKGzGUINM2PsxtAYPWotT3hed5enma46WoBPa46zGkMkR3Jrgp+6ntXWAAAAiklEQVQY02Nwc0lJcQMSxghgw+CRVdaWkVXWooQEGFxaPLxKWjxcGJCBn1fJExAWRAJglUuAKlEEPdyXgA1A0e62LTu9bFt2CopF3iCh9LItKE5yX5tVe31tVgmq9pL0NLcy95RQJMAAdiUQo2ifCQUoKrECY0xgw6CEBWDXLogFYBfECrBahM1JAItMTcEiMDpsAAAAAElFTkSuQmCC",
UY:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAXVBMVEUAOKj////49e/+/v6sdxHQ2u/EnE2yfQu8iAvo28Xz7OLn0qHJoUj9+/vMqF7axJvgsA/hy5S3hRfGlAriz7Hv5dL06crWuHWeaAzFmS7qvg/Or365jU2vg0DsvQ+//7dBAAAAjklEQVQ4y+2SNxLDMAwEBRBmBqOig/7/TL1ApDxjjxtvvcXdAQNcZHhLZMMRTV+0KK2XE1qA23AKAGCQW6EYULTF0S2aNOngp7aIr5XqXpVH0c4Ypar3tOvix7Yo5k2nlGh9dlqbxREppbIz7YyMMlMpWXKnNVh2Dz+H/o4gHEcwn7z1JfGHfOfD/63POADLigdTMxtMRwAAAABJRU5ErkJggg==",
UZ:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUBAMAAAANaGKIAAAAJFBMVEUwgfcwhzj///+re2areK43hPdyp/hamviCs/mpy/xHjvfm8P7YfxOJAAAASklEQVQY02NgYGAPYABBFMA+lZUhNbUBVZCzgAFTJXcAQ1VqQgKqIEcDawAQoAoylKWlZ7WimumCBTAoYQH0EzTGAhgEsQC6CQIAdRErqdkY5wwAAAAASUVORK5CYII=",
VA:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAoCAMAAAC7IEhfAAABHVBMVEX/////8gD+/v78/Pvm2rLn2anGq1POunG8kZKnpaT28+jh1avm27nTx53PwJCrllTIsGnQuGOxkJH4+Pj39fDZ1L7y69PZzqXFt4ft4r3Wx5OgY2bhzZDt7erw7uzdzs++r36yf4KzhIeYhUfT09XEupqykzexsrG3mz3BqFne2MTIycpyc3S4ubrAwMJ4PkGUUzHez5/hvk/Qz86hhVKVlpe/ombe3dugmZDl3sdvNTaRYWOIhYfOsbLSzLfAbnGtRkrUsUTUvnbn6Oi4qne3nkzDrm63nkSvnGTy6crHpqfqx1aFg33PyLNzcWp/fnvRs1GnnJ9jKSzk05aZXzt9PRqFWVzInRbPtre6tqi6jn+AMQuGc3OedneZbW2h+dl4AAABFElEQVQ4y+3URXIDMRAFUEXSMI+HPWZmZjsOMzPf/xi5gEejRSor9/rVV+lXV4OdDQM2zRb+A7RESihLdJBRFAbGQpgC3GmVA2mESBCKR4HEVsssVrIOjIYJ1dNczOk1Q5aOs6VEdKJ9Yrsyx9YM35V1m/B08Urr+Yyq4vPwrCxFQyQ0b7DyyODQw4XCPopObIxug6kw6PXHqsbukuoZtJzZdP7M1cXremzh488HIa5wxPiT0mu3s/RmkyIiwT5rvH+Yi7xRGbUSBOjcBfqQX33zX0JbOCRA61J/0uDqByxf7tsWAYoH3WEI3hag0exUUsRfZ3jTTM5zJp+hWNyLJOWG87RwvZemgjCXR3SJcHuk/hr+Ah2kHnHuMXjbAAAAAElFTkSuQmCC",
VC:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAKlBMVEX80CIAJnQAfC4BfC2ttiTyzCE2jisXhCyWribQwSPixyJ3oydonygIfy1NAqUGAAAAbklEQVQoz2MQBAEGOFACAmWGwS0YgCHYAUaogqzlAUCEJsittAGI0ATXKt0CIjRBJyUVIEITZFNKcVNKQBPkNJ6WaTwB3UlnmjTOYLgzqkh9KYYgi5KSA4Yga5E6pjcZnFSwBAhbAhZBzgk0jQ4AF70uHN1WAQgAAAAASUVORK5CYII=",
VE:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAMFBMVEXPFCsAJH3/zAACI3z9ygELLYPN0+VTbKcqR5La3+s+WZyjr8+mstHv8vcfP42DlcCkRU/4AAAAUUlEQVQoz2NwUsIAKgxDRdBQEAMIwwVFT60JRBeU33dr7euPaILRiYGiYkdRBcUSESRcMLwQRIqXIgtKzIBo7GxEEhSdChGMDER1Eoo7hzIAAApBMYrXtxjsAAAAAElFTkSuQmCC",
VG:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAABCFBMVEUBIWkeOXjbYHQfaCLzytE/VYoIJ23IEC6rtc3AyNr88/UlayMnbiUMK3B5irDelKQwS34hPHkBXiYZazd+jSTNdYsCImr9/f4yTYBjdqPSpSoudCze4uxEWY1CdiYRZS5OfSITZiKSsZnB0cNzha3YVWpeaJfS2t/21tvktkHEy920o3NxiCQTZCOAlUHXsUOFkig9dzzYWG309ffj5u/s7vTc4OT14eVyfIssR4JeaoK7rYGZknabloTTw5HCtIV6fHe6kB7evWGuudDOnyTIv5HUv3vp6/LGq17GmSNLWh3R2M2Fo5Bedz1PgkiLp46OiV8gcjvMx7mKpm9ym3Fji0r22N1rfqi0dqOHAAABD0lEQVQoz8XQV3eCMBgG4CAhURKsDEGBgoBt3bPV7r3tHvr//0kjqZ5ecOCy70Xmc86XL2AEJ1UTAJDHOM8mc7u8BUFSpPIIuoxyuGR7RZCczZguIWdKMiuw7EwbsoWxzEa3xfaJECckvkDSb5QMKDii5j8SUav8KT2W5zLGltyYuoVVaUHvUP0t6IiVdTMtmNsoXrFmqrtsVUf8WKUDGs48YwU5U/j3oEVMOXRqThg917olDjlbfziq38Ech77nhB+Bp5VAelSfGNFENEgmJAaZjYeDbhZUXmgQWV90qKY7dHbb074/33s3pygVHjYv7p90/fXSbu6nQlM4th/6/Wv76ABlPBKg83b7RAL/nh9nuRzgQYFA2wAAAABJRU5ErkJggg==",
VI:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAABI1BMVEX////asDTjtjb+/v7gszb9/f38/PwVJWT09fXdsTTTqTLquzjjxnPZrjTfx4StUGz6+vl6sM0Jerf18uvMozHQvorZxZD0xT3p2a3iu0rm1anbtEXi6Oh4qcXEnTHb0bHq7+8tiLm2bYOGrYt2oXz5+PTgvFfa4uXL3eeixdjl2boJfr5Qm8KYvdDYumfu5MjSsFPWtFXq4L/Mo7CubXZSjFqpPl7Moq/h0J+ajT/59u06j72wzt/D08XTrEirsL/owldZX3xYVFIAbKqoxayaRF1WUU3P2dnKt4KOtctcmmSWNlO3kZ2hYHKpVF7PxKa6lTltm3PEoKBNjbC6h2OTspezybbcsj4vdIRrpsSfn1e0rXqjtrO+vJl9rYO50byWssG9AX/AAAACEUlEQVQ4y7WTZ3OqQBSGl3rZhQURFAEFFBR7iyb29MT0ntvL//8VdyEadSa3fMkZZpiz5+F9dw9nAXiPELjNvMhv5pzw8k7YUkZLvC7zqY/SGpnQMpK9qKYhTZvSQIvLjNtEYnfxjTaQTJqG6aUVpjCFaFqqRh6MZRiDaJlI0SwiJVxcyrfaFMSINUTTIl4lw5CIl2WKBoswpNqt1UZGMgV1LIpwbzdMs8MhWw1396AoYp2i5NH6wRjZxg7N0vL+h0XsyyR1sC0zq9Nz5OFaHaQTjYMleED0ddRpxUAMM40Gk82Fz1m3jSj6ZAme0FBvp2PbrJqNFSt1vpyf+v6zBTE7v7i6PD6+vLpIsRhagtCIfkjypeNe0lNVLwieBFJMbRe2FGWrsJ3CbKrcGE/4FcjXG/mQ94PgFGjdmyV409X4upo8rTCvIKjk80UQPt35Akg0rws7irJTuG4mgDCun9XKK0Xg1VQAfgb9YMrJEPUisDeDMlfMkVizBkK9Qjbg9+9+ZG3cfLxXlPvHJrYF7+GsHNXL43DR7bhPR+f9/nd9Jju3vd6tI89099dDZdHojTkU/C+0malijBwHYVzNmOzXt+eXnw9dUEUU1elQFOoy3z7NubdJbnpeBC6GpRLELlAP8/wfL8WRR8aYLZXYNJjUkn8BARMNriRZnPA5eaj+67KNolEQ1Nzk/+4mA945fgOW9jqQYw3G7gAAAABJRU5ErkJggg==",
VN:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAMFBMVEX/AAD/6wD/1QD/OAD/ggD/SgD/nAD/4QD/GgD/6gD/WgD/CQD/vAD/kwD/IgD/QQDiVXETAAAAY0lEQVQoz2NgoDvg3oBFkDUAiyBbAhbB7dVYBANFsQhelEUX6REEgxOoop4gsSloSvkVBQWFDNAN6BQUnIFhj6GgoDCGoKOQogiGoGL2NiF0MeYqBobl6BZxPWBg4FvAMGgBAGCuDd0kl5lmAAAAAElFTkSuQmCC",
VU:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAYCAMAAAC/Wk/yAAAAeFBMVEUAAAD6yxEbFgFRQQQAfjmyDSwHBgHSEDQAlUOhgwuWegpeTQURDgF5YwgnIALtwRCFbAnitw8Aij1OBRLDDi9kBxj0xhHasQ/Iow4ALRRrWAbovBBJOwW2lAzSqw4ARR6pDCkAdzXxxBEAOxo5BA6qigsATCI7MAJJkcc+AAAAz0lEQVQoz43S2xKCIBAG4CWUQFS0zLOpmfn+b9iSWl2o8N8x+w3MLgvP7mwV8MGOggoYXF0LGKjKigL40SMuzRRA0zSWSBMTBDh5aSYBbokJakru9IhqVDejXCnbo9oRMRJvvjWvkXbuRrDeSEolOem7Q0HyCfaSsbJkMZ0PSKtGbARrgobhpGoz9L0oEIqZn8YuFKG/Ztre2cgMo+k7nteFb+Zv4Pg3rN1hK/x8ITtgM1yWYjhgGi5rNjj8MMviFgaGUFkxhD4UPbeIJeP8Ddn2HaokDx6kAAAAAElFTkSuQmCC",
WF:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbBAMAAAD8PtBdAAAAMFBMVEXOESYAJlT////UL0LSJDfTKTvvsLeptcX4297bT1/XOkvzxMn54eRYaojsoarBsr+GzSzpAAAAWUlEQVQoz2MQFBRXUkpgYDZgQAJDUZBv9+4HYMG7d+93dLxatTKAgYEr9JBG6AKQoAsUAJmcrTFHYyYwoAJODefQJgxBpQQ2JeJUYjOTK7QJajsygLtzKAMAr6QmKqezJJAAAAAASUVORK5CYII=",
WS:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUBAMAAAANaGKIAAAAIVBMVEUAK3/OESYqTZRgeq8LNIUbQY2KncV3jrq8x95IZqOgsM9vzgbLAAAAPklEQVQY02NgAAIWBxApCAcgHgNbAhZBJgVWDEFLBgYrDMFiBoYgTO0M7FjMZGDGahEWQY8WYlQKYgFDWhAAcO4XEPDSgHoAAAAASUVORK5CYII=",
XK:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAdCAMAAADvl95BAAAAV1BMVEXQplBBYrFja4W5mVrU3O4qT6c6XK4kSqU9V5hLX5EnS6QuT59JabSGfnSRhG7IolN0dX3AnVeInc7s7/hog8KwlV+aiWp9lMo0V6yMoNCpuNyqudynttssrZqUAAAAz0lEQVQ4y82U2QqEMAxF0zVd7Kit+8z/f+foqKA4bX30QiCEQ0JuF8CbgseABlHKNUwKJA0SzskS2JAYWKDkocD3B3GasAhczqUrKDxv0I9zItYYPTbci2vHPgxbZvfSEPo/o4mQa1LVeitJUaTs6YBV+oaPtgOAVmVBw2CRyxmuq/IHQmsToHYOdpVKJUAGB7HORke/4ESaGGh0fQRpfBlTHbjaJLZWh+Eq7aPapreUZk5m7lk6XarsEVJ4zZC2WVCdt010vF6I2Cs0D/sAvql3H1WrkNIzAAAAAElFTkSuQmCC",
YE:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbAgMAAABzfiX9AAAACVBMVEUAAADOESb///9w5v7GAAAAFUlEQVQY02MIhQMGWjFXwQHNmLQHAJQLWadZSURAAAAAAElFTkSuQmCC",
YT:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAABMlBMVEX////f39/IyMiioqLb29vW1ta8vLzs7OwWFpb+/v6urq7SLBDLy8vGxsaCgoLh4eETE5D32NPIKhD9+/vU1NTZ2dkVFYr0ysP20Mr4+Pi/v7+xsbG0tLSlpaW3t7eTk5P+9fP54NvqmYvjeGWpqamdnZ2YmJjCwsKBgbaJiYngaFPxubDhbVnw8PKHh7XPz8/JQQ3NKQ3eq6L75+TurKDokIHzxLzsopZ5eXnVSyW5ubn09PSGhoawsNE0NJTS0tKfn59RUZaMjIzSlYvMOg787+zlgW90dHS3t9aXl8TNzeC3awfOeWq4VwfJJQnjt6/BjiPQg3beYErmhXXl5eVqamrl5expaWmensrg4OCjo8WUlMG8jyXOaljZmI3n0s4UFInQc2O+lSXYoJfTk4fPubUypuTXAAABz0lEQVQYGbXB1ZbaUAAF0BMi98aTJmnQBIfBXQaYYONed+///0I7q30gQJ+6Zm88orQpRpFJm6KZdrsZN+q6Gde1sMscR8dirVfN9nODmlmJVnODStbCLrNWyw1qFTxL59Dv5tDtm8+j2CNTPRkOrV46i+iwiiyOe5mT7DH+S0AQQgLsQU4jxQn0euPi/OzsfFZ+RTApRk4JtoiHgZ2QoJepQQ2DGrRMICWCQBARIqqOxwgl6G8MekTpETVmBHGB8XhVRAjLc1xcjb8tU9pYLBqUlomgxh3HTiFs5DB8XlH1mUGPLtQFNd4RNZJ3GH6EEDUxVZgSy+jvvzz9o0GYeYlRpskINjl2acoyfErvPPlrRVieYUeqzWFTvcAlNU0peR253ZLlVlteCXFV0zyuUEdILC95c62Z+C5ffhu3PlzKK0/RWC8hxbDDQtFP3rav79atu+t2R/ALiGGXzjaBpfJDvlnL8vpGvg+mQJPVsc2HDfiRn18795+uPt5efQ6KgI0CtlgFAPUpCQhi3KEFxyYHEwBFbPNssb708CAm4kFyWReVJLaJee11ik9JB3NJkoTUNCk12ZdaXsQ+nOCnpLj6m5BgfeUF/onHBh6P6xfVxDj5Xns26wAAAABJRU5ErkJggg==",
ZA:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAhFBMVEUAd0ngPDEAFIkAAAD///+/3dH/uBwUfEUIe0+8pyf8/vw3lHBhjzcxIwXU6ODwtB7iRjwNII+SxbHpcWmhoCyIYg6DXg7XmxfSmBYrjmd6uKCYoM/87Ovm6PP1v7vl7u7osiBJV6vzsa3d7edMijuLwaxIiTyEvaerstheRAo7SqT87+6ZeG5DAAAAyElEQVQ4y63T2RaCIBAG4IkhKsvM9t0W29///YIsRByQi/7r/3yHZQZAZR3x/ajlDRRZDflrElJsRmEAJbr1oCB6nW+ze4v4yYnCUiQa7XtQwLkw0IsTBcS4gp4dqCxiFR1zEv0UMV6Iw1WjGSdSFBFnQkxLtF3Pr1hFqaCOiXqL+DDu9AdRnTEPOGPgrSWX5AHvaP/MJmW1EH+9ezJGFe3poThVtOZxd2R0rAl3cKpo7oyTU0W9hZzfU9ZYlFzm4XRRLrWXk3kD8dcRLMX+MrkAAAAASUVORK5CYII=",
ZM:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAbCAMAAAA5zj1cAAAAPFBMVEUZigBpDwedawAoggAYiQC2XwBRawTvfQDeIBAAAAB0cgAXhQBJcQI9fQDPawBNhwASaAC4aAAsbAK9XQDS1bd5AAAAaklEQVQ4y+3QQQ7DMAhEUTJMmgYMrdv737VcwJEjZdFF3voLAUKZQrkgVAunhApdw8chFb0DaQZ0HE2kGzK3zC+aHu5I8TD0tenEMTTzqaupfvY94++08nmXeJVx+niWZS/rVu7wDv8p/AFrYwpOozXYAwAAAABJRU5ErkJggg==",
ZW:"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAUCAMAAADImI+JAAAAilBMVEX///8AAAD49/ejoqH/0gBAgABqAADUAAD0ngAAZABoZ17V1NPaqgDSeAz1xMQsRyzW1tQ5cQD27+/wsqf20dHtk5PDNgCjhwhkXl5eAADKpABmLCzXiwDhswDx5drQBAAIRAgJRAmop6MJCQlyZisICAiICAjVIhnmaWnNFRPmbm7dkHBzZi2ICQlKHnVxAAAAkUlEQVQoz42TyRKCQAwF20QdhAGVTUUR993//z0vXmHS565KveQFPc5MQDI3iki8nIQBQFfjIACQfGziPpN4Fw0DIO8X6NcNArD3TyDZBsTKdT7t3ENkvZn2A2T3to0KAD2PegFIfZMKgF4HxbxufF1CcHSR5VJW4TB/9OYsom3hsLjYTniylcJaM2tx9WB7hR/8fxWXB1aFbwAAAABJRU5ErkJggg=="
};
function flagImgHtml(code) {
  const c = String(code || "").trim().toUpperCase();
  const uri = FLAG_DATA_URIS[c];
  if (!uri) return "";
  return `<img class="country-flag-img" src="${uri}" alt="" loading="lazy" width="32" height="24" onerror="this.style.display='none'">`;
}
__name(flagImgHtml, "flagImgHtml");
function countryTilesHtml(countries, selectedCountry, idPrefix) {
  const e = escapeHTML;
  const prefix = /^[a-z][a-z0-9-]*$/i.test(String(idPrefix || "")) ? String(idPrefix) : "country";
  const tile = (c) => {
    const info = resolveCountry(c.code);
    const id = prefix + "-" + c.code;
    const checked = c.code === selectedCountry;
    return `<span class="country-tile-wrap" data-country-search="${e((info.cn + " " + c.code).toLowerCase())}" data-country-name="${e(info.cn)}" data-country-code="${c.code}" data-country-flag="${e(info.flag)}"><input class="country-radio" type="radio" id="${id}" name="country" value="${c.code}" required${checked ? " checked" : ""} aria-label="${e(info.cn)}"><label class="country-tile" for="${id}"><span class="country-flag" aria-hidden="true">${flagImgHtml(c.code)}<span class="country-flag-emoji">${e(info.flag)}</span></span><span class="country-name">${e(info.cn)}</span><span class="country-code">${c.code}</span></label></span>`;
  };
  const all = countries || [];
  // 整体折叠：默认收起只显示一行，点开顶部搜索 + 全部国家格子；
  // details 原生折叠，无 JS 时内容仍可访问；选中后由 JS 自动收起并回显已选。
  const selected = all.find((c) => c.code === selectedCountry);
  const selInfo = selected ? resolveCountry(selected.code) : null;
  const selectedHtml = selected
    ? `<span class="country-flag" aria-hidden="true">${flagImgHtml(selected.code)}<span class="country-flag-emoji" data-country-selected-flag>${e(selInfo.flag)}</span></span><span data-country-selected-name>${e(selInfo.cn)} ${selected.code}</span>`
    : `<span class="country-flag" aria-hidden="true"><img class="country-flag-img" data-country-selected-img alt="" width="32" height="24" style="display:none" onerror="this.style.display='none'"><span class="country-flag-emoji" data-country-selected-flag></span></span><span data-country-selected-name>请选择</span>`;
  return `<details class="country-fold" data-country-fold><summary class="country-fold-summary" aria-label="选择国家"><span class="country-fold-title">选择国家（必填）</span><span class="country-selected" data-country-selected>${selectedHtml}</span><span class="country-fold-chevron" aria-hidden="true">▾</span></summary><label class="country-search-label"><span class="sr-only">搜索国家</span><input class="country-search" type="search" placeholder="搜索国家，如 日本 / JP" aria-label="搜索国家" autocomplete="off"></label><p class="country-search-none" role="status" hidden>没有找到这个国家。</p><div class="country-grid" role="radiogroup" aria-label="节点国家">${all.map(tile).join("")}</div></details>`;
}
__name(countryTilesHtml, "countryTilesHtml");
function countrySoldOutHintHtml() { return ""; }
__name(countrySoldOutHintHtml, "countrySoldOutHintHtml");
function countryLabel(code) {
  const info = resolveCountry(code);
  return (info.cn + info.flag).slice(0, 100) || String(code || "");
}
__name(countryLabel, "countryLabel");
// v78 凡显示国家都带国旗：内嵌 data URI 小图 + 国家名；无国旗图时 emoji 兜底。
function countryHtml(value, suffix = "") {
  const raw = String(value || "").trim();
  if (!raw) return "—";
  const info = resolveCountry(raw);
  const img = flagImgHtml(info.code).replace("country-flag-img", "country-flag-inline");
  const text = info.code === "WORLD" ? "🌐世界" : (img ? info.cn : (info.cn + info.flag));
  return `<span class="country-with-flag">${img}<span>${escapeHTML(text + suffix)}</span></span>`;
}
__name(countryHtml, "countryHtml");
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
    // 默认（站长）反代自动用默认国家那组；没有该国 PROXYIPS 才回退旧主/备。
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
  // 取消售罄后：所选国家暂无节点时回退现有可用节点，不能给客户空节点。
  const baseNodes = matched.length ? matched : (cfg.nodes || []);
  const country = code ? countryLabel(code) : normalizeCountryLabel(cfg.country);
  const nodes = baseNodes.map((n, i) => ({ ...n, name: country + "-" + (i + 1) }));
  return {
    ...cfg,
    uuid: account.uuid,
    total: account.total,
    expires: account.expires,
    country,
    countryCode: code || cfg.countryCode,
    // 客户选哪个国家就自动给哪个国家的反代IP（按 UUID 哈希轮转分散），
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
  await (await insertRow(db, "node_rotation", { uuid: account.uuid, idx: idx + 1, updated_ms: Date.now() }, { conflict: "ON CONFLICT(uuid) DO UPDATE SET idx = excluded.idx, updated_ms = excluded.updated_ms" })).first();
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
// 线上是旧表：可能有代码没写的 NOT NULL 无默认值列（如 orders.plan），
// 直接 INSERT 会报 NOT NULL constraint failed。插入前用 PRAGMA table_info
// 拿到实际列（按 db 对象缓存，schema 不变时只查一次），给这类旧列补合理值；
// 新表没有这些列时生成的 INSERT 与原来完全一致。
var tableColumnsCache = new WeakMap();
async function tableColumns(db, table) {
  if (!/^[a-z_][a-z0-9_]*$/.test(table)) return [];
  let perDb = tableColumnsCache.get(db);
  if (!perDb) { perDb = new Map(); tableColumnsCache.set(db, perDb); }
  if (perDb.has(table)) return perDb.get(table);
  let cols = [];
  try {
    const { results } = await db.prepare(`PRAGMA table_info(${table})`).all();
    cols = Array.isArray(results) ? results : [];
  } catch { cols = []; }
  perDb.set(table, cols);
  return cols;
}
__name(tableColumns, "tableColumns");
function legacyColumnValue(col, legacyValues) {
  const name = String(col.name || "");
  if (Object.prototype.hasOwnProperty.call(legacyValues, name)) return legacyValues[name];
  const lower = name.toLowerCase();
  const type = String(col.type || "").toUpperCase();
  const numeric = /INT|REAL|FLOA|DOUB|NUM|BOOL/.test(type);
  if (/(^|_)(ms|ts)$/.test(lower) || /created|updated|checked|seen|time/.test(lower))
    return numeric || !type ? Date.now() : new Date().toISOString();
  if (/_at$|date$/.test(lower))
    return numeric ? Date.now() : new Date().toISOString();
  if (numeric) return 0;
  return "";
}
__name(legacyColumnValue, "legacyColumnValue");
async function insertRow(db, table, values, options = {}) {
  const legacyValues = options.legacyValues || {};
  const entries = Object.entries(values);
  const written = new Set(entries.map(([name]) => name));
  const cols = await tableColumns(db, table);
  const colByName = new Map(cols.map((col) => [String(col.name || ""), col]));
  // 旧表某些列是 NOT NULL（如 orders.uuid / orders.activated_ms），代码写
  // null 也会报 NOT NULL constraint failed；列有默认值也一样，默认值只在
  // 省略该列时生效，显式写 null 仍违规。写了 null 的这类列补合理值：
  // uuid 生成新 UUID，时间戳列补 0（未发生），其余按 legacyColumnValue。
  for (const entry of entries) {
    if (entry[1] != null) continue;
    const col = colByName.get(entry[0]);
    if (!col || !Number(col.notnull)) continue;
    if (entry[0] === "uuid") entry[1] = crypto.randomUUID();
    else if (/(^|_)(ms|ts)$/.test(entry[0])) entry[1] = 0;
    else entry[1] = legacyColumnValue(col, legacyValues);
  }
  for (const col of cols) {
    const name = String(col.name || "");
    if (!name || written.has(name) || Number(col.pk)) continue;
    if (Number(col.notnull) && col.dflt_value == null)
      entries.push([name, name === "uuid" ? crypto.randomUUID() : legacyColumnValue(col, legacyValues)]);
  }
  const columns = entries.map(([name]) => name).join(", ");
  const marks = entries.map(() => "?").join(", ");
  const sql = `${options.verb || "INSERT"} INTO ${table} (${columns}) VALUES (${marks})${options.conflict ? " " + options.conflict : ""}`;
  return db.prepare(sql).bind(...entries.map(([, value]) => value), ...(options.conflictBinds || []));
}
__name(insertRow, "insertRow");
// 执行 insertRow 并自愈旧表 NOT NULL 列：insertRow 靠 PRAGMA table_info
// 预补旧列，但 PRAGMA 拿不到列信息时（返回空/失败被吞）预补会落空，
// INSERT 仍会撞 NOT NULL。撞到哪列就按报错列名补值重试，逐列补齐，
// 不依赖 PRAGMA 一定可用。fillValue(name) 给出该列的合理值。
async function insertRowRetry(db, table, values, options, fillValue) {
  const extra = {};
  for (let attempt = 0; attempt < 8; attempt++) {
    try {
      return await (await insertRow(db, table, { ...values, ...extra }, options)).first();
    } catch (error) {
      const text = String(error?.message || error || "");
      const notNull = /NOT NULL constraint failed:\s*(?:[A-Za-z_][A-Za-z0-9_]*\.)?([A-Za-z_][A-Za-z0-9_]*)/i.exec(text);
      if (!notNull) throw error;
      const column = notNull[1];
      const current = Object.prototype.hasOwnProperty.call(extra, column) ? extra[column] : values[column];
      if (current != null) throw error;
      extra[column] = fillValue(column);
    }
  }
  throw new PublicError("Could not write record; please retry", 503);
}
__name(insertRowRetry, "insertRowRetry");
async function createOrderRow(db, plan, country, buyerTxn, renewUuid=null) {
  // 预先生成客户 UUID 写入订单：旧表 orders.uuid 是 NOT NULL，写 null
  // 直接报错；approveOrder 优先复用订单已有 uuid 开通，前后一致。
  const orderUuid = renewUuid || crypto.randomUUID();
  const fillValue = (column) => {
    if (column === "uuid") return orderUuid;
    if (column === "plan" || column === "plan_label") return plan.label;
    if (column === "country") return country;
    if (column === "status") return "pending";
    if (column === "buyer_txn") return buyerTxn;
    if (/(^|_)(ms|ts)$/.test(column)) return 0;
    if (/traffic/.test(column)) return plan.traffic_gb;
    if (/days/.test(column)) return plan.days;
    if (/price|amount/.test(column)) return plan.price_cny;
    return "";
  };
  for (let i = 0; i < 5; i++) {
    const id = randomOrderId();
    try {
      await insertRowRetry(db, "orders", {
        id, plan_label: plan.label, traffic_gb: plan.traffic_gb, days: plan.days,
        price_cny: plan.price_cny, amount_cny: plan.price_cny, country,
        status: "pending", buyer_txn: buyerTxn, created_ms: Date.now(),
        // 未开通写 0 不写 null：旧表 activated_ms 若 NOT NULL（哪怕带
        // DEFAULT 0），显式 null 仍报 NOT NULL；0 在各处显示均按未开通。
        activated_ms: 0, uuid: orderUuid
      }, { legacyValues: { plan: plan.label } }, fillValue);
      return id;
    } catch (error) {
      const text = String(error?.message || error || "");
      // 只有随机订单号撞 UNIQUE 才换号重试；buyer_txn 撞唯一是重复单，
      // 换号重试只会再撞，直接抛给上层。
      if (/UNIQUE|PRIMARY KEY/i.test(text) && !/buyer_txn/i.test(text) && i < 4) continue;
      throw storageError(error);
    }
  }
  throw new PublicError("Could not create order; please retry", 503);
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
  await insertRowRetry(db, "users", { uuid, total_bytes: Math.round(order.traffic_gb * GIB), used_bytes: 0, expires_ms: expires, country: order.country, status: "active", created_ms: activated, note: "order:" + order.id }, { legacyValues: { plan: order.plan_label }, conflict: "ON CONFLICT(uuid) DO UPDATE SET total_bytes=total_bytes+excluded.total_bytes, expires_ms=excluded.expires_ms, country=excluded.country, status='active'" }, (column) => {
    if (column === "uuid") return uuid;
    if (column === "plan" || column === "plan_label") return order.plan_label;
    if (column === "country") return order.country;
    if (column === "status") return "active";
    if (/(^|_)(ms|ts)$/.test(column)) return activated;
    if (/bytes/.test(column)) return 0;
    return "";
  });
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
  const row = await (await insertRow(db, "rate_limits", { key, count: 1, window_start: now }, {
    conflict: `ON CONFLICT(key) DO UPDATE SET
      count = CASE WHEN rate_limits.window_start + ? <= ? THEN 1 ELSE rate_limits.count + 1 END,
      window_start = CASE WHEN rate_limits.window_start + ? <= ? THEN ? ELSE rate_limits.window_start END
    RETURNING count`,
    conflictBinds: [windowMs, now, windowMs, now, now]
  })).first();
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
    await (await insertRow(db, "audit_log", { ts: Date.now(), kind, uuid: uuid || "", detail: detail || "", ip: ip || "" })).first();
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
  await (await insertRow(db, "user_meta", { uuid: next, first_ip: "", first_country: "", last_ip: "", last_country: "", rotated_ms: now }, { verb: "INSERT OR IGNORE" })).first();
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
    await (await insertRow(db, "connections", { uuid, conn_id: connId, last_seen: now })).first();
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
      await (await insertRow(db, "user_meta", { uuid, first_ip: ip, first_country: country || "", last_ip: ip, last_country: country || "", rotated_ms: 0 })).first();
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
    await (await insertRow(db, "usage_marks", { uuid, ts: now, used_bytes: usedBytes })).first();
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

// IP 列表改存 D1，更新不部署。定时任务调 POST /ip-pool/update 全量替换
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
      for (let i = 0; i < updates[kind].length; i++) {
        const r = updates[kind][i];
        statements.push(await insertRow(db, "ip_pool", { kind, country: r.country, host: r.host, port: r.port, sort: i, updated_ms: now }));
      }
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
      await (await insertRow(db, "node_health", {
        node_id: r.node_id, country: r.country, status: r.status, tls_ms: r.tls_ms,
        total_ms: r.total_ms, colo: r.colo, error: r.error, checked_ms: r.checked_ms,
        checks: 1, successes: r.status === "ok" ? 1 : 0
      }, { conflict: `ON CONFLICT(node_id) DO UPDATE SET country = excluded.country, status = excluded.status,
          tls_ms = excluded.tls_ms, total_ms = excluded.total_ms, colo = excluded.colo,
          error = excluded.error, checked_ms = excluded.checked_ms,
          checks = node_health.checks + 1, successes = node_health.successes + excluded.successes` })).first();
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
  const row = await (await insertRow(db, "traffic", { uuid: cfg.uuid, used_bytes: bytes, updated_at: Date.now() }, {
    conflict: `ON CONFLICT(uuid) DO UPDATE SET used_bytes = traffic.used_bytes + excluded.used_bytes,
    updated_at = excluded.updated_at WHERE traffic.used_bytes <= ? - excluded.used_bytes
    RETURNING used_bytes`,
    conflictBinds: [cfg.total]
  })).first();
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
  // 安全：裸 /admin* 一律 404，绝不跳转暴露隐藏 UUID 管理员入口；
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
  // 优先用 D1 ip_pool 的节点/反代列表（60秒缓存），为空/读失败回退 env。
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
    ? '<header class="topbar"><a class="brand" href="/buy"><span class="brand-mark" aria-hidden="true">◆</span><span>全球优选节点</span></a><nav class="topnav" aria-label="管理导航"><span class="topnav-label">管理后台</span></nav></header>'
    : '<header class="topbar"><a class="brand" href="/dashboard"><span class="brand-mark" aria-hidden="true">◆</span><span>全球优选节点</span></a><nav class="topnav" aria-label="用户导航"><a href="/dashboard">概览</a><a href="/buy">购买流量</a><a href="/dashboard/subscription">我的节点</a><a href="/dashboard/orders">我的订单</a></nav></header>';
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
.admin-sidebar{position:sticky;top:16px;display:flex;flex-direction:column;gap:14px;min-width:0}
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
.admin .actions form{white-space:nowrap}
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

/* =====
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
/* =====
main{max-width:1120px;display:flex;flex-direction:column;gap:24px}
main>h1{margin:0}
main>section,main>.admin-section{margin:0}
section{padding:24px 26px;scroll-margin-top:16px}
.metric-grid{grid-template-columns:repeat(auto-fit,minmax(160px,1fr))}
@media (max-width:760px){main{gap:18px}section{padding:20px 18px}}
@media (max-width:560px){main{gap:16px}}
/* =====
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
/* =====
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
.form-confirm{margin:14px 0 0;padding:12px 14px;border:1.5px solid #f59e0b;border-radius:12px;background:#fffbeb;color:#92400e;font-weight:800;text-align:center}
.buy-submit.is-armed{background:linear-gradient(135deg,#d97706,#ea580c)}
@media(prefers-color-scheme:dark){.form-confirm{background:#451a03;border-color:#b45309;color:#fcd34d}}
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
/* =====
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
.order-hero{padding:24px;border-radius:18px}
.assurance{line-height:1.75}
@media(max-width:760px){main{gap:16px}main>section{padding:20px 18px}.buy-hero{padding:20px}.country-field{max-width:none}}

/* =====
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

/* =====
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
/* =====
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

@media(max-width:760px){
html,body{overflow-x:hidden}
.topbar{flex-direction:column;align-items:stretch;gap:10px}
.topbar nav,.topnav{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px;width:100%}
.topbar nav a,.topnav a{display:flex;align-items:center;justify-content:center;text-align:center;white-space:nowrap;padding:9px 2px;font-size:.85rem;min-height:40px}
main{width:calc(100% - 20px);max-width:100%}
section{padding:16px 14px}
.section-heading,.panel-header,.page-header{flex-direction:column;align-items:flex-start;gap:8px}
.stats-grid,.overview-layout,.two-col,.node-grid,.copy-grid{grid-template-columns:minmax(0,1fr)}
.plan-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
.trust-grid,.metric-grid,.kv-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
.qr-grid,.checkout-side .qr-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
.checkout-side{position:static}
.country-banner{grid-template-columns:minmax(0,1fr)}
.country-field{max-width:none}
.steps{flex-wrap:wrap;justify-content:flex-start}
table{display:block;overflow-x:auto;max-width:100%}
input,select,button{max-width:100%}
.order-meta,.order-head,.orders-head-side{flex-wrap:wrap}
img{max-width:100%;height:auto}
}
@media(max-width:420px){
.plan-grid,.trust-grid,.metric-grid,.kv-grid,.qr-grid,.checkout-side .qr-grid{grid-template-columns:minmax(0,1fr)}
.topbar nav a,.topnav a{font-size:.8rem}
}
@media(max-width:760px){input,select,textarea{font-size:16px}}.qr-card img{max-width:100%;height:auto}@media(max-width:760px){.table-wrap{overflow-x:auto}button{min-height:44px}}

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
.country-flag{position:relative;display:inline-flex;align-items:center;justify-content:center;width:24px;height:18px;font-size:1.45rem;line-height:1.15}
.country-flag-img{position:absolute;inset:0;width:24px;height:18px;object-fit:cover;border-radius:3px;box-shadow:0 0 0 1px rgb(15 23 42/.12)}
.country-flag-emoji{font-size:1rem;line-height:1}
.country-flag-inline{display:inline-block;width:24px;height:18px;object-fit:cover;border-radius:3px;vertical-align:-3px;margin-right:6px;box-shadow:0 0 0 1px rgb(15 23 42/.12)}
.country-search-label{display:block;margin-top:10px}
.country-search{width:100%;min-height:44px;box-sizing:border-box;padding:10px 12px;border:1.5px solid #cbd5e1;border-radius:12px;font-size:16px;background:#ffffff;color:#0f172a}
.country-search-none{color:var(--text-secondary);margin:10px 0 0}
@media(prefers-color-scheme:dark){.country-search{background:#111a2e;border-color:#334155;color:#f1f5f9}}
.country-name{font-size:.95rem;font-weight:750;line-height:1.25;overflow-wrap:anywhere}
.country-code{font-size:.72rem;font-weight:650;letter-spacing:.06em;color:#64748b}
.country-radio:checked + .country-tile{border-color:#2563eb;background:#eff6ff;box-shadow:0 0 0 3px rgb(37 99 235/.18)}
.country-radio:focus-visible + .country-tile{outline:3px solid rgb(79 70 229/.35);outline-offset:2px}
@media(max-width:900px){.country-grid{grid-template-columns:repeat(4,minmax(0,1fr))}}
@media(max-width:760px){.country-grid{grid-template-columns:repeat(3,minmax(0,1fr));gap:8px}.country-tile{min-height:70px;padding:8px 4px}.country-name{font-size:.88rem}}
@media(prefers-color-scheme:dark){.country-tile{background:#111a2e;border-color:#334155;color:#f1f5f9}.country-code{color:#94a3b8}.country-radio:checked + .country-tile{border-color:#60a5fa;background:#1e3a8a}}

.admin-reminder-list{margin:8px 0 0;padding-left:20px}
.admin-reminder-item{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;margin:6px 0}
.admin-reminder-item>span{flex:1;min-width:0}
.admin-reminder-dismiss{flex:none;margin:0}
.reminder-dismiss-btn{min-height:36px;padding:6px 14px;border:1px solid var(--warning);border-radius:999px;background:#ffffff;color:var(--warning-fg);font-size:.82rem;font-weight:700;cursor:pointer;white-space:nowrap}
.reminder-dismiss-btn:hover{background:var(--warning-soft)}
@media(max-width:760px){.reminder-dismiss-btn{min-height:44px;padding:8px 16px}}
@media(prefers-color-scheme:dark){.reminder-dismiss-btn{background:#1e293b;color:#fcd34d}}

/* 布局重构：单列流程、摘要归属套餐、手机优先 */
:root{--input-font-size:16px;--control-radius:12px;--card-radius:16px;--space:16px}
.topbar{flex-wrap:wrap;height:auto;max-height:none;overflow:visible}
.topbar nav,.topnav{flex-wrap:wrap}
.checkout-layout{display:grid;grid-template-columns:minmax(0,1fr);gap:20px;align-items:start}
.step-block--country{grid-area:country}.step-block--plan{grid-area:plan}.checkout-summary{grid-area:summary;min-width:0}.step-block--pay{grid-area:pay}.step-block--txn{grid-area:txn}
.checkout-layout{grid-template-areas:"country" "plan" "summary" "pay" "txn"}
.checkout-summary .order-summary{margin:0}
@media(min-width:1080px){.checkout-layout{grid-template-columns:minmax(0,1fr) 320px;grid-template-areas:"country summary" "plan summary" "pay summary" "txn summary"}.checkout-summary{position:sticky;top:16px}}
@media(max-width:1079px){.checkout-summary{position:static}}
.plan-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}
@media(max-width:900px){.plan-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:560px){.plan-grid{grid-template-columns:minmax(0,1fr)}}
.qr-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
.qr-card{min-width:0;overflow:hidden}
.qr-card img,.qr img{max-width:100%;height:auto}
.qr-img--error{display:grid;place-items:center;min-height:160px;background:var(--bg-subtle);color:var(--text-muted);font-size:.9rem;text-align:center}
@media(max-width:560px){.qr-grid{grid-template-columns:minmax(0,1fr)}}
.pay-amount{font-size:1.05rem;margin:0 0 10px}
.pay-amount strong{font-size:1.6rem;color:var(--primary)}
.country-more-fold{margin-top:14px}
.country-more-fold summary{min-height:44px;display:flex;align-items:center;cursor:pointer;font-weight:700;color:var(--text-secondary)}
.country-grid--more{margin-top:10px}
.country-none{color:var(--text-secondary)}
.country-fold{border:1.5px solid #cbd5e1;border-radius:14px;background:#ffffff;padding:0 14px 14px}
.country-fold-summary{min-height:52px;display:flex;align-items:center;gap:10px;cursor:pointer;font-weight:700;list-style:none}
.country-fold-summary::-webkit-details-marker{display:none}
.country-fold-title{flex:none}
.country-selected{margin-left:auto;display:inline-flex;align-items:center;gap:8px;font-weight:700;color:var(--text)}
.country-fold-chevron{flex:none;display:inline-grid;place-items:center;width:40px;height:40px;border-radius:50%;background:#eff6ff;color:#2563eb;font-size:28px;font-weight:900;line-height:1;box-shadow:inset 0 0 0 1px rgb(37 99 235/.18);transition:transform .2s ease,background .2s ease}
.country-fold[open] .country-fold-chevron{transform:rotate(180deg)}
.country-fold .country-search-label{margin-top:2px}
.country-fold .country-grid{margin-top:10px}
@media(prefers-color-scheme:dark){.country-fold{background:#111a2e;border-color:#334155}.country-fold-chevron{background:#1e3a8a;color:#bfdbfe}}

.step-block--txn button[type=submit],.step-block--txn .buy-submit{width:100%;min-height:52px;font-size:1rem;border-radius:var(--control-radius)}
@media(max-width:760px){input,select,textarea{font-size:var(--input-font-size)}.topbar nav,.topnav{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px;width:100%}}
.admin .table-wrap{overflow-x:auto;max-width:100%}
.admin thead th{position:static}
.admin .status-chip{border-radius:var(--radius-full)}
.admin button,.admin .detail-link{border-radius:var(--control-radius)}
@media(max-width:760px){.admin .col-secondary{display:none}.admin table{min-width:0;width:100%}.admin th,.admin td{white-space:normal;overflow-wrap:anywhere;padding:9px 8px}.admin code{word-break:break-all}}

/* v69 点击区域放大（用户反馈选择点太小）：国家折叠整行/格子/套餐/按钮/导航同步放大，手机2列不挤小格 */
html,body{max-width:100%;overflow-x:hidden}
.country-fold{padding:0 14px 16px}
.country-fold-summary{display:flex;align-items:center;flex-wrap:wrap;gap:8px 12px;width:calc(100% + 28px);margin:0 -14px;padding:12px 14px;min-height:64px;box-sizing:border-box;font-size:16px;line-height:1.4;cursor:pointer}
.country-fold-title{font-size:16px}
.country-selected{font-size:16px;min-width:0;overflow-wrap:anywhere}
.country-fold-chevron{flex:none;display:inline-grid;place-items:center;width:40px;height:40px;border-radius:50%;background:#eff6ff;color:#2563eb;font-size:28px;font-weight:900;line-height:1;box-shadow:inset 0 0 0 1px rgb(37 99 235/.18);transition:transform .2s ease,background .2s ease}
.country-search-label{display:block;margin:12px 0}
.country-search{width:100%;height:52px;min-height:52px;box-sizing:border-box;padding:12px 16px;font-size:16px}
.country-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}
.country-tile-wrap{min-width:0}
.country-tile{display:flex;min-height:88px;height:100%;box-sizing:border-box;padding:16px 10px;gap:6px;cursor:pointer}
.country-flag{flex:none;width:32px;height:24px}
.country-flag-img{width:32px;height:24px}
.country-flag-emoji{font-size:24px;line-height:1}
.country-flag-inline{width:32px;height:24px;vertical-align:-6px}
.country-name{font-size:16px;line-height:1.35;overflow-wrap:anywhere;word-break:break-word}
.country-code{font-size:13px}
@media(max-width:900px){.country-grid{grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}}
@media(max-width:640px){.country-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.country-tile{min-height:88px;padding:16px 8px}.country-name{font-size:16px}}
.plan-grid{gap:14px}
.plan-card{min-height:132px;padding:22px 20px 18px;gap:8px;cursor:pointer}
.plan-card input{width:22px;height:22px;flex:none}
.plan-name{font-size:17px}
button,.btn,.locked-btn{min-height:48px;padding:12px 22px;font-size:16px}
.detail-link,.order-detail-link,.quick-actions a{display:inline-flex;align-items:center;justify-content:center;min-height:48px;padding:10px 18px;font-size:15px}
.topnav a,.topbar nav a{display:inline-flex;align-items:center;min-height:48px;padding:10px 16px;font-size:15px}
.brand,.topbar .brand{display:inline-flex;align-items:center;min-height:48px;padding:6px 4px}
.admin-nav a{min-height:48px;padding:12px 14px;font-size:15px}
input:not([type=hidden]):not([type=radio]):not([type=checkbox]),select,textarea,.buy-label input,.buy-label select,.copy-row input{min-height:52px;padding:12px 14px;font-size:16px}
input[type=radio],input[type=checkbox]{width:20px;height:20px}
.country-radio{width:100%;height:100%}
.plan-card input[type=radio]{width:22px;height:22px}
details summary,.country-more-fold summary{min-height:48px;font-size:16px}
.country-more-fold summary{display:flex;align-items:center;padding:8px 4px}
.step-block--txn button[type=submit],.step-block--txn .buy-submit,.buy-submit,button[type=submit]{min-height:56px;padding:14px 24px;font-size:17px}
.copy-row button,.rotate-form button{min-height:52px;padding:12px 20px;font-size:16px}
.admin form button,.admin button,button.reminder-dismiss-btn,.reminder-dismiss-btn{min-height:48px;padding:10px 18px;font-size:15px}
.admin .detail-link{min-height:48px}
@media(max-width:760px){
.topbar nav,.topnav{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;width:100%}
.topnav a,.topbar nav a{display:flex;align-items:center;justify-content:center;min-height:48px;padding:10px 4px;font-size:15px;text-align:center;white-space:normal;overflow-wrap:anywhere}
.admin-nav{display:flex;flex-direction:row;flex-wrap:wrap}
.admin-nav a{width:auto;min-height:48px;padding:12px 16px}
main{width:calc(100% - 20px);max-width:100%}
section{padding:18px 14px}
.plan-card{min-height:120px;padding:20px 18px 16px}
.country-fold-summary{min-height:64px;font-size:16px}
}

/* v70 整块选择面：去掉radio小圆点，整个方块可点，选中整块高亮+右上角对勾 */
.country-tile{position:relative}
.country-radio{position:absolute;inset:0;width:100%;height:100%;margin:0;opacity:0;appearance:none;-webkit-appearance:none;cursor:pointer;z-index:1}
.country-radio:checked + .country-tile{border:2px solid #2563eb;background:#eff6ff;box-shadow:0 0 0 3px rgb(37 99 235/.18)}
.country-radio:checked + .country-tile::after{content:"✓";position:absolute;top:6px;right:6px;width:24px;height:24px;border-radius:50%;background:#2563eb;color:#fff;display:grid;place-items:center;font-size:15px;font-weight:800;line-height:1;pointer-events:none}
.country-radio:focus-visible + .country-tile{outline:3px solid rgb(79 70 229/.45);outline-offset:2px}
.plan-card{position:relative;cursor:pointer}
.plan-card input[type=radio]{position:absolute;inset:0;width:100%;height:100%;margin:0;opacity:0;appearance:none;-webkit-appearance:none;cursor:pointer;z-index:1}
.plan-card:has(input[type=radio]:checked){border:2px solid #2563eb;background:#eff6ff;box-shadow:0 0 0 3px rgb(37 99 235/.18)}
.plan-card:has(input[type=radio]:checked)::after{content:"✓";position:absolute;top:10px;right:10px;width:26px;height:26px;border-radius:50%;background:#2563eb;color:#fff;display:grid;place-items:center;font-size:16px;font-weight:800;line-height:1;pointer-events:none;z-index:2}
.plan-card:has(input[type=radio]:focus-visible){outline:3px solid rgb(79 70 229/.45);outline-offset:2px}
.plan-card .plan-name{padding-right:34px}
@media(prefers-color-scheme:dark){.country-radio:checked + .country-tile{border-color:#60a5fa;background:#1e3a8a}.plan-card:has(input[type=radio]:checked){border-color:#60a5fa;background:#1e3a8a}}

/* v71 方块美化：圆角16、柔和阴影、hover上浮、选中渐变+对勾徽章，折叠/搜索/按钮统一设计语言 */
.country-tile,.plan-card{border-radius:16px;border:1px solid #e2e8f0;background:linear-gradient(180deg,#ffffff,#f8fafc);box-shadow:0 1px 2px rgb(15 23 42/.04),0 10px 22px -14px rgb(15 23 42/.22);transition:transform .18s ease,box-shadow .18s ease,border-color .18s ease,background .18s ease}
.country-tile:hover,.plan-card:hover{transform:translateY(-2px);border-color:#93c5fd;background:linear-gradient(180deg,#ffffff,#eff6ff);box-shadow:0 2px 4px rgb(15 23 42/.05),0 18px 30px -16px rgb(37 99 235/.4)}
.country-tile:active,.plan-card:active{transform:translateY(0) scale(.99)}
.country-radio:checked + .country-tile,.plan-card:has(input[type=radio]:checked){border:1px solid #2563eb;background:linear-gradient(160deg,#eff6ff,#dbeafe);box-shadow:0 0 0 2px rgb(37 99 235/.55),0 18px 30px -16px rgb(37 99 235/.5)}
.country-radio:checked + .country-tile::after,.plan-card:has(input[type=radio]:checked)::after{background:linear-gradient(135deg,#2563eb,#4f46e5);box-shadow:0 0 0 2px #ffffff,0 8px 14px -4px rgb(37 99 235/.55)}
.country-flag-img,.country-flag-inline{border-radius:6px;box-shadow:0 1px 3px rgb(15 23 42/.25),0 0 0 1px rgb(15 23 42/.08)}
.country-name{font-weight:800;letter-spacing:.01em}
.country-code{font-size:12px;font-weight:700;letter-spacing:.14em;color:#94a3b8}
.plan-card--hot{border-color:#c4b5fd;background:linear-gradient(160deg,#ffffff,#f5f3ff)}
.plan-badge{padding:4px 12px;border-radius:999px;background:linear-gradient(135deg,#f59e0b,#ef4444);box-shadow:0 8px 16px -6px rgb(239 68 68/.55);letter-spacing:.08em}
.plan-price{font-size:1.65rem;font-weight:900;letter-spacing:-.02em;font-variant-numeric:tabular-nums}
.plan-name{font-weight:800}
.country-fold{border:1px solid #e2e8f0;border-radius:16px;background:linear-gradient(180deg,#ffffff,#f8fafc);box-shadow:0 1px 2px rgb(15 23 42/.04),0 10px 22px -14px rgb(15 23 42/.2)}
.country-search{border:1px solid #e2e8f0;border-radius:14px;background:#ffffff;box-shadow:inset 0 1px 3px rgb(15 23 42/.06);transition:border-color .18s ease,box-shadow .18s ease}
.country-search:focus{outline:none;border-color:#2563eb;box-shadow:0 0 0 3px rgb(37 99 235/.18)}
.buy-submit,button[type=submit]{border-radius:14px;box-shadow:0 12px 24px -10px rgb(37 99 235/.6);transition:transform .18s ease,box-shadow .18s ease,filter .18s ease}
.buy-submit:hover,button[type=submit]:hover{transform:translateY(-1px);filter:brightness(1.06);box-shadow:0 16px 28px -10px rgb(37 99 235/.65)}
@media(prefers-color-scheme:dark){.country-tile,.plan-card{border-color:#1e293b;background:linear-gradient(180deg,#16213a,#111a2e);box-shadow:0 1px 2px rgb(0 0 0/.3),0 12px 24px -14px rgb(0 0 0/.6)}.country-tile:hover,.plan-card:hover{border-color:#3b82f6;background:linear-gradient(180deg,#1a2745,#14213d)}.country-radio:checked + .country-tile,.plan-card:has(input[type=radio]:checked){border-color:#60a5fa;background:linear-gradient(160deg,#1e3a8a,#172554);box-shadow:0 0 0 2px rgb(96 165 250/.6),0 18px 30px -16px rgb(37 99 235/.55)}.country-radio:checked + .country-tile::after,.plan-card:has(input[type=radio]:checked)::after{box-shadow:0 0 0 2px #111a2e,0 8px 14px -4px rgb(37 99 235/.7)}.country-code{color:#7d8da6}.plan-card--hot{border-color:#5b21b6;background:linear-gradient(160deg,#1e1b4b,#111a2e)}.country-fold{border-color:#1e293b;background:linear-gradient(180deg,#16213a,#111a2e)}.country-search{border-color:#334155;background:#0b1220;color:#f1f5f9;box-shadow:inset 0 1px 3px rgb(0 0 0/.4)}}
@media(prefers-reduced-motion:reduce){.country-tile,.plan-card,.country-search,.buy-submit,button[type=submit]{transition:none}.country-tile:hover,.plan-card:hover,.buy-submit:hover,button[type=submit]:hover{transform:none}}
/* v73 套餐美化：圆角18、渐变底、价格突出、每天多少钱、推荐款强化 */
.plan-grid{gap:16px;padding-top:12px;align-items:stretch}
.plan-card{display:flex;flex-direction:column;gap:4px;min-height:196px;height:100%;box-sizing:border-box;padding:24px 20px 20px;border-radius:18px;border:1px solid #e2e8f0;background:linear-gradient(165deg,#ffffff,#f8fafc);box-shadow:0 1px 2px rgb(15 23 42/.04),0 14px 28px -18px rgb(15 23 42/.28);transition:transform .18s ease,box-shadow .18s ease,border-color .18s ease,background .18s ease}
.plan-card:hover{transform:translateY(-4px);border-color:#93c5fd;background:linear-gradient(165deg,#ffffff,#eff6ff);box-shadow:0 4px 8px rgb(15 23 42/.05),0 24px 38px -18px rgb(37 99 235/.45)}
.plan-card:active{transform:translateY(-1px) scale(.99)}
.plan-name{font-size:17px;font-weight:800;letter-spacing:.02em;color:#0f172a;padding-right:36px}
.plan-traffic{font-size:2.15rem;font-weight:900;line-height:1.08;letter-spacing:-.03em;color:#0f172a;font-variant-numeric:tabular-nums}
.plan-traffic small{font-size:.95rem;font-weight:750;color:#2563eb;letter-spacing:.02em}
.plan-meta{font-size:14px;font-weight:600;color:#64748b}
.plan-perday{align-self:flex-start;margin-top:8px;padding:4px 10px;border-radius:999px;background:#eff6ff;color:#1d4ed8;font-size:12.5px;font-weight:750;font-variant-numeric:tabular-nums}
.plan-price{margin-top:auto;padding-top:14px;border-top:1px dashed #cbd5e1;font-size:2rem;font-weight:900;line-height:1;letter-spacing:-.02em;color:#2563eb;font-variant-numeric:tabular-nums}
.plan-price .plan-currency{font-size:1.05rem;font-weight:850;margin-right:2px}
.plan-price .plan-days{font-size:.85rem;font-weight:650;color:#64748b}
.plan-card--hot{border:1.5px solid #a78bfa;background:linear-gradient(165deg,#ffffff,#f5f3ff);box-shadow:0 2px 4px rgb(124 58 237/.08),0 22px 38px -18px rgb(124 58 237/.5)}
.plan-card--hot:hover{border-color:#8b5cf6;background:linear-gradient(165deg,#ffffff,#ede9fe)}
.plan-card--hot .plan-price{color:#6d28d9}
.plan-card--hot .plan-perday{background:#ede9fe;color:#6d28d9}
.plan-badge{position:absolute;top:-12px;left:18px;right:auto;z-index:3;padding:5px 14px;border-radius:999px;background:linear-gradient(135deg,#f59e0b,#ef4444);color:#fff;font-size:12.5px;font-weight:850;letter-spacing:.06em;box-shadow:0 10px 18px -6px rgb(239 68 68/.6);pointer-events:none}
.plan-card:has(input[type=radio]:checked){border:1.5px solid #4f46e5;background:linear-gradient(160deg,#eff6ff,#dbeafe);box-shadow:0 0 0 2px rgb(79 70 229/.5),0 24px 40px -18px rgb(37 99 235/.55)}
.plan-card--hot:has(input[type=radio]:checked){border-color:#7c3aed;background:linear-gradient(160deg,#eef2ff,#ede9fe);box-shadow:0 0 0 2px rgb(124 58 237/.55),0 24px 40px -18px rgb(124 58 237/.6)}
.plan-card:has(input[type=radio]:checked)::after{background:linear-gradient(135deg,#2563eb,#7c3aed);box-shadow:0 0 0 2px #ffffff,0 10px 16px -4px rgb(79 70 229/.6)}
@media(max-width:900px){.plan-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}}
@media(max-width:640px){.plan-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.plan-card{min-height:178px;padding:20px 14px 16px;border-radius:16px}.plan-name{font-size:16px;padding-right:30px}.plan-traffic{font-size:1.7rem}.plan-price{font-size:1.65rem;padding-top:12px}.plan-perday{font-size:12px;padding:4px 8px}.plan-badge{left:12px;padding:4px 11px;font-size:12px}}
@media(max-width:380px){.plan-grid{grid-template-columns:minmax(0,1fr)}}
@media(prefers-color-scheme:dark){.plan-card{border-color:#1e293b;background:linear-gradient(165deg,#16213a,#111a2e);box-shadow:0 1px 2px rgb(0 0 0/.3),0 16px 30px -18px rgb(0 0 0/.65)}.plan-card:hover{border-color:#3b82f6;background:linear-gradient(165deg,#1a2745,#14213d)}.plan-name,.plan-traffic{color:#f1f5f9}.plan-traffic small{color:#93c5fd}.plan-meta{color:#94a3b8}.plan-perday{background:#1e3a8a;color:#bfdbfe}.plan-price{border-top-color:#334155;color:#93c5fd}.plan-price .plan-days{color:#94a3b8}.plan-card--hot{border-color:#7c3aed;background:linear-gradient(165deg,#1e1b4b,#141233)}.plan-card--hot:hover{border-color:#a78bfa;background:linear-gradient(165deg,#251e5c,#17143d)}.plan-card--hot .plan-price{color:#c4b5fd}.plan-card--hot .plan-perday{background:#3b2a6d;color:#ddd6fe}.plan-card:has(input[type=radio]:checked){border-color:#818cf8;background:linear-gradient(160deg,#1e3a8a,#1e1b4b);box-shadow:0 0 0 2px rgb(129 140 248/.6),0 24px 40px -18px rgb(79 70 229/.6)}.plan-card:has(input[type=radio]:checked)::after{box-shadow:0 0 0 2px #111a2e,0 10px 16px -4px rgb(79 70 229/.7)}}
@media(prefers-reduced-motion:reduce){.plan-card{transition:none}.plan-card:hover,.plan-card:active{transform:none}}

/* v74 整页美化：柔和渐变背景、品牌区、步骤卡、摘要/扫码/页脚、后台统一设计语言 */
body{background:linear-gradient(180deg,#eef2ff 0,#f8fafc 340px,#f8fafc 100%)}
body::before{background:radial-gradient(720px 340px at 12% -80px,rgb(59 130 246/.20),transparent 62%),radial-gradient(680px 320px at 92% -60px,rgb(168 85 247/.18),transparent 62%),radial-gradient(520px 260px at 55% 180px,rgb(56 189 248/.10),transparent 65%)}
.topbar{position:sticky;top:10px;z-index:60;margin-top:10px;padding:10px 14px;border:1px solid rgb(255 255 255/.65);border-radius:18px;background:rgb(255 255 255/.72);backdrop-filter:blur(16px) saturate(1.5);-webkit-backdrop-filter:blur(16px) saturate(1.5);box-shadow:0 12px 32px -18px rgb(15 23 42/.35)}
.brand{gap:10px;font-size:1.08rem;font-weight:850}
.brand-mark{width:36px;height:36px;border-radius:12px;font-size:15px;background:linear-gradient(135deg,#2563eb,#7c3aed);box-shadow:0 10px 20px -8px rgb(79 70 229/.65)}
.topnav a{border-radius:999px;font-weight:700}
.topnav a:hover{background:#eef2ff;color:#3730a3;text-decoration:none}
.topnav-label{padding:8px 14px;border-radius:999px;background:linear-gradient(135deg,#eef2ff,#ede9fe);color:#4338ca;font-weight:800}
main{padding-top:22px}
main>h1{font-size:clamp(1.65rem,4vw,2.15rem);font-weight:900;letter-spacing:-.03em}
.buy-hero{position:relative;overflow:hidden;padding:34px;border-radius:24px;background:radial-gradient(520px 240px at 94% -40px,rgb(255 255 255/.34),transparent 60%),radial-gradient(420px 220px at -6% 130%,rgb(56 189 248/.42),transparent 62%),linear-gradient(128deg,#1d4ed8,#6d28d9 58%,#9333ea);box-shadow:0 28px 54px -24px rgb(79 70 229/.65)}
.buy-hero::before{content:"全球优选节点";display:block;margin:0 0 8px;font-size:.82rem;font-weight:900;letter-spacing:.22em;color:rgb(255 255 255/.82)}
.buy-hero p{font-size:1.06rem;font-weight:650;line-height:1.65}
section,.admin-section{border-radius:20px;border-color:rgb(226 232 240/.9);box-shadow:0 1px 2px rgb(15 23 42/.04),0 20px 38px -26px rgb(15 23 42/.28)}
.step-block{padding:22px;border:1px solid #e2e8f0;border-radius:20px;background:linear-gradient(180deg,#ffffff,#fbfdff);box-shadow:0 1px 2px rgb(15 23 42/.04),0 18px 34px -26px rgb(15 23 42/.30)}
.step-title{gap:12px;font-size:1.08rem;font-weight:850}
.step-no{width:34px;height:34px;font-size:.95rem;background:linear-gradient(135deg,#2563eb,#7c3aed);box-shadow:0 10px 18px -8px rgb(79 70 229/.7),inset 0 1px 0 rgb(255 255 255/.35)}
.step-hint{margin-left:46px}
.order-summary{padding:20px;border:1.5px solid #c7d2fe;border-radius:20px;background:linear-gradient(165deg,#ffffff,#eef2ff);box-shadow:0 20px 38px -24px rgb(79 70 229/.45)}
.order-summary h3{font-size:1.02rem;font-weight:850}
.sum-row{padding:9px 0}
.sum-note{padding:10px 12px;border-radius:12px;background:rgb(255 255 255/.72);border:1px dashed #c7d2fe}
.pay-amount{display:flex;align-items:baseline;gap:10px;flex-wrap:wrap;padding:14px 16px;border-radius:16px;background:linear-gradient(135deg,#eff6ff,#ede9fe);border:1px solid #c7d2fe;font-weight:750}
.pay-amount strong{font-size:2rem;font-weight:900;letter-spacing:-.03em;color:#4f46e5;font-variant-numeric:tabular-nums}
.qr-card{padding:18px;border-radius:18px;background:#ffffff;box-shadow:0 16px 32px -24px rgb(15 23 42/.35)}
.qr-card:first-child{border:1.5px solid #93c5fd;background:linear-gradient(180deg,#eff6ff,#ffffff)}
.qr-card:first-child h2{color:#1677ff}
.qr-card:last-child{border:1.5px solid #86efac;background:linear-gradient(180deg,#f0fdf4,#ffffff)}
.qr-card:last-child h2{color:#07c160}
.qr-card h2{font-size:1.05rem;font-weight:850}
.qr-card img{padding:10px;border-radius:16px;background:#fff;box-shadow:0 14px 28px -18px rgb(15 23 42/.4),inset 0 0 0 1px #e2e8f0}
.step-block--txn input[name=buyer_txn]{border-radius:14px;border:1.5px solid #cbd5e1;background:#fff;box-shadow:inset 0 2px 5px rgb(15 23 42/.06);font-variant-numeric:tabular-nums}
.step-block--txn input[name=buyer_txn]:focus{border-color:#6366f1;box-shadow:0 0 0 4px rgb(99 102 241/.16)}
.buy-submit,button[type=submit]{border-radius:16px;background:linear-gradient(135deg,#2563eb,#7c3aed);font-weight:850;letter-spacing:.02em}
.trust-grid--after{gap:14px}
.trust-item{border-radius:16px;background:linear-gradient(180deg,#ffffff,#f8fafc);box-shadow:0 14px 28px -22px rgb(15 23 42/.3)}
.trust-icon{border-radius:13px;background:linear-gradient(135deg,#2563eb,#7c3aed)}
.admin-head{padding:20px 22px;border-radius:20px;background:linear-gradient(135deg,#ffffff,#eef2ff);border-color:#c7d2fe}
.admin-head .admin-brand{font-size:1.28rem;font-weight:900}
.admin-nav{padding:12px;border-radius:20px;background:rgb(255 255 255/.86);backdrop-filter:blur(14px);box-shadow:0 18px 36px -26px rgb(15 23 42/.35)}
.admin-nav a{border-radius:13px;font-weight:650}
.admin-nav a[aria-current=page]{background:linear-gradient(135deg,#2563eb,#7c3aed);box-shadow:0 12px 22px -12px rgb(79 70 229/.7)}
.metric{border-radius:18px;background:linear-gradient(165deg,#ffffff,#f8fafc);box-shadow:0 16px 32px -24px rgb(15 23 42/.32)}
.metric::before{width:5px;background:linear-gradient(180deg,#2563eb,#9333ea)}
.metric-icon{border-radius:13px;background:linear-gradient(135deg,#dbeafe,#ede9fe)}
.metric strong{font-size:1.72rem;font-weight:900}
.admin .table-wrap{border-radius:16px;border-color:#e2e8f0;box-shadow:0 14px 30px -24px rgb(15 23 42/.3)}
.admin th{background:linear-gradient(180deg,#f8fafc,#eef2ff);color:#475569}
.admin tbody tr{transition:background .15s}
.admin tbody tr:hover{background:#f5f7ff}
.status-chip{padding:5px 12px;border:1px solid rgb(15 23 42/.06);box-shadow:inset 0 1px 0 rgb(255 255 255/.6);font-weight:800}
.admin button,.admin .btn{border-radius:13px}
.admin-warning{border-radius:16px;box-shadow:0 14px 30px -22px rgb(245 158 11/.55)}
@media(max-width:760px){.topbar{top:6px;margin-top:6px;padding:10px;border-radius:16px}.buy-hero{padding:24px 20px;border-radius:20px}.step-block{padding:18px 14px;border-radius:18px}.step-hint{margin-left:0}.pay-amount strong{font-size:1.7rem}main{padding-top:16px}}
@media(prefers-color-scheme:dark){body{background:linear-gradient(180deg,#111a33 0,#0b1220 340px)}body::before{background:radial-gradient(720px 340px at 12% -80px,rgb(37 99 235/.24),transparent 62%),radial-gradient(680px 320px at 92% -60px,rgb(147 51 234/.20),transparent 62%)}.topbar{border-color:rgb(148 163 184/.22);background:rgb(17 26 46/.74);box-shadow:0 16px 36px -20px rgb(0 0 0/.7)}.topnav a:hover{background:#1e293b;color:#e0e7ff}.topnav-label{background:linear-gradient(135deg,#1e3a8a,#3b0764);color:#c7d2fe}section,.admin-section{border-color:#1e293b;box-shadow:0 20px 40px -26px rgb(0 0 0/.7)}.step-block{border-color:#1e293b;background:linear-gradient(180deg,#141f38,#101a2e)}.order-summary{border-color:#4338ca;background:linear-gradient(165deg,#16213a,#1e1b4b)}.sum-note{background:rgb(15 23 42/.45);border-color:#4338ca}.pay-amount{background:linear-gradient(135deg,#172554,#2e1065);border-color:#4338ca}.pay-amount strong{color:#a5b4fc}.qr-card{background:#111a2e}.qr-card:first-child{border-color:#2563eb;background:linear-gradient(180deg,#172554,#111a2e)}.qr-card:last-child{border-color:#15803d;background:linear-gradient(180deg,#052e16,#111a2e)}.step-block--txn input[name=buyer_txn]{background:#0b1220;border-color:#334155;color:#f1f5f9}.trust-item{background:linear-gradient(180deg,#16213a,#111a2e)}.admin-head{background:linear-gradient(135deg,#16213a,#1e1b4b);border-color:#4338ca}.admin-nav{background:rgb(17 26 46/.88)}.metric{background:linear-gradient(165deg,#16213a,#111a2e)}.metric-icon{background:linear-gradient(135deg,#1e3a8a,#3b0764)}.admin th{background:linear-gradient(180deg,#16213a,#1e1b4b);color:#cbd5e1}.admin tbody tr:hover{background:#16213a}}
@media(prefers-reduced-motion:reduce){.topbar,.buy-hero,.step-block,.qr-card,.trust-item{transition:none}}

/* v76 后台按钮再调小：只作用后台，购买页大按钮/格子不变 */
body.admin button,body.admin .btn,body.admin form button,body.admin button[type=submit],body.admin .reminder-dismiss-btn,body.admin button.reminder-dismiss-btn{min-height:30px;padding:4px 10px;font-size:13px;border-radius:8px;line-height:1.3}
body.admin .detail-link,body.admin .order-detail-link,body.admin td.actions a,body.admin .actions a,body.admin .actions button{display:inline-flex;align-items:center;justify-content:center;min-height:30px;padding:4px 10px;font-size:13px;border-radius:8px;line-height:1.3}
body.admin .admin-nav a{min-height:30px;padding:4px 10px;font-size:13px;border-radius:8px}
body.admin td.actions,body.admin .actions{white-space:nowrap}
body.admin td.actions form,body.admin .actions form{display:inline-flex;margin:0 4px 0 0;vertical-align:middle}
@media(max-width:760px){body.admin button,body.admin .btn,body.admin form button,body.admin button[type=submit],body.admin .reminder-dismiss-btn,body.admin .detail-link,body.admin .admin-nav a{min-height:30px;padding:4px 10px;font-size:13px}}

/* v77 详情/客户订单方块卡片 + 按钮再小两号（后台24px、客户订单32px，购买页大按钮格子不变） */
body.admin button,body.admin .btn,body.admin form button,body.admin button[type=submit],body.admin .reminder-dismiss-btn,body.admin button.reminder-dismiss-btn,body.admin .detail-link,body.admin .order-detail-link,body.admin td.actions a,body.admin .actions a,body.admin .actions button,body.admin .admin-nav a,body.admin .back-link{display:inline-flex;align-items:center;justify-content:center;min-height:24px;padding:2px 8px;font-size:12px;border-radius:7px;line-height:1.25}
body.admin .detail-actions,body.admin .decision-actions{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin:12px 0 0}
body.admin .detail-actions form,body.admin .decision-actions form{display:inline-flex;margin:0}
body.admin .kv-grid,body.admin .summary-strip,body.admin .decision-grid,body.customer-orders .kv-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin:0}
body.admin .kv-grid>div,body.admin .summary-strip>div,body.admin .decision-grid>div,body.customer-orders .kv-grid>div{min-width:0;padding:12px 14px;border:1px solid #e2e8f0;border-radius:14px;background:linear-gradient(165deg,#ffffff,#f8fafc);box-shadow:0 10px 22px -18px rgb(15 23 42/.35)}
body.admin .kv-grid dt,body.admin .summary-strip dt,body.admin .decision-grid dt,body.customer-orders .kv-grid dt{font-size:11px;color:#64748b;font-weight:700;letter-spacing:.04em;margin:0 0 4px}
body.admin .kv-grid dd,body.admin .summary-strip dd,body.admin .decision-grid dd,body.customer-orders .kv-grid dd{margin:0;font-size:14px;font-weight:700;line-height:1.45;overflow-wrap:anywhere;word-break:break-word}
body.admin .kv-grid dd.big{font-size:1.15rem}
body.admin .kv-grid dd.sub,body.admin .summary-strip dd.sub{font-size:12px;color:#64748b;font-weight:500}
body.admin .detail-form{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;max-width:none}
body.admin .detail-form label{display:block;padding:12px 14px;border:1px solid #e2e8f0;border-radius:14px;background:linear-gradient(165deg,#ffffff,#f8fafc);box-shadow:0 10px 22px -18px rgb(15 23 42/.35);font-size:12px;font-weight:700;color:#475569}
body.admin .detail-form input{width:100%;box-sizing:border-box;margin-top:6px}
body.admin .detail-form p{grid-column:1/-1;margin:0}
.square-grid,.order-square-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
.square-card,.order-square-card{min-width:0;padding:16px;border:1px solid #e2e8f0;border-radius:16px;background:linear-gradient(165deg,#ffffff,#f8fafc);box-shadow:0 14px 28px -22px rgb(15 23 42/.35)}
.square-card-head,.order-square-head{display:flex;flex-wrap:wrap;align-items:center;gap:6px 10px;margin:0 0 12px}
.square-card-head h3,.order-square-head h3{margin:0;font-size:15px;font-weight:800;overflow-wrap:anywhere}
.square-amount{margin-left:auto;font-size:1.05rem;font-weight:900;color:#4f46e5}
.square-meta{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin:0}
.square-meta>div{min-width:0;padding:9px 11px;border:1px solid #e8edf5;border-radius:11px;background:#fff}
.square-meta dt{font-size:11px;color:#64748b;font-weight:700;margin:0 0 3px}
.square-meta dd{margin:0;font-size:13px;font-weight:650;line-height:1.4;overflow-wrap:anywhere;word-break:break-word}
.square-foot{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin-top:12px}
body.customer-orders .order-entry,body.customer-orders .order-detail-card{border-radius:18px}
body.customer-orders button,body.customer-orders .btn,body.customer-orders .order-action,body.customer-orders .order-detail-link{display:inline-flex;align-items:center;justify-content:center;min-height:32px;padding:4px 12px;font-size:13px;border-radius:9px;line-height:1.3}
@media(max-width:900px){body.admin .kv-grid,body.admin .summary-strip,body.admin .decision-grid,body.customer-orders .kv-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:760px){body.admin button,body.admin .btn,body.admin form button,body.admin button[type=submit],body.admin .reminder-dismiss-btn,body.admin .detail-link,body.admin .admin-nav a{min-height:24px;padding:2px 8px;font-size:12px}.square-grid,.order-square-grid{grid-template-columns:minmax(0,1fr)}body.customer-orders button,body.customer-orders .btn,body.customer-orders .order-action,body.customer-orders .order-detail-link{min-height:32px;padding:4px 12px;font-size:13px}}
@media(max-width:420px){body.admin .kv-grid,body.admin .summary-strip,body.admin .decision-grid,body.customer-orders .kv-grid,body.admin .detail-form,.square-meta{grid-template-columns:minmax(0,1fr)}}
@media(prefers-color-scheme:dark){body.admin .kv-grid>div,body.admin .summary-strip>div,body.admin .decision-grid>div,body.customer-orders .kv-grid>div,body.admin .detail-form label,.square-card,.order-square-card{background:linear-gradient(165deg,#16213a,#111a2e);border-color:#1e293b}.square-meta>div{background:#0f172a;border-color:#1e293b}.square-amount{color:#a5b4fc}}

/* v78 全站国家国旗 + 按钮再小0.5号（后台21px、客户订单28px，购买页大按钮格子不变） */
.country-with-flag{display:inline-flex;align-items:center;gap:6px;vertical-align:middle}
.country-flag-inline{display:inline-block;width:24px;height:18px;object-fit:cover;border-radius:4px;vertical-align:-3px;flex:none;box-shadow:0 1px 3px rgb(15 23 42/.25),0 0 0 1px rgb(15 23 42/.08)}
body.admin button,body.admin .btn,body.admin form button,body.admin button[type=submit],body.admin .reminder-dismiss-btn,body.admin button.reminder-dismiss-btn,body.admin .detail-link,body.admin .order-detail-link,body.admin td.actions a,body.admin .actions a,body.admin .actions button,body.admin .admin-nav a,body.admin .back-link{min-height:21px;padding:1px 7px;font-size:11.5px;border-radius:6px;line-height:1.25}
body.customer-orders button,body.customer-orders .btn,body.customer-orders .order-action,body.customer-orders .order-detail-link{min-height:28px;padding:3px 11px;font-size:12.5px;border-radius:8px;line-height:1.3}
@media(max-width:760px){body.admin button,body.admin .btn,body.admin form button,body.admin button[type=submit],body.admin .reminder-dismiss-btn,body.admin .detail-link,body.admin .admin-nav a{min-height:21px;padding:1px 7px;font-size:11.5px}body.customer-orders button,body.customer-orders .btn,body.customer-orders .order-action,body.customer-orders .order-detail-link{min-height:28px;padding:3px 11px;font-size:12.5px}}


/* v79 统一点击规格：凡可点皆方块，四档令牌全站一致（主52/普通40/小32/选择方块圆角16），不再有21/24/28零散尺寸 */
:root{--tap-lg-h:52px;--tap-lg-fs:16px;--tap-lg-r:14px;--tap-md-h:40px;--tap-md-fs:14px;--tap-md-r:12px;--tap-sm-h:32px;--tap-sm-fs:13px;--tap-sm-r:10px;--tap-tile-r:16px}
/* 普通按钮档（默认）：客户页操作/导航/链接型操作，全部方块面 */
button,.btn,.locked-btn,.order-action,.order-detail-link,.detail-link,.back-link,.next-link,.quick-actions a,.copy-row button,body.customer-orders button,body.customer-orders .btn,body.customer-orders .order-action,body.customer-orders .order-detail-link,#orders .order-action,#orders .order-detail-link,#orders .locked-btn,.topnav a,.topbar nav a,.brand,details summary,.filter-btn,.filter a,.pagination a,.pagination button,.pager a,.pager button{display:inline-flex;align-items:center;justify-content:center;gap:6px;box-sizing:border-box;min-height:var(--tap-md-h);padding:0 16px;border-radius:var(--tap-md-r);font-size:var(--tap-md-fs);line-height:1.25;text-decoration:none;cursor:pointer}
.brand{justify-content:flex-start}
.topnav a,.topbar nav a{text-align:center;overflow-wrap:anywhere}
details summary{justify-content:flex-start;background:#f8fafc;border:1px solid #e2e8f0;color:#0f172a;font-weight:700;list-style:none}
details summary::-webkit-details-marker{display:none}
/* 裸文字链接改普通方块（客户侧） */
body:not(.admin) a:not(.btn):not(.locked-btn):not(.order-action):not(.order-detail-link):not(.detail-link):not(.back-link):not(.next-cta):not(.next-link):not(.brand):not(.topnav a){display:inline-flex;align-items:center;justify-content:center;gap:6px;box-sizing:border-box;min-height:var(--tap-md-h);padding:0 16px;border:1px solid #dbe3ed;border-radius:var(--tap-md-r);background:#ffffff;color:#1d4ed8;font-size:var(--tap-md-fs);font-weight:650;line-height:1.25;text-decoration:none;cursor:pointer}
.topnav a,.topbar nav a{border:1px solid #dbe3ed;background:#ffffff;color:#33465d;font-weight:650}
.topnav a:hover,.topbar nav a:hover,body:not(.admin) a:not(.btn):not(.locked-btn):not(.order-action):not(.order-detail-link):not(.detail-link):not(.back-link):not(.next-cta):not(.next-link):not(.brand):hover{background:#eff6ff;border-color:#bfdbfe;text-decoration:none}
/* 主按钮档：购买提交/主要操作 */
.buy-submit,.step-block--txn button[type=submit],.checkout-side button[type=submit],body:not(.admin) button[type=submit],.btn.primary,button.primary,.next-cta,.rotate-form button{min-height:var(--tap-lg-h);padding:0 24px;border-radius:var(--tap-lg-r);font-size:var(--tap-lg-fs);font-weight:800}
.buy-submit{width:100%}
.country-fold-summary{min-height:var(--tap-lg-h);padding:0 16px;border-radius:var(--tap-lg-r);font-size:var(--tap-lg-fs);justify-content:space-between;background:transparent;border:0}
/* 选择方块档：国家格子/套餐卡统一圆角16、整块点选（尺寸保持大好点） */
.country-tile,.plan-card{border-radius:var(--tap-tile-r);cursor:pointer}
@media(max-width:640px){.plan-card{border-radius:var(--tap-tile-r)}}
/* 输入框与相邻按钮同档：购买表单52、客户面板40 */
.step-block input:not([type=hidden]):not([type=radio]):not([type=checkbox]),.step-block select,.country-search{min-height:var(--tap-lg-h);border-radius:var(--tap-lg-r);font-size:var(--tap-lg-fs)}
.copy-row input{min-height:var(--tap-md-h);border-radius:var(--tap-md-r);font-size:var(--tap-md-fs)}
/* 小按钮档：后台全部操作/已解决/表格操作/侧栏导航/返回/详情，统一32 */
body.admin button,body.admin .btn,body.admin form button,body.admin button[type=submit],body.admin .reminder-dismiss-btn,body.admin .detail-link,body.admin .order-detail-link,body.admin .back-link,body.admin .admin-nav a,body.admin td.actions a,body.admin .actions a,body.admin .actions button,body.admin a,body.admin summary,body.admin .filter-btn,body.admin .pagination a,body.admin .pagination button{display:inline-flex;align-items:center;justify-content:center;gap:6px;box-sizing:border-box;min-height:var(--tap-sm-h);padding:0 12px;border-radius:var(--tap-sm-r);font-size:var(--tap-sm-fs);line-height:1.25;text-decoration:none;cursor:pointer}
body.admin a:not(.btn):not([aria-current=page]){border:1px solid #dbe3ed;background:#ffffff;color:#1d4ed8;font-weight:650}
body.admin .admin-nav a{justify-content:flex-start}
body.admin a:not(.btn):not([aria-current=page]):hover{background:#eff6ff;border-color:#bfdbfe;text-decoration:none}
body.admin input:not([type=hidden]):not([type=radio]):not([type=checkbox]),body.admin select,body.admin textarea{min-height:var(--tap-sm-h);padding:0 12px;border-radius:var(--tap-sm-r);font-size:var(--tap-sm-fs)}
body.admin textarea{padding:8px 12px}
@media(max-width:760px){body.admin button,body.admin .btn,body.admin form button,body.admin button[type=submit],body.admin .reminder-dismiss-btn,body.admin .detail-link,body.admin .order-detail-link,body.admin .back-link,body.admin .admin-nav a,body.admin a,body.admin summary,body.admin input:not([type=hidden]):not([type=radio]):not([type=checkbox]),body.admin select{min-height:36px}}
/* 状态chip不可点，保持小胶囊 */
.status-chip,.plan-perday,.plan-badge,.cap{cursor:default}
button:focus-visible,.btn:focus-visible,a:focus-visible,summary:focus-visible{outline:3px solid rgb(79 70 229/.4);outline-offset:2px}
@media(prefers-color-scheme:dark){details summary{background:#16213a;border-color:#1e293b;color:#f1f5f9}.topnav a,.topbar nav a,body:not(.admin) a:not(.btn):not(.locked-btn):not(.order-action):not(.order-detail-link):not(.detail-link):not(.back-link):not(.next-cta):not(.next-link):not(.brand),body.admin a:not(.btn):not([aria-current=page]){background:#16213a;border-color:#334155;color:#93c5fd}.topnav a,.topbar nav a{color:#cbd5e1}.country-fold-summary{background:transparent;border:0}}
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
// 管理员提醒「已解决」按钮。已解决记录存 D1，key 区分类型+国家；
// 状态指纹变化、国家恢复正常（旧记录被清理）或已解决超过7天仍异常时，提醒重新出现。
var REMINDER_DISMISS_TTL_MS = 7 * 864e5;
function reminderFingerprint(c) {
  return "unchecked:" + c.healthState + ":" + c.nodeCount + ":" + (c.proxyCount || 0);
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
  // 已取消售罄提醒：只保留健康未检查/已过期提醒（带已解决按钮）。
  let health = null;
  try { health = await getNodeHealth(db, cfg, cfg.nodes); } catch { health = null; }
  const countries = countryAvailability(cfg.nodes, health, cfg.proxyipsByCountry);
  const uncheckedAll = countries.filter((c) => c.healthState === "unchecked");
  const dismissals = db ? await loadReminderDismissals(db) : new Map();
  const now = Date.now();
  const isDismissed = (key, c) => {
    const d = dismissals.get(key);
    if (!d) return false;
    if (String(d.fingerprint || "") !== reminderFingerprint(c)) return false;
    return now - Number(d.dismissed_ms || 0) < REMINDER_DISMISS_TTL_MS;
  };
  if (db && dismissals.size) {
    const currentKeys = new Set(uncheckedAll.map((c) => "health-unchecked:" + c.code));
    for (const key of dismissals.keys()) {
      if (!currentKeys.has(key)) {
        try { await db.prepare("DELETE FROM admin_reminder_dismissals WHERE reminder_key = ?").bind(key).first(); } catch {}
      }
    }
  }
  const unchecked = uncheckedAll.filter((c) => !isDismissed("health-unchecked:" + c.code, c));
  if (!unchecked.length) return "";
  const e = escapeHTML;
  const dismissForm = (key, c) => `<form class="admin-reminder-dismiss" method="post" action="/${cfg.uuid}/admin/reminders/dismiss"><input type="hidden" name="key" value="${e(key)}"><input type="hidden" name="fingerprint" value="${e(reminderFingerprint(c))}"><button class="reminder-dismiss-btn" type="submit">已解决</button></form>`;
  const uncheckedItems = unchecked.map((c) =>
    `<li class="admin-reminder-item"><span>健康未检查/已过期（请修复健康探针）：${countryHtml(c.code, "（" + c.code + "）")}。</span>${dismissForm("health-unchecked:" + c.code, c)}</li>`
  ).join("");
  return `<div class="admin-warning" role="alert"><strong>管理员提醒</strong><ul class="admin-reminder-list">${uncheckedItems}</ul></div>`;
}
__name(adminCountryNotice, "adminCountryNotice");
async function adminReminderDismiss(request, db, cfg, url) {
  let form;
  try { form = await request.formData(); } catch { throw new PublicError("Invalid form data", 400); }
  await requireAdmin(request, cfg, form);
  const key = String(form.get("key") || "").trim();
  if (!/^health-unchecked:[A-Z]{2}$/.test(key)) throw new PublicError("Invalid reminder key", 400);
  const fingerprint = String(form.get("fingerprint") || "").trim().slice(0, 100);
  try {
    await ensureReminderDismissals(db);
    await (await insertRow(db, "admin_reminder_dismissals", { reminder_key: key, fingerprint, dismissed_ms: Date.now() }, { conflict: "ON CONFLICT(reminder_key) DO UPDATE SET fingerprint = excluded.fingerprint, dismissed_ms = excluded.dismissed_ms" })).first();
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
  return simplePage(title, shell, "'self' data:", "", "admin");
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
      + '<div><dt>国家</dt><dd>' + countryHtml(o.country) + '</dd></div>'
      + '<div><dt>下单时间</dt><dd>' + e(formatBeijing(o.created_ms)) + '</dd></div>'
      + '<div><dt>订单号</dt><dd>' + e(o.id.slice(0, 10)) + '…' + e(o.id.slice(-6)) + '</dd></div>'
      + '</dl><p style="margin-top:14px"><a class="btn" href="/order/' + e(o.id) + '">查看订单</a> <a class="btn secondary" href="/buy">重新购买</a></p></section>').join("");
    return renew(simplePage("我的订单", '<div class="order-square-grid">' + rows + '</div><p><small>订单记录保存在本浏览器 90 天；换设备请使用下单后的订单链接。</small></p>', "'none'", "", "customer-orders"));
  }
  if (target === "orders")
    return simplePage("我的订单", '<section style="text-align:center;padding:40px 24px"><div style="font-size:40px" aria-hidden="true">🔒</div><h2>暂无订单记录</h2><p><small>购买后订单会保存在本浏览器，开通后订单、流量与节点都在同一个页面查看。</small></p><p><a class="btn" href="/buy">去购买流量</a></p></section>', "'none'", "", "customer-orders");
  if (target === "nodes")
    return simplePage("我的节点", '<section style="text-align:center;padding:40px 24px"><div style="font-size:40px" aria-hidden="true">🔒</div><h2>暂无已开通的订阅节点</h2><p><small>购买并开通后，会直接进入流量页，订单、流量与节点都在同一个页面。订单记录保存在本浏览器 90 天；换设备请使用下单后的订单链接。</small></p><p><a class="btn" href="/buy">去购买流量</a> <a class="btn secondary" href="/dashboard/orders">我的订单</a></p></section>');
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
function orderSummaryHtml(plans, selectedPlan, countrySelected, selectedCountryCode = "") {
  const e = escapeHTML;
  const rows = (plans || []).map((p, i) => `<div class="sum-plan sum-plan-${i}${i === selectedPlan ? " sum-plan--default" : ""}" data-sum-plan="${i}"><div class="sum-row"><span>套餐</span><strong>${e(p.label)} · ${p.traffic_gb}G / ${p.days}天</strong></div><div class="sum-row sum-total"><span>应付金额</span><strong>¥${p.price_cny}</strong></div></div>`).join("");
  return `<div class="order-summary${countrySelected ? " order-summary--country-ok" : ""}" aria-label="订单摘要"><h3>订单摘要</h3>${rows}<div class="sum-row sum-country-none"><span>节点国家</span><strong>尚未选择（第 1 步）</strong></div><div class="sum-row sum-country-ok"><span>节点国家</span><strong data-sum-country>${selectedCountryCode ? countryHtml(selectedCountryCode) : "已选择（见第 1 步）"}</strong></div><p class="sum-note">扫码时请按应付金额付款；金额与所选套餐不一致会影响商家确认。</p></div>`;
}
__name(orderSummaryHtml, "orderSummaryHtml");
function orderSummaryCss(plans) {
  return (plans || []).map((p, i) => `.checkout-form:has(input[name="plan"][value="${i}"]:checked) .sum-plan{display:none}.checkout-form:has(input[name="plan"][value="${i}"]:checked) .sum-plan-${i}{display:block}`).join("");
}
__name(orderSummaryCss, "orderSummaryCss");

// 购买表单联动：摘要/应付/提交金额随套餐切换（JS 兜底，不只靠 :has()），
// 提交前确认金额与单号尾号。无 JS 时服务端默认摘要与金额仍正确。
function checkoutScriptHtml(plans, nonce = "") {
  const prices = JSON.stringify((plans || []).map((p) => Number(p.price_cny) || 0));
  return `<script${nonce ? ` nonce="${nonce}"` : ""}>(function(){var prices=${prices};var form=document.currentScript.closest("form");if(!form)return;var confirmBox=form.querySelector("[data-form-confirm]");var armedKey="";var armedTimer=null;function disarm(){armedKey="";if(armedTimer){clearTimeout(armedTimer);armedTimer=null;}if(confirmBox){confirmBox.hidden=true;confirmBox.textContent="";}var b=form.querySelector("[data-submit-amount]");if(b)b.classList.remove("is-armed");}function sync(){var sel=form.querySelector('input[name="plan"]:checked');if(!sel)return;var i=Number(sel.value);var price=prices[i];form.querySelectorAll("[data-sum-plan]").forEach(function(el){el.style.display=Number(el.getAttribute("data-sum-plan"))===i?"block":"none";});form.querySelectorAll("[data-pay-amount]").forEach(function(el){el.textContent="¥"+price;});var btn=form.querySelector("[data-submit-amount]");if(btn&&!armedKey)btn.textContent="我已付款 ¥"+price+"，提交订单";}form.querySelectorAll('input[name="plan"]').forEach(function(r){r.addEventListener("change",function(){disarm();sync();});});
var txnInput=form.querySelector('input[name="buyer_txn"]');
if(txnInput)txnInput.addEventListener("input",function(){if(armedKey){disarm();sync();}});sync();form.querySelectorAll(".country-search").forEach(function(inp){inp.addEventListener("input",function(){var q=inp.value.trim().toLowerCase();var fold=inp.closest("[data-country-fold]");if(!fold)return;var shown=0;fold.querySelectorAll("[data-country-search]").forEach(function(el){var hit=!q||el.getAttribute("data-country-search").indexOf(q)>=0;el.style.display=hit?"":"none";if(hit)shown++;});var none=fold.querySelector(".country-search-none");if(none)none.hidden=shown>0;});});form.querySelectorAll('input[name="country"]').forEach(function(r){r.addEventListener("change",function(){var fold=r.closest("[data-country-fold]");if(!fold)return;var wrap=r.closest("[data-country-search]");var name=wrap?wrap.getAttribute("data-country-name"):"";var code=r.value;var flag=wrap?wrap.getAttribute("data-country-flag"):"";var nameEl=fold.querySelector("[data-country-selected-name]");if(nameEl)nameEl.textContent=name+" "+code;var flagEl=fold.querySelector("[data-country-selected-flag]");if(flagEl)flagEl.textContent=flag||"";var img=fold.querySelector(".country-selected .country-flag-img");if(img){var tileImg=wrap?wrap.querySelector(".country-flag-img"):null;if(tileImg)img.src=tileImg.src;img.style.display="";}var sumEl=form.querySelector("[data-sum-country]");if(sumEl){var tileImg2=wrap?wrap.querySelector(".country-flag-img"):null;sumEl.innerHTML="";if(tileImg2&&tileImg2.src){var im=document.createElement("img");im.className="country-flag-inline";im.alt="";im.width=24;im.height=18;im.src=tileImg2.src;sumEl.appendChild(im);}var sp=document.createElement("span");sp.textContent=name+" "+code;sumEl.appendChild(sp);var okRow=sumEl.closest(".sum-country-ok");if(okRow)okRow.style.display="flex";var noneRow=form.querySelector(".sum-country-none");if(noneRow)noneRow.style.display="none";}disarm();sync();fold.removeAttribute("open");});});form.querySelectorAll(".qr-card img,.qr img").forEach(function(img){function bad(){img.classList.add("qr-img--error");img.alt="收款码加载失败，请联系商家";}img.addEventListener("error",bad);if(img.complete&&img.naturalWidth===0)bad();});form.addEventListener("submit",function(ev){var sel=form.querySelector('input[name="plan"]:checked');var country=form.querySelector('input[name="country"]:checked');var txn=form.querySelector('input[name="buyer_txn"]');var value=txn?txn.value.trim():"";var price=sel?prices[Number(sel.value)]:"";function fail(msg){ev.preventDefault();disarm();sync();if(confirmBox){confirmBox.textContent=msg;confirmBox.hidden=false;confirmBox.scrollIntoView({behavior:"smooth",block:"center"});}}if(!country){fail("请先选择国家，再提交订单。");return;}if(value.length<6||value.length>128){fail("请填写 6 位以上的交易单号。");if(txn)txn.focus();return;}var tail=value.slice(-4);var key=country.value+"|"+price+"|"+value;if(armedKey===key){if(armedTimer){clearTimeout(armedTimer);armedTimer=null;}return;}ev.preventDefault();armedKey=key;var btn=form.querySelector("[data-submit-amount]");if(btn){btn.textContent="确认提交 ¥"+price+"（尾号"+tail+"）";btn.classList.add("is-armed");}if(confirmBox){confirmBox.textContent="请确认：已付款 ¥"+price+"，交易单号尾号 "+tail+"。3 秒内再点一次按钮提交。";confirmBox.hidden=false;confirmBox.scrollIntoView({behavior:"smooth",block:"center"});}if(armedTimer)clearTimeout(armedTimer);armedTimer=setTimeout(function(){disarm();sync();},3000);});)();<\/script>`;
}
__name(checkoutScriptHtml, "checkoutScriptHtml");
var BUY_PAGE_CSS = `
:root{
  --bg:#f6f8fc;--surface:#ffffff;--surface-2:#eef2ff;--text:#0f172a;--muted:#5b6b82;
  --border:#dbe3ef;--border-strong:#b9c6da;--primary:#4f46e5;--primary-2:#7c3aed;
  --primary-soft:#eef2ff;--on-primary:#ffffff;--danger:#b91c1c;--danger-soft:#fef2f2;
  --shadow:0 1px 2px rgb(15 23 42/.05),0 16px 36px -28px rgb(15 23 42/.45);
  --btn-main-h:52px;--btn-h:44px;--input-h:52px;--tile-r:16px;--card-r:18px;
}
@media(prefers-color-scheme:dark){
  :root{--bg:#0b1220;--surface:#111a2e;--surface-2:#1a2440;--text:#f1f5f9;--muted:#9fb0c7;
  --border:#26334d;--border-strong:#3b4c6d;--primary:#818cf8;--primary-2:#a78bfa;
  --primary-soft:#1e1b4b;--on-primary:#10162e;--danger:#fca5a5;--danger-soft:#3b0a12;
  --shadow:0 1px 2px rgb(0 0 0/.35),0 16px 36px -28px rgb(0 0 0/.8)}
}
*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;min-height:100vh;background:var(--bg);color:var(--text);
  font:15px/1.6 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans SC","PingFang SC","Microsoft YaHei",sans-serif;
  -webkit-font-smoothing:antialiased;overflow-x:hidden}
a{color:var(--primary)}
:focus-visible{outline:3px solid rgb(99 102 241/.45);outline-offset:2px}
.sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.topbar{position:sticky;top:0;z-index:20;background:var(--surface);border-bottom:1px solid var(--border)}
.topbar-in{max-width:1180px;margin:0 auto;padding:10px 16px;display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.brand{display:inline-flex;align-items:center;gap:9px;min-height:var(--btn-h);padding:0 12px 0 6px;
  border:1px solid transparent;border-radius:12px;color:var(--text);font-weight:850;font-size:17px;text-decoration:none}
.brand:hover{border-color:var(--border);background:var(--surface-2)}
.brand-mark{display:grid;place-items:center;width:32px;height:32px;border-radius:10px;color:#fff;
  background:linear-gradient(135deg,var(--primary),var(--primary-2))}
.topnav{margin-left:auto;display:flex;gap:8px;flex-wrap:wrap}
.topnav a{display:inline-flex;align-items:center;justify-content:center;min-height:var(--btn-h);
  padding:0 16px;border:1px solid var(--border);border-radius:12px;background:var(--surface);
  color:var(--text);font-weight:700;text-decoration:none}
.topnav a:hover{border-color:var(--border-strong);background:var(--surface-2)}
.topnav a[aria-current="page"]{background:linear-gradient(135deg,var(--primary),var(--primary-2));
  border-color:transparent;color:var(--on-primary)}
main{max-width:1180px;margin:0 auto;padding:28px 16px 56px}
.hero{margin:0 0 20px}
.hero h1{margin:0 0 6px;font-size:clamp(26px,4vw,36px);line-height:1.2;letter-spacing:-.02em}
.hero p{margin:0;color:var(--muted);max-width:44em}
.layout{display:grid;gap:16px;grid-template-columns:minmax(0,1fr)}
.card{margin:0;padding:22px;border:1px solid var(--border);border-radius:var(--card-r);
  background:var(--surface);box-shadow:var(--shadow);min-width:0}
.step-title{display:flex;align-items:center;gap:10px;margin:0 0 14px;font-size:18px}
.step-no{display:grid;place-items:center;flex:none;width:30px;height:30px;border-radius:50%;
  background:linear-gradient(135deg,var(--primary),var(--primary-2));color:var(--on-primary);
  font-size:15px;font-weight:850}
.hint{margin:-6px 0 14px;color:var(--muted);font-size:14px}
.country-fold{border:1px solid var(--border);border-radius:var(--tile-r);background:var(--surface)}
.country-fold-summary{display:flex;align-items:center;gap:12px;min-height:64px;padding:10px 14px;
  cursor:pointer;list-style:none;border-radius:var(--tile-r);font-weight:750}
.country-fold-summary::-webkit-details-marker{display:none}
.country-fold-summary:hover{background:var(--surface-2)}
.country-selected{margin-left:auto;display:inline-flex;align-items:center;gap:8px;color:var(--muted);font-weight:700}
.country-selected.has-value{color:var(--text)}
.country-flag{display:inline-flex;align-items:center}
.country-flag-img,.country-flag-inline{width:32px;height:24px;object-fit:cover;border-radius:5px;
  box-shadow:0 0 0 1px rgb(15 23 42/.14)}
.country-flag-emoji{display:none}
.country-chevron{display:grid;place-items:center;flex:none;width:40px;height:40px;border-radius:50%;
  background:var(--primary-soft);color:var(--primary);font-size:24px;font-weight:900;line-height:1;
  transition:transform .18s ease}
.country-fold[open ] .country-chevron{transform:rotate(180deg)}
.country-body{padding:0 14px 14px}
.country-search-label{display:block;margin:4px 0 12px}
.country-search{width:100%;height:var(--input-h);padding:0 16px;border:1px solid var(--border-strong);
  border-radius:12px;background:var(--surface);color:var(--text);font-size:16px}
.country-search-none{margin:0 0 12px;color:var(--muted)}
.country-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;max-height:420px;overflow:auto;padding:2px}
.country-tile-wrap{position:relative;display:block;min-width:0}
.tile-input{position:absolute;inset:0;width:100%;height:100%;margin:0;opacity:0;cursor:pointer}
.country-tile{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:4px;
  min-height:88px;height:100%;padding:12px 8px;border:1.5px solid var(--border);border-radius:var(--tile-r);
  background:var(--surface);text-align:center;cursor:pointer;position:relative}
.country-tile:hover{border-color:var(--border-strong);background:var(--surface-2)}
.country-name{font-weight:800;font-size:16px;line-height:1.3;overflow-wrap:anywhere}
.country-code{color:var(--muted);font-size:12px;letter-spacing:.08em}
.country-radio:checked+.country-tile,.country-tile.is-selected{border-color:var(--primary);
  background:var(--primary-soft);box-shadow:0 0 0 2px rgb(99 102 241/.25)}
.country-radio:checked+.country-tile::after,.country-tile.is-selected::after{content:"✓";
  position:absolute;top:8px;right:8px;display:grid;place-items:center;width:24px;height:24px;
  border-radius:50%;background:linear-gradient(135deg,var(--primary),var(--primary-2));
  color:var(--on-primary);font-size:14px;font-weight:900}
.country-radio:focus-visible+.country-tile{outline:3px solid rgb(99 102 241/.45);outline-offset:2px}
.plan-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}
.plan-card{position:relative;display:flex;flex-direction:column;gap:4px;min-height:158px;padding:18px 16px;
  border:1.5px solid var(--border);border-radius:var(--tile-r);background:var(--surface);cursor:pointer}
.plan-card:hover{border-color:var(--border-strong);background:var(--surface-2)}
.plan-card--hot{border-color:var(--primary-2)}
.plan-badge{position:absolute;top:-12px;left:14px;padding:3px 12px;border-radius:999px;
  background:linear-gradient(135deg,#fbbf24,#f59e0b 40%,#f97316);color:#fff;font-size:12px;font-weight:850;
  letter-spacing:.02em;box-shadow:0 6px 14px -6px rgb(249 115 22/.75),inset 0 1px 0 rgb(255 255 255/.35)}
.plan-name{font-weight:850;font-size:17px}
.plan-traffic{font-size:28px;font-weight:900;line-height:1.15;letter-spacing:-.02em}
.plan-traffic small{font-size:14px;color:var(--muted);font-weight:700}
.plan-meta,.plan-perday{color:var(--muted);font-size:13px}
.plan-price{margin-top:auto;padding-top:12px;border-top:1px dashed var(--border);
  font-size:28px;font-weight:900;color:var(--primary);letter-spacing:-.02em}
.plan-price small{font-size:13px;color:var(--muted);font-weight:700}
.plan-card:has(>input:checked),.plan-card.is-selected{border-color:var(--primary);
  background:var(--primary-soft);box-shadow:0 0 0 2px rgb(99 102 241/.25)}
.plan-card:has(>input:checked)::after,.plan-card.is-selected::after{content:"✓";
  position:absolute;top:10px;right:10px;display:grid;place-items:center;width:26px;height:26px;
  border-radius:50%;background:linear-gradient(135deg,var(--primary),var(--primary-2));
  color:var(--on-primary);font-weight:900}
.plan-card:has(>input:focus-visible){outline:3px solid rgb(99 102 241/.45);outline-offset:2px}
.summary h2{margin:0 0 12px;font-size:18px}
.sum-row{display:flex;align-items:center;justify-content:space-between;gap:14px;
  padding:10px 0;border-bottom:1px dashed var(--border)}
.sum-row span{color:var(--muted)}
.sum-row strong{text-align:right}
.sum-country{display:inline-flex;align-items:center;gap:8px}
.sum-total strong{font-size:24px;color:var(--primary)}
.sum-note{margin:12px 0 0;color:var(--muted);font-size:13px}
.pay-amount{margin:0 0 8px;font-size:17px}
.pay-amount strong{font-size:26px;color:var(--primary)}
.qr-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;margin-top:14px}
.qr-card{margin:0;padding:16px;border:1.5px solid var(--border);border-radius:var(--tile-r);
  background:var(--surface);text-align:center;min-width:0}
.qr-card--alipay{border-color:#93c5fd}
.qr-card--wechat{border-color:#86efac}
.qr-card h3{margin:0 0 12px;font-size:16px}
.qr-card img{display:block;width:100%;max-width:280px;height:auto;margin:0 auto;border-radius:12px;background:#fff}
.qr-img--error{min-height:180px;object-fit:contain;padding:24px;border:1px dashed var(--border-strong)}
.field{display:block;font-weight:750}
.field input{display:block;width:100%;height:var(--input-h);margin-top:8px;padding:0 16px;
  border:1px solid var(--border-strong);border-radius:12px;background:var(--surface);
  color:var(--text);font-size:16px}
.form-error{margin:0 0 14px;padding:12px 14px;border:1px solid var(--danger);border-radius:12px;
  background:var(--danger-soft);color:var(--danger);font-weight:750}
.form-confirm{margin:14px 0 0;padding:12px 14px;border:1.5px solid #f59e0b;border-radius:12px;
  background:#fffbeb;color:#92400e;font-weight:800;text-align:center}
@media(prefers-color-scheme:dark){.form-confirm{background:#451a03;border-color:#b45309;color:#fcd34d}}
.submit.is-armed{background:linear-gradient(135deg,#d97706,#ea580c);box-shadow:0 16px 30px -14px rgb(217 119 6/.8)}
.submit{width:100%;min-height:var(--btn-main-h);margin-top:16px;border:0;border-radius:14px;
  background:linear-gradient(135deg,var(--primary),var(--primary-2));color:var(--on-primary);
  font-size:16px;font-weight:850;cursor:pointer}
.submit:hover{filter:brightness(1.06)}
.assurance{margin:14px 0 0;padding:0;list-style:none;color:var(--muted);font-size:14px}
.assurance li{margin:4px 0}
.trust{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-top:16px}
.trust-item{padding:18px 16px;border:1px solid var(--border);border-radius:var(--tile-r);background:var(--surface);
  transition:transform .18s ease,box-shadow .18s ease,border-color .18s ease}
.trust-item:hover{transform:translateY(-2px);border-color:var(--border-strong);box-shadow:0 14px 28px -18px rgb(67 56 202/.45)}
.trust-item strong{display:block;margin-bottom:4px;font-size:15px}
.trust-item small{color:var(--muted);font-size:13px;line-height:1.45}
@media(min-width:1080px){
  .layout{grid-template-columns:minmax(0,1fr) 340px;align-items:start;
    grid-template-areas:"country summary" "plan summary" "pay summary" "txn summary"}
  .step-country{grid-area:country}.step-plan{grid-area:plan}
  .step-pay{grid-area:pay}.step-txn{grid-area:txn}
  .summary{grid-area:summary;position:sticky;top:84px}
}
@media(max-width:900px){
  .plan-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
  .country-grid{grid-template-columns:repeat(3,minmax(0,1fr))}
  .trust{grid-template-columns:repeat(2,minmax(0,1fr))}
}
@media(max-width:640px){
  main{padding:20px 12px 44px}
  .topbar-in{padding:8px 12px}
  .brand{font-size:16px}
  .topnav{margin-left:0;width:100%;display:grid;grid-template-columns:repeat(4,minmax(0,1fr))}
  .topnav a{padding:0 4px;font-size:14px}
  .card{padding:16px}
}
@media(max-width:560px){
  .plan-grid{grid-template-columns:minmax(0,1fr)}
  .country-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
  .qr-grid{grid-template-columns:minmax(0,1fr)}
  .trust{grid-template-columns:minmax(0,1fr)}
  .country-fold-summary{gap:8px;padding:10px 12px}
}
@media(prefers-reduced-motion:reduce){
  *,*::before,*::after{transition:none;animation:none;scroll-behavior:auto}
}

/* 粗滚动条：页面与国家折叠滚动区统一 14px，蓝紫渐变滑块 */
html{scrollbar-width:auto;scrollbar-color:#6366f1 #e8edf7}
::-webkit-scrollbar{width:14px;height:14px}
::-webkit-scrollbar-track{background:#e8edf7;border-radius:999px}
::-webkit-scrollbar-thumb{background:linear-gradient(180deg,#6366f1,#8b5cf6);border:3px solid #e8edf7;border-radius:999px}
::-webkit-scrollbar-thumb:hover{background:linear-gradient(180deg,#4f46e5,#7c3aed)}
::-webkit-scrollbar-corner{background:#e8edf7}
.country-grid{scrollbar-width:auto;scrollbar-color:#6366f1 #e8edf7}
.country-grid::-webkit-scrollbar{width:14px;height:14px}
.country-grid::-webkit-scrollbar-track{background:#e8edf7;border-radius:999px}
.country-grid::-webkit-scrollbar-thumb{background:linear-gradient(180deg,#6366f1,#8b5cf6);border:3px solid #e8edf7;border-radius:999px}
/* 套餐配色：每款柔和彩色渐变，选中边框加深+同色对勾 */
.plan-card{--plan-a:#ffffff;--plan-b:#f8fafc;--plan-border:#dbe3ef;--plan-ink:#4f46e5;--plan-accent:#7c3aed;--plan-ring:rgb(99 102 241/.28);
  background:linear-gradient(160deg,var(--plan-a),var(--plan-b));border-color:var(--plan-border)}
.plan-card:hover{border-color:var(--plan-ink);background:linear-gradient(160deg,var(--plan-a),var(--plan-b))}
.plan-card--c0{--plan-a:#fbfcff;--plan-b:#f1f5ff;--plan-border:#dbe4fb;--plan-ink:#6366f1;--plan-accent:#818cf8;--plan-ring:rgb(99 102 241/.22)}
.plan-card--c1{--plan-a:#f8f7ff;--plan-b:#eef0ff;--plan-border:#d3d8fb;--plan-ink:#5b5bd6;--plan-accent:#7c7cf0;--plan-ring:rgb(91 91 214/.24)}
.plan-card--c2{--plan-a:#f4f2ff;--plan-b:#e9e7ff;--plan-border:#c4bdf7;--plan-ink:#5346c8;--plan-accent:#7c5cf0;--plan-ring:rgb(83 70 200/.26)}
.plan-card--c3{--plan-a:#4f46e5;--plan-b:#7c3aed;--plan-border:#4338ca;--plan-ink:#ffffff;--plan-accent:#a78bfa;--plan-ring:rgb(99 102 241/.45)}
.plan-card--c4{--plan-a:#f1efff;--plan-b:#e2defc;--plan-border:#b3a8f2;--plan-ink:#4c3fb8;--plan-accent:#6d4bd8;--plan-ring:rgb(76 63 184/.28)}
.plan-card--c5{--plan-a:#edeaff;--plan-b:#d9d2fb;--plan-border:#a294ec;--plan-ink:#4335a8;--plan-accent:#5b3fc4;--plan-ring:rgb(67 53 168/.30)}
.plan-card--c6{--plan-a:#e8e3ff;--plan-b:#cfc4f8;--plan-border:#8f7fe4;--plan-ink:#372b96;--plan-accent:#4c34b0;--plan-ring:rgb(55 43 150/.32)}
.plan-card--hot{border-width:2px;border-color:var(--plan-accent);box-shadow:0 14px 30px -18px var(--plan-ring)}
.plan-card .plan-name{display:flex;align-items:center;gap:8px}
.plan-card .plan-name::before{content:"";flex:none;width:10px;height:10px;border-radius:50%;
  background:linear-gradient(135deg,var(--plan-ink),var(--plan-accent))}
.plan-card .plan-traffic small{color:var(--plan-ink)}
.plan-card .plan-perday{align-self:flex-start;padding:2px 10px;border-radius:999px;
  background:rgb(255 255 255/.65);color:var(--plan-ink);font-weight:750}
.plan-card .plan-price{color:var(--plan-ink);border-top-color:var(--plan-border)}
.plan-card:has(>input:checked),.plan-card.is-selected{border:2px solid var(--plan-ink);
  background:linear-gradient(160deg,var(--plan-a),var(--plan-b));
  box-shadow:0 0 0 3px var(--plan-ring),0 16px 32px -20px var(--plan-ring)}
.plan-card:has(>input:checked)::after,.plan-card.is-selected::after{
  background:linear-gradient(135deg,var(--plan-ink),var(--plan-accent));color:#fff}
@media(prefers-color-scheme:dark){
  html{scrollbar-color:#818cf8 #1a2440}
  ::-webkit-scrollbar-track{background:#1a2440}
  ::-webkit-scrollbar-thumb{background:linear-gradient(180deg,#818cf8,#a78bfa);border-color:#1a2440}
  ::-webkit-scrollbar-thumb:hover{background:linear-gradient(180deg,#a5b4fc,#c4b5fd)}
  ::-webkit-scrollbar-corner{background:#1a2440}
  .country-grid{scrollbar-color:#818cf8 #1a2440}
  .country-grid::-webkit-scrollbar-track{background:#1a2440}
  .country-grid::-webkit-scrollbar-thumb{background:linear-gradient(180deg,#818cf8,#a78bfa);border-color:#1a2440}
  .plan-card--c0{--plan-a:#131c33;--plan-b:#182444;--plan-border:#2b3a63;--plan-ink:#a5b4fc;--plan-accent:#818cf8;--plan-ring:rgb(129 140 248/.30)}
  .plan-card--c1{--plan-a:#161c38;--plan-b:#1d2450;--plan-border:#323a70;--plan-ink:#b0b6fd;--plan-accent:#8b8cf5;--plan-ring:rgb(139 140 245/.32)}
  .plan-card--c2{--plan-a:#191c42;--plan-b:#232257;--plan-border:#3d3a82;--plan-ink:#bcb4fd;--plan-accent:#9d8cf5;--plan-ring:rgb(157 140 245/.34)}
  .plan-card--c3{--plan-a:#4338ca;--plan-b:#6d28d9;--plan-border:#818cf8;--plan-ink:#ffffff;--plan-accent:#c4b5fd;--plan-ring:rgb(167 139 250/.50)}
  .plan-card--c4{--plan-a:#1c1a48;--plan-b:#2a2566;--plan-border:#463f96;--plan-ink:#c6bcfd;--plan-accent:#a78bfa;--plan-ring:rgb(167 139 250/.36)}
  .plan-card--c5{--plan-a:#20184e;--plan-b:#312a74;--plan-border:#5046a8;--plan-ink:#d0c6fd;--plan-accent:#b49df5;--plan-ring:rgb(180 157 245/.38)}
  .plan-card--c6{--plan-a:#241654;--plan-b:#3a2f84;--plan-border:#5d4fba;--plan-ink:#ddd2fd;--plan-accent:#c4b5fd;--plan-ring:rgb(196 181 253/.40)}
  .plan-card .plan-perday{background:rgb(0 0 0/.28)}
  .plan-card:has(>input:checked)::after,.plan-card.is-selected::after{color:#0b1220}
}

/* 整体精致化：圆框三角、蓝紫阶梯套餐、背景光晕与卡片层次 */
body{background:
  radial-gradient(900px 480px at 85% -120px,rgb(124 58 237/.14),transparent 60%),
  radial-gradient(820px 460px at -10% -80px,rgb(59 130 246/.14),transparent 60%),
  linear-gradient(180deg,#f8faff 0%,var(--bg) 320px)}
.topbar{background:rgb(255 255 255/.82);backdrop-filter:blur(14px) saturate(1.4);
  -webkit-backdrop-filter:blur(14px) saturate(1.4);border-bottom-color:rgb(219 227 239/.8)}
.hero h1{letter-spacing:-.03em;background:linear-gradient(92deg,#0f172a 30%,#4338ca 78%,#7c3aed);
  -webkit-background-clip:text;background-clip:text;color:transparent}
.hero p{font-size:15.5px}
.card{border-color:rgb(219 227 239/.9);border-radius:20px;
  box-shadow:0 1px 2px rgb(15 23 42/.04),0 20px 44px -32px rgb(67 56 202/.35)}
.step-title{letter-spacing:-.01em}
.step-no{box-shadow:0 6px 14px -6px rgb(99 102 241/.8),inset 0 1px 0 rgb(255 255 255/.35)}
.country-fold{border-radius:18px;box-shadow:inset 0 1px 0 rgb(255 255 255/.7)}
.country-chevron{width:40px;height:40px;border:1.5px solid #c7d2fe;border-radius:50%;
  background:linear-gradient(160deg,#ffffff,#eef2ff);color:#4f46e5;font-size:19px;font-weight:900;
  box-shadow:0 4px 12px -6px rgb(79 70 229/.45),inset 0 1px 0 #ffffff;
  transition:transform .2s ease,border-color .18s ease,color .18s ease,background .18s ease,box-shadow .18s ease}
.country-fold-summary:hover .country-chevron{border-color:#6366f1;color:#4338ca;
  background:linear-gradient(160deg,#eef2ff,#e0e7ff);
  box-shadow:0 6px 16px -6px rgb(79 70 229/.55),inset 0 1px 0 #ffffff}
.country-fold[open ] .country-chevron{transform:rotate(180deg);border-color:#818cf8;
  background:linear-gradient(160deg,#e0e7ff,#ede9fe)}
.country-search,.field input{transition:border-color .18s ease,box-shadow .18s ease}
.country-search:focus,.field input:focus{outline:none;border-color:#818cf8;
  box-shadow:0 0 0 4px rgb(99 102 241/.16)}
.country-tile{transition:transform .16s ease,border-color .16s ease,background .16s ease,box-shadow .16s ease}
.country-tile:hover{transform:translateY(-2px);box-shadow:0 10px 22px -16px rgb(67 56 202/.5)}
.plan-card{transition:transform .18s ease,border-color .18s ease,box-shadow .18s ease}
.plan-card:hover{transform:translateY(-3px);box-shadow:0 18px 34px -22px var(--plan-ring)}
.plan-badge{background:linear-gradient(135deg,#fbbf24,#f59e0b 40%,#f97316);
  box-shadow:0 8px 18px -6px rgb(249 115 22/.85),inset 0 1px 0 rgb(255 255 255/.35)}
.plan-card--hot{color:#ffffff;border-color:#4338ca;
  background:linear-gradient(155deg,#4f46e5 0%,#6366f1 35%,#7c3aed 100%);
  box-shadow:0 22px 44px -18px rgb(99 102 241/.7),inset 0 1px 0 rgb(255 255 255/.18)}
.plan-card--hot:hover{background:linear-gradient(155deg,#5548ea 0%,#6d5af5 35%,#8b5cf6 100%);
  box-shadow:0 28px 48px -18px rgb(99 102 241/.8),inset 0 1px 0 rgb(255 255 255/.22);
  transform:translateY(-4px)}
.plan-card--hot .plan-name::before{background:#ffffff;box-shadow:0 0 0 3px rgb(255 255 255/.28)}
.plan-card--hot .plan-traffic small,.plan-card--hot .plan-meta{color:#e0e7ff}
.plan-card--hot .plan-perday{background:rgb(255 255 255/.2);color:#ffffff;backdrop-filter:blur(4px)}
.plan-card--hot .plan-price{color:#ffffff;border-top-color:rgb(255 255 255/.3)}
.plan-card--hot .plan-price small{color:#c7d2fe}
.plan-card--hot:has(>input:checked),.plan-card--hot.is-selected{border-color:#312e81;
  background:linear-gradient(155deg,#4338ca 0%,#5b4cdb 35%,#7c3aed 100%);
  box-shadow:0 0 0 3px rgb(129 140 248/.55),0 26px 48px -18px rgb(99 102 241/.8),inset 0 1px 0 rgb(255 255 255/.2)}
.plan-card--hot:has(>input:checked)::after,.plan-card--hot.is-selected::after{
  background:#ffffff;color:#4f46e5;box-shadow:0 4px 12px -3px rgb(15 23 42/.45)}
.summary{background:linear-gradient(165deg,#ffffff 0%,#f5f7ff 50%,#eef2ff 100%);border-color:#c7d2fe;
  box-shadow:0 1px 2px rgb(15 23 42/.04),0 20px 40px -28px rgb(67 56 202/.4)}
.sum-total strong{background:linear-gradient(92deg,#4338ca,#7c3aed);
  -webkit-background-clip:text;background-clip:text;color:transparent}
.qr-card{box-shadow:0 14px 30px -24px rgb(15 23 42/.45);transition:transform .18s ease,box-shadow .18s ease}
.qr-card:hover{transform:translateY(-2px);box-shadow:0 20px 36px -24px rgb(15 23 42/.5)}
.submit{box-shadow:0 16px 32px -12px rgb(99 102 241/.7),inset 0 1px 0 rgb(255 255 255/.35);
  transition:transform .16s ease,filter .16s ease,box-shadow .16s ease}
.submit:hover{transform:translateY(-2px);box-shadow:0 22px 40px -12px rgb(99 102 241/.85),inset 0 1px 0 rgb(255 255 255/.35)}
.submit:active{transform:translateY(0);filter:brightness(.97)}
.trust-item{box-shadow:0 10px 24px -20px rgb(67 56 202/.4)}
@media(prefers-color-scheme:dark){
  body{background:
    radial-gradient(900px 480px at 85% -120px,rgb(124 58 237/.22),transparent 60%),
    radial-gradient(820px 460px at -10% -80px,rgb(59 130 246/.20),transparent 60%),
    linear-gradient(180deg,#0d1526 0%,var(--bg) 320px)}
  .topbar{background:rgb(17 26 46/.82);border-bottom-color:rgb(38 51 77/.8)}
  .hero h1{background:linear-gradient(92deg,#f1f5f9 30%,#a5b4fc 78%,#c4b5fd);
    -webkit-background-clip:text;background-clip:text;color:transparent}
  .card{border-color:rgb(38 51 77/.9);
    box-shadow:0 1px 2px rgb(0 0 0/.35),0 20px 44px -32px rgb(0 0 0/.85)}
  .country-fold{box-shadow:inset 0 1px 0 rgb(255 255 255/.05)}
  .country-chevron{border-color:#4338ca;background:linear-gradient(160deg,#1e2450,#1e1b4b);
    color:#a5b4fc;box-shadow:0 4px 12px -6px rgb(0 0 0/.7),inset 0 1px 0 rgb(255 255 255/.08)}
  .country-fold-summary:hover .country-chevron{border-color:#818cf8;color:#c7d2fe;
    background:linear-gradient(160deg,#252c5e,#2e1065)}
  .country-fold[open ] .country-chevron{border-color:#818cf8;
    background:linear-gradient(160deg,#2e1065,#1e1b4b)}
  .plan-card--hot{background:linear-gradient(155deg,#4338ca 0%,#5b4cdb 40%,#7c3aed 100%);border-color:#818cf8;
    box-shadow:0 22px 44px -18px rgb(0 0 0/.65),inset 0 1px 0 rgb(255 255 255/.12)}
  .plan-card--hot:hover{background:linear-gradient(155deg,#4f46e5 0%,#6366f1 40%,#8b5cf6 100%)}
  .summary{background:linear-gradient(165deg,#131e38 0%,#171338 60%,#1a1440 100%);border-color:#3b4c6d;
    box-shadow:0 1px 2px rgb(0 0 0/.35),0 20px 40px -28px rgb(0 0 0/.7)}
  .sum-total strong{background:linear-gradient(92deg,#a5b4fc,#c4b5fd);
    -webkit-background-clip:text;background-clip:text;color:transparent}
}
`;
function buyScriptHtml(plans) {
  const data = JSON.stringify((plans || []).map((p) => ({
    label: String(p.label || ""), traffic: Number(p.traffic_gb) || 0,
    days: Number(p.days) || 0, price: Number(p.price_cny) || 0
  })));
  return `<script>(function(){
var plans=${data};
var form=document.querySelector("[data-buy-form]");if(!form)return;
var errorBox=form.querySelector("[data-form-error]");
function showError(msg){if(!errorBox)return;errorBox.textContent=msg;errorBox.hidden=false;}
function clearError(){if(errorBox){errorBox.hidden=true;errorBox.textContent="";}}
var confirmBox=form.querySelector("[data-form-confirm]");
var armedKey="";var armedTimer=null;
function disarm(){
  armedKey="";
  if(armedTimer){clearTimeout(armedTimer);armedTimer=null;}
  if(confirmBox){confirmBox.hidden=true;confirmBox.textContent="";}
  var btn=form.querySelector("[data-submit-amount]");
  if(btn)btn.classList.remove("is-armed");
}
function selectedPlan(){var r=form.querySelector('input[name="plan"]:checked');return r?plans[Number(r.value)]:null;}
function sync(){
  var plan=selectedPlan();
  form.querySelectorAll(".plan-card").forEach(function(card){
    var input=card.querySelector('input[name="plan"]');
    card.classList.toggle("is-selected",Boolean(input&&input.checked));
  });
  if(plan){
    var text=form.querySelector("[data-sum-plan-text]");
    if(text)text.textContent=plan.label+" · "+plan.traffic+"G / "+plan.days+"天";
    form.querySelectorAll("[data-pay-amount]").forEach(function(el){el.textContent="¥"+plan.price;});
    var btn=form.querySelector("[data-submit-amount]");
    if(btn&&!armedKey)btn.textContent="我已付款 ¥"+plan.price+"，提交订单";
  }
  var country=form.querySelector('input[name="country"]:checked');
  form.querySelectorAll(".country-tile").forEach(function(tile){
    var wrap=tile.closest("[data-country-search]");
    tile.classList.toggle("is-selected",Boolean(country&&wrap&&wrap.getAttribute("data-country-code")===country.value));
  });
}
form.querySelectorAll('input[name="plan"]').forEach(function(r){r.addEventListener("change",function(){disarm();sync();});});
var txnInput=form.querySelector('input[name="buyer_txn"]');
if(txnInput)txnInput.addEventListener("input",function(){if(armedKey){disarm();sync();}});
var fold=form.querySelector("[data-country-fold]");
var search=form.querySelector(".country-search");
if(search&&fold){search.addEventListener("input",function(){
  var q=search.value.trim().toLowerCase();var shown=0;
  fold.querySelectorAll("[data-country-search]").forEach(function(el){
    var hit=!q||el.getAttribute("data-country-search").indexOf(q)>=0;
    el.style.display=hit?"":"none";if(hit)shown++;
  });
  var none=fold.querySelector(".country-search-none");
  if(none)none.hidden=shown>0;
});}
form.querySelectorAll('input[name="country"]').forEach(function(r){
  r.addEventListener("change",function(){
    clearError();disarm();
    var wrap=r.closest("[data-country-search]");
    var name=wrap?wrap.getAttribute("data-country-name"):"";
    var tileImg=wrap?wrap.querySelector(".country-flag-img"):null;
    var selected=form.querySelector("[data-country-selected]");
    if(selected){
      selected.classList.add("has-value");
      selected.innerHTML="";
      if(tileImg){var im=document.createElement("img");im.className="country-flag-img";im.alt="";im.width=32;im.height=24;im.src=tileImg.src;selected.appendChild(im);}
      var sp=document.createElement("span");sp.textContent=name+" "+r.value;selected.appendChild(sp);
    }
    var sum=form.querySelector("[data-sum-country]");
    if(sum){
      sum.innerHTML="";
      if(tileImg){var im2=document.createElement("img");im2.className="country-flag-inline";im2.alt="";im2.width=32;im2.height=24;im2.src=tileImg.src;sum.appendChild(im2);}
      var sp2=document.createElement("span");sp2.textContent=name+" "+r.value;sum.appendChild(sp2);
    }
    if(fold)fold.removeAttribute("open");
    sync();
  });
});
form.querySelectorAll(".qr-card img").forEach(function(img){
  function bad(){img.classList.add("qr-img--error");img.alt="收款码加载失败，请联系商家";}
  img.addEventListener("error",bad);
  if(img.complete&&img.naturalWidth===0)bad();
});
form.addEventListener("submit",function(ev){
  var country=form.querySelector('input[name="country"]:checked');
  if(!country){
    ev.preventDefault();
    showError("请先选择国家，再提交订单。");
    if(fold){fold.setAttribute("open","");fold.scrollIntoView({behavior:"smooth",block:"start"});}
    return;
  }
  var txn=form.querySelector('input[name="buyer_txn"]');
  var value=txn?txn.value.trim():"";
  if(value.length<6||value.length>128){
    ev.preventDefault();
    showError("请填写 6 位以上的交易单号。");
    if(txn){txn.scrollIntoView({behavior:"smooth",block:"center"});txn.focus();}
    return;
  }
  clearError();
  var plan=selectedPlan();
  var price=plan?plan.price:"";
  var tail=value.slice(-4);
  var key=country.value+"|"+price+"|"+value;
  if(armedKey===key){
    if(armedTimer){clearTimeout(armedTimer);armedTimer=null;}
    return;
  }
  ev.preventDefault();
  armedKey=key;
  var btn=form.querySelector("[data-submit-amount]");
  if(btn){btn.textContent="确认提交 ¥"+price+"（尾号"+tail+"）";btn.classList.add("is-armed");}
  if(confirmBox){
    confirmBox.textContent="请确认：已付款 ¥"+price+"，交易单号尾号 "+tail+"。3 秒内再点一次按钮提交。";
    confirmBox.hidden=false;
    confirmBox.scrollIntoView({behavior:"smooth",block:"center"});
  }
  if(armedTimer)clearTimeout(armedTimer);
  armedTimer=setTimeout(function(){disarm();sync();},3000);
});
sync();
})();<\/script>`;
}
__name(buyScriptHtml, "buyScriptHtml");
async function renderBuyPage(cfg, url, env = null) {
  const e = escapeHTML;
  let health = null;
  try { if (env) health = await getNodeHealth(database(env), cfg, cfg.nodes); } catch { health = null; }
  const countries = countryAvailability(cfg.nodes, health, cfg.proxyipsByCountry);
  const defaultPlan = cfg.plans[3] ? 3 : 0;
  const planIndex = url.searchParams.has("plan") ? Number(url.searchParams.get("plan")) : defaultPlan;
  const selectedPlan = Number.isInteger(planIndex) && cfg.plans[planIndex] ? planIndex : defaultPlan;
  const countryCode = String(url.searchParams.get("country") || "").trim().toUpperCase();
  const selectedCountry = countries.some((c) => c.code === countryCode) ? countryCode : "";
  const plan = cfg.plans[selectedPlan] || { label: "", traffic_gb: 0, days: 0, price_cny: "" };
  const planOptions = cfg.plans.map((p, i) => `<label class="plan-card plan-card--c${i % 7}${i === 3 ? " plan-card--hot" : ""}">${i === 3 ? '<span class="plan-badge">★ 推荐</span>' : ""}<input class="tile-input" type="radio" name="plan" value="${i}"${i === selectedPlan ? " checked" : ""} aria-label="${e(p.label)} ${p.traffic_gb}G ${p.days}天 ¥${p.price_cny}"><span class="plan-name">${e(p.label)}</span><span class="plan-traffic">${p.traffic_gb}<small> GB</small></span><span class="plan-meta">有效期 ${p.days} 天</span><span class="plan-perday">约 ¥${(p.price_cny / p.days).toFixed(2)}/天 · ¥${p.traffic_gb ? (p.price_cny / p.traffic_gb).toFixed(2) : p.price_cny}/GB</span><span class="plan-price"><small>¥</small>${p.price_cny}<small> / ${p.days}天</small></span></label>`).join("");
  const countryOptions = countryTilesHtml(countries, selectedCountry, "buy-country")
    .replaceAll('class="country-radio"', 'class="country-radio tile-input"')
    .replace('class="country-fold-chevron"', 'class="country-chevron"')
    .replace('</summary>', '</summary><div class="country-body">')
    .replace(/<\/details>$/, "</div></details>");
  const qr = `<div class="qr-grid" aria-label="选择支付方式">
      <figure class="qr-card qr-card--alipay"><h3>支付宝</h3><img src="/payment-qr/alipay.jpg" alt="支付宝收款码" onerror="this.classList.add('qr-img--error');this.alt='支付宝收款码加载失败，请联系商家'"></figure>
      <figure class="qr-card qr-card--wechat"><h3>微信支付</h3><img src="/payment-qr/wechat.jpg" alt="微信支付收款码" onerror="this.classList.add('qr-img--error');this.alt='微信支付收款码加载失败，请联系商家'"></figure>
    </div>` + (cfg.payQrUrl ? `<figure class="qr-card"><h3>备用收款码</h3><img src="${e(cfg.payQrUrl)}" alt="备用收款码" onerror="this.classList.add('qr-img--error');this.alt='备用收款码加载失败，请联系商家'"></figure>` : "");
  const turnstile = cfg.turnstileSiteKey ? `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer><\/script><div class="cf-turnstile" data-sitekey="${e(cfg.turnstileSiteKey)}"></div>` : "";
  const html = `<!doctype html><html lang="zh-CN"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>购买流量 · 全球优选节点</title>
<style>${BUY_PAGE_CSS}</style>
</head><body>
<header class="topbar"><div class="topbar-in">
<a class="brand" href="/dashboard"><span class="brand-mark" aria-hidden="true">◆</span><span>全球优选节点</span></a>
<nav class="topnav" aria-label="用户导航"><a href="/dashboard">概览</a><a href="/buy" aria-current="page">购买流量</a><a href="/dashboard/subscription">我的节点</a><a href="/dashboard/orders">我的订单</a></nav>
</div></header>
<main>
<header class="hero"><h1>购买流量</h1><p>流媒体与 AI 解锁、高速线路、国家不加价。流量与有效期自商家确认开通时起算。</p></header>
<form data-buy-form method="post" action="/buy/order" novalidate>
<div class="layout">
<section class="card step-country" aria-label="第 1 步：选择国家">
<h2 class="step-title"><span class="step-no" aria-hidden="true">1</span>选择国家</h2>
${countryOptions}
</section>
<section class="card step-plan" aria-label="第 2 步：选择套餐">
<h2 class="step-title"><span class="step-no" aria-hidden="true">2</span>选择套餐</h2>
<p class="hint">按流量与有效期选，推荐款已默认选中；价格为套餐总价。流量越大单价越低，周期越长日均越省。</p>
<div class="plan-grid" role="radiogroup" aria-label="套餐">${planOptions}</div>
</section>
<aside class="card summary" aria-label="订单摘要">
<h2>订单摘要</h2>
<div class="sum-row"><span>节点国家</span><strong class="sum-country" data-sum-country>${selectedCountry ? countryHtml(selectedCountry) : "尚未选择"}</strong></div>
<div class="sum-row"><span>套餐</span><strong data-sum-plan-text>${e(plan.label)} · ${plan.traffic_gb}G / ${plan.days}天</strong></div>
<div class="sum-row sum-total"><span>应付金额</span><strong data-pay-amount>¥${plan.price_cny}</strong></div>
<p class="sum-note">扫码时请按应付金额付款；金额与所选套餐不一致会影响商家确认。</p>
</aside>
<section class="card step-pay" aria-label="第 3 步：扫码付款">
<h2 class="step-title"><span class="step-no" aria-hidden="true">3</span>扫码付款</h2>
<p class="pay-amount">当前应付 <strong data-pay-amount>¥${plan.price_cny}</strong></p>
<p class="hint">支付宝或微信任选其一，按当前应付金额扫码。手机上长按保存图片，再到支付宝/微信扫一扫里选相册。</p>
${qr}
</section>
<section class="card step-txn" aria-label="第 4 步：填写交易单号">
<h2 class="step-title"><span class="step-no" aria-hidden="true">4</span>填写交易单号</h2>
<p class="form-error" data-form-error role="alert" hidden></p>
<label class="field">交易单号（必填）<input name="buyer_txn" inputmode="numeric" pattern=".{6,128}" title="请填写 6 位以上的交易单号" maxlength="128" autocomplete="off" required placeholder="填写微信/支付宝付款后的单号"></label>
<p class="hint">提交后进入待确认页并自动刷新，开通后自动显示节点。</p>
${turnstile}
<p class="form-confirm" data-form-confirm role="status" hidden></p>
<button class="submit" type="submit" data-submit-amount>我已付款 ¥${plan.price_cny}，提交订单</button>
<ul class="assurance"><li>✓ 提交后保留订单页，开通自动跳转</li><li>✓ 订单记录保存在本浏览器 90 天</li><li>✓ 节点异常可联系商家处理</li></ul>
</section>
</div>
</form>
<div class="trust" aria-label="服务保障">
<div class="trust-item"><strong>🚀 即时开通</strong><small>付款提交单号，商家确认后快速开通</small></div>
<div class="trust-item"><strong>🎬 流媒体解锁</strong><small>Netflix / YouTube 等流媒体流畅观看</small></div>
<div class="trust-item"><strong>🤖 AI 解锁</strong><small>ChatGPT 等 AI 服务稳定访问</small></div>
<div class="trust-item"><strong>🛡️ 售后保障</strong><small>节点异常可联系商家处理，国家不加价</small></div>
</div>
</main>
${buyScriptHtml(cfg.plans)}
</body></html>`;
  return response(html, 200, "text/html; charset=utf-8", {
    "Content-Security-Policy": "default-src 'none'; img-src 'self' data: https:; style-src 'unsafe-inline'; script-src 'unsafe-inline'" + (turnstile ? " https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com" : "") + "; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
  });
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
  // 已取消售罄：任意已知国家可下单，不因无节点/无反代/健康不通拒绝。
  const countryEntry = countryAvailability(cfg.nodes, null, cfg.proxyipsByCountry).find((c) => c.code === country);
  if (!countryEntry) throw new PublicError("请选择国家", 400);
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
      <div><dt>国家</dt><dd>${countryHtml(order.country)}</dd></div>
      ${order.buyer_txn ? `<div><dt>交易单号</dt><dd>${e(order.buyer_txn)}</dd></div>` : ""}
      <div><dt>下单时间</dt><dd>${e(formatBeijing(order.created_ms))}</dd></div>
      ${order.activated_ms ? `<div><dt>开通时间</dt><dd>${e(formatBeijing(order.activated_ms))}</dd></div>` : ""}
      <div><dt>订单号</dt><dd>${e(order.id)}</dd></div>
    </dl></section>`;
  if (order.status === "pending")
    return simplePage("订单待确认", `<section class="order-hero"><div class="order-hero-icon" aria-hidden="true">⏳</div><h2>等待商家确认收款</h2><p>请保留此页面，页面每 10 秒自动刷新；商家确认开通后将自动进入我的流量页，订单、流量与节点都在同一个页面，无需手动刷新。</p><ol class="order-timeline" aria-label="订单进度"><li class="done">✓ 已提交订单</li><li class="now">商家确认收款</li><li>开通并显示节点</li></ol></section>` + head, "'none'", "", "customer-orders", '<meta http-equiv="refresh" content="10">');
  if (order.status === "rejected")
    return simplePage("订单未通过", `<section class="order-hero"><div class="order-hero-icon" aria-hidden="true">❌</div><h2>订单未通过审核</h2><p>如有疑问请联系商家，并提供下方订单号与交易单号方便核对。</p><p style="margin-top:16px"><a class="btn" href="/buy">重新购买</a></p></section>` + head, "'none'", "", "customer-orders");
  let account = null;
  try {
    account = order.uuid ? await resolveAccount(db, cfg, order.uuid) : null;
  } catch (error) {
    throw storageError(error);
  }
  if (!account) return simplePage("订单已开通", head + `<section><div class="empty-state"><div class="empty-state-icon" aria-hidden="true">⚠️</div><h2>账号未找到</h2><p><small>请联系商家处理。</small></p></div></section>`, "'none'", "", "customer-orders");
  // 已开通直接显示流量页：订单 + 流量 + 节点一页看完，不再停留在中间页。
  // 待确认页每 10 秒自动刷新，刷新到已开通时即自动跳到流量页。
  const uuid = String(order.uuid || "").toLowerCase();
  if (!UUID_RE.test(uuid)) return simplePage("订单已开通", head + `<section><div class="empty-state"><div class="empty-state-icon" aria-hidden="true">⚠️</div><h2>账号未找到</h2><p><small>请联系商家处理。</small></p></div></section>`, "'none'", "", "customer-orders");
  if (url.searchParams.get("detail") === "1")
    return simplePage("订单详情", `<section class="order-hero"><div class="order-hero-icon" aria-hidden="true">✅</div><h2>订单已开通</h2><p>流量与节点已生效，打开流量页即可复制节点或扫码导入。</p><ol class="order-timeline" aria-label="订单进度"><li class="done">✓ 已提交订单</li><li class="done">✓ 商家已确认</li><li class="done">✓ 已开通</li></ol></section>` + head + `<section><p><a class="btn" href="/${e(uuid)}#overview">打开我的流量页</a> <a class="btn secondary" href="/${e(uuid)}#orders">返回订单记录</a></p></section>`, "'none'", "", "customer-orders");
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
    if (r.ipChanged) warn.push("IP/地区变化" + (r.binding ? "（" + countryHtml(r.binding.first_country) + "→" + countryHtml(r.binding.last_country) + "）" : ""));
    const action = r.status === "active"
      ? `<form method="post" action="users" style="display:inline"><input type="hidden" name="prefix" value="${e(prefix)}"><input type="hidden" name="action" value="rotate"><button type="submit">轮换 UUID</button></form> <form method="post" action="users" style="display:inline"><input type="hidden" name="prefix" value="${e(prefix)}"><input type="hidden" name="action" value="disable"><button type="submit" class="secondary">停用</button></form>`
      : `<form method="post" action="users" style="display:inline"><input type="hidden" name="prefix" value="${e(prefix)}"><input type="hidden" name="action" value="enable"><button type="submit">启用</button></form>`;
    return `<tr><td><code>${e(r.uuid)}</code></td><td>${countryHtml(r.country)}</td><td class="wrap col-secondary">${e(r.note || "")}</td><td class="col-secondary">${orderCounts[r.uuid] || 0}</td><td>${Number((total / GIB).toFixed(2))}G</td><td class="col-secondary">${Number((used / GIB).toFixed(2))}G</td><td>${Number((Math.max(0, total - used) / GIB).toFixed(2))}G</td><td>${e(new Date(Number(r.expires_ms)).toISOString().slice(0, 10))}</td><td><span class="status-chip status-chip--${e(r.status)}">${e(statusLabel(r.status))}</span></td><td class="col-secondary">${warn.join("；")}</td><td class="actions"><a class="detail-link" href="users/${e(r.uuid)}">详情</a> ${action}</td></tr>`;
  };
  const table = (list, label) => `<div class="table-wrap" role="region" tabindex="0" aria-label="${label}，可横向滚动"><table class="admin-users-table"><thead><tr><th class="col-secondary">UUID</th><th>国家</th><th class="col-secondary">备注</th><th class="col-secondary">订单数</th><th>额度</th><th class="col-secondary">已用</th><th>剩余</th><th>到期</th><th>状态</th><th class="col-secondary">提醒</th><th>操作</th></tr></thead><tbody>${list.map(rowHtml).join("")}</tbody></table></div>`;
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
    return `<tr><td><code>${e(r.id)}</code></td><td class="col-secondary">${r.uuid ? `<a href="users/${e(r.uuid)}"><code>${e(r.uuid)}</code></a>` : "—"}</td><td>${e(r.plan_label)} · ${r.traffic_gb}G/${r.days}天</td><td>${countryHtml(r.country)}</td><td>¥${r.amount_cny}</td><td class="wrap col-secondary">${e(r.buyer_txn || "")}</td><td><span class="status-chip status-chip--${e(r.status)}">${e(statusLabel(r.status))}</span></td><td>${e(formatBeijing(r.created_ms))}</td><td class="actions"><a class="detail-link" href="orders/${e(r.id)}">详情</a> ${action}</td></tr>`;
  };
  const table = (list, label) => `<div class="table-wrap" role="region" tabindex="0" aria-label="${label}，可横向滚动"><table class="admin-orders-table"><thead><tr><th>订单号</th><th class="col-secondary">用户</th><th>套餐</th><th>国家</th><th>金额</th><th class="col-secondary">交易单号</th><th>状态</th><th>下单时间</th><th>操作</th></tr></thead><tbody>${list.map(rowHtml).join("")}</tbody></table></div>`;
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
    warn.push("IP/地区变化（" + countryHtml(binding.first_country) + "→" + countryHtml(binding.last_country) + "）");
  const toggle = user.status === "active"
    ? `<form method="post" action="../users" style="display:inline"><input type="hidden" name="prefix" value="${e(prefix)}"><input type="hidden" name="action" value="disable"><button type="submit" class="secondary">停用</button></form>`
    : `<form method="post" action="../users" style="display:inline"><input type="hidden" name="prefix" value="${e(prefix)}"><input type="hidden" name="action" value="enable"><button type="submit">启用</button></form>`;
  const ordersHtml = orders.length
    ? `<div class="order-square-grid">${orders.map((o) => `<article class="order-square-card"><div class="order-square-head"><h3>${e(o.plan_label)} · ${o.traffic_gb}G/${o.days}天</h3><span class="status-chip status-chip--${e(o.status)}">${e(statusLabel(o.status))}</span><strong class="square-amount">¥${o.amount_cny}</strong></div><dl class="square-meta"><div><dt>国家</dt><dd>${countryHtml(o.country)}</dd></div><div><dt>下单时间</dt><dd>${e(formatBeijing(o.created_ms))}</dd></div><div><dt>订单号</dt><dd><code>${e(o.id)}</code></dd></div><div><dt>交易单号</dt><dd>${e(o.buyer_txn || "—")}</dd></div></dl><div class="square-foot"><a class="detail-link" href="../orders/${e(o.id)}">详情</a></div></article>`).join("")}</div>`
    : "<p>暂无关联订单。</p>";
  const body = `<a class="back-link" href="../users">← 返回用户与订单</a>
  <section class="admin-section"><h2>客户概览</h2><dl class="summary-strip">
    <div><dt>状态</dt><dd>${e(statusLabel(user.status))}</dd></div>
    <div><dt>剩余流量</dt><dd>${(Math.max(0, total - used) / GIB).toFixed(2)} GB</dd><dd class="sub">总 ${(total / GIB).toFixed(2)} GB · 已用 ${(used / GIB).toFixed(2)} GB</dd></div>
    <div><dt>到期时间</dt><dd>${e(formatBeijing(user.expires_ms))}</dd></div>
    <div><dt>国家</dt><dd>${countryHtml(user.country)}</dd></div>
  </dl><div class="detail-actions"><a class="btn" href="/${e(uuid)}">打开客户节点页</a></div></section>
  <section class="admin-section"><h2>客户完整信息</h2><dl class="kv-grid">
    <div><dt>UUID</dt><dd><code>${e(uuid)}</code></dd></div>
    <div><dt>状态</dt><dd>${e(statusLabel(user.status))}</dd></div>
    <div><dt>国家</dt><dd>${countryHtml(user.country)}（${e(user.country || "")}）</dd></div>
    <div><dt>备注</dt><dd>${e(user.note || "—")}</dd></div>
    <div><dt>总流量</dt><dd class="big">${(total / GIB).toFixed(2)} GB</dd><dd class="sub">${total} 字节</dd></div>
    <div><dt>已用流量</dt><dd class="big">${(used / GIB).toFixed(2)} GB</dd><dd class="sub">${used} 字节</dd></div>
    <div><dt>剩余流量</dt><dd class="big">${(Math.max(0, total - used) / GIB).toFixed(2)} GB</dd></div>
    <div><dt>到期时间</dt><dd>${e(formatBeijing(user.expires_ms))}</dd></div>
    <div><dt>创建时间</dt><dd>${user.created_ms ? e(formatBeijing(user.created_ms)) : "—"}</dd></div>
    <div><dt>订单数</dt><dd>${orders.length}</dd></div>
    <div><dt>首次 IP / 地区</dt><dd>${e(binding?.first_ip || "—")} / ${countryHtml(binding?.first_country)}</dd></div>
    <div><dt>最近 IP / 地区</dt><dd>${e(binding?.last_ip || "—")} / ${countryHtml(binding?.last_country)}</dd></div>
    <div><dt>提醒</dt><dd>${warn.join("；") || "无"}</dd></div>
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
    <div><dt>国家</dt><dd>${countryHtml(order.country)}</dd></div>
  </dl><div class="decision-actions">${decide}</div></section>` : "";
  const body = `<a class="back-link" href="../orders">← 返回用户与订单</a>
  ${decision}
  <section class="admin-section"><h2>订单完整信息</h2><dl class="kv-grid">
    <div><dt>订单号</dt><dd><code>${e(order.id)}</code></dd></div>
    <div><dt>状态</dt><dd>${e(statusLabel(order.status))}</dd></div>
    <div><dt>套餐</dt><dd>${e(order.plan_label)} · ${order.traffic_gb}G / ${order.days}天</dd></div>
    <div><dt>国家</dt><dd>${countryHtml(order.country)}（${e(order.country || "")}）</dd></div>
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
  const body = `<section class="admin-section"><h2>\u8282\u70B9\u5065\u5EB7</h2><div class="table-wrap" role="region" tabindex="0" aria-label="\u6570\u636E\u8868\u683C"><table class="admin-nodes-table"><tr><th>\u8282\u70B9</th><th>\u56FD\u5BB6</th><th>\u5065\u5EB7\u72B6\u6001</th></tr>${rows.map(({ node, row }) => `<tr><td>${flagImgHtml(node.country).replace("country-flag-img", "country-flag-inline")}${e(node.name)}</td><td>${countryHtml(node.country)}</td><td>${healthLine(row, { counts: true })}</td></tr>`).join("")}</table></div></section>`;
  return adminPage("\u8282\u70B9\u5065\u5EB7", "nodes", adminMetrics([
    ["\u8282\u70B9\u603B\u6570", rows.length],
    ["24 \u5C0F\u65F6\u5185\u6B63\u5E38", fresh.filter((r) => r.row.status === "ok").length],
    ["24 \u5C0F\u65F6\u5185\u5F02\u5E38", fresh.filter((r) => r.row.status === "fail").length]
  ]) + body, cfg, await adminCountryNotice(db, cfg));
}
__name(renderAdminNodes, "renderAdminNodes");
async function renderAdminAudit(rows, cfg, db = null) {
  const e = escapeHTML;
  const body = rows.length ? `<section class="admin-section"><h2>\u6700\u8FD1 100 \u6761\u8BB0\u5F55</h2><div class="table-wrap" role="region" tabindex="0" aria-label="\u6570\u636E\u8868\u683C"><table class="admin-audit-table"><tr><th>\u65F6\u95F4</th><th>\u4E8B\u4EF6</th><th>UUID</th><th>\u8BE6\u60C5</th><th class="col-secondary">IP</th></tr>${rows.map((r) => `<tr><td>${e(new Date(Number(r.ts)).toISOString().slice(0, 19).replace("T", " "))}</td><td>${e(r.kind)}</td><td class="col-secondary">${r.uuid ? "<code>" + e(r.uuid) + "</code>" : ""}</td><td class="wrap">${e(r.detail || "")}</td><td class="col-secondary">${e(r.ip || "")}</td></tr>`).join("")}</table></div></section>` : `<section class="admin-section"><p>\u6682\u65E0\u5BA1\u8BA1\u8BB0\u5F55\u3002</p></section>`;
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
      // 隧道出站用 effectiveConfig 的反代列表（客户所选国家自动分配、UUID 轮转顺序），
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
    country: n.country || cfg.countryCode || "",
    uri: vlessURI(cfg, host, n),
    health: healthLine(health?.get(nodeHealthKey(n)))
  }));
  const copyField = /* @__PURE__ */ __name((id, label, value, hideLabel = false) => '<div class="copy-item"><label' + (hideLabel ? ' class="sr-only"' : '') + ' for="' + e(id) + '">' + e(label) + '</label><div class="copy-row"><input id="' + e(id) + '" readonly spellcheck="false" value="' + e(value) + '"><button type="button" data-copy="' + e(id) + '" aria-label="\u590D\u5236' + e(label) + '">\u590D\u5236</button></div></div>', "copyField");
  const backupLeft = cfg.nodeRemaining ?? 0;
  const rotateHtml = !locked && account?.source === "user" && cfg.nodeTotal ? '<div class="node-rotate' + (backupLeft > 0 ? ' node-rotate--has-backup' : ' node-rotate--no-backup') + '"><div class="rotate-head"><strong>节点不顺畅？申请轮换</strong><span class="rotate-backup' + (backupLeft > 0 ? ' rotate-backup--hot' : ' rotate-backup--empty') + '" role="status">' + (backupLeft > 0 ? '备用 ' + backupLeft + ' 条 · 可轮换' : '备用 0 条 · 已用完') + '</span></div><p class="helper">轮换同时更换 UUID，旧节点链接立即作废；跳转后请收藏新页面。</p>' + ((cfg.nodeRemaining ?? 0) > 0 ? '<form class="rotate-form" method="post" action="' + e(origin + "/" + cfg.uuid + "/rotate-node") + '"><button type="submit" onclick="return confirm(this.dataset.msg)" data-msg="轮换后旧链接立即作废，确认？">申请轮换节点</button></form>' : '<p class="helper">备用节点已用完，请联系商家。</p>') + '</div>' : "";
  const nodesHtml = locked ? '<div class="locked-card"><p class="locked-icon" aria-hidden="true">🔒</p><h3>节点订阅信息已锁定</h3><p class="helper">付款开通 / 续费后显示节点订阅信息。当前状态：' + e(status) + '，开通后刷新本页即可查看节点列表与复制链接。</p><p><a class="locked-btn" href="#buy">去购买 / 续费</a> <a class="locked-btn locked-btn--ghost" href="/buy">打开购买页</a></p></div>' : nodeFields.length ? nodeFields.map(
    (f, i) => { const qr = nodeQrCard(f.name, f.uri); const copy = copyField("nuri-" + i, i === 0 ? "节点链接" : f.name, f.uri, i !== 0); if (i === 0 && rotateHtml) return '<article class="node-card node-card--wide"><div class="node-card-head"><h3>' + flagImgHtml(f.country).replace("country-flag-img", "country-flag-inline") + e(f.name) + '</h3><span class="status-pill">在线</span></div><div class="' + (qr ? "node-main" : "node-main node-main--noqr") + '">' + qr + '<div class="node-side"><div class="node-import"><h4>导入节点</h4><p class="helper">扫左侧二维码，或复制链接在客户端手动导入。</p>' + copy + f.health + '</div>' + rotateHtml + "</div></div></article>"; return '<article class="node-card"><div class="node-card-head"><h3>' + flagImgHtml(f.country).replace("country-flag-img", "country-flag-inline") + e(f.name) + '</h3><span class="status-pill">在线</span></div>' + qr + copy + f.health + "</article>"; }
  ).join("") : '<p class="helper">\u8BE5\u56FD\u5BB6\u6682\u65E0\u53EF\u7528\u8282\u70B9\uFF0C\u8BF7\u8054\u7CFB\u5546\u5BB6\u3002</p>';
  const buyCountries = buyAvailability || countryAvailability(cfg.nodes, health, cfg.proxyipsByCountry);
  const buyCountryCode = String(account?.country || "").trim().toUpperCase();
  const buySelectedCountry = buyCountries.some((c) => c.code === buyCountryCode) ? buyCountryCode : "";
  const buyDefaultPlan = (cfg.plans || [])[3] ? 3 : 0;
  const buySelectedPrice = (cfg.plans || [])[buyDefaultPlan] ? cfg.plans[buyDefaultPlan].price_cny : "";
  const buyPlanTags = ["⚡体验卡","🎬流媒体","🤖AI解锁","⭐推荐 🎬流媒体+🤖AI","⚡高速大流量","📅长效优惠","👑全年高速"];
  const buyPlanOptions = (cfg.plans || []).map((pl, i) => `<label class="plan-card${i === 3 ? " plan-card--hot" : ""}">${i === 3 ? '<span class="plan-badge">★ 推荐</span>' : ""}<input type="radio" name="plan" value="${i}"${i === buyDefaultPlan ? " checked" : ""} aria-label="${e(pl.label)} ${pl.traffic_gb}G ${pl.days}天 ¥${pl.price_cny}，约 ¥${(pl.price_cny / pl.days).toFixed(2)}/天"><span class="plan-name">${e(pl.label)}</span><span class="plan-traffic">${pl.traffic_gb}<small> GB</small></span><span class="plan-meta">有效期 ${pl.days} 天</span><span class="plan-perday">约 ¥${(pl.price_cny / pl.days).toFixed(2)}/天 · ¥${pl.traffic_gb ? (pl.price_cny / pl.traffic_gb).toFixed(2) : pl.price_cny}/GB</span><span class="plan-price"><small class="plan-currency">¥</small>${pl.price_cny}<small class="plan-days"> / ${pl.days}天</small></span></label>`).join("");
  const buyCountryOptions = countryTilesHtml(buyCountries, buySelectedCountry, "renew-country");
  const buyCountryHint = countrySoldOutHintHtml(buyCountries, buyCountryCode);
  const buyQr = `<div class="qr-grid" aria-label="选择支付方式"><article class="qr-card"><h3>支付宝</h3><img src="/payment-qr/alipay.jpg" alt="支付宝收款码" onerror="this.classList.add('qr-img--error');this.alt='支付宝收款码加载失败，请联系商家'"></article><article class="qr-card"><h3>微信支付</h3><img src="/payment-qr/wechat.jpg" alt="微信支付收款码" onerror="this.classList.add('qr-img--error');this.alt='微信支付收款码加载失败，请联系商家'"></article></div>` + (cfg.payQrUrl ? `<div class="qr qr-extra"><h3>备用收款码</h3><img src="${e(cfg.payQrUrl)}" alt="备用收款码" onerror="this.classList.add('qr-img--error');this.alt='备用收款码加载失败，请联系商家'"></div>` : "");
  const buyTurnstile = cfg.turnstileSiteKey ? `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer><\/script><div class="cf-turnstile" data-sitekey="${e(cfg.turnstileSiteKey)}"></div>` : "";
  const buySection = buyCountries.length && (cfg.plans || []).length ? `<section id="buy" aria-labelledby="buy-heading"><div class="section-heading"><div><p class="eyebrow">💳 购买流量</p><h2 id="buy-heading">续费 / 购买流量</h2></div></div><form class="checkout-form" method="post" action="/buy/order"><input type="hidden" name="renew_uuid" value="${e(account?.uuid||"")}"><div class="checkout-layout"><div class="step-block step-block--country"><h3 class="step-title"><span class="step-no">1</span>选择国家</h3><div class="country-field">${buyCountryOptions}${buyCountryHint}</div></div><div class="step-block step-block--plan"><h3 class="step-title"><span class="step-no">2</span>选择套餐</h3><div class="plan-grid">${buyPlanOptions}</div></div><aside class="checkout-summary" aria-label="订单摘要">${orderSummaryHtml(cfg.plans || [], buyDefaultPlan, Boolean(buySelectedCountry), buySelectedCountry)}</aside><div class="step-block step-block--pay"><h3 class="step-title"><span class="step-no">3</span>扫码付款</h3><p class="pay-amount">当前应付 <strong data-pay-amount>¥${buySelectedPrice}</strong></p><p class="helper">支付宝或微信任选其一，按当前应付金额扫码。手机上长按保存图片→打开支付宝/微信→扫一扫→相册。流量与有效期自商家确认开通时起算。</p>${buyQr}</div><div class="step-block step-block--txn"><h3 class="step-title"><span class="step-no">4</span>填写交易单号</h3><label class="buy-label">交易单号（必填）<input name="buyer_txn" inputmode="numeric" pattern=".{6,128}" title="请填写 6 位以上的交易单号" maxlength="128" autocomplete="off" required placeholder="填写微信/支付宝付款后的单号"></label>${buyTurnstile}<p class="form-confirm" data-form-confirm role="status" hidden></p><button class="buy-submit" type="submit" data-submit-amount>我已付款 ¥${buySelectedPrice}，提交订单</button><ul class="assurance"><li>✓ 提交后进入待确认页，开通自动显示节点</li><li>✓ 订单记录保存在本浏览器 90 天</li></ul></div></div>${checkoutScriptHtml(cfg.plans || [], nonce)}</form><div class="trust-grid trust-grid--after" aria-label="服务保障"><div class="trust-item"><span class="trust-icon" aria-hidden="true">🚀</span><span><strong>即时开通</strong><small>付款提交单号，商家确认后快速开通</small></span></div><div class="trust-item"><span class="trust-icon" aria-hidden="true">🎬</span><span><strong>流媒体解锁</strong><small>Netflix / YouTube 等流媒体流畅观看</small></span></div><div class="trust-item"><span class="trust-icon" aria-hidden="true">🤖</span><span><strong>AI 解锁</strong><small>ChatGPT 等 AI 服务稳定访问</small></span></div><div class="trust-item"><span class="trust-icon" aria-hidden="true">🛡️</span><span><strong>售后保障</strong><small>节点异常可联系商家处理，国家不加价</small></span></div></div></section>` : `<section id="buy" aria-labelledby="buy-heading"><div class="section-heading"><div><p class="eyebrow">💳 购买流量</p><h2 id="buy-heading">续费 / 购买流量</h2></div></div><p class="helper">暂无可选套餐或国家，请稍后再试或联系商家。</p></section>`;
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
      + '<dl class="order-meta-grid"><div><dt>国家</dt><dd>' + countryHtml(o.country) + '</dd></div>'
      + '<div><dt>下单</dt><dd>' + e(formatBeijing(o.created_ms)) + '</dd></div>'
      + (o.activated_ms ? '<div><dt>开通</dt><dd>' + e(formatBeijing(o.activated_ms)) + '</dd></div>' : '')
      + (o.buyer_txn ? '<div><dt>交易单号</dt><dd>' + e(o.buyer_txn) + '</dd></div>' : '')
      + '</dl><div class="order-foot"><span class="order-id">订单号 ' + e(String(o.id).slice(0, 10)) + '…' + e(String(o.id).slice(-6)) + '</span>' + action + '</div></article>';
      }).join("") + '</div>'
      : '<p class="helper">暂无订单记录。购买开通后，订单会显示在这里。</p><p><a class="locked-btn" href="#buy">去购买流量</a></p>')
    + '<p class="helper" style="margin-top:12px">订单记录保存在本浏览器 90 天；换设备请收藏本页链接。</p></section>';

  // 板块拆分：概览 = 主指标 + 决策栏；页头只做身份识别；公告无内容不占位。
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
    + '<div><dt>节点国家</dt><dd>' + countryHtml(cfg.countryCode || cfg.country) + '</dd></div></dl>'
    + '<p class="next-note">' + e(nextAction.note) + '</p><a class="next-cta" href="' + nextAction.href + '">' + e(nextAction.label) + '</a>'
    + '<a class="next-link" href="' + nextAction.altHref + '">' + e(nextAction.altLabel) + '</a></aside></div></section>';
  const headerHtml = '<header class="topbar"><a class="brand" href="#overview">全球优选节点</a><nav aria-label="用户导航"><a href="#overview">概览</a><a href="#buy">购买流量</a><a href="#nodes">我的节点</a><a href="#orders">我的订单</a></nav></header>'
    + '<header class="panel-header page-header"><div class="page-brand"><span class="brand-logo" aria-hidden="true">🌐</span><div><p class="eyebrow">全球优选节点 · 服务面板</p><h1>' + countryHtml(cfg.countryCode || cfg.country) + '</h1></div><span class="' + statusClass + '">' + e(status) + '</span></div><div class="header-side">' + capBadges + '</div></header>'
    + (cfg.announcement ? '<aside class="announcement" aria-label="服务公告"><strong>公告</strong><p>' + e(cfg.announcement) + '</p></aside>' : '');
  const nodesSummary = locked ? e(status) : nodeFields.length + ' 条节点' + (account?.source === "user" && cfg.nodeTotal ? ' · <span class="backup-highlight' + (backupLeft > 0 ? '' : ' backup-highlight--empty') + '">' + (backupLeft > 0 ? '备用 ' + backupLeft + ' 条可用' : '备用 0 条') + '</span>' : '');
  const nodesHeadingHtml = '<section id="nodes" aria-labelledby="nodes-heading"><div class="section-heading"><div><p class="eyebrow">📡 节点列表</p><h2 id="nodes-heading">直接节点</h2></div><div class="nodes-head-side"><span class="nodes-summary">' + nodesSummary + '</span><p class="section-lead">按账号国家生成，请像密码一样保管。</p></div></div><div class="node-grid">';
  const v48Css = ""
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
    "main{max-width:1080px}section{padding:22px;margin:16px 0}.topbar{padding:12px 16px;margin-bottom:14px}.announcement{padding:12px 16px;margin-bottom:14px}.panel-header{margin-bottom:14px}.cap-row{margin-bottom:14px;gap:8px}.section-heading{align-items:center;margin-bottom:16px}.section-lead{text-align:right}.stats-grid{gap:14px;margin:0}.stat-card{display:flex;flex-direction:column;justify-content:center;min-height:96px;padding:16px 18px}.stat-card strong{margin-top:6px;line-height:1.2}.usage-progress{margin:16px 0 8px}.node-card,.subscription-card{padding:18px}.node-card h3{margin-bottom:14px;font-size:1.05rem}.node-main{grid-template-columns:300px minmax(0,1fr);gap:20px;align-items:stretch}.node-main .node-qr{margin:0;height:100%;display:flex;flex-direction:column;justify-content:center}.node-side{display:flex;flex-direction:column;gap:14px;min-width:0}.node-side .copy-item{margin-top:0}.node-side .health-line{margin:0;padding:10px 14px;border:1px solid #e1e8f0;border-radius:12px;background:#f8fafc;font-size:.86rem;line-height:1.55}.copy-row input{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.8rem}.order-list{display:flex;flex-direction:column;gap:12px}.order-card{padding:16px 18px}.order-card h3{margin-bottom:10px}.order-meta{gap:8px 20px;line-height:1.6}.order-detail-link{display:inline-flex;align-items:center;min-height:38px;padding:7px 16px;border-radius:999px;background:#eff6ff;border:1px solid #bfdbfe;color:#2563eb;text-decoration:none;font-weight:700;font-size:.9rem;white-space:nowrap}.order-detail-link:hover{background:#dbeafe}.trust-grid,.plan-grid{align-items:stretch}.trust-item,.plan-card{height:100%}.buy-label{margin-top:16px}.buy-submit{margin-top:18px}@media(max-width:760px){section{padding:18px}.section-heading{align-items:flex-start}.section-lead{text-align:left}.node-main{grid-template-columns:1fr}.node-main .node-qr{max-width:340px;margin:0 auto;width:100%;height:auto}.stat-card{min-height:84px}}@media(prefers-color-scheme:dark){.node-side .health-line{background:#1a2440;border-color:#334155}.order-detail-link{background:#1e1b4b;border-color:#4338ca;color:#a5b4fc}.order-detail-link:hover{background:#24305a}}",
    "main{max-width:1120px;display:flex;flex-direction:column;gap:24px;padding-bottom:48px}.topbar{margin:0}.announcement{margin:0}section{margin:0;padding:24px 26px;scroll-margin-top:16px}.page-header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:16px;margin:0;padding:2px 2px 6px}.page-brand{display:flex;align-items:center;gap:14px;min-width:0;flex-wrap:wrap}.brand-logo{width:48px;height:48px;flex:none;display:grid;place-items:center;font-size:24px;line-height:1}.page-brand h1{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:0}.header-side{display:flex;flex-direction:column;align-items:flex-end;gap:10px}.cap-row{margin:0;justify-content:flex-end}.stats-grid{grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:14px}.stat-card{padding:16px 18px}.stat-card span{font-size:.72rem;font-weight:700;letter-spacing:.05em}.stat-card strong{font-size:1.5rem}.node-grid{grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));gap:18px}.node-card{padding:20px}.node-card-head{display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:16px}.node-card-head h3{margin:0;font-size:1rem}.node-main{grid-template-columns:280px minmax(0,1fr);gap:20px}.two-col{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:24px;align-items:start}.two-col>section{margin:0;min-width:0}.two-col .plan-grid,.two-col .trust-grid,.two-col .qr-grid{grid-template-columns:repeat(2,minmax(0,1fr))}@media(max-width:900px){.two-col{grid-template-columns:1fr}}@media(max-width:760px){main{gap:18px}section{padding:20px 18px}.header-side{align-items:flex-start}.cap-row{justify-content:flex-start}.node-main{grid-template-columns:1fr}.two-col .plan-grid,.two-col .trust-grid,.two-col .qr-grid{grid-template-columns:1fr}.brand-logo{width:42px;height:42px;font-size:21px}.stat-card strong{font-size:1.3rem}}@media(max-width:560px){main{gap:16px}}",
    ".checkout-layout{display:grid;grid-template-columns:minmax(0,1.55fr) minmax(300px,.95fr);gap:24px;align-items:start}.checkout-main{min-width:0}.checkout-side{position:sticky;top:84px;min-width:0;padding:22px;border:1.5px solid #2563eb;border-radius:20px;background:#eff6ff}.checkout-side .qr-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin:14px 0}.checkout-side .qr-card{padding:12px;background:#fff}.checkout-side .buy-submit{width:100%;min-height:52px}.step-block{margin:0 0 26px}.step-block:last-child{margin-bottom:0}.step-title{display:flex;align-items:center;gap:10px;margin:0 0 14px;font-size:1.02rem}.step-no{flex:none;display:grid;place-items:center;width:28px;height:28px;border-radius:50%;background:linear-gradient(135deg,#2563eb,#7c3aed);color:#fff;font-size:.85rem;font-weight:800}.plan-grid{grid-template-columns:repeat(3,minmax(0,1fr))}.plan-card{flex-direction:column;gap:6px;padding:20px 18px 16px}.plan-card input{position:absolute;top:14px;right:14px;margin:0;width:18px;height:18px}.plan-name{font-size:.95rem;font-weight:750;padding-right:26px}.plan-traffic{font-size:1.7rem;font-weight:850;letter-spacing:-.03em;line-height:1.1}.plan-traffic small{font-size:.85rem;font-weight:650;color:#526273}.plan-meta{color:#526273;font-size:.85rem;font-weight:500}.plan-price{margin-top:auto;padding-top:10px;font-size:1.35rem;font-weight:850;color:#2563eb}.plan-price small{font-size:.8rem;font-weight:600;color:#526273}.trust-grid{grid-template-columns:repeat(4,minmax(0,1fr))}.assurance{margin:14px 0 0;padding:0;list-style:none;color:#526273;font-size:.85rem;line-height:1.9}.quick-actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:16px}.quick-actions a{display:inline-flex;align-items:center;min-height:44px;padding:10px 18px;border-radius:12px;background:linear-gradient(135deg,#2563eb,#7c3aed);color:#fff;text-decoration:none;font-weight:700}.quick-actions a.ghost{background:#fff;color:#2563eb;border:1px solid #bfdbfe}@media(max-width:1080px){.trust-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(max-width:900px){.checkout-layout{grid-template-columns:1fr}.checkout-side{position:static}.plan-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(max-width:560px){.plan-grid,.trust-grid{grid-template-columns:1fr}.checkout-side .qr-grid{grid-template-columns:1fr}}@media(prefers-color-scheme:dark){.checkout-side{background:#1e1b4b;border-color:#4338ca}.checkout-side .qr-card{background:#111a2e}.plan-price{color:#a5b4fc}.plan-traffic small,.plan-meta,.plan-price small,.assurance{color:#94a3b8}.quick-actions a.ghost{background:#1a2440;border-color:#334155;color:#a5b4fc}}",
    "main{max-width:1120px;gap:18px;padding-bottom:44px}section{padding:22px 24px;border-radius:16px;box-shadow:0 4px 16px #17243708}.section-heading{align-items:flex-start;margin-bottom:14px}.section-lead{max-width:38ch;text-align:left;font-size:.88rem;line-height:1.55}.quick-actions{gap:8px;margin-top:14px}.quick-actions a{min-height:40px;padding:8px 16px;border-radius:10px;font-size:.92rem}.stats-grid{gap:12px}.stat-card{min-height:88px;padding:14px 16px}.trust-grid{grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:0 0 18px}.trust-item{padding:13px;gap:10px;border-radius:12px;box-shadow:none}.trust-item .trust-icon{width:36px;height:36px;font-size:16px;border-radius:10px;box-shadow:none}.trust-item strong{font-size:.9rem}.trust-item small{font-size:.8rem}.checkout-layout{grid-template-columns:minmax(0,1.5fr) minmax(300px,.9fr);gap:20px}.checkout-side{padding:20px;border:1px solid #cbd5e1;border-radius:16px;background:#f8fafc}.checkout-side .buy-submit{min-height:48px}.step-block{margin:0 0 22px}.step-title{margin-bottom:12px;font-size:1rem}.step-no{width:26px;height:26px;font-size:.8rem}.plan-grid{grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin:0}.plan-card{padding:16px 16px 14px;border-radius:14px}.plan-traffic{font-size:1.45rem}.plan-price{font-size:1.2rem;padding-top:8px}.country-field{max-width:520px}.country-label{display:flex;align-items:baseline;justify-content:space-between;gap:12px;flex-wrap:wrap;margin:0 0 8px}.country-label label{margin:0;font-size:.92rem;font-weight:700}.country-label span{color:#64748b;font-size:.82rem;font-weight:500}.country-select{display:block;width:100%;min-height:52px;padding:12px 40px 12px 14px;border:1.5px solid #94a3b8;border-radius:12px;background:#fff;color:#172437;font:inherit;font-size:1.05rem;font-weight:650;line-height:1.35;cursor:pointer}.country-select:invalid{color:#64748b;font-weight:600}.country-select:focus{outline:none;border-color:#2563eb;box-shadow:0 0 0 3px #bfdbfe}.order-card{padding:16px 18px;border-radius:12px;background:#fff}.order-card h3{margin-bottom:8px;font-size:.98rem}.order-meta{gap:4px 18px;font-size:.88rem;line-height:1.6}.node-card{padding:16px}.node-main{gap:18px}@media(max-width:1080px){.trust-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(max-width:900px){.checkout-layout{grid-template-columns:1fr}.checkout-side{position:static}.plan-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(max-width:760px){section{padding:18px}.section-heading{flex-direction:column;gap:6px}.country-field{max-width:none}}@media(max-width:560px){.plan-grid,.trust-grid{grid-template-columns:1fr}}@media(prefers-color-scheme:dark){.checkout-side{background:#111a2e;border-color:#334155}.country-select{background:#111a2e;border-color:#475569;color:#f1f5f9}.country-select:invalid{color:#94a3b8}.country-label span{color:#94a3b8}.order-card{background:#111a2e}}",
    v48Css,
    ""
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
    ""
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
    ""
    + ".backup-highlight{padding:3px 10px;background:#fffbeb;border:1px solid #fde68a;color:#92400e;font-size:.85rem;font-weight:700;box-shadow:none;animation:none}"
    + ".backup-highlight::before,.rotate-backup--hot::before{width:6px;height:6px;background:#d97706;box-shadow:none;animation:none}"
    + ".rotate-backup--hot{padding:5px 12px;background:#fffbeb;border:1px solid #fde68a;color:#92400e;font-size:.85rem;font-weight:700;box-shadow:none;animation:none}"
    + ".node-rotate--has-backup{border:1px solid #fde68a;border-left:3px solid #f59e0b;background:#fffdf5;box-shadow:none}"
    + ".backup-highlight--empty{background:#f1f5f9;border-color:#e2e8f0;color:#64748b}.backup-highlight--empty::before{background:#94a3b8}"
    + "@media(prefers-color-scheme:dark){.backup-highlight,.rotate-backup--hot{background:rgb(120 53 15/.35);border-color:rgb(146 64 14/.6);color:#fcd34d}.backup-highlight::before,.rotate-backup--hot::before{background:#f59e0b}.node-rotate--has-backup{background:#111a2e;border-color:#334155;border-left:3px solid #b45309}.backup-highlight--empty{background:rgb(51 65 85/.5);border-color:#334155;color:#94a3b8}.backup-highlight--empty::before{background:#64748b}}",
    "\n@media(max-width:760px){\nhtml,body{overflow-x:hidden}\n.topbar{flex-direction:column;align-items:stretch;gap:10px}\n.topbar nav,.topnav{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px;width:100%}\n.topbar nav a,.topnav a{display:flex;align-items:center;justify-content:center;text-align:center;white-space:nowrap;padding:9px 2px;font-size:.85rem;min-height:40px}\nmain{width:calc(100% - 20px);max-width:100%}\nsection{padding:16px 14px}\n.section-heading,.panel-header,.page-header{flex-direction:column;align-items:flex-start;gap:8px}\n.section-lead{text-align:left;max-width:none}\n.stats-grid,.overview-layout,.checkout-layout,.two-col,.node-main,.node-grid,.copy-grid{grid-template-columns:minmax(0,1fr)}\n.plan-grid{grid-template-columns:repeat(2,minmax(0,1fr))}\n.trust-grid,.metric-grid,.kv-grid{grid-template-columns:repeat(2,minmax(0,1fr))}\n.qr-grid,.checkout-side .qr-grid{grid-template-columns:repeat(2,minmax(0,1fr))}\n.checkout-side{position:static}\n.country-banner{grid-template-columns:minmax(0,1fr)}\n.country-field{max-width:none}\n.steps{flex-wrap:wrap;justify-content:flex-start}\ntable{display:block;overflow-x:auto;max-width:100%}\ninput,select,button{max-width:100%}\n.copy-row{flex-direction:column}.copy-row button{width:100%}\n.quick-actions a{flex:1 1 100%;justify-content:center}\n.order-meta,.order-head,.orders-head-side{flex-wrap:wrap}\nimg{max-width:100%;height:auto}\n}\n@media(max-width:420px){\n.plan-grid,.trust-grid,.metric-grid,.kv-grid,.qr-grid,.checkout-side .qr-grid{grid-template-columns:minmax(0,1fr)}\n.topbar nav a,.topnav a{font-size:.8rem}\n.overview-orbs{gap:10px}.orb{width:min(140px,42vw)}\n}\n",
    "\n.country-banner{grid-template-columns:minmax(0,1fr);align-items:start}\n.country-banner .step-hint{grid-column:1}\n.country-banner .country-field{grid-column:1;grid-row:auto;max-width:none;width:100%}\n.country-label-title{font-size:.92rem;font-weight:700}\n.country-grid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:10px}\n.country-tile-wrap{position:relative;display:block;min-width:0}\n.country-radio{position:absolute;inset:0;width:100%;height:100%;margin:0;opacity:0;cursor:pointer}\n.country-tile{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;min-height:76px;height:100%;box-sizing:border-box;padding:10px 6px;border:1.5px solid #cbd5e1;border-radius:14px;background:#ffffff;color:#0f172a;text-align:center;cursor:pointer;transition:border-color .15s,box-shadow .15s,background .15s}\n.country-tile:hover{border-color:#93c5fd}\n.country-flag{position:relative;display:inline-flex;align-items:center;justify-content:center;width:24px;height:18px;font-size:1.45rem;line-height:1.15}\n.country-flag-img{position:absolute;inset:0;width:24px;height:18px;object-fit:cover;border-radius:3px;box-shadow:0 0 0 1px rgb(15 23 42/.12)}\n.country-flag-emoji{font-size:1rem;line-height:1}\n.country-flag-inline{display:inline-block;width:24px;height:18px;object-fit:cover;border-radius:3px;vertical-align:-3px;margin-right:6px}\n.country-search-label{display:block;margin-top:10px}\n.country-search{width:100%;min-height:44px;box-sizing:border-box;padding:10px 12px;border:1.5px solid #cbd5e1;border-radius:12px;font-size:16px}\n.country-search-none{margin:10px 0 0}\n.country-name{font-size:.95rem;font-weight:750;line-height:1.25;overflow-wrap:anywhere}\n.country-code{font-size:.72rem;font-weight:650;letter-spacing:.06em;color:#64748b}\n.country-radio:checked + .country-tile{border-color:#2563eb;background:#eff6ff;box-shadow:0 0 0 3px rgb(37 99 235/.18)}\n.country-radio:focus-visible + .country-tile{outline:3px solid rgb(79 70 229/.35);outline-offset:2px}\n@media(max-width:900px){.country-grid{grid-template-columns:repeat(4,minmax(0,1fr))}}\n@media(max-width:760px){.country-grid{grid-template-columns:repeat(3,minmax(0,1fr));gap:8px}.country-tile{min-height:70px;padding:8px 4px}.country-name{font-size:.88rem}}\n@media(prefers-color-scheme:dark){.country-tile{background:#111a2e;border-color:#334155;color:#f1f5f9}.country-code{color:#94a3b8}.country-radio:checked + .country-tile{border-color:#60a5fa;background:#1e3a8a}}\n.country-fold{border:1.5px solid #cbd5e1;border-radius:14px;background:#ffffff;padding:0 14px 14px}\n.country-fold-summary{min-height:52px;display:flex;align-items:center;gap:10px;cursor:pointer;font-weight:700;list-style:none}\n.country-fold-summary::-webkit-details-marker{display:none}\n.country-fold-title{flex:none}\n.country-selected{margin-left:auto;display:inline-flex;align-items:center;gap:8px;font-weight:700}\n.country-fold-chevron{flex:none;display:inline-grid;place-items:center;width:40px;height:40px;border-radius:50%;background:#eff6ff;color:#2563eb;font-size:28px;font-weight:900;line-height:1;box-shadow:inset 0 0 0 1px rgb(37 99 235/.18);transition:transform .2s ease,background .2s ease}\n.country-fold[open] .country-fold-chevron{transform:rotate(180deg)}\n.country-fold .country-search-label{margin-top:2px}\n.country-fold .country-grid{margin-top:10px}\n@media(prefers-color-scheme:dark){.country-fold{background:#111a2e;border-color:#334155}.country-fold-chevron{background:#1e3a8a;color:#bfdbfe}}\n",
    '\\n/* 布局重构：单列流程、摘要归属套餐、手机优先 */\\n:root{--input-font-size:16px;--control-radius:12px;--card-radius:16px;--space:16px}\\n.topbar{flex-wrap:wrap;height:auto;max-height:none;overflow:visible}\\n.topbar nav,.topnav{flex-wrap:wrap}\\n.checkout-layout{display:grid;grid-template-columns:minmax(0,1fr);gap:20px;align-items:start}\\n.step-block--country{grid-area:country}.step-block--plan{grid-area:plan}.checkout-summary{grid-area:summary;min-width:0}.step-block--pay{grid-area:pay}.step-block--txn{grid-area:txn}\\n.checkout-layout{grid-template-areas:"country" "plan" "summary" "pay" "txn"}\\n.checkout-summary .order-summary{margin:0}\\n@media(min-width:1080px){.checkout-layout{grid-template-columns:minmax(0,1fr) 320px;grid-template-areas:"country summary" "plan summary" "pay summary" "txn summary"}.checkout-summary{position:sticky;top:16px}}\\n@media(max-width:1079px){.checkout-summary{position:static}}\\n.plan-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}\\n@media(max-width:900px){.plan-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}\\n@media(max-width:560px){.plan-grid{grid-template-columns:minmax(0,1fr)}}\\n.qr-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}\\n.qr-card{min-width:0;overflow:hidden}\\n.qr-card img,.qr img{max-width:100%;height:auto}\\n.qr-img--error{display:grid;place-items:center;min-height:160px;background:var(--bg-subtle);color:var(--text-muted);font-size:.9rem;text-align:center}\\n@media(max-width:560px){.qr-grid{grid-template-columns:minmax(0,1fr)}}\\n.pay-amount{font-size:1.05rem;margin:0 0 10px}\\n.pay-amount strong{font-size:1.6rem;color:var(--primary)}\\n.country-more-fold{margin-top:14px}\\n.country-more-fold summary{min-height:44px;display:flex;align-items:center;cursor:pointer;font-weight:700;color:var(--text-secondary)}\\n.country-grid--more{margin-top:10px}\\n.country-none{color:var(--text-secondary)}\\n.step-block--txn button[type=submit],.step-block--txn .buy-submit{width:100%;min-height:52px;font-size:1rem;border-radius:var(--control-radius)}\\n@media(max-width:760px){input,select,textarea{font-size:var(--input-font-size)}.topbar nav,.topnav{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px;width:100%}}\\n.admin .table-wrap{overflow-x:auto;max-width:100%}\\n.admin thead th{position:static}\\n.admin .status-chip{border-radius:var(--radius-full)}\\n.admin button,.admin .detail-link{border-radius:var(--control-radius)}\\n@media(max-width:760px){.admin .col-secondary{display:none}.admin table{min-width:0;width:100%}.admin th,.admin td{white-space:normal;overflow-wrap:anywhere;padding:9px 8px}.admin code{word-break:break-all}}\\n',
    "\n/* v69 点击区域放大（用户反馈选择点太小）：国家折叠整行/格子/套餐/按钮/导航同步放大，手机2列不挤小格 */\nhtml,body{max-width:100%;overflow-x:hidden}\n.country-fold{padding:0 14px 16px}\n.country-fold-summary{display:flex;align-items:center;flex-wrap:wrap;gap:8px 12px;width:calc(100% + 28px);margin:0 -14px;padding:12px 14px;min-height:64px;box-sizing:border-box;font-size:16px;line-height:1.4;cursor:pointer}\n.country-fold-title{font-size:16px}\n.country-selected{font-size:16px;min-width:0;overflow-wrap:anywhere}\n.country-fold-chevron{flex:none;display:inline-grid;place-items:center;width:40px;height:40px;border-radius:50%;background:#eff6ff;color:#2563eb;font-size:28px;font-weight:900;line-height:1;box-shadow:inset 0 0 0 1px rgb(37 99 235/.18);transition:transform .2s ease,background .2s ease}\n.country-search-label{display:block;margin:12px 0}\n.country-search{width:100%;height:52px;min-height:52px;box-sizing:border-box;padding:12px 16px;font-size:16px}\n.country-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}\n.country-tile-wrap{min-width:0}\n.country-tile{display:flex;min-height:88px;height:100%;box-sizing:border-box;padding:16px 10px;gap:6px;cursor:pointer}\n.country-flag{flex:none;width:32px;height:24px}\n.country-flag-img{width:32px;height:24px}\n.country-flag-emoji{font-size:24px;line-height:1}\n.country-flag-inline{width:32px;height:24px;vertical-align:-6px}\n.country-name{font-size:16px;line-height:1.35;overflow-wrap:anywhere;word-break:break-word}\n.country-code{font-size:13px}\n@media(max-width:900px){.country-grid{grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}}\n@media(max-width:640px){.country-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.country-tile{min-height:88px;padding:16px 8px}.country-name{font-size:16px}}\n.plan-grid{gap:14px}\n.plan-card{min-height:132px;padding:22px 20px 18px;gap:8px;cursor:pointer}\n.plan-card input{width:22px;height:22px;flex:none}\n.plan-name{font-size:17px}\nbutton,.btn,.locked-btn{min-height:48px;padding:12px 22px;font-size:16px}\n.detail-link,.order-detail-link,.quick-actions a{display:inline-flex;align-items:center;justify-content:center;min-height:48px;padding:10px 18px;font-size:15px}\n.topnav a,.topbar nav a{display:inline-flex;align-items:center;min-height:48px;padding:10px 16px;font-size:15px}\n.brand,.topbar .brand{display:inline-flex;align-items:center;min-height:48px;padding:6px 4px}\n.admin-nav a{min-height:48px;padding:12px 14px;font-size:15px}\ninput:not([type=hidden]):not([type=radio]):not([type=checkbox]),select,textarea,.buy-label input,.buy-label select,.copy-row input{min-height:52px;padding:12px 14px;font-size:16px}\ninput[type=radio],input[type=checkbox]{width:20px;height:20px}\n.country-radio{width:100%;height:100%}\n.plan-card input[type=radio]{width:22px;height:22px}\ndetails summary,.country-more-fold summary{min-height:48px;font-size:16px}\n.country-more-fold summary{display:flex;align-items:center;padding:8px 4px}\n.step-block--txn button[type=submit],.step-block--txn .buy-submit,.buy-submit,button[type=submit]{min-height:56px;padding:14px 24px;font-size:17px}\n.copy-row button,.rotate-form button{min-height:52px;padding:12px 20px;font-size:16px}\n.admin form button,.admin button,button.reminder-dismiss-btn,.reminder-dismiss-btn{min-height:48px;padding:10px 18px;font-size:15px}\n.admin .detail-link{min-height:48px}\n@media(max-width:760px){\n.topbar nav,.topnav{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;width:100%}\n.topnav a,.topbar nav a{display:flex;align-items:center;justify-content:center;min-height:48px;padding:10px 4px;font-size:15px;text-align:center;white-space:normal;overflow-wrap:anywhere}\n.admin-nav{display:flex;flex-direction:row;flex-wrap:wrap}\n.admin-nav a{width:auto;min-height:48px;padding:12px 16px}\nmain{width:calc(100% - 20px);max-width:100%}\nsection{padding:18px 14px}\n.plan-card{min-height:120px;padding:20px 18px 16px}\n.country-fold-summary{min-height:64px;font-size:16px}\n}\n\n/* v70 整块选择面：去掉radio小圆点，整个方块可点，选中整块高亮+右上角对勾 */\n.country-tile{position:relative}\n.country-radio{position:absolute;inset:0;width:100%;height:100%;margin:0;opacity:0;appearance:none;-webkit-appearance:none;cursor:pointer;z-index:1}\n.country-radio:checked + .country-tile{border:2px solid #2563eb;background:#eff6ff;box-shadow:0 0 0 3px rgb(37 99 235/.18)}\n.country-radio:checked + .country-tile::after{content:\"✓\";position:absolute;top:6px;right:6px;width:24px;height:24px;border-radius:50%;background:#2563eb;color:#fff;display:grid;place-items:center;font-size:15px;font-weight:800;line-height:1;pointer-events:none}\n.country-radio:focus-visible + .country-tile{outline:3px solid rgb(79 70 229/.45);outline-offset:2px}\n.plan-card{position:relative;cursor:pointer}\n.plan-card input[type=radio]{position:absolute;inset:0;width:100%;height:100%;margin:0;opacity:0;appearance:none;-webkit-appearance:none;cursor:pointer;z-index:1}\n.plan-card:has(input[type=radio]:checked){border:2px solid #2563eb;background:#eff6ff;box-shadow:0 0 0 3px rgb(37 99 235/.18)}\n.plan-card:has(input[type=radio]:checked)::after{content:\"✓\";position:absolute;top:10px;right:10px;width:26px;height:26px;border-radius:50%;background:#2563eb;color:#fff;display:grid;place-items:center;font-size:16px;font-weight:800;line-height:1;pointer-events:none;z-index:2}\n.plan-card:has(input[type=radio]:focus-visible){outline:3px solid rgb(79 70 229/.45);outline-offset:2px}\n.plan-card .plan-name{padding-right:34px}\n@media(prefers-color-scheme:dark){.country-radio:checked + .country-tile{border-color:#60a5fa;background:#1e3a8a}.plan-card:has(input[type=radio]:checked){border-color:#60a5fa;background:#1e3a8a}}\n",
    "\n/* v71 \u65b9\u5757\u7f8e\u5316\uff1a\u5706\u89d216\u3001\u67d4\u548c\u9634\u5f71\u3001hover\u4e0a\u6d6e\u3001\u9009\u4e2d\u6e10\u53d8+\u5bf9\u52fe\u5fbd\u7ae0\uff0c\u6298\u53e0/\u641c\u7d22/\u6309\u94ae\u7edf\u4e00\u8bbe\u8ba1\u8bed\u8a00 */\n.country-tile,.plan-card{border-radius:16px;border:1px solid #e2e8f0;background:linear-gradient(180deg,#ffffff,#f8fafc);box-shadow:0 1px 2px rgb(15 23 42/.04),0 10px 22px -14px rgb(15 23 42/.22);transition:transform .18s ease,box-shadow .18s ease,border-color .18s ease,background .18s ease}\n.country-tile:hover,.plan-card:hover{transform:translateY(-2px);border-color:#93c5fd;background:linear-gradient(180deg,#ffffff,#eff6ff);box-shadow:0 2px 4px rgb(15 23 42/.05),0 18px 30px -16px rgb(37 99 235/.4)}\n.country-tile:active,.plan-card:active{transform:translateY(0) scale(.99)}\n.country-radio:checked + .country-tile,.plan-card:has(input[type=radio]:checked){border:1px solid #2563eb;background:linear-gradient(160deg,#eff6ff,#dbeafe);box-shadow:0 0 0 2px rgb(37 99 235/.55),0 18px 30px -16px rgb(37 99 235/.5)}\n.country-radio:checked + .country-tile::after,.plan-card:has(input[type=radio]:checked)::after{background:linear-gradient(135deg,#2563eb,#4f46e5);box-shadow:0 0 0 2px #ffffff,0 8px 14px -4px rgb(37 99 235/.55)}\n.country-flag-img,.country-flag-inline{border-radius:6px;box-shadow:0 1px 3px rgb(15 23 42/.25),0 0 0 1px rgb(15 23 42/.08)}\n.country-name{font-weight:800;letter-spacing:.01em}\n.country-code{font-size:12px;font-weight:700;letter-spacing:.14em;color:#94a3b8}\n.plan-card--hot{border-color:#c4b5fd;background:linear-gradient(160deg,#ffffff,#f5f3ff)}\n.plan-badge{padding:4px 12px;border-radius:999px;background:linear-gradient(135deg,#f59e0b,#ef4444);box-shadow:0 8px 16px -6px rgb(239 68 68/.55);letter-spacing:.08em}\n.plan-price{font-size:1.65rem;font-weight:900;letter-spacing:-.02em;font-variant-numeric:tabular-nums}\n.plan-name{font-weight:800}\n.country-fold{border:1px solid #e2e8f0;border-radius:16px;background:linear-gradient(180deg,#ffffff,#f8fafc);box-shadow:0 1px 2px rgb(15 23 42/.04),0 10px 22px -14px rgb(15 23 42/.2)}\n.country-search{border:1px solid #e2e8f0;border-radius:14px;background:#ffffff;box-shadow:inset 0 1px 3px rgb(15 23 42/.06);transition:border-color .18s ease,box-shadow .18s ease}\n.country-search:focus{outline:none;border-color:#2563eb;box-shadow:0 0 0 3px rgb(37 99 235/.18)}\n.buy-submit,button[type=submit]{border-radius:14px;box-shadow:0 12px 24px -10px rgb(37 99 235/.6);transition:transform .18s ease,box-shadow .18s ease,filter .18s ease}\n.buy-submit:hover,button[type=submit]:hover{transform:translateY(-1px);filter:brightness(1.06);box-shadow:0 16px 28px -10px rgb(37 99 235/.65)}\n@media(prefers-color-scheme:dark){.country-tile,.plan-card{border-color:#1e293b;background:linear-gradient(180deg,#16213a,#111a2e);box-shadow:0 1px 2px rgb(0 0 0/.3),0 12px 24px -14px rgb(0 0 0/.6)}.country-tile:hover,.plan-card:hover{border-color:#3b82f6;background:linear-gradient(180deg,#1a2745,#14213d)}.country-radio:checked + .country-tile,.plan-card:has(input[type=radio]:checked){border-color:#60a5fa;background:linear-gradient(160deg,#1e3a8a,#172554);box-shadow:0 0 0 2px rgb(96 165 250/.6),0 18px 30px -16px rgb(37 99 235/.55)}.country-radio:checked + .country-tile::after,.plan-card:has(input[type=radio]:checked)::after{box-shadow:0 0 0 2px #111a2e,0 8px 14px -4px rgb(37 99 235/.7)}.country-code{color:#7d8da6}.plan-card--hot{border-color:#5b21b6;background:linear-gradient(160deg,#1e1b4b,#111a2e)}.country-fold{border-color:#1e293b;background:linear-gradient(180deg,#16213a,#111a2e)}.country-search{border-color:#334155;background:#0b1220;color:#f1f5f9;box-shadow:inset 0 1px 3px rgb(0 0 0/.4)}}\n@media(prefers-reduced-motion:reduce){.country-tile,.plan-card,.country-search,.buy-submit,button[type=submit]{transition:none}.country-tile:hover,.plan-card:hover,.buy-submit:hover,button[type=submit]:hover{transform:none}}\n",
    "\n/* v73 套餐美化：圆角18、渐变底、价格突出、每天多少钱、推荐款强化 */\n.plan-grid{gap:16px;padding-top:12px;align-items:stretch}\n.plan-card{display:flex;flex-direction:column;gap:4px;min-height:196px;height:100%;box-sizing:border-box;padding:24px 20px 20px;border-radius:18px;border:1px solid #e2e8f0;background:linear-gradient(165deg,#ffffff,#f8fafc);box-shadow:0 1px 2px rgb(15 23 42/.04),0 14px 28px -18px rgb(15 23 42/.28);transition:transform .18s ease,box-shadow .18s ease,border-color .18s ease,background .18s ease}\n.plan-card:hover{transform:translateY(-4px);border-color:#93c5fd;background:linear-gradient(165deg,#ffffff,#eff6ff);box-shadow:0 4px 8px rgb(15 23 42/.05),0 24px 38px -18px rgb(37 99 235/.45)}\n.plan-card:active{transform:translateY(-1px) scale(.99)}\n.plan-name{font-size:17px;font-weight:800;letter-spacing:.02em;color:#0f172a;padding-right:36px}\n.plan-traffic{font-size:2.15rem;font-weight:900;line-height:1.08;letter-spacing:-.03em;color:#0f172a;font-variant-numeric:tabular-nums}\n.plan-traffic small{font-size:.95rem;font-weight:750;color:#2563eb;letter-spacing:.02em}\n.plan-meta{font-size:14px;font-weight:600;color:#64748b}\n.plan-perday{align-self:flex-start;margin-top:8px;padding:4px 10px;border-radius:999px;background:#eff6ff;color:#1d4ed8;font-size:12.5px;font-weight:750;font-variant-numeric:tabular-nums}\n.plan-price{margin-top:auto;padding-top:14px;border-top:1px dashed #cbd5e1;font-size:2rem;font-weight:900;line-height:1;letter-spacing:-.02em;color:#2563eb;font-variant-numeric:tabular-nums}\n.plan-price .plan-currency{font-size:1.05rem;font-weight:850;margin-right:2px}\n.plan-price .plan-days{font-size:.85rem;font-weight:650;color:#64748b}\n.plan-card--hot{border:1.5px solid #a78bfa;background:linear-gradient(165deg,#ffffff,#f5f3ff);box-shadow:0 2px 4px rgb(124 58 237/.08),0 22px 38px -18px rgb(124 58 237/.5)}\n.plan-card--hot:hover{border-color:#8b5cf6;background:linear-gradient(165deg,#ffffff,#ede9fe)}\n.plan-card--hot .plan-price{color:#6d28d9}\n.plan-card--hot .plan-perday{background:#ede9fe;color:#6d28d9}\n.plan-badge{position:absolute;top:-12px;left:18px;right:auto;z-index:3;padding:5px 14px;border-radius:999px;background:linear-gradient(135deg,#f59e0b,#ef4444);color:#fff;font-size:12.5px;font-weight:850;letter-spacing:.06em;box-shadow:0 10px 18px -6px rgb(239 68 68/.6);pointer-events:none}\n.plan-card:has(input[type=radio]:checked){border:1.5px solid #4f46e5;background:linear-gradient(160deg,#eff6ff,#dbeafe);box-shadow:0 0 0 2px rgb(79 70 229/.5),0 24px 40px -18px rgb(37 99 235/.55)}\n.plan-card--hot:has(input[type=radio]:checked){border-color:#7c3aed;background:linear-gradient(160deg,#eef2ff,#ede9fe);box-shadow:0 0 0 2px rgb(124 58 237/.55),0 24px 40px -18px rgb(124 58 237/.6)}\n.plan-card:has(input[type=radio]:checked)::after{background:linear-gradient(135deg,#2563eb,#7c3aed);box-shadow:0 0 0 2px #ffffff,0 10px 16px -4px rgb(79 70 229/.6)}\n@media(max-width:900px){.plan-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}}\n@media(max-width:640px){.plan-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.plan-card{min-height:178px;padding:20px 14px 16px;border-radius:16px}.plan-name{font-size:16px;padding-right:30px}.plan-traffic{font-size:1.7rem}.plan-price{font-size:1.65rem;padding-top:12px}.plan-perday{font-size:12px;padding:4px 8px}.plan-badge{left:12px;padding:4px 11px;font-size:12px}}\n@media(max-width:380px){.plan-grid{grid-template-columns:minmax(0,1fr)}}\n@media(prefers-color-scheme:dark){.plan-card{border-color:#1e293b;background:linear-gradient(165deg,#16213a,#111a2e);box-shadow:0 1px 2px rgb(0 0 0/.3),0 16px 30px -18px rgb(0 0 0/.65)}.plan-card:hover{border-color:#3b82f6;background:linear-gradient(165deg,#1a2745,#14213d)}.plan-name,.plan-traffic{color:#f1f5f9}.plan-traffic small{color:#93c5fd}.plan-meta{color:#94a3b8}.plan-perday{background:#1e3a8a;color:#bfdbfe}.plan-price{border-top-color:#334155;color:#93c5fd}.plan-price .plan-days{color:#94a3b8}.plan-card--hot{border-color:#7c3aed;background:linear-gradient(165deg,#1e1b4b,#141233)}.plan-card--hot:hover{border-color:#a78bfa;background:linear-gradient(165deg,#251e5c,#17143d)}.plan-card--hot .plan-price{color:#c4b5fd}.plan-card--hot .plan-perday{background:#3b2a6d;color:#ddd6fe}.plan-card:has(input[type=radio]:checked){border-color:#818cf8;background:linear-gradient(160deg,#1e3a8a,#1e1b4b);box-shadow:0 0 0 2px rgb(129 140 248/.6),0 24px 40px -18px rgb(79 70 229/.6)}.plan-card:has(input[type=radio]:checked)::after{box-shadow:0 0 0 2px #111a2e,0 10px 16px -4px rgb(79 70 229/.7)}}\n@media(prefers-reduced-motion:reduce){.plan-card{transition:none}.plan-card:hover,.plan-card:active{transform:none}}\n",
    "\n/* v77 客户订单方块卡片+按钮小两号（订单区32px，购买区大按钮格子不变） */\n#orders .order-list{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}\n#orders .order-card{min-width:0;padding:16px;border:1px solid #e2e8f0;border-radius:16px;background:linear-gradient(165deg,#ffffff,#f8fafc);box-shadow:0 14px 28px -22px rgb(15 23 42/.35)}\n#orders .order-meta-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin:0}\n#orders .order-meta-grid>div{min-width:0;padding:9px 11px;border:1px solid #e8edf5;border-radius:11px;background:#fff}\n#orders .order-meta-grid dt{font-size:11px;color:#64748b;font-weight:700;margin:0 0 3px}\n#orders .order-meta-grid dd{margin:0;font-size:13px;font-weight:650;line-height:1.4;overflow-wrap:anywhere;word-break:break-word}\n#orders .order-action,#orders .order-detail-link,#orders .locked-btn{display:inline-flex;align-items:center;justify-content:center;min-height:32px;padding:4px 12px;font-size:13px;border-radius:9px;line-height:1.3}\n@media(max-width:760px){#orders .order-list{grid-template-columns:minmax(0,1fr)}}\n@media(max-width:420px){#orders .order-meta-grid{grid-template-columns:minmax(0,1fr)}}\n@media(prefers-color-scheme:dark){#orders .order-card{background:linear-gradient(165deg,#16213a,#111a2e);border-color:#1e293b}#orders .order-meta-grid>div{background:#0f172a;border-color:#1e293b}}\n",
    "\n/* v78 全站国家国旗 + 客户订单按钮再小0.5号（28px，购买区大按钮格子不变） */\n.country-with-flag{display:inline-flex;align-items:center;gap:6px;vertical-align:middle}\n.country-flag-inline{display:inline-block;width:24px;height:18px;object-fit:cover;border-radius:4px;vertical-align:-3px;flex:none;box-shadow:0 1px 3px rgb(15 23 42/.25),0 0 0 1px rgb(15 23 42/.08)}\n#orders .order-action,#orders .order-detail-link,#orders .locked-btn{min-height:28px;padding:3px 11px;font-size:12.5px;border-radius:8px;line-height:1.3}\n",
        "\n\n/* v79 统一点击规格：凡可点皆方块，四档令牌全站一致（主52/普通40/小32/选择方块圆角16），不再有21/24/28零散尺寸 */\n:root{--tap-lg-h:52px;--tap-lg-fs:16px;--tap-lg-r:14px;--tap-md-h:40px;--tap-md-fs:14px;--tap-md-r:12px;--tap-sm-h:32px;--tap-sm-fs:13px;--tap-sm-r:10px;--tap-tile-r:16px}\n/* 普通按钮档（默认）：客户页操作/导航/链接型操作，全部方块面 */\nbutton,.btn,.locked-btn,.order-action,.order-detail-link,.detail-link,.back-link,.next-link,.quick-actions a,.copy-row button,body.customer-orders button,body.customer-orders .btn,body.customer-orders .order-action,body.customer-orders .order-detail-link,#orders .order-action,#orders .order-detail-link,#orders .locked-btn,.topnav a,.topbar nav a,.brand,details summary,.filter-btn,.filter a,.pagination a,.pagination button,.pager a,.pager button{display:inline-flex;align-items:center;justify-content:center;gap:6px;box-sizing:border-box;min-height:var(--tap-md-h);padding:0 16px;border-radius:var(--tap-md-r);font-size:var(--tap-md-fs);line-height:1.25;text-decoration:none;cursor:pointer}\n.brand{justify-content:flex-start}\n.topnav a,.topbar nav a{text-align:center;overflow-wrap:anywhere}\ndetails summary{justify-content:flex-start;background:#f8fafc;border:1px solid #e2e8f0;color:#0f172a;font-weight:700;list-style:none}\ndetails summary::-webkit-details-marker{display:none}\n/* 裸文字链接改普通方块（客户侧） */\nbody:not(.admin) a:not(.btn):not(.locked-btn):not(.order-action):not(.order-detail-link):not(.detail-link):not(.back-link):not(.next-cta):not(.next-link):not(.brand):not(.topnav a){display:inline-flex;align-items:center;justify-content:center;gap:6px;box-sizing:border-box;min-height:var(--tap-md-h);padding:0 16px;border:1px solid #dbe3ed;border-radius:var(--tap-md-r);background:#ffffff;color:#1d4ed8;font-size:var(--tap-md-fs);font-weight:650;line-height:1.25;text-decoration:none;cursor:pointer}\n.topnav a,.topbar nav a{border:1px solid #dbe3ed;background:#ffffff;color:#33465d;font-weight:650}\n.topnav a:hover,.topbar nav a:hover,body:not(.admin) a:not(.btn):not(.locked-btn):not(.order-action):not(.order-detail-link):not(.detail-link):not(.back-link):not(.next-cta):not(.next-link):not(.brand):hover{background:#eff6ff;border-color:#bfdbfe;text-decoration:none}\n/* 主按钮档：购买提交/主要操作 */\n.buy-submit,.step-block--txn button[type=submit],.checkout-side button[type=submit],body:not(.admin) button[type=submit],.btn.primary,button.primary,.next-cta,.rotate-form button{min-height:var(--tap-lg-h);padding:0 24px;border-radius:var(--tap-lg-r);font-size:var(--tap-lg-fs);font-weight:800}\n.buy-submit{width:100%}\n.country-fold-summary{min-height:var(--tap-lg-h);padding:0 16px;border-radius:var(--tap-lg-r);font-size:var(--tap-lg-fs);justify-content:space-between;background:transparent;border:0}\n/* 选择方块档：国家格子/套餐卡统一圆角16、整块点选（尺寸保持大好点） */\n.country-tile,.plan-card{border-radius:var(--tap-tile-r);cursor:pointer}\n@media(max-width:640px){.plan-card{border-radius:var(--tap-tile-r)}}\n/* 输入框与相邻按钮同档：购买表单52、客户面板40 */\n.step-block input:not([type=hidden]):not([type=radio]):not([type=checkbox]),.step-block select,.country-search{min-height:var(--tap-lg-h);border-radius:var(--tap-lg-r);font-size:var(--tap-lg-fs)}\n.copy-row input{min-height:var(--tap-md-h);border-radius:var(--tap-md-r);font-size:var(--tap-md-fs)}\n/* 小按钮档：后台全部操作/已解决/表格操作/侧栏导航/返回/详情，统一32 */\nbody.admin button,body.admin .btn,body.admin form button,body.admin button[type=submit],body.admin .reminder-dismiss-btn,body.admin .detail-link,body.admin .order-detail-link,body.admin .back-link,body.admin .admin-nav a,body.admin td.actions a,body.admin .actions a,body.admin .actions button,body.admin a,body.admin summary,body.admin .filter-btn,body.admin .pagination a,body.admin .pagination button{display:inline-flex;align-items:center;justify-content:center;gap:6px;box-sizing:border-box;min-height:var(--tap-sm-h);padding:0 12px;border-radius:var(--tap-sm-r);font-size:var(--tap-sm-fs);line-height:1.25;text-decoration:none;cursor:pointer}\nbody.admin a:not(.btn):not([aria-current=page]){border:1px solid #dbe3ed;background:#ffffff;color:#1d4ed8;font-weight:650}\nbody.admin .admin-nav a{justify-content:flex-start}\nbody.admin a:not(.btn):not([aria-current=page]):hover{background:#eff6ff;border-color:#bfdbfe;text-decoration:none}\nbody.admin input:not([type=hidden]):not([type=radio]):not([type=checkbox]),body.admin select,body.admin textarea{min-height:var(--tap-sm-h);padding:0 12px;border-radius:var(--tap-sm-r);font-size:var(--tap-sm-fs)}\nbody.admin textarea{padding:8px 12px}\n@media(max-width:760px){body.admin button,body.admin .btn,body.admin form button,body.admin button[type=submit],body.admin .reminder-dismiss-btn,body.admin .detail-link,body.admin .order-detail-link,body.admin .back-link,body.admin .admin-nav a,body.admin a,body.admin summary,body.admin input:not([type=hidden]):not([type=radio]):not([type=checkbox]),body.admin select{min-height:36px}}\n/* 状态chip不可点，保持小胶囊 */\n.status-chip,.plan-perday,.plan-badge,.cap{cursor:default}\nbutton:focus-visible,.btn:focus-visible,a:focus-visible,summary:focus-visible{outline:3px solid rgb(79 70 229/.4);outline-offset:2px}\n@media(prefers-color-scheme:dark){details summary{background:#16213a;border-color:#1e293b;color:#f1f5f9}.topnav a,.topbar nav a,body:not(.admin) a:not(.btn):not(.locked-btn):not(.order-action):not(.order-detail-link):not(.detail-link):not(.back-link):not(.next-cta):not(.next-link):not(.brand),body.admin a:not(.btn):not([aria-current=page]){background:#16213a;border-color:#334155;color:#93c5fd}.topnav a,.topbar nav a{color:#cbd5e1}.country-fold-summary{background:transparent;border:0}}\n",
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
  return response(html, 200, "text/html; charset=utf-8", { "Content-Security-Policy": "default-src 'none'; img-src 'self' data: https:; style-src 'nonce-" + nonce + "'; script-src 'nonce-" + nonce + "'" + (cfg.turnstileSiteKey ? " https://challenges.cloudflare.com" : "") + (cfg.turnstileSiteKey ? "; frame-src https://challenges.cloudflare.com" : "") + "; base-uri 'none'; frame-ancestors 'none'; form-action 'self'" });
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
  countryHtml,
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
  countryTilesHtml,
  flagImgHtml,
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
