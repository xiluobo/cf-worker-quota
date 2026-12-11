// Free Cloudflare IP finder / verifier.
//
// Scope, deliberately narrow:
//   1. Aggregate the public, maintained lists in nodes/ip-sources.json.
//   2. Optionally sample addresses from Cloudflare's own published IPv4
//      ranges (https://www.cloudflare.com/ips-v4).
//   3. Verify only candidates from 1 and 2, with one TLS connection and
//      one GET /cdn-cgi/trace each.
// It never scans random internet address space, never looks for unlisted
// open proxies, and never bypasses access control. Reverse-proxy candidates
// are only ever addresses somebody published in a list above.
//
// Classification is by address, not by what a list claims: inside a
// Cloudflare range = official entry IP, outside = third-party reverse proxy.
// Latency is from wherever this runs. GitHub-hosted runners are not in China,
// so their numbers say nothing about a China phone; run it at home for that.
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { connect } from 'node:tls';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

export const CF_RANGES_URL = 'https://www.cloudflare.com/ips-v4';
// Snapshot of ips-v4 (checked 2026-12-11), used only if the live fetch fails.
export const FALLBACK_RANGES = ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22',
  '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20',
  '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15',
  '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22'];
export const CF_TLS_PORTS = new Set([443, 8443, 2053, 2083, 2087, 2096]);

// Cloudflare colo (IATA) -> country, for labelling a probed official IP.
// /cdn-cgi/trace "loc" is the *client* country, so it is never used here.
export const COLO_COUNTRY = {
  HKG: 'HK', MFM: 'MO', TPE: 'TW', KHH: 'TW', NRT: 'JP', KIX: 'JP', NGO: 'JP', FUK: 'JP',
  ICN: 'KR', SIN: 'SG', BKK: 'TH', KUL: 'MY', CGK: 'ID', MNL: 'PH', SGN: 'VN', HAN: 'VN',
  PNH: 'KH', RGN: 'MM', VTE: 'LA', BOM: 'IN', DEL: 'IN', MAA: 'IN', HYD: 'IN', BLR: 'IN',
  CCU: 'IN', KHI: 'PK', LHE: 'PK', ISB: 'PK', DAC: 'BD', CMB: 'LK', KTM: 'NP', MLE: 'MV',
  SYD: 'AU', MEL: 'AU', BNE: 'AU', PER: 'AU', ADL: 'AU', CBR: 'AU', AKL: 'NZ', WLG: 'NZ',
  SJC: 'US', LAX: 'US', SEA: 'US', PDX: 'US', DEN: 'US', PHX: 'US', SLC: 'US', LAS: 'US',
  DFW: 'US', IAH: 'US', AUS: 'US', ORD: 'US', MSP: 'US', DTW: 'US', ATL: 'US', MIA: 'US',
  IAD: 'US', EWR: 'US', JFK: 'US', BOS: 'US', PHL: 'US', CLT: 'US', BNA: 'US', STL: 'US',
  MCI: 'US', IND: 'US', CMH: 'US', PIT: 'US', RDU: 'US', JAX: 'US', ANC: 'US', HNL: 'US',
  YYZ: 'CA', YVR: 'CA', YUL: 'CA', YYC: 'CA', YWG: 'CA', YOW: 'CA', YHZ: 'CA',
  MEX: 'MX', QRO: 'MX', GDL: 'MX', PTY: 'PA', SJO: 'CR', GUA: 'GT', SDQ: 'DO', SJU: 'PR',
  GRU: 'BR', GIG: 'BR', FOR: 'BR', POA: 'BR', SSA: 'BR', BSB: 'BR', SCL: 'CL', BOG: 'CO',
  LIM: 'PE', EZE: 'AR', COR: 'AR', MVD: 'UY', ASU: 'PY', UIO: 'EC', GYE: 'EC', LPB: 'BO',
  LHR: 'GB', MAN: 'GB', EDI: 'GB', DUB: 'IE', FRA: 'DE', MUC: 'DE', HAM: 'DE', DUS: 'DE',
  TXL: 'DE', BER: 'DE', AMS: 'NL', CDG: 'FR', MRS: 'FR', LYS: 'FR', MAD: 'ES', BCN: 'ES',
  LIS: 'PT', MXP: 'IT', FCO: 'IT', ZRH: 'CH', GVA: 'CH', VIE: 'AT', BRU: 'BE', LUX: 'LU',
  ARN: 'SE', GOT: 'SE', CPH: 'DK', OSL: 'NO', HEL: 'FI', KEF: 'IS', WAW: 'PL', PRG: 'CZ',
  BUD: 'HU', OTP: 'RO', SOF: 'BG', ATH: 'GR', SKG: 'GR', ZAG: 'HR', BEG: 'RS', LJU: 'SI',
  BTS: 'SK', TLL: 'EE', RIX: 'LV', VNO: 'LT', KBP: 'UA', KIV: 'MD', MSQ: 'BY', IST: 'TR',
  ADB: 'TR', EVN: 'AM', TBS: 'GE', GYD: 'AZ', ALA: 'KZ', NQZ: 'KZ', TAS: 'UZ', FRU: 'KG',
  DXB: 'AE', AUH: 'AE', DOH: 'QA', KWI: 'KW', MCT: 'OM', BAH: 'BH', RUH: 'SA', JED: 'SA',
  DMM: 'SA', AMM: 'JO', BEY: 'LB', TLV: 'IL', BGW: 'IQ', EBL: 'IQ',
  JNB: 'ZA', CPT: 'ZA', DUR: 'ZA', NBO: 'KE', CAI: 'EG', LOS: 'NG', ACC: 'GH', ABJ: 'CI',
  DKR: 'SN', LAD: 'AO', MPM: 'MZ', DAR: 'TZ', KGL: 'RW', EBB: 'UG', ADD: 'ET', TUN: 'TN',
  ALG: 'DZ', CMN: 'MA', MRU: 'MU', JIB: 'DJ', LUN: 'ZM', HRE: 'ZW', GBE: 'BW', WDH: 'NA',
  PKX: 'CN', PVG: 'CN', CAN: 'CN', SZX: 'CN', HGH: 'CN', CTU: 'CN', WUH: 'CN', XIY: 'CN',
};
const ZH_COUNTRY = { 香港: 'HK', 澳门: 'MO', 台湾: 'TW', 日本: 'JP', 韩国: 'KR', 新加坡: 'SG',
  美国: 'US', 英国: 'GB', 德国: 'DE', 法国: 'FR', 荷兰: 'NL', 加拿大: 'CA', 澳大利亚: 'AU',
  印度: 'IN', 巴西: 'BR', 俄罗斯: 'RU', 土耳其: 'TR', 印尼: 'ID', 印度尼西亚: 'ID',
  马来西亚: 'MY', 泰国: 'TH', 越南: 'VN', 菲律宾: 'PH', 阿联酋: 'AE', 迪拜: 'AE',
  瑞士: 'CH', 瑞典: 'SE', 芬兰: 'FI', 波兰: 'PL', 意大利: 'IT', 西班牙: 'ES', 奥地利: 'AT',
  爱尔兰: 'IE', 新西兰: 'NZ', 南非: 'ZA', 墨西哥: 'MX', 智利: 'CL', 阿根廷: 'AR' };

export const ipToInt = ip => ip.split('.').reduce((n, o) => (n * 256 + Number(o)) >>> 0, 0);
export const intToIp = n => [24, 16, 8, 0].map(s => (n >>> s) & 255).join('.');
export function validIpv4(ip) {
  return /^\d+\.\d+\.\d+\.\d+$/.test(ip || '') &&
    ip.split('.').every(o => Number(o) <= 255 && String(Number(o)) === o);
}
export function parseCidr(cidr) {
  const [ip, bits] = cidr.split('/');
  const size = 2 ** (32 - Number(bits));
  const base = Math.floor(ipToInt(ip) / size) * size;
  return { cidr, base, size };
}
export const inRanges = (ip, ranges) => {
  const n = ipToInt(ip);
  return ranges.some(r => n >= r.base && n < r.base + r.size);
};

function countryFrom(text) {
  if (!text) return null;
  const flag = /([\u{1F1E6}-\u{1F1FF}])([\u{1F1E6}-\u{1F1FF}])/u.exec(text);
  const hash = /#([A-Z]{2})(?=$|[\s#|,\]])/.exec(text);
  if (hash && hash[1] !== 'XX') return hash[1];
  if (flag) return [...flag[0]].map(c => String.fromCharCode(c.codePointAt(0) - 0x1F1E6 + 65)).join('');
  for (const [zh, cc] of Object.entries(ZH_COUNTRY)) if (text.includes(zh)) return cc;
  const colo = /\b([A-Z]{3})\b/.exec(text);
  if (colo && COLO_COUNTRY[colo[1]]) return COLO_COUNTRY[colo[1]];
  const bare = /(?:^|[\s|(\[])([A-Z]{2})(?=$|[\s|)\]])/.exec(text);
  return bare && bare[1] !== 'XX' ? bare[1] : null;
}

/** Parse one public list. Handles ip, ip:port#CC, ip#CC, "ip port",
 *  comma-joined entries, CSV rows (ip,port,COLO,ms) and labelled lines. */
export function parseList(text, source) {
  const out = [];
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('//')) continue;
    const csv = /^(\d+\.\d+\.\d+\.\d+),(\d{2,5}),([A-Za-z]{2,3})\b/.exec(line);
    if (csv && validIpv4(csv[1])) {
      const tag = csv[3].toUpperCase();
      out.push({ ip: csv[1], port: Number(csv[2]),
        country: tag.length === 2 ? tag : COLO_COUNTRY[tag] || null, source: source.name });
      continue;
    }
    // One entry per match; the tail stops at a comma so a comma-joined feed
    // does not leak the next entry's country into this one.
    const re = /(\d+\.\d+\.\d+\.\d+)(?::(\d{2,5}))?(?:[ \t]+(\d{2,5})(?=$|[ \t#|]))?([^,;]*)/g;
    for (const m of line.matchAll(re)) {
      if (!validIpv4(m[1])) continue;
      const port = Number(m[2] || m[3] || 443);
      if (port < 1 || port > 65535) continue;
      out.push({ ip: m[1], port, country: countryFrom(m[4]) || source.country || null,
        source: source.name });
    }
  }
  return out;
}

/** Deterministic sample of Cloudflare's published ranges: every range gets
 *  a share, addresses are spread evenly, network/broadcast are skipped.
 *  Same count and seed always give the same set, so runs are comparable. */
export function sampleOfficial(ranges, count, seed = 1) {
  if (count <= 0) return [];
  const total = ranges.reduce((n, r) => n + r.size, 0);
  const out = [];
  for (const r of ranges) {
    const share = Math.max(1, Math.round(count * r.size / total));
    for (let i = 0; i < share; i++) {
      // Golden-ratio stride plus a seed offset: spread out, not clustered.
      const frac = ((i + 0.5) / share + (seed % 97) / 97 * 0.01) % 1;
      const n = r.base + 1 + Math.floor(frac * (r.size - 2));
      out.push({ ip: intToIp(n >>> 0), port: 443, country: null, source: 'cloudflare-ranges' });
    }
  }
  return out.slice(0, Math.max(count, ranges.length));
}

export function mergeCandidates(entries, ranges) {
  const byKey = new Map();
  for (const e of entries) {
    const key = `${e.ip}:${e.port}`;
    let c = byKey.get(key);
    if (!c) {
      c = { ip: e.ip, port: e.port, kind: inRanges(e.ip, ranges) ? 'official' : 'reverse',
        sources: [], countries: {} };
      byKey.set(key, c);
    }
    if (!c.sources.includes(e.source)) c.sources.push(e.source);
    if (e.country) c.countries[e.country] = (c.countries[e.country] || 0) + 1;
  }
  for (const c of byKey.values()) {
    // Most-voted label wins; ties keep the first seen.
    c.country = Object.entries(c.countries).sort((a, b) => b[1] - a[1])[0]?.[0] || null;
    delete c.countries;
  }
  return [...byKey.values()];
}

export function parseTrace(body) {
  const fields = {};
  for (const line of String(body).split(/\r?\n/)) {
    const i = line.indexOf('=');
    if (i > 0) fields[line.slice(0, i)] = line.slice(i + 1).trim();
  }
  return fields;
}

/** One TLS connection, SNI = test domain, one /cdn-cgi/trace request. */
export function probe(candidate, { domain = 'www.cloudflare.com', timeoutMs = 4000, ca } = {}) {
  return new Promise(resolve => {
    const started = performance.now();
    let tlsMs = null, done = false, body = '';
    const finish = result => { if (!done) { done = true; socket.destroy(); resolve(result); } };
    const socket = connect({ host: candidate.ip, port: candidate.port, servername: domain,
      rejectUnauthorized: true, timeout: timeoutMs, ALPNProtocols: ['http/1.1'],
      ...(ca ? { ca } : {}) });
    socket.setTimeout(timeoutMs);
    socket.on('secureConnect', () => {
      tlsMs = Math.round(performance.now() - started);
      socket.write(`GET /cdn-cgi/trace HTTP/1.1\r\nHost: ${domain}\r\n` +
        'User-Agent: cf-worker-quota-ip-scanner\r\nAccept: text/plain\r\nConnection: close\r\n\r\n');
    });
    socket.on('data', chunk => { body += chunk; if (body.length > 16384) socket.end(); });
    socket.on('timeout', () => finish({ ok: false, error: 'timeout', tlsMs }));
    socket.on('error', e => finish({ ok: false, error: e.code || e.message, tlsMs }));
    socket.on('close', () => {
      if (done) return;
      const [head, ...rest] = body.split('\r\n\r\n');
      const status = Number(/HTTP\/1\.[01] (\d{3})/.exec(head || '')?.[1] || 0);
      const trace = parseTrace(rest.join('\r\n\r\n'));
      const ok = status === 200 && Boolean(trace.colo);
      finish({ ok, status: status || null, tlsMs,
        latencyMs: Math.round(performance.now() - started),
        colo: trace.colo || null, traceLoc: trace.loc || null, http: trace.http || null,
        ...(ok ? {} : { error: status ? `http-${status}` : 'no-response' }) });
    });
  });
}

/** Bounded concurrency plus a global start-rate limit. */
export async function runProbes(candidates, options, probeImpl = probe) {
  const { concurrency = 20, ratePerSec = 20 } = options;
  const results = new Array(candidates.length);
  let next = 0, nextStart = 0;
  async function worker() {
    while (next < candidates.length) {
      const i = next++;
      if (ratePerSec > 0) {
        const now = performance.now();
        const at = Math.max(now, nextStart);
        nextStart = at + 1000 / ratePerSec;
        if (at > now) await new Promise(r => setTimeout(r, at - now));
      }
      const at = new Date().toISOString();
      results[i] = { ...candidates[i], checkedAt: at, ...await probeImpl(candidates[i], options) };
      const r = results[i];
      if (r.ok && r.colo && COLO_COUNTRY[r.colo]) r.country = COLO_COUNTRY[r.colo];
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, candidates.length || 1) }, worker));
  return results;
}

export function selectOfficial(rows, { perCountry = 5, limit = 300, probed = true } = {}) {
  const usable = rows.filter(r => r.kind === 'official' && r.country &&
    CF_TLS_PORTS.has(r.port) && (!probed || r.ok));
  usable.sort((a, b) => probed
    ? (a.latencyMs ?? 1e9) - (b.latencyMs ?? 1e9)
    : b.sources.length - a.sources.length);
  const counts = {}, out = [];
  for (const r of usable) {
    if ((counts[r.country] = (counts[r.country] || 0) + 1) > perCountry) continue;
    out.push(r);
    if (out.length >= limit) break;
  }
  return out;
}

export function selectReverse(rows, { probed = true } = {}) {
  return rows.filter(r => r.kind === 'reverse' && (!probed || r.ok))
    .sort((a, b) => probed ? (a.latencyMs ?? 1e9) - (b.latencyMs ?? 1e9)
      : b.sources.length - a.sources.length);
}

export const cloudflareTxt = rows => rows.map(r => `${r.ip}:${r.port}#${r.country}`).join('\n') + '\n';
export function proxyipTxt(rows) {
  const lines = ['# Third-party reverse-proxy fallback egress. This is not the official IP list.'];
  if (rows[0]) lines.push(`proxyip=${rows[0].ip}:${rows[0].port}`);
  if (rows[1]) lines.push(`proxyip_backup=${rows[1].ip}:${rows[1].port}`);
  return lines.join('\n') + '\n';
}

async function fetchText(url, timeoutMs) {
  const r = await fetch(url, { signal: AbortSignal.timeout(timeoutMs),
    headers: { 'User-Agent': 'cf-worker-quota-ip-scanner' } });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.text();
}

export async function collect(sources, { timeoutMs = 15000, fetchImpl = fetchText } = {}) {
  const status = [], entries = [];
  await Promise.all(sources.map(async source => {
    const started = performance.now();
    try {
      const text = await fetchImpl(source.url, timeoutMs);
      const parsed = parseList(text, source);
      entries.push(...parsed);
      status.push({ name: source.name, kind: source.kind, url: source.url, ok: true,
        entries: parsed.length, ms: Math.round(performance.now() - started) });
    } catch (e) {
      status.push({ name: source.name, kind: source.kind, url: source.url, ok: false,
        entries: 0, error: e.message, ms: Math.round(performance.now() - started) });
    }
  }));
  status.sort((a, b) => a.name.localeCompare(b.name));
  return { status, entries };
}

export function parseArgs(argv) {
  const o = { probe: true, officialSamples: 0, seed: 1, concurrency: 20, ratePerSec: 20,
    timeoutMs: 4000, domain: 'www.cloudflare.com', perCountry: 5, limit: 300,
    maxProbe: 0, out: null, sources: null };
  const num = (v, name) => { const n = Number(v); if (!Number.isFinite(n) || n < 0) throw new Error(`${name} needs a non-negative number`); return n; };
  for (let i = 0; i < argv.length; i++) {
    const [flag, inline] = argv[i].split('=');
    const value = () => inline ?? argv[++i];
    if (flag === '--no-probe') o.probe = false;
    else if (flag === '--official-samples') o.officialSamples = Math.min(5000, num(value(), flag));
    else if (flag === '--seed') o.seed = num(value(), flag);
    else if (flag === '--concurrency') o.concurrency = Math.max(1, Math.min(200, num(value(), flag)));
    else if (flag === '--rate') o.ratePerSec = num(value(), flag);
    else if (flag === '--timeout') o.timeoutMs = num(value(), flag);
    else if (flag === '--domain') o.domain = value();
    else if (flag === '--per-country') o.perCountry = num(value(), flag);
    else if (flag === '--limit') o.limit = num(value(), flag);
    else if (flag === '--max-probe') o.maxProbe = num(value(), flag);
    else if (flag === '--out') o.out = value();
    else if (flag === '--sources') o.sources = value();
    else if (flag === '--help' || flag === '-h') o.help = true;
    else throw new Error(`Unknown option ${flag}`);
  }
  if (!/^(?:[a-z0-9-]+\.)+[a-z]{2,}$/i.test(o.domain)) throw new Error('--domain must be a hostname');
  return o;
}

const HELP = `Usage: node scripts/scan-ips.mjs [options]
  --no-probe            collect public lists only (GitHub Actions default)
  --official-samples N  also sample N addresses from Cloudflare's published ranges (max 5000)
  --seed N              shift the official sample
  --domain HOST         TLS SNI / Host for /cdn-cgi/trace (default www.cloudflare.com)
  --concurrency N       parallel probes (default 20)   --rate N   probe starts/sec (default 20)
  --timeout MS          per-probe timeout (default 4000)
  --max-probe N         probe at most N candidates (0 = all)
  --per-country N       official IPs kept per country (default 5)
  --limit N             official IPs kept in total (default 300)
  --out DIR             output directory (default nodes/scanned)
Latency is from this machine. Run it at home for China numbers.`;

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    const o = parseArgs(process.argv.slice(2));
    if (o.help) { console.log(HELP); process.exit(0); }
    const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
    const sources = JSON.parse(await readFile(o.sources || path.join(root, 'nodes/ip-sources.json'), 'utf8')).sources;
    let ranges, rangesLive = true;
    try {
      const text = await fetchText(CF_RANGES_URL, 15000);
      ranges = text.split(/\s+/).filter(x => x.includes('/')).map(parseCidr);
      if (ranges.length < 10) throw new Error('short range list');
    } catch { ranges = FALLBACK_RANGES.map(parseCidr); rangesLive = false; }

    const { status, entries } = await collect(sources);
    entries.push(...sampleOfficial(ranges, o.officialSamples, o.seed));
    let candidates = mergeCandidates(entries, ranges);
    // Most-corroborated first, so --max-probe keeps the best-supported ones.
    candidates.sort((a, b) => b.sources.length - a.sources.length);
    const collected = candidates.length;
    if (o.probe && o.maxProbe && candidates.length > o.maxProbe) {
      // Half official, half reverse, so a small run still tests both kinds.
      const half = Math.ceil(o.maxProbe / 2);
      const pick = kind => candidates.filter(c => c.kind === kind);
      const chosen = [...pick('official').slice(0, half), ...pick('reverse').slice(0, o.maxProbe - half)];
      for (const c of candidates) {
        if (chosen.length >= o.maxProbe) break;
        if (!chosen.includes(c)) chosen.push(c);
      }
      candidates = chosen;
    }
    const rows = o.probe ? await runProbes(candidates, o) : candidates;
    const official = selectOfficial(rows, { ...o, probed: o.probe });
    const reverse = selectReverse(rows, { probed: o.probe });

    const out = path.resolve(o.out || path.join(root, 'nodes/scanned'));
    await mkdir(out, { recursive: true });
    const report = { generatedAt: new Date().toISOString(), probed: o.probe,
      vantage: 'latency measured from the machine that ran this; GitHub runners are not in China',
      testDomain: o.domain, cloudflareRangesLive: rangesLive, ranges: ranges.length,
      options: { officialSamples: o.officialSamples, seed: o.seed, concurrency: o.concurrency,
        ratePerSec: o.ratePerSec, timeoutMs: o.timeoutMs, maxProbe: o.maxProbe,
        perCountry: o.perCountry, limit: o.limit },
      sources: status,
      counts: { sourcesOk: status.filter(s => s.ok).length, sourcesTotal: status.length,
        rawEntries: entries.length, candidates: collected, examined: rows.length,
        officialCandidates: rows.filter(r => r.kind === 'official').length,
        reverseCandidates: rows.filter(r => r.kind === 'reverse').length,
        probedOk: o.probe ? rows.filter(r => r.ok).length : null,
        selectedOfficial: official.length,
        selectedCountries: new Set(official.map(r => r.country)).size,
        reverseUsable: reverse.length },
      selected: { official, reverse: reverse.slice(0, 50) }, results: rows };
    await writeFile(path.join(out, 'report.json'), JSON.stringify(report, null, 2) + '\n');
    await writeFile(path.join(out, 'cloudflare.txt'), official.length ? cloudflareTxt(official) : '');
    await writeFile(path.join(out, 'proxyip.txt'), proxyipTxt(reverse));
    await writeFile(path.join(out, 'proxyip-candidates.txt'),
      reverse.map(r => `${r.ip}:${r.port}${r.country ? '#' + r.country : ''}`).join('\n') + '\n');
    const c = report.counts;
    console.log(`Sources ${c.sourcesOk}/${c.sourcesTotal} ok, ${c.rawEntries} raw, ${c.candidates} unique ` +
      `(${c.officialCandidates} official / ${c.reverseCandidates} reverse examined)` +
      (o.probe ? `, ${c.probedOk} passed TLS+trace` : ', not probed') +
      `.\nSelected ${c.selectedOfficial} official IPs in ${c.selectedCountries} countries, ` +
      `${c.reverseUsable} reverse candidates. Output: ${out}`);
    if (!official.length) console.log('No official IP selected; cloudflare.txt is empty and nothing should be replaced from it.');
  } catch (e) { console.error(e.message); process.exitCode = 1; }
}
