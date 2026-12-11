// Daily, conservative refresh of official Cloudflare entry IPs.
//
// The current nodes/cloudflare.txt is the floor, never a suggestion: the
// country set, country order and the node count of every country must come
// out exactly as they went in (SG 5, US 5, the rest as listed). A country is
// refreshed only when the public lists below supply at least as many unique,
// unconflicted, Cloudflare-official addresses explicitly labelled with that
// country or a Cloudflare colo in it; otherwise that country keeps its old
// IPs untouched. Unlabelled "best IP" lists are never given a country here,
// and nothing is scanned -- these are three published lists, read over HTTPS.
//
// proxyip/proxyip_backup are deliberately NOT touched. Reverse proxies are
// third-party servers: the top 20 of one public ranking all timed out on the
// owner's phone, another list left only a high-latency US entry working, and
// a US GitHub runner found 0 of 110 usable, so a daily blind swap would risk
// replacing a working fallback with a dead one. See nodes/AUTO-REPLACE.md.
import { appendFile, readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { CF_RANGES_URL, COLO_COUNTRY, inRanges, parseCidr, validIpv4 } from './scan-ips.mjs';

// Checked live 2026-12-11. Of the 40 lists in nodes/ip-sources.json most are
// unlabelled, mostly third-party transit, or label by IP geolocation (one
// current list calls every address US, including a known JP entry). These
// three publish an explicit country or colo per address and were updated
// that day; order is the priority order, and list order is kept as published
// (LancelotRar is a best-first scan, WeTest is grouped by China carrier and
// colo, yuanxiawan is a colo-labelled fallback).
export const SOURCES = [
  { name: 'lancelotrar-top400', kind: 'country',
    url: 'https://raw.githubusercontent.com/LancelotRar/best-cf-ips/refs/heads/main/best-cf-ip-scanned-top400.txt' },
  { name: 'wetest', kind: 'wetest', url: 'https://bestcf.tools12345.com/wetest/ipv4.txt' },
  { name: 'yuanxiawan', kind: 'colo',
    url: 'https://raw.githubusercontent.com/yuanxiawan/cfipv4db/refs/heads/main/cfip.txt' },
];
export const MAX_SOURCE_AGE_DAYS = 3;

export function parseBaseline(text) {
  const groups = []; const byCountry = new Map(); const owner = new Map();
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith('//')) continue;
    const m = /^(\d+\.\d+\.\d+\.\d+):443#([A-Z]{2})$/.exec(line);
    if (!m || !validIpv4(m[1])) throw new Error(`nodes/cloudflare.txt: unsupported entry ${JSON.stringify(line)}; refusing auto-replace.`);
    if (owner.has(m[1])) throw new Error(`nodes/cloudflare.txt: ${m[1]} appears more than once; refusing auto-replace.`);
    owner.set(m[1], m[2]);
    if (!byCountry.has(m[2])) { const g = { country: m[2], ips: [] }; byCountry.set(m[2], g); groups.push(g); }
    byCountry.get(m[2]).ips.push(m[1]);
  }
  if (!groups.length) throw new Error('nodes/cloudflare.txt is empty; refusing auto-replace.');
  return { groups, owner };
}

// Strict, per-format parsers. Anything that does not match exactly is
// dropped rather than guessed at, including the aggregator banner rows.
export function parseSource(text, source) {
  const out = [];
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim(); let m;
    if (source.kind === 'country' && (m = /^(\d+\.\d+\.\d+\.\d+):443#([A-Z]{2})(?:\s|$)/.exec(line))) {
      if (validIpv4(m[1])) out.push({ ip: m[1], country: m[2], source: source.name });
    } else if (source.kind === 'wetest' &&
        (m = /^(\d+\.\d+\.\d+\.\d+):443#[^|]*\|\s*(?:电信|联通|移动)\s*\|\s*([A-Z]{3})\s*\|/.exec(line))) {
      if (validIpv4(m[1]) && COLO_COUNTRY[m[2]]) out.push({ ip: m[1], country: COLO_COUNTRY[m[2]], source: source.name });
    } else if (source.kind === 'colo' && (m = /^(\d+\.\d+\.\d+\.\d+)#([A-Z]{3})\d*$/.exec(line))) {
      if (validIpv4(m[1]) && COLO_COUNTRY[m[2]]) out.push({ ip: m[1], country: COLO_COUNTRY[m[2]], source: source.name });
    }
  }
  return out;
}

// A dated list older than the limit is treated as failed, so a dead feed
// cannot keep re-imposing stale addresses. Undated yuanxiawan is last.
export function sourceDate(text, source, now = new Date()) {
  let m;
  if (source.kind === 'country' && (m = /scanned at (\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2})/.exec(text)))
    return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4] - 8, +m[5])); // header is Beijing time
  if (source.kind === 'wetest' && (m = /\|\s*(\d{2})-(\d{2}) (\d{2}):(\d{2})\s*\|/.exec(text))) {
    let d = new Date(Date.UTC(now.getUTCFullYear(), +m[1] - 1, +m[2], +m[3] - 8, +m[4]));
    if (d - now > 86400000) d = new Date(Date.UTC(now.getUTCFullYear() - 1, +m[1] - 1, +m[2], +m[3] - 8, +m[4]));
    return d;
  }
  return null;
}

export function planReplacement(baselineText, candidates, ranges) {
  const { groups, owner } = parseBaseline(baselineText);
  for (const g of groups) for (const ip of g.ips)
    if (!inRanges(ip, ranges)) throw new Error(`Baseline ${ip}#${g.country} is outside Cloudflare's live ranges; refusing auto-replace.`);
  // One address labelled with two countries is evidence against both labels.
  const labels = new Map();
  for (const c of candidates) {
    if (!labels.has(c.ip)) labels.set(c.ip, new Set());
    labels.get(c.ip).add(c.country);
  }
  const pools = new Map(groups.map(g => [g.country, []]));
  const seen = new Set();
  for (const c of candidates) {
    if (!pools.has(c.country) || seen.has(c.ip)) continue;       // no new countries, no duplicates
    if (labels.get(c.ip).size > 1) continue;                       // conflicting labels
    if (owner.has(c.ip) && owner.get(c.ip) !== c.country) continue; // never steal another country's IP
    if (!inRanges(c.ip, ranges)) continue;                         // official ranges only
    seen.add(c.ip); pools.get(c.country).push(c.ip);
  }
  const refreshed = [], retained = [], outGroups = [];
  for (const g of groups) {
    const pool = pools.get(g.country);
    if (pool.length >= g.ips.length) {
      const ips = pool.slice(0, g.ips.length);
      outGroups.push({ country: g.country, ips });
      (JSON.stringify(ips) === JSON.stringify(g.ips) ? retained : refreshed).push(g.country);
    } else { outGroups.push(g); retained.push(g.country); }
  }
  // Re-assert the floor before anything can be written.
  if (outGroups.length !== groups.length || outGroups.some((g, i) =>
      g.country !== groups[i].country || g.ips.length !== groups[i].ips.length))
    throw new Error('Replacement would change the country set or a country count; refusing.');
  const all = outGroups.flatMap(g => g.ips);
  if (new Set(all).size !== all.length) throw new Error('Replacement contains a duplicate IP; refusing.');
  const text = outGroups.flatMap(g => g.ips.map(ip => `${ip}:443#${g.country}`)).join('\n') + '\n';
  return { text, changed: text !== baselineText, refreshed, retained,
    nodes: all.length, countries: groups.length, groups: outGroups };
}

async function fetchText(fetchImpl, url) {
  const r = await fetchImpl(url, { headers: { 'user-agent': 'cf-worker-quota-auto-replace/1.0' },
    signal: AbortSignal.timeout(20000) });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.text();
}

export async function autoReplace({ baselineText, fetchImpl = fetch, now = new Date(), sources = SOURCES } = {}) {
  // Production writes use Cloudflare's live ranges only. The scanner's
  // built-in snapshot is fine for browsing candidates, but if the official
  // list cannot be fetched or looks truncated, abort instead of guessing.
  const rangeText = await fetchText(fetchImpl, CF_RANGES_URL);
  const cidrs = rangeText.split(/\s+/).filter(x => /^\d+\.\d+\.\d+\.\d+\/\d+$/.test(x));
  if (cidrs.length < 10) throw new Error(`Cloudflare ips-v4 returned only ${cidrs.length} ranges; aborting.`);
  const ranges = cidrs.map(parseCidr);
  const candidates = [], status = [];
  for (const source of sources) {
    try {
      const text = await fetchText(fetchImpl, source.url);
      const date = sourceDate(text, source, now);
      if (date && now - date > MAX_SOURCE_AGE_DAYS * 86400000)
        throw new Error(`stale, dated ${date.toISOString()}`);
      const entries = parseSource(text, source);
      if (!entries.length) throw new Error('no strictly labelled entries');
      candidates.push(...entries);
      status.push({ name: source.name, ok: true, entries: entries.length, date: date?.toISOString() || null });
    } catch (e) { status.push({ name: source.name, ok: false, error: e.message }); }
  }
  // Every source down means candidates is empty and the plan is the baseline:
  // no change, so the workflow neither commits nor writes the Worker.
  return { ...planReplacement(baselineText, candidates, ranges), status, ranges: cidrs.length };
}

export async function main({ dryRun = false, file = new URL('../nodes/cloudflare.txt', import.meta.url), fetchImpl = fetch, now = new Date(), sources = SOURCES, githubOutput = process.env.GITHUB_OUTPUT } = {}) {
    const baselineText = await readFile(file, 'utf8');
    const r = await autoReplace({ baselineText, fetchImpl, now, sources });
    for (const s of r.status) console.log(s.ok
      ? `source ${s.name}: ${s.entries} labelled entries${s.date ? `, dated ${s.date}` : ''}`
      : `source ${s.name}: FAILED (${s.error}); its countries keep their old IPs unless another source covers them`);
    console.log(`Cloudflare live ranges: ${r.ranges}. ${r.nodes} nodes, ${r.countries} countries (unchanged floor).`);
    console.log(`Refreshed: ${r.refreshed.join(', ') || 'none'}`);
    console.log(`Retained: ${r.retained.join(', ')}`);
    console.log('proxyip/proxyip_backup untouched: public reverse-proxy rankings have timed out on the owner phone and a US runner cannot verify them.');
    if (r.changed && !dryRun) await writeFile(file, r.text);
    console.log(r.changed ? (dryRun ? 'Dry run: would update nodes/cloudflare.txt; nothing written.'
      : 'Updated nodes/cloudflare.txt.') : 'No change; nothing to commit or write.');
    if (githubOutput) await appendFile(githubOutput, `changed=${r.changed && !dryRun}\n`);
    return r;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try { await main({ dryRun: process.env.DRY_RUN === 'true' }); }
  catch (e) { console.error(`Auto-replace aborted, Worker untouched: ${e.message}`); process.exitCode = 1; }
}
