import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { FALLBACK_RANGES, cloudflareTxt, collect, inRanges, mergeCandidates, parseArgs,
  parseCidr, parseList, parseTrace, proxyipTxt, runProbes, sampleOfficial,
  selectOfficial, selectReverse } from '../scripts/scan-ips.mjs';

const ranges = FALLBACK_RANGES.map(parseCidr);
const src = name => ({ name, kind: 'mixed' });

test('parses the public list shapes without leaking countries across entries', () => {
  const rows = parseList([
    '104.17.126.4',
    '172.64.155.24:443#SG 🇸🇬',
    '149.104.5.126:443#HK#40ms, 45.192.206.218:443#JP#55ms',
    '8.212.12.98#HK',
    '103.61.139.196 443',
    '162.159.128.34:443#CFYes优选 | 移动 | 162.159.128.34',
    '43.167.224.16:443#JP [优选高速 71.65ms 16.15Mbps]',
    '# 400 best cf ips scanned at 2026-12-11 03:59',
    '999.1.1.1:443#US',
  ].join('\n'), src('a'));
  assert.deepEqual(rows.map(r => `${r.ip}:${r.port}#${r.country}`), [
    '104.17.126.4:443#null', '172.64.155.24:443#SG', '149.104.5.126:443#HK',
    '45.192.206.218:443#JP', '8.212.12.98:443#HK', '103.61.139.196:443#null',
    '162.159.128.34:443#null', '43.167.224.16:443#JP']);
  assert.deepEqual(parseList('IP,端口,地区,延迟\n3.112.19.134,443,NRT,1283', src('csv')),
    [{ ip: '3.112.19.134', port: 443, country: 'JP', source: 'csv' }]);
});

test('classification follows Cloudflare ranges, not the list label', () => {
  assert.equal(inRanges('172.64.155.24', ranges), true);
  assert.equal(inRanges('162.159.128.34', ranges), true); // 162.158.0.0/15
  assert.equal(inRanges('47.75.125.163', ranges), false);
  const merged = mergeCandidates([
    { ip: '104.17.1.1', port: 443, country: 'US', source: 'reverse-list' },
    { ip: '104.17.1.1', port: 443, country: 'SG', source: 'b' },
    { ip: '104.17.1.1', port: 443, country: 'SG', source: 'c' },
    { ip: '47.75.125.163', port: 443, country: 'US', source: 'official-list' },
  ], ranges);
  assert.equal(merged.length, 2);
  assert.deepEqual(merged.map(c => [c.kind, c.country, c.sources.length]),
    [['official', 'SG', 3], ['reverse', 'US', 1]]);
});

test('official sampling stays inside published ranges and is reproducible', () => {
  const a = sampleOfficial(ranges, 300, 7), b = sampleOfficial(ranges, 300, 7);
  assert.deepEqual(a, b);
  assert.ok(a.length >= 300);
  assert.ok(a.every(r => inRanges(r.ip, ranges) && r.port === 443));
  assert.equal(sampleOfficial(ranges, 0).length, 0);
  assert.notDeepEqual(sampleOfficial(ranges, 300, 8), a);
});

test('probes respect concurrency and label country from colo, not client loc', async () => {
  let live = 0, peak = 0;
  const candidates = Array.from({ length: 12 }, (_, i) =>
    ({ ip: `104.17.0.${i + 1}`, port: 443, kind: 'official', country: 'US', sources: ['x'] }));
  const rows = await runProbes(candidates, { concurrency: 3, ratePerSec: 0 }, async () => {
    peak = Math.max(peak, ++live);
    await new Promise(r => setTimeout(r, 5));
    live--;
    return { ok: true, latencyMs: 10, colo: 'NRT', traceLoc: 'CN' };
  });
  assert.ok(peak <= 3);
  assert.ok(rows.every(r => r.country === 'JP' && r.checkedAt));
});

test('selection and output files match the IP library formats', () => {
  const rows = [
    { ip: '104.17.0.1', port: 443, kind: 'official', country: 'SG', sources: ['a'], ok: true, latencyMs: 30 },
    { ip: '104.17.0.2', port: 443, kind: 'official', country: 'SG', sources: ['a'], ok: true, latencyMs: 10 },
    { ip: '104.17.0.3', port: 80, kind: 'official', country: 'SG', sources: ['a'], ok: true, latencyMs: 1 },
    { ip: '104.17.0.4', port: 443, kind: 'official', country: 'JP', sources: ['a'], ok: false },
    { ip: '47.0.0.1', port: 443, kind: 'reverse', country: 'US', sources: ['a'], ok: true, latencyMs: 50 },
    { ip: '47.0.0.2', port: 8443, kind: 'reverse', country: 'HK', sources: ['a'], ok: true, latencyMs: 20 },
  ];
  assert.equal(cloudflareTxt(selectOfficial(rows, { perCountry: 1 })), '104.17.0.2:443#SG\n');
  assert.match(proxyipTxt(selectReverse(rows)), /proxyip=47\.0\.0\.2:8443\nproxyip_backup=47\.0\.0\.1:443\n$/);
  // Unprobed collection still yields a library-shaped file, ranked by corroboration.
  assert.equal(selectOfficial(rows, { probed: false }).length, 3);
});

test('collect records a dead source instead of failing the run', async () => {
  const { status, entries } = await collect(
    [{ name: 'good', kind: 'mixed', url: 'https://x/good' },
     { name: 'dead', kind: 'reverse', url: 'https://x/dead' }],
    { fetchImpl: async url => { if (url.endsWith('dead')) throw new Error('HTTP 404'); return '104.17.0.1:443#US'; } });
  assert.equal(entries.length, 1);
  assert.deepEqual(status.map(s => [s.name, s.ok]), [['dead', false], ['good', true]]);
});

test('trace parsing, CLI bounds and source catalogue', async () => {
  assert.equal(parseTrace('fl=1\ncolo=SIN\nloc=CN\n').colo, 'SIN');
  assert.equal(parseArgs(['--official-samples', '99999']).officialSamples, 5000);
  assert.equal(parseArgs(['--no-probe', '--rate=5']).ratePerSec, 5);
  assert.throws(() => parseArgs(['--domain', 'https://x/y']), /hostname/);
  assert.throws(() => parseArgs(['--random-internet']), /Unknown/);
  const { sources } = JSON.parse(await readFile(new URL('../nodes/ip-sources.json', import.meta.url), 'utf8'));
  assert.ok(sources.length >= 35);
  assert.equal(new Set(sources.map(s => s.name)).size, sources.length);
  assert.ok(sources.every(s => s.url.startsWith('https://')));
  const workflow = await readFile(new URL('../.github/workflows/scan-ips.yml', import.meta.url), 'utf8');
  assert.match(workflow, /--no-probe/);
  assert.doesNotMatch(workflow, /CLOUDFLARE_API_TOKEN|update-nodes/);
});
