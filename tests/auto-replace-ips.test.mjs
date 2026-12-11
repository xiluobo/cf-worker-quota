import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { autoReplace, main, parseSource, planReplacement } from '../scripts/auto-replace-ips.mjs';
import { parseCidr } from '../scripts/scan-ips.mjs';

const ranges = ['104.16.0.0/13', '172.64.0.0/13'].map(parseCidr);
const sg = [1,2,3,4,5].map(n => `104.18.32.${n}`);
const us = [1,2,3,4,5].map(n => `104.17.1.${n}`);
const baseline = [...sg.map(ip=>`${ip}:443#SG`), ...us.map(ip=>`${ip}:443#US`),
  '104.18.47.183:443#HK', '172.64.229.7:443#JP'].join('\n') + '\n';
const c = (ip,country)=>({ip,country,source:'t'});

test('never shrinks: SG/US stay 5, other counts and country set exact', () => {
  const r = planReplacement(baseline, [
    ...[11,12,13,14,15,16].map(n=>c(`104.18.33.${n}`,'SG')),
    ...[11,12,13,14,15].map(n=>c(`104.17.2.${n}`,'US')),
    c('104.16.9.9','FR')], ranges); // FR is not in baseline: not added
  assert.deepEqual(r.groups.map(g=>[g.country,g.ips.length]), [['SG',5],['US',5],['HK',1],['JP',1]]);
  assert.deepEqual(r.refreshed, ['SG','US']); assert.deepEqual(r.retained, ['HK','JP']);
});
test('insufficient candidates retain the whole country', () => {
  const r = planReplacement(baseline, [c('104.18.33.11','SG'),c('104.18.33.12','SG')], ranges);
  assert.equal(r.changed,false); assert.equal(r.text,baseline);
});
test('non-official, conflicting and cross-country IPs are discarded', () => {
  const r = planReplacement(baseline, [
    c('8.8.8.8','HK'),                       // not Cloudflare
    c('104.16.8.8','HK'), c('104.16.8.8','JP'), // conflicting labels
    c('172.64.229.7','HK')], ranges);        // baseline JP address
  assert.equal(r.changed,false);
});
test('strict parsers: colo/country only, banners and guesses dropped', () => {
  assert.deepEqual(parseSource('# 400 best\n104.18.33.1:443#SG 🇸🇬\n104.18.33.2\n8.8.8.8:443#US-x\n',
    {name:'a',kind:'country'}).map(x=>x.country), ['SG']);
  assert.deepEqual(parseSource('162.159.198.1:443#WeTest| 12-11 14:30 | x\n104.17.168.99:443#微测 | 移动 | HKG | 104.17.168.99\n',
    {name:'w',kind:'wetest'}), [{ip:'104.17.168.99',country:'HK',source:'w'}]);
  assert.deepEqual(parseSource('104.19.154.208#HKG\n104.19.154.209#HKG1\n104.19.154.210#XXX\n',
    {name:'y',kind:'colo'}).length, 2);
});
const rangeText = Array(10).fill('104.16.0.0/13').concat('172.64.0.0/13').join('\n');
const source = {name:'s',kind:'country',url:'https://example.test/list'};
const fakeFetch = body => async url => ({ ok:true, status:200,
  text: async () => url.includes('ips-v4') ? rangeText : body });
test('source failure retains everything; no change', async () => {
  const fetchImpl = async url => url.includes('ips-v4')
    ? {ok:true,status:200,text:async()=>rangeText} : {ok:false,status:503,text:async()=>''};
  const r = await autoReplace({baselineText:baseline, fetchImpl, sources:[source]});
  assert.equal(r.changed,false); assert.equal(r.status[0].ok,false);
});
test('live-range failure aborts instead of using a snapshot', async () => {
  await assert.rejects(autoReplace({baselineText:baseline, sources:[source],
    fetchImpl: async()=>({ok:true,status:200,text:async()=>'104.16.0.0/13'})}), /aborting/);
});
test('dry run writes neither file nor changed=true', async () => {
  const dir = await mkdtemp(path.join(tmpdir(),'auto-replace-'));
  const file = path.join(dir,'cloudflare.txt'), out = path.join(dir,'out');
  await writeFile(file, baseline);
  const body = '# scanned at 2026-12-11 03:59\n104.17.168.99:443#HK\n';
  const r = await main({dryRun:true, file, fetchImpl:fakeFetch(body),
    now:new Date('2026-12-11T08:00:00Z'), sources:[source], githubOutput:out});
  assert.equal(r.changed,true); assert.equal(await readFile(file,'utf8'), baseline);
  assert.equal(await readFile(out,'utf8'), 'changed=false\n');
});
