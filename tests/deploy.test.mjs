import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { buildConfig, buildBootstrapConfig, buildNodeVars, DEPLOY_ENTRY, DEPLOY_ROUTES, WORKER_NAME } from '../scripts/prepare-deploy.mjs';

test('deployment entry is the tested quota worker', () => {
  assert.equal(DEPLOY_ENTRY, '../worker.js');
  // The production Worker was renamed; deploying under the old name would
  // create a second Worker and could steal the production route.
  assert.equal(WORKER_NAME, 'cf-zjjd');
});

test('deploy workflow only runs on code paths, never on docs-only changes', async () => {
  const yml = await readFile(new URL('../.github/workflows/deploy.yml', import.meta.url), 'utf8');
  for (const path of ['worker.js', 'static/**', 'tests/**', 'schema.sql', 'package.json', 'package-lock.json', 'tsconfig.json', 'scripts/**', '.github/workflows/**', 'nodes/**']) {
    assert.ok(yml.includes(`- '${path}'`), `workflow triggers on ${path}`);
  }
  // Only the paths: block matters; the comment above it names the docs paths
  // it deliberately excludes, so scope the check to that block.
  const block = yml.slice(yml.indexOf('paths:'), yml.indexOf('workflow_dispatch:'));
  for (const doc of ['README', 'LICENSE', 'reference/', 'DESKTOP-VERSION']) {
    assert.ok(!block.includes(doc), `docs path ${doc} must not trigger a deploy`);
  }
});

test('bootstrap config uses the provided D1 database without existing settings', () => {
  const config = buildBootstrapConfig('account', '11111111-1111-1111-1111-111111111111');
  assert.equal(config.name, 'cf-zjjd');
  assert.equal(config.main, '../worker.js');
  assert.deepEqual(config.d1_databases, [{ binding: 'D1', database_id: '11111111-1111-1111-1111-111111111111' }]);
  assert.deepEqual(config.assets, { directory: '../static', binding: 'ASSETS', run_worker_first: true });
  assert.equal(config.vars.NODES.split(',').length, 75);
  assert.equal(config.vars.proxyip, '47.75.125.163:443');
  assert.equal(config.vars.proxyip_backup, '47.57.181.17:443');
  assert.throws(() => buildBootstrapConfig('account', 'not-a-database-id'), /D1_DATABASE_ID/);
});

test('deployment preserves database IDs and never writes credentials into config', () => {
  const settings = { bindings: [
    {type:'d1',name:'D1',id:'original-database'},
    {type:'d1',name:'OTHER_DB',id:'other-database'},
    {type:'assets',name:'ASSETS'},
    {type:'secret_text',name:'UUID'},
    {type:'plain_text',name:'COUNTRY',text:'US'}
  ]};
  const config = buildConfig(settings, 'account');
  assert.equal(config.keep_vars,true);
  assert.equal(config.observability.enabled, true);
  assert.deepEqual(config.assets, { directory: '../static', binding: 'ASSETS', run_worker_first: true });
  assert.equal(buildBootstrapConfig('account', '11111111-1111-1111-1111-111111111111').observability.enabled, true);
  assert.deepEqual(config.d1_databases.map(b=>b.database_id),['original-database','other-database']);
  assert.deepEqual(config.vars, buildNodeVars());
  assert.equal(config.vars.NODES.split(',').length, 75);
  assert.ok(!('UUID' in config.vars), 'UUID must remain a Worker secret and is never written to deploy config');
  assert.ok(Buffer.byteLength(config.vars.NODES, 'utf8') < 5000, 'node list stays within Cloudflare per-variable limit');
  assert.throws(()=>buildConfig({bindings:[]},'account'),/D1/);
  assert.throws(()=>buildConfig({bindings:[settings.bindings[0]]},'account'),/UUID/);
  assert.throws(()=>buildConfig({bindings:[...settings.bindings,{type:'kv_namespace',name:'KV'}]},'account'),/additional/);
});

test('regular deploy config always carries the production route', () => {
  // aa.xiluobo.eu.org is a proxied placeholder (100::) record: without this
  // route in the generated config, a deploy drops routing and the site
  // returns Cloudflare 522.
  const settings = { bindings: [
    {type:'d1',name:'D1',id:'original-database'},
    {type:'secret_text',name:'UUID'}
  ]};
  const config = buildConfig(settings, 'account');
  assert.equal(config.name, 'cf-zjjd');
  assert.deepEqual(config.routes, [{ pattern: 'aa.xiluobo.eu.org/*', zone_name: 'xiluobo.eu.org' }]);
  assert.deepEqual(config.routes, DEPLOY_ROUTES);
  // First-deploy bootstrap may run before the zone/DNS exist, so it stays
  // route-free; the next regular deploy adds the route.
  assert.ok(!('routes' in buildBootstrapConfig('account', '11111111-1111-1111-1111-111111111111')));
});
