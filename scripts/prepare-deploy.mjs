// Read existing bindings before deployment; never create a replacement database.
// Deployment entry is worker.js (the tested, quota-enforcing build).
// The desktop version lives in reference/desktop-version.js and is not deployed.
import { mkdir, writeFile } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export const WORKER_NAME = 'cf-worker-quota';
export const DEPLOY_ENTRY = '../worker.js';
// Production hostname routing. aa.xiluobo.eu.org has a proxied placeholder
// AAAA record (100::), so it only reaches this Worker through an explicit
// route. The route must be in every generated deploy config: deploying
// without it dropped the manually created route and the site returned
// Cloudflare 522 (connection timed out to the placeholder origin).
export const DEPLOY_ROUTES = [{ pattern: 'aa.xiluobo.eu.org/*', zone_name: 'xiluobo.eu.org' }];

// Keep production's preferred nodes and fallback egress reproducible from the
// tracked source files. Cloudflare caps a single Worker variable at 5 KB.
export function buildNodeVars() {
  const nodes = readFileSync(new URL('../nodes/cloudflare.txt', import.meta.url), 'utf8')
    .split(/\r?\n/).map(line => line.trim()).filter(line => line && !line.startsWith('#'));
  if (!nodes.length) throw new Error('nodes/cloudflare.txt contains no preferred IP nodes.');
  const nodeList = nodes.join(',');
  if (Buffer.byteLength(nodeList, 'utf8') > 5000) throw new Error('Preferred node list exceeds Cloudflare\'s 5 KB Worker variable limit.');
  const proxy = Object.fromEntries(readFileSync(new URL('../nodes/proxyip.txt', import.meta.url), 'utf8')
    .split(/\r?\n/).map(line => line.trim()).filter(line => line && !line.startsWith('#') && line.includes('='))
    .map(line => { const i = line.indexOf('='); return [line.slice(0, i).trim(), line.slice(i + 1).trim()]; }));
  for (const name of ['proxyip', 'proxyip_backup']) {
    if (!/^(?:\[[0-9a-f:]+\]|[a-z0-9.-]+):\d+$/i.test(proxy[name] || ''))
      throw new Error(`nodes/proxyip.txt must define a valid ${name}=host:port value.`);
  }
  return { NODES: nodeList, proxyip: proxy.proxyip, proxyip_backup: proxy.proxyip_backup };
}

export function buildConfig(settings, account) {
  const bindings = settings.bindings || [];
  const unsupported = bindings.filter(b =>
    !['d1', 'plain_text', 'secret_text'].includes(b.type) && !(b.type === 'assets' && b.name === 'ASSETS')
  );
  if (unsupported.length) {
    const details = unsupported.map(b => `${b.type}:${b.name}`).join(', ');
    throw new Error(`Existing Worker has additional bindings (${details}); reconcile its configuration before deploying.`);
  }
  const databases = bindings.filter(b => b.type === 'd1');
  const db = databases.find(b => b.name === 'D1');
  if (!db?.id) throw new Error('Bind the original database as D1 before deployment.');
  if (!bindings.some(b => ['UUID', 'uuid'].includes(b.name) && ['plain_text','secret_text'].includes(b.type))) {
    throw new Error('Configure the original UUID in the Worker environment before deployment.');
  }
  return {
    name: WORKER_NAME, main: DEPLOY_ENTRY, account_id: account, workers_dev: true,
    compatibility_date: '2026-09-30', keep_vars: true, observability: { enabled: true },
    vars: buildNodeVars(),
    assets: { directory: '../static', binding: 'ASSETS', run_worker_first: true },
    routes: DEPLOY_ROUTES,
    ...(settings.compatibility_flags?.length ? { compatibility_flags: settings.compatibility_flags } : {}),
    d1_databases: databases.map(b => ({ binding: b.name, database_id: b.id }))
  };
}

// First-deploy bootstrap: when the Worker does not exist yet, there are no
// settings to read. If D1_DATABASE_ID is provided, generate a config from it
// instead of failing. The UUID variable must then be set in the dashboard
// (or via wrangler secret) before the Worker can serve traffic.
// Bootstrap deliberately omits DEPLOY_ROUTES: on a first deploy the zone or
// the proxied placeholder DNS record may not exist yet, and a route would
// make wrangler fail. Once the Worker exists, buildConfig always carries
// the route, so the next regular deploy restores/keeps production routing.
export function buildBootstrapConfig(account, databaseId) {
  if (!/^[a-f0-9-]{32,36}$/i.test(databaseId || '')) {
    throw new Error('D1_DATABASE_ID is not a valid D1 database ID.');
  }
  return {
    name: WORKER_NAME, main: DEPLOY_ENTRY, account_id: account, workers_dev: true,
    compatibility_date: '2026-09-30', keep_vars: true, observability: { enabled: true },
    vars: buildNodeVars(),
    assets: { directory: '../static', binding: 'ASSETS', run_worker_first: true },
    d1_databases: [{ binding: 'D1', database_id: databaseId }]
  };
}

async function writeConfig(config) {
  await mkdir(new URL('../.deploy/', import.meta.url), { recursive: true });
  await writeFile(new URL('../.deploy/wrangler.jsonc', import.meta.url), JSON.stringify(config, null, 2));
}

if (typeof process !== 'undefined' && process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    const token = process.env.CLOUDFLARE_API_TOKEN;
    const account = process.env.CLOUDFLARE_ACCOUNT_ID;
    if (!token || !/^[a-f0-9]{32}$/i.test(account || '')) throw new Error('Cloudflare token and account ID are required.');
    const result = await fetch(`https://api.cloudflare.com/client/v4/accounts/${account}/workers/scripts/${WORKER_NAME}/settings`, {
      headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(20000)
    });
    if (result.status === 404) {
      const databaseId = process.env.D1_DATABASE_ID;
      if (databaseId) {
        await writeConfig(buildBootstrapConfig(account, databaseId));
        console.log('Worker does not exist yet; bootstrap config prepared from D1_DATABASE_ID.');
        console.log('After the first deploy, set the UUID variable in the Worker dashboard before serving traffic.');
      } else {
        throw new Error(
          `Worker '${WORKER_NAME}' does not exist yet. Create it first (bind a D1 database as 'D1' and set the UUID variable), ` +
          `or set the D1_DATABASE_ID variable to bootstrap the first deploy.`
        );
      }
    } else {
      if (!result.ok) throw new Error(`Cannot read existing Worker settings (HTTP ${result.status}).`);
      const data = await result.json();
      if (!data.success || !data.result) throw new Error('Cloudflare did not return Worker settings.');
      await writeConfig(buildConfig(data.result, account));
      console.log('Deployment config prepared using existing D1 bindings and synced preferred nodes/proxy fallbacks; other dashboard variables are preserved.');
    }
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
