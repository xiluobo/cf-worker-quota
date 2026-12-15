// Node health prober: check every configured entry from this machine, then
// POST one report to the Worker's /health/report.
//
// Run it from a network vantage point that matters (the same caveat as
// scan-ips.mjs: a GitHub runner says nothing about a China phone), on a
// schedule of your choosing; the Worker accepts at most one report a minute per source (home/github)
// and pages mark results older than 24 h as 已过期.
//
// A TLS entry gets one TLS connection (SNI = the Worker hostname, or
// --domain) plus one GET /cdn-cgi/trace, reusing scan-ips.mjs; a non-TLS
// entry gets a bare TCP connect, which proves reachability only. This never
// opens a tunnel, never sends a UUID, and the report identifies nodes only
// by the secret-salted hash the Worker expects — no host leaves this machine
// except to the node being probed itself.
//
// Usage:
//   NODE_HEALTH_SECRET=... WORKER_URL=https://your-worker.example \
//     node scripts/probe-nodes.mjs [--nodes nodes/cloudflare.txt] [--dry-run]
// The nodes file must match the deployed NODES list (host:port#CC per line);
// entries the Worker does not have configured make it reject the report.
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { connect as tcpConnect } from 'node:net';
import { fileURLToPath } from 'node:url';
import { CF_TLS_PORTS, probe as tlsProbe } from './scan-ips.mjs';
import { parseNodes } from './update-nodes.mjs';

// Same format as nodeHealthId() in worker.js; a test cross-checks them.
export function nodeIdFor(secret, node, source = 'home') {
  const key = `${String(node.host).toLowerCase()}:${node.port}#${String(node.country || '').toUpperCase()}`;
  return createHash('sha256').update(`cf-worker-quota:node-health:v2\n${secret}\n${source}\n${key}`).digest('hex');
}

// host:port#CC lines (the nodes/cloudflare.txt shape, validated by
// update-nodes.mjs) into { host, port, country, tls }.
export function parseNodeEntries(text) {
  return parseNodes(text).nodes.map(entry => {
    const hash = entry.lastIndexOf('#');
    const endpoint = entry.slice(0, hash);
    const colon = endpoint.lastIndexOf(':');
    const host = endpoint.slice(0, colon).replace(/^\[|\]$/g, '');
    const port = Number(endpoint.slice(colon + 1));
    return { host, port, country: entry.slice(hash + 1), tls: CF_TLS_PORTS.has(port) };
  });
}

// Short error codes only, matching what /health/report accepts. Anything
// shaped like a message (spaces, URLs, hosts) collapses to 'probe-failed'.
export function errorCode(value) {
  const s = String(value || '');
  return /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(s) ? s : 'probe-failed';
}

function tcpProbe(node, { timeoutMs = 4000 } = {}) {
  return new Promise(resolve => {
    const started = performance.now();
    const socket = tcpConnect({ host: node.host, port: node.port });
    let done = false;
    const finish = result => { if (!done) { done = true; socket.destroy(); resolve(result); } };
    socket.setTimeout(timeoutMs);
    socket.on('connect', () => finish({ ok: true, tlsMs: null,
      latencyMs: Math.round(performance.now() - started), colo: null }));
    socket.on('timeout', () => finish({ ok: false, error: 'timeout', tlsMs: null,
      latencyMs: Math.round(performance.now() - started) }));
    socket.on('error', e => finish({ ok: false, error: e.code || 'probe-failed', tlsMs: null,
      latencyMs: Math.round(performance.now() - started) }));
  });
}

export function defaultProbe(node, options = {}) {
  return node.tls
    ? tlsProbe({ ip: node.host, port: node.port }, options)
    : tcpProbe(node, options);
}

// Bounded-concurrency probing with an injectable probe, so tests run fully
// offline. Results keep input order and carry the time each check started.
export async function probeNodes(nodes, { probeImpl = defaultProbe, concurrency = 10,
  domain, timeoutMs = 4000, now = Date.now } = {}) {
  const results = new Array(nodes.length);
  let next = 0;
  async function worker() {
    while (next < nodes.length) {
      const i = next++;
      const checkedMs = now();
      let r;
      try { r = await probeImpl(nodes[i], { domain, timeoutMs }); }
      catch (e) { r = { ok: false, error: e?.code || 'probe-failed' }; }
      results[i] = { ...r, checkedMs };
    }
  }
  await Promise.all(Array.from({ length: Math.min(Math.max(1, concurrency), nodes.length || 1) }, worker));
  return results;
}

// The wire report: hashed ids and measurements only. No host, no country
// claim (the Worker derives it), no secret.
export const HEALTH_SOURCES = ['home', 'github'];
export function buildReport(nodes, results, secret, source = 'home') {
  if (!HEALTH_SOURCES.includes(source)) throw new Error('--source must be home or github');
  return { source, nodes: nodes.map((node, i) => {
    const r = results[i] || { ok: false, error: 'probe-failed' };
    return {
      node_id: nodeIdFor(secret, node, source),
      status: r.ok ? 'ok' : 'fail',
      tls_ms: Number.isInteger(r.tlsMs) ? r.tlsMs : null,
      total_ms: Number.isInteger(r.latencyMs) ? r.latencyMs : null,
      colo: r.ok && /^[A-Z]{3}$/.test(r.colo || '') ? r.colo : '',
      error: r.ok ? '' : errorCode(r.error),
      checked_ms: r.checkedMs,
    };
  }) };
}

export async function sendReport({ url, secret, report, fetchImpl = fetch }) {
  const base = new URL(url);
  if (base.protocol !== 'https:' && base.hostname !== 'localhost' && base.hostname !== '127.0.0.1')
    throw new Error('WORKER_URL must be https (the secret travels in a header)');
  const res = await fetchImpl(new URL('/health/report', base), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${secret}` },
    body: JSON.stringify(report),
  });
  if (!res.ok) throw new Error(`health report refused: HTTP ${res.status} ${(await res.text()).slice(0, 200)}`);
  return res.json();
}

export function parseArgs(argv, env = process.env) {
  const o = { url: env.WORKER_URL || '', nodes: null, domain: '', concurrency: 10,
    timeoutMs: 4000, dryRun: false, source: '' };
  const num = (v, name) => { const n = Number(v); if (!Number.isFinite(n) || n <= 0) throw new Error(`${name} needs a positive number`); return n; };
  for (let i = 0; i < argv.length; i++) {
    const [flag, inline] = argv[i].split('=');
    const value = () => inline ?? argv[++i];
    if (flag === '--url') o.url = value();
    else if (flag === '--nodes') o.nodes = value();
    else if (flag === '--domain') o.domain = value();
    else if (flag === '--concurrency') o.concurrency = Math.max(1, Math.min(50, num(value(), flag)));
    else if (flag === '--timeout') o.timeoutMs = num(value(), flag);
    else if (flag === '--source') o.source = value();
    else if (flag === '--dry-run') o.dryRun = true;
    else if (flag === '--help' || flag === '-h') o.help = true;
    else throw new Error(`Unknown option ${flag}`);
  }
  if (o.source && !HEALTH_SOURCES.includes(o.source)) throw new Error('--source must be home or github');
  if (o.domain && !/^(?:[a-z0-9-]+\.)+[a-z]{2,}$/i.test(o.domain)) throw new Error('--domain must be a hostname');
  return o;
}

const HELP = `Usage: NODE_HEALTH_SECRET=... node scripts/probe-nodes.mjs [options]
  --url URL        Worker base URL (or WORKER_URL); https required
  --nodes FILE     host:port#CC list matching the deployed NODES (default nodes/cloudflare.txt)
  --domain HOST    TLS SNI / Host for /cdn-cgi/trace (default: the Worker hostname)
  --concurrency N  parallel probes (default 10)   --timeout MS  per-probe timeout (default 4000)
  --source SOURCE  home or github (required to send; records are kept per source)
  --dry-run        probe and print a summary, send nothing
Latency is from this machine. Run it where your buyers are.`;

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    const o = parseArgs(process.argv.slice(2));
    if (o.help) { console.log(HELP); process.exit(0); }
    const secret = String(process.env.NODE_HEALTH_SECRET || '').trim();
    if (!secret) throw new Error('Set NODE_HEALTH_SECRET (the same secret as on the Worker).');
    if (!o.url && !o.dryRun) throw new Error('Set --url or WORKER_URL.');
    if (!o.source && !o.dryRun) throw new Error('Set --source home or --source github.');
    const nodes = parseNodeEntries(await readFile(
      o.nodes || new URL('../nodes/cloudflare.txt', import.meta.url), 'utf8'));
    const domain = o.domain || (o.url ? new URL(o.url).hostname : 'www.cloudflare.com');
    const results = await probeNodes(nodes, { ...o, domain });
    const ok = results.filter(r => r.ok).length;
    if (o.dryRun) {
      console.log(`Dry run: ${ok}/${nodes.length} entries reachable from this machine; nothing sent.`);
    } else {
      const sent = await sendReport({ url: o.url, secret, report: buildReport(nodes, results, secret, o.source) });
      console.log(`Reported ${sent.updated} nodes (${ok} reachable from this machine).`);
    }
  } catch (e) { console.error(e.message); process.exitCode = 1; }
}
