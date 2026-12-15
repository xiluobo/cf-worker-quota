-- cf-worker-quota D1 schema. Applied by the deploy workflow on every deploy
-- (`wrangler d1 execute --file schema.sql`); all statements are idempotent,
-- so re-running never resets usage, users, or orders.
-- `traffic` is the owner's quota ledger (one row, keyed by the owner UUID).
-- `users` holds one row per buyer: their own quota, expiry, country and status.
-- `orders` holds purchase orders created from /buy; an order becomes a `users`
-- row when the owner approves it in /admin/orders.
-- `rate_limits`, `connections`, `user_meta`, `usage_marks` and `audit_log`
-- are the security tables (rate limiting, concurrent-connection tracking,
-- IP/region binding + rotation time, usage snapshots for the spike flag, and
-- the audit log). All are created only if missing, and no statement here
-- alters an existing table, so re-running is safe on a live database.

CREATE TABLE IF NOT EXISTS traffic (
  uuid TEXT PRIMARY KEY,
  used_bytes INTEGER NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
  updated_at INTEGER
);

CREATE TABLE IF NOT EXISTS users (
  uuid TEXT PRIMARY KEY,
  total_bytes INTEGER NOT NULL,
  used_bytes INTEGER NOT NULL DEFAULT 0,
  expires_ms INTEGER NOT NULL,
  country TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  created_ms INTEGER NOT NULL,
  note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_users_created ON users (created_ms);

CREATE TABLE IF NOT EXISTS orders (
  id TEXT PRIMARY KEY,
  plan_label TEXT NOT NULL,
  traffic_gb REAL NOT NULL,
  days INTEGER NOT NULL,
  price_cny REAL NOT NULL,
  amount_cny REAL NOT NULL,
  country TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  buyer_txn TEXT NOT NULL DEFAULT '',
  created_ms INTEGER NOT NULL,
  activated_ms INTEGER,
  uuid TEXT
);
CREATE INDEX IF NOT EXISTS idx_orders_created ON orders (created_ms);

-- Fixed-window rate-limit counters, one row per key (`buy:<ip>`,
-- `sub:<uuid>`, `rotate:<uuid>`, `audit:<kind>:<key>`). The window restarts
-- in place, so rows never accumulate and no cleanup job is needed.
CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY,
  count INTEGER NOT NULL DEFAULT 0,
  window_start INTEGER NOT NULL
);

-- Live tunnel connections per buyer (owner exempt). Rows go stale after
-- ~3 min without a last_seen refresh; registration deletes them.
CREATE TABLE IF NOT EXISTS connections (
  uuid TEXT NOT NULL,
  conn_id TEXT NOT NULL,
  last_seen INTEGER NOT NULL,
  PRIMARY KEY (uuid, conn_id)
);
CREATE INDEX IF NOT EXISTS idx_connections_last_seen ON connections (last_seen);

-- Per-buyer security metadata, keyed by UUID (moves with the UUID on
-- rotation): first/last seen IP + country for the IP/region flag, and the
-- last rotation time for the self-service rotation frequency limit.
CREATE TABLE IF NOT EXISTS user_meta (
  uuid TEXT PRIMARY KEY,
  first_ip TEXT NOT NULL DEFAULT '',
  first_country TEXT NOT NULL DEFAULT '',
  last_ip TEXT NOT NULL DEFAULT '',
  last_country TEXT NOT NULL DEFAULT '',
  rotated_ms INTEGER NOT NULL DEFAULT 0
);

-- Hourly usage snapshots per buyer, for the usage-spike flag. Pruned to the
-- last 48 h on insert; the spike check compares current usage against the
-- oldest mark inside its window.
CREATE TABLE IF NOT EXISTS usage_marks (
  uuid TEXT NOT NULL,
  ts INTEGER NOT NULL,
  used_bytes INTEGER NOT NULL,
  PRIMARY KEY (uuid, ts)
);

-- Audit log: admin actions (approve, reject, rotate, self_rotate, disable,
-- enable) and security events (bad_uuid, quota_block). Security events are
-- throttled to one row per (kind, key) per hour in code. Prune old rows
-- periodically; the worker never deletes from this table itself.
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  kind TEXT NOT NULL,
  uuid TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log (ts);

-- Latest node health check, one row per configured node, written only by
-- POST /health/report (NODE_HEALTH_SECRET). `node_id` is a secret-salted
-- SHA-256 of host:port#country: this table deliberately holds no host, node
-- link, UUID, or secret, and its columns are exactly the ten below. The
-- country comes from the Worker's own node configuration, not the report.
-- checks/successes accumulate across reports; every other column is the
-- latest result. Missing table = pages show 未检查, never an error.
CREATE TABLE IF NOT EXISTS node_health (
  node_id TEXT PRIMARY KEY,
  country TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  tls_ms INTEGER,
  total_ms INTEGER,
  colo TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '',
  checked_ms INTEGER NOT NULL,
  checks INTEGER NOT NULL DEFAULT 0,
  successes INTEGER NOT NULL DEFAULT 0
);
