-- cf-worker-quota D1 schema. Applied by the deploy workflow on every deploy
-- (`wrangler d1 execute --file schema.sql`); all statements are idempotent,
-- so re-running never resets usage, users, or orders.
-- `traffic` is the owner's quota ledger (one row, keyed by the owner UUID).
-- `users` holds one row per buyer: their own quota, expiry, country and status.
-- `orders` holds purchase orders created from /buy; an order becomes a `users`
-- row when the owner approves it in /admin/orders.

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
