-- 在已有 schema.sql 之后执行（均为幂等，可重复运行）
-- wrangler d1 execute <库名> --remote --file=schema-additions.sql

-- 防刷单：同一交易单号只能提交一次（空单号不受限）
-- 如果已有重复的 buyer_txn，建索引会失败，需先清理重复数据
CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_txn ON orders(buyer_txn) WHERE buyer_txn <> '';

-- 常用查询索引
CREATE INDEX IF NOT EXISTS idx_orders_created ON orders(created_ms);
CREATE INDEX IF NOT EXISTS idx_users_created ON users(created_ms);
CREATE INDEX IF NOT EXISTS idx_connections_uuid_seen ON connections(uuid, last_seen);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
CREATE INDEX IF NOT EXISTS idx_usage_marks_uuid_ts ON usage_marks(uuid, ts);
CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start);
