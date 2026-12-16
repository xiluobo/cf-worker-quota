# cf-worker-quota

[中文](README.zh-CN.md) | English

A Cloudflare Worker VLESS-over-WebSocket proxy with **strict D1-based traffic quota** and **expiry control**. It keeps 13 direct node slots, country labels and D1 traffic history, and adds a hard traffic cap and an expiry date. The deploy entry is `worker.js`; the built-in Alipay and WeChat payment images are bundled in `worker.js` and deployed through GitHub Actions. The desktop source in `reference/desktop-version.js` is for reference only and is not deployed. It also ships a lightweight commercial model: buyers pick a plan and a country on `/buy`, pay by scanning the merchant's 收款码, and the owner approves the order to provision their account.

## Features

- **VLESS over WebSocket** proxy. The owner UUID keeps the global quota; buyers get their own UUID, quota, expiry and country in the D1 `users` table, billed per account and isolated from each other and from the owner.
- **Lightweight commercial model**: `/buy` lists plans and countries; the buyer pays by scanning the merchant's 收款码, submits the order, and the owner approves it in `/UUID/admin/orders` to provision the account. Payment confirmation is manual in this version — there is no WeChat/Alipay API or webhook yet (see the commercial section below).
- **Batched quota**: usage is buffered per connection and flushed to D1 every 1 MiB or 1 s with one atomic conditional write, so the recorded usage can never exceed the cap (the D1 free tier allows 100k row writes/day — per-chunk writes would cap a tunnel at ~6.4 GiB/day). First-packet payload, uploads, downloads and DNS queries/responses are counted; protocol overhead (VLESS, WebSocket, TLS, DNS length prefixes) is not.
- **Expiry control**: new connections are refused after the expiry date; existing connections are closed by a timer and a pre-forward check.
- **13 nodes** by default (`ip1`…`ip13` / `pt1`…`pt13`), slots 1–7 non-TLS, 8–13 TLS; country-label names carry remaining/total shared traffic and expiry (e.g. `美国🇺🇸-1 | 剩99.85G/共100.00G | 2027-12-31`). Set `NODES` to replace the list with any number of `host:port#country` entries.
- **Direct nodes only**: subscription formats, per-node subscriptions and subscription QR codes are disabled with HTTP 410.
- **Usage endpoint** (`/UUID/usage`) returning usage JSON.
- **Hardened errors**: the entry `fetch` never ends in Cloudflare Error 1101. Missing UUID, missing D1 binding or a missing `traffic` table produce clear 4xx/5xx plain-text messages; unexpected errors are logged to Workers Logs (UUID redacted).
- **No external JS/CSS** on the status page; dynamic text is escaped, with CSP, no-embed, no-cache and no-referrer headers. Unknown paths return 404 and `request.cf` is never exposed.

## Quick start

### Deploy to an existing Worker

1. Back up the existing Worker code, variables and D1 database first.
2. In the Worker settings, confirm the D1 binding is named **`D1`** and points at the existing database.
3. Run `schema.sql` in that D1 database console. It only creates tables if they do not exist — it **never clears or resets existing records**. An existing `traffic` table is reused as-is.
4. Set the environment variables below. The original UUID must be configured as the **`UUID`** secret; use lowercase and keep it identical to the `traffic.uuid` record, or a new billing record is created.
5. Replace the Worker code with `worker.js` and set the compatibility date to `2026-09-30`. No third-party runtime dependencies.

### First deploy

If the `cf-worker-quota` Worker does not exist yet, the deploy script cannot read existing settings and fails with a message saying what is missing. Either:

1. Create the Worker manually in the console first — bind a D1 database (binding name `D1`) and set the `UUID` variable — then run the workflow, which reuses the existing bindings; or
2. Add an Actions variable `D1_DATABASE_ID` (the D1 database ID) and the workflow generates a first-deploy config from it. After the first deploy, add the `UUID` variable in the Worker console or the Worker cannot serve traffic.

After publishing, open `https://<your-domain>/<your-UUID>` on the Worker's real service domain (the `dash.cloudflare.com` address is not the node page), copy fresh direct nodes, and verify billing, DNS and expiry control with a small amount of traffic first.

## Environment variables

| Name | Required | Meaning / default |
|---|---|---|
| `UUID` | Yes | A single UUID v4; the lowercase `uuid` name is also accepted and takes precedence when both exist. Use the secret type. |
| `D1` | Yes | D1 database binding. If it is missing or unhealthy, proxy requests are refused — never served without billing. |
| `COUNTRY` | No | Country code, Chinese name, flag, or a combination; default `US`. All 249 officially assigned ISO 3166-1 alpha-2 country/territory codes are built in with Simplified Chinese names, plus `EU` (欧盟) and `XK` (科索沃) as common extensions; `UK` is normalized to `GB`. Display label only, it does not select the exit region. |
| `TOTAL_TRAFFIC` | No | Total quota in GiB (1024³ bytes); default `100`; decimals allowed, `0` disables the service. |
| `EXPIRE_DATE` | No | Default `2027-12-31`; a bare date means that day **UTC 23:59:59.999**. ISO timestamps with a timezone are also accepted, e.g. `2027-12-31T23:59:59+08:00`. |
| `proxyip` | No | Fallback TCP address, e.g. `example.com:443` or `[2001:db8::1]:443`. |
| `proxyip_backup` | No | Second fallback TCP address, tried after `proxyip` fails. |
| `cdnip` | No | Legacy status-page entry variable; unused by the direct-node page, parsed only for compatibility. |
| `ip1`…`ip13` | No | Entry address per node slot; original script defaults are kept. Use a domain or IP you have verified. |
| `pt1`…`pt13` | No | Port per node slot. TLS is bound to the slot (1–7 non-TLS, 8–13 TLS); changing a port does not change its TLS type. |
| `NODES` | No | Configurable node list; entries separated by newlines, commas, or semicolons, each `host:port#country` (port defaults to 443, country to the `COUNTRY` label; IPv6 must be bracketed, e.g. `[2001:db8::1]:443`). Names are numbered within each country label. When unset, the 13 `ip1`…`ip13` / `pt1`…`pt13` defaults are used. Each node also carries its 2-letter country code, which is what buyer country filtering uses. One Cloudflare Worker variable is capped at 5 KB, so a world-size list can be split across `NODES`, `NODES_2`, … `NODES_32`; present chunks are joined in numeric order and parsed as one list. The built-in world table only supplies labels — `/buy` still offers solely the countries actually present in the node list. |
| `PLANS` | No | Purchase plans as a JSON array of `{label, traffic_gb, days, price_cny}`. Default is 7 tiers: 日卡 10G/1 day ¥3, 周卡 50G/7 days ¥6, 轻量 100G/30 days ¥9, 标准 200G/30 days ¥16, 大流量 500G/30 days ¥29, 季卡 300G/90 days ¥26, 年卡 1000G/365 days ¥89. Country does not change the price. |
| `PAY_QR_URL` | No | Optional extra backup 收款码 (payment QR) URL shown alongside the built-in Alipay and WeChat codes. Must be an `http(s)` URL. |
| `TLS_ONLY` | No | `true` shows TLS direct nodes only; default `false` shows all direct nodes available to the account. |
| `MAX_CONNECTIONS` | No | Concurrent tunnels allowed per buyer UUID; default `64` (1–512). Owner UUID is exempt. One TCP flow is one WebSocket and a browser or app opens dozens at once, so this is not a device count. Best-effort (not exact): tracked in D1 with a ~3 min expiry, so a dead isolate can briefly leave a stale slot. |
| `ADMIN` | No, strongly recommended | Admin second password. When set, admin pages need the owner UUID **and** this password (login form sets a session cookie; POST actions also accept it as a form field). When unset, the owner UUID alone is enough and admin shows a prominent warning; startup is not refused, so an existing deployment does not break. See Security additions for setup. |
| `TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY` | No | Cloudflare Turnstile keys for `/buy` order submit. Set both to enable it fully: the `/buy` form shows the widget and the token is verified server-side before the order is created. When unset, no human verification. See Security additions for setup. |
| `ORDER_LIMIT` / `ORDER_WINDOW_MS` | No | `/buy` order rate limit per IP: default `5` orders per `3600000` ms (1 hour). Returns 429 when exceeded. |
| `ORDER_PAGE_LIMIT` / `ORDER_PAGE_WINDOW_MS` | No | `/order/<id>` lookup rate limit per IP, counted before the order is read: default `60` lookups per `3600000` ms (1 hour), enough for a buyer refreshing while waiting for approval while slowing enumeration. Returns 429 when exceeded. |
| `SUB_FETCH_LIMIT` / `SUB_FETCH_WINDOW_MS` | No | Unused since subscription routes were disabled; parsed only for old-environment compatibility. |
| `ROTATE_INTERVAL_DAYS` | No | Buyer self-service UUID rotation interval: default `30` days. |
| `SPIKE_THRESHOLD` / `SPIKE_WINDOW_MS` | No | Usage-spike flag: default `0.5` (50% of quota) burned within `86400000` ms (24 h) flags the buyer in admin for manual review. A value above 1 is read as a percent (50 = 50%). Flag only, never auto-disables. |
| `NODE_HEALTH_SECRET` | No | Enables node health checks. A long random secret (secret type), shared only with `scripts/probe-nodes.mjs`; it authenticates `POST /health/report` and salts the hashed node ids. Unset = the endpoint returns 503 and pages show 未检查. See Node health checks. |

Default entries are carried over from the original configuration and are not speed-tested or guaranteed reachable. Do not treat a country label as evidence of the exit region.

## Access paths

| Path | Function |
|---|---|
| `/UUID` | Direct-node status page: quota, remaining traffic, expiry, status; one-click copy |
| `/UUID/ty`, `/pty`, `/cl`, `/pcl`, `/sb`, `/psb` | Disabled; always HTTP 410 |
| `/UUID/usage` | Usage JSON: total bytes and expiry status |
| `/UUID/n1`…`/UUID/nN` | Disabled; always HTTP 410 |
| `/UUID/qr/<subscription target>` | Disabled; always HTTP 410 |
| `/` or `/ws` + WebSocket Upgrade | Proxy entry, UUID verified inside the protocol; the legacy `/?ed=2560` path still works |
| `/buy` | Purchase page: pick a plan and country, scan the Alipay or WeChat 收款码, then submit the order |
| `/payment-qr/alipay.jpg`, `/payment-qr/wechat.jpg` | Built-in Alipay and WeChat payment images |
| `/order/<id>` | Order status page: pending, active (direct nodes for the purchased country), or rejected |
| `/UUID/admin/users` | Owner only: read-only list of buyer accounts (UUID truncated, country, quota, expiry, status) |
| `/UUID/admin/orders` | Owner only: order list with approve / reject actions for pending orders |
| `/UUID/admin/nodes` | Owner only: every configured node with its latest health (names and countries only, no hosts) |
| `POST /health/report` | Node health report from `scripts/probe-nodes.mjs`; `Authorization: Bearer <NODE_HEALTH_SECRET>`, at most one accepted report a minute |

Direct node links contain connection credentials — share them only with people allowed to use the node.

## Commercial model (lightweight)

- **Plans** (default, configurable via `PLANS`): 日卡 10G / 1 day — ¥3; 周卡 50G / 7 days — ¥6; 轻量 100G / 30 days — ¥9; 标准 200G / 30 days — ¥16; 大流量 500G / 30 days — ¥29; 季卡 300G / 90 days — ¥26; 年卡 1000G / 365 days — ¥89. Traffic and expiry start at activation. Country does not change the price.
- **Flow**: the buyer opens `/buy`, picks a plan and a country, scans either built-in Alipay or WeChat code, optionally enters the payment transaction number, and clicks 我已付款. That creates a pending order (`orders` table) and redirects to `/order/<id>`, which only the holder of that order id can use to see the direct nodes. Optional `PAY_QR_URL` adds a backup QR image.
- **Approval is manual**: the owner opens `/UUID/admin/orders` and approves the order after confirming the payment. Approval generates the buyer's UUID, inserts their `users` row (quota = plan traffic, expiry = approval time + plan days, country = order country), and marks the order active. Approving twice provisions only once. Rejecting marks the order rejected.
- **Per-buyer behaviour**: a buyer's order and status pages only include direct nodes of their purchased country, named with their remaining/total shared traffic and expiry. Subscription routes return 410 for every account; the owner still sees all configured direct nodes with the global quota, but no subscription links.
- **Payment is semi-automatic in this version**: the built-in Alipay and WeChat codes are static images; there is no merchant API, webhook, or automatic payment confirmation. The owner must check and approve each payment manually.
- **Caveats**: the order id is the only credential for `/order/<id>` — treat it as a private link. New ids carry 128 bits of entropy (32 hex digits after `ORD-`) and lookups are rate-limited per IP; shorter ids issued earlier still resolve by their exact stored id. A country is only offered on `/buy` when at least one node in `NODES` resolves to that country code; with the 13 default nodes (all one country) only that country is offered.

## Security additions

All of these degrade gracefully when their env vars are unset (current behaviour is kept); setting a var only tightens things. No TOTP.

- **Concurrent-connection limit** (`MAX_CONNECTIONS`, default 64, 1–512, owner exempt): one TCP flow is one WebSocket, so the default is far above a device count. A buyer's live tunnels are tracked in D1 (`connections` table) with a ~3 min expiry and a keep-alive refresh at most once a minute while data flows. Best-effort, not exact real-time counting. Connections over the cap are closed with 1008. If the table is missing the tunnel proceeds untracked, so the limit never breaks a connection.
- **Admin UUID rotation**: `/UUID/admin/users` has a 轮换UUID button per buyer. The old UUID is void immediately and a new one is shown once for the admin to pass on. The users row, orders, IP binding and usage marks all move to the new UUID.
- **Buyer self-service rotation**: a buyer can rotate their own UUID from their status page (POST `/UUID/rotate`), at most once per `ROTATE_INTERVAL_DAYS` (default 30) and a few attempts per hour. The owner UUID cannot rotate here.
- **Admin disable / enable**: `/UUID/admin/users` can disable a buyer (the tunnel blocks and the status page shows disabled) and re-enable them.
- **`/buy` and order-page rate limiting** (`ORDER_LIMIT` / `ORDER_WINDOW_MS`, `ORDER_PAGE_LIMIT` / `ORDER_PAGE_WINDOW_MS`): per-IP caps, 429 when exceeded. The order page defaults to 60 lookups per hour, counted before the order is read, so unknown ids spend the same budget.
- **Admin second password** (`ADMIN`, strongly recommended in production): in the Cloudflare dashboard, open this Worker's settings, add `ADMIN` under variables and secrets (secret type recommended) with a strong password used only for this admin, save/deploy the setting, then reopen admin and confirm the login page appears. When set, admin needs the owner UUID and this password. A login form at `/UUID/admin/login` sets an HttpOnly session cookie (SHA-256 of password + owner UUID); POST actions also accept the password as a form field. Never put it in a URL or commit it. While unset, admin still opens with the owner UUID alone but shows a prominent warning.
- **Subscriptions disabled**: `/ty`, `/pty`, `/cl`, `/pcl`, `/sb`, `/psb`, `/n<number>` and subscription QR routes always return 410; `SUB_FETCH_*` remains only for old-environment compatibility.
- **Turnstile** (`TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY`, optional): create a Turnstile widget for the Worker's real hostname in the Cloudflare dashboard, then add both `TURNSTILE_SITE_KEY` and `TURNSTILE_SECRET_KEY` to this Worker's variables and secrets (secret type for the latter), save/deploy, and test the widget and an order on `/buy`. When set, the payment form shows the widget and the token is verified server-side before the order is created. When unset, verification is skipped.
- **Usage-spike flag** (`SPIKE_THRESHOLD` / `SPIKE_WINDOW_MS`): buyers who burn ≥50% of quota within 24 h (hourly usage snapshots in `usage_marks`) are flagged 用量激增 in the admin users list. Flag only, never auto-disables.
- **IP/region binding**: the IP + country a buyer first connects from is recorded (`user_meta`); a later country change is flagged IP/地区变化 in admin. Flag only, never blocks — a bare IP change inside one country is normal and is shown but does not flag.
- **Audit log** (`audit_log` table, listed at `/UUID/admin/audit`): admin actions (approve, reject, rotate, self_rotate, disable, enable) and security events (bad UUID guesses, quota blocks). Security events are throttled to one row per (kind, key) per hour. Prune old rows periodically; the worker never deletes from this table.
- **Dashboard-level (not code, still to set up in Cloudflare)**: WAF rate-limiting rules on the zone, and Cloudflare Access protecting the admin path.

## Node health checks

Optional, and off until `NODE_HEALTH_SECRET` is set. Two vantage points report independently and are stored and shown per source, never overwriting each other: **home** (a representative home network) and **GitHub** (a GitHub Actions runner, US/EU — an entry answering there does not prove a China phone can use it). The Worker itself never probes. The source is salted into the hashed node id, so the existing ten-column `node_health` table needs no migration: one row per node per source, rate-limited per source (one accepted report a minute each).

Setup (order matters):

1. The deploy workflow runs `schema.sql` idempotently on every deploy, and `nodes/**` changes now trigger it too, keeping prober lists in step with the deployed `NODES`.
2. The repository owner personally creates the `NODE_HEALTH_SECRET` Actions secret under **Settings → Secrets and variables → Actions → New repository secret**: a long random value used nowhere else. Never commit it or paste it into chat or a URL.
3. Manually run **Probe nodes (GitHub vantage)** once in Actions: it syncs that secret to Worker `cf-worker-quota` (only when missing, or on a manual `sync_secret` rotation — not hourly, to avoid churning Worker versions), then probes as `github`. Hourly at :07 after that.
4. Home Windows machine (Node.js 24+, git, always on, user logged in): clone this repo and run `powershell -ExecutionPolicy Bypass -File scripts\probe-home-setup.ps1`, entering the **same** secret at the hidden prompt. It is stored DPAPI-encrypted for the current user, a Task Scheduler job runs hourly at :37, and a first probe runs immediately. Each run does `git pull --ff-only` first and skips probing if that fails. Logs (timestamps and counts only) live in `%LOCALAPPDATA%\cf-worker-quota\probe-home.log`.

Verify on `/UUID/admin/nodes` (both sources per node); buyer pages show only their country, home first; the order page shows no milliseconds. Older than 24 h is 已过期; a missing table or D1 failure is 未检查.

Disable: turn off the Probe nodes workflow in Actions; at home `Disable-ScheduledTask -TaskName 'cf-worker-quota home probe'` (removal: see the setup script header). Rotation: change the Actions secret, dispatch the workflow with `sync_secret`, then re-run the home setup; old rows orphan and refill.

A TLS entry gets one TLS connection plus `GET /cdn-cgi/trace`; a non-TLS entry a bare TCP connect. Probing never opens a tunnel or sends a UUID, so 正常 only means the entry answered from that vantage point. The table holds no host, link, UUID, or secret; country comes from the Worker's configuration, and unknown sources/nodes/fields are rejected.

## Quota and billing model

- The original `traffic(uuid, used_bytes, updated_at)` table is kept, inheriting existing `used_bytes`.
- Billing counts **forwarded payload**, buffered per connection and flushed to D1 every 1 MiB or 1 s with one atomic conditional write, so the recorded usage never exceeds the cap. Bytes are forwarded before they are flushed, so concurrent connections can forward up to ~1 MiB each past the cap before their next flush fails and the connection is closed. Up to 1 MiB / 1 s of usage is lost if the Worker isolate is evicted before the flush. A failed flush drops the buffered bytes instead of retrying them, so they are never charged twice.
- When the locally known remaining quota cannot fit the next chunk, the buffered usage is flushed first and the connection is closed instead of sending a partial chunk; the flush itself refuses to record past the cap.
- A missing database, uninitialized table, database failure or invalid configuration refuses service; error details and keys are never returned to the client.
- Traffic is charged continuously (every 1 MiB / 1 s, plus a final flush when the connection closes), not only when a connection closes, so long-lived connections keep deducting. `/UUID/usage` shows the last flushed usage, so it can lag live traffic by up to 1 MiB / 1 s.

### Performance limits

This is a **batched-billing D1 design**: usage is buffered in memory and written to D1 every 1 MiB or 1 s, so one D1 operation covers up to 1 MiB of traffic instead of one 64 KiB chunk. That lifts the two ceilings of the old per-chunk design (100k D1 row writes/day on the free tier ≈ 6.4 GiB/day, and one D1 round-trip per chunk ≈ 1–3 MB/s per connection), but it is still bounded by Worker subrequest and D1 limits — do **not** treat it as an unlimited-traffic or high-throughput setup. Verify with small traffic first. For high-throughput use, manage quota and connections centrally with Durable Objects rather than lowering the charging frequency further and still claiming a strict cap.

## Troubleshooting (Error 1101 / 503)

- `Configure one valid UUID v4 in UUID` → add the `UUID` (or `uuid`) variable/secret.
- `D1 binding required ...` → bind a D1 database named `D1`.
- `A D1 table is missing; run schema.sql ...` → run `schema.sql` in that database console.
- `Invalid EXPIRE_DATE` / `Invalid TOTAL_TRAFFIC` → fix the variable.
- If you still see 1101, you are hitting a different deployment than this repo's latest code (e.g. an older copy pasted in the console, a same-named Worker under another account, or a custom-domain route pointing elsewhere). The workflow fails when `CLOUDFLARE_ACCOUNT_ID` is missing or is not a 32-character account ID, instead of falling back to a hardcoded account.

WebSocket binary frames: with compatibility dates ≥ 2026-03-17, Workers deliver WebSocket binary frames as `Blob`; this Worker sets `binaryType = 'arraybuffer'` before `accept()` and also accepts `Blob` frames, or tunnels would close immediately with 1003.

## GitHub Actions deploy

`.github/workflows/deploy.yml` runs on pushes to `main` and on manual trigger. Configure in the repository:

- Actions secret `CLOUDFLARE_API_TOKEN`, scoped to the target account, with Workers Scripts Edit and D1 Edit permissions. Without it the workflow stops at the prepare-deploy stage.
- Actions variable `CLOUDFLARE_ACCOUNT_ID`, the 32-character ID of the account you actually use.
- Actions variable (first deploy only) `D1_DATABASE_ID` — see "First deploy" above.
- The existing Worker must already be bound to `D1` and have the original `UUID` (or `uuid`) set, unless using the `D1_DATABASE_ID` first-deploy route.

The workflow reads the existing Worker settings, generates an uncommitted `.deploy/wrangler.jsonc`, and aborts on any unknown binding to avoid accidentally removing resource bindings. It keeps the database ID and console variables and never creates a replacement database. It then runs tests, a type check, a dry run, a non-destructive schema migration and the deploy. A successful deploy still needs client-side acceptance on the real service domain.

## Local verification

Requires Node.js 24; test dependencies are pinned and are not part of the deployed Worker.

```text
npm install
npm test
npm run check
```

Local `wrangler dev` needs a Wrangler whose bundled workerd supports compatibility date `2026-09-30`. The CI-pinned `wrangler@4.119.0` can `deploy --dry-run`, but its workerd only supports up to `2026-08-08` and cannot run this Worker locally; `npx wrangler@4.155.0 dev` can.

`tests/worker.test.mjs` runs the billing SQL against a real SQLite database and simulates sockets/WebSocket to verify the connection lifecycle. `tests/runtime.test.mjs` uses Miniflare/workerd to verify the real Workers runtime, D1 binding, direct nodes, subscription 410 responses and WebSocket authentication. Type checking uses checkJs with the Cloudflare Workers types; it is not a full strict TypeScript audit.

Tests write nothing to your Cloudflare account and do not replace acceptance testing with a real client and the real egress network.

## References

- [Workers best practices](https://developers.cloudflare.com/workers/best-practices/workers-best-practices/)
- [TCP sockets API](https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/)
- [D1 Prepared Statements](https://developers.cloudflare.com/d1/worker-api/prepared-statements/)
- [D1 Sessions](https://developers.cloudflare.com/d1/worker-api/d1-database/)
- [Sing-box config migration](https://sing-box.sagernet.org/migration/)

## License

MIT — see [LICENSE](LICENSE).
