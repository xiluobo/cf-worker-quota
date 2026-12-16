[English](README.md) | 中文

# cf-worker-quota 改进版

这是一个基于 Cloudflare Worker 的 VLESS 代理：保留 VLESS over WebSocket、13 组直接节点、国家标签、D1 历史流量，并补全流量上限及到期控制。部署入口为 `worker.js`，支付宝和微信收款码图片已内嵌在 `worker.js`，通过 GitHub Actions 工作流部署。桌面版源码位于 `reference/desktop-version.js`，仅供对照参考，不参与部署。另带一个轻量商业版：买家在 `/buy` 选套餐和国家，扫商家收款码付款，商家在管理页确认后开通账号。

## 部署到现有 Worker

1. 先保存原 Worker 代码、环境变量及 D1 备份，以便回退。
2. 在现有 Worker 设置中确认数据库绑定名称为 **D1**，并指向原来的数据库。
3. 在该 D1 数据库控制台执行 `schema.sql`。它只在表不存在时建表，**不会清空或重置已有记录**。已有原版 `traffic` 表可直接沿用。
4. 设置下面的环境变量。必须将原来的 UUID 配置为 **UUID 密钥**；新源码没有硬编码账号。UUID 请使用小写并与原 `traffic.uuid` 记录一致，避免形成新的计费记录。
5. 用 `worker.js` 替换原代码，兼容性日期设为 `2026-09-30`。此 Worker 无第三方运行时依赖，不需要上传测试或安装包。

## 首次部署

如果 `cf-worker-quota` 这个 Worker 还不存在（例如新账号或刚删掉重建），部署脚本读不到现有设置时会直接报错并告诉你缺什么。两种办法：

1. 先在控制台手动建好 Worker：绑定一个 D1 数据库（绑定名 `D1`）、设置 `UUID` 变量，再跑工作流，脚本会沿用已有绑定。
2. 或者在仓库 Actions variables 里加一个 `D1_DATABASE_ID`（填 D1 数据库的 ID），工作流会用它生成首 deploy 配置；首 deploy 成功后，务必在 Worker 控制台补上 `UUID` 变量，否则无法提供服务。
6. 发布后，用 Worker 的实际服务域名访问 `https://你的域名/你的UUID`。Cloudflare 管理控制台的 `dash.cloudflare.com` 地址不是节点页地址。
7. 从节点页重新复制直接节点，并先用小流量连接检查计费、DNS 和到期控制。

本仓库不会修改或发布线上 Worker。真实出口连通性、Cloudflare 套餐限制及客户端版本仍需部署后验证。

## 环境变量

| 名称 | 必填 | 含义 / 默认值 |
|---|---|---|
| `UUID` | 是 | 单个 UUID v4；也兼容原来的小写变量名 `uuid`。两者同时存在时 `uuid` 优先。建议使用密钥类型。 |
| `D1` | 是 | 原 D1 数据库绑定；缺失或异常时拒绝代理请求，不会无计费放行。 |
| `COUNTRY` | 否 | 国家代码、中文名、国旗或组合，默认 `US`。内置全部 249 个 ISO 3166-1 alpha-2 正式国家/地区代码及简体中文名，另加常用扩展 `EU`（欧盟）、`XK`（科索沃）；`UK` 自动归一为 `GB`；只是显示标签，不选择出口地区。 |
| `TOTAL_TRAFFIC` | 否 | 总额度，单位 GiB（1024³ 字节），默认 `100`；允许小数，`0` 表示停用。 |
| `EXPIRE_DATE` | 否 | 默认 `2027-12-31`；纯日期表示该日 **UTC 23:59:59.999**。也支持带时区的 ISO 时间，如 `2027-12-31T23:59:59+08:00`。 |
| `proxyip` | 否 | 备用 TCP 地址，如 `example.com:443` 或 `[2001:db8::1]:443`。 |
| `proxyip_backup` | 否 | 第二备用 TCP 地址，`proxyip` 失败后才会尝试。 |
| `cdnip` | 否 | 旧展示页单节点入口变量；直接节点页不再使用，仅保留兼容。 |
| `ip1`…`ip13` | 否 | 各节点入口地址，沿用原脚本默认值；可以使用你验证过的域名或 IP。 |
| `pt1`…`pt13` | 否 | 对应端口。TLS 与节点槽位绑定：1–7 非 TLS，8–13 TLS；修改端口不会自动改变 TLS 类型。 |
| `NODES` | 否 | 可配节点列表；条目用换行、逗号或分号分隔，每条 `域名或IP:端口#国家`（端口默认 443，国家默认取 `COUNTRY` 标签；IPv6 须加方括号，如 `[2001:db8::1]:443`）。节点名按国家分别编号。未设置时沿用 13 个 `ip1`…`ip13` / `pt1`…`pt13` 默认值。每个节点同时带一个两位国家代码，买家按国家过滤就靠它。Cloudflare 单个 Worker 变量上限 5 KB，世界级大列表可拆到 `NODES`、`NODES_2` … `NODES_32`，代码按编号拼成一份再解析。内置世界表只提供标签，`/buy` 仍只卖节点列表里实际有的国家。 |
| `PLANS` | 否 | 购买套餐，JSON 数组，每项 `{label, traffic_gb, days, price_cny}`。默认 7 档：日卡 10G/1天 ¥3、周卡 50G/7天 ¥6、轻量 100G/30天 ¥9、标准 200G/30天 ¥16、大流量 500G/30天 ¥29、季卡 300G/90天 ¥26、年卡 1000G/365天 ¥89。国家不加价。 |
| `PAY_QR_URL` | 否 | 在内置支付宝和微信码之外额外显示的一张备用收款码地址（可选）。必须是 `http(s)` 地址。 |
| `TLS_ONLY` | 否 | `true` 时页面仅显示 TLS 直接节点；默认 `false` 显示账号可用的全部直接节点。 |
| `MAX_CONNECTIONS` | 否 | 每个买家 UUID 允许的同时在线连接数，默认 `64`（可设 1–512）；站长 UUID 不限。一条 TCP 流量就是一个 WebSocket，浏览器或 App 会同时开几十条，所以这不是设备数。尽力而为（非精确实时计数）：用 D1 记录，约 3 分钟过期，连接有流量时最多每分钟刷新一次。超过上限的连接会被 1008 关闭。表不存在时不限流，不会因此断连。 |
| `ADMIN` | 否，强烈建议 | 管理员第二密码。设置后，管理页除了站长 UUID 还要这个密码（登录页设置会话 Cookie，POST 操作也可把密码放表单字段）。不设置时只用 UUID，后台会显示醒目提醒；代码不会因此拒绝启动，以免现有部署直接中断。设置方法见“安全加固”。 |
| `TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY` | 否 | `/buy` 提交订单用的人机验证密钥。两个都要设置才会完整启用：购买页显示 Turnstile 组件，提交时服务端校验 token，失败则拒绝下单。不设置时不验证。设置方法见“安全加固”。 |
| `ORDER_LIMIT` / `ORDER_WINDOW_MS` | 否 | `/buy` 下单限流（按 IP）：默认 `5` 单 / `3600000` 毫秒（1 小时）。超了返回 429。 |
| `ORDER_PAGE_LIMIT` / `ORDER_PAGE_WINDOW_MS` | 否 | `/order/<id>` 查询限流（按 IP，在查订单前计数）：默认 `60` 次 / `3600000` 毫秒（1 小时），够买家等待开通时正常刷新，同时拖慢订单号枚举。超了返回 429。 |
| `SUB_FETCH_LIMIT` / `SUB_FETCH_WINDOW_MS` | 否 | 已停用订阅接口后不再使用；保留解析仅为兼容旧环境变量。 |
| `ROTATE_INTERVAL_DAYS` | 否 | 买家自助轮换 UUID 的间隔，默认 `30` 天。 |
| `SPIKE_THRESHOLD` / `SPIKE_WINDOW_MS` | 否 | 用量激增标记：默认 `0.5`（50% 额度）在 `86400000` 毫秒（24 小时）内用完，就在管理页标记。大于 1 按百分比理解（50 即 50%）。只标记，不自动停用。 |
| `NODE_HEALTH_SECRET` | 否 | 启用节点健康检查。一串够长的随机密钥（选密钥类型），只和 `scripts/probe-nodes.mjs` 共用；它验证 `POST /health/report`，也给节点哈希 ID 加盐。不设置时该接口返回 503，页面显示“未检查”。见“节点健康检查”。 |

默认入口仅沿用原配置，未测速或保证可达。不要把国家标签当成出口地区证据。

## 功能及访问路径

| 路径 | 功能 |
|---|---|
| `/UUID` | 直接节点展示页，显示额度、剩余流量、到期时间、状态；一键复制 |
| `/UUID/ty`、`/pty`、`/cl`、`/pcl`、`/sb`、`/psb` | 已停用，统一返回 410 |
| `/UUID/usage` | 使用量 JSON，字节总量与到期状态 |
| `/UUID/n1`…`/UUID/nN` | 已停用，统一返回 410 |
| `/UUID/qr/<订阅目标>` | 已停用，统一返回 410 |
| `/` 或 `/ws` + WebSocket Upgrade | 代理连接入口，使用协议内 UUID 验证；原 `/?ed=2560` 路径继续支持 |
| `/buy` | 购买页：选套餐和国家，扫支付宝或微信收款码付款并提交订单 |
| `/payment-qr/alipay.jpg`、`/payment-qr/wechat.jpg` | 内置的支付宝和微信收款码图片 |
| `/order/<id>` | 订单状态页：待确认、已开通（按购买国家生成的直接节点）或未通过 |
| `/UUID/admin/users` | 仅站长：用户列表只读（UUID 截断显示、国家、额度、到期、状态） |
| `/UUID/admin/orders` | 仅站长：订单列表，待确认订单可通过 / 拒绝 |
| `/UUID/admin/nodes` | 仅站长：全部配置节点及最近健康状态（只有名称和国家，不显示主机） |
| `POST /health/report` | `scripts/probe-nodes.mjs` 的健康上报；`Authorization: Bearer <NODE_HEALTH_SECRET>`，每分钟最多接受一次 |

节点名称是国家标签加序号，并附上页面生成时的剩余/总流量和到期日（例如 `美国🇺🇸-1 | 剩99.85G/共100.00G | 2027-12-31`）；流量是整个账号共用额度，不是每个节点各一份。设置 `NODES` 后每个节点可配自己的国家标签，节点数量也不再固定为 13。展示页只列直接节点链接，不提供订阅连接或订阅二维码。

客户展示页顶部提供公告栏；未设置时显示“暂无公告”。在 Cloudflare Worker 生产环境的变量中设置 `ANNOUNCEMENT` 即可显示自定义公告，内容按纯文本转义显示，最多读取 1000 个字符。

## 轻量商业版

- **套餐**（默认，可用 `PLANS` 改）：日卡 10G / 1天 ¥3；周卡 50G / 7天 ¥6；轻量 100G / 30天 ¥9；标准 200G / 30天 ¥16；大流量 500G / 30天 ¥29；季卡 300G / 90天 ¥26；年卡 1000G / 365天 ¥89。流量和有效期自开通时起算，国家不加价。
- **流程**：买家打开 `/buy`，选套餐和国家，扫描页面内置的支付宝或微信收款码，可填交易单号，点“我已付款”。系统生成一个待确认订单（`orders` 表），跳到 `/order/<id>`；只有拿到这个订单号的人才能看到直接节点。可选的 `PAY_QR_URL` 会在内置两码之外再显示一张备用码。
- **确认是手动的**：站长在 `/UUID/admin/orders` 核对收款后点“通过”，系统生成买家 UUID、写入 `users` 表（额度 = 套餐流量，到期 = 通过时间 + 套餐天数，国家 = 订单国家），订单变为已开通。重复点通过只会开通一次。点“拒绝”则订单作废。
- **买家行为**：买家的订单页和展示页只含他买的那个国家的直接节点，节点名显示他自己的剩余/总流量和到期日。订阅接口对所有账号停用并返回 410；站长仍看到全部配置直接节点和全局额度，但也没有订阅连接。
- **本版是半自动**：内置支付宝和微信收款码是静态图片，没有微信/支付宝商户接口、没有回调、没有自动确认。商家需人工核对并确认订单。
- **注意**：订单号就是 `/order/<id>` 的唯一凭证，当私密链接对待。新订单号有 128 位随机熵（`ORD-` 后 32 位十六进制），查询按 IP 限流；以前发出的短订单号仍可按原号查询。只有 `NODES` 里至少一个节点能解析出该国家代码时，这个国家才会在 `/buy` 出现；用 13 个默认节点（全是同一个国家）时只能卖那一个国家。

## 安全加固

以下全部在不设置对应变量时保持现有行为；设置了才收紧。没有 TOTP。

- **同时在线连接数**（`MAX_CONNECTIONS`，默认 64，可设 1–512，站长不限）：一条 TCP 流量就是一个 WebSocket，所以默认值远高于设备数。买家的在线隧道记在 D1（`connections` 表），约 3 分钟过期，有流量时最多每分钟刷新一次。尽力而为，不是精确实时计数。超过上限的连接会被 1008 关闭。表不存在时不限流，不会因此断连。
- **管理员轮换 UUID**：`/UUID/admin/users` 里每个买家有“轮换UUID”按钮。旧 UUID 立即失效，新 UUID 只显示一次，由管理员转交给买家。`users` 行、订单、IP 绑定、用量快照都会跟着新 UUID 走。
- **买家自助轮换**：买家在自己的展示页点“轮换我的 UUID”（POST `/UUID/rotate`），`ROTATE_INTERVAL_DAYS`（默认 30 天）内只能轮换一次，每小时也只能尝试几次。站长 UUID 不能在这里轮换。
- **管理员停用 / 启用**：`/UUID/admin/users` 可以停用买家（隧道会被拦，状态页显示已停用）和重新启用。
- **下单与订单页限流**（`ORDER_LIMIT` / `ORDER_WINDOW_MS`、`ORDER_PAGE_LIMIT` / `ORDER_PAGE_WINDOW_MS`）：均按 IP 限流，超了返回 429。订单页默认每小时 60 次，且在查订单前计数，未知订单号也消耗同一额度。
- **管理员第二密码**（`ADMIN`，强烈建议在线上设置）：在 Cloudflare 控制台打开该 Worker 的设置，在变量与密钥中添加 `ADMIN`，建议选密钥类型并填一个只用于此后台的强密码，保存/部署该设置后重新打开后台确认出现登录页。设置后，管理页除了站长 UUID 还要这个密码。登录页 `/UUID/admin/login` 设置 HttpOnly 会话 Cookie（密码 + 站长 UUID 的 SHA-256）；POST 操作也可把密码放表单字段。密码绝不放 URL，也不要提交到仓库。未设置时后台仍可只凭站长 UUID 打开，但会显示醒目提醒。
- **订阅接口停用**：`/ty`、`/pty`、`/cl`、`/pcl`、`/sb`、`/psb`、`/n编号` 和订阅二维码统一返回 410；`SUB_FETCH_*` 仅保留旧变量兼容。
- **Turnstile**（`TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY`，可选）：先在 Cloudflare 控制台的 Turnstile 中为 Worker 实际域名创建组件，再到该 Worker 的变量与密钥中同时添加 `TURNSTILE_SITE_KEY` 和 `TURNSTILE_SECRET_KEY`（后者选密钥类型），保存/部署后在 `/buy` 实测组件和下单。设置后付款页显示人机验证组件，提交时服务端校验 token 再下单；不设置时不验证。
- **用量激增标记**（`SPIKE_THRESHOLD` / `SPIKE_WINDOW_MS`）：24 小时内用掉 ≥50% 额度的买家，在管理页标记“用量激增”，人工处理。只标记，不自动停用。依据是每小时记一次的用量快照（`usage_marks`）。
- **IP/地区绑定**：记录买家第一次连接的 IP + 国家（`user_meta`）；之后国家变了，在管理页标记“IP/地区变化”。只标记，不拦截——同一国家内换 IP 很正常，只显示不标记。
- **审计日志**（`audit_log` 表，见 `/UUID/admin/audit`）：管理员操作（通过、拒绝、轮换、自助轮换、停用、启用）和安全事件（UUID 猜测、流量耗尽）。安全事件按（类型，键）每小时最多记一条。定期清理旧记录；Worker 自己不删。
- **面板级（不在代码里，需在 Cloudflare 后台另行配置）**：zone 的 WAF 限流规则，以及 Cloudflare Access 保护管理路径。

普通浏览器访问根路径会跳转到 `/buy`；根路径或 `/ws` 的 WebSocket Upgrade 仍是代理连接入口。未知路径返回 404，不再公开 `request.cf`。直接节点链接包含连接凭据，请仅分享给允许使用该节点的人。


## 节点健康检查

可选功能，不设置 `NODE_HEALTH_SECRET` 就不启用。两个观测点独立上报、按来源分开存和显示，互不覆盖：**家里**（`home`，代表买家网络的家中机器）和 **GitHub**（`github`，GitHub Actions runner，美国/欧洲——只说明入口从 GitHub 网络有响应，不代表中国手机能用）。Worker 自己从不探测。来源加盐进节点哈希 ID，所以现有十列 `node_health` 表无需迁移，每节点每来源一行；限流也按来源（每来源每分钟一次）。

设置方法（顺序重要）：

1. 部署工作流每次部署都会幂等执行 `schema.sql`；`nodes/**` 变更也会触发部署，保证探测列表与线上 `NODES` 一致。
2. 仓库所有者本人在 GitHub 仓库 **Settings → Secrets and variables → Actions → New repository secret** 新建 `NODE_HEALTH_SECRET`，填一串只用于此处的够长随机值。不要提交到仓库，也不要发到聊天或 URL 里。
3. 在 Actions 里手动运行一次 **Probe nodes (GitHub vantage)**：它会把该 secret 同步为 Worker `cf-worker-quota` 的 secret（仅在缺失时，或手动勾选 `sync_secret` 轮换时；不会每小时重写以免刷 Worker 版本），然后以 `github` 来源探测上报。之后每小时 :07 自动运行。
4. 家里 Windows 机器（需 Node.js 24+、git、常开并保持该用户登录）：克隆本仓库后运行 `powershell -ExecutionPolicy Bypass -File scripts\probe-home-setup.ps1`，按隐藏输入填**同一个** `NODE_HEALTH_SECRET`。它以 DPAPI（当前用户）加密保存，注册每小时 :37 的计划任务并立即试跑一次；每次运行先 `git pull --ff-only`，失败就不探测，避免用过期节点列表。日志在 `%LOCALAPPDATA%\cf-worker-quota\probe-home.log`，只有时间和计数摘要。

验证：`/UUID/admin/nodes` 应同时看到“健康（家里）”和“健康（GitHub）”；买家状态页只显示所购国家、家里在前；订单页不显示毫秒。记录超过 24 小时显示“已过期”，表不存在或 D1 读取失败显示“未检查”。

停用：GitHub 路线在 Actions 里禁用 Probe nodes 工作流；家里路线 `Disable-ScheduledTask -TaskName 'cf-worker-quota home probe'`，删除见 `scripts/probe-home-setup.ps1` 头部注释。轮换密钥：先改 Actions secret，再手动运行工作流并勾选 `sync_secret`，然后在家里重跑 setup 脚本；旧行因哈希对不上失效，下一次上报重新填上。

检查内容：TLS 入口做一次 TLS 连接（SNI 为 Worker 域名）加一次 `GET /cdn-cgi/trace`；非 TLS 入口只做一次 TCP 连接，只能证明可达。探测从不开隧道、从不发送 UUID，所以“正常”只表示该入口从该观测点有响应，不保证买家的隧道一定能用。表里没有主机、节点链接、UUID 或密钥；国家取自 Worker 自己的配置，未知来源/节点/字段都会被拒绝。

## 故障排查（Error 1101 / 503）

- 入口 `fetch` 捕获所有异常，不会再以 Cloudflare **Error 1101** 结束；配置或存储问题会返回 4xx/5xx 纯文本说明，例如：
  - `Configure one valid UUID v4 in UUID` → 在 Worker 设置中添加 `UUID`（或 `uuid`）变量/密钥；
  - `D1 binding required ...` → 绑定名为 `D1` 的 D1 数据库；
  - `A D1 table is missing; run schema.sql ...` → 在该数据库控制台执行 `schema.sql`；
  - `Invalid EXPIRE_DATE` / `Invalid TOTAL_TRAFFIC` 等 → 修正对应变量。
- 未预期的错误会以 JSON（含 stack，不含 UUID）写入 Workers Logs；部署脚本已开启 `observability`。也可用 `npx wrangler tail cf-worker-quota` 实时查看。
- 如果仍看到 1101：说明访问的不是本仓库最新部署（例如控制台手动粘贴的旧代码、另一个账号下的同名 Worker，或自定义域名路由指向了别的 Worker）。工作流在 `CLOUDFLARE_ACCOUNT_ID` 缺失或不是 32 位账号 ID 时会直接失败，不再回退到写死的账号，避免把新代码部署到别的账号、而你访问的 Worker 仍是旧代码。
- 兼容性日期 ≥ 2026-03-17 时，Workers 默认把 WebSocket 二进制帧作为 `Blob` 交付；本 Worker 已在 `accept()` 前设置 `binaryType = 'arraybuffer'` 并兼容 `Blob`，否则代理连接会被立即以 1003 关闭。

## 配额与计费口径

- 保留原表 `traffic(uuid, used_bytes, updated_at)`，继承已有 `used_bytes`。
- 用量按连接在内存里缓冲，每 1 MiB 或 1 秒向 D1 写入一次，写入仍是原子条件写入，因此数据库里记录的用量永远不会超过上限。D1 免费版每天限 10 万行写入，按块写入每天最多约 6.4 GiB；批量写入把这个上限提高了约 16 倍。
- 首包 TCP 有效载荷、后续上传、下载、DNS 查询与响应均计入。VLESS、WebSocket、TLS 和 DNS 长度前缀等协议开销不计入。
- 额度不足以容纳下一个完整数据块时，先把缓冲用量写入，再关闭连接；即使还剩少量字节，也不会发送半个块；写入本身也会拒绝超过上限的记录。
- 计费含义是 **已转发的有效载荷**，不是客户端最终确认收到的字节。字节先转发、后入账，所以并发连接在下次写入失败、连接被关闭之前，各自最多可多转约 1 MiB；实例在写入前被回收时，最多丢失 1 MiB / 1 秒的用量。写入失败会丢弃缓冲的用量、不重试，避免重复扣费。
- 数据库缺失、表未初始化、数据库故障、无效配置都会拒绝服务；错误细节和密钥不返回给客户端。
- 不再依赖连接关闭后才保存流量，长连接每 1 MiB / 1 秒持续扣减，关闭时再做最后一次写入。`/UUID/usage` 显示的是上次写入的用量，最多比实际流量滞后 1 MiB / 1 秒。
- 到期会拒绝新连接，并通过定时器及每次转发前检查关闭已有连接。修改环境变量后，已建立的旧连接仍使用建连时的配置，断开重连后才应用新配置。
- 订阅接口已停用，不再提供 `Subscription-Userinfo`；用量见节点页和 `/UUID/usage`。

### 性能边界

这是一版 **D1 批量计费方案**：用量先在内存里缓冲，每 1 MiB 或 1 秒写入一次 D1，一次 D1 操作最多覆盖 1 MiB 流量，而不是每个 64 KiB 块写一次。这解开了旧方案的两个上限（免费版每天 10 万行写入≈每天 6.4 GiB；每块等一次 D1 往返≈单连接 1–3 MB/s），但仍受 Worker 子请求和 D1 额度限制，**不能将它视为无限流量或高吞吐方案**。适合先以小流量验证；高吞吐场景应进一步使用 Durable Objects 统一管理额度和连接，而不是继续降低扣费频率后仍宣称严格限额。

## 连接与兼容性改动

- 配置全部按请求隔离，消除模块级用户、D1、ProxyIP 等变量串用。
- 支持分片 VLESS 头、分片 DNS 数据报、WebSocket early data；明确拒绝非二进制帧及不支持的命令。
- UDP 仅支持 DNS 53。客户端如启用 UDP，也只有 DNS 查询能走隧道，其他 UDP 会被 Worker 拒绝。
- 首次 TCP 建连失败时可尝试配置的 ProxyIP；**不会因为暂无下行数据而重放已经发出的应用请求**，避免重复提交。
- 移除 URL 中任意 `/pyip=` 覆盖，备用地址统一由环境变量管理。
- 移除原版 IPv4 到 `sslip.io` 域名的隐式改写，直接传递目标地址给 sockets API。Cloudflare 平台不允许的目标仍会被平台拒绝。
- 上行排队上限 2 MiB；单次建连和 DoH 请求超时 10 秒；连接空闲 120 秒后关闭。
- 界面无外部 JS/CSS 依赖，转义动态文本，添加 CSP、防嵌入、禁缓存和不发送 Referer 的响应头。
- 保留单 UUID 模型，没有添加充值、后台账号、多用户套餐或公网管理接口。

## GitHub Actions 部署准备

已提供 `.github/workflows/deploy.yml`，支持 main 分支推送后自动执行，也支持手动触发。实际结果以 GitHub Actions 为准。

在目标仓库配置：

- Actions secret：`CLOUDFLARE_API_TOKEN`，限定到目标账号，具备 Workers Scripts 编辑和 D1 编辑权限。缺少这个 secret 时，工作流会在准备部署阶段中止。
- Actions variable：`CLOUDFLARE_ACCOUNT_ID`，填写用户实际访问的那个账号的 32 位 ID。未设置时工作流会失败，不会再回退到仓库里曾经写死的账号。
- Actions variable（仅首次部署需要）：`D1_DATABASE_ID`，见上节“首次部署”。
- 现有 Worker 必须已绑定 `D1` 并配置原 `UUID`（或 `uuid`），除非走 `D1_DATABASE_ID` 首次部署路线。

工作流读取现有 Worker 设置，生成忽略提交的 `.deploy/wrangler.jsonc`；发现其他未知绑定会中止，避免意外移除资源绑定。保留数据库 ID 和控制台变量，不自动创建替代数据库。然后运行测试、类型检查、dry run、无损建表和部署。成功部署仍需对实际服务域名做客户端验收。

## 本地验证命令

需要 Node.js 24；测试依赖已固定版本，不参与线上运行。

```text
npm install
npm test
npm run check
```

本地 `wrangler dev` 需要自带 workerd 支持兼容性日期 `2026-09-30` 的 Wrangler。CI 里固定的 `wrangler@4.119.0` 可以 `deploy --dry-run`，但它的 workerd 只支持到 `2026-08-08`，不能把这份 Worker 跑起来。`npx wrangler@4.155.0 dev` 可以。

`tests/worker.test.mjs` 使用真实 SQLite 执行计费 SQL，并模拟 sockets/WebSocket 验证连接生命周期。
`tests/runtime.test.mjs` 使用 Miniflare/workerd 验证真实 Workers 运行时、D1 绑定、直接节点、订阅 410 和 WebSocket 鉴权。
类型检查启用 checkJs，以 Cloudflare Workers 类型验证 API；它不是完整 strict TypeScript 审计。

测试没有向你的 Cloudflare 账号写入任何数据，也不能替代真实客户端与出口网络的验收。

## 核对参考

- [Workers 最佳实践](https://developers.cloudflare.com/workers/best-practices/workers-best-practices/)
- [TCP sockets API](https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/)
- [D1 Prepared Statements](https://developers.cloudflare.com/d1/worker-api/prepared-statements/)
- [D1 Sessions](https://developers.cloudflare.com/d1/worker-api/d1-database/)
- [Sing-box 配置迁移](https://sing-box.sagernet.org/migration/)
