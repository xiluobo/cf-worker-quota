# 免费 IP 查找 / 扫描

`scripts/scan-ips.mjs`（Node 20+，无依赖）做三件事：

1. 聚合 `nodes/ip-sources.json` 里的公开维护列表（IPDB、LancelotRar、CFYes、
   WeTest、Joname、Senflare、天诚、weduolijia、wentao883、ChatBotPlus 等）。
2. 可选：从 Cloudflare 官方公开网段 <https://www.cloudflare.com/ips-v4>
   均匀抽样地址（`--official-samples N`，上限 5000，`--seed` 换一批）。
3. 只验证上面两类候选：每个地址一次 TLS 连接（SNI 默认
   `www.cloudflare.com`，`--domain` 可改，不用任何 UUID）+ 一次
   `GET /cdn-cgi/trace`，记录延迟、TLS 时间、colo、国家、来源、时间。

**不做**随机全互联网端口扫描，不找未公开的开放代理，不绕访问控制。
反代候选只来自别人公开的列表。

分类按地址不按列表自称：在 Cloudflare 官方网段内 = 官方入口 IP，
网段外 = 第三方反代。国家优先用实测 colo（trace 的 `loc` 是客户端国家，
不用它），没有 colo 时用各源标签投票。Anycast 决定了国家标签不保证出口。

## 怎么跑

家里 Windows 电脑（真测中国延迟的唯一办法）：先关代理软件，装 Node LTS，
双击 `scripts/scan-ips.bat`。

```bash
node scripts/scan-ips.mjs --help
node scripts/scan-ips.mjs --official-samples 500 --concurrency 30 --rate 30
node scripts/scan-ips.mjs --no-probe            # 只收集，不实测
node scripts/scan-ips.mjs --max-probe 200 --timeout 3000 --per-country 3
```

限速：`--concurrency` 并发上限，`--rate` 每秒最多开始几个探测，
`--timeout` 单个超时毫秒。

## 输出（默认 `nodes/scanned/`，不覆盖线上库）

- `cloudflare.txt` — 与 IP 库同格式 `host:port#CC`，每国默认最快 5 个
- `proxyip.txt` — 最快两个反代，`proxyip=` / `proxyip_backup=`
- `proxyip-candidates.txt` — 全部可用反代
- `report.json` — 每源状态/条数、候选数、每个地址的实测结果

确认后再把内容复制进 `nodes/cloudflare.txt`、`nodes/proxyip.txt` 提交，
然后跑 **Actions → Replace Worker IPs**。扫描程序自己不碰 Cloudflare。

## GitHub Actions

**Collect free Cloudflare IPs**：每天定时只收集公开源并上传 artifact；
手动运行时可勾选实测。但 GitHub 运行器在美国/欧洲，那个延迟不代表中国，
反代 IP 从美国测基本全灭（2026-12-11 实测 110 个 0 可用），只能看地址
还活不活，不能拿来排名。排名以家里电脑或手机为准。

## 限制

- 公开列表质量参差，标签国家常错；实测通过也只证明当时、当地能连。
- 反代是第三方服务器，流量过别人机器，容易失效，要定期重跑。
- 官方网段抽样命中的多是就近 colo，不会抽出全世界国家。
- 只测 TLS 端口的可用性，不测下载速度；要速度再用 CFST 复测入围的。
