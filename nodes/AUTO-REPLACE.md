# 每日自动替换官方 IP

Actions `Auto replace Worker IPs daily`：cron `23 18 * * *`（UTC）=
北京时间次日 **02:23**，也可手动触发，手动默认 `dry_run=true`。

## 规则

- 以 `nodes/cloudflare.txt` 为底：国家集合、顺序、每国节点数不变
  （SG 5、US 5、其余按原表），不新增国家。
- 只读三个带国家/Cloudflare colo 标签的公开列表（2026-12-11 实查均当天
  更新）：LancelotRar top400（最佳在前）、WeTest（三网+colo）、
  yuanxiawan（colo，后备）。其余公开源多为无标签、第三方中转或按 IP
  地理库贴标签，不给它们硬贴国家。带日期的源超过 3 天按失败处理。
- 地址必须在 Cloudflare 实时 `ips-v4` 网段内；该列表拉不到或过短就整体
  中止，不用内置快照写生产。同一 IP 标签冲突、或属于别国的旧 IP，一律丢弃。
- 某国候选不足原数量：整国保留旧 IP。全部源失败：无变化。
- 有变化才提交 `nodes/cloudflare.txt`（`[skip ci]`，且 nodes/ 不在 deploy
  路径内）并调用现有 `update-nodes.mjs` 只写 NODES；无变化/dry-run 不提交、
  不写 Worker。Worker 写入失败时任务变红，仓库已更新，可手动跑
  `Replace Worker IPs` 补写。

## 为什么不动 proxyip

反代是第三方服务器：公开排名前 20 曾在机主手机全超时，另一列表只有美国
通且高延迟，美国 runner 测 110 个 0 可用。每天盲换可能把能通的后备换成
死的，所以自动流程只换官方入口，`proxyip/proxyip_backup` 人工确认后再换。

注意：官方 IP 是 Anycast，标签来自公开列表的 colo/国家，不保证手机实际
出口国家；国内真实延迟仍以家里电脑/手机测试为准。
