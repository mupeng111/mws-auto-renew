# MWS Auto Renew

GitHub Actions 定时续期 MWS（cloud.m-ws.cc）账号下的全部项目。

流程：通过 `NODE_LINK` 代理节点访问 → Discord 账号登录 MWS → 打开
https://cloud.m-ws.cc/dash 扫描全部项目（`/sites/<id>` 与 `/bots/<id>`）
→ 对剩余时间不足 48 小时的项目逐个点续期并过人机验证 → 回读计时器，
确认回到约 7 天才算续期成功。

## 定时

每天北京时间 09:00 与 21:00 各跑一次。也可以在 Actions 页面手动触发，
勾选 `force_renew` 时无视剩余时间、全部项目都续一遍。

## Secrets 配置

在仓库 Settings → Secrets and variables → Actions 里添加：

| Secret | 必填 | 说明 |
|---|---|---|
| `DISCORD_EMAIL` | ✅ | 登录 MWS 的 Discord 账号邮箱 |
| `DISCORD_PASSWORD` | ✅ | 该 Discord 账号的密码 |
| `NODE_LINK` | ✅ | 代理节点链接，支持 vless / vmess / trojan / hysteria2 / tuic / anytls / socks5，多条一行一个 |
| `TG_BOT_TOKEN` | ❌ | Telegram 通知机器人 token |
| `TG_CHAT_ID` | ❌ | Telegram 通知接收 chat id |

仓库请保持 Private，不要把账号密码或节点链接写进代码。

## 首次运行

1. 配好上面的 Secrets。
2. Actions 页面手动触发一次 `MWS Renew`（可勾选 `force_renew` 立即全续）。
3. 看运行日志里的 `results:` 一行：每个项目应为 `renewed` 或 `skip`
   （剩余时间还够），并附续期前后的剩余时间。失败时日志和截图
   artifact 会留下当时页面状态。

## 说明

- 代理优先、直连兜底：`NODE_LINK` 节点不可用时自动改直连再试一次。
- Discord 若判定新登录位置并要求邮箱确认，脚本会报错停下，需要先在
  邮箱里确认一次，之后定时运行即可正常登录。
- 续期成功以计时器回读为准（≥6 天或比续期前多出 1 天以上），
  不以脚本退出码为准。
