## Anyrouter 自动签到（GitHub Actions）

每天 UTC 02:00（北京时间 10:00）运行，也可在 Actions 中手动运行。服务端认证或签到失败时，工作流会显示失败；Telegram 通知为可选项。

### 配置 Secrets

在仓库 **Settings → Secrets and variables → Actions** 中配置：

| 名称 | 必填 | 说明 |
| --- | --- | --- |
| `USER_ID` | 是 | AnyRouter 用户 ID，必须与下面的会话属于同一账号。 |
| `SESSION` | 是 | 登录 `https://anyrouter.top` 后，在浏览器开发者工具的 Application/Storage → Cookies 中找到 **`session` 的值**；只复制值，不要包含 `session=` 或整个 Cookie 请求头。 |
| `TG_BOT_TOKEN` | 否 | Telegram Bot Token；与 `TG_CHAT_ID` 同时设置才会发送通知。 |
| `TG_CHAT_ID` | 否 | Telegram 接收方或群组 ID。 |

不要把 Cookie、Token 或密码提交到代码或截图中。Cookie 可能失效或被服务端撤销；脚本不会自动续期或自动修改 Secret。

### 运行和排错

1. 在 Actions 页面启用工作流并手动运行一次。
2. 如 `/api/user/self` 返回 **HTTP 401**，先重新登录 AnyRouter，获取新的 `session` Cookie 值，并更新仓库的 `SESSION` Secret，同时核对 `USER_ID` 是否属于同一账号。原始 401 只能说明认证被拒绝，不能单凭错误信息断定原因或网站已改用 Bearer Token。
3. 若新 Cookie 仍失败，检查站点是否修改了认证或接口，以及是否受到防护拦截。403、非 JSON 响应、网络错误和服务端错误分别查看 Actions 日志，不能一概判断为 Cookie 过期。
4. 在 Actions 手动重跑，确认脚本的签到结果；若签到请求超时，先在网站确认当日状态，不要盲目重复。

签到成功与“今日已签到”均视为成功；其余未确认成功的响应会使工作流失败。工作流不再删除旧运行记录，方便排查。

原 Cookie 位置示例：
<img width="1200" height="600" alt="浏览器 Cookie 位置示例" src="https://github.com/user-attachments/assets/93c9bc86-0853-40ef-8f3f-c9322d879e87" />
