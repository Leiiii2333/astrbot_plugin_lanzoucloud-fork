# astrbot_plugin_lanzoucloud (v2.0.0)

> [!NOTE]
> **本地重写版（已锁定更新）**：原始上游仓库为 [BB0813/astrbot_plugin_lanzoucloud](https://github.com/BB0813/astrbot_plugin_lanzoucloud)（原作者 `BB0813` / `Binbim`）。当前 v2.0.0 为本地异步重写版本，已移除更新仓库地址，并在 `plugin_install_sources` 中标记为 `upload` 以防止覆盖。

异步蓝奏云分享链接解析插件（AstrBot v4.30.5+）。

## 功能
- 支持 `/lanzou <链接> [密码]` 指令及 LLM 工具 `parse_lanzou_link`。
- 全异步 `httpx.AsyncClient(follow_redirects=True)`，支持动态 `lanzou[a-z].com` 域名、现代桌面浏览器请求头及可选 HTTP/SOCKS 代理。
- 支持公开链接与带提取码链接。
- 遇到 JS/WAF 验证拦截时返回明确的结构化降级提示，引导使用 Playwright MCP（`browser_navigate`）。
