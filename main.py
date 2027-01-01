"""AstrBot plugin for parsing LanzouCloud share links asynchronously."""

from __future__ import annotations

import json
import shlex
from typing import Any

from astrbot.api import AstrBotConfig, logger
from astrbot.api.event import AstrMessageEvent, filter
from astrbot.api.star import Context, Star

from .client import LanzouClient, is_allowed_lanzou_host


class LanzouCloudPlugin(Star):
    """蓝奏云分享链接解析插件（v2.0.0）。"""

    def __init__(self, context: Context, config: AstrBotConfig | None = None) -> None:
        super().__init__(context)
        self.config: dict[str, Any] = config if config is not None else {}
        self._client = self._build_client()

    def _build_client(self) -> LanzouClient:
        proxy = str(self.config.get("proxy", "") or "").strip()
        user_agent = str(self.config.get("user_agent", "") or "").strip()
        default_domain = (
            str(self.config.get("default_domain", "www.lanzoup.com") or "").strip()
            or "www.lanzoup.com"
        )
        if not is_allowed_lanzou_host(default_domain):
            logger.warning(
                "LanzouCloud default_domain %r 不在官方白名单中，已回退为 www.lanzoup.com",
                default_domain,
            )
            default_domain = "www.lanzoup.com"
        try:
            timeout = float(self.config.get("timeout", 20) or 20)
        except (TypeError, ValueError):
            timeout = 20.0
        return LanzouClient(
            proxy=proxy,
            timeout=timeout,
            user_agent=user_agent,
            default_domain=default_domain,
        )

    @staticmethod
    def _parse_command_args(message_str: str) -> tuple[str, str | None]:
        text = (message_str or "").strip()
        try:
            tokens = shlex.split(text)
        except ValueError:
            tokens = text.split()
        if not tokens:
            return "", None
        # Strip leading command token (/lanzou or lanzou)
        if tokens[0].lstrip("/").lower() == "lanzou":
            tokens = tokens[1:]
        if not tokens:
            return "", None
        url = tokens[0]
        password = tokens[1] if len(tokens) > 1 else None
        return url, password

    @filter.command("lanzou")
    async def cmd_lanzou(self, event: AstrMessageEvent):
        """解析蓝奏云分享链接：/lanzou <链接> [密码]"""
        url, password = self._parse_command_args(event.get_message_str())
        if not url:
            yield event.plain_result(
                "用法：/lanzou <蓝奏云链接> [提取码]\n"
                "示例：/lanzou https://www.lanzoup.com/ixxxxxx\n"
                "带密码：/lanzou https://www.lanzoux.com/ixxxxxx abcd"
            )
            return

        logger.info("LanzouCloud resolving share url: %s", url)
        result = await self._client.parse(url, password=password)
        yield event.plain_result(result.format_text())

    @filter.llm_tool(name="parse_lanzou_link")
    async def parse_lanzou_link(
        self,
        event: AstrMessageEvent,
        url: str,
        password: str = "",
    ) -> str:
        """解析蓝奏云分享链接，提取文件名、大小与直链下载 URL。

        支持动态 lanzou*.com 域名及带提取码的分享链接。
        当遭遇 JS/WAF 反爬挑战时，会返回结构化降级提示（建议使用 Playwright MCP browser_navigate）。

        Args:
            url(string): 蓝奏云分享链接（如 https://www.lanzoux.com/ixxxxx）。
            password(string): 可选分享提取码，无密码时留空。
        """
        result = await self._client.parse(url, password=password or None)
        return json.dumps(result.to_dict(), ensure_ascii=False, indent=2)

    async def terminate(self) -> None:
        """释放异步 HTTP 客户端。"""
        if self._client is not None:
            await self._client.close()
