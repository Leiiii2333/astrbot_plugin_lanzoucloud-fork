"""Async LanzouCloud share link parser using httpx."""

from __future__ import annotations

import html
import json
import re
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

LANZOU_HOST_RE = re.compile(
    r"^(?:[a-z0-9-]+\.)*(?:lanzou[a-z0-9]*|woozooo)\.com$",
    re.IGNORECASE,
)

WAF_STATUS_CODES = {403, 429, 503}

WAF_MARKERS = (
    "acw_sc__v2",
    "acw_tc",
    "cdn-cgi/challenge-platform",
    "cf-browser-verification",
    "just a moment",
    "__cf_chl_",
    "请开启javascript",
    "enable javascript",
    "滑动验证",
    "人机验证",
    "安全校验",
)

DELETED_MARKERS = (
    "文件取消分享了",
    "文件不存在",
    "分享已取消",
    "来晚啦",
    "已被删除",
)


@dataclass(slots=True)
class LanzouParseResult:
    """Structured result for LanzouCloud link resolution."""

    status: str  # "ok" | "waf_blocked" | "password_required" | "folder" | "not_found" | "error"
    share_url: str
    name: str = ""
    size: str = ""
    download_url: str = ""
    direct_url: str = ""
    message: str = ""
    fallback_tool: str = ""
    fallback_advice: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Convert result into a JSON-serializable dictionary."""
        return {k: v for k, v in asdict(self).items() if v != ""}

    def format_text(self) -> str:
        """Render a concise human-readable message."""
        if self.status == "ok":
            lines = [
                "✅ 蓝奏云解析成功",
                f"📁 文件名：{self.name or '未知文件'}",
                f"📊 大小：{self.size or '未知大小'}",
                f"🔗 直链：{self.direct_url or self.download_url}",
            ]
            if self.download_url and self.direct_url and self.download_url != self.direct_url:
                lines.append(f"↪️ 中转链接：{self.download_url}")
            return "\n".join(lines)

        if self.status == "waf_blocked":
            return (
                "⚠️ 蓝奏云静态解析被 JS/WAF 验证拦截\n"
                f"🔗 链接：{self.share_url}\n"
                f"📌 原因：{self.message}\n"
                f"🧭 建议降级方案：使用 Playwright MCP（{self.fallback_tool or 'browser_navigate'}）"
                f"打开该链接并等待验证通过后提取下载链接。\n"
                f"💡 操作提示：{self.fallback_advice}"
            )

        if self.status == "password_required":
            return (
                "🔒 该蓝奏云链接需要提取码\n"
                f"📁 文件名：{self.name or '未知文件'}\n"
                "💡 请提供密码：/lanzou <链接> <密码>"
            )

        if self.status == "folder":
            return (
                "📂 检测到蓝奏云文件夹链接\n"
                f"🔗 链接：{self.share_url}\n"
                f"💡 {self.message}；如需浏览文件夹列表，可使用 Playwright MCP（browser_navigate）访问。"
            )

        return f"❌ 解析失败：{self.message or self.status}"


class LanzouClient:
    """Asynchronous client for resolving LanzouCloud share URLs."""

    def __init__(
        self,
        *,
        proxy: str = "",
        timeout: float = 20.0,
        user_agent: str = "",
        default_domain: str = "www.lanzoup.com",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.proxy = proxy.strip()
        self.timeout = max(5.0, min(float(timeout or 20.0), 60.0))
        self.user_agent = user_agent.strip() or DEFAULT_USER_AGENT
        self.default_domain = (default_domain or "www.lanzoup.com").strip().strip("/")
        self._client = httpx.AsyncClient(
            follow_redirects=True,
            timeout=httpx.Timeout(self.timeout),
            proxy=self.proxy or None,
            transport=transport,
            headers={
                "User-Agent": self.user_agent,
                "Accept": (
                    "text/html,application/xhtml+xml,application/xml;q=0.9,"
                    "image/avif,image/webp,*/*;q=0.8"
                ),
                "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            },
        )

    async def close(self) -> None:
        """Close underlying async HTTP client."""
        await self._client.aclose()

    def normalize_url(self, raw_url: str) -> str:
        """Normalize a Lanzou share link while preserving dynamic lanzou*.com domains."""
        text = (raw_url or "").strip()
        if not text:
            raise ValueError("链接不能为空")

        if not re.match(r"^https?://", text, re.IGNORECASE):
            if text.startswith("//"):
                text = f"https:{text}"
            elif "/" in text and "." in text.split("/", 1)[0]:
                text = f"https://{text}"
            else:
                text = f"https://{self.default_domain}/{text.lstrip('/')}"

        parsed = urlparse(text)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            raise ValueError(f"无效的蓝奏云链接: {raw_url}")

        host = parsed.netloc.split(":", 1)[0].lower()
        if not LANZOU_HOST_RE.match(host):
            # Preserve path if caller passed a legacy short-domain or custom mirror only if path looks like share id
            if parsed.path and parsed.path != "/":
                return f"https://{self.default_domain}{parsed.path}" + (
                    f"?{parsed.query}" if parsed.query else ""
                )
            raise ValueError(f"非蓝奏云域名: {parsed.netloc}")

        return parsed._replace(scheme="https").geturl()

    @staticmethod
    def _is_waf_response(status_code: int, body: str) -> tuple[bool, str]:
        lowered = (body or "").lower()
        if status_code in WAF_STATUS_CODES:
            return True, f"HTTP {status_code} 反爬/WAF 拦截"
        for marker in WAF_MARKERS:
            if marker in lowered:
                return True, f"页面包含 JS/WAF 验证特征 ({marker})"
        if "window.location" in lowered and "arg1=" in lowered:
            return True, "页面触发 JS 重定向挑战 (arg1)"
        return False, ""

    @staticmethod
    def _extract_file_info(page_html: str) -> tuple[str, str]:
        name = ""
        size = ""
        name_patterns = (
            r'<div[^>]*class="n_box_3fn"[^>]*>(.*?)</div>',
            r'style="font-size:\s*30px;[^"]*">\s*(.*?)\s*</div>',
            r'<div[^>]*class="b"[^>]*>\s*<span>(.*?)</span>\s*</div>',
            r"var\s+filename\s*=\s*['\"](.*?)['\"]",
            r"<title>(.*?)\s*-\s*蓝奏云</title>",
        )
        for pattern in name_patterns:
            match = re.search(pattern, page_html, re.IGNORECASE | re.DOTALL)
            if match and match.group(1).strip():
                raw_name = re.sub(r"<[^>]+>", "", match.group(1)).strip()
                name = html.unescape(raw_name)
                break

        size_patterns = (
            r'<div[^>]*class="n_filesize"[^>]*>\s*(?:大小：)?(.*?)</div>',
            r'<span[^>]*class="p7"[^>]*>\s*文件大小：\s*</span>(.*?)<br',
            r"文件大小[：:]\s*([^\s<]+(?:\s*[KMGTP]?B)?)",
        )
        for pattern in size_patterns:
            match = re.search(pattern, page_html, re.IGNORECASE | re.DOTALL)
            if match and match.group(1).strip():
                raw_size = re.sub(r"<[^>]+>", "", match.group(1)).strip()
                size = html.unescape(raw_size)
                break

        return name, size

    @staticmethod
    def _build_waf_result(url: str, reason: str, name: str = "", size: str = "") -> LanzouParseResult:
        return LanzouParseResult(
            status="waf_blocked",
            share_url=url,
            name=name,
            size=size,
            message=reason,
            fallback_tool="browser_navigate",
            fallback_advice=(
                f"请调用 Playwright MCP 工具 browser_navigate 访问 {url} ，"
                "等待页面完成 JS 验证后读取文件下载按钮或直链。"
            ),
        )

    @staticmethod
    def _extract_ajax_target(html_text: str) -> str:
        match = re.search(r"ajaxm\.php\?file=(\d+)", html_text)
        return match.group(1) if match else ""

    @staticmethod
    def _resolve_var_or_literal(html_text: str, expr: str) -> str:
        cleaned = expr.strip()
        if (cleaned.startswith("'") and cleaned.endswith("'")) or (
            cleaned.startswith('"') and cleaned.endswith('"')
        ):
            return cleaned[1:-1]
        var_match = re.search(
            rf"(?:var|let|const)\s+{re.escape(cleaned)}\s*=\s*['\"]([^'\"]*)['\"]",
            html_text,
        )
        return var_match.group(1) if var_match else ""

    def _extract_password_payload(self, page_html: str, password: str) -> tuple[str, dict[str, Any]] | None:
        file_id = self._extract_ajax_target(page_html)
        if not file_id:
            return None

        sign_value = ""
        # Match `'sign': 'xxx'` or `'sign': var_name`
        sign_matches = re.findall(r"['\"]sign['\"]\s*:\s*([^,\}\r\n]+)", page_html)
        for raw_expr in reversed(sign_matches):
            resolved = self._resolve_var_or_literal(page_html, raw_expr)
            if resolved:
                sign_value = resolved
                break
        if not sign_value:
            for pattern in (
                r"var\s+skdkfj\s*=\s*['\"]([^'\"]+)['\"]",
                r"var\s+postdown\s*=\s*['\"]([^'\"]+)['\"]",
                r"wp_sign\s*=\s*['\"]([^'\"]+)['\"]",
            ):
                m = re.search(pattern, page_html)
                if m:
                    sign_value = m.group(1)
                    break

        if not sign_value:
            return None

        payload: dict[str, Any] = {
            "action": "downprocess",
            "sign": sign_value,
            "p": password,
            "kd": 1,
        }
        return file_id, payload

    def _extract_public_payload(self, iframe_html: str) -> tuple[str, dict[str, Any]] | None:
        file_id_matches = re.findall(r"ajaxm\.php\?file=(\d+)", iframe_html)
        if not file_id_matches:
            return None
        file_id = file_id_matches[-1]

        sign = ""
        for pat in (
            r"wp_sign\s*=\s*['\"]([^'\"]+)['\"]",
            r"['\"]sign['\"]\s*:\s*['\"]([^'\"]+)['\"]",
        ):
            m = re.search(pat, iframe_html)
            if m:
                sign = m.group(1)
                break

        ajaxdata = ""
        for pat in (
            r"ajaxdata\s*=\s*['\"]([^'\"]*)['\"]",
            r"['\"]websignkey['\"]\s*:\s*['\"]([^'\"]*)['\"]",
        ):
            m = re.search(pat, iframe_html)
            if m:
                ajaxdata = m.group(1)
                break

        if not sign:
            return None

        payload: dict[str, Any] = {
            "action": "downprocess",
            "websignkey": ajaxdata,
            "signs": ajaxdata,
            "sign": sign,
            "websign": "",
            "kd": 1,
            "ves": 1,
        }
        return file_id, payload

    @staticmethod
    def _extract_iframe_url(page_html: str, base_url: str) -> str:
        patterns = (
            r'<iframe[^>]+class=["\']ifr2["\'][^>]+src=["\']([^"\']+)["\']',
            r'<iframe[^>]+src=["\']([^"\']*fn\?[^"\']+)["\']',
            r'<iframe[^>]+src=["\']([^"\']+)["\']',
            r'src=["\'](/?fn\?[^"\']+)["\']',
        )
        for pattern in patterns:
            match = re.search(pattern, page_html, re.IGNORECASE)
            if match:
                candidate = html.unescape(match.group(1).strip())
                if candidate and not candidate.startswith("about:"):
                    return urljoin(base_url, candidate)
        return ""

    async def _resolve_direct_redirect(self, download_url: str) -> str:
        try:
            resp = await self._client.get(
                download_url,
                follow_redirects=False,
                headers={
                    "Referer": "https://developer.lanzoug.com/",
                    "Upgrade-Insecure-Requests": "1",
                },
            )
            if resp.status_code in {301, 302, 303, 307, 308}:
                location = resp.headers.get("Location", "").strip()
                if location:
                    resolved = urljoin(str(resp.url), location)
                    return re.sub(r"([?&])pid=[^&]*&?", r"\1", resolved).rstrip("?&")
        except httpx.HTTPError:
            pass
        return download_url

    async def parse(self, url: str, password: str | None = None) -> LanzouParseResult:
        """Resolve a public or password-protected LanzouCloud share link."""
        try:
            target_url = self.normalize_url(url)
        except ValueError as exc:
            return LanzouParseResult(status="error", share_url=url, message=str(exc))

        parsed_target = urlparse(target_url)
        origin = f"{parsed_target.scheme}://{parsed_target.netloc}"

        try:
            page_resp = await self._client.get(
                target_url,
                headers={"Referer": f"{origin}/"},
            )
        except httpx.TimeoutException:
            return LanzouParseResult(
                status="error",
                share_url=target_url,
                message="请求蓝奏云页面超时，请检查网络或代理设置",
            )
        except httpx.HTTPError as exc:
            return LanzouParseResult(
                status="error",
                share_url=target_url,
                message=f"请求蓝奏云页面失败: {exc}",
            )

        effective_url = str(page_resp.url)
        eff_parsed = urlparse(effective_url)
        eff_origin = f"{eff_parsed.scheme}://{eff_parsed.netloc}"
        page_html = page_resp.text

        waf_blocked, waf_reason = self._is_waf_response(page_resp.status_code, page_html)
        if waf_blocked:
            return self._build_waf_result(effective_url, waf_reason)

        if any(marker in page_html for marker in DELETED_MARKERS):
            return LanzouParseResult(
                status="not_found",
                share_url=effective_url,
                message="文件不存在或已取消分享",
            )

        name, size = self._extract_file_info(page_html)
        pwd = (password or "").strip()

        is_password_page = (
            "function down_p()" in page_html
            or 'id="pwd"' in page_html
            or "pwdload" in page_html
        )

        if is_password_page:
            if not pwd:
                return LanzouParseResult(
                    status="password_required",
                    share_url=effective_url,
                    name=name,
                    size=size,
                    message="该分享链接需要提取码",
                )
            extracted = self._extract_password_payload(page_html, pwd)
            if not extracted:
                return self._build_waf_result(
                    effective_url,
                    "无法从加密页面提取动态签名参数，可能触发了前端混淆或反爬校验",
                    name=name,
                    size=size,
                )
            file_id, post_data = extracted
            referer_url = effective_url
        else:
            iframe_url = self._extract_iframe_url(page_html, effective_url)
            if not iframe_url:
                if "文件夹" in page_html or "/b" in eff_parsed.path.lower():
                    return LanzouParseResult(
                        status="folder",
                        share_url=effective_url,
                        name=name,
                        message="检测到文件夹链接，请提供具体文件链接",
                    )
                return self._build_waf_result(
                    effective_url,
                    "页面未包含标准下载 iframe，可能被 JS 动态验证或新版反爬挑战拦截",
                    name=name,
                    size=size,
                )

            try:
                iframe_resp = await self._client.get(
                    iframe_url,
                    headers={"Referer": effective_url},
                )
            except httpx.HTTPError as exc:
                return LanzouParseResult(
                    status="error",
                    share_url=effective_url,
                    name=name,
                    size=size,
                    message=f"获取下载内嵌页失败: {exc}",
                )

            iframe_waf, iframe_reason = self._is_waf_response(
                iframe_resp.status_code, iframe_resp.text
            )
            if iframe_waf:
                return self._build_waf_result(
                    effective_url, iframe_reason, name=name, size=size
                )

            extracted = self._extract_public_payload(iframe_resp.text)
            if not extracted:
                return self._build_waf_result(
                    effective_url,
                    "内嵌下载页未包含预期签名参数，可能被 JS 验证拦截",
                    name=name,
                    size=size,
                )
            file_id, post_data = extracted
            referer_url = str(iframe_resp.url)

        ajax_url = f"{eff_origin}/ajaxm.php?file={file_id}"
        try:
            ajax_resp = await self._client.post(
                ajax_url,
                data=post_data,
                headers={
                    "Referer": referer_url,
                    "Origin": eff_origin,
                    "X-Requested-With": "XMLHttpRequest",
                },
            )
        except httpx.HTTPError as exc:
            return LanzouParseResult(
                status="error",
                share_url=effective_url,
                name=name,
                size=size,
                message=f"请求 ajaxm.php 解析接口失败: {exc}",
            )

        ajax_waf, ajax_reason = self._is_waf_response(ajax_resp.status_code, ajax_resp.text)
        if ajax_waf:
            return self._build_waf_result(effective_url, ajax_reason, name=name, size=size)

        try:
            data = json.loads(ajax_resp.text)
        except json.JSONDecodeError:
            return self._build_waf_result(
                effective_url,
                "ajaxm.php 返回非 JSON 数据，可能被 WAF 挑战页面拦截",
                name=name,
                size=size,
            )

        if data.get("zt") != 1:
            inf = str(data.get("inf") or "解析失败")
            if any(k in inf for k in ("验证", "安全", "频繁", "waf")):
                return self._build_waf_result(
                    effective_url, f"接口返回拦截提示: {inf}", name=name, size=size
                )
            return LanzouParseResult(
                status="error",
                share_url=effective_url,
                name=name,
                size=size,
                message=inf,
            )

        dom = str(data.get("dom") or "").rstrip("/")
        path_part = str(data.get("url") or "").lstrip("/")
        if not dom or not path_part:
            return LanzouParseResult(
                status="error",
                share_url=effective_url,
                name=name,
                size=size,
                message="接口返回缺少下载地址字段",
            )

        if not name and data.get("inf"):
            name = str(data["inf"])

        download_url = f"{dom}/file/{path_part}"
        direct_url = await self._resolve_direct_redirect(download_url)

        return LanzouParseResult(
            status="ok",
            share_url=effective_url,
            name=name or "未知文件",
            size=size or "未知大小",
            download_url=download_url,
            direct_url=direct_url,
        )
