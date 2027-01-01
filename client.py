"""Async LanzouCloud share link parser using httpx with strict SSRF protection."""

from __future__ import annotations

import asyncio
import contextvars
import html
import ipaddress
import json
import re
import socket
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpcore
import httpx

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

# Explicit enumeration of known official LanzouCloud root domains.
# Arbitrary `lanzou<alnum>.com` domains are intentionally rejected.
ALLOWED_LANZOU_ROOT_DOMAINS: frozenset[str] = frozenset(
    {
        "lanzou.com",
        "lanzou0.com",
        "lanzoub.com",
        "lanzouc.com",
        "lanzoue.com",
        "lanzouf.com",
        "lanzoug.com",
        "lanzouh.com",
        "lanzoui.com",
        "lanzouj.com",
        "lanzouk.com",
        "lanzoul.com",
        "lanzoum.com",
        "lanzouo.com",
        "lanzoup.com",
        "lanzouq.com",
        "lanzour.com",
        "lanzous.com",
        "lanzout.com",
        "lanzouu.com",
        "lanzouv.com",
        "lanzouw.com",
        "lanzoux.com",
        "lanzouy.com",
        "woozooo.com",
    }
)

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
ALLOWED_PORTS: frozenset[int | None] = frozenset({None, 80, 443})
_REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata.goog",
    }
)
BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (".localhost", ".local", ".internal")

_BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

# RFC 2544 benchmark space used by Clash/Mihomo fake-ip TUN DNS.
# Raw IP literals in this range remain blocked; only DNS answers for allowlisted
# domains may resolve here.
_FAKE_IP_DNS_NETWORK = ipaddress.ip_network("198.18.0.0/15")

_DEFAULT_DNS_TIMEOUT_SECONDS = 5.0
_DEFAULT_MAX_REDIRECTS = 5
_DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024

# Per-request DNS-to-connection IP binding (host -> validated IP strings).
_PINNED_HOST_IPS: contextvars.ContextVar[dict[str, tuple[str, ...]] | None] = (
    contextvars.ContextVar("lanzou_pinned_host_ips", default=None)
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


class LanzouSSRFError(ValueError):
    """Raised when a URL violates the LanzouCloud host allowlist or SSRF policy."""


def _normalize_host(raw_host: str) -> str:
    host = (raw_host or "").strip().lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host.rstrip(".")


def _try_parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _is_blocked_hostname(host: str) -> bool:
    if host in BLOCKED_HOSTNAMES:
        return True
    return any(host.endswith(suffix) for suffix in BLOCKED_HOST_SUFFIXES)


def _is_blocked_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_fake_ip_dns: bool = False,
) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_blocked_ip(ip.ipv4_mapped, allow_fake_ip_dns=allow_fake_ip_dns)
    if allow_fake_ip_dns and ip.version == 4 and ip in _FAKE_IP_DNS_NETWORK:
        return False
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    for net in _BLOCKED_NETWORKS:
        if ip.version == net.version and ip in net:
            return True
    return False


def is_allowed_lanzou_host(raw_host: str) -> bool:
    """Return True only for known official LanzouCloud domains and their subdomains."""
    host = _normalize_host(raw_host)
    if not host or len(host) > 253 or _try_parse_ip(host) is not None:
        return False
    labels = host.split(".")
    if len(labels) < 2 or any(not _HOST_LABEL_RE.match(label) for label in labels):
        return False
    return any(
        host == root or host.endswith(f".{root}")
        for root in ALLOWED_LANZOU_ROOT_DOMAINS
    )


async def _resolve_host_ips(
    host: str,
    *,
    timeout_seconds: float = _DEFAULT_DNS_TIMEOUT_SECONDS,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, None, type=socket.SOCK_STREAM),
            timeout=timeout_seconds,
        )
    except asyncio.TimeoutError as exc:
        raise LanzouSSRFError(f"DNS 解析超时，已拒绝访问: {host}") from exc
    except OSError as exc:
        raise LanzouSSRFError(f"DNS 解析失败，已拒绝访问: {host} ({exc})") from exc

    ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        raw_ip = sockaddr[0]
        if isinstance(raw_ip, str) and "%" in raw_ip:
            raw_ip = raw_ip.split("%", 1)[0]
        if raw_ip in seen:
            continue
        seen.add(raw_ip)
        parsed = _try_parse_ip(raw_ip)
        if parsed is not None:
            ips.append(parsed)

    if not ips:
        raise LanzouSSRFError(f"域名未返回有效 IP，已拒绝访问: {host}")
    return ips


class _PinnedIPNetworkBackend(httpcore.AsyncNetworkBackend):
    """Network backend that binds TCP connections to pre-validated IPs.

    httpcore passes the original hostname to ``start_tls(server_hostname=...)``
    after ``connect_tcp`` returns, so TLS SNI and certificate hostname checks
    stay intact while DNS rebinding between validation and connect is eliminated.
    """

    def __init__(
        self,
        inner: httpcore.AsyncNetworkBackend | None = None,
        *,
        resolver: Callable[[str], Any] | None = None,
        dns_timeout_seconds: float = _DEFAULT_DNS_TIMEOUT_SECONDS,
    ) -> None:
        self._inner = inner or httpcore.AnyIOBackend()
        self._resolver = resolver
        self._dns_timeout_seconds = dns_timeout_seconds

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        norm_host = _normalize_host(host)
        if port not in {80, 443}:
            raise LanzouSSRFError(f"已拦截非标准端口连接: {norm_host}:{port}")

        pinned_map = _PINNED_HOST_IPS.get()
        if pinned_map and norm_host in pinned_map:
            candidate_ips = pinned_map[norm_host]
        else:
            if not is_allowed_lanzou_host(norm_host):
                raise LanzouSSRFError(f"已拦截未授权主机连接: {norm_host}")
            resolved = await _validate_host_dns(
                norm_host,
                resolver=self._resolver,
                dns_timeout_seconds=self._dns_timeout_seconds,
            )
            candidate_ips = tuple(str(ip) for ip in resolved)

        last_exc: Exception | None = None
        for ip_str in candidate_ips:
            parsed = _try_parse_ip(ip_str)
            if parsed is None or _is_blocked_ip(parsed, allow_fake_ip_dns=True):
                raise LanzouSSRFError(f"已拦截受保护目标 IP: {ip_str}")
            try:
                return await self._inner.connect_tcp(
                    host=ip_str,
                    port=port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except Exception as exc:
                last_exc = exc
        if last_exc is not None:
            raise last_exc
        raise LanzouSSRFError(f"无可用的安全目标 IP: {norm_host}")

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        raise LanzouSSRFError("禁止通过 Unix Socket 发起蓝奏云请求")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class _PinnedAsyncHTTPTransport(httpx.AsyncHTTPTransport):
    """AsyncHTTPTransport backed by a DNS-pinned httpcore connection pool."""

    def __init__(
        self,
        *,
        resolver: Callable[[str], Any] | None = None,
        dns_timeout_seconds: float = _DEFAULT_DNS_TIMEOUT_SECONDS,
        verify: Any = True,
    ) -> None:
        super().__init__(
            verify=verify,
            trust_env=False,
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=0),
        )
        ssl_context = httpx.create_ssl_context(verify=verify, trust_env=False)
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_context,
            max_connections=20,
            max_keepalive_connections=0,
            network_backend=_PinnedIPNetworkBackend(
                resolver=resolver,
                dns_timeout_seconds=dns_timeout_seconds,
            ),
        )


async def _validate_host_dns(
    host: str,
    *,
    resolver: Callable[[str], Any] | None = None,
    dns_timeout_seconds: float = _DEFAULT_DNS_TIMEOUT_SECONDS,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    if resolver is not None:
        resolved_raw = await resolver(host)
        ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        for item in resolved_raw:
            parsed = (
                item
                if isinstance(item, (ipaddress.IPv4Address, ipaddress.IPv6Address))
                else _try_parse_ip(str(item))
            )
            if parsed is not None:
                ips.append(parsed)
        if not ips:
            raise LanzouSSRFError(f"域名未返回有效 IP，已拒绝访问: {host}")
    else:
        ips = await _resolve_host_ips(host, timeout_seconds=dns_timeout_seconds)

    for ip in ips:
        if _is_blocked_ip(ip, allow_fake_ip_dns=True):
            raise LanzouSSRFError(f"域名 {host} 解析到受保护地址 {ip}，已拦截")
    return ips


@dataclass(slots=True)
class _SafeResponse:
    """Bounded HTTP response returned by ``_request_safe``."""

    status_code: int
    url: str
    headers: httpx.Headers
    text: str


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
        resolver: Callable[[str], Any] | None = None,
        max_redirects: int = _DEFAULT_MAX_REDIRECTS,
        max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        self.proxy = proxy.strip()
        self.timeout = max(5.0, min(float(timeout or 20.0), 60.0))
        self.user_agent = user_agent.strip() or DEFAULT_USER_AGENT
        cleaned_default = _normalize_host((default_domain or "www.lanzoup.com").strip().strip("/"))
        if not is_allowed_lanzou_host(cleaned_default):
            raise LanzouSSRFError(f"不受信任的默认蓝奏云域名: {default_domain}")
        self.default_domain = cleaned_default
        self._resolver = resolver
        self._max_redirects = max(0, min(int(max_redirects), 10))
        self._max_response_bytes = max(65536, int(max_response_bytes))

        effective_transport = transport
        if effective_transport is None and not self.proxy:
            effective_transport = _PinnedAsyncHTTPTransport(resolver=self._resolver)

        client_kwargs: dict[str, Any] = {
            "follow_redirects": False,
            "timeout": httpx.Timeout(self.timeout),
            "headers": {
                "User-Agent": self.user_agent,
                "Accept": (
                    "text/html,application/xhtml+xml,application/xml;q=0.9,"
                    "image/avif,image/webp,*/*;q=0.8"
                ),
                "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            },
        }
        if effective_transport is not None:
            client_kwargs["transport"] = effective_transport
        if self.proxy:
            client_kwargs["proxy"] = self.proxy

        self._client = httpx.AsyncClient(**client_kwargs)

    async def close(self) -> None:
        """Close underlying async HTTP client."""
        await self._client.aclose()

    def normalize_url(self, raw_url: str) -> str:
        """Normalize a Lanzou share link and strictly enforce the official domain allowlist."""
        text = (raw_url or "").strip()
        if not text:
            raise ValueError("链接不能为空")

        if not re.match(r"^[a-z][a-z0-9+.-]*://", text, re.IGNORECASE):
            if text.startswith("//"):
                text = f"https:{text}"
            elif "/" in text and "." in text.split("/", 1)[0]:
                text = f"https://{text}"
            elif "." in text and "/" not in text:
                text = f"https://{text}"
            else:
                text = f"https://{self.default_domain}/{text.lstrip('/')}"

        parsed = urlsplit(text)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ALLOWED_SCHEMES or not parsed.netloc:
            raise LanzouSSRFError(f"仅允许 http/https 蓝奏云链接: {raw_url}")
        if parsed.username is not None or parsed.password is not None:
            raise LanzouSSRFError("禁止使用包含用户名或密码的 URL")

        try:
            port = parsed.port
        except ValueError as exc:
            raise LanzouSSRFError(f"无效端口: {raw_url}") from exc
        if port not in ALLOWED_PORTS:
            raise LanzouSSRFError(f"已拦截非标准端口: {port}")

        host = _normalize_host(parsed.hostname or "")
        if not host or _is_blocked_hostname(host) or not is_allowed_lanzou_host(host):
            raise LanzouSSRFError(f"非受信任的蓝奏云域名: {host or parsed.netloc}")

        normalized_netloc = host if port in (None, 443) else f"{host}:{port}"
        return parsed._replace(scheme="https", netloc=normalized_netloc).geturl()

    async def _validate_url(
        self,
        url: str,
        *,
        require_lanzou_host: bool = True,
    ) -> tuple[str, str, tuple[str, ...]]:
        """Validate URL syntax, allowlist host, port, and DNS resolution."""
        cleaned = (url or "").strip()
        if not cleaned:
            raise LanzouSSRFError("URL 不能为空")

        parsed = urlsplit(cleaned)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ALLOWED_SCHEMES:
            raise LanzouSSRFError(f"仅允许 http/https 协议，已拦截: {scheme or 'unknown'}://")
        if parsed.username is not None or parsed.password is not None:
            raise LanzouSSRFError("禁止使用包含用户名或密码的 URL")

        try:
            port = parsed.port
        except ValueError as exc:
            raise LanzouSSRFError(f"无效端口: {cleaned}") from exc
        if port not in ALLOWED_PORTS:
            raise LanzouSSRFError(f"已拦截非标准端口: {port}")

        host = _normalize_host(parsed.hostname or "")
        if not host:
            raise LanzouSSRFError("URL 缺少有效主机名")
        if _is_blocked_hostname(host):
            raise LanzouSSRFError(f"已拦截受保护的本地/内网主机名: {host}")

        literal_ip = _try_parse_ip(host)
        if literal_ip is not None:
            if require_lanzou_host or _is_blocked_ip(literal_ip, allow_fake_ip_dns=False):
                raise LanzouSSRFError(f"已拦截 IP 地址访问: {literal_ip}")
            return cleaned, host, (str(literal_ip),)

        if require_lanzou_host and not is_allowed_lanzou_host(host):
            raise LanzouSSRFError(f"已拦截非蓝奏云官方域名: {host}")

        ips = await _validate_host_dns(host, resolver=self._resolver)
        return cleaned, host, tuple(str(ip) for ip in ips)

    async def _request_safe(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        data: dict[str, Any] | None = None,
        follow_redirects: bool = True,
    ) -> _SafeResponse:
        """Issue an HTTP request with per-hop allowlist + DNS validation and IP pinning."""
        current_method = method.upper()
        current_url = url
        current_headers = dict(headers or {})
        current_data = data
        max_hops = self._max_redirects if follow_redirects else 0

        for _ in range(max_hops + 1):
            safe_url, host, pinned_ips = await self._validate_url(
                current_url,
                require_lanzou_host=True,
            )
            token = _PINNED_HOST_IPS.set({host: pinned_ips})
            try:
                async with self._client.stream(
                    current_method,
                    safe_url,
                    headers=current_headers,
                    data=current_data,
                ) as resp:
                    status_code = resp.status_code
                    resp_headers = resp.headers
                    resp_url = str(resp.url)

                    if follow_redirects and status_code in _REDIRECT_STATUSES:
                        location = (resp_headers.get("Location") or "").strip()
                        if not location:
                            raise LanzouSSRFError("重定向响应缺少 Location")
                        next_url = urljoin(resp_url, location)
                        await self._validate_url(next_url, require_lanzou_host=True)
                        if status_code == 303 or (
                            status_code in {301, 302} and current_method == "POST"
                        ):
                            current_method = "GET"
                            current_data = None
                            current_headers.pop("Origin", None)
                            current_headers.pop("Content-Type", None)
                        current_url = next_url
                        continue

                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in resp.aiter_bytes():
                        total += len(chunk)
                        if total > self._max_response_bytes:
                            raise LanzouSSRFError(
                                f"响应体积超过上限 ({self._max_response_bytes} bytes)"
                            )
                        chunks.append(chunk)
                    raw_bytes = b"".join(chunks)
                    encoding = resp.encoding or "utf-8"
                    try:
                        text = raw_bytes.decode(encoding, errors="replace")
                    except LookupError:
                        text = raw_bytes.decode("utf-8", errors="replace")
                    return _SafeResponse(
                        status_code=status_code,
                        url=resp_url,
                        headers=resp_headers,
                        text=text,
                    )
            finally:
                _PINNED_HOST_IPS.reset(token)

        raise LanzouSSRFError(f"重定向次数超过上限 ({self._max_redirects})")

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
        # Enforce allowlist + SSRF checks BEFORE contacting the relay download_url.
        await self._validate_url(download_url, require_lanzou_host=True)
        try:
            resp = await self._request_safe(
                "GET",
                download_url,
                follow_redirects=False,
                headers={
                    "Referer": "https://developer.lanzoug.com/",
                    "Upgrade-Insecure-Requests": "1",
                },
            )
            if resp.status_code in _REDIRECT_STATUSES:
                location = resp.headers.get("Location", "").strip()
                if location:
                    resolved = urljoin(resp.url, location)
                    # Do not follow the CDN redirect, but still reject internal/non-http(s) targets.
                    await self._validate_url(resolved, require_lanzou_host=False)
                    return re.sub(r"([?&])pid=[^&]*&?", r"\1", resolved).rstrip("?&")
        except LanzouSSRFError:
            raise
        except httpx.HTTPError:
            pass
        return download_url

    async def parse(self, url: str, password: str | None = None) -> LanzouParseResult:
        """Resolve a public or password-protected LanzouCloud share link."""
        try:
            target_url = self.normalize_url(url)
        except ValueError as exc:
            return LanzouParseResult(status="error", share_url=url, message=str(exc))

        parsed_target = urlsplit(target_url)
        origin = f"{parsed_target.scheme}://{parsed_target.netloc}"

        try:
            page_resp = await self._request_safe(
                "GET",
                target_url,
                headers={"Referer": f"{origin}/"},
            )
        except LanzouSSRFError as exc:
            return LanzouParseResult(status="error", share_url=target_url, message=str(exc))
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

        effective_url = page_resp.url
        eff_parsed = urlsplit(effective_url)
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
                # Re-validate iframe target host + DNS + IP before requesting.
                await self._validate_url(iframe_url, require_lanzou_host=True)
                iframe_resp = await self._request_safe(
                    "GET",
                    iframe_url,
                    headers={"Referer": effective_url},
                )
            except LanzouSSRFError as exc:
                return LanzouParseResult(
                    status="error",
                    share_url=effective_url,
                    name=name,
                    size=size,
                    message=f"内嵌下载页目标不安全，已拦截: {exc}",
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
            referer_url = iframe_resp.url

        ajax_url = f"{eff_origin}/ajaxm.php?file={file_id}"
        try:
            # Re-validate ajaxm.php POST target host + DNS + IP before sending form data.
            await self._validate_url(ajax_url, require_lanzou_host=True)
            ajax_resp = await self._request_safe(
                "POST",
                ajax_url,
                data=post_data,
                headers={
                    "Referer": referer_url,
                    "Origin": eff_origin,
                    "X-Requested-With": "XMLHttpRequest",
                },
            )
        except LanzouSSRFError as exc:
            return LanzouParseResult(
                status="error",
                share_url=effective_url,
                name=name,
                size=size,
                message=f"ajaxm.php 请求目标不安全，已拦截: {exc}",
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
        try:
            direct_url = await self._resolve_direct_redirect(download_url)
        except LanzouSSRFError as exc:
            return LanzouParseResult(
                status="error",
                share_url=effective_url,
                name=name,
                size=size,
                message=f"下载中转地址不安全，已拦截: {exc}",
            )

        return LanzouParseResult(
            status="ok",
            share_url=effective_url,
            name=name or "未知文件",
            size=size or "未知大小",
            download_url=download_url,
            direct_url=direct_url,
        )

