"""Offline SSRF and link parser regression tests for astrbot_plugin_lanzoucloud."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from client import (  # noqa: E402
    _PINNED_HOST_IPS,
    LanzouClient,
    LanzouSSRFError,
    _PinnedIPNetworkBackend,
    is_allowed_lanzou_host,
)


async def _public_resolver(host: str) -> list[str]:
    return ["93.184.216.34"]


class _RecordingNetworkBackend:
    """Fake httpcore AsyncNetworkBackend that records TCP connect targets."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, int]] = []

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> str:
        self.calls.append((host, port))
        return f"stream:{host}:{port}"

    async def sleep(self, seconds: float) -> None:
        return None


class LanzouHostAllowlistAndSSRFTests(unittest.IsolatedAsyncioTestCase):
    async def test_rejects_spoofed_lanzou_domains_and_bad_urls(self) -> None:
        called: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            called.append(str(request.url))
            return httpx.Response(200, text="should never be called")

        client = LanzouClient(
            transport=httpx.MockTransport(handler),
            resolver=_public_resolver,
        )
        try:
            bad_urls = [
                "https://lanzouevil.com/i123456",
                "https://lanzou123.com/i123456",
                "https://evil-lanzoup.com/i123456",
                "https://lanzoup.com.evil.com/i123456",
                "https://user:pass@www.lanzoup.com/i123456",
                "https://www.lanzoup.com:6185/i123456",
                "http://127.0.0.1:6185/i123456",
                "http://100.64.0.1:5244/i123456",
                "file:///etc/passwd",
            ]
            for url in bad_urls:
                result = await client.parse(url)
                self.assertEqual(result.status, "error", f"Expected error for {url}")
            self.assertEqual(called, [])
        finally:
            await client.close()

    def test_allowlist_accepts_official_domains_only(self) -> None:
        self.assertTrue(is_allowed_lanzou_host("www.lanzoup.com"))
        self.assertTrue(is_allowed_lanzou_host("myteam.lanzoux.com"))
        self.assertTrue(is_allowed_lanzou_host("pan.woozooo.com"))
        self.assertTrue(is_allowed_lanzou_host("developer.lanzoug.com"))
        self.assertFalse(is_allowed_lanzou_host("lanzouevil.com"))
        self.assertFalse(is_allowed_lanzou_host("lanzou99.com"))
        self.assertFalse(is_allowed_lanzou_host("127.0.0.1"))
        self.assertFalse(is_allowed_lanzou_host("localhost"))

    async def test_rejects_302_redirect_to_loopback_or_private_or_untrusted_host(self) -> None:
        for redirect_target in (
            "http://127.0.0.1:6185/api/v1/plugins",
            "http://100.64.10.20:5244/",
            "https://lanzouevil.com/i123",
            "http://169.254.169.254/latest/meta-data/",
        ):
            called: list[str] = []

            def handler(request: httpx.Request, target: str = redirect_target) -> httpx.Response:
                called.append(str(request.url))
                if request.url.host == "www.lanzoup.com":
                    return httpx.Response(302, headers={"Location": target})
                return httpx.Response(200, text="INTERNAL SECRET")

            client = LanzouClient(
                transport=httpx.MockTransport(handler),
                resolver=_public_resolver,
            )
            try:
                result = await client.parse("https://www.lanzoup.com/i123456")
                self.assertEqual(result.status, "error")
                self.assertEqual(called, ["https://www.lanzoup.com/i123456"])
            finally:
                await client.close()

    async def test_rejects_iframe_pointing_to_internal_address(self) -> None:
        for iframe_src in (
            "http://127.0.0.1:6185/",
            "http://100.64.10.20:5244/",
            "http://169.254.169.254/latest/meta-data/",
            "https://lanzouevil.com/fn?abc",
        ):
            called: list[str] = []

            def handler(request: httpx.Request, src: str = iframe_src) -> httpx.Response:
                called.append(f"{request.method} {request.url}")
                if request.url.path == "/i123456":
                    return httpx.Response(
                        200,
                        text=f'<div class="n_box_3fn">demo.zip</div><iframe class="ifr2" src="{src}"></iframe>',
                    )
                return httpx.Response(200, text="SHOULD NOT BE REACHED")

            client = LanzouClient(
                transport=httpx.MockTransport(handler),
                resolver=_public_resolver,
            )
            try:
                result = await client.parse("https://www.lanzoup.com/i123456")
                self.assertEqual(result.status, "error")
                self.assertEqual(called, ["GET https://www.lanzoup.com/i123456"])
            finally:
                await client.close()

    async def test_rejects_private_and_cgnat_dns_answers(self) -> None:
        for bad_ip in (
            "127.0.0.1",
            "10.0.0.1",
            "100.64.10.20",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "::1",
            "::ffff:127.0.0.1",
        ):
            called: list[str] = []

            async def bad_resolver(host: str, ip: str = bad_ip) -> list[str]:
                return [ip]

            def handler(request: httpx.Request) -> httpx.Response:
                called.append(str(request.url))
                return httpx.Response(200, text="ok")

            client = LanzouClient(
                transport=httpx.MockTransport(handler),
                resolver=bad_resolver,
            )
            try:
                result = await client.parse("https://www.lanzoup.com/i123456")
                self.assertEqual(result.status, "error", f"Expected block for DNS -> {bad_ip}")
                self.assertEqual(called, [])
            finally:
                await client.close()

    async def test_rejects_untrusted_ajax_download_dom(self) -> None:
        called: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            called.append(f"{request.method} {request.url}")
            if request.url.path == "/i123456":
                return httpx.Response(
                    200,
                    text=(
                        '<div class="n_box_3fn">test.apk</div>'
                        '<iframe class="ifr2" src="/fn?token123"></iframe>'
                    ),
                )
            if request.url.path == "/fn":
                return httpx.Response(
                    200,
                    text=(
                        "var ajaxdata = 'k1'; var wp_sign = 's1'; "
                        "url: '/ajaxm.php?file=42'"
                    ),
                )
            if request.url.path == "/ajaxm.php":
                return httpx.Response(
                    200,
                    text=json.dumps({"zt": 1, "dom": "http://127.0.0.1:6185", "url": "secret"}),
                )
            return httpx.Response(200, text="INTERNAL")

        client = LanzouClient(
            transport=httpx.MockTransport(handler),
            resolver=_public_resolver,
        )
        try:
            result = await client.parse("https://www.lanzoup.com/i123456")
            self.assertEqual(result.status, "error")
            self.assertEqual(len(called), 3)
            self.assertTrue(all("127.0.0.1" not in item for item in called))
        finally:
            await client.close()

    async def test_pinned_network_backend_connects_to_validated_ip_only(self) -> None:
        inner = _RecordingNetworkBackend()
        backend = _PinnedIPNetworkBackend(inner=inner, resolver=_public_resolver)
        token = _PINNED_HOST_IPS.set({"www.lanzoup.com": ("93.184.216.34",)})
        try:
            stream = await backend.connect_tcp("www.lanzoup.com", 443)
            self.assertEqual(stream, "stream:93.184.216.34:443")
            self.assertEqual(inner.calls, [("93.184.216.34", 443)])

            with self.assertRaises(LanzouSSRFError):
                await backend.connect_tcp("www.lanzoup.com", 6185)
        finally:
            _PINNED_HOST_IPS.reset(token)

        with self.assertRaises(LanzouSSRFError):
            await backend.connect_tcp("lanzouevil.com", 443)

    async def test_normal_public_share_link_parses_successfully(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "www.lanzoup.com" and request.url.path == "/iabc123":
                return httpx.Response(
                    302,
                    headers={"Location": "https://pan.lanzoux.com/iabc123"},
                )
            if request.url.host == "pan.lanzoux.com" and request.url.path == "/iabc123":
                return httpx.Response(
                    200,
                    text=(
                        '<div class="n_box_3fn">release-v1.zip</div>'
                        '<div class="n_filesize">12.5 M</div>'
                        '<iframe class="ifr2" src="/fn?abc"></iframe>'
                    ),
                )
            if request.url.host == "pan.lanzoux.com" and request.url.path == "/fn":
                return httpx.Response(
                    200,
                    text="var ajaxdata = 'key1'; var wp_sign = 'sig999'; url: '/ajaxm.php?file=9001'",
                )
            if request.url.host == "pan.lanzoux.com" and request.url.path == "/ajaxm.php":
                return httpx.Response(
                    200,
                    text=json.dumps(
                        {
                            "zt": 1,
                            "dom": "https://developer.lanzoug.com",
                            "url": "?filetoken123",
                        }
                    ),
                )
            if request.url.host == "developer.lanzoug.com":
                return httpx.Response(
                    302,
                    headers={
                        "Location": "https://vip.d0.baidupan.com/file/release-v1.zip?pid=1.2.3.4&k=ok"
                    },
                )
            raise AssertionError(f"Unexpected request: {request.method} {request.url}")

        client = LanzouClient(
            transport=httpx.MockTransport(handler),
            resolver=_public_resolver,
        )
        try:
            result = await client.parse("https://www.lanzoup.com/iabc123")
            self.assertEqual(result.status, "ok")
            self.assertEqual(result.name, "release-v1.zip")
            self.assertEqual(result.size, "12.5 M")
            self.assertEqual(
                result.download_url,
                "https://developer.lanzoug.com/file/?filetoken123",
            )
            self.assertEqual(
                result.direct_url,
                "https://vip.d0.baidupan.com/file/release-v1.zip?k=ok",
            )
        finally:
            await client.close()


if __name__ == "__main__":
    unittest.main()
