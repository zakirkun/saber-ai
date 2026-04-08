"""BrowserAgent — Playwright-based web automation with stealth and proxy support."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import structlog

from saber.config import SaberConfig

logger = structlog.get_logger()


@dataclass
class PageContext:
    url: str
    title: str = ""
    status: int = 0
    html: str = ""


@dataclass
class FormInfo:
    action: str = ""
    method: str = "GET"
    inputs: list[dict[str, str]] = field(default_factory=list)


@dataclass
class XSSResult:
    vulnerable: bool = False
    payload: str = ""
    context: str = ""
    evidence: str = ""


@dataclass
class Credentials:
    username: str
    password: str


class BrowserAgent:
    """Playwright-based browser automation for web security testing."""

    def __init__(self, config: SaberConfig) -> None:
        self.config = config
        self.headless = config.browser.headless
        self.stealth = config.browser.stealth
        self.proxy = config.browser.proxy
        self.timeout = config.browser.timeout
        self._browser: Any = None
        self._context: Any = None
        self._page: Any = None

    async def _ensure_browser(self) -> None:
        if self._browser:
            return

        from playwright.async_api import async_playwright

        pw = await async_playwright().start()

        launch_kwargs: dict[str, Any] = {"headless": self.headless}
        if self.proxy:
            launch_kwargs["proxy"] = {"server": self.proxy}

        self._browser = await pw.chromium.launch(**launch_kwargs)
        self._context = await self._browser.new_context(
            viewport={"width": 1920, "height": 1080},
            user_agent=(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
            ),
        )
        self._page = await self._context.new_page()
        self._page.set_default_timeout(self.timeout)
        logger.info("browser_started", headless=self.headless, proxy=self.proxy)

    async def navigate(self, url: str) -> PageContext:
        await self._ensure_browser()
        response = await self._page.goto(url, wait_until="networkidle")
        return PageContext(
            url=self._page.url,
            title=await self._page.title(),
            status=response.status if response else 0,
            html=await self._page.content(),
        )

    async def screenshot(self, url: str, path: str) -> str:
        await self._ensure_browser()
        await self._page.goto(url, wait_until="networkidle")
        await self._page.screenshot(path=path, full_page=True)
        logger.info("screenshot_taken", url=url, path=path)
        return path

    async def fill_form(self, selector: str, value: str) -> None:
        await self._ensure_browser()
        await self._page.fill(selector, value)

    async def click(self, selector: str) -> None:
        await self._ensure_browser()
        await self._page.click(selector)

    async def extract_links(self) -> list[str]:
        await self._ensure_browser()
        links = await self._page.eval_on_selector_all(
            "a[href]", "elements => elements.map(e => e.href)"
        )
        return list(set(links))

    async def extract_forms(self) -> list[FormInfo]:
        await self._ensure_browser()
        raw_forms = await self._page.eval_on_selector_all(
            "form",
            """forms => forms.map(f => ({
                action: f.action,
                method: f.method,
                inputs: Array.from(f.querySelectorAll('input,textarea,select')).map(i => ({
                    name: i.name, type: i.type, value: i.value
                }))
            }))""",
        )
        forms: list[FormInfo] = []
        for raw in raw_forms:
            forms.append(FormInfo(
                action=raw.get("action", ""),
                method=raw.get("method", "GET").upper(),
                inputs=raw.get("inputs", []),
            ))
        return forms

    async def run_xss_probe(self, url: str, params: dict[str, str]) -> XSSResult:
        await self._ensure_browser()
        payloads = [
            '<script>alert("XSS")</script>',
            '"><img src=x onerror=alert(1)>',
            "javascript:alert(1)",
            "'-alert(1)-'",
        ]
        for payload in payloads:
            test_params = {k: payload for k in params}
            test_url = url + "?" + "&".join(f"{k}={v}" for k, v in test_params.items())
            try:
                dialog_fired = False

                async def on_dialog(dialog):
                    nonlocal dialog_fired
                    dialog_fired = True
                    await dialog.dismiss()

                self._page.on("dialog", on_dialog)
                await self._page.goto(test_url, wait_until="domcontentloaded")
                await self._page.wait_for_timeout(1000)
                self._page.remove_listener("dialog", on_dialog)

                if dialog_fired:
                    return XSSResult(
                        vulnerable=True,
                        payload=payload,
                        context="dialog triggered",
                        evidence=f"Alert dialog triggered with payload: {payload}",
                    )
            except Exception:
                continue

        return XSSResult(vulnerable=False)

    async def crawl(self, start_url: str, depth: int = 3) -> list[str]:
        await self._ensure_browser()
        visited: set[str] = set()
        to_visit: list[tuple[str, int]] = [(start_url, 0)]
        all_urls: list[str] = []

        while to_visit:
            url, d = to_visit.pop(0)
            if url in visited or d > depth:
                continue
            visited.add(url)
            all_urls.append(url)

            try:
                await self._page.goto(url, wait_until="domcontentloaded", timeout=10000)
                links = await self.extract_links()
                for link in links:
                    if link.startswith(start_url) and link not in visited:
                        to_visit.append((link, d + 1))
            except Exception:
                continue

        return all_urls

    async def login(self, url: str, credentials: Credentials) -> dict[str, str]:
        await self._ensure_browser()
        await self._page.goto(url, wait_until="networkidle")

        forms = await self.extract_forms()
        for form in forms:
            user_fields = [i for i in form.inputs if i.get("type") in ("text", "email", "")]
            pass_fields = [i for i in form.inputs if i.get("type") == "password"]

            if user_fields and pass_fields:
                uname = user_fields[0].get("name", "")
                pname = pass_fields[0].get("name", "")
                if uname:
                    await self._page.fill(f"[name='{uname}']", credentials.username)
                if pname:
                    await self._page.fill(f"[name='{pname}']", credentials.password)
                await self._page.click("[type='submit']")
                await self._page.wait_for_load_state("networkidle")
                break

        cookies = await self._context.cookies()
        return {c["name"]: c["value"] for c in cookies}

    async def intercept_requests(self, url: str) -> list[dict[str, Any]]:
        await self._ensure_browser()
        requests: list[dict[str, Any]] = []

        async def handler(route):
            req = route.request
            requests.append({
                "url": req.url,
                "method": req.method,
                "headers": dict(req.headers),
            })
            await route.continue_()

        await self._page.route("**/*", handler)
        await self._page.goto(url, wait_until="networkidle")
        await self._page.unroute("**/*")
        return requests

    async def js_eval(self, script: str) -> Any:
        await self._ensure_browser()
        return await self._page.evaluate(script)

    async def close(self) -> None:
        if self._browser:
            await self._browser.close()
            self._browser = None
            self._context = None
            self._page = None
