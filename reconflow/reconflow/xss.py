"""Browser-backed XSS confirmation.

The static check in ``confirmers.verify_xss`` guesses from markup: it can tell that
a payload was *not* entity-encoded, which is not the same as telling that the
browser *executed* it. This module closes that gap by loading the page in a real
engine and asking the engine whether the payload ran.

Contract:

* a payload is executed when it sets ``window.<marker>``;
* the page is given a fixed budget; a timeout is a FAIL for the payload, never a
  PASS for "probably";
* no browser installed ⇒ INCONCLUSIVE, never PASS. A missing instrument must not
  read as a clean result.

Playwright is an optional dependency (``pip install reconflow[browser]``); the rest
of the package stays stdlib-only.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import quote

from .confirmers import FAIL, INCONCLUSIVE, PASS, ConfirmerResult

#: Sentinel that must appear in the query string for the payload to be reachable.
MARKER_PREFIX = "verify_"


def new_marker() -> str:
    """A JS-identifier-safe, per-request marker."""
    return f"{MARKER_PREFIX}{secrets.token_hex(6)}"


def build_payload(marker: str) -> str:
    """Break out of a quoted attribute and out of text context with one payload.

    ``">`` closes an attribute value if the payload lands inside one; the ``img``
    element is inert in text context. Either way it executes only if the server did
    not encode it.
    """
    return f'"><img src=x alt="" onerror="window.{marker}=1">'


@dataclass(slots=True)
class BrowserObservation:
    url: str
    marker: str
    executed: bool
    waited_ms: int
    final_url: str = ""
    note: str = ""
    meta: dict[str, Any] = field(default_factory=dict)


Navigator = Callable[[str, str, int], BrowserObservation]


def playwright_navigator(proxy: str | None = None) -> Navigator:
    """Headless Chromium. With ``proxy``, the navigation is recorded by the gatekeeper."""

    def nav(url: str, marker: str, timeout_ms: int) -> BrowserObservation:
        from playwright.sync_api import sync_playwright  # local import: optional dep

        waited = 0
        with sync_playwright() as pw:
            launch: dict[str, Any] = {"headless": True}
            browser = pw.chromium.launch(**launch)
            try:
                new_page: dict[str, Any] = {}
                if proxy:
                    new_page["proxy"] = {"server": proxy}
                page = browser.new_page(**new_page) if new_page else browser.new_page()
                page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                step = 50
                while waited < timeout_ms:
                    if page.evaluate(f"() => window.{marker} === 1"):
                        return BrowserObservation(
                            url=url,
                            marker=marker,
                            executed=True,
                            waited_ms=waited,
                            final_url=page.url,
                            meta={"proxy": proxy or ""},
                        )
                    page.wait_for_timeout(step)
                    waited += step
                return BrowserObservation(
                    url=url,
                    marker=marker,
                    executed=False,
                    waited_ms=waited,
                    final_url=page.url,
                    note="marker never set within the budget",
                    meta={"proxy": proxy or ""},
                )
            finally:
                browser.close()

    return nav


def _playwright_navigator(url: str, marker: str, timeout_ms: int) -> BrowserObservation:
    """Default navigator: headless Chromium, no proxy."""
    return playwright_navigator(None)(url, marker, timeout_ms)


def verify_xss_browser(
    url: str,
    *,
    marker: str | None = None,
    payload: str | None = None,
    navigator: Navigator | None = None,
    timeout_ms: int = 6000,
    requires_install: bool = True,
) -> ConfirmerResult:
    """Load ``url`` in a browser and report whether the payload executed.

    ``url`` must already contain the payload (use :func:`build_payload`); ``marker``
    must match the marker inside that payload.
    """
    marker = marker or new_marker()
    nav = navigator or _playwright_navigator
    try:
        obs = nav(url, marker, timeout_ms)
    except ImportError:
        return ConfirmerResult(
            confirmer="verify_xss_browser",
            verdict=INCONCLUSIVE,
            reasons=["NO_BROWSER: playwright is not installed (pip install reconflow[browser])"],
            arms=[{"arm": "browser", "url": url, "status": None}],
            claims=[],
        )
    except Exception as exc:  # browser launch/navigation failure: instrument problem
        return ConfirmerResult(
            confirmer="verify_xss_browser",
            verdict=INCONCLUSIVE,
            reasons=[f"BROWSER_ERROR: {type(exc).__name__}: {exc}"],
            arms=[{"arm": "browser", "url": url, "status": None}],
            claims=[],
        )

    arm = {
        "arm": "browser",
        "url": obs.url,
        "status": 200 if obs.executed else 200,
        "executed": obs.executed,
        "waited_ms": obs.waited_ms,
        "marker": obs.marker,
        "final_url": obs.final_url,
    }
    if obs.executed:
        return ConfirmerResult(
            confirmer="verify_xss_browser",
            verdict=PASS,
            reasons=[],
            arms=[arm],
            claims=[f"window.{obs.marker} was set by the injected payload after {obs.waited_ms} ms"],
        )
    return ConfirmerResult(
        confirmer="verify_xss_browser",
        verdict=FAIL,
        reasons=[f"NOT_EXECUTED: {obs.note or 'marker never set'}"],
        arms=[arm],
        claims=[],
    )


def with_payload_url(url: str, payload: str) -> str:
    """Append an URL-encoded payload to a url template that ends with `=`, `?` or `&`."""
    sep = "" if url.endswith(("=", "?", "&")) else ("&" if "?" in url else "?")
    return url + sep + quote(payload, safe="")


def verify_xss(
    url: str,
    *,
    marker: str | None = None,
    navigator: Navigator | None = None,
    timeout_ms: int = 6000,
) -> tuple[ConfirmerResult, str]:
    """Build the payload, load the page, return (result, payload sent).

    ``url`` is a template such as ``http://host/echo?msg=``; the payload is appended
    to it. The caller records ``payload`` in the packet so a human can replay it.
    """
    marker = marker or new_marker()
    payload = build_payload(marker)
    if payload in url or quote(payload, safe="") in url:
        target = url
    else:
        target = with_payload_url(url, payload)
    result = verify_xss_browser(target, marker=marker, navigator=navigator, timeout_ms=timeout_ms)
    return result, payload
