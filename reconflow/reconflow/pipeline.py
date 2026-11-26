"""Stage orchestration: seeds, passive, resolve, probe, urls, js, scan, persist."""
from __future__ import annotations

import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from . import adapters
from .core import Config, Scope, ScopeError, normalize_host, utcnow
from .log import Logger
from .models import Asset, Finding, UrlItem
from .net import RateLimiter, Response, fetch, is_public, resolve_many
from .state import State
from .techdb import (
    detect_tech,
    extract_credentials,
    extract_paths,
    extract_secrets,
    extract_urls,
    redact,
    tech_signal,
    title_signal,
)

STAGE_ORDER = ("passive", "resolve", "probe", "urls", "js", "chain", "scan", "persist")
TITLE_RE = re.compile(r"<title[^>]*>([^<]{0,200})</title>", re.IGNORECASE)
SCRIPT_SRC_RE = re.compile(r'src=["]([^"]{1,300})["]', re.IGNORECASE)
SITEMAP_LOC_RE = re.compile(r"<loc>([^<]{1,500})</loc>", re.IGNORECASE)


@dataclass(slots=True)
class RunResult:
    run_id: int
    program: str
    scope_hash: str
    started_at: str
    finished_at: str
    stages: dict = field(default_factory=dict)
    assets: list[Asset] = field(default_factory=list)
    urls: list[UrlItem] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    secrets: list[tuple[str, str, str]] = field(default_factory=list)
    auth_diffs: list[dict] = field(default_factory=list)
    js_paths: list[str] = field(default_factory=list)
    diff: dict = field(default_factory=dict)


def extract_title(html: str) -> str | None:
    match = TITLE_RE.search(html)
    if not match:
        return None
    return " ".join(match.group(1).split())[:200] or None


def score_asset(asset: Asset) -> int:
    score = 0
    if asset.is_new:
        score += 40
    if asset.status in (200, 401, 403):
        score += 10
    if asset.status == 200:
        score += 5
    score += tech_signal(asset.tech)
    score += title_signal(asset.title or "")
    if asset.scheme == "https":
        score += 2
    return score


class Pipeline:
    def __init__(
        self,
        config: Config,
        logger: Logger,
        *,
        proxy: str | None = None,
        on_stage=None,
    ) -> None:
        self.cfg = config
        self.scope: Scope = config.scope
        self.log = logger
        self.proxy = proxy
        self.on_stage = on_stage
        self.limiter = RateLimiter(
            config.rate_limit.requests_per_second,
            burst=config.rate_limit.burst,
        )
        self.candidates: list[str] = []
        self.resolved: dict[str, str] = {}
        self.assets: dict[str, Asset] = {}
        self.urls: dict[str, UrlItem] = {}
        self.findings: list[Finding] = []
        self.secrets: list[tuple[str, str, str]] = []
        self.credentials: list[tuple[str, str, str]] = []
        self.auth_diffs: list[dict] = []
        self.js_paths: list[str] = []
        self.bodies: dict[str, str] = {}
        self.stages: dict[str, dict] = {}
        self._result: RunResult | None = None

    # ---------------------------------------------------------------- helpers

    def _adapter_headers(self) -> list[str]:
        return self.cfg.identity.header_list(self.cfg.run.user_agent)

    def _get(
        self,
        url: str,
        max_bytes: int | None = None,
        headers: dict[str, str] | None = None,
    ) -> Response:
        merged_headers = self.cfg.identity.header_dict(self.cfg.run.user_agent)
        if headers:
            merged_headers.update(headers)
        kwargs: dict = {
            "limiter": self.limiter,
            "timeout": self.cfg.run.timeout,
            "max_bytes": max_bytes or self.cfg.run.max_body_bytes,
            "user_agent": self.cfg.identity.user_agent or self.cfg.run.user_agent,
            "verify_tls": self.cfg.run.verify_tls,
            "headers": merged_headers,
        }
        if self.proxy:
            kwargs["proxy"] = self.proxy
        return fetch(url, self.scope, **kwargs)

    def _add_url(self, url: str, source: str) -> bool:
        try:
            self.scope.check_url(url)
        except ScopeError:
            return False
        host = urlsplit(url).hostname or ""
        if not host:
            return False
        if url in self.urls:
            return False
        self.urls[url] = UrlItem(url=url, host=normalize_host(host), source=source)
        return True

    def _add_secret(self, kind: str, value: str, host: str) -> None:
        if any(value == existing[1] for existing in self.secrets):
            return
        self.secrets.append((kind, value, host))

    def _add_credential(self, name: str, value: str, host: str) -> None:
        """Register a named credential once, and surface it in the report."""
        if any(value == item[1] for item in self.credentials):
            return
        self.credentials.append((name, value, host))
        self._add_secret("cred:" + name, value, host)

    def _timed(self, name: str, func) -> None:
        self.log.stage(f"{name}: start")
        if self.on_stage is not None:
            self.on_stage(name, "running", None)
        started = time.perf_counter()
        ok = True
        note = ""
        count = 0
        try:
            count = int(func() or 0)
        except Exception as exc:
            ok = False
            note = f"{type(exc).__name__}: {exc}"
            self.log.warn(f"{name}: {note}")
        elapsed = time.perf_counter() - started
        info = {
            "ok": ok,
            "count": count,
            "elapsed": round(elapsed, 2),
            "note": note,
        }
        self.stages[name] = info
        if self.on_stage is not None:
            self.on_stage(name, "done" if ok else "error", info)
        self.log.stage(f"{name}: {count} item(s) in {elapsed:.1f}s")

    # ----------------------------------------------------------------- stages

    def stage_passive(self) -> int:
        found: set[str] = set()
        for host in self.scope.seed_hosts():
            if self.scope.allows_host(host):
                found.add(normalize_host(host))
        for domain in self.scope.seed_domains():
            self.log.info(f"passive: {domain}")
            apex = normalize_host(domain)
            if apex and self.scope.allows_host(apex):
                found.add(apex)
            if self.cfg.external.enabled:
                result = adapters.subfinder(domain, self.cfg.external.timeout)
                if result.skipped:
                    self.log.warn(f"subfinder skipped: {result.skipped}")
                for host in result.parsed:
                    if self.scope.allows_host(host):
                        found.add(host)
            if self.cfg.external.enabled and self.cfg.external.crtsh:
                for host in adapters.crtsh(domain):
                    if self.scope.allows_host(host):
                        found.add(host)
        self.candidates = sorted(found)
        return len(self.candidates)

    def stage_resolve(self) -> int:
        if not self.candidates:
            return 0
        resolved = resolve_many(
            self.candidates, workers=max(8, self.cfg.run.workers), timeout=12.0
        )
        for host in sorted(resolved):
            addresses = resolved[host]
            public = [address for address in addresses if is_public(address)]
            if not public and self.scope.allow_private:
                public = [address for address in addresses if address]
            if not public:
                if addresses:
                    self.log.warn(f"drop {host}: only non-public addresses")
                continue
            if self.scope.enforce_ips:
                allowed = []
                for address in public:
                    try:
                        self.scope.check_ip(address)
                        allowed.append(address)
                    except ScopeError:
                        self.log.warn(f"drop {host}: {address} outside declared ranges")
                if not allowed:
                    continue
                public = allowed
            self.resolved[host] = public[0]
        return len(self.resolved)

    def _python_probe(self, host: str) -> Response | None:
        for scheme in ("https", "http"):
            response = self._get(f"{scheme}://{host}/")
            if response.error is None:
                return response
        return None

    def stage_probe(self) -> int:
        hosts = sorted(self.resolved)[: self.cfg.run.max_probe_assets]
        if not hosts:
            return 0
        rows: dict[str, dict] = {}
        if self.cfg.external.enabled and self.cfg.external.httpx:
            kw = {"headers": self._adapter_headers(), "rate_limit": self.cfg.rate_limit.requests_per_second}
            if self.proxy:
                kw["proxy"] = self.proxy
            result = adapters.httpx_probe(
                hosts,
                self.cfg.external.timeout,
                **kw,
            )
            if result.skipped:
                self.log.warn(f"httpx skipped: {result.skipped}")
            for row in result.parsed:
                if not isinstance(row, dict):
                    continue
                candidate = row.get("input") or row.get("host") or ""
                host = normalize_host(str(candidate))
                if not host or not self.scope.allows_host(host):
                    continue
                rows[host] = row

        missing = [host for host in hosts if host not in rows]
        if missing:
            workers = min(self.cfg.run.workers, len(missing))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                for host, response in zip(missing, pool.map(self._python_probe, missing)):
                    if response is None:
                        continue
                    rows[host] = {
                        "input": host,
                        "url": response.url,
                        "status_code": response.status,
                        "title": extract_title(response.text),
                        "tech": detect_tech(response.headers, response.text[:200000]),
                        "webserver": response.headers.get("server"),
                        "_body": response.text,
                    }

        body_count = 0
        for host, row in rows.items():
            url = str(row.get("url") or f"https://{host}/")
            status = row.get("status_code")
            tech = row.get("tech") or []
            if isinstance(tech, str):
                tech = [item.strip() for item in tech.split(",") if item.strip()]
            title = row.get("title")
            server = row.get("webserver")
            asset = Asset(
                host=host,
                ip=self.resolved.get(host),
                scheme=urlsplit(url).scheme or "https",
                status=int(status) if isinstance(status, int) else None,
                title=(str(title).strip() or None) if title else None,
                server=(str(server) or None) if server else None,
                tech=[str(item) for item in tech],
                source="python" if "_body" in row else "httpx",
                url=url,
            )
            self.assets[host] = asset
            body = row.get("_body") or row.get("body")
            if body and body_count < 60 and asset.status == 200:
                self.bodies[url] = str(body)[: self.cfg.run.max_body_bytes]
                body_count += 1
        return len(self.assets)

    def stage_urls(self) -> int:
        live = [asset.url for asset in self.assets.values() if asset.url][:40]
        if self.cfg.external.enabled and self.cfg.external.katana and live:
            kw = {
                "headers": self._adapter_headers(),
                "rate_limit": self.cfg.rate_limit.requests_per_second,
                "field_scope": "fqdn",
            }
            if self.proxy:
                kw["proxy"] = self.proxy
            result = adapters.katana(
                live,
                self.cfg.external.timeout,
                **kw,
            )
            if result.skipped:
                self.log.warn(f"katana skipped: {result.skipped}")
            for url in result.parsed:
                self._add_url(url, "katana")
        for domain in self.scope.seed_domains():
            if self.cfg.external.enabled and self.cfg.external.gau:
                result = adapters.gau(domain, self.cfg.external.timeout)
                for url in result.parsed:
                    self._add_url(url, "gau")

        targets = list(self.assets.values())[:40]
        if targets:
            workers = min(self.cfg.run.workers, len(targets))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                list(pool.map(self._harvest_standard_paths, targets))
        return len(self.urls)

    def _harvest_standard_paths(self, asset: Asset) -> None:
        base = asset.url or f"https://{asset.host}/"
        for path in ("/robots.txt", "/sitemap.xml"):
            response = self._get(urljoin(base, path), max_bytes=262144)
            if response.error is not None or response.status != 200:
                continue
            self._add_url(response.url, "standard")
            text = response.text
            if path.endswith("robots.txt"):
                for line in text.splitlines():
                    line = line.strip()
                    if line.lower().startswith("disallow:"):
                        value = line.split(":", 1)[1].strip()
                        if value and value != "/":
                            try:
                                self._add_url(urljoin(base, value), "robots")
                            except ValueError:
                                continue
            else:
                for match in SITEMAP_LOC_RE.finditer(text):
                    self._add_url(match.group(1).strip(), "sitemap")

    def _fetch_script(self, item) -> Response:
        return self._get(item[1])

    def stage_js(self) -> int:
        # Backfill page bodies for live assets probed via httpx (which omits response body)
        missing_pages = [
            asset.url
            for asset in self.assets.values()
            if asset.url and asset.status == 200 and asset.url not in self.bodies
        ][: max(0, 60 - len(self.bodies))]
        if missing_pages:
            workers = min(self.cfg.run.workers, len(missing_pages))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                for page_url, response in zip(missing_pages, pool.map(self._get, missing_pages)):
                    if response.error is None and response.status == 200 and response.text:
                        self.bodies[page_url] = response.text[: self.cfg.run.max_body_bytes]

        scripts: list[tuple[str, str]] = []
        for page_url, body in self.bodies.items():
            for match in SCRIPT_SRC_RE.finditer(body):
                source = match.group(1).strip()
                if ".js" not in source.lower():
                    continue
                try:
                    absolute = urljoin(page_url, source)
                except ValueError:
                    continue
                try:
                    self.scope.check_url(absolute)
                except ScopeError:
                    continue
                scripts.append((page_url, absolute))
                if len(scripts) >= 80:
                    break
            if len(scripts) >= 80:
                break

        if not scripts:
            return 0

        paths: list[str] = []
        seen_paths: set[str] = set()
        workers = min(self.cfg.run.workers, len(scripts))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            responses = list(pool.map(self._fetch_script, scripts))
        for (_page_url, script_url), response in zip(scripts, responses):
            if response.error is not None or response.status != 200:
                continue
            self._add_url(script_url, "js")
            text = response.text
            for value in extract_urls(text):
                self._add_url(value, "js")
            for path in extract_paths(text):
                if path not in seen_paths:
                    seen_paths.add(path)
                    paths.append(path)
                try:
                    self._add_url(urljoin(script_url, path), "js-path")
                except ValueError:
                    continue
            host = normalize_host(urlsplit(script_url).hostname or "")
            for kind, value in extract_secrets(text):
                self._add_secret(kind, value, host)
            for name, value in extract_credentials(text):
                self._add_credential(name, value, host)
        self.js_paths = paths[:400]
        return len(self.js_paths)

    CHAIN_STATIC = (
        ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
        ".woff", ".woff2", ".ttf", ".map", ".pdf", ".zip", ".mp4", ".webp",
    )
    CHAIN_HINTS = ("graphql", "/admin", "/internal", "/config", "/user", "/room",
                   "/account", "/billing", "/export")

    def _chain_candidates(self) -> list[str]:
        scored: list[tuple[int, str]] = []
        for url in self.urls:
            lowered = url.lower()
            if lowered.endswith(self.CHAIN_STATIC):
                continue
            try:
                if urlsplit(url).scheme not in ("http", "https"):
                    continue
            except ValueError:
                continue
            score = 0
            if "/api/" in lowered or lowered.endswith("/api"):
                score += 3
            if "/v1/" in lowered or "/v2/" in lowered:
                score += 2
            if any(hint in lowered for hint in self.CHAIN_HINTS):
                score += 2
            scored.append((score, url))
        scored.sort(key=lambda item: (-item[0], item[1]))
        return [url for _score, url in scored]

    def stage_chain(self) -> int:
        """Read discovered endpoints, harvest credentials, replay them read-only.

        Two passes: (1) GET every discovered endpoint and look for named
        credential fields, (2) for each credential, compare an anonymous GET
        with the same GET carrying the credential. Only 401/403 -> 2xx counts.
        A credential is never sent to a host other than the one that served it.
        """
        if not self.cfg.chain.enabled:
            return 0
        budget = int(self.cfg.chain.max_requests)
        if budget <= 0:
            return 0
        candidates = self._chain_candidates()
        if not candidates:
            return 0
        used = 0

        for url in candidates:
            if used >= budget:
                break
            response = self._get(url)
            used += 1
            if response.error is not None or not (200 <= response.status < 300):
                continue
            host = normalize_host(urlsplit(url).hostname or "")
            text = response.text
            for name, value in extract_credentials(text):
                self._add_credential(name, value, host)
            for kind, value in extract_secrets(text):
                self._add_secret(kind, value, host)

        if not self.credentials:
            return 0

        for name, value, host in list(self.credentials):
            hits = 0
            for url in candidates:
                if used >= budget or hits >= 3:
                    break
                if normalize_host(urlsplit(url).hostname or "") != host:
                    continue
                baseline = self._get(url)
                used += 1
                if baseline.error is not None or baseline.status not in (401, 403):
                    continue
                for header in self.cfg.chain.replay_headers:
                    if used >= budget:
                        break
                    sent = "Bearer " + value if header.lower() == "authorization" else value
                    probe = self._get(url, headers={header: sent})
                    used += 1
                    if probe.error is not None or not (200 <= probe.status < 300):
                        continue
                    self._record_auth_diff(url, host, name, header, value, baseline, probe)
                    hits += 1
                    break
        self.log.info(f"chain: {used} request(s), {len(self.auth_diffs)} differential(s)")
        return len(self.auth_diffs)

    def _record_auth_diff(self, url, host, name, header, value, baseline, probe) -> None:
        detail = {
            "url": url,
            "host": host,
            "credential": name,
            "header": header,
            "baseline_status": baseline.status,
            "with_credential_status": probe.status,
            "credential_len": len(value),
            "credential_preview": redact(value),
        }
        self.auth_diffs.append(detail)
        self.findings.append(
            Finding(
                template="auth-differential",
                host=host,
                matched_at=url,
                severity="high",
                name="Credential grants access where anonymous request is denied",
                raw=detail,
            )
        )
        self.log.warn(
            f"auth differential: {url} {baseline.status} -> {probe.status} via {header}"
        )

    def stage_scan(self) -> int:
        hosts = [asset.host for asset in self.assets.values() if asset.status]
        if not hosts or not self.cfg.external.enabled or not self.cfg.external.nuclei:
            return 0
        kw = {
            "headers": self._adapter_headers(),
            "rate_limit": self.cfg.rate_limit.requests_per_second,
        }
        if self.proxy:
            kw["proxy"] = self.proxy
        result = adapters.nuclei(
            hosts,
            self.cfg.external.nuclei_tags,
            self.cfg.external.nuclei_exclude_tags,
            self.cfg.external.timeout,
            **kw,
        )
        if result.skipped:
            self.log.warn(f"nuclei skipped: {result.skipped}")
        for row in result.parsed:
            if not isinstance(row, dict):
                continue
            info = row.get("info") or {}
            matched = str(row.get("matched-at") or row.get("host") or "")
            try:
                self.scope.check_url(matched)
            except ScopeError:
                continue
            self.findings.append(
                Finding(
                    template=str(row.get("template-id") or ""),
                    host=normalize_host(urlsplit(matched).hostname or ""),
                    matched_at=matched,
                    severity=str(info.get("severity") or "info"),
                    name=str(info.get("name") or ""),
                    raw=row,
                )
            )
        return len(self.findings)

    def stage_persist(self) -> int:
        started_at = utcnow()
        scope_hash = self.scope.fingerprint()
        run_id = 0
        new_assets: list[str] = []
        changed_assets: list[str] = []
        new_urls: list[str] = []
        state = State(self.cfg.run.db)
        try:
            run_id = state.start_run(self.scope.program, scope_hash)
            for host in sorted(self.assets):
                asset = self.assets[host]
                outcome = state.upsert_asset(run_id, started_at, asset)
                if outcome == "new":
                    asset.is_new = True
                    new_assets.append(host)
                elif outcome == "changed":
                    asset.changed = True
                    changed_assets.append(host)
                asset.score = score_asset(asset)
            for url in sorted(self.urls):
                item = self.urls[url]
                if state.upsert_url(run_id, url, item.host, item.source):
                    item.is_new = True
                    new_urls.append(url)
            for finding in self.findings:
                state.add_finding(run_id, finding)
            stats = dict(self.stages)
            stats["new_assets"] = len(new_assets)
            stats["changed_assets"] = len(changed_assets)
            stats["new_urls"] = len(new_urls)
            state.finish_run(run_id, stats)
            state.commit()
        finally:
            state.close()

        self._result = RunResult(
            run_id=run_id,
            program=self.scope.program,
            scope_hash=scope_hash,
            started_at=started_at,
            finished_at=utcnow(),
            stages=dict(self.stages),
            assets=sorted(self.assets.values(), key=lambda item: (-item.score, item.host)),
            urls=sorted(self.urls.values(), key=lambda item: item.url),
            findings=sorted(self.findings, key=lambda item: item.severity),
            secrets=list(self.secrets),
            auth_diffs=list(self.auth_diffs),
            js_paths=list(self.js_paths),
            diff={
                "new_assets": new_assets,
                "changed_assets": changed_assets,
                "new_urls": new_urls,
            },
        )
        return len(self.assets)

    # ------------------------------------------------------------------- entry

    def run(self, stages=None, passive_only: bool = False) -> RunResult:
        self.scope.check_authorised()
        if passive_only:
            selected = ["passive", "persist"]
        elif stages:
            unknown = [name for name in stages if name not in STAGE_ORDER]
            if unknown:
                unknown_text = ", ".join(unknown)
                raise ValueError(f"unknown stage(s): {unknown_text}")
            selected = list(stages)
            if "persist" not in selected:
                selected.append("persist")
        else:
            selected = list(STAGE_ORDER)

        self.log.info(f"program: {self.scope.program}")
        self.log.info(f"scope hash: {self.scope.fingerprint()}")
        arrow = " -> "
        self.log.info(f"stages: {arrow.join(selected)}")
        for name in selected:
            self._timed(name, getattr(self, f"stage_{name}"))
        if self._result is None:
            raise RuntimeError("persist stage did not produce a result")
        self._result.stages = dict(self.stages)
        return self._result
