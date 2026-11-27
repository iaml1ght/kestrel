"""Core types, scope enforcement and configuration loading."""
from __future__ import annotations

import hashlib
import ipaddress
import tomllib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .waf import WafConfig


class ConfigError(Exception):
    """Configuration is missing, malformed, or unsafe."""


class ScopeError(Exception):
    """A target falls outside the declared engagement scope."""


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def normalize_host(raw: str) -> str:
    """Normalise a host or URL down to a lowercase IDNA ascii hostname."""
    text = (raw or "").strip()
    if not text:
        return ""
    if "://" in text:
        text = urlsplit(text).hostname or ""
    else:
        text = text.split("/", 1)[0]
        if "@" in text:
            text = text.rsplit("@", 1)[1]
        if text.startswith("[") and "]" in text:
            text = text[1:text.index("]")]
        elif text.count(":") == 1:
            text = text.split(":", 1)[0]
    text = text.strip().lower().rstrip(".")
    if not text:
        return ""
    try:
        text = text.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    return text


@dataclass(frozen=True, slots=True)
class Pattern:
    raw: str
    kind: str
    value: str

    def matches(self, host: str) -> bool:
        if self.kind == "ip":
            return host == self.value
        if self.kind == "exact":
            return host == self.value
        if self.kind == "wildcard":
            return host != self.value and host.endswith("." + self.value)
        return host == self.value or host.endswith("." + self.value)


def parse_pattern(raw: str) -> Pattern:
    text = (raw or "").strip()
    if not text:
        raise ConfigError("empty scope entry")
    if text.lower().startswith("exact:"):
        return Pattern(text, "exact", normalize_host(text[6:]))
    if text.startswith("*."):
        value = normalize_host(text[2:])
        if not value:
            raise ConfigError(f"invalid wildcard entry: {raw!r}")
        return Pattern(text, "wildcard", value)
    candidate = normalize_host(text)
    if not candidate:
        raise ConfigError(f"invalid scope entry: {raw!r}")
    try:
        ipaddress.ip_address(candidate)
        return Pattern(text, "ip", candidate)
    except ValueError:
        return Pattern(text, "exact", candidate)


@dataclass(frozen=True, slots=True)
class Scope:
    """Fail-closed allow list. Every network operation must pass through it."""

    program: str
    authorized: bool
    include: tuple[Pattern, ...]
    exclude: tuple[Pattern, ...] = ()
    allow_private: bool = False
    enforce_ips: bool = False

    def check_authorised(self) -> None:
        if not self.authorized:
            raise ScopeError(
                "scope.authorized is false: reconflow refuses to touch the network "
                "without an explicit authorisation attestation"
            )

    def check_host(self, host: str) -> str:
        self.check_authorised()
        normalised = normalize_host(host)
        if not normalised:
            raise ScopeError("empty host")
        for pattern in self.exclude:
            if pattern.matches(normalised):
                raise ScopeError(f"{host} is explicitly excluded by {pattern.raw}")
        for pattern in self.include:
            if pattern.matches(normalised):
                return normalised
        raise ScopeError(f"{host} is not inside the declared scope")

    def allows_host(self, host: str) -> bool:
        """Pure allow-list matching, independent of the authorisation flag."""
        normalised = normalize_host(host)
        if not normalised:
            return False
        for pattern in self.exclude:
            if pattern.matches(normalised):
                return False
        return any(pattern.matches(normalised) for pattern in self.include)

    def check_ip(self, ip: str) -> str:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError as exc:
            raise ScopeError(f"invalid address {ip!r}") from exc
        if address.is_global:
            return str(address)
        if self.allow_private:
            return str(address)
        raise ScopeError(
            f"refusing non-public address {address}: set scope.allow_private only "
            "for a lab you own"
        )

    def check_url(self, url: str) -> str:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise ScopeError(f"unsupported scheme in {url!r}")
        if parts.hostname is None:
            raise ScopeError(f"no hostname in {url!r}")
        self.check_host(parts.hostname)
        return url

    def fingerprint(self) -> str:
        payload = "|".join(sorted(pattern.raw for pattern in self.include))
        payload += "#" + "|".join(sorted(pattern.raw for pattern in self.exclude))
        return hashlib.sha256(payload.encode()).hexdigest()[:16]

    def seed_domains(self) -> list[str]:
        """Registrable domains to seed passive enumeration with."""
        seeds: list[str] = []
        for pattern in self.include:
            if pattern.kind in ("apex", "wildcard") and pattern.value not in seeds:
                seeds.append(pattern.value)
        return seeds

    def seed_hosts(self) -> list[str]:
        """Literal hosts (exact entries and bare IPs) to probe directly."""
        hosts: list[str] = []
        for pattern in self.include:
            if pattern.kind in ("exact", "ip") and pattern.value not in hosts:
                hosts.append(pattern.value)
        return hosts


@dataclass(slots=True)
class RunConfig:
    workers: int = 16
    timeout: float = 12.0
    max_body_bytes: int = 262144
    max_request_bytes: int = 4 * 1024 * 1024
    db: str = "state.db"
    out: str = "recon-out"
    user_agent: str = "reconflow/1.0 (+authorized-security-research)"
    verify_tls: bool = True
    requests_per_second: float = 5.0
    max_probe_assets: int = 400


@dataclass(slots=True)
class ExternalConfig:
    enabled: bool = True
    crtsh: bool = True
    subfinder: bool = True
    httpx: bool = True
    katana: bool = True
    nuclei: bool = True
    gau: bool = False
    nuclei_tags: tuple[str, ...] = ("tech", "exposure", "misconfig")
    nuclei_exclude_tags: tuple[str, ...] = (
        "intrusive",
        "fuzz",
        "brute-force",
        "dos",
        "default-login",
    )
    timeout: float = 300.0


@dataclass(slots=True)
class ChainConfig:
    """Read-only credential replay: the only stage that chains two findings."""

    enabled: bool = True
    max_requests: int = 40
    replay_headers: tuple[str, ...] = ("Authorization", "X-Api-Key")


@dataclass(slots=True)
class IdentityConfig:
    """Researcher identity headers sent with HTTP and external tool requests."""

    user_agent: str = ""
    headers: dict[str, str] = field(default_factory=dict)

    def header_dict(self, fallback_user_agent: str = "") -> dict[str, str]:
        out = dict(self.headers)
        ua = self.user_agent or fallback_user_agent
        if ua and not any(k.lower() == "user-agent" for k in out):
            out["User-Agent"] = ua
        return out

    def header_list(self, fallback_user_agent: str = "") -> list[str]:
        return [f"{k}: {v}" for k, v in self.header_dict(fallback_user_agent).items()]


@dataclass(slots=True)
class RateLimitConfig:
    """Global rate-limit settings for internal fetcher and external adapters."""

    requests_per_second: float = 5.0
    burst: float | None = None


@dataclass(slots=True)
class Config:
    scope: Scope
    run: RunConfig = field(default_factory=RunConfig)
    external: ExternalConfig = field(default_factory=ExternalConfig)
    chain: ChainConfig = field(default_factory=ChainConfig)
    identity: IdentityConfig = field(default_factory=IdentityConfig)
    rate_limit: RateLimitConfig = field(default_factory=RateLimitConfig)
    waf: WafConfig = field(default_factory=WafConfig)
    source_path: Path | None = None


def _require_table(data: dict[str, Any], name: str) -> dict[str, Any]:
    table = data.get(name, {})
    if not isinstance(table, dict):
        raise ConfigError(f"[{name}] must be a table")
    return table


def _string_list(value: Any, key: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ConfigError(f"{key} must be a list of strings")
    return tuple(value)


def _as_bool(value: Any, key: str, default: bool) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ConfigError(f"{key} must be true or false")
    return value


def _as_int(value: Any, key: str, default: int, low: int, high: int) -> int:
    if value is None:
        return default
    if not isinstance(value, int) or isinstance(value, bool):
        raise ConfigError(f"{key} must be an integer")
    if not low <= value <= high:
        raise ConfigError(f"{key} must be between {low} and {high}")
    return value


def _as_float(value: Any, key: str, default: float, low: float, high: float) -> float:
    if value is None:
        return default
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ConfigError(f"{key} must be a number")
    if not low <= float(value) <= high:
        raise ConfigError(f"{key} must be between {low} and {high}")
    return float(value)


def _parse_headers(value: Any, key: str) -> dict[str, str]:
    if value is None:
        return {}
    if isinstance(value, dict):
        out: dict[str, str] = {}
        for k, v in value.items():
            name = str(k).strip()
            if not name:
                raise ConfigError(f"{key} contains an empty header name")
            out[name] = str(v).strip()
        return out
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        out = {}
        for item in value:
            if ":" not in item:
                raise ConfigError(f"{key} entry must be 'Header: Value', got {item!r}")
            name, val = item.split(":", 1)
            name = name.strip()
            if not name:
                raise ConfigError(f"{key} contains an empty header name")
            out[name] = val.strip()
        return out
    raise ConfigError(f"{key} must be a table or a list of 'Header: Value' strings")


def load_config(path: str | Path) -> Config:
    source = Path(path).expanduser().resolve()
    if not source.is_file():
        raise ConfigError(f"config not found: {source}")
    try:
        with source.open("rb") as handle:
            data = tomllib.load(handle)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in {source}: {exc}") from exc

    program = _require_table(data, "program")
    scope_table = _require_table(data, "scope")
    run_table = _require_table(data, "run")
    external_table = _require_table(data, "external")
    chain_table = _require_table(data, "chain")
    identity_table = _require_table(data, "identity")
    rate_limit_table = _require_table(data, "rate_limit")
    waf_table = _require_table(data, "waf")

    name = program.get("name", "")
    if not isinstance(name, str) or not name.strip():
        raise ConfigError("program.name must be a non-empty string")

    include = _string_list(scope_table.get("include"), "scope.include")
    if not include:
        raise ConfigError(
            "scope.include is empty: reconflow fails closed and will not run "
            "without at least one authorised target"
        )
    exclude = _string_list(scope_table.get("exclude"), "scope.exclude")

    scope = Scope(
        program=name.strip(),
        authorized=_as_bool(program.get("authorized"), "program.authorized", False),
        include=tuple(parse_pattern(item) for item in include),
        exclude=tuple(parse_pattern(item) for item in exclude),
        allow_private=_as_bool(scope_table.get("allow_private"), "scope.allow_private", False),
        enforce_ips=_as_bool(scope_table.get("enforce_ips"), "scope.enforce_ips", False),
    )

    run_rps = _as_float(
        run_table.get("requests_per_second"), "run.requests_per_second", 5.0, 0.2, 100.0
    )
    rl_raw = rate_limit_table.get("requests_per_second")
    if rl_raw is None:
        rl_raw = rate_limit_table.get("rps")
    rl_rps = _as_float(rl_raw, "rate_limit.requests_per_second", run_rps, 0.2, 100.0)
    rl_burst_raw = rate_limit_table.get("burst")
    rl_burst = (
        _as_float(rl_burst_raw, "rate_limit.burst", rl_rps, 1.0, 500.0)
        if rl_burst_raw is not None
        else None
    )

    id_ua = identity_table.get("user_agent", "")
    if not isinstance(id_ua, str):
        raise ConfigError("identity.user_agent must be a string")
    id_headers = _parse_headers(identity_table.get("headers"), "identity.headers")
    identity = IdentityConfig(user_agent=id_ua.strip(), headers=id_headers)

    rate_limit = RateLimitConfig(requests_per_second=rl_rps, burst=rl_burst)

    run = RunConfig(
        workers=_as_int(run_table.get("workers"), "run.workers", 16, 1, 128),
        timeout=_as_float(run_table.get("timeout"), "run.timeout", 12.0, 0.5, 120.0),
        max_body_bytes=_as_int(
            run_table.get("max_body_bytes"), "run.max_body_bytes", 262144, 1024, 8388608
        ),
        max_request_bytes=_as_int(
            run_table.get("max_request_bytes"),
            "run.max_request_bytes",
            4 * 1024 * 1024,
            1024,
            64 * 1024 * 1024,
        ),
        db=str(run_table.get("db", "state.db")),
        out=str(run_table.get("out", "recon-out")),
        user_agent=str(
            identity.user_agent
            or run_table.get("user_agent", "reconflow/1.0 (+authorized-security-research)")
        ),
        verify_tls=_as_bool(run_table.get("verify_tls"), "run.verify_tls", True),
        requests_per_second=rl_rps,
        max_probe_assets=_as_int(
            run_table.get("max_probe_assets"), "run.max_probe_assets", 400, 1, 20000
        ),
    )

    external = ExternalConfig(
        enabled=_as_bool(external_table.get("enabled"), "external.enabled", True),
        crtsh=_as_bool(external_table.get("crtsh"), "external.crtsh", True),
        subfinder=_as_bool(external_table.get("subfinder"), "external.subfinder", True),
        httpx=_as_bool(external_table.get("httpx"), "external.httpx", True),
        katana=_as_bool(external_table.get("katana"), "external.katana", True),
        nuclei=_as_bool(external_table.get("nuclei"), "external.nuclei", True),
        gau=_as_bool(external_table.get("gau"), "external.gau", False),
        nuclei_tags=_string_list(external_table.get("nuclei_tags"), "external.nuclei_tags")
        or ExternalConfig.nuclei_tags,
        nuclei_exclude_tags=_string_list(
            external_table.get("nuclei_exclude_tags"), "external.nuclei_exclude_tags"
        )
        or ExternalConfig.nuclei_exclude_tags,
        timeout=_as_float(external_table.get("timeout"), "external.timeout", 300.0, 10.0, 3600.0),
    )

    chain = ChainConfig(
        enabled=_as_bool(chain_table.get("enabled"), "chain.enabled", True),
        max_requests=_as_int(chain_table.get("max_requests"), "chain.max_requests", 40, 0, 500),
        replay_headers=_string_list(chain_table.get("replay_headers"), "chain.replay_headers")
        or ChainConfig.replay_headers,
    )

    waf = WafConfig(
        enabled=_as_bool(waf_table.get("enabled"), "waf.enabled", True),
        failure_threshold=_as_int(
            waf_table.get("failure_threshold"), "waf.failure_threshold", 3, 1, 100
        ),
        window_seconds=_as_float(
            waf_table.get("window_seconds"), "waf.window_seconds", 120.0, 1.0, 86400.0
        ),
        cooldown_seconds=_as_float(
            waf_table.get("cooldown_seconds"), "waf.cooldown_seconds", 60.0, 0.0, 86400.0
        ),
        half_open_max=_as_int(waf_table.get("half_open_max"), "waf.half_open_max", 1, 1, 16),
        trip_on_429=_as_bool(waf_table.get("trip_on_429"), "waf.trip_on_429", True),
        max_hosts=_as_int(waf_table.get("max_hosts"), "waf.max_hosts", 512, 1, 65536),
    )

    return Config(
        scope=scope,
        run=run,
        external=external,
        chain=chain,
        identity=identity,
        rate_limit=rate_limit,
        waf=waf,
        source_path=source,
    )
