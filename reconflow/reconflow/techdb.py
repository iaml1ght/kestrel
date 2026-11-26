"""Technology fingerprints, high-value signals and JavaScript mining."""
from __future__ import annotations

import json
import re

HEADER_SIGS: tuple[tuple[str, str, str], ...] = (
    ("Cloudflare", "server", "cloudflare"),
    ("Cloudflare", "cf-ray", ""),
    ("Akamai", "server", "akamaighost"),
    ("Fastly", "x-served-by", "cache-"),
    ("AmazonS3", "server", "amazons3"),
    ("AmazonCloudFront", "x-amz-cf-id", ""),
    ("nginx", "server", "nginx"),
    ("Apache", "server", "apache"),
    ("IIS", "server", "microsoft-iis"),
    ("Caddy", "server", "caddy"),
    ("OpenResty", "server", "openresty"),
    ("Envoy", "server", "envoy"),
    ("Tomcat", "server", "tomcat"),
    ("Jetty", "server", "jetty"),
    ("Gunicorn", "server", "gunicorn"),
    ("Werkzeug", "server", "werkzeug"),
    ("Express", "x-powered-by", "express"),
    ("PHP", "x-powered-by", "php"),
    ("ASP.NET", "x-powered-by", "asp.net"),
    ("ASP.NET", "x-aspnet-version", ""),
    ("Next.js", "x-powered-by", "next.js"),
    ("Nuxt", "x-powered-by", "nuxt"),
    ("SvelteKit", "x-sveltekit", ""),
    ("Drupal", "x-generator", "drupal"),
    ("WordPress", "x-powered-by", "wordpress"),
    ("Varnish", "x-varnish", ""),
    ("Squid", "x-squid-error", ""),
    ("Vercel", "x-vercel-id", ""),
    ("Netlify", "x-nf-request-id", ""),
    ("GitHubPages", "server", "github.com"),
    ("Keycloak", "x-keycloak", ""),
    ("Grafana", "x-grafana", ""),
    ("Jenkins", "x-jenkins", ""),
)

BODY_SIGS: tuple[tuple[str, str], ...] = (
    ("Next.js", "__next_data__"),
    ("React", "data-reactroot"),
    ("React", "react-dom"),
    ("Vue", "data-v-"),
    ("Vue", "vue.js"),
    ("Angular", "ng-version"),
    ("Angular", "ng-app"),
    ("Svelte", "svelte-"),
    ("jQuery", "jquery.min.js"),
    ("Bootstrap", "bootstrap.min.css"),
    ("Tailwind", "tailwindcss"),
    ("WordPress", "wp-content/"),
    ("WordPress", "wp-includes/"),
    ("Drupal", "drupal.js"),
    ("Joomla", "joomla"),
    ("Magento", "mage/cookies"),
    ("Shopify", "cdn.shopify.com"),
    ("Django", "csrfmiddlewaretoken"),
    ("Laravel", "laravel_session"),
    ("Rails", "csrf-token"),
    ("Spring", "whitelabel error page"),
    ("Flask", "werkzeug"),
    ("SwaggerUI", "swagger-ui"),
    ("OpenAPI", '"openapi"'),
    ("GraphQL", "graphql"),
    ("phpMyAdmin", "phpmyadmin"),
    ("Adminer", "adminer"),
    ("Kibana", "kibana"),
    ("Elasticsearch", "elasticsearch"),
    ("Grafana", "grafana"),
    ("Prometheus", "prometheus"),
    ("Jenkins", "jenkins"),
    ("GitLab", "gitlab"),
    ("SonarQube", "sonarqube"),
    ("Harbor", "harbor"),
    ("Portainer", "portainer"),
    ("MinIO", "minio"),
    ("Consul", "consul"),
    ("Vault", "vault"),
    ("Jupyter", "jupyter"),
    ("Airflow", "airflow"),
    ("Metabase", "metabase"),
    ("Superset", "superset"),
    ("Zabbix", "zabbix"),
    ("RabbitMQ", "rabbitmq"),
    ("CouchDB", "couchdb"),
    ("MongoExpress", "mongo-express"),
    ("RedisCommander", "redis-commander"),
    ("FortiGate", "fortigate"),
    ("Citrix", "citrix"),
    ("F5BIGIP", "big-ip"),
    ("WebLogic", "weblogic"),
    ("JBoss", "jboss"),
    ("Solr", "solr"),
    ("phpLDAPadmin", "phpldapadmin"),
    ("Nexus", "nexus repository"),
    ("Artifactory", "artifactory"),
    ("Rundeck", "rundeck"),
    ("Sentry", "sentry"),
    ("Phabricator", "phabricator"),
)

HIGH_VALUE: frozenset[str] = frozenset({
    "Jenkins", "GitLab", "Grafana", "Kibana", "Prometheus", "Jupyter", "Airflow",
    "Metabase", "Superset", "Portainer", "MinIO", "Consul", "Vault", "SonarQube",
    "Harbor", "SwaggerUI", "OpenAPI", "GraphQL", "phpMyAdmin", "Adminer", "Nexus",
    "Artifactory", "Rundeck", "Solr", "WebLogic", "JBoss", "Tomcat", "Keycloak",
    "Elasticsearch", "CouchDB", "MongoExpress", "RedisCommander", "FortiGate",
})

CDN_WAF: frozenset[str] = frozenset({
    "Cloudflare", "Akamai", "Fastly", "AmazonCloudFront", "Varnish", "Sucuri",
    "Imperva", "Vercel", "Netlify",
})

INTERESTING_TITLE_WORDS: tuple[str, ...] = (
    "admin", "dashboard", "panel", "login", "signin", "staging", "stage", "dev",
    "test", "qa", "uat", "internal", "intranet", "jenkins", "grafana", "kibana",
    "swagger", "api", "console", "portal", "manage", "monitor", "debug", "status",
)


def detect_tech(headers: dict[str, str], body: str) -> list[str]:
    """Return a deterministic, de-duplicated technology list."""
    lowered = body.lower()
    found: list[str] = []
    for tech, header_name, needle in HEADER_SIGS:
        value = headers.get(header_name, "").lower()
        if needle == "":
            if header_name in headers:
                found.append(tech)
        elif needle in value:
            found.append(tech)
    for tech, needle in BODY_SIGS:
        if needle in lowered:
            found.append(tech)
    seen: set[str] = set()
    ordered: list[str] = []
    for tech in found:
        if tech not in seen:
            seen.add(tech)
            ordered.append(tech)
    return ordered


def tech_signal(tech: list[str]) -> int:
    score = 0
    for item in tech:
        if item in HIGH_VALUE:
            score += 20
        elif item in CDN_WAF:
            score -= 5
    return score


def title_signal(title: str) -> int:
    lowered = (title or "").lower()
    if not lowered:
        return 0
    hits = sum(1 for word in INTERESTING_TITLE_WORDS if word in lowered)
    return min(hits * 8, 24)


BODY_SIGS = BODY_SIGS + (
    ("Jitsi", "jaasappid"),
    ("Jitsi", "lib-jitsi-meet"),
    ("Jitsi", "meet.jit.si"),
    ("8x8 JaaS", "vpaas-magic-cookie"),
)

AWS_KEY = re.compile(r"AKIA[0-9A-Z]{16}")
GITHUB_TOKEN = re.compile(r"gh[pousr]_[A-Za-z0-9]{36}")
SLACK_TOKEN = re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,48}")
STRIPE_KEY = re.compile(r"sk_live_[A-Za-z0-9]{20,40}")
GOOGLE_KEY = re.compile(r"AIza[0-9A-Za-z_-]{35}")
JWT_TOKEN = re.compile(r"eyJ[A-Za-z0-9_-]{10,}[.]eyJ[A-Za-z0-9_-]{10,}[.][A-Za-z0-9_-]{10,}")

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", AWS_KEY),
    ("github_token", GITHUB_TOKEN),
    ("slack_token", SLACK_TOKEN),
    ("stripe_live_key", STRIPE_KEY),
    ("google_api_key", GOOGLE_KEY),
    ("jwt", JWT_TOKEN),
)

ENDPOINT_HINT = ("/api", "/v1", "/v2", "/v3", "/internal", "/admin", "/graphql",
                 "/oauth", "/auth", "/upload", "/download", "/export", "/debug")


def extract_paths(text: str, limit: int = 400) -> list[str]:
    """Pull quoted path literals out of JavaScript without a fragile regex."""
    normalised = text.replace(chr(39), chr(34)).replace(chr(96), chr(34))
    found: list[str] = []
    seen: set[str] = set()
    for token in normalised.split(chr(34)):
        if "${" in token:
            token = token.split("${", 1)[0]
        if len(token) < 3 or len(token) > 200:
            continue
        if not token.startswith("/"):
            continue
        if token.startswith("//"):
            continue
        if token in seen:
            continue
        seen.add(token)
        found.append(token)
        if len(found) >= limit:
            break
    return found


def extract_urls(text: str, limit: int = 400) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for match in re.finditer(r"https?://[A-Za-z0-9._~:/?#@!$&()*+,;=%-]+", text):
        value = match.group(0).rstrip(".,;")
        if value in seen:
            continue
        seen.add(value)
        found.append(value)
        if len(found) >= limit:
            break
    return found


def extract_secrets(text: str) -> list[tuple[str, str]]:
    """Return (kind, value) pairs. Callers must redact before printing."""
    results: list[tuple[str, str]] = []
    seen: set[str] = set()
    for kind, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            value = match.group(0)
            if value in seen:
                continue
            seen.add(value)
            results.append((kind, value))
    return results


def redact(value: str) -> str:
    if len(value) <= 10:
        return value[:2] + "*" * max(0, len(value) - 2)
    return f"{value[:6]}...{value[-4:]} (len={len(value)})"


_QUOTES = chr(34) + chr(39)
CRED_NAME_SUFFIX = re.compile(r"(?:key|token|secret|password|passwd|credential)s?$", re.IGNORECASE)
TOKEN_VALUE = re.compile(r"^[A-Za-z0-9_./+=-]{16,200}$")
CRED_PAIR = re.compile(
    "[" + _QUOTES + "]?([A-Za-z0-9_$.-]{1,64})[" + _QUOTES + "]?"
    + r"\s*[:=]\s*"
    + "[" + _QUOTES + "]([A-Za-z0-9_./+=-]{16,200})[" + _QUOTES + "]"
)
PLACEHOLDER_HINTS = ("example", "changeme", "placeholder", "your-", "xxxx", "yyyy",
                     "0000-0000", "undefined", "redacted")


def _looks_like_secret_name(name: str) -> bool:
    if not name or len(name) > 64:
        return False
    lowered = name.lower()
    if "public" in lowered or "keyboard" in lowered or "keycode" in lowered:
        return False
    return bool(CRED_NAME_SUFFIX.search(lowered))


def _looks_like_token(value: str) -> bool:
    if not TOKEN_VALUE.match(value):
        return False
    lowered = value.lower()
    if any(hint in lowered for hint in PLACEHOLDER_HINTS):
        return False
    if value.isdigit():
        return False
    if value.isalpha() and lowered == value:
        return False
    return True


def _walk_json(node, prefix, found, seen, depth) -> None:
    if depth > 3:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            name = str(key)
            full = prefix + "." + name if prefix else name
            if isinstance(value, str):
                if _looks_like_secret_name(name) and _looks_like_token(value):
                    if value not in seen:
                        seen.add(value)
                        found.append((full, value))
            elif isinstance(value, (dict, list)):
                _walk_json(value, full, found, seen, depth + 1)
    elif isinstance(node, list):
        for item in node[:50]:
            _walk_json(item, prefix, found, seen, depth + 1)


def extract_credentials(text: str, limit: int = 20) -> list[tuple[str, str]]:
    """Find named credential fields such as hostKey/apiToken in JSON or JS.

    Returns (field_name, value). Callers must redact before printing.
    """
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    body = text[:200000]
    stripped = body.lstrip()
    if stripped[:1] in ("{", "["):
        try:
            data = json.loads(stripped)
        except (ValueError, RecursionError):
            data = None
        if data is not None:
            _walk_json(data, "", found, seen, 0)
    if not found:
        for match in CRED_PAIR.finditer(body):
            name, value = match.group(1), match.group(2)
            if not _looks_like_secret_name(name) or not _looks_like_token(value):
                continue
            if value in seen:
                continue
            seen.add(value)
            found.append((name, value))
            if len(found) >= limit:
                break
    return found[:limit]
