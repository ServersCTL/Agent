"""HTTPS outbound URL policy for the balctl agent."""
from __future__ import annotations

import ipaddress
import os
import re
import urllib.parse
from dataclasses import dataclass


_DEFAULT_PUBLIC_IP_HOSTS = frozenset(
    {
        "api.ipify.org",
        "icanhazip.com",
        "checkip.amazonaws.com",
    }
)

_DEFAULT_UPDATE_HOSTS = frozenset(
    {
        "download.serversctl.com",
        "staging.serversctl.com",
        "serversctl.com",
        "balctl.com",
    }
)

_BLOCKED_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


@dataclass(frozen=True)
class ParsedHttpsUrl:
    url: str
    hostname: str
    port: int
    path: str


def _clean_env(val: str | None) -> str:
    if not val:
        return ""
    return val.strip().replace("\r", "").replace("\n", "").lstrip("\ufeff")


def _hostname_blocked(hostname: str) -> bool:
    host = hostname.strip().lower().rstrip(".")
    if not host or host == "localhost":
        return True
    if host == "metadata.google.internal":
        return True
    literal = host
    if host.startswith("[") and host.endswith("]"):
        literal = host[1:-1]
    try:
        ip = ipaddress.ip_address(literal)
    except ValueError:
        return False
    return any(ip in net for net in _BLOCKED_NETS)


def parse_https_url(url: str) -> ParsedHttpsUrl:
    raw = _clean_env(url)
    if not raw.lower().startswith("https://"):
        raise RuntimeError(f"refusing non-https URL {raw!r}")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme.lower() != "https":
        raise RuntimeError(f"refusing non-https URL {raw!r}")
    if parsed.username or parsed.password:
        raise RuntimeError("refusing URL with embedded credentials")
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise RuntimeError(f"invalid URL hostname in {raw!r}")
    port = parsed.port or 443
    if port != 443:
        raise RuntimeError(f"refusing non-standard HTTPS port {port} in {raw!r}")
    if _hostname_blocked(hostname):
        raise RuntimeError(f"refusing blocked destination host {hostname!r}")
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return ParsedHttpsUrl(url=raw, hostname=hostname, port=port, path=path)


def _update_allowlist(api_base: str | None = None) -> frozenset[str]:
    hosts = set(_DEFAULT_UPDATE_HOSTS)
    if api_base:
        try:
            hosts.add(parse_https_url(api_base.rstrip("/")).hostname)
        except RuntimeError:
            pass
    extra = _clean_env(os.environ.get("BALCTL_EXTRA_ALLOWED_HOSTS"))
    if extra:
        for item in re.split(r"[\s,]+", extra):
            item = item.strip().lower()
            if item:
                hosts.add(item)
    return frozenset(hosts)


def assert_allowed_download_url(
    url: str,
    *,
    allowed_hosts: frozenset[str] | set[str] | None = None,
    api_base: str | None = None,
) -> ParsedHttpsUrl:
    parsed = parse_https_url(url)
    allow = set(allowed_hosts or ())
    allow.update(_update_allowlist(api_base))
    per_job = _clean_env(os.environ.get("BALCTL_ALLOWED_DOWNLOAD_HOST"))
    if per_job:
        allow.add(per_job.lower())
    if parsed.hostname not in allow:
        raise RuntimeError(f"download URL host {parsed.hostname!r} is not allowlisted")
    return parsed


def agent_release_channel(url: str, *, api_base: str | None = None) -> str:
    parsed = parse_https_url(url)
    base = _clean_env(api_base or os.environ.get("BALCTL_API_BASE"))
    base_host = parse_https_url(base).hostname if base else ""
    custom = _clean_env(os.environ.get("BALCTL_ALLOW_CUSTOM_UPDATE_ORIGIN")).lower() in ("1", "true", "yes")
    local_channel = _clean_env(os.environ.get("BALCTL_AGENT_CHANNEL")).lower()
    staging = base_host == "staging.serversctl.com" or (
        base_host not in {"serversctl.com", "balctl.com"} and local_channel in {"dev", "development"}
    )
    if custom and not staging:
        raise RuntimeError("BALCTL_ALLOW_CUSTOM_UPDATE_ORIGIN is only permitted on dev/staging agents")
    if not staging and parsed.hostname == "staging.serversctl.com":
        raise RuntimeError("Production agents cannot fetch updates from staging")
    if parsed.hostname not in _update_allowlist(base) and not custom:
        raise RuntimeError(f"update URL host {parsed.hostname!r} is not allowlisted")
    file_path = urllib.parse.urlsplit(parsed.url).path
    pattern = (r"/(production|stable|development)/[^/]+" if parsed.hostname == "download.serversctl.com"
               else r"/(?:agent|api/agent-assets)/(production|stable|development)/[^/]+")
    match = re.fullmatch(pattern, file_path)
    if not match:
        if custom:
            return "development"
        raise RuntimeError("Agent update URL must identify a release channel")
    channel = match[1]
    if (channel == "development" and not staging) or (channel == "production" and staging):
        raise RuntimeError("Agent update channel does not match the enrolled environment")
    return channel


def assert_allowed_update_url(url: str, *, api_base: str | None = None) -> ParsedHttpsUrl:
    agent_release_channel(url, api_base=api_base)
    parsed = parse_https_url(url)
    return parsed


def assert_allowed_public_ip_url(url: str) -> ParsedHttpsUrl:
    parsed = parse_https_url(url)
    if parsed.hostname not in _DEFAULT_PUBLIC_IP_HOSTS:
        raise RuntimeError(f"public IP probe host {parsed.hostname!r} is not allowlisted")
    return parsed


def assert_allowed_storage_origin_ip(ip: str) -> str:
    """Reject private/metadata/link-local IPs used with curl --resolve or socket override."""
    raw = _clean_env(ip)
    if not raw:
        raise RuntimeError("storage origin IP is empty")
    literal = raw
    if raw.startswith("[") and raw.endswith("]"):
        literal = raw[1:-1]
    try:
        addr = ipaddress.ip_address(literal)
    except ValueError as exc:
        raise RuntimeError(f"storage origin IP {raw!r} is not a valid IP address") from exc
    if any(addr in net for net in _BLOCKED_NETS):
        raise RuntimeError(f"storage origin IP {raw!r} is blocked")
    return raw


def whm_api_allowed_funcs() -> frozenset[str]:
    return frozenset(
        {
            "listaccts",
            "accountsummary",
            "authorizesshkey",
        }
    )
