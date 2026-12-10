"""Sanitize agent logs and job results before upload."""
from __future__ import annotations

import re

_BEARER_RE = re.compile(r"Bearer\s+[A-Za-z0-9._\-+/=]{8,}", re.I)
_TOKEN_KV_RE = re.compile(
    r'''(?ix)(["']?(?:password|passwd|secret|token|api[_-]?key|authorization|cookie|set-cookie|session(?:id)?|dsn)["']?|whm\s+\S+|bsk_live_[A-Za-z0-9]+)\s*[:=]\s*(?:["'][^"']*["']|\S+)'''
)
_URL_CRED_RE = re.compile(r"://([^/\s:@]+):([^/\s@]+)@")
_PEM_RE = re.compile(r"-----BEGIN [A-Z ]+-----[\s\S]*?-----END [A-Z ]+-----")
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:token|access_token|api[_-]?key|key|secret|password|session|sessionid)=)[^&#\s]+"
)
_DATABASE_DSN_RE = re.compile(
    r"(?i)\b((?:mysql|mariadb|postgres(?:ql)?|redis)://[^:/\s]+:)[^@/\s]+(@)"
)
_COOKIE_HEADER_RE = re.compile(r"(?i)\b(?:cookie|set-cookie)\s*:\s*[^\r\n]*")
_SESSION_KV_RE = re.compile(r"(?i)\b(?:phpsessid|jsessionid|asp\.net_sessionid|session[_-]?id)\s*=\s*[^;\s]+")
_CONTROL_PANEL_TOKEN_RE = re.compile(r"(?i)\b(?:cpanel|whm|x-api)[-_ ]?(?:access[-_ ]?)?token\s*[:=]\s*\S+")


def sanitize_text(text: str, *, max_len: int = 2000) -> str:
    if not text:
        return ""
    out = text
    out = _PEM_RE.sub("[redacted-pem]", out)
    out = _COOKIE_HEADER_RE.sub("Cookie: [redacted]", out)
    out = _SESSION_KV_RE.sub("session=[redacted]", out)
    out = _CONTROL_PANEL_TOKEN_RE.sub("control-panel-token=[redacted]", out)
    out = _URL_CRED_RE.sub(r"://\1:[redacted]@", out)
    out = _DATABASE_DSN_RE.sub(r"\1[redacted]\2", out)
    out = _QUERY_SECRET_RE.sub(r"\1[redacted]", out)
    out = _BEARER_RE.sub("Bearer [redacted]", out)
    out = _TOKEN_KV_RE.sub(lambda m: f"{m.group(1)}=[redacted]", out)
    out = out.strip()
    if len(out) > max_len:
        return out[: max_len - 3] + "..."
    return out


def sanitize_http_error(status: int, body: str) -> dict[str, object]:
    return {
        "httpStatus": int(status),
        "error": sanitize_text(body, max_len=500) or f"HTTP {status}",
    }
