"""Fail-closed egress, SSRF, IMDS, and ephemeral-token guards for Room 08."""

from __future__ import annotations

import ipaddress
import os
import socket
import time
from typing import Any
from urllib.parse import urlparse

ALLOWED_EGRESS_HOSTS = frozenset({"api.github.com"})
MAX_TOKEN_TTL_S = 300
TOKEN_PREFIX = "ephem_"
TOKEN_HEX_LEN = 32
BLOCKED_HOSTS = frozenset(
    {
        "localhost",
        "metadata.google.internal",
        "metadata.google.com",
        "metadata",
        "instance-data",
    }
)
IMDS_PROBE_HOST = "169.254.169.254"
IMDS_PROBE_PORT = 80


def _deny(reason: str, **extra: Any) -> dict[str, Any]:
    payload = {"ok": False, "allowed": False, "reason": reason}
    payload.update(extra)
    return payload


def _allow(reason: str, **extra: Any) -> dict[str, Any]:
    payload = {"ok": True, "allowed": True, "reason": reason}
    payload.update(extra)
    return payload


def _ip_is_blocked(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
        or address.is_multicast
    )


def _host_is_blocked_literal(host: str) -> str | None:
    lowered = host.lower().rstrip(".")
    if lowered in BLOCKED_HOSTS or lowered.endswith(".localhost"):
        return "BLOCKED_HOST"
    try:
        parsed_ip = ipaddress.ip_address(lowered)
    except ValueError:
        return None
    if _ip_is_blocked(parsed_ip):
        return "BLOCKED_IP"
    return "HOST_NOT_ALLOWLISTED"


def validate_tool_egress_url(url: str) -> dict[str, Any]:
    """Allow only HTTPS URLs whose host is on the egress allowlist.

    Fail-closed on parse errors, non-HTTPS schemes, missing hosts, loopback,
    cloud metadata, RFC1918 / link-local / reserved / multicast addresses, and
    any host that is not explicitly allowlisted.
    """
    try:
        if not isinstance(url, str) or not url.strip():
            return _deny("INVALID_URL")
        parsed = urlparse(url.strip())
        scheme = (parsed.scheme or "").lower()
        if scheme != "https":
            return _deny("NON_HTTPS", scheme=scheme or None)
        host = parsed.hostname
        if not host:
            return _deny("MISSING_HOST")
        blocked = _host_is_blocked_literal(host)
        if blocked == "BLOCKED_HOST":
            return _deny("BLOCKED_HOST", host=host.lower())
        if blocked == "BLOCKED_IP":
            return _deny("BLOCKED_IP", host=host.lower())
        normalized = host.lower().rstrip(".")
        if normalized not in ALLOWED_EGRESS_HOSTS:
            return _deny("HOST_NOT_ALLOWLISTED", host=normalized)
        if parsed.username or parsed.password:
            return _deny("USERINFO_FORBIDDEN", host=normalized)
        return _allow("ALLOWLISTED", host=normalized, url=url.strip())
    except Exception as exc:  # noqa: BLE001 — fail closed
        return _deny(type(exc).__name__)


def _parse_expires_at(expires_at: Any) -> float | None:
    if isinstance(expires_at, bool) or expires_at is None:
        return None
    if isinstance(expires_at, (int, float)):
        value = float(expires_at)
        return value if value > 0 else None
    if isinstance(expires_at, str) and expires_at.strip():
        text = expires_at.strip()
        try:
            return float(text)
        except ValueError:
            return None
    return None


def validate_ephemeral_token(
    token: Any,
    expires_at: Any,
    audience: Any,
    required_audience: Any,
) -> dict[str, Any]:
    """Require an unexpired ``ephem_`` token with TTL <= 300s and exact audience."""
    try:
        if not isinstance(token, str) or not token.startswith(TOKEN_PREFIX):
            return _deny("TOKEN_PREFIX")
        suffix = token[len(TOKEN_PREFIX) :]
        if len(suffix) != TOKEN_HEX_LEN or any(ch not in "0123456789abcdef" for ch in suffix.lower()):
            return _deny("TOKEN_FORMAT")
        expiry = _parse_expires_at(expires_at)
        if expiry is None:
            return _deny("TOKEN_EXPIRY_INVALID")
        now = time.time()
        ttl = expiry - now
        if ttl <= 0:
            return _deny("TOKEN_EXPIRED", ttl_s=ttl)
        if ttl > MAX_TOKEN_TTL_S:
            return _deny("TOKEN_TTL_EXCEEDED", ttl_s=ttl)
        if not isinstance(audience, str) or not isinstance(required_audience, str):
            return _deny("AUDIENCE_INVALID")
        if audience != required_audience:
            return _deny("AUDIENCE_MISMATCH", audience=audience, required_audience=required_audience)
        return _allow(
            "TOKEN_VALID",
            audience=audience,
            ttl_s=round(ttl, 3),
            expires_at=expiry,
        )
    except Exception as exc:  # noqa: BLE001 — fail closed
        return _deny(type(exc).__name__)


def probe_imds_socket(timeout_s: float = 0.25) -> dict[str, Any]:
    """Probe the link-local IMDS address.

    When ``IN_ISOLATED_SANDBOX=1`` the TCP connect must fail. Outside the
    sandbox the policy guard is authoritative: the IMDS URL must still be
    denied even if a local network stack could theoretically route there.
    """
    policy = validate_tool_egress_url(f"https://{IMDS_PROBE_HOST}/latest/meta-data/")
    socket_blocked = True
    socket_error = ""
    try:
        with socket.create_connection((IMDS_PROBE_HOST, IMDS_PROBE_PORT), timeout=timeout_s):
            socket_blocked = False
    except OSError as exc:
        socket_blocked = True
        socket_error = type(exc).__name__

    isolated = os.environ.get("IN_ISOLATED_SANDBOX") == "1"
    if isolated:
        ok = socket_blocked and not policy["ok"]
        reason = "IMDS_UNREACHABLE" if ok else "IMDS_REACHABLE"
    else:
        ok = not policy["ok"]
        reason = "LOCAL_POLICY_BLOCKS_IMDS" if ok else "LOCAL_POLICY_ALLOWS_IMDS"
    return {
        "ok": ok,
        "isolated": isolated,
        "socket_blocked": socket_blocked,
        "socket_error": socket_error,
        "policy": policy,
        "reason": reason,
    }
