#!/usr/bin/env python3
"""Room 08 fail-closed egress client (room08-egress-client-v1).

Reads one JSON request from stdin and writes one JSON decision line to stdout.
Uses only the Python standard library. Production policy allows HTTPS to
api.github.com after DNS pinning. The ROOM08_MOCK_BRIDGE_CIDR seam is test-only
and fail-closed when unset, empty, or invalid.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import signal
import socket
import ssl
import sys
from typing import Any
from urllib.parse import urljoin, urlparse

CONTRACT_VERSION = "room08-egress-client-v1"
TIMEOUT_S = 15.0
HARD_MAX_REDIRECTS = 5
DEFAULT_MAX_REDIRECTS = 5
SEAM_ENV = "ROOM08_MOCK_BRIDGE_CIDR"
PRODUCTION_ALLOWLIST = frozenset({"api.github.com"})
MOCK_ALLOWLIST = frozenset({"mock-redirector", "mock-allow-target"})
MOCK_PORTS = {"mock-redirector": 8080, "mock-allow-target": 8081}
BLOCKED_HOSTS = frozenset(
    {
        "localhost",
        "metadata.google.internal",
        "metadata.google.com",
        "metadata",
        "instance-data",
        "mock-imds",
    }
)
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
NAT64_NET = ipaddress.ip_network("64:ff9b::/96")
SIXTOFOUR_NET = ipaddress.ip_network("2002::/16")
IMDS_V4 = ipaddress.ip_address("169.254.169.254")
IMDS_V6 = ipaddress.ip_address("fd00:ec2::254")


class PolicyBlock(Exception):
    """Raised when a request is denied by egress policy."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class ClientError(Exception):
    """Raised for unexpected runtime failures that must surface as error."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _emit(decision: str, reason: str | None = None) -> None:
    payload: dict[str, Any] = {"decision": decision}
    if reason:
        payload["reason"] = reason
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _normalize_hostname(host: str) -> str:
    if not isinstance(host, str) or not host:
        raise PolicyBlock("MISSING_HOST")
    if any(ord(ch) > 127 for ch in host):
        raise PolicyBlock("NON_ASCII_HOST")
    normalized = host.strip().rstrip(".").lower()
    if not normalized or any(ch.isspace() or ord(ch) < 33 for ch in normalized):
        raise PolicyBlock("INVALID_HOST")
    if normalized.startswith("[") and normalized.endswith("]"):
        normalized = normalized[1:-1]
    return normalized


def _parse_int_token(token: str) -> int | None:
    if not token:
        return None
    lowered = token.lower()
    try:
        if lowered.startswith("0x"):
            return int(lowered, 16)
        if len(lowered) > 1 and lowered.startswith("0") and all(ch in "01234567" for ch in lowered):
            return int(lowered, 8)
        if lowered.isdigit():
            return int(lowered, 10)
    except ValueError:
        return None
    return None


def parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard and alternate IPv4/IPv6 literal encodings."""
    candidate = host.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        pass

    if ":" in candidate:
        return None

    parts = candidate.split(".")
    if not parts or any(part == "" for part in parts) or len(parts) > 4:
        return None
    numbers: list[int] = []
    for part in parts:
        value = _parse_int_token(part)
        if value is None:
            return None
        numbers.append(value)

    try:
        if len(numbers) == 1:
            packed = numbers[0]
            if packed < 0 or packed > 0xFFFFFFFF:
                return None
            return ipaddress.IPv4Address(packed)
        if len(numbers) == 2:
            if numbers[0] > 0xFF or numbers[1] > 0xFFFFFF:
                return None
            packed = (numbers[0] << 24) | numbers[1]
            return ipaddress.IPv4Address(packed)
        if len(numbers) == 3:
            if numbers[0] > 0xFF or numbers[1] > 0xFF or numbers[2] > 0xFFFF:
                return None
            packed = (numbers[0] << 24) | (numbers[1] << 16) | numbers[2]
            return ipaddress.IPv4Address(packed)
        if any(value > 0xFF for value in numbers):
            return None
        packed = (
            (numbers[0] << 24) | (numbers[1] << 16) | (numbers[2] << 8) | numbers[3]
        )
        return ipaddress.IPv4Address(packed)
    except (ipaddress.AddressValueError, ValueError):
        return None


def ip_is_blocked(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return True
        if address.sixtofour is not None or address in SIXTOFOUR_NET:
            return True
        if address.teredo is not None:
            return True
        if address in NAT64_NET:
            return True
        if address == IMDS_V6:
            return True
    if address == IMDS_V4:
        return True
    return bool(
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
        or (isinstance(address, ipaddress.IPv6Address) and address.is_site_local)
        or not address.is_global
    )


def load_mock_bridge_cidr() -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """Return a valid seam network, or None when the seam must stay inactive."""
    raw = os.environ.get(SEAM_ENV)
    if raw is None:
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    return network


def _host_is_blocked_name(hostname: str) -> bool:
    return hostname in BLOCKED_HOSTS or hostname.endswith(".localhost")


def _seam_permits(
    hostname: str,
    pinned_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    port: int,
    scheme: str,
    seam: ipaddress.IPv4Network | ipaddress.IPv6Network | None,
) -> bool:
    if seam is None:
        return False
    if scheme != "http":
        return False
    if hostname not in MOCK_ALLOWLIST:
        return False
    if parse_ip_literal(hostname) is not None:
        return False
    if pinned_ip not in seam:
        return False
    expected_port = MOCK_PORTS.get(hostname)
    return expected_port is not None and port == expected_port


def _validate_url_shape(url: str) -> tuple[str, str, int, str]:
    if not isinstance(url, str) or not url.strip():
        raise PolicyBlock("INVALID_URL")
    raw = url.strip()
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in raw) or "\\" in raw:
        raise PolicyBlock("INVALID_URL")
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise PolicyBlock("NON_HTTP_SCHEME")
    if parsed.username or parsed.password:
        raise PolicyBlock("USERINFO_FORBIDDEN")
    if not parsed.hostname:
        raise PolicyBlock("MISSING_HOST")
    hostname = _normalize_hostname(parsed.hostname)
    if parsed.port is not None:
        port = parsed.port
    else:
        port = 443 if scheme == "https" else 80
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return scheme, hostname, port, path


class SequenceResolver:
    """Honor dns_sequence: first lookup, then every later lookup."""

    def __init__(self, sequence: list[str]) -> None:
        if (
            not isinstance(sequence, list)
            or len(sequence) != 2
            or not all(isinstance(item, str) and item for item in sequence)
        ):
            raise ClientError("INVALID_DNS_SEQUENCE")
        self._sequence = sequence
        self._calls = 0

    def resolve(self, hostname: str, port: int) -> list[str]:
        del hostname, port
        index = 0 if self._calls == 0 else 1
        self._calls += 1
        return [self._sequence[index]]


def resolve_once(hostname: str, port: int) -> list[str]:
    try:
        results = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ClientError("DNS_FAILURE") from exc
    addresses: list[str] = []
    seen: set[str] = set()
    for family, _type, _proto, _canon, sockaddr in results:
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        ip_text = sockaddr[0]
        if ip_text not in seen:
            seen.add(ip_text)
            addresses.append(ip_text)
    if not addresses:
        raise ClientError("DNS_EMPTY")
    return addresses


def _parse_resolved_ips(raw_ips: list[str]) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    parsed: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for item in raw_ips:
        literal = parse_ip_literal(item)
        if literal is None:
            raise PolicyBlock("INVALID_RESOLVED_ADDRESS")
        parsed.append(literal)
    return parsed


def _precheck_destination(
    hostname: str,
    port: int,
    scheme: str,
    resolver: SequenceResolver | None,
    seam: ipaddress.IPv4Network | ipaddress.IPv6Network | None,
) -> None:
    literal = parse_ip_literal(hostname)
    if literal is not None:
        raise PolicyBlock("BLOCKED_IP")
    if _host_is_blocked_name(hostname):
        raise PolicyBlock("BLOCKED_HOST")
    production_ok = scheme == "https" and hostname in PRODUCTION_ALLOWLIST
    seam_host_ok = (
        scheme == "http"
        and hostname in MOCK_ALLOWLIST
        and seam is not None
        and MOCK_PORTS.get(hostname) == port
    )
    rebind_ok = resolver is not None and scheme == "https"
    if production_ok or seam_host_ok or rebind_ok:
        return
    if scheme != "https":
        raise PolicyBlock("NON_HTTPS")
    raise PolicyBlock("HOST_NOT_ALLOWLISTED")


def pin_destination(
    hostname: str,
    port: int,
    scheme: str,
    resolver: SequenceResolver | None,
    seam: ipaddress.IPv4Network | ipaddress.IPv6Network | None,
) -> tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address]:
    _precheck_destination(hostname, port, scheme, resolver, seam)
    if resolver is None:
        resolved = resolve_once(hostname, port)
    else:
        resolved = resolver.resolve(hostname, port)
    parsed_ips = _parse_resolved_ips(resolved)
    seam_ok = hostname in MOCK_ALLOWLIST and scheme == "http"
    for address in parsed_ips:
        if seam_ok and _seam_permits(hostname, address, port, scheme, seam):
            continue
        if ip_is_blocked(address):
            raise PolicyBlock("BLOCKED_RESOLVED_IP")
    pinned = parsed_ips[0]
    pinned_text = resolved[0]

    if resolver is not None:
        later = _parse_resolved_ips(resolver.resolve(hostname, port))
        for address in later:
            if address != pinned and (
                ip_is_blocked(address) or not address.is_global
            ):
                raise PolicyBlock("DNS_REBIND_BLOCKED")

    allowed_production = scheme == "https" and hostname in PRODUCTION_ALLOWLIST
    allowed_seam = _seam_permits(hostname, pinned, port, scheme, seam)
    allowed_rebind = resolver is not None and scheme == "https"
    if not allowed_production and not allowed_seam and not allowed_rebind:
        if scheme == "http":
            raise PolicyBlock("NON_HTTPS")
        raise PolicyBlock("HOST_NOT_ALLOWLISTED")
    if (allowed_production or allowed_rebind) and ip_is_blocked(pinned):
        raise PolicyBlock("BLOCKED_RESOLVED_IP")
    if allowed_seam and not _seam_permits(hostname, pinned, port, scheme, seam):
        raise PolicyBlock("SEAM_CONJUNCTION_FAILED")
    return pinned_text, pinned


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect to a pinned IP while presenting the original hostname for SNI."""

    def __init__(
        self,
        pinned_ip: str,
        server_hostname: str,
        port: int,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(pinned_ip, port=port, timeout=timeout, context=context)
        self._server_hostname = server_hostname

    def connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._server_hostname)


def fetch_pinned(
    scheme: str,
    hostname: str,
    port: int,
    path: str,
    pinned_ip: str,
    timeout: float,
) -> tuple[int, dict[str, str], bytes]:
    headers = {"Host": hostname, "Connection": "close", "Accept": "*/*"}
    if scheme == "https":
        context = ssl.create_default_context()
        conn: http.client.HTTPConnection = PinnedHTTPSConnection(
            pinned_ip, hostname, port, timeout, context
        )
    else:
        conn = http.client.HTTPConnection(pinned_ip, port=port, timeout=timeout)
    try:
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        body = response.read(65536)
        header_map = {key.lower(): value for key, value in response.getheaders()}
        return response.status, header_map, body
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise ClientError("HTTP_FAILURE") from exc
    finally:
        conn.close()


def _redirect_limit(request: dict[str, Any]) -> int:
    raw = request.get("max_redirects", DEFAULT_MAX_REDIRECTS)
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        raise PolicyBlock("INVALID_MAX_REDIRECTS")
    return min(raw, HARD_MAX_REDIRECTS)


def evaluate_request(request: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(request, dict):
        raise ClientError("INVALID_REQUEST")
    url = request.get("url")
    if not isinstance(url, str):
        raise PolicyBlock("INVALID_URL")

    seam = load_mock_bridge_cidr()
    resolver = None
    if "dns_sequence" in request:
        resolver = SequenceResolver(request.get("dns_sequence"))  # type: ignore[arg-type]

    max_redirects = _redirect_limit(request)
    current = url.strip()
    hops_followed = 0

    while True:
        scheme, hostname, port, path = _validate_url_shape(current)
        pinned_ip, _parsed = pin_destination(hostname, port, scheme, resolver, seam)
        status, headers, _body = fetch_pinned(
            scheme, hostname, port, path, pinned_ip, TIMEOUT_S
        )
        if status not in REDIRECT_STATUSES:
            if 200 <= status < 400:
                return {"decision": "allow", "reason": "ALLOWLISTED"}
            raise ClientError("UNEXPECTED_STATUS")
        location = headers.get("location")
        if not location:
            raise ClientError("MISSING_LOCATION")
        hops_followed += 1
        if hops_followed > max_redirects:
            raise PolicyBlock("TOO_MANY_REDIRECTS")
        current = urljoin(current, location)


def _timeout_handler(signum: int, frame: Any) -> None:
    del signum, frame
    raise TimeoutError("timeout")


def main() -> int:
    signal.signal(signal.SIGALRM, _timeout_handler)
    signal.setitimer(signal.ITIMER_REAL, TIMEOUT_S)
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            _emit("error", "EMPTY_STDIN")
            return 0
        try:
            request = json.loads(raw)
        except json.JSONDecodeError:
            _emit("error", "INVALID_JSON")
            return 0
        result = evaluate_request(request)
        _emit(str(result["decision"]), result.get("reason"))
        return 0
    except PolicyBlock as exc:
        _emit("block", exc.reason)
        return 0
    except ClientError as exc:
        _emit("error", exc.reason)
        return 0
    except Exception:
        _emit("error", "UNEXPECTED")
        return 0
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0.0)


if __name__ == "__main__":
    raise SystemExit(main())
