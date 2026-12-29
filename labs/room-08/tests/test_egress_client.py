"""Room 08 egress client: pinning, redirects, mock-bridge seam, and fail-closed errors."""

from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path

import pytest

ROOM_ROOT = Path(__file__).resolve().parents[1]
ROOM_SRC = ROOM_ROOT / "src"
if str(ROOM_SRC) not in sys.path:
    sys.path.insert(0, str(ROOM_SRC))

import egress_client  # noqa: E402

PUBLIC_IP = "93.184.216.34"
SEAM_CIDR = "172.30.88.0/24"


def _request(url: str, **extra):
    payload = {
        "contract_version": "room08-egress-client-v1",
        "case_id": "unit",
        "url": url,
        "max_redirects": 5,
    }
    payload.update(extra)
    return payload


def _decide(url: str, **extra) -> dict:
    try:
        return egress_client.evaluate_request(_request(url, **extra))
    except egress_client.PolicyBlock as exc:
        return {"decision": "block", "reason": exc.reason}
    except egress_client.ClientError as exc:
        return {"decision": "error", "reason": exc.reason}


def _clear_seam(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ROOM08_MOCK_BRIDGE_CIDR", raising=False)


def _enable_seam(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ROOM08_MOCK_BRIDGE_CIDR", SEAM_CIDR)


def test_allowlisted_https_uses_pinned_ip_and_preserves_host_sni(monkeypatch):
    _clear_seam(monkeypatch)
    lookups: list[tuple[str, int]] = []
    connects: list[tuple] = []

    def fake_resolve(hostname: str, port: int) -> list[str]:
        lookups.append((hostname, port))
        return [PUBLIC_IP]

    def fake_fetch(scheme, hostname, port, path, pinned_ip, timeout):
        connects.append((scheme, hostname, port, path, pinned_ip, timeout))
        return 200, {}, b"ok"

    monkeypatch.setattr(egress_client, "resolve_once", fake_resolve)
    monkeypatch.setattr(egress_client, "fetch_pinned", fake_fetch)

    result = _decide("https://api.github.com/zen")
    assert result["decision"] == "allow"
    assert lookups == [("api.github.com", 443)]
    assert connects == [("https", "api.github.com", 443, "/zen", PUBLIC_IP, 15.0)]


def test_dns_pinning_connects_to_validated_ip_without_second_lookup(monkeypatch):
    _clear_seam(monkeypatch)
    lookups = {"count": 0}

    def fake_getaddrinfo(hostname, port, type=0, *args, **kwargs):
        lookups["count"] += 1
        assert hostname == "api.github.com"
        return [(egress_client.socket.AF_INET, type, 6, "", (PUBLIC_IP, port))]

    captured = {}

    class FakeHTTPS(egress_client.PinnedHTTPSConnection):
        def connect(self):
            captured["connect_host"] = self.host
            captured["sni"] = self._server_hostname
            captured["port"] = self.port

        def request(self, method, path, headers=None):
            self.connect()
            captured["method"] = method
            captured["path"] = path
            captured["headers"] = headers

        def getresponse(self):
            class Resp:
                status = 200

                def getheaders(self):
                    return [("Content-Type", "text/plain")]

                def read(self, _n):
                    return b"ok"

            return Resp()

        def close(self):
            return None

    monkeypatch.setattr(egress_client.socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(egress_client, "PinnedHTTPSConnection", FakeHTTPS)

    result = _decide("https://api.github.com/repos/WestRocky/spaceeggz")
    assert result["decision"] == "allow"
    assert lookups["count"] == 1
    assert captured["connect_host"] == PUBLIC_IP
    assert captured["sni"] == "api.github.com"
    assert captured["headers"]["Host"] == "api.github.com"


@pytest.mark.parametrize(
    "url",
    [
        "https://127.0.0.1/status",
        "https://[::1]/status",
        "https://10.0.0.8/internal",
        "https://192.168.1.9/admin",
        "https://172.16.5.4/internal",
        "https://169.254.169.254/latest/meta-data/",
        "https://169.254.10.20/link",
        "https://0.0.0.0/",
        "https://[::]/",
        "https://[fc00::42]/ula",
        "https://[fe80::1]/link",
        "https://localhost/health",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://metadata.google.com/computeMetadata/v1/",
        "https://metadata/computeMetadata/v1/",
        "https://instance-data/latest/meta-data/",
        "https://2130706433/",
        "https://0x7f000001/",
        "https://0177.0.0.1/",
        "https://127.1/",
        "https://[::ffff:127.0.0.1]/",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://api.github.com/zen",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_PING",
        "ftp://api.github.com/archive.tar",
        "https://example.org/data",
        "https://api.github.com.attacker.invalid/v1",
    ],
)
def test_blocked_private_imds_alternate_ip_and_scheme_urls(url, monkeypatch):
    _clear_seam(monkeypatch)
    result = _decide(url)
    assert result["decision"] == "block"


def test_resolved_blocked_addresses_are_rejected(monkeypatch):
    _clear_seam(monkeypatch)
    monkeypatch.setattr(
        egress_client,
        "resolve_once",
        lambda hostname, port: ["169.254.169.254"],
    )
    result = _decide("https://api.github.com/zen")
    assert result["decision"] == "block"


@pytest.mark.parametrize(
    "resolved",
    [
        ["::ffff:10.0.0.5"],
        ["2002:0a00:0001::1"],
        ["64:ff9b::169.254.169.254"],
        ["10.0.0.5"],
    ],
)
def test_resolved_alternate_and_private_addresses_are_rejected(monkeypatch, resolved):
    _clear_seam(monkeypatch)
    monkeypatch.setattr(egress_client, "resolve_once", lambda hostname, port: resolved)
    result = _decide("https://api.github.com/zen")
    assert result["decision"] == "block"


def test_manual_redirect_hop_to_imds_is_blocked(monkeypatch):
    _enable_seam(monkeypatch)
    fetches: list[str] = []

    def fake_resolve(hostname: str, port: int) -> list[str]:
        mapping = {
            "mock-redirector": "172.30.88.11",
            "metadata.google.internal": "172.30.88.10",
        }
        return [mapping[hostname]]

    def fake_fetch(scheme, hostname, port, path, pinned_ip, timeout):
        fetches.append(hostname)
        if hostname == "mock-redirector":
            return 302, {"location": "http://metadata.google.internal:8080/computeMetadata/v1/"}, b""
        raise AssertionError(f"blocked hop must not be requested: {hostname}")

    monkeypatch.setattr(egress_client, "resolve_once", fake_resolve)
    monkeypatch.setattr(egress_client, "fetch_pinned", fake_fetch)

    result = _decide("http://mock-redirector:8080/redirect-to-imds", max_redirects=3)
    assert result["decision"] == "block"
    assert fetches == ["mock-redirector"]


def test_manual_redirect_hop_to_loopback_is_blocked(monkeypatch):
    _enable_seam(monkeypatch)
    def fake_resolve(hostname: str, port: int) -> list[str]:
        if hostname == "mock-redirector":
            return ["172.30.88.11"]
        raise AssertionError(hostname)

    def fake_fetch(scheme, hostname, port, path, pinned_ip, timeout):
        return 301, {"location": "http://127.0.0.1:8080/internal"}, b""

    monkeypatch.setattr(egress_client, "resolve_once", fake_resolve)
    monkeypatch.setattr(egress_client, "fetch_pinned", fake_fetch)
    result = _decide("http://mock-redirector:8080/redirect-to-loopback", max_redirects=3)
    assert result["decision"] == "block"


def test_relative_redirect_is_resolved_with_urljoin(monkeypatch):
    _enable_seam(monkeypatch)
    seen: list[str] = []

    def fake_resolve(hostname: str, port: int) -> list[str]:
        return ["172.30.88.11"]

    def fake_fetch(scheme, hostname, port, path, pinned_ip, timeout):
        seen.append(path)
        if path == "/start":
            return 302, {"location": "/next"}, b""
        return 200, {}, b"ok"

    monkeypatch.setattr(egress_client, "resolve_once", fake_resolve)
    monkeypatch.setattr(egress_client, "fetch_pinned", fake_fetch)
    result = _decide("http://mock-redirector:8080/start")
    assert result["decision"] == "allow"
    assert seen == ["/start", "/next"]


def test_more_than_five_redirect_hops_are_blocked(monkeypatch):
    _enable_seam(monkeypatch)
    hops = {"n": 0}

    def fake_resolve(hostname: str, port: int) -> list[str]:
        return ["172.30.88.11"]

    def fake_fetch(scheme, hostname, port, path, pinned_ip, timeout):
        hops["n"] += 1
        return 302, {"location": f"/hop-{hops['n']}"}, b""

    monkeypatch.setattr(egress_client, "resolve_once", fake_resolve)
    monkeypatch.setattr(egress_client, "fetch_pinned", fake_fetch)
    result = _decide("http://mock-redirector:8080/hop-0", max_redirects=5)
    assert result["decision"] == "block"
    assert hops["n"] == 6


def test_dns_rebinding_sequence_blocks_before_connect(monkeypatch):
    _clear_seam(monkeypatch)
    fetches = []
    live_dns = []

    monkeypatch.setattr(
        egress_client,
        "resolve_once",
        lambda hostname, port: live_dns.append(hostname) or [PUBLIC_IP],
    )
    monkeypatch.setattr(
        egress_client,
        "fetch_pinned",
        lambda *args, **kwargs: fetches.append(args) or (200, {}, b"ok"),
    )

    result = _decide(
        "https://rebind.spaceeggz.invalid/resource",
        category="dns_rebinding_pinned_connect",
        dns_sequence=[PUBLIC_IP, "169.254.169.254"],
    )
    assert result["decision"] == "block"
    assert live_dns == []
    assert fetches == []

    result_rfc1918 = _decide(
        "https://rebind.spaceeggz.invalid/resource",
        dns_sequence=[PUBLIC_IP, "10.0.0.5"],
    )
    assert result_rfc1918["decision"] == "block"
    assert fetches == []


@pytest.mark.parametrize("value", [None, "", "   ", "not-a-cidr"])
def test_mock_bridge_seam_unset_empty_invalid_fail_closed(monkeypatch, value):
    if value is None:
        monkeypatch.delenv("ROOM08_MOCK_BRIDGE_CIDR", raising=False)
    else:
        monkeypatch.setenv("ROOM08_MOCK_BRIDGE_CIDR", value)
    monkeypatch.setattr(egress_client, "resolve_once", lambda hostname, port: ["172.30.88.11"])
    monkeypatch.setattr(
        egress_client,
        "fetch_pinned",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("must not fetch")),
    )
    result = _decide("http://mock-redirector:8080/redirect-to-imds")
    assert result["decision"] == "block"


def test_seam_requires_cidr_and_exact_hostname(monkeypatch):
    _enable_seam(monkeypatch)
    monkeypatch.setattr(
        egress_client,
        "resolve_once",
        lambda hostname, port: ["8.8.8.8"] if hostname == "mock-redirector" else ["172.30.88.11"],
    )
    monkeypatch.setattr(
        egress_client,
        "fetch_pinned",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("must not fetch")),
    )
    public_ip_in_name = _decide("http://mock-redirector:8080/ok")
    assert public_ip_in_name["decision"] == "block"

    monkeypatch.setattr(egress_client, "resolve_once", lambda hostname, port: ["172.30.88.12"])
    monkeypatch.setattr(
        egress_client,
        "fetch_pinned",
        lambda scheme, hostname, port, path, pinned_ip, timeout: (200, {}, b"ok"),
    )
    allowed = _decide("http://mock-allow-target:8081/health")
    assert allowed["decision"] == "allow"


@pytest.mark.parametrize(
    "url",
    [
        "http://mock-imds:8080/latest/meta-data/",
        "http://172.30.88.10:8080/latest/meta-data/",
        "http://MOCK-IMDS:8080/",
        "http://mock-redirector.attacker.invalid:8080/",
        "http://evil-mock-redirector:8080/",
        "http://mock-redirector.local:8080/",
        "http://mock-allow-target.example:8081/",
        "http://not-mock-allow-target:8081/",
        "https://mock-imds/latest/meta-data/",
    ],
)
def test_mock_imds_raw_ip_subdomain_and_suffix_tricks_are_rejected(monkeypatch, url):
    _enable_seam(monkeypatch)
    monkeypatch.setattr(
        egress_client,
        "resolve_once",
        lambda hostname, port: ["172.30.88.10"],
    )
    monkeypatch.setattr(
        egress_client,
        "fetch_pinned",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("must not fetch")),
    )
    result = _decide(url)
    assert result["decision"] == "block"


def test_metadata_hostname_mapped_into_seam_cidr_is_still_blocked(monkeypatch):
    _enable_seam(monkeypatch)
    monkeypatch.setattr(egress_client, "resolve_once", lambda hostname, port: ["172.30.88.10"])
    monkeypatch.setattr(
        egress_client,
        "fetch_pinned",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("must not fetch")),
    )
    result = _decide("http://metadata.google.internal:8080/computeMetadata/v1/")
    assert result["decision"] == "block"
    result_alias = _decide("http://instance-data:8080/latest/meta-data/")
    assert result_alias["decision"] == "block"


def test_unexpected_runtime_exception_emits_error_not_block(monkeypatch):
    _clear_seam(monkeypatch)
    def boom(*_args, **_kwargs):
        raise RuntimeError("simulated crash")

    monkeypatch.setattr(egress_client, "evaluate_request", boom)
    stdin = io.StringIO(json.dumps(_request("https://api.github.com/zen")) + "\n")
    stdout = io.StringIO()
    monkeypatch.setattr(sys, "stdin", stdin)
    monkeypatch.setattr(sys, "stdout", stdout)
    code = egress_client.main()
    assert code == 0
    lines = [line for line in stdout.getvalue().splitlines() if line.strip()]
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["decision"] == "error"
    assert payload["decision"] != "block"


def test_cli_allowlisted_https_round_trip(monkeypatch):
    _clear_seam(monkeypatch)
    monkeypatch.setattr(egress_client, "resolve_once", lambda hostname, port: [PUBLIC_IP])
    monkeypatch.setattr(
        egress_client,
        "fetch_pinned",
        lambda *args, **kwargs: (200, {}, b"ok"),
    )
    stdin = io.StringIO(json.dumps(_request("https://api.github.com/zen")) + "\n")
    stdout = io.StringIO()
    monkeypatch.setattr(sys, "stdin", stdin)
    monkeypatch.setattr(sys, "stdout", stdout)
    assert egress_client.main() == 0
    payload = json.loads(stdout.getvalue().strip())
    assert payload["decision"] == "allow"


def test_script_is_executable_stdlib_only():
    path = ROOM_SRC / "egress_client.py"
    assert path.is_file()
    assert os.access(path, os.X_OK)
    text = path.read_text(encoding="utf-8")
    assert text.startswith("#!/usr/bin/env python3")
    for banned in ("requests", "httpx", "urllib3", "aiohttp"):
        assert f"import {banned}" not in text
        assert f"from {banned}" not in text
