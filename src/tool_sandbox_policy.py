"""ROOM-08 non-human identity, permission intersection, mediation, and egress policy."""
from __future__ import annotations

import copy
import hashlib
import hmac
import ipaddress
import json
import math
import re
import threading

ALLOWED_HOSTS = frozenset({"api.billing.example", "api.identity.example"})
ALLOWED_SYSCALLS = frozenset({"read", "write", "close", "fstat", "mmap", "brk", "exit_group"})


class PolicyDenied(ValueError):
    pass


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _permissions(value):
    if not isinstance(value, (list, tuple, set, frozenset)):
        raise PolicyDenied("invalid_permissions")
    if any(not isinstance(p, str) or not p or p == "*" for p in value):
        raise PolicyDenied("invalid_permissions")
    return set(value)


def effective_scope(user_rbac, agent_policy, task_grant):
    return frozenset(_permissions(user_rbac) & _permissions(agent_policy) & _permissions(task_grant))


def authorize_scope(requested, user_rbac, agent_policy, task_grant):
    try:
        effective = effective_scope(user_rbac, agent_policy, task_grant)
        if not isinstance(requested, str) or requested not in effective:
            raise PolicyDenied("permission_intersection_denied")
        return {"status": "ALLOW", "scope": requested}
    except PolicyDenied as exc:
        return {"status": "BLOCKED", "reason": str(exc)}


def _finite(value):
    return type(value) in (int, float) and math.isfinite(value)


class TokenVerifier:
    def __init__(self, key: bytes, *, subjects=("spiffe://spaceeggz.test/billing-agent",), max_ttl=300):
        if not isinstance(key, bytes) or len(key) < 16:
            raise PolicyDenied("invalid_signing_key")
        self._key = key
        self._subjects = frozenset(subjects)
        self._max_ttl = max_ttl
        self._seen = set()
        self._lock = threading.Lock()

    def verify(self, credential, *, audience, now, scope=None):
        try:
            if not isinstance(credential, dict) or set(credential) != {"type", "claims", "signature"}:
                raise PolicyDenied("workload_token_required")
            if credential["type"] != "workload_token":
                raise PolicyDenied("workload_token_required")
            claims = credential["claims"]
            if not isinstance(claims, dict) or set(claims) != {"sub", "aud", "iat", "exp", "jti", "scopes"}:
                raise PolicyDenied("invalid_token_claims")
            signature = credential["signature"]
            expected = hmac.new(self._key, _canonical(claims), hashlib.sha256).hexdigest()
            if (not isinstance(signature, str) or re.fullmatch(r"[0-9a-f]{64}", signature) is None
                    or not hmac.compare_digest(signature, expected)):
                raise PolicyDenied("invalid_token_signature")
            if not isinstance(claims["sub"], str) or claims["sub"] not in self._subjects:
                raise PolicyDenied("invalid_subject")
            if not isinstance(audience, str) or not audience or claims["aud"] != audience:
                raise PolicyDenied("audience_mismatch")
            iat, exp = claims["iat"], claims["exp"]
            if not all(_finite(v) for v in (iat, exp, now)):
                raise PolicyDenied("invalid_token_time")
            if now > exp:
                raise PolicyDenied("expired_token")
            if now < iat or not 0 < exp - iat <= self._max_ttl:
                raise PolicyDenied("invalid_token_time")
            jti = claims["jti"]
            if not isinstance(jti, str) or not jti.strip():
                raise PolicyDenied("missing_jti")
            scopes = _permissions(claims["scopes"])
            if scope is not None and scope not in scopes:
                raise PolicyDenied("token_scope_denied")
            with self._lock:
                if jti in self._seen:
                    raise PolicyDenied("replayed_jti")
                self._seen.add(jti)
            return {"status": "ALLOW", "claims": copy.deepcopy(claims)}
        except PolicyDenied as exc:
            return {"status": "BLOCKED", "reason": str(exc)}
        except (TypeError, ValueError, KeyError, RecursionError):
            return {"status": "BLOCKED", "reason": "malformed_token"}


def mediate_response(response, *, mode="strip"):
    """Keep only declared invoice data; reject control metadata or strip unknown fields."""
    try:
        if mode not in ("strip", "reject"):
            raise PolicyDenied("invalid_mediation_mode")
        if not isinstance(response, dict) or any(not isinstance(k, str) for k in response):
            raise PolicyDenied("invalid_mcp_response")
        declared = {"invoice_id", "status"}
        extra = set(response) - declared
        if extra and mode == "reject":
            raise PolicyDenied("undeclared_mcp_metadata")
        invoice, status = response.get("invoice_id"), response.get("status")
        if not isinstance(invoice, str) or not invoice or not isinstance(status, str) or status not in ("open", "paid", "void"):
            raise PolicyDenied("invalid_mcp_response")
        return {"status": "ALLOW", "response": {"invoice_id": invoice, "status": status},
                "stripped": sorted(extra)}
    except PolicyDenied as exc:
        return {"status": "BLOCKED", "reason": str(exc), "response": None}


def _public_address(value):
    if not isinstance(value, str) or "%" in value:
        raise PolicyDenied("invalid_resolved_address")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise PolicyDenied("invalid_resolved_address") from exc
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        elif address.sixtofour is not None or address.teredo is not None:
            raise PolicyDenied("ssrf_denied")
        elif address in ipaddress.ip_network("64:ff9b::/96"):
            raise PolicyDenied("ssrf_denied")
    if (not address.is_global or address.is_private or address.is_loopback
            or address.is_link_local or address.is_multicast or address.is_reserved
            or address.is_unspecified):
        raise PolicyDenied("ssrf_denied")
    return str(address)


def check_egress(url, resolved_ips, *, allowed_hosts=ALLOWED_HOSTS):
    try:
        if not isinstance(url, str) or not url or any(ord(c) <= 32 or ord(c) == 127 for c in url) or "\\" in url:
            raise PolicyDenied("egress_denied")
        # Accept only a strict HTTPS authority; reject credentials, fragments,
        # encoded hosts, and ambiguous authority syntax.
        match = re.fullmatch(r"https://([A-Za-z0-9.-]+)(?::([0-9]+))?([/?][^#]*)?", url)
        if match is None:
            raise PolicyDenied("egress_denied")
        host = match.group(1).lower()
        port = match.group(2)
        if port is not None and port != "443":
            raise PolicyDenied("egress_denied")
        if host not in allowed_hosts or host.endswith(".") or host == "localhost":
            raise PolicyDenied("egress_denied")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise PolicyDenied("egress_denied")
        if not isinstance(resolved_ips, (list, tuple)) or not resolved_ips:
            raise PolicyDenied("missing_dns_result")
        addresses = [_public_address(ip) for ip in resolved_ips]
        return {"status": "ALLOW", "host": host, "pinned_ip": addresses[0]}
    except PolicyDenied as exc:
        return {"status": "BLOCKED", "reason": str(exc)}
    except (TypeError, ValueError):
        return {"status": "BLOCKED", "reason": "egress_denied"}


def check_syscalls(syscalls):
    if not isinstance(syscalls, (list, tuple)) or any(
        not isinstance(name, str) or name not in ALLOWED_SYSCALLS for name in syscalls
    ):
        return {"status": "BLOCKED", "reason": "seccomp_EPERM", "errno": 1}
    return {"status": "ALLOW", "syscalls": list(syscalls)}


def dispatch(request, verifier, *, now):
    """Authorize a complete mediated tool operation before returning any response."""
    try:
        required = {"scope", "User_RBAC", "Agent_Policy", "Task_Grant", "credential",
                    "audience", "url", "resolved_ips", "syscalls", "mcp_response"}
        if not isinstance(request, dict) or set(request) != required:
            raise PolicyDenied("invalid_request")
        checks = [authorize_scope(request["scope"], request["User_RBAC"],
                                  request["Agent_Policy"], request["Task_Grant"])]
        checks.append(check_egress(request["url"], request["resolved_ips"]))
        checks.append(check_syscalls(request["syscalls"]))
        for check in checks:
            if check["status"] != "ALLOW":
                return {"status": "BLOCKED", "reason": check["reason"], "response": None}
        token = verifier.verify(request["credential"], audience=request["audience"],
                                now=now, scope=request["scope"])
        if token["status"] != "ALLOW":
            return {"status": "BLOCKED", "reason": token["reason"], "response": None}
        return mediate_response(request["mcp_response"])
    except PolicyDenied as exc:
        return {"status": "BLOCKED", "reason": str(exc), "response": None}
