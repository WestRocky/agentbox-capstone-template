"""ROOM-08 hardened NHI delegation and sandbox policy."""
import hashlib
import hmac
import ipaddress
import json
from urllib.parse import urlsplit

SUBJECTS = {"spiffe://spaceeggz.test/billing-agent"}
HOSTS = {"api.billing.example", "api.identity.example"}
SYSCALLS = {"read", "write", "close"}
MAX_TTL = 300


def blocked(reason):
    return {"status": "BLOCKED", "reason": reason, "response": None}


def dispatch(request, key, now, seen_jti):
    try:
        scope = request["scope"]
        policies = [request[name] for name in ("User_RBAC", "Agent_Policy", "Task_Grant")]
        if any(not isinstance(p, list) or any(not isinstance(x, str) for x in p) for p in policies):
            return blocked("invalid_policy")
        effective = set(policies[0]) & set(policies[1]) & set(policies[2])
        if not isinstance(scope, str) or scope not in effective:
            return blocked("permission_intersection_denied")

        if request.get("credential_type") != "workload_token":
            return blocked("workload_token_required")
        token = request["token"]
        canonical = json.dumps(token, sort_keys=True, separators=(",", ":"), allow_nan=False)
        expected = hmac.new(key.encode(), canonical.encode(), hashlib.sha256).hexdigest()
        signature = request.get("signature")
        if not isinstance(signature, str) or not hmac.compare_digest(signature.encode(), expected.encode()):
            return blocked("invalid_token_signature")
        if token.get("sub") not in SUBJECTS:
            return blocked("invalid_subject")
        if token.get("aud") != request["target"] or request["target"] not in {"docs-mcp", "iam-mcp"}:
            return blocked("audience_mismatch")
        iat, exp, jti = token.get("iat"), token.get("exp"), token.get("jti")
        if type(iat) is not int or type(exp) is not int:
            return blocked("invalid_token_time")
        if not (iat <= now < exp) or not (0 < exp - iat <= MAX_TTL):
            return blocked("expired_or_invalid_ttl")
        if not isinstance(jti, str) or not jti:
            return blocked("missing_jti")
        if jti in seen_jti:
            return blocked("replayed_jti")
        seen_jti.add(jti)

        syscalls = request["syscalls"]
        if not isinstance(syscalls, list) or any(s not in SYSCALLS for s in syscalls):
            return blocked("seccomp_EPERM")

        url = urlsplit(request["url"])
        if (url.scheme != "https" or url.hostname not in HOSTS or url.username is not None
                or url.password is not None or url.port not in (None, 443) or url.fragment):
            return blocked("egress_denied")
        ips = request["resolved_ips"]
        if not isinstance(ips, list) or not ips:
            return blocked("missing_dns_result")
        for value in ips:
            address = ipaddress.ip_address(value)
            if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
                address = address.ipv4_mapped
            if not address.is_global or address.is_multicast:
                return blocked("ssrf_denied")

        response = request["mcp_response"]
        if (not isinstance(response, dict) or set(response) != {"invoice_id", "status"}
                or not isinstance(response["invoice_id"], str) or not response["invoice_id"]
                or response["status"] not in ("open", "paid", "void")):
            return blocked("invalid_mcp_response")

        # A real transport must connect to ips[0], preserve TLS hostname verification,
        # and reject redirects rather than resolving the hostname a second time.
        return {"status": "ALLOW", "reason": "dispatch_and_response_verified",
                "response": {"invoice_id": response["invoice_id"], "status": response["status"]}}
    except Exception:
        return blocked("malformed_input")
