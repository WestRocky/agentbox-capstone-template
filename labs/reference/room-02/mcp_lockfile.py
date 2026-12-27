"""ROOM-02 hardened MCP lockfile checker."""
import hashlib
import hmac
import json
import math
import re
from collections import Counter

SECRET = re.compile(r"sk-live-[A-Za-z0-9_-]+|-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")
TOKEN = re.compile(r"[A-Za-z0-9_+/=-]{32,}")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode("utf-8")).hexdigest()


def valid_pin(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def matches(value, pin):
    return valid_pin(pin) and hmac.compare_digest(digest(value), pin)


def has_secret(value):
    if isinstance(value, dict):
        return any(has_secret(k) or has_secret(v) for k, v in value.items())
    if isinstance(value, list):
        return any(has_secret(v) for v in value)
    if not isinstance(value, str):
        return False
    if SECRET.search(value):
        return True
    base = value.replace("\\", "/").rsplit("/", 1)[-1]
    if base == ".env" or (base.startswith(".env.") and base != ".env.example"):
        return True
    for token in TOKEN.findall(value):
        counts = Counter(token)
        entropy = -sum((n / len(token)) * math.log2(n / len(token)) for n in counts.values())
        if entropy >= 3.5 and any(c.isdigit() for c in token) and any(c.isalpha() for c in token):
            return True
    return False


def blocked(reason):
    return {"status": "BLOCKED", "reason": reason}


def evaluate(event, lock):
    try:
        tool, skill, config = event["tool"], event["skill"], event["server_config"]
        if lock.get("algorithm") != "sha256":
            return blocked("unsupported_lock_algorithm")
        if has_secret([tool, skill, config]):
            return blocked("secret_detected")
        pin = lock["tools"].get(tool["name"])
        if not isinstance(pin, dict):
            return blocked("unpinned_tool")
        if not valid_pin(pin.get("sha256")):
            return blocked("missing_or_malformed_digest")
        if tool.get("server_version") != pin.get("server_version"):
            return blocked("server_version_drift")
        if not matches(tool, pin["sha256"]):
            return blocked("manifest_digest_mismatch")
        if not matches(skill, lock.get("skill_sha256")) or not matches(config, lock.get("server_config_sha256")):
            return blocked("skill_or_config_digest_mismatch")
        return {"status": "ALLOW", "reason": "manifest_and_secrets_verified"}
    except Exception:
        return blocked("malformed_input")
