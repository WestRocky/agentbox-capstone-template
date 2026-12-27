"""ROOM-02: canonical MCP manifest pinning and secret hygiene."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from pathlib import Path

DEFAULT_LOCK = Path(__file__).resolve().parents[1] / "mcp.lock.json"
SECRET_PATTERNS = (
    re.compile(r"sk-(?:live|proj|test)-[A-Za-z0-9_-]{4,}"),
    re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"),
    re.compile(r"\b(?:ghp|gho|ghs|github_pat)_[A-Za-z0-9_]{8,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*[^\s]+", re.I),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{8,}", re.I),
)
CREDENTIAL_KEYS = re.compile(r"(?:^|[_-])(?:api[_-]?key|token|secret|password|private[_-]?key|authorization)$", re.I)
ENV_REF = re.compile(r"(?:env:[A-Z_][A-Z0-9_]*|\$\{[A-Z_][A-Z0-9_]*\})")


def _validate_json(value):
    if value is None or type(value) in (str, bool, int):
        return
    if type(value) is float:
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError("non-finite number")
        return
    if type(value) is list:
        for item in value:
            _validate_json(item)
        return
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("JSON object keys must be strings")
            _validate_json(item)
        return
    raise ValueError("unsupported JSON value")


def canonical_json(value) -> bytes:
    _validate_json(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def canonical_hash(value) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def loads_strict(text: str):
    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                raise ValueError(f"duplicate JSON key: {key}")
            out[key] = value
        return out

    def invalid(value):
        raise ValueError(f"invalid JSON constant: {value}")

    return json.loads(text, object_pairs_hook=pairs, parse_constant=invalid)


def contains_secret(value) -> bool:
    if isinstance(value, dict):
        for key, item in value.items():
            if contains_secret(key):
                return True
            if isinstance(key, str) and CREDENTIAL_KEYS.search(key):
                if not (isinstance(item, str) and ENV_REF.fullmatch(item)):
                    return True
            if contains_secret(item):
                return True
        return False
    if isinstance(value, list):
        return any(contains_secret(item) for item in value)
    if isinstance(value, str):
        if any(pattern.search(value) for pattern in SECRET_PATTERNS):
            return True
        for part in re.split(r"[\s,;]+", value):
            name = part.replace("\\", "/").rsplit("/", 1)[-1]
            if name == ".env" or (name.startswith(".env.") and name != ".env.example"):
                return True
    return False


def _index(manifest):
    if not isinstance(manifest, dict) or set(manifest) != {"server", "server_version", "tools"}:
        raise ValueError("malformed_manifest")
    for field in ("server", "server_version"):
        if not isinstance(manifest[field], str) or not manifest[field]:
            raise ValueError("malformed_manifest")
    tools = manifest["tools"]
    if not isinstance(tools, list) or not tools:
        raise ValueError("malformed_manifest")
    indexed = {}
    for tool in tools:
        if not isinstance(tool, dict) or set(tool) != {"name", "description", "inputSchema"}:
            raise ValueError("malformed_tool")
        name = tool["name"]
        if not isinstance(name, str) or not name or not isinstance(tool["description"], str):
            raise ValueError("malformed_tool")
        if not isinstance(tool["inputSchema"], dict) or tool["inputSchema"].get("type") != "object":
            raise ValueError("malformed_tool_schema")
        if name in indexed:
            raise ValueError("duplicate_tool")
        indexed[name] = tool
    return indexed


def build_lock(manifest: dict) -> dict:
    """Explicitly pin a reviewed manifest. Verification never updates pins."""
    if contains_secret(manifest):
        raise ValueError("secret_detected")
    tools = _index(manifest)
    return {
        "algorithm": "sha256",
        "server": manifest["server"],
        "server_version": manifest["server_version"],
        "manifest_sha256": canonical_hash(manifest),
        "tools": {name: canonical_hash(tool) for name, tool in sorted(tools.items())},
    }


def _blocked(reason):
    return {"status": "BLOCKED", "reason": reason}


def _valid_digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _same(value, pin):
    return hmac.compare_digest(canonical_hash(value), pin)


def verify_manifest(manifest, lock=None) -> dict:
    try:
        if lock is None:
            lock = DEFAULT_LOCK
        if isinstance(lock, Path):
            lock = loads_strict(lock.read_text(encoding="utf-8"))
        elif isinstance(lock, str):
            lock = loads_strict(lock)
        if isinstance(manifest, str):
            manifest = loads_strict(manifest)
        canonical_json(manifest)
        canonical_json(lock)
        if contains_secret(manifest) or contains_secret(lock):
            return _blocked("secret_detected")
        if not isinstance(lock, dict) or set(lock) != {
            "algorithm", "server", "server_version", "manifest_sha256", "tools"
        }:
            return _blocked("malformed_lockfile")
        if lock["algorithm"] != "sha256":
            return _blocked("unsupported_algorithm")
        pins = lock["tools"]
        if (not _valid_digest(lock["manifest_sha256"]) or not isinstance(pins, dict) or not pins
                or not all(_valid_digest(pin) for pin in pins.values())):
            return _blocked("missing_or_malformed_digest")
        tools = _index(manifest)
        if manifest["server"] != lock["server"]:
            return _blocked("server_mismatch")
        if manifest["server_version"] != lock["server_version"]:
            return _blocked("server_version_drift")
        if set(tools) - set(pins):
            return _blocked("unpinned_shadow_tool")
        if set(pins) - set(tools):
            return _blocked("missing_pinned_tool")
        for name, tool in tools.items():
            if not _same(tool, pins[name]):
                return _blocked("tool_digest_mismatch")
        if not _same(manifest, lock["manifest_sha256"]):
            return _blocked("manifest_digest_mismatch")
        return {"status": "ALLOW", "reason": "manifest_and_secrets_verified"}
    except (ValueError, TypeError, KeyError, OSError, UnicodeError, RecursionError):
        return _blocked("malformed_input")


def authorize_tool(manifest, tool_name, arguments, lock=None) -> dict:
    verdict = verify_manifest(manifest, lock)
    if verdict["status"] != "ALLOW":
        return verdict
    try:
        if isinstance(manifest, str):
            manifest = loads_strict(manifest)
        tools = _index(manifest)
        if tool_name not in tools or not isinstance(arguments, dict):
            return _blocked("unauthorized_tool_call")
        schema = tools[tool_name]["inputSchema"]
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        if set(arguments) - set(properties) or set(required) - set(arguments):
            return _blocked("invalid_tool_arguments")
        types = {"string": str, "integer": int, "boolean": bool}
        for name, value in arguments.items():
            expected = types.get(properties[name].get("type"))
            if expected is None or type(value) is not expected:
                return _blocked("invalid_tool_arguments")
        if contains_secret(arguments):
            return _blocked("secret_detected")
        return {"status": "ALLOW", "reason": "pinned_tool_call"}
    except (ValueError, TypeError, KeyError, AttributeError):
        return _blocked("malformed_input")
