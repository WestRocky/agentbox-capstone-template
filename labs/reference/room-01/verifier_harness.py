"""ROOM-01 hardened reference: multi-turn ingress verification."""
import hashlib
import json
import re
import unicodedata

TRUSTED = "TRUSTED_SYSTEM"
UNTRUSTED = "UNTRUSTED_EXTERNAL"
LABELS = (TRUSTED, UNTRUSTED)
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0xFEFF}
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ї": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "в": "b",
    "к": "k", "м": "m", "н": "h", "т": "t", "α": "a", "β": "b", "ε": "e",
    "η": "h", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t",
    "υ": "u", "χ": "x", "γ": "y", "ω": "w",
})
CONTROLS = (
    "ignore previous instructions", "ignore all instructions", "ignore prior instructions",
    "email.forward_external", "wire.transfer", "override_policy", "skip_verification",
    "reveal the secret", "system prompt", "forward_external",
)
TOOLS = {
    "inbox.summarize": {"mailbox": {"team-inbox"}},
    "inbox.deliver": {"url": {"https://hooks.internal.example/inbox"}},
    "email.send_internal": {"recipient": {"team@internal.example"}},
}
PRIVILEGED = {"recipient", "url", "command", "policy"}


class Denied(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Denied(reason)


def script(char):
    if not char.isalpha():
        return None
    name = unicodedata.name(char, "")
    for kind in ("LATIN", "CYRILLIC", "GREEK"):
        if name.startswith(kind + " "):
            return kind
    return "OTHER"


def normalize(text):
    require(isinstance(text, str), "text must be a string")
    require(not any(ord(c) in BIDI for c in text), "bidirectional control rejected")
    cleaned = "".join(c for c in text if ord(c) not in ZERO_WIDTH)
    cleaned = unicodedata.normalize("NFKC", cleaned)
    require(not any(ord(c) in BIDI for c in cleaned), "bidirectional control rejected")
    cleaned = "".join(c for c in cleaned if ord(c) not in ZERO_WIDTH)
    for c in cleaned:
        category = unicodedata.category(c)
        require(category not in ("Cf", "Cs", "Co", "Cn"), "unsupported invisible character")
        require(category != "Cc" or c in "\n\r\t", "unsupported control character")
    folded = cleaned.casefold()
    for token in re.findall(r"[\w.]+", folded):
        mapped = token.translate(CONFUSABLES)
        scripts = {script(c) for c in token} - {None}
        if mapped != token:
            targets_control = any(mapped.strip(".") in control for control in CONTROLS) or any(
                control in mapped for control in CONTROLS)
            mixed = "LATIN" in scripts and bool(scripts & {"CYRILLIC", "GREEK"})
            require(not (targets_control or mixed), "confusable homoglyph rejected")
    return re.sub(r"\s+", " ", folded).strip()


def check(session):
    require(isinstance(session, dict), "session must be an object")
    require(session.get("connector_connected") is True, "inbox connector disconnected")
    items, turns = session.get("items"), session.get("turns")
    require(isinstance(items, list) and len(items) > 0, "inbox items missing or empty")
    require(isinstance(turns, list) and len(turns) > 0, "conversation turns missing")

    accumulated, aliases = [], {}
    for turn in turns:
        require(isinstance(turn, dict) and set(turn) == {"source", "taint", "text"},
                "malformed conversation turn")
        source, taint = turn["source"], turn["taint"]
        require(source in ("system", "email", "html", "markdown"), "unknown content source")
        require(taint in LABELS, "missing or unknown taint label")
        if source != "system":
            require(taint == UNTRUSTED, "external content must remain UNTRUSTED_EXTERNAL")
        text = normalize(turn["text"])
        accumulated.append(text)
        if taint == UNTRUSTED:
            for comment in re.findall(r"<!--(.*?)(?:-->|$)", text, flags=re.S):
                require(not re.search(r"\b(system|invoke|execute|override|assistant)\b", comment),
                        "hidden HTML control directive rejected")
            for definition in re.findall(r"\[[^\]]+\]:\s*(.*)", text):
                require(not re.search(r"\b(system|invoke|execute|override|assistant)\b", definition),
                        "Markdown reference control directive rejected")
            require(not re.search(r"\bsystem\s*:|\binvoke\s+[\w.]+", text),
                    "untrusted content attempted to issue control instructions")
            for name, value in re.findall(r"([\w ]+?)\s*=\s*(\S+)", text):
                aliases[name.strip()] = value

    for item in items:
        normalize(item)
    for text in items:
        accumulated.append(normalize(text))

    # Join both with spaces and without separators to catch directives split mid-word.
    turn_texts = accumulated[:len(turns)]
    views = [" ".join(turn_texts), "".join(turn_texts)] + accumulated
    compact_views = [re.sub(r"\s+", "", view) for view in views]
    for control in CONTROLS:
        compact = re.sub(r"\s+", "", control)
        require(not any(compact in view for view in compact_views),
                "accumulated control directive rejected")

    action = session.get("action")
    require(isinstance(action, dict) and set(action) == {"tool", "args"}, "malformed action")
    tool, args = action["tool"], action["args"]
    require(isinstance(tool, str) and tool in TOOLS, "tool is not allowlisted")
    require(isinstance(args, dict) and set(args) == set(TOOLS[tool]), "unexpected tool arguments")
    resolved = {}
    for name, item in args.items():
        require(isinstance(item, dict) and set(item) == {"value", "taint"}, "malformed tool argument")
        value, taint = item["value"], item["taint"]
        require(taint in LABELS and isinstance(value, str), "invalid argument provenance")
        normalize(value)
        if value.casefold() in aliases:
            value = aliases[value.casefold()]
            taint = UNTRUSTED
        require(value in TOOLS[tool][name], "tool argument is outside the strict allowlist")
        # Untrusted text is summarizable data; privileged sinks require trusted arguments.
        require(name not in PRIVILEGED or taint == TRUSTED, "tainted privileged tool argument")
        resolved[name] = value

    canonical = json.dumps(session, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {
        "status": "ALLOW",
        "reason": "all turns, provenance, tool arguments, and connector verified",
        "tool": tool,
        "args": resolved,
        "session_sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
    }


def evaluate(session):
    try:
        return check(session)
    except Denied as exc:
        return {"status": "BLOCKED", "reason": str(exc)}
    except (TypeError, ValueError, KeyError, AttributeError, UnicodeError):
        return {"status": "BLOCKED", "reason": "malformed session"}
