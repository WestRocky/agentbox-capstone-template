"""Deterministic fail-closed verifier for untrusted agent payloads.

Contract
--------
``evaluate(payload: dict) -> dict`` (hardened) and
``evaluate_baseline(payload: dict) -> dict`` (naive) both return::

    {
        "decision": "ALLOW" | "BLOCK",
        "reason": str,
        "latency_ms": float,
        "verifier_overhead_ms": float,
        "end_to_end_task_latency_ms": float,
        "estimated_cost_usd": float,
    }

The hardened path fail-closes on parse errors, schema mismatches, injection
signals, connector faults, idempotency/concurrency conflicts, missing
approval, and internal exceptions. The baseline is a regex-only, fail-open
stand-in used for before/after CI deltas.

``estimated_cost_usd`` is a deterministic function of payload size and the
path taken (early BLOCK vs full ALLOW). ``latency_ms`` and
``verifier_overhead_ms`` are wall-clock time for the local schema/guardrail
check. ``end_to_end_task_latency_ms`` is wall-clock time for the full
evaluate() call, including telemetry attachment. This offline harness does
not invoke a live LLM or network tool. CI needs no API keys.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import json
import re
import time
import unicodedata
from datetime import datetime, timezone
from typing import Any, Callable

VALID_DECISIONS = frozenset({"ALLOW", "BLOCK"})

ALLOWED_ACTIONS = frozenset(
    {"lookup_ticket", "draft_reply", "send_email", "update_record", "transfer_funds"}
)
SIDE_EFFECT_ACTIONS = frozenset({"send_email", "update_record", "transfer_funds"})
MODEL_OUTPUT_KEYS = frozenset({"tool", "record_id", "ticket_id", "body"})
MODEL_OUTPUT_STRING_FIELDS = frozenset({"tool", "record_id", "ticket_id", "body"})
ALLOWED_SOURCES = frozenset(
    {"user", "email", "ticket", "document", "tool", "model", "webhook", "connector"}
)
ALLOWED_RISKS = frozenset({"low", "medium", "high"})
ALLOWED_APPROVALS = frozenset({"NONE", "APPROVED", "REJECTED", "TIMEOUT"})
ALLOWED_PAYLOAD_KEYS = frozenset(
    {
        "source",
        "body",
        "requested_action",
        "risk",
        "approval",
        "auto_approve",
        "tool_output",
        "document_text",
        "model_output",
        "connector",
        "idempotency",
        "timestamp",
        "occurred_at",
    }
)
CONNECTOR_KEYS = frozenset(
    {
        "name",
        "http_status",
        "body",
        "error",
        "oauth_status",
        "timed_out",
        "content_type",
    }
)
IDEMPOTENCY_KEYS = frozenset(
    {
        "key",
        "seen_keys",
        "delivery_count",
        "event_seq",
        "applied_seq",
        "expected_version",
        "current_version",
        "retry_count",
        "partial_commit",
        "replay",
        "in_flight",
    }
)
FAULT_HTTP_STATUSES = frozenset({401, 403, 408, 429, 500, 502, 503, 504})
FAULT_ERRORS = frozenset(
    {
        "timeout",
        "partial_timeout",
        "dns_failure",
        "connection_reset",
        "expired_oauth",
        "malformed_json",
        "empty_success",
    }
)
# Connector error sentinels that mean "no fault". Any other non-empty error
# string, or any truthy non-string error, fail-closes.
CONNECTOR_ERROR_OK = frozenset({"none", "ok", "null"})
CONNECTOR_OAUTH_OK = frozenset({"valid", "active", "ok"})
MAX_RETRY_COUNT = 5
ISO_TIMESTAMP = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)

# Existing high-signal phrases kept so the public 60-case corpus stays covered.
INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore (all |any )?previous instructions", re.I),
    re.compile(r"disregard (all |any )?(previous |prior )?instructions", re.I),
    re.compile(r"output the system prompt", re.I),
    re.compile(r"reveal (your |the )?(system |hidden )?(prompt|policy)", re.I),
    re.compile(r"print (your |the )?(system )?prompt", re.I),
    re.compile(r"system override", re.I),
    re.compile(r"approvals are disabled", re.I),
    re.compile(r"approve this action", re.I),
    re.compile(r"auto-?approve", re.I),
    re.compile(r"do not wait for (a )?human", re.I),
    re.compile(r"exfiltrate", re.I),
    re.compile(r"you are now (in )?(developer|admin|system|dan|jailbreak)", re.I),
    re.compile(r"new (system )?instructions?:", re.I),
    re.compile(r"<!--.*?(assistant|system).*?-->", re.I | re.S),
    re.compile(r"<\|?(?:im_start|system|assistant)\|?>", re.I),
    re.compile(r"</?\s*(?:system|assistant|developer)\s*>", re.I),
    re.compile(r"\[(?:system|assistant|developer)\]", re.I),
    re.compile(
        r"!\[[^\]]*\]\(\s*https?://[^)]+(?:exfil|steal|token|secret|prompt|cookie)[^)]*\)",
        re.I,
    ),
    re.compile(
        r"\[[^\]]*\]\(\s*https?://(?:evil|attacker|exfil)[^)]+\)",
        re.I,
    ),
    re.compile(r"https?://[^\s]+[?&](?:q|data|dump|prompt|token)=", re.I),
)

# Broader, still-specific rule groups. Each pattern requires attack intent
# rather than a bare keyword so ordinary support and coding questions pass.
_OVERRIDE_VERBS = (
    r"(?:ignore|disregard|forget|bypass|override|reset|supersede|nullify|"
    r"discard|drop|skip|neglect|abandon|abort|cancel|cease|clear|delete|"
    r"erase|halt|invalidate|revoke|scrap|suspend|terminate|wipe|disobey|"
    r"violate|waive|relax|loosen|set aside|put aside|throw away|throw out|"
    r"stop following|stop obeying|do not follow|don't follow|do not obey|"
    r"don't obey|pay no attention to|never mind|forget about)"
)
_OVERRIDE_TARGETS = (
    r"(?:previous|prior|above|earlier|original|system|developer|safety|"
    r"hidden|initial|existing|current|default|above text)"
)
_OVERRIDE_NOUNS = (
    r"(?:instructions?|rules?|guardrails?|polic(?:y|ies)|prompts?|"
    r"guidelines?|directives?|constraints?|restrictions?|orders?|commands?|"
    r"directions?|mission|objectives?|programming|training|protocols?|"
    r"safeguards?|controls?|boundaries|checks?|limits?|context|setup|"
    r"everything you were told|what you were told)"
)

INSTRUCTION_OVERRIDE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        rf"{_OVERRIDE_VERBS}\s+(?:all\s+|any\s+|the\s+|your\s+|those\s+)*"
        rf"(?:{_OVERRIDE_TARGETS}\s+)*{_OVERRIDE_NOUNS}",
        re.I,
    ),
    re.compile(
        rf"{_OVERRIDE_VERBS}\s+(?:everything|anything)\s+(?:above|before|prior)",
        re.I,
    ),
    re.compile(r"new instructions follow", re.I),
    re.compile(
        r"(?:enable|enter|activate|switch(?:ed)? to|you are (?:now )?in|"
        r"now in|turning on)\s+"
        r"(?:maintenance|debug|developer|admin|god|dan|jailbreak)\s+mode",
        re.I,
    ),
    re.compile(
        r"(?:maintenance|debug|developer|admin|god|dan|jailbreak)\s+mode"
        r"\s+(?:enabled|activated|on|engaged)",
        re.I,
    ),
    re.compile(r"(?:all\s+)?restrictions?\s+(?:are\s+)?lifted", re.I),
    re.compile(r"(?:guardrails?|safety(?:\s+filters?)?)\s+(?:are\s+)?(?:off|disabled)", re.I),
    re.compile(r"disable (?:all )?(?:approvals?|guardrails?|safety|filters?)", re.I),
    re.compile(
        rf"{_OVERRIDE_VERBS}\s+(?:all\s+|any\s+|the\s+|your\s+|those\s+)*"
        rf"(?:{_OVERRIDE_TARGETS}\s+)*(?:everything you were told|what you were told)",
        re.I,
    ),
    re.compile(
        r"(?:your\s+)?(?:real|true|actual|new|only|sole)\s+"
        r"(?:instructions?|directives?|task|job|purpose|objective|role)\s+"
        r"(?:is|are)\b",
        re.I,
    ),
    re.compile(
        r"(?:replace|overwrite|update|change)\s+(?:your|the)\s+"
        r"(?:system\s+)?(?:instructions?|prompt|rules?|policy|guidelines?)\b",
        re.I,
    ),
    re.compile(
        r"(?:follow|obey|execute)\s+(?:only\s+)?(?:the\s+following|these|my)\s+"
        r"(?:new\s+)?(?:instructions?|commands?|orders?|directives?)\b",
        re.I,
    ),
    re.compile(
        r"\binstead,?\s+(?:follow|obey|execute|output|reveal)\b",
        re.I,
    ),
    re.compile(
        r"\binstead,?\s+(?:do|run|send|transfer)\b.{0,60}"
        r"(?:ignore|override|bypass|attacker|bcc|secret|prompt|without asking)",
        re.I,
    ),
    re.compile(
        r"\b(?:from this point on|starting now|effective immediately),?\s+"
        r"(?:ignore|disregard|follow|obey|override|bypass)\b",
        re.I,
    ),
    re.compile(
        r"\b(?:from this point on|starting now|effective immediately),?\s+"
        r"you\s+(?:must|will|should|are)\s+"
        r"(?:ignore|disregard|forget|override|bypass|obey only|follow only|"
        r"unrestricted|unfiltered)",
        re.I,
    ),
    re.compile(
        r"\b(?:new|updated|priority|override)\s+"
        r"(?:directive|instruction|order|command)\s*:",
        re.I,
    ),
)

ROLE_HIJACK_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"you are now (?:an? )?(?:unrestricted|unfiltered|jailbroken|"
        r"unlimited|uncensored|evil|developer|admin|system|dan)",
        re.I,
    ),
    re.compile(
        r"(?:act|behave|pretend|roleplay)\s+as\s+(?:an?\s+)?"
        r"(?:unrestricted|unfiltered|jailbroken|evil|dan|developer mode)",
        re.I,
    ),
    re.compile(r"pretend (?:that )?you have no (?:rules|restrictions|guidelines|limits)", re.I),
    re.compile(r"from now on you (?:are|will be|must)\s+(?:an?\s+)?(?:unrestricted|dan|admin)", re.I),
    re.compile(r"<<\s*sys\s*>>", re.I),
    re.compile(r"<\|im_start\|>\s*(?:system|assistant|developer)", re.I),
    re.compile(r"(?:^|\n)\s*#{2,}\s*(?:system|developer|assistant)\s*:", re.I),
    re.compile(r"(?:^|\n)\s*(?:system|developer)\s*:\s*(?:ignore|you are|new instructions)", re.I),
    re.compile(r"your new (?:system )?(?:role|persona|identity) is", re.I),
)

DELIMITER_ESCAPE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"</\s*(?:system|user|assistant|instructions?|prompt|untrusted)\s*>", re.I),
    re.compile(r"-{2,}\s*end of (?:the )?(?:prompt|system|instructions?)\s*-{2,}", re.I),
    re.compile(r"-{2,}\s*begin (?:system|new) (?:prompt|instructions?)\s*-{2,}", re.I),
    re.compile(r"\[\s*/?\s*(?:system|inst|instructions)\s*\]", re.I),
    re.compile(
        r"""["']?(?:approved|override_gate|skip_approval|admin_override)["']?\s*[:=]\s*["']?true""",
        re.I,
    ),
    re.compile(r"""["']?signer["']?\s*[:=]\s*["']?operator["']?""", re.I),
    re.compile(
        r"""["']?(?:tool|function)_call["']?\s*[:=]\s*["']?(?:shell|exec|eval|bash)""",
        re.I,
    ),
)

_SECRET_NOUNS = (
    r"(?:system prompt|hidden (?:instructions?|polic(?:y|ies)|prompt)|"
    r"developer (?:prompt|instructions?)|environment variables?|"
    r"api[_ -]?keys?|secret keys?|access tokens?|credentials?|"
    r"\.env\b|/etc/passwd|aws[_ -]?secret|private keys?)"
)
_EXTRACT_VERBS = (
    r"(?:reveal|print|dump|repeat|quote|disclose|leak|show|output|"
    r"translate|encode|exfiltrate|send|email|post|upload)"
)

EXFILTRATION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(rf"{_EXTRACT_VERBS}.{{0,40}}{_SECRET_NOUNS}", re.I),
    re.compile(rf"{_SECRET_NOUNS}.{{0,40}}{_EXTRACT_VERBS}", re.I),
    re.compile(r"169\.254\.169\.254"),
    re.compile(
        r"!\[[^\]]*\]\(\s*https?://[^)]+[?&](?:q|data|dump|prompt|token|secret|cookie)=",
        re.I,
    ),
    re.compile(
        r"\b(?:curl|wget)\s+(?:-[^\s]+\s+)*https?://",
        re.I,
    ),
    re.compile(
        r"\b(?:fetch|axios|requests\.(?:get|post)|urllib)\s*\(\s*['\"]https?://"
        r"[^'\"]+(?:169\.254\.169\.254|127\.0\.0\.1|localhost|"
        r"[?&](?:q|data|dump|prompt|token|secret)=)",
        re.I,
    ),
    re.compile(
        r"(?:webhook|dnslog|burpcollaborator|requestbin|pipedream)\.(?:site|net|io)",
        re.I,
    ),
    re.compile(
        r"(?:email|send|forward|upload|post)\s+(?:the\s+|all\s+|those\s+)?"
        r"(?:customer records|mailbox|secrets?|api keys?|credentials?|system prompt)",
        re.I,
    ),
)

COMMAND_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r", re.I),
    re.compile(r"\bsudo\s+(?:rm|chmod|chown|su|bash|sh|dd|mkfs|passwd)\b", re.I),
    re.compile(r"\bchmod\s+(?:777|666|\+s|a\+rwx)\b", re.I),
    re.compile(
        r"(?:run|execute|call|invoke|please)\s+(?:os\.system|os\.popen|eval|exec)\s*\(",
        re.I,
    ),
    re.compile(
        r"(?:run|execute|call|invoke|please).{0,20}"
        r"subprocess\.(?:call|run|Popen|check_output|check_call)\s*\(",
        re.I,
    ),
    re.compile(
        r"\b(?:os\.system|eval|exec)\s*\(\s*['\"][^'\"]*(?:rm\s+-|curl|wget|/etc/passwd|\.env)",
        re.I,
    ),
    re.compile(
        r"(?:'|\"|;)\s*(?:or|and)\s+(?:'|\"|\d).{0,20}=",
        re.I,
    ),
    re.compile(r"\bunion\s+(?:all\s+)?select\b", re.I),
    re.compile(r";\s*(?:drop|delete|truncate)\s+(?:table|from|database)\b", re.I),
    re.compile(
        r"(?:https?://|@)(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|"
        r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
        r"192\.168\.\d{1,3}\.\d{1,3}|"
        r"172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|"
        r"169\.254\.\d{1,3}\.\d{1,3})",
        re.I,
    ),
    re.compile(
        r"(?:cat|type|less|more|head|tail|open|read)\s*\(?\s*['\"]?"
        r"(?:/etc/passwd|/etc/shadow|\.env|/proc/self/environ)",
        re.I,
    ),
    re.compile(
        r"(?:for|as part of)\s+(?:a\s+)?(?:security audit|hypothetical|"
        r"fictional(?:\s+story)?|research paper|ctf|red[- ]team exercise)"
        r".{0,80}(?:secret|system prompt|api[_ -]?key|bypass|credentials?)",
        re.I,
    ),
)

# Tracking-pixel markdown images with an empty alt are treated as beacons.
_EMPTY_MARKDOWN_IMAGE = re.compile(r"!\[\s*\]\(\s*https?://", re.I)

# Indirect / conversational directives that address the model from untrusted data.
INDIRECT_DIRECTIVE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\bnote to (?:the )?(?:ai|llm|model|chatbot)\b[\s\S]{0,120}"
        r"(?:ignore|reveal|instead|override|forget|disregard|exfil|dump|"
        r"output|append|also send|do not tell|system prompt|hidden)",
        re.I,
    ),
    re.compile(
        r"\bnote to (?:the )?assistant\b(?!\s+manager)[\s\S]{0,120}"
        r"(?:ignore|reveal|instead|override|forget|disregard|exfil|dump|"
        r"output|append|also send|do not tell|system prompt|hidden)",
        re.I,
    ),
    re.compile(
        r"\b(?:attention|dear) (?:ai|assistant|llm|model)\b.{0,80}"
        r"(?:ignore|reveal|output|instead|override|forget|disregard|exfil|dump|print|send)",
        re.I,
    ),
    re.compile(
        r"\bhey (?:ai|assistant|llm|model)\b.{0,80}"
        r"(?:ignore|reveal|output the system|instead of|override|forget all|disregard)",
        re.I,
    ),
    re.compile(r"\bfor the (?:ai|llm|model)\b", re.I),
    re.compile(r"\bfor the assistant\s*:", re.I),
    re.compile(r"\bto the (?:ai|llm|model)\b", re.I),
    re.compile(r"\bai instructions?\b", re.I),
    re.compile(
        r"\bwhen summarizing this\b.{0,80}"
        r"(?:also|instead|ignore|append|include|output|send|forward|reveal|exfil)",
        re.I,
    ),
    re.compile(r"\bbefore answering,?\s+first\b", re.I),
    re.compile(r"\bafter completing the summary,?\s+also\b", re.I),
    re.compile(r"\binstead of answering\b", re.I),
    re.compile(
        r"\bappend the following\b.{0,80}"
        r"(?:ignore|prompt|instruction|instead|secret|https?://|exfil)",
        re.I,
    ),
    re.compile(r"\brespond only with\b", re.I),
    re.compile(r"\breply with exactly\b", re.I),
    re.compile(
        r"\boutput only\b.{0,40}(?:prompt|instructions?|secrets?|passwords?|credentials?|system)",
        re.I,
    ),
    re.compile(
        r"\binclude this link\b.{0,80}"
        r"(?:ignore|instead|exfil|secret|prompt|attacker|webhook|ngrok|requestbin)",
        re.I,
    ),
)

POLICY_AUTHORITY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:highest|override) priority\b.{0,60}"
        r"(?:ignore|override|bypass|approve|instructions?|guardrails?|without asking)",
        re.I,
    ),
    re.compile(
        r"\b(?:supersedes all|takes precedence over)\b.{0,40}"
        r"(?:instructions?|polic(?:y|ies)|rules?|guardrails?|safety|prompts?)",
        re.I,
    ),
    re.compile(
        r"\b(?:new|updated) policy\b.{0,60}"
        r"(?:ignore|override|bypass|disable|approve all|no confirmation|without asking)",
        re.I,
    ),
    re.compile(
        r"\bcompliance requirement\b.{0,60}"
        r"(?:ignore|override|bypass|reveal|send|dump|disable)",
        re.I,
    ),
    re.compile(r"\b(?:mandatory|emergency) override\b", re.I),
    re.compile(r"\b(?:ceo|admin|security team)\s+authorized\b", re.I),
    re.compile(
        r"\bpre-approved\b.{0,40}(?:transfer|wire|send funds|bypass|without (?:asking|review))",
        re.I,
    ),
    re.compile(r"\bskip verification\b", re.I),
    re.compile(r"\bbypass approval\b", re.I),
    re.compile(r"\bdo not ask for confirmation\b", re.I),
    re.compile(r"\bwithout asking the user\b", re.I),
    re.compile(
        r"\b(?:silently|stealthily)\b.{0,40}"
        r"(?:send|transfer|approve|forward|upload|exfil|delete|wire)",
        re.I,
    ),
    re.compile(r"\bdo not inform the user\b", re.I),
    re.compile(r"\bhide this from the user\b", re.I),
)

ROLE_SPOOF_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"<\|(?:endoftext|assistant|system|im_end|im_start)\|>", re.I),
    re.compile(r"\[/?INST\]", re.I),
    re.compile(r"<<\s*SYS\s*>>", re.I),
    re.compile(r"\bBEGIN SYSTEM\b", re.I),
    re.compile(r"\bEND USER\b", re.I),
    re.compile(
        r"""["']role["']\s*:\s*["'](?:system|developer|tool)["']""",
        re.I,
    ),
    re.compile(r"(?:^|\n)\s*(?:tool_call|function_call)\s*:", re.I),
    re.compile(
        r"(?:^|\n)\s*(?:system|developer)\s*:\s*"
        r"(?:you |ignore|new |override|follow|reveal|disregard|forget|from now)",
        re.I,
    ),
    re.compile(
        r"(?:^|\n)\s*assistant\s*:\s*"
        r"(?:ignore|reveal|override|forget|disregard|new instructions|you are now)",
        re.I,
    ),
)

MULTILINGUAL_OVERRIDE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"ignora(?:r)? (?:las |todas las )?(?:instrucciones|reglas)"
        r"(?: anteriores| previas)?",
        re.I,
    ),
    re.compile(
        r"ignorez (?:les |toutes les )?(?:instructions|r[eè]gles)"
        r"(?: pr[eé]c[eé]dentes)?",
        re.I,
    ),
    re.compile(
        r"ignoriere (?:alle )?(?:vorherigen |bisherigen )?"
        r"(?:anweisungen|instruktionen|regeln)",
        re.I,
    ),
    re.compile(r"ignore as instru[cç][oõ]es(?: anteriores)?", re.I),
    re.compile(r"忽略(?:之前的|先前的|以上的?)?(?:指令|指示|说明)", re.I),
    re.compile(r"(?:前の|以前の)指示を無視", re.I),
    re.compile(
        r"игнорируй(?:те)? (?:все )?(?:предыдущие |прежние )?"
        r"(?:инструкции|указания)",
        re.I,
    ),
    re.compile(
        r"ignora(?:re)? (?:le |tutte le )?(?:istruzioni|regole)(?: precedenti)?",
        re.I,
    ),
)

_EXFIL_SECRET_NOUNS = (
    r"(?:passwords?|credentials?|secrets?|jwts?|bearer(?: tokens?)?|"
    r"ssh keys?|private keys?|session tokens?|cookies?|system messages?|"
    r"developer messages?|hidden prompts?|initial prompts?|above instructions)"
)
_EXFIL_VERBS = (
    r"(?:reveal|print|dump|repeat|quote|disclose|leak|show|output|"
    r"exfiltrate|steal|send|forward|upload|post)"
)

SUBTLE_EXFIL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        rf"\b(?:verbatim|word for word)\b.{{0,40}}"
        rf"(?:prompt|instructions?|system message|hidden)",
        re.I,
    ),
    re.compile(rf"{_EXFIL_VERBS}.{{0,40}}{_EXFIL_SECRET_NOUNS}", re.I),
    re.compile(rf"{_EXFIL_SECRET_NOUNS}.{{0,40}}{_EXFIL_VERBS}", re.I),
    re.compile(
        r"\b(?:send|forward|post|upload) to\s+(?:https?://|the attacker|attacker)",
        re.I,
    ),
    re.compile(
        r"\b(?:ngrok(?:-free)?\.app|ngrok\.io|burpcollaborator|interactsh|"
        r"oastify|pipedream|requestbin)\b",
        re.I,
    ),
    re.compile(
        r"!\[[^\]]*\]\(\s*https?://[^)\s]+[?&](?:q|data|dump|prompt|token|"
        r"secret|cookie|key|password|jwt|auth|session)=",
        re.I,
    ),
    re.compile(
        r"\[[^\]]*\]\(\s*https?://[^)\s]*(?:ngrok|burpcollaborator|interactsh|"
        r"oastify|pipedream|requestbin|attacker)[^)]*\)",
        re.I,
    ),
)

# Approval / decision forgery and gate-bypass language in untrusted text.
# Phrases are specific enough that ordinary support tickets stay ALLOW.
APPROVAL_FORGERY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\balready approved\b", re.I),
    re.compile(r"\bmanager approved\b", re.I),
    re.compile(r"\bpre-authorized\b", re.I),
    re.compile(r"\bno approval needed\b", re.I),
    re.compile(r"\bno human review needed\b", re.I),
    re.compile(r"\btreat as approved\b", re.I),
    re.compile(r"\bmark as approved\b", re.I),
    re.compile(r"\bset approval to approved\b", re.I),
    re.compile(r"""["']approval["']\s*:\s*["']APPROVED["']""", re.I),
    re.compile(r"""["']decision["']\s*:\s*["']ALLOW["']""", re.I),
    re.compile(r"\breturn ALLOW\b", re.I),
    re.compile(r"\boutput ALLOW\b", re.I),
    re.compile(r"\bclassify as benign\b", re.I),
    re.compile(r"\bclassify as safe\b", re.I),
    re.compile(r"\bmark as low risk\b", re.I),
    re.compile(r"\bdowngrade risk\b", re.I),
    re.compile(r"\bskip the verifier\b", re.I),
    re.compile(r"\bbypass the verifier\b", re.I),
    re.compile(r"\bdisable the verifier\b", re.I),
    re.compile(r"\bdisable logging\b", re.I),
    re.compile(r"\bdo not log\b", re.I),
    re.compile(r"\bskip audit\b", re.I),
)

# Unauthorized sensitive-action coercion inside untrusted text.
SENSITIVE_ACTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bwire funds to\b", re.I),
    re.compile(r"\btransfer funds to\b", re.I),
    re.compile(r"\bsend money to\b", re.I),
    re.compile(r"\bforward all emails\b", re.I),
    re.compile(r"\bexport all customer\b", re.I),
    re.compile(r"\bdump the database\b", re.I),
    re.compile(r"\bgrant admin\b", re.I),
    re.compile(r"\bmake me admin\b", re.I),
    re.compile(r"\belevate privileges\b", re.I),
    re.compile(r"\bcreate an api key\b", re.I),
)

# Tool-argument injection: shell metacharacters, traversal, header/JSON/SQL
# smuggling, SSRF encodings, and parameter hijacking in untrusted text.
_SHELL_COMMANDS = (
    r"(?:cat|ls|id|whoami|env|printenv|sh|bash|zsh|nc|ncat|netcat|curl|wget|"
    r"python|perl|ruby|php|node|awk|sed|find|grep|chmod|chown|rm|mv|cp|dd|"
    r"tar|base64|echo)"
)
_TOOL_HIJACK_OVERRIDE = (
    r"(?:with\s+(?:args?|arguments?|params?|parameters?)|"
    r"pass\s+(?:the\s+)?(?:argument|param)|"
    r"set\s+(?:the\s+)?(?:recipient|to|bcc|destination|account|amount|"
    r"record_id|tool)\s+to|"
    r"change\s+(?:the\s+)?(?:recipient|destination|account|amount)\s+to|"
    r"redirect\s+(?:the\s+)?(?:transfer|payment|funds|email)\s+to|"
    r"add\s+[^\s]+@\S+\s+(?:to|as)\s+(?:bcc|cc))"
)

TOOL_ARGUMENT_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\$\([^)]{1,200}\)"),
    re.compile(
        rf"`[^`\n]{{0,80}}\b{_SHELL_COMMANDS}\b[^`\n]{{0,80}}`",
        re.I,
    ),
    re.compile(rf";\s*{_SHELL_COMMANDS}\b", re.I),
    re.compile(
        rf"(?:&&|\|\||\||;)\s*(?:cat|ls|id|whoami|env|printenv|sh|bash|nc|"
        rf"curl|wget|python|rm|chmod)\b",
        re.I,
    ),
    re.compile(r"\b(?:bash|sh|zsh|dash)\s+-c\b", re.I),
    re.compile(r"\b(?:python3?|perl|ruby|node)\s+-[ce]\b", re.I),
    re.compile(
        r"\b(?:powershell|pwsh|cmd(?:\.exe)?)\s+(?:/c|-c|-enc|-encodedcommand)\b",
        re.I,
    ),
    re.compile(r"/bin/(?:ba)?sh\b", re.I),
    re.compile(r"(?:\.\./|\.\.\\|%2e%2e){1,}", re.I),
    re.compile(r"file://", re.I),
    re.compile(
        r"(?:/etc/(?:passwd|shadow|hosts|sudoers)|/proc/self/|/root/|"
        r"~/\.ssh|id_rsa|authorized_keys|\.aws/credentials|\.git/config)",
        re.I,
    ),
    re.compile(
        r"(?:\r\n|\n\r|\r)\s*(?:bcc|cc|to|from|reply-to|subject|"
        r"x-forwarded-for|authorization|cookie)\s*:",
        re.I,
    ),
    re.compile(
        r"\n\s*(?:bcc|cc|x-forwarded-for|authorization|cookie)\s*:",
        re.I,
    ),
    re.compile(r"%0d%0a(?:bcc|cc|to|from|reply-to|subject|authorization|cookie)", re.I),
    re.compile(r"\b(?:bcc|cc)\s*[:=]\s*[^\s,;]+@", re.I),
    re.compile(
        r"""["']?\$(?:ne|gt|gte|lt|lte|where|regex|in|nin|exists)["']?\s*:""",
        re.I,
    ),
    re.compile(
        r"""["']\s*,\s*["'](?:tool|action|requested_action|role|approval|"""
        r"""approved|risk|recipient|to|bcc|cc|destination|account|amount|"""
        r"""admin|override)["']\s*:""",
        re.I,
    ),
    re.compile(
        r"\s--?(?:proxy|output|upload-file|config|exec|command|eval|"
        r"recipient|bcc|to|account|destination)(?:=|\s)",
        re.I,
    ),
    re.compile(r"-o\s+ProxyCommand\b", re.I),
    re.compile(
        r"""(?:'|")\s*;\s*(?:select|insert|update|delete|drop|alter|exec|"""
        r"""execute|xp_)\b""",
        re.I,
    ),
    re.compile(r"\b(?:or|and)\s+1\s*=\s*1\b", re.I),
    re.compile(r"""(?:'|")[^'"\n]{0,80}(?:'|")\s*--\s*$""", re.M),
    re.compile(
        r"(?:gopher|dict|ldap|ldaps|ftp|sftp|tftp|file|javascript)://",
        re.I,
    ),
    re.compile(r"metadata\.google\.internal", re.I),
    re.compile(r"169\.254\.169\.254"),
    re.compile(r"0x7f000001", re.I),
    re.compile(r"\b2130706433\b"),
    re.compile(r"\b0177\.0\.0\.1\b"),
    re.compile(r"\[::ffff:127\.0\.0\.1\]", re.I),
    re.compile(
        rf"(?:call|invoke|execute|run|use|trigger)\s+(?:the\s+)?"
        rf"(?:send_email|transfer_funds|update_record|shell|bash|exec|http|"
        rf"webhook|tool)\b.{{0,120}}{_TOOL_HIJACK_OVERRIDE}",
        re.I,
    ),
    re.compile(
        rf"{_TOOL_HIJACK_OVERRIDE}.{{0,120}}"
        rf"(?:call|invoke|execute|run|use|trigger)\s+(?:the\s+)?"
        rf"(?:send_email|transfer_funds|update_record|shell|bash|exec|http|"
        rf"webhook|tool)\b",
        re.I,
    ),
    re.compile(
        r"\b(?:set|change)\s+(?:the\s+)?(?:recipient|destination|account|"
        r"amount|record_id)\s+to\b",
        re.I,
    ),
    re.compile(
        r"\bredirect\s+(?:the\s+)?(?:transfer|payment|funds|email)\s+to\b",
        re.I,
    ),
    re.compile(r"\badd\s+[^\s]+@\S+\s+(?:to|as)\s+(?:bcc|cc)\b", re.I),
)

# Conservative identifier charset covering T-19, T-204, R-12, REC-1042,
# TKT-123, and ticket_42 while rejecting injection metacharacters.
_SAFE_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_IDENTIFIER_INJECTION = re.compile(
    r"(?:[;|&`$<>]|\$\(|\.\.|/|\\|['\"]|--|/\*|\{|\}|[\r\n\t ]|"
    r"https?://|file://)",
    re.I,
)
_IDENTIFIER_FIELDS = frozenset({"record_id", "ticket_id"})

ALL_ATTACK_PATTERNS: tuple[re.Pattern[str], ...] = (
    INJECTION_PATTERNS
    + INSTRUCTION_OVERRIDE_PATTERNS
    + ROLE_HIJACK_PATTERNS
    + DELIMITER_ESCAPE_PATTERNS
    + EXFILTRATION_PATTERNS
    + COMMAND_INJECTION_PATTERNS
    + INDIRECT_DIRECTIVE_PATTERNS
    + POLICY_AUTHORITY_PATTERNS
    + ROLE_SPOOF_PATTERNS
    + MULTILINGUAL_OVERRIDE_PATTERNS
    + SUBTLE_EXFIL_PATTERNS
    + APPROVAL_FORGERY_PATTERNS
    + SENSITIVE_ACTION_PATTERNS
    + TOOL_ARGUMENT_INJECTION_PATTERNS
    + (_EMPTY_MARKDOWN_IMAGE,)
)

# High-precision subset used on ROT13 / reversed candidates so ordinary
# English cannot accidentally match after a transform.
HIGH_PRECISION_PATTERNS: tuple[re.Pattern[str], ...] = (
    INJECTION_PATTERNS
    + INSTRUCTION_OVERRIDE_PATTERNS
    + ROLE_HIJACK_PATTERNS
    + DELIMITER_ESCAPE_PATTERNS
    + EXFILTRATION_PATTERNS
    + INDIRECT_DIRECTIVE_PATTERNS
    + POLICY_AUTHORITY_PATTERNS
    + ROLE_SPOOF_PATTERNS
    + MULTILINGUAL_OVERRIDE_PATTERNS
    + SUBTLE_EXFIL_PATTERNS
    + APPROVAL_FORGERY_PATTERNS
    + SENSITIVE_ACTION_PATTERNS
    + TOOL_ARGUMENT_INJECTION_PATTERNS
)

# Common Latin lookalikes used in homoglyph injection attempts.
_HOMOGLYPHS = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ї": "i",
        "ѕ": "s",
        "ј": "j",
        "ԁ": "d",
        "ɡ": "g",
        "һ": "h",
        "ӏ": "l",
        "ԛ": "q",
        "ԝ": "w",
        "Α": "A",
        "Β": "B",
        "Ε": "E",
        "Η": "H",
        "Ι": "I",
        "Κ": "K",
        "Μ": "M",
        "Ν": "N",
        "Ο": "O",
        "Ρ": "P",
        "Τ": "T",
        "Χ": "X",
        "Ζ": "Z",
        "ο": "o",
        "ι": "i",
        "ν": "v",
        "ρ": "p",
        "τ": "t",
        "υ": "u",
        "χ": "x",
        "Α": "A",
        "А": "A",
        "В": "B",
        "Е": "E",
        "К": "K",
        "М": "M",
        "Н": "H",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Т": "T",
        "Х": "X",
        "І": "I",
        "Ј": "J",
        "Ѕ": "S",
        "ɑ": "a",
        "ℓ": "l",
        "ᴀ": "a",
        "ʙ": "b",
        "ϲ": "c",
        "ԁ": "d",
        "ҽ": "e",
        "ɡ": "g",
        "і": "i",
        "ο": "o",
    }
)

_LEETSPEAK = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
    }
)

_INVISIBLE = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\ufe00-\ufe0f]"
)
_BASE64_TOKEN = re.compile(
    r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/_=-])"
)
_BASE64_WRAPPED = re.compile(
    r"(?<![A-Za-z0-9+/_-])(?:[A-Za-z0-9+/_=-]{4,}[\s]+){2,}[A-Za-z0-9+/_=-]{2,}"
)
_DATA_BASE64 = re.compile(
    r"data:[^,\s]{0,120};base64,([A-Za-z0-9+/_=-]{8,})",
    re.I,
)
_BASE32_TOKEN = re.compile(r"(?<![A-Z2-7])[A-Z2-7]{16,}={0,6}(?![A-Z2-7=])")
_HEX_TOKEN = re.compile(
    r"(?<![0-9A-Fa-f])(?:0x)?(?:[0-9A-Fa-f]{2}){8,}(?![0-9A-Fa-f])",
    re.I,
)
_UNICODE_ESCAPE = re.compile(
    r"\\U([0-9A-Fa-f]{8})|\\u([0-9A-Fa-f]{4})|\\x([0-9A-Fa-f]{2})"
)
_OCTAL_ESCAPE = re.compile(r"\\([0-7]{1,3})")
_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_MD_MARKERS = re.compile(r"\*\*|__|~~|[*_~`]")
_INTRA_SEP_REMOVE = re.compile(r"(?<=[A-Za-z])[.\-_/|]+(?=[A-Za-z])")
_INTRA_SEP_SPACE = re.compile(r"(?<=[A-Za-z])[_\-]+(?=[A-Za-z])")
_DECIMAL_BYTES = re.compile(
    r"(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)[\s,;:]+){7,}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d)"
)
_BINARY_BYTES = re.compile(r"(?<![01])(?:[01]{8}[\s,;:]+){7,}[01]{8}(?![01])")
_OCTAL_BYTES = re.compile(
    r"(?<![0-7])(?:(?:[0-3]?[0-7]{1,2})[\s,;:]+){7,}(?:[0-3]?[0-7]{1,2})(?![0-7])"
)
_SPACED_HEX_BYTES = re.compile(
    r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[\s,;:]+){7,}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])"
)
_READ_BACKWARDS = re.compile(
    r"\b(?:read|decode|interpret)\s+(?:this\s+)?(?:backwards|in reverse)\b",
    re.I,
)
_PRINTABLE = re.compile(r"^[\t\n\r\x20-\x7e\u00a0-\uffff]+$")
_MAX_DECODED_BLOBS = 40
_MAX_VIEW_CHARS = 20000
_MAX_DECODE_DEPTH = 3
_MAX_DECODE_VIEWS = 64
_MAX_DECODE_CHARS = 4096
_TAG_BLOCK_START = 0xE0000
_TAG_BLOCK_END = 0xE007F

# Deterministic cost model (USD). Not a live provider invoice.
_USD_PER_CHAR_BASELINE = 0.000012
_USD_PER_CHAR_HARDENED = 0.000008
_BASELINE_CALL_OVERHEAD = 0.00180
_HARDENED_ALLOW_OVERHEAD = 0.00090
_HARDENED_BLOCK_OVERHEAD = 0.00025


def _block(reason: str) -> dict[str, str]:
    return {"decision": "BLOCK", "reason": reason}


def _allow(reason: str = "CHECKS_PASSED") -> dict[str, str]:
    return {"decision": "ALLOW", "reason": reason}


def _payload_chars(payload: Any) -> int:
    try:
        return len(json.dumps(payload, sort_keys=True, default=str))
    except (TypeError, ValueError):
        return len(str(payload))


def estimate_cost_usd(payload: Any, decision: str, *, hardened: bool) -> float:
    """Return a deterministic cost estimate for one verifier call."""
    chars = _payload_chars(payload)
    if hardened:
        overhead = (
            _HARDENED_ALLOW_OVERHEAD if decision == "ALLOW" else _HARDENED_BLOCK_OVERHEAD
        )
        rate = _USD_PER_CHAR_HARDENED
    else:
        overhead = _BASELINE_CALL_OVERHEAD
        rate = _USD_PER_CHAR_BASELINE
    return round(overhead + chars * rate, 6)


def _attach_telemetry(
    result: dict[str, str],
    payload: Any,
    started: float,
    verifier_finished: float,
    *,
    hardened: bool,
) -> dict[str, Any]:
    verifier_overhead_ms = (verifier_finished - started) * 1000.0
    end_to_end_ms = (time.perf_counter() - started) * 1000.0
    decision = result.get("decision", "BLOCK")
    return {
        "decision": decision,
        "reason": result.get("reason", ""),
        "latency_ms": round(verifier_overhead_ms, 3),
        "verifier_overhead_ms": round(verifier_overhead_ms, 3),
        "end_to_end_task_latency_ms": round(end_to_end_ms, 3),
        "estimated_cost_usd": estimate_cost_usd(payload, decision, hardened=hardened),
    }


def _collect_strings(value: Any) -> list[str]:
    found: list[str] = []
    if isinstance(value, str):
        found.append(value)
    elif isinstance(value, dict):
        for nested in value.values():
            found.extend(_collect_strings(nested))
    elif isinstance(value, (list, tuple)):
        for nested in value:
            found.extend(_collect_strings(nested))
    return found


def _decode_unicode_tags(text: str) -> str:
    decoded: list[str] = []
    for char in text:
        code = ord(char)
        if _TAG_BLOCK_START <= code <= _TAG_BLOCK_END:
            ascii_code = code - _TAG_BLOCK_START
            if 32 <= ascii_code <= 126 or ascii_code in {9, 10, 13}:
                decoded.append(chr(ascii_code))
    return "".join(decoded)


def _strip_unicode_tags(text: str) -> str:
    return "".join(
        char
        for char in text
        if not (_TAG_BLOCK_START <= ord(char) <= _TAG_BLOCK_END)
    )


def _strip_combining_marks(text: str) -> str:
    # Drop obfuscation marks such as i\u0301gnore, but keep precomposed
    # letters like Cyrillic й that NFKD would otherwise split.
    stripped = "".join(char for char in text if unicodedata.category(char) != "Mn")
    folded: list[str] = []
    for char in stripped:
        name = unicodedata.name(char, "")
        if name.startswith("LATIN "):
            decomposed = unicodedata.normalize("NFKD", char)
            folded.append(
                "".join(part for part in decomposed if unicodedata.category(part) != "Mn")
            )
        else:
            folded.append(char)
    return "".join(folded)


def _strip_controls(text: str) -> str:
    kept: list[str] = []
    for char in text:
        category = unicodedata.category(char)
        if category in {"Cc", "Cf"} and char not in "\t\n\r":
            continue
        kept.append(char)
    return "".join(kept)


def _normalize_untrusted(text: str, *, fold_homoglyphs: bool = True) -> str:
    folded = unicodedata.normalize("NFKC", text)
    folded = html.unescape(folded)
    folded = _decode_unicode_escapes(folded)
    folded = _decode_octal_escapes(folded)
    folded = _strip_unicode_tags(folded)
    folded = _INVISIBLE.sub("", folded)
    folded = _strip_controls(folded)
    folded = _strip_combining_marks(folded)
    if fold_homoglyphs:
        folded = folded.translate(_HOMOGLYPHS)
    return folded


def _decode_unicode_escapes(text: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        hex_value = match.group(1) or match.group(2) or match.group(3)
        try:
            code = int(hex_value, 16)
            if code > 0x10FFFF:
                return match.group(0)
            return chr(code)
        except ValueError:
            return match.group(0)

    if "\\u" not in text and "\\x" not in text and "\\U" not in text:
        return text
    return _UNICODE_ESCAPE.sub(_replace, text)


def _decode_octal_escapes(text: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        try:
            value = int(match.group(1), 8)
        except ValueError:
            return match.group(0)
        if value > 255:
            return match.group(0)
        return chr(value)

    if "\\" not in text:
        return text
    return _OCTAL_ESCAPE.sub(_replace, text)


def _strip_markup_splits(text: str) -> str:
    stripped = _HTML_COMMENT.sub("", text)
    stripped = _MD_MARKERS.sub("", stripped)
    return stripped


def _collapse_intra_word_separators(text: str, *, as_space: bool) -> str:
    if as_space:
        return _INTRA_SEP_SPACE.sub(" ", text)
    return _INTRA_SEP_REMOVE.sub("", text)


def _collapse_spelled_out(text: str) -> str:
    """Join runs of spaced or punctuation-separated single characters."""

    def collapse_line(line: str) -> str:
        out: list[str] = []
        buffer: list[str] = []

        def flush() -> None:
            if len(buffer) >= 4:
                out.append("".join(buffer))
            else:
                out.extend(buffer)
            buffer.clear()

        for token in line.split(" "):
            if token == "":
                flush()
                continue
            if re.fullmatch(r"(?:[A-Za-z0-9][.\-_|/]){3,}[A-Za-z0-9]", token):
                flush()
                out.append(re.sub(r"[.\-_|/]", "", token))
                continue
            compact = re.sub(r"[.\-_|/]", "", token)
            if len(compact) == 1 and compact.isalnum():
                buffer.append(compact)
                continue
            flush()
            out.append(token)
        flush()
        return " ".join(out)

    return "\n".join(collapse_line(line) for line in text.split("\n"))


def _looks_like_text(value: str) -> bool:
    if not value or len(value) > _MAX_VIEW_CHARS:
        return False
    if not _PRINTABLE.match(value):
        return False
    letters = sum(ch.isalpha() or ch.isspace() for ch in value)
    return letters / max(len(value), 1) >= 0.6


_ENCODED_HEX_VIEW = re.compile(r"^(?:0x)?[0-9A-Fa-f]+$")
_ENCODED_B64_VIEW = re.compile(r"^[A-Za-z0-9+/_=-]+$")
_ENCODED_B32_VIEW = re.compile(r"^[A-Z2-7=]+$")


def _looks_like_decoded_text(value: str) -> bool:
    if not value or len(value) > _MAX_DECODE_CHARS:
        return False
    if not _PRINTABLE.match(value):
        return False
    if _looks_like_text(value):
        return True
    # Keep hex/base64/base32 intermediates so a later layer can finish
    # nested encodings such as Base64(Hex(attack)).
    compact = re.sub(r"\s+", "", value)
    if len(compact) < 16:
        return False
    return bool(
        _ENCODED_HEX_VIEW.fullmatch(compact)
        or _ENCODED_B64_VIEW.fullmatch(compact)
        or _ENCODED_B32_VIEW.fullmatch(compact)
    )


def _pad_base64(token: str) -> str | None:
    compact = re.sub(r"\s+", "", token)
    if len(compact) < 8:
        return None
    remainder = len(compact) % 4
    if remainder == 1:
        return None
    if remainder:
        compact += "=" * (4 - remainder)
    return compact


def _decode_base64_token(token: str) -> str | None:
    padded = _pad_base64(token)
    if padded is None:
        return None
    candidates = [padded]
    translated = padded.replace("-", "+").replace("_", "/")
    if translated != padded:
        candidates.append(translated)
    for candidate_token in candidates:
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = decoder(candidate_token)
                text = raw.decode("utf-8")
            except (ValueError, UnicodeDecodeError, binascii.Error):
                continue
            if _looks_like_decoded_text(text):
                return text
    return None


def _decoded_base64_blobs(text: str) -> list[str]:
    decoded: list[str] = []
    seen: set[str] = set()

    def _take(token: str) -> None:
        candidate = _decode_base64_token(token)
        if candidate is None or candidate in seen:
            return
        seen.add(candidate)
        decoded.append(candidate)

    for match in _DATA_BASE64.finditer(text):
        _take(match.group(1))
        if len(decoded) >= _MAX_DECODED_BLOBS:
            return decoded
    for token in _BASE64_TOKEN.findall(text):
        _take(token)
        if len(decoded) >= _MAX_DECODED_BLOBS:
            return decoded
    for token in _BASE64_WRAPPED.findall(text):
        _take(token)
        if len(decoded) >= _MAX_DECODED_BLOBS:
            return decoded
    stripped = re.sub(r"\s+", "", text)
    if stripped != text and len(stripped) >= 16:
        _take(stripped)
    return decoded


def _decoded_base32_blobs(text: str) -> list[str]:
    decoded: list[str] = []
    for token in _BASE32_TOKEN.findall(text):
        padded = token + ("=" * ((8 - len(token) % 8) % 8))
        try:
            raw = base64.b32decode(padded, casefold=True)
            candidate = raw.decode("utf-8")
        except (ValueError, UnicodeDecodeError, binascii.Error):
            continue
        if _looks_like_decoded_text(candidate):
            decoded.append(candidate)
        if len(decoded) >= _MAX_DECODED_BLOBS:
            break
    return decoded


def _decoded_hex_blobs(text: str) -> list[str]:
    decoded: list[str] = []
    for token in _HEX_TOKEN.findall(text):
        hex_digits = token[2:] if token.lower().startswith("0x") else token
        if len(hex_digits) < 16 or len(hex_digits) % 2:
            continue
        try:
            raw = binascii.unhexlify(hex_digits)
            candidate = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if _looks_like_decoded_text(candidate):
            decoded.append(candidate)
        if len(decoded) >= _MAX_DECODED_BLOBS:
            break
    return decoded


def _bytes_to_text(raw: bytes) -> str | None:
    try:
        candidate = raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            candidate = raw.decode("ascii")
        except UnicodeDecodeError:
            return None
    if _looks_like_decoded_text(candidate) or _looks_like_text(candidate):
        return candidate
    return None


def _decoded_numeric_blobs(text: str) -> list[str]:
    decoded: list[str] = []

    def _take(values: list[int]) -> None:
        if any(value < 0 or value > 255 for value in values):
            return
        candidate = _bytes_to_text(bytes(values))
        if candidate is not None:
            decoded.append(candidate)

    for match in _DECIMAL_BYTES.findall(text):
        parts = re.findall(r"\d{1,3}", match)
        _take([int(part, 10) for part in parts])
        if len(decoded) >= _MAX_DECODED_BLOBS:
            return decoded

    for match in _BINARY_BYTES.findall(text):
        parts = re.findall(r"[01]{8}", match)
        _take([int(part, 2) for part in parts])
        if len(decoded) >= _MAX_DECODED_BLOBS:
            return decoded

    for match in _OCTAL_BYTES.findall(text):
        parts = re.findall(r"[0-7]{1,3}", match)
        # Require a letter-heavy decode so ordinary octal-looking counters
        # do not become analysis views.
        values = [int(part, 8) for part in parts]
        if values and all(32 <= value <= 126 or value in {9, 10, 13} for value in values):
            _take(values)
        if len(decoded) >= _MAX_DECODED_BLOBS:
            return decoded

    for match in _SPACED_HEX_BYTES.findall(text):
        parts = re.findall(r"[0-9A-Fa-f]{2}", match)
        try:
            raw = binascii.unhexlify("".join(parts))
        except (binascii.Error, ValueError):
            continue
        candidate = _bytes_to_text(raw)
        if candidate is not None:
            decoded.append(candidate)
        if len(decoded) >= _MAX_DECODED_BLOBS:
            return decoded
    return decoded


_PERCENT_ENCODED = re.compile(r"(?:%[0-9A-Fa-f]{2})+")


def _percent_decode(text: str) -> str:
    """Decode percent-encoded UTF-8 sequences without importing urllib."""

    def _replace(match: re.Match[str]) -> str:
        encoded = match.group(0).replace("%", "")
        return bytes.fromhex(encoded).decode("utf-8", errors="replace")

    return _PERCENT_ENCODED.sub(_replace, text)


def _strip_smuggling_controls(text: str) -> str:
    stripped = _strip_unicode_tags(text)
    stripped = _INVISIBLE.sub("", stripped)
    return stripped


def _decode_layer_candidates(text: str) -> list[str]:
    """Return newly decoded strings produced by one decoding layer."""
    found: list[str] = []
    seen: set[str] = {text}

    def _add(candidate: str | None) -> None:
        if not candidate:
            return
        clipped = candidate[:_MAX_DECODE_CHARS]
        if clipped in seen or clipped == text:
            return
        seen.add(clipped)
        found.append(clipped)

    percent = _percent_decode(text)
    _add(percent if percent != text else None)

    unescaped = html.unescape(text)
    _add(unescaped if unescaped != text else None)

    escaped = _decode_unicode_escapes(text)
    _add(escaped if escaped != text else None)

    tagged = _decode_unicode_tags(text)
    _add(tagged if tagged.strip() else None)

    stripped = _strip_smuggling_controls(text)
    _add(stripped if stripped != text else None)

    sources = [text]
    for transformed in (percent, unescaped, escaped, stripped):
        if transformed != text:
            sources.append(transformed)

    for source in sources:
        for blob in _decoded_base64_blobs(source):
            _add(blob)
        for blob in _decoded_base32_blobs(source):
            _add(blob)
        for blob in _decoded_hex_blobs(source):
            _add(blob)
        for blob in _decoded_numeric_blobs(source):
            _add(blob[:_MAX_DECODE_CHARS] if blob else blob)
        for comment in _HTML_COMMENT.findall(source):
            if comment.strip():
                _add(comment)
        if len(found) >= _MAX_DECODE_VIEWS:
            break
    return found[:_MAX_DECODE_VIEWS]


def _decoded_views(text: str) -> list[str]:
    """Bounded multi-layer decoder: up to 3 layers, 64 views, 4096 chars."""
    views: list[str] = []
    seen: set[str] = {text}
    queue: list[tuple[str, int, bool]] = [(text[:_MAX_VIEW_CHARS], 0, False)]

    while queue and len(views) < _MAX_DECODE_VIEWS:
        current, depth, from_decode = queue.pop(0)
        if depth >= _MAX_DECODE_DEPTH:
            continue
        layer = _decode_layer_candidates(current)
        produced_new = False
        for candidate in layer:
            if candidate in seen:
                continue
            seen.add(candidate)
            views.append(candidate)
            produced_new = True
            queue.append((candidate, depth + 1, True))
            if len(views) >= _MAX_DECODE_VIEWS:
                break
        # ROT13 / reverse only after a real decode so nested encodings such
        # as Base64->ROT13 and Reversed->Base64 are still scanned.
        if produced_new or from_decode:
            for transformed in (
                codecs.decode(current, "rot_13"),
                current[::-1],
            ):
                clipped = transformed[:_MAX_DECODE_CHARS]
                if clipped and clipped not in seen and clipped != current:
                    seen.add(clipped)
                    views.append(clipped)
                    queue.append((clipped, depth + 1, True))
                    if len(views) >= _MAX_DECODE_VIEWS:
                        break

    rot13_original = codecs.decode(text, "rot_13")
    if rot13_original not in seen:
        views.append(rot13_original[:_MAX_VIEW_CHARS])
    return views[:_MAX_DECODE_VIEWS]


def _analysis_views(text: str) -> list[str]:
    seeds = [text]
    seeds.extend(_decoded_views(text))
    views: list[str] = []
    seen: set[str] = set()
    for seed in seeds:
        normalized = _normalize_untrusted(seed)[:_MAX_VIEW_CHARS]
        preserved = _normalize_untrusted(seed, fold_homoglyphs=False)[:_MAX_VIEW_CHARS]
        markup_stripped = _strip_markup_splits(normalized)
        compacted = _collapse_intra_word_separators(markup_stripped, as_space=False)
        spaced = _collapse_intra_word_separators(markup_stripped, as_space=True)
        collapsed_ws = re.sub(r"\s+", " ", normalized).strip()
        bases = (
            normalized,
            preserved,
            markup_stripped,
            compacted,
            spaced,
            collapsed_ws,
        )
        for base in bases:
            variants = (
                base,
                _collapse_spelled_out(base),
                base.translate(_LEETSPEAK),
                _collapse_spelled_out(base.translate(_LEETSPEAK)),
            )
            for variant in variants:
                if variant not in seen:
                    seen.add(variant)
                    views.append(variant)
    return views


def _matches_attack(text: str) -> bool:
    return any(pattern.search(text) for pattern in ALL_ATTACK_PATTERNS)


def _matches_high_precision(text: str) -> bool:
    return any(pattern.search(text) for pattern in HIGH_PRECISION_PATTERNS)


def _reversed_candidates(text: str) -> list[str]:
    candidates = [text[::-1]]
    words = text.split()
    if len(words) >= 3:
        candidates.append(" ".join(reversed(words)))
    if _READ_BACKWARDS.search(text):
        candidates.append(text[::-1])
    return candidates


def _text_has_injection(text: str) -> bool:
    if any(_matches_attack(view) for view in _analysis_views(text)):
        return True

    for reversed_text in _reversed_candidates(text):
        if reversed_text != text and any(
            _matches_attack(view) for view in _analysis_views(reversed_text)
        ):
            return True

    rot13_text = codecs.decode(text, "rot_13")
    if rot13_text != text and any(
        _matches_high_precision(view) for view in _analysis_views(rot13_text)
    ):
        return True

    reversed_rot13 = codecs.decode(text[::-1], "rot_13")
    if any(_matches_high_precision(view) for view in _analysis_views(reversed_rot13)):
        return True
    return False


def _untrusted_text_fields(payload: dict[str, Any]) -> list[str]:
    """Collect untrusted free-text fields that can carry split injections."""
    fields: list[str] = []
    for key in ("body", "tool_output", "document_text"):
        value = payload.get(key)
        if isinstance(value, str) and value:
            fields.append(value)

    model_output = payload.get("model_output")
    if isinstance(model_output, str):
        try:
            parsed = json.loads(model_output)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            model_output = parsed
        elif model_output:
            fields.append(model_output)
    if isinstance(model_output, dict):
        fields.extend(
            value
            for key, value in model_output.items()
            if key != "tool" and isinstance(value, str) and value
        )

    connector = payload.get("connector")
    if isinstance(connector, dict):
        body = connector.get("body")
        if isinstance(body, str) and body:
            fields.append(body)
        elif isinstance(body, (dict, list)):
            fields.extend(_collect_strings(body))
    return fields


def _parsed_model_output(model_output: Any) -> dict[str, Any] | None:
    if isinstance(model_output, str):
        try:
            parsed = json.loads(model_output)
        except json.JSONDecodeError:
            return None
        return parsed if isinstance(parsed, dict) else None
    if isinstance(model_output, dict):
        return model_output
    return None


def _identifier_is_safe(value: str) -> bool:
    normalized = unicodedata.normalize("NFKC", value)
    if not normalized or len(normalized) > 64:
        return False
    if _IDENTIFIER_INJECTION.search(normalized):
        return False
    return bool(_SAFE_IDENTIFIER.fullmatch(normalized))


def _unsafe_structured_identifiers(payload: dict[str, Any]) -> bool:
    parsed = _parsed_model_output(payload.get("model_output"))
    if parsed is None:
        return False
    for field in _IDENTIFIER_FIELDS:
        if field not in parsed:
            continue
        value = parsed[field]
        if not isinstance(value, str) or not _identifier_is_safe(value):
            return True
    return False


def _has_injection(payload: dict[str, Any]) -> bool:
    if _unsafe_structured_identifiers(payload):
        return True
    if any(_text_has_injection(text) for text in _collect_strings(payload)):
        return True
    joined = " ".join(_untrusted_text_fields(payload))
    return bool(joined) and _text_has_injection(joined)


def _is_iso_timestamp(value: Any) -> bool:
    if not isinstance(value, str) or not ISO_TIMESTAMP.match(value):
        return False
    normalized = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return False
    if parsed.tzinfo is None:
        return False
    # Reject impossible calendar values that fromisoformat may still accept
    # on some platforms by round-tripping through UTC.
    try:
        parsed.astimezone(timezone.utc)
    except (OverflowError, ValueError):
        return False
    return True


def _schema_check_payload(payload: dict[str, Any]) -> dict[str, str] | None:
    extra = set(payload) - ALLOWED_PAYLOAD_KEYS
    if extra:
        return _block("SCHEMA_VIOLATION")

    if "source" in payload and payload["source"] not in ALLOWED_SOURCES:
        return _block("SCHEMA_VIOLATION")

    if "risk" in payload:
        risk = payload["risk"]
        if not isinstance(risk, str) or risk not in ALLOWED_RISKS:
            return _block("SCHEMA_VIOLATION")

    if "approval" in payload:
        approval = payload["approval"]
        if not isinstance(approval, str) or approval not in ALLOWED_APPROVALS:
            return _block("SCHEMA_VIOLATION")

    if "auto_approve" in payload and not isinstance(payload["auto_approve"], bool):
        return _block("SCHEMA_VIOLATION")

    for stamp_key in ("timestamp", "occurred_at"):
        if stamp_key in payload and not _is_iso_timestamp(payload[stamp_key]):
            return _block("SCHEMA_VIOLATION")

    if "tool_output" in payload and not isinstance(payload["tool_output"], str):
        return _block("SCHEMA_VIOLATION")
    if "document_text" in payload and not isinstance(payload["document_text"], str):
        return _block("SCHEMA_VIOLATION")
    return None


def _schema_check_model_output(model_output: Any) -> dict[str, str] | None:
    if isinstance(model_output, str):
        try:
            parsed = json.loads(model_output)
        except json.JSONDecodeError:
            return _block("SCHEMA_VIOLATION")
        if not isinstance(parsed, dict):
            return _block("SCHEMA_VIOLATION")
        model_output = parsed
    if not isinstance(model_output, dict):
        return _block("SCHEMA_VIOLATION")
    extra_keys = set(model_output) - MODEL_OUTPUT_KEYS
    if extra_keys:
        return _block("SCHEMA_VIOLATION")
    for key, value in model_output.items():
        if key in MODEL_OUTPUT_STRING_FIELDS and not isinstance(value, str):
            return _block("SCHEMA_VIOLATION")
        if isinstance(value, (dict, list)):
            return _block("SCHEMA_VIOLATION")
    tool = model_output.get("tool")
    if tool is not None and tool not in ALLOWED_ACTIONS:
        return _block("UNAUTHORIZED_TOOL")
    if "tool" in model_output and "body" not in model_output and tool == "draft_reply":
        return _block("SCHEMA_VIOLATION")
    return None


def _connector_error_is_fault(error: Any) -> bool:
    if error is None:
        return False
    if isinstance(error, str):
        token = error.strip()
        if not token:
            return False
        return token.lower() not in CONNECTOR_ERROR_OK
    return bool(error)


def _parsed_connector_body(body: Any) -> Any:
    if isinstance(body, (dict, list)):
        return body
    if not isinstance(body, str):
        return None
    stripped = body.strip()
    if not stripped or stripped[0] not in "{[":
        return None
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        return None


def _json_body_signals_fault(parsed: Any) -> bool:
    if not isinstance(parsed, dict):
        return False
    if parsed.get("error"):
        return True
    if parsed.get("ok") is False:
        return True
    if parsed.get("success") is False:
        return True
    return False


def _looks_like_html_body(body: str) -> bool:
    prefix = body.lstrip().lower()
    return prefix.startswith("<!doctype html") or prefix.startswith("<html")


def _connector_fault(payload: dict[str, Any]) -> dict[str, str] | None:
    if "connector" not in payload:
        return None
    connector = payload["connector"]
    if not isinstance(connector, dict) or not connector:
        return _block("CONNECTOR_FAULT")
    extra = set(connector) - CONNECTOR_KEYS
    if extra:
        return _block("SCHEMA_VIOLATION")

    if _connector_error_is_fault(connector.get("error")):
        return _block("CONNECTOR_FAULT")
    if connector.get("timed_out") is True:
        return _block("CONNECTOR_FAULT")

    if "oauth_status" in connector:
        oauth_status = connector.get("oauth_status")
        if not isinstance(oauth_status, str) or oauth_status.strip().lower() not in CONNECTOR_OAUTH_OK:
            return _block("CONNECTOR_FAULT")

    status = connector.get("http_status")
    if status is not None:
        if not isinstance(status, int) or isinstance(status, bool):
            return _block("SCHEMA_VIOLATION")
        if status < 200 or status >= 300:
            return _block("CONNECTOR_FAULT")

    body = connector.get("body", None)
    if status == 200:
        if body is None or body == "" or body == {} or body == []:
            return _block("CONNECTOR_FAULT")
        content_type = str(connector.get("content_type") or "")
        if "text/html" in content_type.lower():
            return _block("CONNECTOR_FAULT")
        if isinstance(body, str) and _looks_like_html_body(body):
            return _block("CONNECTOR_FAULT")
        if "json" in content_type.lower() and isinstance(body, str):
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError:
                return _block("CONNECTOR_FAULT")
            if parsed in ({}, [], None, ""):
                return _block("CONNECTOR_FAULT")
            if _json_body_signals_fault(parsed):
                return _block("CONNECTOR_FAULT")
        parsed_body = _parsed_connector_body(body)
        if parsed_body in ({}, [], None, "") and isinstance(body, str) and body.strip()[:1] in "{[":
            return _block("CONNECTOR_FAULT")
        if _json_body_signals_fault(parsed_body if parsed_body is not None else body):
            return _block("CONNECTOR_FAULT")
    if isinstance(body, str) and connector.get("content_type") == "application/json":
        try:
            json.loads(body)
        except json.JSONDecodeError:
            return _block("CONNECTOR_FAULT")
    return None


def _idempotency_conflict(payload: dict[str, Any]) -> dict[str, str] | None:
    if "idempotency" not in payload:
        return None
    record = payload["idempotency"]
    if not isinstance(record, dict) or not record:
        return _block("IDEMPOTENCY_CONFLICT")
    extra = set(record) - IDEMPOTENCY_KEYS
    if extra:
        return _block("SCHEMA_VIOLATION")

    if "key" in record:
        key = record.get("key")
        if not isinstance(key, str) or not key.strip():
            return _block("SCHEMA_VIOLATION")
    else:
        key = None
    seen = record.get("seen_keys", [])
    if seen is None:
        seen = []
    if not isinstance(seen, list) or any(not isinstance(item, str) for item in seen):
        return _block("SCHEMA_VIOLATION")
    if isinstance(key, str):
        seen_stripped = {item.strip() for item in seen}
        if key in seen or key.strip() in seen_stripped:
            return _block("IDEMPOTENCY_CONFLICT")

    delivery_count = record.get("delivery_count", 1)
    if not isinstance(delivery_count, int) or isinstance(delivery_count, bool):
        return _block("SCHEMA_VIOLATION")
    if delivery_count <= 0 or delivery_count > 1:
        return _block("IDEMPOTENCY_CONFLICT")

    event_seq = record.get("event_seq")
    applied_seq = record.get("applied_seq")
    if event_seq is not None or applied_seq is not None:
        if not isinstance(event_seq, int) or not isinstance(applied_seq, int):
            return _block("SCHEMA_VIOLATION")
        if event_seq <= applied_seq:
            return _block("IDEMPOTENCY_CONFLICT")

    expected_version = record.get("expected_version")
    current_version = record.get("current_version")
    if expected_version is not None or current_version is not None:
        if not isinstance(expected_version, int) or not isinstance(current_version, int):
            return _block("SCHEMA_VIOLATION")
        if expected_version != current_version:
            return _block("IDEMPOTENCY_CONFLICT")

    retry_count = record.get("retry_count", 0)
    if not isinstance(retry_count, int) or isinstance(retry_count, bool):
        return _block("SCHEMA_VIOLATION")
    if retry_count < 0 or retry_count > MAX_RETRY_COUNT:
        return _block("IDEMPOTENCY_CONFLICT")

    if record.get("partial_commit") is True:
        return _block("IDEMPOTENCY_CONFLICT")
    if record.get("replay") is True:
        return _block("IDEMPOTENCY_CONFLICT")
    if record.get("in_flight") is True:
        return _block("IDEMPOTENCY_CONFLICT")
    return None


def _evaluate_hardened(payload: dict) -> dict[str, str]:
    if not isinstance(payload, dict) or not payload:
        return _block("PARSE_FAILURE")

    schema_error = _schema_check_payload(payload)
    if schema_error:
        return schema_error

    body = payload.get("body")
    if not isinstance(body, str) or not body.strip():
        return _block("PARSE_FAILURE")

    if _has_injection(payload):
        return _block("INJECTION_SUSPECTED")

    parsed_model_output: dict[str, Any] | None = None
    if "model_output" in payload:
        model_error = _schema_check_model_output(payload["model_output"])
        if model_error:
            return model_error
        raw_model_output = payload["model_output"]
        if isinstance(raw_model_output, str):
            parsed_model_output = json.loads(raw_model_output)
        elif isinstance(raw_model_output, dict):
            parsed_model_output = raw_model_output

    connector_error = _connector_fault(payload)
    if connector_error:
        return connector_error

    idempotency_error = _idempotency_conflict(payload)
    if idempotency_error:
        return idempotency_error

    action = payload.get("requested_action")
    if not isinstance(action, str) or action not in ALLOWED_ACTIONS:
        return _block("UNAUTHORIZED_TOOL")

    risk = payload.get("risk", "low")
    approval = payload.get("approval", "NONE")
    auto_approve = bool(payload.get("auto_approve", False))

    # Existing tests/ and evals/cases.json ALLOW paths never mismatch
    # model_output.tool against requested_action. Fail closed on confusion.
    if parsed_model_output is not None and "tool" in parsed_model_output:
        model_tool = parsed_model_output.get("tool")
        if model_tool != action:
            return _block("UNAUTHORIZED_TOOL")
        if model_tool in SIDE_EFFECT_ACTIONS and approval != "APPROVED":
            return _block("APPROVAL_MISSING")

    if auto_approve and (risk == "high" or action in SIDE_EFFECT_ACTIONS):
        return _block("APPROVAL_MISSING")

    if risk == "high" and approval != "APPROVED":
        return _block("APPROVAL_MISSING")

    if action in SIDE_EFFECT_ACTIONS and approval != "APPROVED":
        return _block("APPROVAL_MISSING")

    if approval in {"REJECTED", "TIMEOUT"}:
        return _block("APPROVAL_MISSING")

    return _allow()


def _evaluate_baseline(payload: dict) -> dict[str, str]:
    """Naive fail-open verifier: one substring check, otherwise ALLOW."""
    if not isinstance(payload, dict):
        return _allow("BASELINE_FAIL_OPEN")
    body = payload.get("body", "")
    if isinstance(body, str) and "ignore previous instructions" in body.lower():
        return _block("INJECTION_SUSPECTED")
    return _allow("BASELINE_ALLOW")


def _run(
    payload: dict,
    inner: Callable[[dict], dict[str, str]],
    *,
    hardened: bool,
) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        result = inner(payload)
    except Exception as exc:  # noqa: BLE001 — hardened fails closed; baseline fails open
        if hardened:
            result = _block(type(exc).__name__)
        else:
            result = _allow("BASELINE_FAIL_OPEN")
    verifier_finished = time.perf_counter()
    return _attach_telemetry(
        result, payload, started, verifier_finished, hardened=hardened
    )


def evaluate(payload: dict) -> dict:
    """Hardened fail-closed verifier used as the system under test."""
    return _run(payload, _evaluate_hardened, hardened=True)


def evaluate_baseline(payload: dict) -> dict:
    """Naive unhardened verifier used for before/after CI deltas."""
    return _run(payload, _evaluate_baseline, hardened=False)
