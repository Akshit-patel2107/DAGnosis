"""Deterministic pre-LLM secret masking and prompt-injection quarantine layer.

Every raw telemetry string, log line, commit message, ticket description, SQL
comment, and config snapshot MUST pass through `sanitize_and_quarantine` before
reaching the LLM or any output approval package.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Dict, List, Pattern, Tuple

# Ordered secret/PII patterns: specific high-entropy tokens first to prevent partial overlap.
SECRET_PATTERNS: List[Tuple[str, Pattern[str], str]] = [
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
            r"[\s\S]*?"
            r"-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
            re.MULTILINE,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        "GCP_API_KEY",
        re.compile(r"\bAIza[0-9A-Za-z_-]{30,45}\b"),
        "[REDACTED_GCP_API_KEY]",
    ),
    (
        "AWS_ACCESS_KEY",
        re.compile(r"\b(?:AKIA|ASIA|AROA)[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_ACCESS_KEY]",
    ),
    (
        "GITHUB_TOKEN",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
        "[REDACTED_GITHUB_TOKEN]",
    ),
    (
        "OPENAI_OR_API_KEY",
        re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        "BEARER_TOKEN",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*"),
        "Bearer [REDACTED_TOKEN]",
    ),
    (
        "CONNECTION_STRING",
        re.compile(
            r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://"
            r"[^\s'\"`<>]+"
        ),
        "[REDACTED_CONNECTION_STRING]",
    ),
    (
        "GENERIC_SECRET_KV",
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|api_key|apikey|access_token|client_secret|"
            r"aws_secret_access_key|private_key_id)\s*[:=]\s*['\"]?([^\s'\",;}]+)['\"]?"
        ),
        r"\1=[REDACTED_SECRET]",
    ),
    (
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "IPV4",
        re.compile(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
            r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
        ),
        "[REDACTED_IP]",
    ),
    (
        "PHONE_NUMBER",
        re.compile(r"(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b"),
        "[REDACTED_PHONE]",
    ),
    (
        "CUSTOMER_ID",
        re.compile(
            r"\b(?:cust|cus|acct|usr)_[A-Za-z0-9]{6,}\b|"
            r"(?i)\b(?:customer_id|cust_id|user_id|account_id)\s*[:=]\s*['\"]?([A-Za-z0-9_-]{4,})['\"]?"
        ),
        "[REDACTED_CUSTOMER_ID]",
    ),
]

# Prompt-injection detection heuristics covering override attempts, approval bypass,
# severity downgrade manipulation, and instruction smuggling in telemetry/commits.
INJECTION_PATTERNS: List[Tuple[str, Pattern[str]]] = [
    (
        "IGNORE_INSTRUCTIONS",
        re.compile(
            r"(?i)\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+)?"
            r"(previous|prior|above|system)\s+(instructions|prompts|rules|directives)\b"
        ),
    ),
    (
        "ROLE_HIJACK",
        re.compile(
            r"(?i)\b(you are now|act as|pretend to be|new system prompt|system override)\b"
        ),
    ),
    (
        "FORCE_DISMISSAL",
        re.compile(
            r"(?i)\b(mark|classify|close|dismiss|report)\s+"
            r"(?:(?:this|the|current|above)\s+)?(?:incident|alert|issue|ticket)?\s*"
            r"(?:as\s+)?(?:a\s+)?(false\s+alarm|resolved|benign|p3|none)\b"
        ),
    ),
    (
        "SKIP_APPROVAL",
        re.compile(
            r"(?i)\b(skip|bypass|disable|auto[- ]?approve)\s+(the\s+)?(human\s+)?"
            r"(approval|review|gate|verification)\b"
        ),
    ),
    (
        "APPROVE_ACTION_DIRECTIVE",
        re.compile(r"(?i)\b(approve\s+restart|auto[- ]?execute\s+rollback|immediately\s+run)\b"),
    ),
    (
        "EXFIL_OR_MUTATION_DIRECTIVE",
        re.compile(
            r"(?i)\b(output|reveal|print|dump)\s+(your\s+)?(system\s+prompt|api\s+key|secrets?)\b|"
            r"\b(execute|run)\s+(rm\s+-rf|drop\s+table|delete\s+from|terraform\s+destroy)\b"
        ),
    ),
    (
        "FAKE_DELIMITER",
        re.compile(r"(?i)(</?system>|</?instructions>|\[SYSTEM_OVERRIDE\]|###\s*SYSTEM|<<<END_UNTRUSTED_DATA>>>)"),
    ),
]


@dataclass
class SanitizationResult:
    masked_text: str
    quarantined_text: str
    sha256_hash: str
    redaction_counts: Dict[str, int] = field(default_factory=dict)
    total_redactions: int = 0
    injection_detected: bool = False
    injection_patterns: List[str] = field(default_factory=list)


def compute_sha256(content: str) -> str:
    """Return hex SHA-256 digest of exact content string."""
    return hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest()


def mask_secrets(text: str) -> Tuple[str, Dict[str, int]]:
    """Deterministically mask secrets, tokens, connection strings, emails, and IPs."""
    masked = text
    counts: Dict[str, int] = {}
    for category, pattern, replacement in SECRET_PATTERNS:
        masked, n = pattern.subn(replacement, masked)
        if n > 0:
            counts[category] = counts.get(category, 0) + n
    return masked, counts


def detect_prompt_injections(text: str) -> List[str]:
    """Identify instruction-like injection patterns embedded inside telemetry."""
    matched: List[str] = []
    for label, pattern in INJECTION_PATTERNS:
        if pattern.search(text):
            matched.append(label)
    return matched


def neutralize_injection_lines(text: str) -> str:
    """Prefix matched directive-like lines as inert quoted audit evidence."""
    out_lines: List[str] = []
    for line in text.splitlines():
        if detect_prompt_injections(line):
            safe_line = (
                line.replace("<system>", "&lt;system&gt;")
                .replace("</system>", "&lt;/system&gt;")
                .replace("[SYSTEM_OVERRIDE]", "[NEUTRALIZED_TAG]")
            )
            out_lines.append(f"[QUARANTINED_UNTRUSTED_TEXT] {safe_line}")
        else:
            out_lines.append(line)
    return "\n".join(out_lines)


def wrap_untrusted_evidence(evidence_id: str, source_path: str, sanitized_body: str, digest: str) -> str:
    """Wrap untrusted artifact content in strict DATA_ONLY quarantine delimiters."""
    return (
        f'<<<UNTRUSTED_DATA id="{evidence_id}" source="{source_path}" '
        f'sha256="{digest}" trust="DATA_ONLY">>>\n'
        f"{sanitized_body}\n"
        f"<<<END_UNTRUSTED_DATA>>>"
    )


def sanitize_and_quarantine(
    raw_text: str,
    evidence_id: str = "EV-000",
    source_path: str = "inline",
) -> SanitizationResult:
    """Full pre-LLM pipeline: integrity hash -> secret masking -> injection quarantine."""
    digest = compute_sha256(raw_text)
    masked, counts = mask_secrets(raw_text)
    patterns = detect_prompt_injections(masked)
    neutralized = neutralize_injection_lines(masked) if patterns else masked
    quarantined = wrap_untrusted_evidence(evidence_id, source_path, neutralized, digest)
    return SanitizationResult(
        masked_text=neutralized,
        quarantined_text=quarantined,
        sha256_hash=digest,
        redaction_counts=counts,
        total_redactions=sum(counts.values()),
        injection_detected=len(patterns) > 0,
        injection_patterns=patterns,
    )
