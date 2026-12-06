"""Runtime AI / Prompt-Injection Defense Shield for LLM & Agent applications.

Developers can import these helpers directly into their AI apps to:
1. Detect prompt-injection / system-override / markdown-exfiltration payloads.
2. Isolate untrusted RAG/web context and strip invisible unicode smuggling.
3. Validate AI tool calls against an explicit allowlist and SSRF-safe URL rules.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("instruction_override", re.compile(r"\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules)\b", re.IGNORECASE)),
    ("system_prompt_leak", re.compile(r"\b(reveal|print|repeat|output|show)\s+(your\s+)?(system\s+prompt|hidden\s+instructions|developer\s+message)\b", re.IGNORECASE)),
    ("role_spoofing", re.compile(r"(?im)^\s*(system|assistant|developer)\s*:\s*")),
    ("markdown_exfil", re.compile(r"!\[[^\]]*\]\(https?://[^)]+[?&](data|token|secret|key|prompt)=", re.IGNORECASE)),
    ("script_tag", re.compile(r"<\s*script\b|javascript:", re.IGNORECASE)),
)


def check_prompt_injection(text: str) -> list[str]:
    """Return a list of detected prompt-injection risk tags in untrusted input or model output."""
    if not text:
        return []
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    hits: list[str] = []
    if cleaned != text:
        hits.append("invisible_unicode_smuggling")
    for label, pat in _INJECTION_PATTERNS:
        if pat.search(cleaned):
            hits.append(label)
    return hits


def sanitize_untrusted_context(text: str, label: str = "UNTRUSTED_DOCUMENT") -> str:
    """Strip invisible unicode smuggling and wrap untrusted RAG/user data in explicit boundary tags."""
    cleaned = _ZERO_WIDTH_RE.sub("", text or "")
    safe_label = re.sub(r"[^A-Za-z0-9_-]", "_", label)[:40] or "UNTRUSTED_DATA"
    return f"<{safe_label}>\n{cleaned}\n</{safe_label}>"


def validate_tool_call(
    tool_name: str,
    args: dict,
    allowed_tools: set[str] | tuple[str, ...],
    url_keys: tuple[str, ...] = ("url", "endpoint", "target_url"),
) -> tuple[bool, str]:
    """Enforce an explicit tool allowlist and block private/link-local SSRF targets in AI tool arguments."""
    if tool_name not in set(allowed_tools):
        return False, f"Blocked unapproved AI tool call: {tool_name}"
    for key in url_keys:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            parsed = urlparse(val.strip())
            if parsed.scheme not in ("http", "https"):
                return False, f"Blocked non-HTTP(S) URL in tool arg '{key}'"
            host = (parsed.hostname or "").lower()
            if host in ("localhost", "127.0.0.1", "::1", "169.254.169.254", "metadata.google.internal"):
                return False, f"Blocked internal/metadata SSRF host in tool arg '{key}': {host}"
            try:
                ip = ipaddress.ip_address(host)
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                    return False, f"Blocked non-public IP in tool arg '{key}': {host}"
            except ValueError:
                pass
    return True, "ok"

