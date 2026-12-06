"""Optional AI-assisted authorization review with 2-layer Multi-LLM Consensus (Gemini + Groq)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

import httpx

from vibegate.config import Config
from vibegate.models import AI_CANDIDATE, CATEGORIES, CONFIDENCES, SEVERITIES, Finding
from vibegate.scanners.base import ScanTarget

ROUTE_HINTS = re.compile(
    r"(@app\.route|@router\.|@bp\.route|app\.(get|post|put|patch|delete)\(|"
    r"router\.(get|post|put|patch|delete)\(|def\s+(get|post|put|delete|update|remove)_|"
    r"login_required|current_user|session\[|Authorization|Bearer|SELECT\s+.+\s+FROM|"
    r"WHERE\s+id\s*=|order_id|user_id|account_id|/api/)",
    re.IGNORECASE,
)

# Pre-redaction patterns so secrets are stripped even when AI runs concurrently with Gitleaks
SECRET_LINE_HINTS = re.compile(
    r"(ghp_[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{20,}|"
    r"(?:API_KEY|SECRET_KEY|TOKEN|PASSWORD|PRIVATE_KEY)\s*=\s*['\"][^'\"]{10,}['\"])"
)

CODE_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rb", ".java", ".php", ".cs", ".sql", ".sh", ".yml", ".yaml", ".html"}
LLM_CALL_TIMEOUT = 15.0


@dataclass
class AIProvider:
    name: str
    kind: str  # gemini | openai_compat | anthropic
    api_key: str
    model: str
    url: str = ""


_OPENAI_COMPAT_SPECS = (
    ("GROQ", "groq", "https://api.groq.com/openai/v1/chat/completions", "openai/gpt-oss-120b"),
    ("OPENAI", "openai", "https://api.openai.com/v1/chat/completions", "gpt-4o-mini"),
    ("OPENROUTER", "openrouter", "https://openrouter.ai/api/v1/chat/completions", "openai/gpt-4o-mini"),
    ("MISTRAL", "mistral", "https://api.mistral.ai/v1/chat/completions", "mistral-small-latest"),
    ("DEEPSEEK", "deepseek", "https://api.deepseek.com/v1/chat/completions", "deepseek-chat"),
    ("TOGETHER", "together", "https://api.together.xyz/v1/chat/completions", "meta-llama/Llama-3.3-70B-Instruct-Turbo"),
    ("XAI", "xai", "https://api.x.ai/v1/chat/completions", "grok-2-latest"),
)


def _collect_env_keys(prefix: str) -> list[str]:
    """Collect single, comma-separated (<PREFIX>_API_KEYS), and numbered (<PREFIX>_API_KEY_1..N) keys."""
    keys: list[str] = []
    single = os.environ.get(f"{prefix}_API_KEY", "").strip()
    if single:
        keys.append(single)
    multi = os.environ.get(f"{prefix}_API_KEYS", "").strip()
    if multi:
        keys.extend(k.strip() for k in multi.split(",") if k.strip())
    numbered: list[tuple[int, str]] = []
    pat = re.compile(rf"^{re.escape(prefix)}_API_KEY_(\d+)$")
    for env_name, env_val in os.environ.items():
        m = pat.match(env_name)
        if m and env_val.strip():
            numbered.append((int(m.group(1)), env_val.strip()))
    for _, val in sorted(numbered, key=lambda x: x[0]):
        keys.append(val)
    # Preserve order while deduplicating identical keys
    seen: set[str] = set()
    out: list[str] = []
    for k in keys:
        if k not in seen:
            seen.add(k)
            out.append(k)
    return out


def discover_ai_providers(cfg: Config) -> list[AIProvider]:
    """Discover all configured AI API keys (1, 2, 10, 25, or 100+) from environment variables."""
    providers: list[AIProvider] = []

    gemini_keys = _collect_env_keys("GEMINI")
    for idx, key in enumerate(gemini_keys, 1):
        name = "gemini" if idx == 1 else f"gemini_{idx}"
        providers.append(AIProvider(name=name, kind="gemini", api_key=key, model=cfg.ai_model))

    for prefix, slug, default_url, default_model in _OPENAI_COMPAT_SPECS:
        model_override = cfg.groq_model if prefix == "GROQ" else os.environ.get(f"{prefix}_MODEL", "").strip() or default_model
        url_override = os.environ.get(f"{prefix}_BASE_URL", "").strip() or default_url
        keys = _collect_env_keys(prefix)
        for idx, key in enumerate(keys, 1):
            name = slug if idx == 1 else f"{slug}_{idx}"
            providers.append(AIProvider(name=name, kind="openai_compat", api_key=key, model=model_override, url=url_override))

    anthropic_keys = _collect_env_keys("ANTHROPIC")
    anthropic_model = os.environ.get("ANTHROPIC_MODEL", "").strip() or "claude-3-5-haiku-latest"
    for idx, key in enumerate(anthropic_keys, 1):
        name = "anthropic" if idx == 1 else f"anthropic_{idx}"
        providers.append(
            AIProvider(
                name=name,
                kind="anthropic",
                api_key=key,
                model=anthropic_model,
                url="https://api.anthropic.com/v1/messages",
            )
        )

    # Custom OpenAI-compatible endpoints: CUSTOM_AI_KEY_1..N + CUSTOM_AI_URL_1..N
    custom_pat = re.compile(r"^CUSTOM_AI_KEY_(\d+)$")
    custom_idxs = sorted(int(m.group(1)) for k in os.environ if (m := custom_pat.match(k)) and os.environ[k].strip())
    for idx in custom_idxs:
        key = os.environ.get(f"CUSTOM_AI_KEY_{idx}", "").strip()
        url = os.environ.get(f"CUSTOM_AI_URL_{idx}", "").strip()
        model = os.environ.get(f"CUSTOM_AI_MODEL_{idx}", "").strip() or "gpt-4o-mini"
        if key and url:
            providers.append(AIProvider(name=f"custom_{idx}", kind="openai_compat", api_key=key, model=model, url=url))

    return providers


@dataclass
class AIReviewResult:
    status: str  # ok | skipped | unavailable | timeout | error
    findings: list[Finding]
    message: str = ""
    duration_ms: int = 0
    consensus_status: str = "single"  # 2/2_safe | 2/2_vulnerable | debate_resolved | single_fallback | single
    reasoning_trace: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "message": self.message,
            "duration_ms": self.duration_ms,
            "finding_count": len(self.findings),
            "consensus_status": self.consensus_status,
            "reasoning_trace": self.reasoning_trace,
        }


def _is_candidate_file(rel: str, content: str) -> bool:
    norm = rel.replace("\\", "/").lower()
    _, ext = os.path.splitext(norm)
    if ext not in CODE_EXTENSIONS:
        return False
    if norm.startswith("tests/") or "/tests/" in norm or norm.endswith("_test.py") or ".test." in norm:
        return False
    if norm.endswith((".min.js", ".min.css")) or any(
        seg in norm for seg in ("/vendor/", "/node_modules/", "/dist/", "/build/", "/.venv/")
    ):
        return False
    return bool(content.strip())


def _redact_secret_lines(content: str, secret_lines: set[int]) -> str:
    out = []
    for idx, line in enumerate(content.splitlines(), 1):
        if idx in secret_lines or SECRET_LINE_HINTS.search(line):
            out.append("[REDACTED: potential secret]")
        else:
            out.append(line)
    return "\n".join(out)


def _select_batches(target: ScanTarget, secret_findings: list[Finding], cfg: Config) -> list[list[tuple[str, str]]]:
    """Group all candidate code files into prompt-sized batches so no file is dropped."""
    secrets_by_file: dict[str, set[int]] = {}
    for f in secret_findings:
        if f.category == "secret" and f.start_line:
            secrets_by_file.setdefault(f.file, set()).update(range(f.start_line, max(f.start_line, f.end_line) + 1))

    # Prioritize route/auth/DB-relevant files first, then include all other code files
    ordered = sorted(
        target.files,
        key=lambda r: (0 if ROUTE_HINTS.search(target.read(r)) else 1, r),
    )

    max_files_per_batch = max(1, cfg.ai_max_files)
    max_chars_per_batch = max(1000, cfg.ai_max_chars)
    candidate_files = [
        rel
        for rel in ordered
        if (raw := target.read(rel)).strip() and _is_candidate_file(rel, raw)
    ]
    if not candidate_files:
        return []

    batches: list[list[tuple[str, str]]] = []
    remaining_files = candidate_files
    if len(candidate_files) >= 2 and "hosted_site_snapshot.html" not in candidate_files:
        from vibegate.slicer import build_connected_slices

        slices, standalone = build_connected_slices(
            target,
            candidate_files,
            max_chars_per_slice=max(max_chars_per_batch, 16000),
        )
        for sl in slices:
            redacted_snippets: list[tuple[str, str]] = []
            for label, body in sl.snippets:
                clean_rel = label.split(" (ROLE:", 1)[0]
                redacted = _redact_secret_lines(body, secrets_by_file.get(clean_rel, set()))
                redacted_snippets.append((label, redacted))
            if redacted_snippets:
                batches.append(redacted_snippets)
        remaining_files = standalone

    current_batch: list[tuple[str, str]] = []
    current_chars = 0

    for rel in remaining_files:
        raw = target.read(rel)
        redacted = _redact_secret_lines(raw, secrets_by_file.get(rel, set()))
        numbered = "\n".join(f"{i}: {ln}" for i, ln in enumerate(redacted.splitlines(), 1))
        if len(numbered) > max_chars_per_batch:
            numbered = numbered[:max_chars_per_batch] + "\n... [truncated]"

        if current_batch and (len(current_batch) >= max_files_per_batch or current_chars + len(numbered) > max_chars_per_batch):
            batches.append(current_batch)
            current_batch = []
            current_chars = 0

        current_batch.append((rel, numbered))
        current_chars += len(numbered)

    if current_batch:
        batches.append(current_batch)
    return batches


def _select_context(target: ScanTarget, secret_findings: list[Finding], cfg: Config) -> list[tuple[str, str]]:
    batches = _select_batches(target, secret_findings, cfg)
    return batches[0] if batches else []


def _build_prompt(snippets: list[tuple[str, str]], stack_guidance: str = "") -> str:
    files_block = "\n\n".join(f"=== FILE: {rel} ===\n{body}" for rel, body in snippets)
    stack_section = f"\nFRAMEWORK / STACK CONTEXT:\n{stack_guidance}\n" if stack_guidance else ""
    return (
        "You are an expert application security reviewer. Complete ALL 5 security tasks below thoroughly — "
        "do not skip any category:\n"
        f"{stack_section}"
        "TASK 1 (BOLA / IDOR & Cross-Tenant Access Control — CWE-639): Check every route, controller, service, and query "
        "for Broken Object Level Authorization (BOLA/IDOR): verify whether object fetches, updates, deletes, and bulk exports "
        "scope queries by authenticated `tenant_id`, `org_id`, or `owner_id`, not just an attacker-supplied resource ID.\n"
        "TASK 2 (TOCTOU / Race Conditions — CWE-367): Check financial, credit, balance, coupon, inventory, and refund flows "
        "for non-atomic read-modify-write / check-then-act patterns outside atomic DB transactions or row-level locks "
        "(`with_for_update()`, `SELECT ... FOR UPDATE`, atomic conditional `UPDATE ... WHERE balance >= amount`).\n"
        "TASK 3 (Mass Assignment / BOPLA — CWE-915): Check whether raw request JSON/body (`**request.json`, `Model(**payload)`, "
        "`Object.assign(user, req.body)`) can bind privileged attributes (`role`, `is_admin`, `plan`, `price`, `subscription_status`, `verified`).\n"
        "TASK 4 (Auth, Crypto, Webhook & Injection Bypasses — CWE-347 / CWE-287): Check for missing HMAC/Stripe/GitHub webhook "
        "signature verification (or non-constant-time comparison instead of `hmac.compare_digest`), JWT `alg=none` / "
        "`verify_signature=False` / unverified `jwt.decode`, hardcoded signing secrets, SQLi, SSTI, SSRF, and unsafe deserialization.\n"
        "TASK 5 (Novel / Zero-Day Logic, Fail-Open & Safety-Critical Flaws): Look beyond known patterns for novel zero-day bugs "
        "in custom code: fail-open auth/validation (`except: return True`), missing state-machine checks, integer/precision/unit errors "
        "in financial or safety-critical calculations, and missing rate limits on OTP/reset/auth flows — ONLY if directly proven by the lines.\n"
        "TASK 6 (Execution Path, Impact, Access & Fix): Trace cross-file `execution_path`, state `impact`, `access_example`, "
        "and a concrete `remediation` + `exact_fix` (plus `patch_old`/`patch_new` when safe).\n"
        "Rules:\n"
        "- Inspect EVERY provided file and EVERY function/route/line from top to bottom.\n"
        "- Do NOT stop after finding an issue in one file — list ALL distinct vulnerabilities and serious bugs across ALL provided files.\n"
        "- Only report genuine, concrete vulnerabilities or bugs actually present in the provided lines; never guess or invent issues.\n"
        "- If evidence is missing or uncertain, state 'Not confirmed' / 'The scan confirms this condition but cannot determine its underlying cause' rather than guessing.\n"
        "- In `reasoning`, cite the specific files, functions/routes, and checks you observed.\n"
        "- Return ONLY a strict JSON object with keys:\n"
        '  {"is_vulnerable": bool, "findings": [...], "reasoning": "2-3 sentence grounded explanation"}\n'
        "- Each finding object in findings must have:\n"
        "  file (string), start_line (int), end_line (int),\n"
        "  category (one of: bola_idor, toctou_race, mass_assignment, auth_webhook_bypass, access_control, injection, secret, bug, other),\n"
        "  cwe (string, e.g. CWE-639), confidence (HIGH|MEDIUM|LOW),\n"
        "  execution_path (ordered list of 'file:line' strings tracing cross-file flow),\n"
        "  title (string), evidence (exact code quote from the file), explanation (1-2 sentences),\n"
        "  impact (1 sentence on the real-world threat in this code), remediation (1-2 sentences),\n"
        "  exact_fix (minimal concrete code patch referencing actual symbols),\n"
        "  access_example (short 1-line example of how an attacker accesses/exploits it, e.g. \"?id=1' OR '1'='1' --\" or \"GET /api/user/2 without auth\"),\n"
        "  patch_old (optional exact existing line(s) to replace), patch_new (optional replacement line(s)).\n"
        "- If the code has no security vulnerabilities or serious bugs, set is_vulnerable=false and findings=[].\n\n"
        f"{files_block}"
    )


def _build_judge_prompt(
    snippets: list[tuple[str, str]],
    gemini_verdict: tuple[bool, list[Finding], str],
    groq_verdict: tuple[bool, list[Finding], str],
) -> str:
    files_block = "\n\n".join(f"=== FILE: {rel} ===\n{body}" for rel, body in snippets)
    g_vuln, g_findings, g_reason = gemini_verdict
    q_vuln, q_findings, q_reason = groq_verdict
    return (
        "You are the final Security Judge resolving a disagreement between two AI security reviewers.\n"
        f"Layer 1 (Gemini) verdict: is_vulnerable={g_vuln}, findings={len(g_findings)}\n"
        f"Layer 1 reasoning: {g_reason}\n\n"
        f"Layer 2 (Groq) verdict: is_vulnerable={q_vuln}, findings={len(q_findings)}\n"
        f"Layer 2 reasoning: {q_reason}\n\n"
        "Review the code carefully and issue the authoritative tie-breaker verdict.\n"
        "Return ONLY a strict JSON object:\n"
        '{"is_vulnerable": bool, "findings": [...], "reasoning": "2-3 sentence tie-breaker explanation"}\n\n'
        f"{files_block}"
    )


def _resolve_valid_file(raw_file: str, valid_files: set[str]) -> str | None:
    rel = raw_file.split(" (ROLE:", 1)[0].strip().lstrip("./")
    if rel in valid_files:
        return rel
    if raw_file.strip() in valid_files:
        return raw_file.strip()
    matches = [vf for vf in valid_files if vf == rel or vf.endswith("/" + rel) or os.path.basename(vf) == rel]
    if len(matches) == 1:
        return matches[0]
    return None


def _evidence_matches_file(evidence: str, file_text: str) -> bool:
    """Verify an AI-quoted evidence snippet actually appears in the scanned file (prevents fabricated quotes)."""
    ev = " ".join(evidence.split())
    if len(ev) < 4 or not file_text:
        return True
    # Strip line-number prefixes (`12: `) from numbered snippets before comparing
    unnumbered = "\n".join(re.sub(r"^\d+:\s?", "", ln) for ln in file_text.splitlines())
    norm_file = " ".join(unnumbered.split())
    return ev in norm_file


def _parse_verdict(
    raw_text: str,
    valid_files: set[str],
    scanned_version: str,
    snippet_texts: dict[str, str] | None = None,
) -> tuple[bool, list[Finding], str]:
    text = raw_text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.DOTALL).strip()
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("AI response is not a JSON object")

    items = data.get("findings", [])
    if not isinstance(items, list):
        items = []
    reasoning = str(data.get("reasoning") or "").strip()

    findings: list[Finding] = []
    for it in items:
        if not isinstance(it, dict):
            continue
        rel = _resolve_valid_file(str(it.get("file", "")), valid_files)
        if not rel:
            continue
        ev_str = str(it.get("evidence") or "").strip()
        if snippet_texts is not None and rel in snippet_texts and ev_str and not _evidence_matches_file(ev_str, snippet_texts[rel]):
            continue
        sev = str(it.get("severity", "medium")).lower()
        if sev not in SEVERITIES:
            sev = "medium"
        conf = str(it.get("confidence", "medium")).lower()
        if conf not in CONFIDENCES:
            conf = "medium"
        if conf == "low":
            continue
        start = max(1, int(it.get("start_line") or 1))
        end = max(start, int(it.get("end_line") or start))
        raw_cat = str(it.get("category", "other")).lower()
        tag_map = {
            "bola_idor": ("access_control", "bola_idor"),
            "toctou_race": ("bug", "toctou_race"),
            "mass_assignment": ("access_control", "mass_assignment"),
            "auth_webhook_bypass": ("access_control", "auth_webhook_bypass"),
        }
        if raw_cat in tag_map:
            cat, norm_tag = tag_map[raw_cat]
        else:
            cat = raw_cat
            norm_tag = ""
            if cat not in CATEGORIES or cat == "dependency":
                cat = "access_control" if any(k in str(it.get("title", "")).lower() for k in ("auth", "idor", "access")) else "other"
        raw_title = str(it.get("title") or "Potential security vulnerability")[:120]
        extra = {}
        if it.get("impact"):
            extra["impact"] = str(it["impact"])[:300]
        if it.get("access_example"):
            extra["access_example"] = str(it["access_example"])[:200]
        if it.get("cwe"):
            extra["cwe"] = str(it["cwe"])[:32]
        if it.get("execution_path") and isinstance(it["execution_path"], list):
            extra["execution_path"] = [str(p)[:160] for p in it["execution_path"][:12]]
        if it.get("exact_fix"):
            extra["exact_fix"] = str(it["exact_fix"])[:600]
        if it.get("patch_old") and it.get("patch_new"):
            extra["patch_old"] = str(it["patch_old"])
            extra["patch_new"] = str(it["patch_new"])
        artifacts = {"files": [rel], "tags": [norm_tag]} if norm_tag else {"files": [rel]}
        findings.append(
            Finding(
                source="ai-review",
                rule_id=f"ai-{norm_tag or cat}",
                category=cat,
                severity=sev,
                confidence=conf,
                file=rel,
                start_line=start,
                end_line=end,
                title=raw_title,
                evidence=str(it.get("evidence") or "")[:300],
                explanation=str(it.get("explanation") or "AI review flagged a potential security or bug issue."),
                remediation=str(it.get("remediation") or "Review and remediate the flagged code."),
                ai_generated=True,
                verification_status=AI_CANDIDATE,
                verification_note="AI candidate finding; verify against your application logic and tests.",
                scanned_version=scanned_version,
                extra=extra,
                artifacts=artifacts,
            )
        )
    is_vuln = bool(data.get("is_vulnerable", bool(findings))) and bool(findings or not items)
    if not is_vuln:
        findings = []
    return is_vuln, findings, reasoning


_TRANSIENT_HTTP_CODES = {429, 500, 502, 503, 504}
_KEY_COOLDOWNS: dict[str, float] = {}  # sha256(key) -> monotonic expiry timestamp
_AI_RESPONSE_CACHE: dict[str, tuple[float, tuple[bool, list[Finding], str]]] = {}
_CACHE_TTL_SECONDS = 600.0


def _key_fingerprint(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:16]


def _is_key_in_cooldown(api_key: str) -> bool:
    if "PYTEST_CURRENT_TEST" in os.environ:
        return False
    exp = _KEY_COOLDOWNS.get(_key_fingerprint(api_key), 0.0)
    return time.monotonic() < exp


def _mark_key_cooldown(api_key: str, seconds: float) -> None:
    if "PYTEST_CURRENT_TEST" in os.environ or not api_key:
        return
    _KEY_COOLDOWNS[_key_fingerprint(api_key)] = time.monotonic() + max(1.0, seconds)


def _sanitize_error_text(msg: str, api_key: str = "") -> str:
    """Ensure API keys or bearer tokens never leak into error messages or logs."""
    cleaned = msg
    if api_key and len(api_key) >= 4:
        cleaned = cleaned.replace(api_key, "[REDACTED_KEY]")
    cleaned = re.sub(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", r"\1[REDACTED]", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"(key=)[^&\s]+", r"\1[REDACTED]", cleaned, flags=re.IGNORECASE)
    return cleaned


def _is_insufficient_quota_error(resp: httpx.Response) -> bool:
    """Return True when an HTTP 429 response indicates exhausted billing/quota rather than a transient RPM/TPM limit."""
    try:
        body = resp.json()
        err = body.get("error", {}) if isinstance(body, dict) else {}
        code = str(err.get("code") or "").lower()
        etype = str(err.get("type") or "").lower()
        msg = str(err.get("message") or "").lower()
        if "insufficient_quota" in (code, etype) or "exceeded your current quota" in msg or "billing" in msg:
            return True
    except Exception:
        pass
    try:
        txt = (resp.text or "").lower()
        return "insufficient_quota" in txt or "exceeded your current quota" in txt
    except Exception:
        return False


def _classify_provider_error(exc: Exception, timeout: float, api_key: str = "") -> str:
    """Return a clear, safe, non-leaking error description for provider failures."""
    if isinstance(exc, httpx.TimeoutException):
        return f"timed out after {timeout}s"
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        if code in (401, 403):
            return f"authentication failed (HTTP {code} — check API key)"
        if code == 429:
            if _is_insufficient_quota_error(exc.response):
                return "quota exceeded (insufficient credits / check billing — HTTP 429)"
            return "rate limited (HTTP 429)"
        if code >= 500:
            return f"provider outage (HTTP {code})"
        return f"HTTP {code} (request rejected)"
    if isinstance(exc, (json.JSONDecodeError, KeyError, IndexError, TypeError, ValueError)):
        return f"malformed provider response ({type(exc).__name__})"
    if isinstance(exc, httpx.HTTPError):
        return f"network error ({_sanitize_error_text(type(exc).__name__, api_key)})"
    return _sanitize_error_text(f"{type(exc).__name__}: {exc}", api_key)


def _post_with_retry(
    url: str,
    payload: dict,
    headers: dict[str, str],
    timeout: float,
    api_key: str = "",
    max_retries: int = 2,
) -> httpx.Response:
    """POST to an LLM provider with bounded retry ONLY for transient failures (429/5xx/timeout/connect)."""
    attempt = 0
    while True:
        try:
            resp = httpx.post(url, json=payload, headers=headers, timeout=timeout)
            resp.raise_for_status()
            return resp
        except httpx.HTTPStatusError as exc:
            code = exc.response.status_code
            if code in (401, 403):
                _mark_key_cooldown(api_key, 300.0)
                raise
            if code == 429 and _is_insufficient_quota_error(exc.response):
                _mark_key_cooldown(api_key, 300.0)
                raise
            if code in _TRANSIENT_HTTP_CODES and attempt < max_retries:
                attempt += 1
                delay = 0.35 * attempt
                if code == 429:
                    ra = exc.response.headers.get("retry-after", "").strip()
                    try:
                        delay = min(4.0, max(0.3, float(ra)))
                    except ValueError:
                        delay = 0.8 * attempt
                    _mark_key_cooldown(api_key, max(15.0, delay))
                time.sleep(delay)
                continue
            if code == 429:
                _mark_key_cooldown(api_key, 30.0)
            raise
        except (httpx.TimeoutException, httpx.ConnectError):
            if attempt < max_retries:
                attempt += 1
                time.sleep(0.35 * attempt)
                continue
            raise


_GEMINI_FALLBACK_MODELS = ("gemini-2.0-flash", "gemini-flash-lite-latest")
_OPENAI_FALLBACK_MODELS = ("gpt-4.1-mini", "gpt-4o", "gpt-3.5-turbo")


def _call_gemini(prompt: str, api_key: str, model: str, valid_files: set[str], scanned_version: str, timeout: float) -> tuple[bool, list[Finding], str]:
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json"},
    }
    models_to_try = [model] + [m for m in _GEMINI_FALLBACK_MODELS if m != model]
    last_exc: Exception | None = None
    for idx, candidate_model in enumerate(models_to_try):
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{candidate_model}:generateContent"
        try:
            resp = _post_with_retry(
                url,
                payload,
                {"Content-Type": "application/json", "x-goog-api-key": api_key},
                timeout,
                api_key=api_key,
            )
            body = resp.json()
            text = body["candidates"][0]["content"]["parts"][0]["text"]
            return _parse_verdict(text, valid_files, scanned_version)
        except httpx.HTTPStatusError as exc:
            last_exc = exc
            # Only fall back to alternate Gemini models on transient outage / rate limit / deprecated model ID (not 401/403)
            if exc.response.status_code in (404, 429, 500, 502, 503, 504) and idx + 1 < len(models_to_try):
                continue
            raise
    assert last_exc is not None
    raise last_exc


def _candidate_openai_compat_models(url: str, model: str) -> list[str]:
    if url.startswith("https://api.openai.com/"):
        return [model] + [m for m in _OPENAI_FALLBACK_MODELS if m != model]
    return [model]


def _call_openai_compat(
    url: str,
    prompt: str,
    api_key: str,
    model: str,
    valid_files: set[str],
    scanned_version: str,
    timeout: float,
) -> tuple[bool, list[Finding], str]:
    models_to_try = _candidate_openai_compat_models(url, model)
    last_exc: Exception | None = None
    for idx, candidate_model in enumerate(models_to_try):
        payload = {
            "model": candidate_model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": "You are an application security reviewer. Output strict JSON only."},
                {"role": "user", "content": prompt},
            ],
        }
        try:
            resp = _post_with_retry(
                url,
                payload,
                {"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
                timeout,
                api_key=api_key,
            )
            body = resp.json()
            text = body["choices"][0]["message"]["content"]
            return _parse_verdict(text, valid_files, scanned_version)
        except httpx.HTTPStatusError as exc:
            last_exc = exc
            code = exc.response.status_code
            if code == 429 and _is_insufficient_quota_error(exc.response):
                raise
            if code in (404, 429, 500, 502, 503, 504) and idx + 1 < len(models_to_try):
                continue
            raise
    assert last_exc is not None
    raise last_exc


def _call_groq(prompt: str, api_key: str, model: str, valid_files: set[str], scanned_version: str, timeout: float) -> tuple[bool, list[Finding], str]:
    return _call_openai_compat(
        "https://api.groq.com/openai/v1/chat/completions",
        prompt,
        api_key,
        model,
        valid_files,
        scanned_version,
        timeout,
    )


def _call_anthropic(
    url: str,
    prompt: str,
    api_key: str,
    model: str,
    valid_files: set[str],
    scanned_version: str,
    timeout: float,
) -> tuple[bool, list[Finding], str]:
    payload = {
        "model": model,
        "max_tokens": 2048,
        "temperature": 0.1,
        "messages": [{"role": "user", "content": prompt}],
    }
    resp = _post_with_retry(
        url,
        payload,
        {
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        },
        timeout,
        api_key=api_key,
    )
    body = resp.json()
    text = body["content"][0]["text"]
    return _parse_verdict(text, valid_files, scanned_version)


def _call_provider_raw(prov: AIProvider, prompt: str, timeout: float) -> str:
    if prov.kind == "gemini":
        payload = {"contents": [{"parts": [{"text": prompt}]}], "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"}}
        models_to_try = [prov.model] + [m for m in _GEMINI_FALLBACK_MODELS if m != prov.model]
        last_exc: Exception | None = None
        for idx, candidate_model in enumerate(models_to_try):
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{candidate_model}:generateContent"
            try:
                resp = _post_with_retry(url, payload, {"Content-Type": "application/json", "x-goog-api-key": prov.api_key}, timeout, api_key=prov.api_key)
                return resp.json()["candidates"][0]["content"]["parts"][0]["text"]
            except httpx.HTTPStatusError as exc:
                last_exc = exc
                if exc.response.status_code in (404, 429, 500, 502, 503, 504) and idx + 1 < len(models_to_try):
                    continue
                raise
        assert last_exc is not None
        raise last_exc
    if prov.kind == "anthropic":
        payload = {"model": prov.model, "max_tokens": 2048, "temperature": 0.2, "messages": [{"role": "user", "content": prompt}]}
        resp = _post_with_retry(prov.url, payload, {"Content-Type": "application/json", "x-api-key": prov.api_key, "anthropic-version": "2023-06-01"}, timeout, api_key=prov.api_key)
        return resp.json()["content"][0]["text"]
    models_to_try = _candidate_openai_compat_models(prov.url, prov.model)
    last_exc: Exception | None = None
    for idx, candidate_model in enumerate(models_to_try):
        payload = {
            "model": candidate_model,
            "temperature": 0.2,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": "You are an application security reviewer. Output strict JSON only."},
                {"role": "user", "content": prompt},
            ],
        }
        try:
            resp = _post_with_retry(
                prov.url,
                payload,
                {"Content-Type": "application/json", "Authorization": f"Bearer {prov.api_key}"},
                timeout,
                api_key=prov.api_key,
            )
            return resp.json()["choices"][0]["message"]["content"]
        except httpx.HTTPStatusError as exc:
            last_exc = exc
            code = exc.response.status_code
            if code == 429 and _is_insufficient_quota_error(exc.response):
                raise
            if code in (404, 429, 500, 502, 503, 504) and idx + 1 < len(models_to_try):
                continue
            raise
    assert last_exc is not None
    raise last_exc


def _call_provider(
    provider: AIProvider,
    prompt: str,
    valid_files: set[str],
    scanned_version: str,
    timeout: float,
    snippet_texts: dict[str, str] | None = None,
) -> tuple[bool, list[Finding], str]:
    cache_enabled = "PYTEST_CURRENT_TEST" not in os.environ
    cache_key = hashlib.sha256(f"{provider.kind}:{provider.model}:{prompt}".encode("utf-8")).hexdigest()
    if cache_enabled and cache_key in _AI_RESPONSE_CACHE:
        exp, cached = _AI_RESPONSE_CACHE[cache_key]
        if time.monotonic() < exp:
            return cached

    if provider.kind == "gemini":
        res = _call_gemini(prompt, provider.api_key, provider.model, valid_files, scanned_version, timeout)
    elif provider.kind == "anthropic":
        res = _call_anthropic(provider.url, prompt, provider.api_key, provider.model, valid_files, scanned_version, timeout)
    else:
        res = _call_openai_compat(provider.url, prompt, provider.api_key, provider.model, valid_files, scanned_version, timeout)

    if snippet_texts is not None and res[1]:
        verified = [f for f in res[1] if _evidence_matches_file(f.evidence, snippet_texts.get(f.file, ""))]
        res = (bool(verified), verified, res[2])

    if cache_enabled:
        _AI_RESPONSE_CACHE[cache_key] = (time.monotonic() + _CACHE_TTL_SECONDS, res)
    return res


def _build_multi_judge_prompt(
    snippets: list[tuple[str, str]],
    verdicts: list[tuple[str, bool, list[Finding], str]],
    quarrel_note: str = "",
) -> str:
    files_block = "\n\n".join(f"=== FILE: {rel} ===\n{body}" for rel, body in snippets)
    opinions = []
    for pname, is_v, flist, reason in verdicts:
        titles = ", ".join(f"{f.file}:{f.start_line} {f.title}" for f in flist[:6]) or "none"
        opinions.append(f"- {pname}: is_vulnerable={is_v}, findings=[{titles}]\n  reasoning: {reason}")
    opinions_block = "\n".join(opinions)
    quarrel_block = f"\nCROSS-EXAMINATION / QUARREL:\n{quarrel_note}\n" if quarrel_note else ""
    return (
        "You are the final Consensus Judge synthesizing independent reviews from multiple AI security models.\n"
        "Review their verdicts, reasoning, and cross-examination below, verify against the actual provided evidence, "
        "and produce one authoritative, evidence-grounded consensus JSON verdict.\n\n"
        f"MODEL OPINIONS ({len(verdicts)}):\n{opinions_block}\n"
        f"{quarrel_block}\n"
        "Return ONLY a strict JSON object:\n"
        '{"is_vulnerable": bool, "findings": [...], "reasoning": "2-3 sentence evidence-grounded refined answer"}\n\n'
        f"{files_block}"
    )


def _build_quarrel_prompt(
    snippets: list[tuple[str, str]],
    verdicts: list[tuple[str, bool, list[Finding], str]],
    asker_name: str = "",
    peer_names: list[str] | None = None,
) -> str:
    files_block = "\n\n".join(f"=== FILE: {rel} ===\n{body}" for rel, body in snippets)
    opinions = "\n".join(
        f"- {pname} ({'VULNERABLE' if is_v else 'SAFE'}, {len(flist)} finding(s)): {reason}"
        for pname, is_v, flist, reason in verdicts
    )
    peers_txt = ", ".join(p for p in (peer_names or []) if p != asker_name) or "peer models"
    return (
        f"You are {asker_name or 'an AI security reviewer'} conducting adversarial peer cross-examination of {peers_txt}.\n"
        "You MUST generate EXACTLY 10 original, deep, evidence-grounded security questions YOURSELF (do NOT use generic boilerplate) "
        "based on the provided code/audit snapshot and Round 1 reports to challenge the other model(s) on assumptions, "
        "missing controls, exploitability, and root causes.\n\n"
        f"ROUND 1 REPORTS:\n{opinions}\n\n"
        "Return ONLY a strict JSON object:\n"
        '{"challenge_question": "summary of your main challenge", '
        '"questions": [{"topic": "vulnerability/topic name", "question": "your specific question #1..#10 to peer models"}], '
        '"topic_debates": [{"topic": "vulnerability/topic name", "question_asked": "specific question to peers", "reasoning": "your evidence-backed reasoning"}], '
        '"is_vulnerable": bool, "findings": [...], "reasoning": "overall evidence-backed rebuttal"}\n\n'
        f"{files_block}"
    )


def _build_peer_answers_prompt(
    snippets: list[tuple[str, str]],
    responder_name: str,
    incoming_questions: list[dict],
) -> str:
    files_block = "\n\n".join(f"=== FILE: {rel} ===\n{body}" for rel, body in snippets)
    q_lines = "\n".join(
        f"{idx}. [Asked by {q.get('asker', 'peer')} | Topic: {q.get('topic', 'General')}]: {q.get('question', '')}"
        for idx, q in enumerate(incoming_questions, 1)
    )
    return (
        f"You are {responder_name}. Answer ALL {len(incoming_questions)} peer cross-examination questions below.\n"
        "For EVERY question, provide a concrete, evidence-grounded answer citing observed code/headers/findings "
        "(or explicitly state 'Not confirmed' if evidence is missing — never guess).\n\n"
        f"PEER QUESTIONS TO ANSWER ({len(incoming_questions)}):\n{q_lines}\n\n"
        "Return ONLY a strict JSON object:\n"
        '{"answers": [{"asker": "peer model name", "topic": "topic name", "question": "question text", "answer": "evidence-backed answer"}], '
        '"reasoning": "1-2 sentence summary after answering all questions"}\n\n'
        f"{files_block}"
    )


def _deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, int]] = set()
    merged: list[Finding] = []
    for f in findings:
        key = (f.file, f.start_line)
        if key not in seen:
            seen.add(key)
            merged.append(f)
    return merged


def _attach_consensus(findings: list[Finding], status: str, trace: dict[str, str]) -> list[Finding]:
    for f in findings:
        f.consensus_status = status
        f.reasoning_trace = dict(trace)
    return findings


def _run_n_provider_consensus(
    providers: list[AIProvider],
    snippets: list[tuple[str, str]],
    scanned_version: str,
    cfg: Config,
    per_call_timeout: float,
    stack_guidance: str,
    emit,
    start: float,
    always_refine: bool = False,
) -> AIReviewResult:
    """Run all N configured API keys/providers concurrently and synthesize a consensus verdict."""
    valid_files = {rel.split(" (ROLE:", 1)[0] for rel, _ in snippets}
    snippet_texts = {rel.split(" (ROLE:", 1)[0]: body for rel, body in snippets}
    files_list = ", ".join(sorted(valid_files))
    prompt = _build_prompt(snippets, stack_guidance=stack_guidance)
    red_prompt = (
        prompt
        + "\n\nPERSONA: RED-TEAM ATTACKER — Think like a hacker. Focus on exploit paths, auth/IDOR bypasses, injection chains, SSRF, and privilege escalation."
    )
    blue_prompt = (
        prompt
        + "\n\nPERSONA: BLUE-TEAM DEFENDER — Verify real exploitability, check PII/session/secret leaks, and provide minimal safe fixes."
    )
    question = f"Review {files_list} for security vulnerabilities, auth/IDOR gaps, and code bugs."
    emit("ai_start", f"Multi-Key Consensus ({len(providers)} key(s)): {question}")

    verdicts: list[tuple[AIProvider, bool, list[Finding], str]] = []
    errors: list[tuple[AIProvider, str]] = []
    role_map = {
        p.name: ("RED-TEAM" if idx % 2 == 0 else "BLUE-TEAM")
        for idx, p in enumerate(providers)
    }

    def _dispatch_provider(idx_prov: tuple[int, AIProvider]):
        idx, p = idx_prov
        p_prompt = prompt if len(providers) < 2 else (red_prompt if idx % 2 == 0 else blue_prompt)
        return _safe_call_provider(p, p_prompt, valid_files, scanned_version, per_call_timeout, snippet_texts=snippet_texts)

    with ThreadPoolExecutor(max_workers=min(12, len(providers))) as pool:
        for prov, outcome in pool.map(_dispatch_provider, enumerate(providers)):
            if isinstance(outcome, str):
                errors.append((prov, outcome))
            else:
                is_v, flist, reason = outcome
                verdicts.append((prov, is_v, flist, reason))

    if not verdicts:
        ms = int((time.monotonic() - start) * 1000)
        fail_trace = {p.name: f"unavailable ({e})" for p, e in errors}
        summary_err = "; ".join(f"{p.name}: {e}" for p, e in errors[:3])
        return AIReviewResult("unavailable", [], f"All {len(providers)} AI key(s) failed ({summary_err})", ms, "single", fail_trace)

    trace: dict[str, str] = {"consensus_q": question}
    for prov, is_v, flist, reason in verdicts:
        role_tag = f"[{role_map.get(prov.name, 'REVIEW')}] " if len(providers) >= 2 else ""
        trace[prov.name] = f"{role_tag}[{'VULNERABLE' if is_v else 'SAFE'} · {len(flist)} finding(s)] {reason}"
    for prov, err in errors:
        trace[prov.name] = f"fallback ({err})"

    total_ok = len(verdicts)
    vuln_votes = [v for v in verdicts if v[1]]
    safe_votes = [v for v in verdicts if not v[1]]
    ms = int((time.monotonic() - start) * 1000)

    # Unanimous Safe
    if not vuln_votes and not (always_refine and total_ok >= 1):
        status = f"{total_ok}/{total_ok}_safe" if total_ok >= 2 else "single"
        return AIReviewResult("ok", [], f"{total_ok}/{len(providers)} AI key(s) agreed: Safe", ms, status, trace)

    # Unanimous Vulnerable (or single provider) -> merge findings
    if not safe_votes and not (always_refine and total_ok >= 1):
        merged = _deduplicate_findings([f for _, _, flist, _ in vuln_votes for f in flist])
        status = f"{total_ok}/{total_ok}_vulnerable" if total_ok >= 2 else "single"
        _attach_consensus(merged, status, trace)
        return AIReviewResult("ok", merged, f"{total_ok}/{len(providers)} AI key(s) found {len(merged)} issue(s)", ms, status, trace)

    # Disagreement among N providers (or always_refine for hosted web) -> Each model asks 10 questions & gives 10 answers -> Conclusion
    quarrel_note = ""
    if (always_refine and total_ok >= 1) or total_ok >= 2:
        verdict_summary = [(p.name, is_v, flist, reason) for p, is_v, flist, reason in verdicts]
        participating = [p for p, _, _, _ in verdicts]
        peer_names = [p.name for p in participating]
        emit("ai_start", f"Round 2: {len(participating)} model(s) generating 10 peer questions each...")

        def _run_questions_for(prov: AIProvider):
            q_prompt = _build_quarrel_prompt(
                snippets,
                verdict_summary,
                asker_name=prov.name,
                peer_names=peer_names,
            )
            try:
                q_raw = _call_provider_raw(prov, q_prompt, per_call_timeout)
                q_data = json.loads(re.sub(r"^```(?:json)?\s*|\s*```$", "", q_raw.strip(), flags=re.DOTALL))
                return prov, q_data, None
            except Exception as q_exc:
                return prov, None, _classify_provider_error(q_exc, per_call_timeout, prov.api_key)

        clean_debates: list[dict] = []
        q_parts: list[str] = []
        r_parts: list[str] = []
        asked_by_model: dict[str, list[dict]] = {}

        with ThreadPoolExecutor(max_workers=min(8, len(participating))) as q_pool:
            for prov, q_data, q_err in q_pool.map(_run_questions_for, participating):
                if q_err or not isinstance(q_data, dict):
                    if q_err:
                        r_parts.append(f"[{prov.name}] cross-examination unavailable ({q_err})")
                    continue
                c_question = str(q_data.get("challenge_question") or "").strip()
                c_rebuttal = str(q_data.get("reasoning") or "").strip()
                if c_question:
                    q_parts.append(f"[{prov.name}] {c_question}")
                if c_rebuttal:
                    r_parts.append(f"[{prov.name}] {c_rebuttal}")

                model_qs: list[dict] = []
                raw_qs = q_data.get("questions")
                if isinstance(raw_qs, list):
                    for item in raw_qs[:10]:
                        if isinstance(item, dict) and (item.get("question") or item.get("question_asked")):
                            model_qs.append({
                                "asker": prov.name,
                                "topic": str(item.get("topic") or "Security Audit")[:120],
                                "question": str(item.get("question") or item.get("question_asked"))[:240],
                            })
                        elif isinstance(item, str) and item.strip():
                            model_qs.append({
                                "asker": prov.name,
                                "topic": "Security Audit",
                                "question": item.strip()[:240],
                            })

                raw_debates = q_data.get("topic_debates")
                if isinstance(raw_debates, list):
                    for item in raw_debates:
                        if isinstance(item, dict) and item.get("topic"):
                            q_txt = str(item.get("question_asked") or c_question)[:240]
                            if not model_qs and q_txt:
                                model_qs.append({"asker": prov.name, "topic": str(item.get("topic"))[:120], "question": q_txt})
                            clean_debates.append({
                                "topic": str(item.get("topic"))[:120],
                                "challenger": prov.name,
                                "question_asked": q_txt,
                                "reasoning": str(item.get("reasoning") or c_rebuttal)[:320],
                            })
                if model_qs:
                    asked_by_model[prov.name] = model_qs[:10]

        # Round 3: Every participating model answers 10 questions generated by the other model(s)
        if asked_by_model:
            emit("ai_start", f"Round 3: {len(participating)} model(s) answering peer questions...")

            def _run_answers_for(prov: AIProvider):
                peer_qs = [q for asker, qs in asked_by_model.items() if asker != prov.name for q in qs]
                if not peer_qs:
                    peer_qs = asked_by_model.get(prov.name, [])
                if not peer_qs:
                    return prov, None, None
                # Cap at 10 questions per peer response round so each model delivers up to 10 answers concisely
                batch_qs = peer_qs[:10]
                a_prompt = _build_peer_answers_prompt(snippets, prov.name, batch_qs)
                try:
                    a_raw = _call_provider_raw(prov, a_prompt, per_call_timeout)
                    a_data = json.loads(re.sub(r"^```(?:json)?\s*|\s*```$", "", a_raw.strip(), flags=re.DOTALL))
                    return prov, a_data, None
                except Exception as a_exc:
                    return prov, None, _classify_provider_error(a_exc, per_call_timeout, prov.api_key)

            qa_debates: list[dict] = []
            with ThreadPoolExecutor(max_workers=min(8, len(participating))) as a_pool:
                for prov, a_data, a_err in a_pool.map(_run_answers_for, participating):
                    if a_err or not isinstance(a_data, dict):
                        if a_err:
                            r_parts.append(f"[{prov.name}] peer answers unavailable ({a_err})")
                        continue
                    ans_summary = str(a_data.get("reasoning") or "").strip()
                    if ans_summary:
                        r_parts.append(f"[{prov.name} Answers] {ans_summary}")
                    raw_ans = a_data.get("answers")
                    if isinstance(raw_ans, list):
                        for item in raw_ans[:10]:
                            if isinstance(item, dict) and item.get("answer"):
                                qa_debates.append({
                                    "topic": str(item.get("topic") or "Peer Q&A")[:120],
                                    "challenger": str(item.get("asker") or "peer")[:40],
                                    "responder": prov.name,
                                    "question_asked": str(item.get("question") or "")[:240],
                                    "reasoning": str(item.get("answer") or "")[:320],
                                })
            if qa_debates:
                clean_debates = qa_debates

        if clean_debates:
            clean_debates.sort(key=lambda d: (d["topic"].lower(), d["challenger"], d.get("responder", "")))
            trace["topic_debates_json"] = json.dumps(clean_debates)
        if q_parts:
            trace["quarrel_q"] = " | ".join(q_parts)
        if r_parts:
            trace["quarrel"] = " | ".join(r_parts)
        if not q_parts and not r_parts:
            trace["quarrel"] = "cross-examination skipped (no model responses)"
        quarrel_note = f"{trace.get('quarrel_q', '')}\nRebuttal: {trace.get('quarrel', '')}".strip()
        if clean_debates:
            qa_lines = "\n".join(
                f"- [{d.get('challenger')} -> {d.get('responder', 'peers')}] ({d.get('topic')}) Q: {d.get('question_asked')} | A: {d.get('reasoning')}"
                for d in clean_debates[:30]
            )
            quarrel_note = f"{quarrel_note}\nMODEL Q&A EXCHANGE:\n{qa_lines}".strip()

    judge_prov = verdicts[0][0]
    judge_prompt = _build_multi_judge_prompt(
        snippets,
        [(p.name, is_v, flist, reason) for p, is_v, flist, reason in verdicts],
        quarrel_note=quarrel_note,
    )
    emit("ai_start", f"Refined Synthesis ({judge_prov.name}) combining {total_ok} individual reports for {files_list}...")
    try:
        j_vuln, j_findings, j_reason = _call_provider(judge_prov, judge_prompt, valid_files, scanned_version, per_call_timeout)
        if always_refine:
            trace["refined_answer"] = j_reason
        else:
            trace["judge"] = j_reason
        final_findings = j_findings if j_vuln else []
        _attach_consensus(final_findings, "debate_resolved", trace)
        ms = int((time.monotonic() - start) * 1000)
        return AIReviewResult(
            "ok",
            final_findings,
            f"Refined synthesis ({judge_prov.name}) combined {total_ok} individual AI reports",
            ms,
            "debate_resolved",
            trace,
        )
    except Exception as exc:
        err_lbl = _classify_provider_error(exc, per_call_timeout, judge_prov.api_key)
        if always_refine:
            # Synthesize a clean fallback from the completed Round 1 + Quarrel outputs without leaking raw URLs
            parts = [f"Synthesis model unavailable ({err_lbl})."]
            if trace.get("quarrel"):
                parts.append(trace["quarrel"])
            elif verdicts:
                parts.append(verdicts[0][3])
            trace["refined_answer"] = " ".join(parts)
        else:
            trace["judge"] = f"judge fallback ({err_lbl})"
        merged = _deduplicate_findings([f for _, _, flist, _ in vuln_votes for f in flist]) if len(vuln_votes) >= len(safe_votes) else []
        _attach_consensus(merged, "single_fallback", trace)
        ms = int((time.monotonic() - start) * 1000)
        return AIReviewResult("ok", merged, f"Majority vote across {total_ok} AI key(s)", ms, "single_fallback", trace)


_DEAD_KEY_LOCK = __import__("threading").Lock()
_PERMANENT_DEAD_KEYS: set[str] = set()  # sha256(key) -> quarantined for auth/billing failures during run


def _is_permanent_auth_or_quota_error(err_msg: str) -> bool:
    low = (err_msg or "").lower()
    return any(k in low for k in ("401", "403", "insufficient_quota", "billing", "invalid api key", "unauthorized"))


def _safe_call_provider(
    prov: AIProvider,
    prompt: str,
    valid_files: set[str],
    scanned_version: str,
    timeout: float,
    snippet_texts: dict[str, str] | None = None,
    dead_keys: set[str] | None = None,
):
    try:
        return prov, _call_provider(prov, prompt, valid_files, scanned_version, timeout, snippet_texts=snippet_texts)
    except Exception as exc:
        err_msg = _classify_provider_error(exc, timeout, prov.api_key)
        if _is_permanent_auth_or_quota_error(err_msg):
            fp = _key_fingerprint(prov.api_key)
            with _DEAD_KEY_LOCK:
                if dead_keys is not None:
                    dead_keys.add(fp)
                if "PYTEST_CURRENT_TEST" not in os.environ:
                    _PERMANENT_DEAD_KEYS.add(fp)
        return prov, err_msg


def _review_batch(
    snippets: list[tuple[str, str]],
    scanned_version: str,
    cfg: Config,
    providers: list[AIProvider],
    per_call_timeout: float,
    use_consensus: bool,
    stack_guidance: str,
    emit,
    start: float,
) -> AIReviewResult:
    # 3+ keys, or non-(Gemini+Groq) combinations -> dynamic N-provider parallel consensus + synthesis judge
    is_classic_two_key = (
        len(providers) == 2 and providers[0].name == "gemini" and providers[1].name == "groq"
    )
    if len(providers) >= 3 or (len(providers) >= 1 and not is_classic_two_key and providers[0].name != "gemini"):
        return _run_n_provider_consensus(
            providers, snippets, scanned_version, cfg, per_call_timeout, stack_guidance, emit, start
        )
    if len(providers) == 1 and not use_consensus:
        # Classic single Gemini path
        gemini_key = providers[0].api_key
        groq_key = ""
    elif is_classic_two_key:
        gemini_key = providers[0].api_key
        groq_key = providers[1].api_key
    else:
        gemini_key = providers[0].api_key
        groq_key = ""

    valid_files = {rel.split(" (ROLE:", 1)[0] for rel, _ in snippets}
    snippet_texts = {rel.split(" (ROLE:", 1)[0]: body for rel, body in snippets}
    files_list = ", ".join(sorted(valid_files))
    prompt = _build_prompt(snippets, stack_guidance=stack_guidance)

    gemini_q = f"Are there any security vulnerabilities (auth/IDOR, injection, XSS, SSRF, crypto, secrets) or code bugs in {files_list}?"
    groq_q = f"Gemini reported Safe — double-check {files_list} for any hidden vulnerabilities or code bugs?"

    if not use_consensus or not groq_key:
        emit("ai_start", f"Layer 1 (Gemini) Q: {gemini_q}")
        try:
            _is_vuln, findings, reasoning = _call_provider(providers[0], prompt, valid_files, scanned_version, per_call_timeout, snippet_texts=snippet_texts)
            trace = {"gemini_q": gemini_q, "gemini": reasoning} if reasoning else {"gemini_q": gemini_q}
            _attach_consensus(findings, "single", trace)
            ms = int((time.monotonic() - start) * 1000)
            return AIReviewResult("ok", findings, f"reviewed {len(snippets)} file(s) with {cfg.ai_model}", ms, "single", trace)
        except httpx.TimeoutException:
            return AIReviewResult("timeout", [], f"AI review timed out after {per_call_timeout}s", int((time.monotonic() - start) * 1000))
        except Exception as exc:
            err_msg = _classify_provider_error(exc, per_call_timeout, gemini_key)
            st = "unavailable" if isinstance(exc, httpx.HTTPError) else "error"
            return AIReviewResult(st, [], f"AI review {err_msg}; deterministic results shown", int((time.monotonic() - start) * 1000))

    # 2-Layer Gated Consensus:
    # 1) Run Layer 1 (Gemini). If Gemini finds vulnerabilities, return immediately without calling Groq.
    # 2) Only if Gemini says Safe (no vulnerabilities) OR Gemini errors/times out, run Layer 2 (Groq).
    emit("ai_start", f"Layer 1 (Gemini) Q: {gemini_q}")
    g_verdict = None
    g_err = None
    try:
        g_verdict = _call_gemini(prompt, gemini_key, cfg.ai_model, valid_files, scanned_version, per_call_timeout)
    except Exception as exc:
        g_err = _classify_provider_error(exc, per_call_timeout, gemini_key)

    if g_verdict is None:
        # Layer 1 (Gemini) failed -> fall back to Layer 2 (Groq) instead of skipping AI reasoning
        fallback_q = f"Gemini failed ({g_err}) — review {files_list} for missing auth or IDOR risks?"
        emit("ai_start", f"Layer 2 (Groq) Q: {fallback_q}")
        try:
            q_vuln, q_findings, q_reason = _call_groq(prompt, groq_key, cfg.groq_model, valid_files, scanned_version, per_call_timeout)
            trace = {"gemini_q": gemini_q, "gemini": f"fallback ({g_err})", "groq_q": fallback_q, "groq": q_reason}
            final_findings = q_findings if q_vuln else []
            _attach_consensus(final_findings, "single_fallback", trace)
            ms = int((time.monotonic() - start) * 1000)
            return AIReviewResult("ok", final_findings, f"Gemini unavailable ({g_err}); used Groq ({cfg.groq_model})", ms, "single_fallback", trace)
        except Exception as q_exc:
            ms = int((time.monotonic() - start) * 1000)
            q_err = _classify_provider_error(q_exc, per_call_timeout, groq_key)
            return AIReviewResult("unavailable", [], f"Gemini ({g_err}) and Groq ({q_err}) unavailable; deterministic results shown", ms)

    g_vuln, g_findings, g_reason = g_verdict
    if g_vuln:
        trace = {"gemini_q": gemini_q, "gemini": g_reason} if g_reason else {"gemini_q": gemini_q}
        _attach_consensus(g_findings, "single", trace)
        ms = int((time.monotonic() - start) * 1000)
        return AIReviewResult("ok", g_findings, f"Layer 1 (Gemini) found {len(g_findings)} issue(s)", ms, "single", trace)

    # Layer 1 (Gemini) reported no vulnerabilities -> run Layer 2 (Groq)
    emit("ai_done", f"Layer 1 (Gemini) answered: No vulnerabilities — escalating to Layer 2 (Groq)")
    emit("ai_start", f"Layer 2 (Groq) Q: {groq_q}")
    try:
        q_vuln, q_findings, q_reason = _call_groq(prompt, groq_key, cfg.groq_model, valid_files, scanned_version, per_call_timeout)
    except Exception as exc:
        # Hard fallback: Groq timeout / 429 / JSON failure never crashes the gate
        trace = {"gemini_q": gemini_q, "gemini": g_reason, "groq_q": groq_q, "groq": f"fallback ({type(exc).__name__}: {exc})"}
        ms = int((time.monotonic() - start) * 1000)
        return AIReviewResult(
            "ok",
            [],
            f"Groq fallback triggered; using Gemini verdict ({cfg.ai_model})",
            ms,
            "single_fallback",
            trace,
        )

    trace = {"gemini_q": gemini_q, "gemini": g_reason, "groq_q": groq_q, "groq": q_reason}
    if not q_vuln:
        ms = int((time.monotonic() - start) * 1000)
        return AIReviewResult("ok", [], "2/2 consensus: Safe (both models verified)", ms, "2/2_safe", trace)

    # Disagreement (Gemini: Safe, Groq: Vulnerable) -> trigger Judge call via Gemini
    judge_q = f"Gemini said Safe while Groq flagged {len(q_findings)} issue(s) — which verdict is correct for {files_list}?"
    emit("ai_start", f"Judge (Gemini) Q: {judge_q}")
    judge_prompt = _build_judge_prompt(snippets, g_verdict, (q_vuln, q_findings, q_reason))
    try:
        j_vuln, j_findings, j_reason = _call_gemini(judge_prompt, gemini_key, cfg.ai_model, valid_files, scanned_version, per_call_timeout)
        trace["judge_q"] = judge_q
        trace["judge"] = j_reason
        final_findings = j_findings if j_vuln else []
        _attach_consensus(final_findings, "debate_resolved", trace)
        ms = int((time.monotonic() - start) * 1000)
        return AIReviewResult("ok", final_findings, "consensus debate resolved by Judge", ms, "debate_resolved", trace)
    except Exception as exc:
        trace["judge_q"] = judge_q
        trace["judge"] = f"judge fallback ({type(exc).__name__}: {exc})"
        ms = int((time.monotonic() - start) * 1000)
        return AIReviewResult("ok", [], "Judge unavailable; using Gemini Safe verdict", ms, "single_fallback", trace)


def run_ai_review(
    target: ScanTarget,
    secret_findings: list[Finding],
    cfg: Config,
    progress_cb=None,
    stack_guidance: str = "",
    parallel_all: bool = False,
) -> AIReviewResult:
    def emit(event: str, msg: str) -> None:
        if progress_cb:
            progress_cb(event, msg)

    start = time.monotonic()
    if not cfg.ai_enabled:
        return AIReviewResult("skipped", [], "AI review disabled (--no-ai or config)")

    with _DEAD_KEY_LOCK:
        dead_snapshot = set(_PERMANENT_DEAD_KEYS) if "PYTEST_CURRENT_TEST" not in os.environ else set()
    providers = [
        p for p in discover_ai_providers(cfg)
        if not _is_key_in_cooldown(p.api_key) and _key_fingerprint(p.api_key) not in dead_snapshot
    ] or discover_ai_providers(cfg)
    if not providers:
        return AIReviewResult("unavailable", [], "No AI API keys set (e.g. GEMINI_API_KEY, GROQ_API_KEY, OPENAI_API_KEY); AI review skipped")

    batches = _select_batches(target, secret_findings, cfg)
    if not batches:
        return AIReviewResult("skipped", [], "no route/controller/auth-relevant code in staged changes")

    per_call_timeout = min(float(cfg.ai_timeout), LLM_CALL_TIMEOUT)
    use_consensus = cfg.consensus_enabled or len(providers) >= 2

    if len(batches) == 1:
        if parallel_all:
            return _run_n_provider_consensus(
                providers, batches[0], target.version, cfg, per_call_timeout, stack_guidance, emit, start, always_refine=True
            )
        return _review_batch(
            batches[0],
            target.version,
            cfg,
            providers,
            per_call_timeout,
            use_consensus,
            stack_guidance,
            emit,
            start,
        )

    total_files = sum(len(b) for b in batches)
    # When 3+ keys are available across multiple batches, rotate a multi-key quorum per batch
    # so all keys work together in parallel without exhausting rate limits on a single key.
    def _providers_for_batch(batch_idx: int) -> list[AIProvider]:
        if len(providers) <= 3:
            return providers
        quorum_size = min(3, len(providers))
        offset = (batch_idx * quorum_size) % len(providers)
        return [providers[(offset + j) % len(providers)] for j in range(quorum_size)]

    with ThreadPoolExecutor(max_workers=min(8, max(len(batches), len(providers)))) as pool:
        results = list(
            pool.map(
                lambda item: _review_batch(
                    item[1],
                    target.version,
                    cfg,
                    _providers_for_batch(item[0]),
                    per_call_timeout,
                    use_consensus,
                    stack_guidance,
                    emit,
                    start,
                ),
                enumerate(batches),
            )
        )

    ok_results = [r for r in results if r.status == "ok"]
    ms = int((time.monotonic() - start) * 1000)
    if not ok_results:
        return results[0]

    all_findings = _deduplicate_findings([f for r in ok_results for f in r.findings])
    merged_trace: dict[str, str] = {}
    for idx, r in enumerate(ok_results, 1):
        for k, v in r.reasoning_trace.items():
            key = k if len(ok_results) == 1 else f"batch{idx}_{k}"
            merged_trace[key] = v

    consensus = ok_results[0].consensus_status if all(r.consensus_status == ok_results[0].consensus_status for r in ok_results) else "single"
    return AIReviewResult(
        "ok",
        all_findings,
        f"reviewed {total_files} file(s) across {len(batches)} batch(es) with {cfg.ai_model}",
        ms,
        consensus,
        merged_trace,
    )
