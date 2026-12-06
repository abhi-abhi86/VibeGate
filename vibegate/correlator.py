"""Attack-Chain Correlation Engine linking discrete findings into composite exploit paths."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field

from vibegate.models import Finding, sev_rank


@dataclass
class AttackChain:
    chain_id: str
    title: str
    severity: str  # critical | high
    steps: list[str]
    step_titles: list[str] = field(default_factory=list)
    blast_radius: str = ""
    priority_fix_order: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def normalize_finding_tags(f: Finding) -> set[str]:
    """Extract canonical capability tags from finding artifacts, rule_id, category, and title."""
    tags: set[str] = set()
    if isinstance(f.artifacts, dict):
        for t in f.artifacts.get("tags") or []:
            tags.add(str(t).lower())

    rid = (f.rule_id or "").lower()
    title = (f.title or "").lower()
    ev = (f.evidence or "").lower()

    if "source-map" in rid or "source map" in title or "hydration-secret" in rid or "hydration-pii" in rid:
        tags.add("source_map_leak")
    if "git-dir" in rid or "git-config" in rid or ".git/" in title:
        tags.add("git_config_exposure")
    if f.category == "secret" or "secret" in rid or "dotenv" in rid or "heapdump" in rid or "actuator-env" in rid:
        tags.add("leaked_secret")
    if any(k in rid for k in ("openapi", "swagger", "graphql", "actuator", "prometheus", "public-cloud-bucket", "phpinfo", "proxy-acl-bypass", "unauth-api-data")):
        tags.add("unauth_admin_route")
    if any(k in title for k in ("admin", "internal", "openapi", "swagger", "graphql")):
        tags.add("unauth_admin_route")
    if "cors" in rid and ("reflection" in rid or "credentialed" in title or "allow_credentials" in ev):
        tags.add("cors_credentialed_reflection")
    if "ssrf" in rid or "imds" in rid or "169.254.169.254" in ev or "metadata.google.internal" in ev or "llm-output-to-ssrf" in rid:
        tags.add("ssrf_imds")
    if "bola" in rid or "idor" in rid or "idor" in title or "bola" in title or "tenant" in title or "unauth-api-data" in rid:
        tags.add("bola_idor")
    if "mass_assignment" in rid or "mass assignment" in title:
        tags.add("mass_assignment")
    if "auth_webhook_bypass" in rid or "webhook" in title or "jwt" in title or "proxy-acl-bypass" in rid:
        tags.add("auth_webhook_bypass")
    if "pwn-request" in rid or "expression-injection" in rid or "github-actions" in rid or ".github/workflows/" in f.file:
        tags.add("cicd_pwn_request")
    return tags


def _make_chain_id(title: str, steps: list[str]) -> str:
    raw = f"{title}|{'->'.join(steps)}"
    return "CHAIN-" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:8]


def _pick_first(findings: list[Finding], tag_map: dict[str, set[str]], target_tags: set[str]) -> Finding | None:
    for f in findings:
        if tag_map[f.id] & target_tags:
            return f
    return None


def correlate_attack_chains(findings: list[Finding]) -> list[AttackChain]:
    """Correlate active findings into multi-step Attack Chains with Blast Radius and fix order."""
    active = [f for f in findings if not f.suppressed and not f.dismissed]
    if not active:
        return []

    tag_map: dict[str, set[str]] = {f.id: normalize_finding_tags(f) for f in active}
    chains: list[AttackChain] = []
    seen_steps: set[tuple[str, ...]] = set()

    def _add_chain(title: str, severity: str, linked: list[Finding], blast_radius: str, fixes: list[str]) -> None:
        uniq: list[Finding] = []
        seen_ids: set[str] = set()
        for f in linked:
            if f.id not in seen_ids:
                seen_ids.add(f.id)
                uniq.append(f)
        if len(uniq) < 2 and "ssrf_imds" not in (tag_map[uniq[0].id] if uniq else set()):
            return
        step_ids = [f.id for f in uniq]
        key = tuple(step_ids)
        if key in seen_steps:
            return
        seen_steps.add(key)
        chains.append(
            AttackChain(
                chain_id=_make_chain_id(title, step_ids),
                title=title,
                severity=severity,
                steps=step_ids,
                step_titles=[f"{f.id}: {f.title}" for f in uniq],
                blast_radius=blast_radius,
                priority_fix_order=fixes,
            )
        )

    # 1. Source Map / Repo Leak -> Secret Exposure -> Privileged/Internal Route Access
    f_leak = _pick_first(active, tag_map, {"source_map_leak", "git_config_exposure"})
    f_sec = _pick_first(active, tag_map, {"leaked_secret"})
    f_admin = _pick_first(active, tag_map, {"unauth_admin_route"})
    if f_leak and (f_sec or f_admin):
        linked = [x for x in (f_leak, f_sec, f_admin) if x is not None]
        _add_chain(
            "Source Leak -> Credential Compromise -> Privileged API Access",
            "critical",
            linked,
            "Attackers can extract unminified source code or git metadata, harvest embedded secrets, and pivot directly into exposed internal/admin APIs.",
            [
                f"1. Block public access to {f_leak.file} (disable .js.map / .git exposure).",
                "2. Rotate all exposed credentials and move secrets server-side." if f_sec else "2. Audit exposed endpoints for authentication.",
                f"3. Require authentication on {f_admin.file}." if f_admin else "3. Enforce strict API gateway auth.",
            ],
        )

    # 2. Credentialed CORS Reflection -> Authenticated API / Admin Takeover
    f_cors = _pick_first(active, tag_map, {"cors_credentialed_reflection"})
    f_api_target = _pick_first(active, tag_map, {"bola_idor", "unauth_admin_route"})
    if f_cors and f_api_target:
        _add_chain(
            "Credentialed CORS Reflection -> Cross-Origin Account & Admin Takeover",
            "critical",
            [f_cors, f_api_target],
            "Any third-party website can issue credentialed cross-origin requests on behalf of logged-in users and exfiltrate sensitive API/admin data.",
            [
                f"1. Remove dynamic Origin reflection / wildcard with credentials in {f_cors.file}.",
                f"2. Enforce strict object-level authorization and auth on {f_api_target.file}.",
            ],
        )

    # 3. SSRF -> Cloud IAM Credential Theft
    f_ssrf = _pick_first(active, tag_map, {"ssrf_imds"})
    if f_ssrf:
        linked_ssrf = [f_ssrf] + ([f_sec] if f_sec and f_sec.id != f_ssrf.id else [])
        _add_chain(
            "SSRF -> Cloud IMDS / IAM Credential Theft",
            "critical",
            linked_ssrf,
            "Server-Side Request Forgery against cloud metadata (169.254.169.254) can leak temporary IAM role credentials, enabling full cloud account lateral movement.",
            [
                f"1. Enforce outbound URL allowlists and block link-local/private IPs in {f_ssrf.file}.",
                "2. Require IMDSv2 (session-oriented metadata tokens) and least-privilege IAM roles.",
            ],
        )

    # 4. Mass Assignment / Auth Bypass -> Cross-Tenant BOLA / Privilege Escalation
    f_privesc = _pick_first(active, tag_map, {"mass_assignment", "auth_webhook_bypass"})
    f_bola = _pick_first(active, tag_map, {"bola_idor"})
    if f_privesc and f_bola:
        _add_chain(
            "Mass Assignment / Auth Bypass -> Cross-Tenant BOLA Escalation",
            "critical",
            [f_privesc, f_bola],
            "Attackers can escalate privileges or forge auth state, then exploit missing tenant/owner scoping to read or modify any customer's data.",
            [
                f"1. Whitelist allowed input fields and verify signatures/JWTs in {f_privesc.file}.",
                f"2. Scope all queries by authenticated tenant_id/owner_id in {f_bola.file}.",
            ],
        )

    # 5. CI/CD Supply-Chain Poisoning -> Production Secret Exfiltration
    f_cicd = _pick_first(active, tag_map, {"cicd_pwn_request"})
    if f_cicd and f_sec:
        _add_chain(
            "CI/CD Supply-Chain Poisoning -> Production Secret Exfiltration",
            "critical",
            [f_cicd, f_sec],
            "Untrusted pull requests can execute arbitrary commands in privileged CI runners and exfiltrate repository/deployment secrets.",
            [
                f"1. Replace pull_request_target PR-head checkouts and pass GitHub event inputs via env: in {f_cicd.file}.",
                "2. Rotate CI/deployment secrets and restrict workflow token permissions.",
            ],
        )

    chains.sort(key=lambda c: (-sev_rank(c.severity), c.title))
    return chains

