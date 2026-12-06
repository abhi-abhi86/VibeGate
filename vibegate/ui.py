"""Rich terminal UI and interactive review/patch/suppression loop."""

from __future__ import annotations

import os
import sys
import threading
import time

from rich import box
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.spinner import Spinner
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from vibegate import git
from vibegate.config import Config
from vibegate.engine import ScanReport, evaluate_policy
from vibegate.models import Finding, sev_rank
from vibegate.patcher import (
    apply_all_safe_fixes,
    apply_patch,
    propose_patch,
    run_authorized_tests,
    stage_patched_file,
    verify_finding_recheck,
)
from vibegate.suppress import save_suppression

SEV_STYLE = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "cyan",
    "info": "dim",
}

STATUS_LABELS = {
    "detected": "detected",
    "not_rechecked": "detected",
    "ai_candidate": "ai candidate",
    "ai_candidate_unverified": "ai candidate",
    "no_longer_reproduces": "fixed (rescan ok)",
    "still_reproduces": "still triggers",
    "patched_tests_passed": "patched (tests ok)",
    "patched_tests_failed": "patched (tests fail)",
}

BANNER_LINES = [
    (r" __     ___ _           ____       _       ", "bold bright_cyan"),
    (r" \ \   / (_) |__   ___ / ___| __ _| |_ ___ ", "bold cyan"),
    (r"  \ \ / /| | '_ \ / _ \ |  _ / _` | __/ _ \ ", "bold bright_blue"),
    (r"   \ V / | | |_) |  __/ |_| | (_| | ||  __/", "bold magenta"),
    (r"    \_/  |_|_.__/ \___|\____|\__,_|\__\___|", "bold bright_magenta"),
]

BANNER = "\n".join(f"[{style}]{line}[/{style}]" for line, style in BANNER_LINES) + (
    "\n[dim]  Pre-Commit & Repo Security Gate  •  SAST + Secrets + SCA + 2-Layer AI[/dim]"
    ""
)


def vulnerability_type(finding: Finding) -> str:
    """Classify the concrete vulnerability type strictly from the observed rule/category/title."""
    rid = finding.rule_id.lower()
    title = finding.title.lower()
    text = f"{rid} {title}"
    cat = finding.category

    if cat == "dependency":
        return "Vulnerable Dependency (Known CVE)"
    if "sql" in text or "rawsql" in text or "raw-sql" in text:
        return "SQL Injection (SQLi)"
    if any(k in text for k in ("ssti", "render_template_string")):
        return "Server-Side Template Injection (SSTI)"
    if any(k in text for k in ("xss", "cross-site scripting", "innerhtml", "document.write")):
        return "Cross-Site Scripting (XSS)"
    if any(k in text for k in ("subprocess", "os-system", "command", "pickle", "yaml", "deserializ", "eval", "exec")):
        return "Command / Code Injection (RCE)"
    if "traversal" in text:
        return "Path Traversal / Arbitrary File Read"
    if "ssrf" in text:
        return "Server-Side Request Forgery (SSRF)"
    if cat == "secret" or any(k in text for k in ("exposed-secret", "dotenv", "hardcoded-flask-secret")):
        return "Exposed Secret / Credential Leak"
    if "csrf" in text:
        return "Cross-Site Request Forgery (CSRF)"
    if "missing-xfo" in rid or "clickjacking" in text:
        return "Clickjacking (UI Redressing)"
    if "cors" in text:
        return "Cross-Origin Data Exposure (CORS Misconfiguration)"
    if "cookie" in text:
        return "Session Cookie Misconfiguration"
    if any(k in text for k in ("tls", "no-https", "hsts", "mixed-content")):
        return "Transport Security / Man-in-the-Middle (MitM) Risk"
    if any(k in text for k in ("weak-hash", "md5", "sha1")):
        return "Weak Cryptography / Password Hashing"
    if any(k in text for k in ("debug", "version-disclosure", "git-dir")):
        return "Sensitive Information / Debug Disclosure"
    if cat == "access_control" or any(k in text for k in ("idor", "auth", "login")):
        return "Broken Access Control / IDOR"
    if cat == "bug":
        return "Code Logic / Reliability Bug"
    return "Security Misconfiguration"


def threat_impact(finding: Finding) -> str:
    """Return a plain-English explanation of what will happen if this observed vulnerability is not fixed."""
    if finding.extra.get("impact"):
        return str(finding.extra["impact"])
    rid = finding.rule_id.lower()
    cat = finding.category
    if rid in ("web.exposure.dotenv", "web.body.password-over-http", "web.exposure.backup-sql"):
        return "If not fixed, attackers can steal database passwords, API keys, full SQL dumps, or user login credentials in cleartext."
    if rid == "web.body.sql-error-leak":
        return "If not fixed, attackers learn your database schema from SQL errors and can exploit unparameterized queries via SQL Injection to dump or alter data."
    if rid in ("web.exposure.git-dir", "web.exposure.ds-store", "web.exposure.phpinfo", "web.exposure.openapi"):
        return "If not fixed, attackers can map hidden files/endpoints, read environment details, or reconstruct source code."
    if rid in ("web.body.exposed-secret", "web.bundle.exposed-secret"):
        return "If not fixed, any visitor can extract this key from page source or JS bundles and abuse your API quota or backend data."
    if rid in ("web.http.no-https", "web.header.missing-hsts", "web.body.mixed-content") or "tls" in rid:
        return "If not fixed, attackers on the same network can intercept or tamper with traffic via a Man-in-the-Middle (MitM) attack."
    if rid in ("web.header.missing-csp", "web.header.weak-csp"):
        return "If not fixed, any XSS bug on the page can load external attacker scripts and exfiltrate user data."
    if rid == "web.header.missing-xfo":
        return "If not fixed, attackers can embed your site in a hidden iframe (Clickjacking) to trick users into unintended actions."
    if rid == "web.cookie.missing-flags":
        return "If not fixed, session cookies may be stolen via XSS (missing HttpOnly), leaked over HTTP (missing Secure), or abused via CSRF (missing SameSite)."
    if rid == "web.cors.wildcard":
        return "If not fixed, untrusted third-party websites can read responses from this endpoint inside a user's browser."
    if rid == "web.body.form-no-csrf":
        return "If not fixed, external sites can forge POST requests using a logged-in user's browser session (CSRF)."
    if rid in ("web.body.debug-leak", "web.header.version-disclosure"):
        return "If not fixed, attackers gain internal stack traces or exact software versions to target known CVEs."
    if cat == "secret":
        return (
            "Anyone with access to the repo or Git history can extract this credential to "
            "impersonate your service, access private data, or run up unauthorized API/cloud charges."
        )
    if "sql" in rid:
        return (
            "An attacker can manipulate the SQL query through user input to bypass login, "
            "exfiltrate sensitive database tables, or alter/delete records."
        )
    if any(k in rid for k in ("subprocess", "os-system", "exec", "eval", "ssti", "pickle", "yaml")):
        return (
            "An attacker can execute arbitrary OS commands or Python/JS code on your server "
            "(Remote Code Execution), leading to full system compromise."
        )
    if "xss" in rid:
        return (
            "An attacker can inject malicious JavaScript into victims' browsers to hijack "
            "sessions, steal cookies/tokens, or act on behalf of logged-in users."
        )
    if "ssrf" in rid:
        return (
            "An attacker can force your server to send requests to internal services, "
            "private networks, or cloud metadata endpoints to steal credentials."
        )
    if "path-traversal" in rid:
        return (
            "An attacker can use `../` sequences to read or overwrite arbitrary server files "
            "(such as `.env`, source code, or system credentials)."
        )
    if cat == "access_control":
        return (
            "A user can view, modify, or delete another user's private data without permission "
            "(Broken Access Control / IDOR)."
        )
    if "tls" in rid:
        return (
            "Disabling certificate checks allows a network attacker to intercept or tamper "
            "with sensitive traffic via a Man-in-the-Middle (MitM) attack."
        )
    if "weak-hash" in rid:
        return (
            "Attackers can crack weak MD5/SHA-1 hashes or forge collisions to compromise "
            "passwords or integrity checks."
        )
    if cat == "dependency":
        aliases = ", ".join((finding.extra.get("aliases") or [])[:3])
        ref = f"{finding.rule_id}" + (f" ({aliases})" if aliases else "")
        return (
            f"OSV advisory {ref} affects this package version. Actual impact depends on "
            "whether your code reaches the vulnerable function/path."
        )
    if "bare-except" in rid:
        return "Bare `except:` silently swallows unexpected errors, KeyboardInterrupt, and SystemExit, hiding crashes and security failures."
    if "mutable-default" in rid:
        return "Shared mutable default arguments (`[]`/`{}`) leak state between function calls or user requests, causing data corruption."
    if "is-literal" in rid:
        return "Using `is` instead of `==` compares memory identity rather than value, causing unpredictable logic branches."
    if "nan-equality" in rid:
        return "Comparing against `NaN` with `==`/`===` always evaluates to false, silently bypassing numeric validation."
    if "assignment-in-condition" in rid:
        return "Using `=` instead of `===` inside an `if` condition overwrites the variable and can bypass conditional checks."
    if "flask-debug" in rid:
        return "Flask debug mode exposes the Werkzeug interactive debugger, allowing remote code execution if reachable."
    if "hardcoded-flask-secret" in rid:
        return "Anyone who reads the source code can forge valid Flask session cookies and impersonate any user."
    if cat == "bug":
        return f"Code bug ({finding.rule_id}): can cause silent data corruption, logic bypasses, or unexpected runtime failures."
    return f"Security weakness ({finding.rule_id}): {finding.explanation}"


def attacker_scenario(finding: Finding) -> str:
    """Explain the concrete attack a hacker can perform before it is fixed."""
    if finding.extra.get("attacker_scenario"):
        return str(finding.extra["attacker_scenario"])
    text = f"{finding.rule_id} {finding.title} {finding.category}".lower()
    if "ssrf" in text or "imds" in text:
        return "SSRF to Cloud IMDS Attack: Hacker supplies http://169.254.169.254/latest/meta-data/ to steal temporary IAM credentials and pivot into cloud storage/databases."
    if "bola" in text or "idor" in text:
        return "BOLA / IDOR Enumeration Attack: Hacker authenticates as User A, increments object/tenant IDs in API requests, and downloads or modifies other customers' private records."
    if "jwt" in text or "auth" in text or "webhook" in text:
        return "Authentication / Token Forgery Attack: Hacker crafts an unsigned (alg=none) or forged JWT/webhook payload to impersonate admins or trigger unauthorized account/billing actions."
    if "cors" in text and "reflection" in text:
        return "Cross-Origin Account Takeover: Hacker hosts a malicious page that sends credentialed fetch() requests from a logged-in victim's browser and exfiltrates private API responses."
    if "source-map" in text or "git-" in text or "svn" in text:
        return "Source & Secret Harvesting Attack: Hacker downloads exposed .js.map/.git files, reconstructs proprietary source code, extracts hardcoded API keys, and targets internal endpoints."
    if "sql" in text or "sqli" in text:
        return "SQL Injection Attack: Hacker injects SQL syntax (' OR '1'='1' / UNION SELECT) to bypass login, dump user/password tables, or tamper with database records."
    if "pickle" in text or "yaml" in text or "ssti" in text or "shell-true" in text or "exec" in text:
        return "Remote Code Execution (RCE) Attack: Hacker sends a crafted payload to execute arbitrary OS commands on the server, steal environment secrets, or deploy ransomware."
    if "sri" in text:
        return "Magecart / CDN Supply-Chain Skimming Attack: If the third-party CDN is compromised, attackers inject malicious JS to skim passwords, tokens, or payment forms in users' browsers."
    if "secret" in text or "dotenv" in text or "heapdump" in text:
        return "Credential Compromise & Lateral Movement: Hacker extracts leaked API keys/DB URIs/heap tokens and accesses backend databases, cloud buckets, or third-party billing APIs directly."
    if "pwn-request" in text or "github-actions" in text:
        return "CI/CD Supply-Chain Poisoning: Hacker opens a pull request with malicious code/title, executes commands in a privileged runner, and exfiltrates repository/production secrets."
    if "no-https" in text or "verify-false" in text or "tls" in text:
        return "Man-in-the-Middle (MitM) Interception: Attacker on Wi-Fi/ISP network intercepts or modifies unencrypted traffic, stealing session cookies and login credentials."
    if "xfo" in text or "clickjack" in text:
        return "Clickjacking (UI Redressing) Attack: Attacker embeds the site inside a transparent iframe on a decoy page to trick logged-in users into clicking sensitive buttons."
    if "csp" in text or "xss" in text:
        return "Cross-Site Scripting (XSS) Session Hijacking: Attacker injects malicious JavaScript to steal session tokens, perform actions as the victim, or redirect users."
    return f"Targeted Exploitation ({finding.rule_id}): Attacker leverages this weakness to bypass intended controls or access unauthorized data/functionality."


def access_methods(finding: Finding) -> list[str]:
    """Return multiple safe, distinct verification methods so a developer can cross-check a finding."""
    methods: list[str] = []
    if finding.extra.get("access_methods") and isinstance(finding.extra["access_methods"], list):
        methods.extend(str(m).strip() for m in finding.extra["access_methods"] if str(m).strip())
    elif finding.extra.get("access_example"):
        methods.append(str(finding.extra["access_example"]).strip())

    rid = finding.rule_id.lower()
    title = finding.title.lower()
    text = f"{rid} {title}"
    cat = finding.category
    url = str(finding.extra.get("tested_url") or finding.file)

    if rid == "web.http.no-https":
        extras = [
            f"curl -sI {url} (verify HTTP status and missing Location: https:// redirect)",
            f"curl -sI https://{finding.file.split(':')[0]} (test if HTTPS port 443 responds)",
            "Browser DevTools -> Network -> check Scheme column (http vs https)",
        ]
    elif rid == "web.header.missing-xfo":
        extras = [
            f"curl -sI {url} | grep -iE 'x-frame-options|content-security-policy'",
            f'Local HTML check: <iframe src="{url}"></iframe> (check if browser blocks framing)',
            "Browser DevTools -> Network -> Response Headers -> inspect X-Frame-Options & CSP frame-ancestors",
        ]
    elif rid.startswith("web.header."):
        extras = [
            f"curl -sI {url} (inspect raw response headers)",
            "Browser DevTools -> Network -> Document -> Response Headers",
            f"vibegate audit {url} --recheck <baseline.json> (cross-check after deploy)",
        ]
    elif rid == "web.cookie.missing-flags":
        extras = [
            f"curl -sI {url} | grep -i set-cookie",
            "Browser DevTools -> Application -> Cookies -> inspect HttpOnly, Secure, SameSite columns",
        ]
    elif rid == "web.cors.wildcard":
        extras = [
            f"curl -sI -H 'Origin: https://untrusted.example' {url} | grep -i access-control",
            "Browser DevTools -> Console -> test fetch() from another origin",
        ]
    elif rid.startswith("web.tls."):
        extras = [
            f"openssl s_client -connect {finding.file.split(':')[0]}:443 -servername {finding.file.split(':')[0]}",
            f"curl -vI {url} (inspect TLS handshake & certificate chain)",
        ]
    elif rid.startswith("web.exposure.") or rid == "web.bundle.exposed-secret":
        extras = [
            f"curl -i {url} (verify HTTP 200 status and response body)",
            "Browser -> open URL or DevTools Sources/Network to confirm public readability",
        ]
    elif cat == "secret" or any(k in text for k in ("secret", "token", "api_key", "private_key", "hardcoded")):
        extras = [
            f"Inspect {finding.location} in source",
            "git log -p -S <key_prefix> (check if credential was committed in Git history)",
        ]
    elif any(k in text for k in ("sql", "rawsql", "extra")):
        extras = [
            f"Test in local/staging suite with quote input: ' OR '1'='1' -- at {finding.location}",
            "Inspect DB query call for string interpolation vs parameterized placeholders (%s / ?)",
        ]
    elif any(k in text for k in ("ssti", "render_template_string")):
        extras = [
            f"Test in local/staging with template expression {{{{7*7}}}} at {finding.location}",
            "Check if user input is passed into template source instead of context variables",
        ]
    elif any(k in text for k in ("xss", "cross-site scripting", "innerhtml", "document.write", "html")):
        extras = [
            f"Test in local/staging with harmless marker: <script>alert(1)</script> or ?q=<svg onload=alert(1)>",
            "Browser DevTools -> Elements -> verify whether HTML special characters are escaped",
        ]
    elif any(k in text for k in ("command", "shell", "subprocess", "os.system", "eval", "exec")):
        extras = [
            f"Inspect subprocess/shell call at {finding.location} for shell=True or dynamic string",
            "Test locally with harmless separator (e.g. ; echo test) in staging",
        ]
    elif any(k in text for k in ("path traversal", "traversal", "send_file")):
        extras = [
            f"Test in local/staging with ?file=../../etc/passwd at {finding.location}",
            "Verify path canonicalization (os.path.realpath) + base-directory prefix check",
        ]
    elif cat == "access_control" or any(k in text for k in ("idor", "auth", "login", "csrf", "ownership")):
        extras = [
            f"Replay request at {finding.location} without session/auth cookie (expect 401/403)",
            "Replay request logged in as User B against User A's resource ID (verify ownership check)",
        ]
    else:
        extras = [f"Verify input/configuration reaching {finding.location}"]

    for ex in extras:
        if ex not in methods:
            methods.append(ex)
    return methods[:3]


def _stream_api_text(
    console: Console,
    label: str,
    text: str,
    style: str = "bold green",
    *,
    force_stream: bool = False,
) -> None:
    """Render an AI answer with a fast, API-style streaming typewriter effect in interactive terminals."""
    clean = (text or "").strip()
    if not clean:
        return
    is_tty = force_stream or (console.is_terminal and "PYTEST_CURRENT_TEST" not in os.environ)
    if not is_tty:
        return

    tokens = clean.split(" ")
    total = len(tokens)
    # Keep total animation quick (~0.35s-0.65s max) regardless of answer length
    delay = min(0.018, 0.55 / max(1, total))
    step = 1 if total <= 45 else max(2, total // 40)

    def _build_line(shown: str, cursor: str) -> Text:
        out = Text()
        out.append(f"{label}: ", style="bold cyan")
        out.append(shown, style=style)
        if cursor:
            out.append(cursor, style="bold magenta")
        return out

    with Live(_build_line("", "▌"), console=console, refresh_per_second=35, transient=True) as live:
        for i in range(step, total + step, step):
            chunk = " ".join(tokens[:i])
            live.update(_build_line(chunk, "▌" if i < total else ""))
            time.sleep(delay)
    console.print(_build_line(clean, ""))


def access_example(finding: Finding) -> str:
    """Return numbered verification/access methods so the developer can cross-check step by step."""
    methods = access_methods(finding)
    if len(methods) == 1:
        return methods[0]
    return "\n".join(f"{i}) {m}" for i, m in enumerate(methods, 1))


def print_banner(console: Console) -> None:
    logo = Text()
    for line, style in BANNER_LINES:
        logo.append(line + "\n", style=style)
    tagline = Text.assemble(
        ("⚡ ", "bold yellow"),
        ("Pre-Commit, Repo & Web Security Gate", "bold white"),
        ("  •  ", "dim"),
        ("SAST · Secrets · SCA · Purple-Team · Multi-AI", "cyan"),
    )
    console.print(
        Panel(
            Group(logo, tagline),
            box=box.ROUNDED,
            border_style="bright_cyan",
            padding=(1, 2),
            expand=False,
        )
    )


class LiveScanDisplay:
    """Real-time TUI progress panel during cloning, scanning, AI review, and cleanup."""

    def __init__(self, console: Console) -> None:
        self.console = console
        self.phase = "Preparing scan..."
        self.steps: list[tuple[str, str]] = []  # (status_icon, message)
        self._lock = threading.Lock()
        self._live: Live | None = None

    def __enter__(self) -> "LiveScanDisplay":
        if self.console.is_terminal:
            self._live = Live(self._render(), console=self.console, refresh_per_second=10, transient=True)
            self._live.__enter__()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._live is not None:
            self._live.__exit__(exc_type, exc, tb)
        # Print a concise final progress summary so the steps remain visible above the report
        for icon, msg in self.steps:
            self.console.print(f"  {icon} {msg}")

    def update(self, event: str, msg: str) -> None:
        with self._lock:
            if event in ("clone_start", "scanners_start", "ai_start"):
                self.phase = msg
                self.steps.append(("[cyan]•[/cyan]", msg))
            elif event in ("clone_done", "scanner_done", "ai_done", "cleanup_done"):
                self.steps.append(("[green]✓[/green]", msg))
            else:
                self.steps.append(("[dim]•[/dim]", msg))
            if self._live is not None:
                self._live.update(self._render())

    def _render(self) -> Panel:
        spinner = Spinner("dots", text=Text(f" {self.phase}", style="bold cyan"))
        lines = [spinner]
        for icon, msg in self.steps[-8:]:
            lines.append(Text.from_markup(f"  {icon} {msg}"))
        return Panel(Group(*lines), title="VibeGate Live Scan", border_style="magenta", expand=False)


def _open_tty_input():
    """Inside a git pre-commit hook stdin is often /dev/null; try /dev/tty if available."""
    if sys.stdin.isatty():
        return sys.stdin
    try:
        return open("/dev/tty", "r", encoding="utf-8", errors="replace")
    except OSError:
        return None


def _status_text(f: Finding) -> str:
    if f.suppressed:
        return "suppressed"
    if f.dismissed:
        return "dismissed"
    if f.extra.get("check_status"):
        obs = f.extra.get("observations") or []
        return f"{f.extra['check_status']} ({len(obs)})" if len(obs) > 1 else str(f.extra["check_status"])
    return STATUS_LABELS.get(f.verification_status, f.verification_status)


def _render_detail_panel(idx: int, f: Finding, report: ScanReport, console: Console) -> None:
    sev_style = SEV_STYLE.get(f.severity, "white")
    is_temp = "/var/folders/" in report.target_root or report.target_root.startswith("/tmp/")
    if report.scanned_version.startswith("git:") or is_temp or not os.path.isdir(report.target_root):
        full_path = f"{f.scanned_version} -> {f.file}"
    else:
        full_path = os.path.join(report.target_root, f.file)
    line_info = f"Line {f.start_line}" if f.start_line else "File-level"
    if f.end_line and f.end_line != f.start_line:
        line_info = f"Lines {f.start_line}-{f.end_line}"

    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold", width=13, no_wrap=True)
    grid.add_column()
    grid.add_row("File", f"[cyan]{f.location}[/cyan] ({line_info})   [dim]Rule: {f.rule_id} · {f.source_label}[/dim]")
    grid.add_row("Type", Text(vulnerability_type(f), style="bold yellow"))
    if f.extra.get("check_status") or f.extra.get("severity_rationale"):
        status_str = f"{f.extra.get('check_status', _status_text(f))} · Confidence: {f.confidence.upper()}"
        if f.extra.get("severity_rationale"):
            status_str += f" — {f.extra['severity_rationale']}"
        grid.add_row("Assessment", Text(status_str, style="cyan"))
    grid.add_row("Path", Text(full_path, style="dim"))
    grid.add_row("Code", Text(_pinpoint_code(report.target_root, f)))
    if f.extra.get("tested_url") or f.extra.get("observations"):
        ev_parts = []
        if f.extra.get("tested_url"):
            sc = f.extra.get("status_code")
            m = f.extra.get("method", "GET")
            ev_parts.append(f"{m} {f.extra['tested_url']}" + (f" (HTTP {sc})" if sc is not None else ""))
        chain = f.extra.get("redirect_chain") or []
        if len(chain) > 1:
            ev_parts.append("Redirects: " + " -> ".join(chain))
        obs = f.extra.get("observations") or []
        if len(obs) > 1:
            urls = ", ".join(f.extra.get("affected_urls") or [])
            ev_parts.append(f"Observations ({len(obs)}): {urls}")
        if ev_parts:
            grid.add_row("Evidence", Text(" | ".join(ev_parts), style="dim"))
    grid.add_row("Observed", Text(f.extra.get("observed") or f.explanation))
    if f.extra.get("missing_control"):
        grid.add_row("Missing", Text(f.extra["missing_control"]))
    if f.extra.get("likely_cause"):
        grid.add_row("Likely Cause", Text(f.extra["likely_cause"]))
    grid.add_row("If Unfixed", Text(threat_impact(f), style="red"))
    grid.add_row("Attack Type", Text(attacker_scenario(f), style="bold red"))
    if f.extra.get("not_confirmed"):
        grid.add_row("Not Confirmed", Text(f.extra["not_confirmed"], style="dim"))
    grid.add_row("Access", Text(access_example(f), style="yellow"))
    if f.extra.get("cwe"):
        grid.add_row("CWE", Text(str(f.extra["cwe"]), style="magenta"))
    if f.extra.get("execution_path"):
        grid.add_row("Exec Path", Text(" -> ".join(str(p) for p in f.extra["execution_path"]), style="cyan"))
    grid.add_row("Fix", Text(f.remediation, style="green"))
    if f.extra.get("exact_fix"):
        grid.add_row("Exact Patch", Text(str(f.extra["exact_fix"]), style="bold green"))

    console.print(
        Panel(
            grid,
            title=Text(f"#{idx} [{f.severity.upper()}] {f.title}"),
            border_style=sev_style,
            box=box.ROUNDED,
            expand=False,
        )
    )


CONSENSUS_BADGES = {
    "2/2_safe": "[bold green][AI Consensus: 2/2 Safe][/bold green]",
    "2/2_vulnerable": "[bold red][AI Consensus: 2/2 Vulnerable][/bold red]",
    "debate_resolved": "[bold yellow][AI Consensus: Debate Resolved][/bold yellow]",
    "single_fallback": "[yellow][AI: Single Fallback][/yellow]",
    "single": "[dim][AI: Single Model][/dim]",
}


def redact_personal_data(report: ScanReport) -> ScanReport:
    """Scrub local OS usernames/home paths and personal email addresses from a ScanReport."""
    import re as _re

    def _scrub(val: str) -> str:
        s = _re.sub(r"(/Users/|/home/|C:\\\\Users\\\\)[^/\\\\\s]+", r"\1[REDACTED_USER]", val)
        s = _re.sub(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b", "[REDACTED_EMAIL]", s)
        return s

    report.target_root = _scrub(report.target_root)
    for f in report.findings:
        f.file = _scrub(f.file)
        f.evidence = _scrub(f.evidence)
        f.explanation = _scrub(f.explanation)
        f.remediation = _scrub(f.remediation)
        f.code_snippet = _scrub(f.code_snippet)
    return report


def _executive_posture_summary(report: ScanReport) -> dict:
    """Compute a company-standard executive risk rating, severity counts, and plain-English summary."""
    active = report.active_findings
    counts = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    for f in active:
        sev = (f.severity or "info").lower()
        counts[sev] = counts.get(sev, 0) + 1

    if counts["critical"] > 0 or getattr(report, "attack_chains", None):
        risk_rating = "CRITICAL"
    elif counts["high"] > 0:
        risk_rating = "HIGH"
    elif counts["medium"] > 0:
        risk_rating = "MODERATE"
    elif counts["low"] > 0:
        risk_rating = "LOW"
    else:
        risk_rating = "CLEAN"

    if not active:
        plain = (
            f"Automated security assessment of {report.target_root} found 0 active vulnerabilities across "
            f"{len(report.files_scanned)} scanned target(s). Release gate status: PASS."
        )
    else:
        top = active[0]
        chain_note = f" {len(report.attack_chains)} correlated attack chain(s) were identified." if getattr(report, "attack_chains", None) else ""
        action = "Release is BLOCKED until high/critical risks are remediated." if report.policy_blocked else "Review recommended fixes below."
        plain = (
            f"Assessment of {report.target_root} identified {len(active)} active finding(s) "
            f"({counts['critical']} Critical, {counts['high']} High, {counts['medium']} Medium, {counts['low']} Low, {counts['info']} Info)."
            f"{chain_note} Top priority: {top.title} ({top.location}). {action}"
        )

    counts_line = (
        f"Critical: {counts['critical']} | High: {counts['high']} | Medium: {counts['medium']} | "
        f"Low: {counts['low']} | Info: {counts['info']}"
    )
    return {"risk_rating": risk_rating, "counts": counts, "counts_line": counts_line, "plain_summary": plain}


def _build_compromise_playbook(report: ScanReport) -> list[dict]:
    """Summarize major attack vectors, their root causes, and how they compromise the system."""
    active = report.active_findings
    is_web_only = report.scanned_version.startswith("web:") and len(report.files_scanned) <= 1
    vectors = [
        (
            "SQL Injection (SQLi)",
            ("sql", "sqli"),
            "String-interpolated SQL queries (f-strings / concatenation) instead of parameterized placeholders.",
            "Hackers inject SQL syntax to bypass login, dump user/password tables, or tamper with/delete database records.",
            True,
        ),
        (
            "Cross-Site Scripting (XSS) & Missing CSP",
            ("xss", "csp", "innerhtml"),
            "Unescaped user input rendered in HTML/DOM or missing Content-Security-Policy header.",
            "Hackers execute malicious JavaScript in victims' browsers to hijack sessions, steal tokens, or perform unauthorized actions.",
            False,
        ),
        (
            "Broken Object / Tenant Access Control (BOLA / IDOR)",
            ("bola", "idor", "access_control", "unauth-openapi"),
            "API/DB queries fetch records by ID without checking authenticated user_id or tenant_id ownership.",
            "Any logged-in or unauthenticated attacker can enumerate IDs and download or modify other customers' private data.",
            True,
        ),
        (
            "Credentialed CORS & JWT Auth Bypass",
            ("cors", "jwt", "alg-none", "verify-false"),
            "Reflecting arbitrary Origin with Allow-Credentials: true, or accepting unsigned/unverified JWTs.",
            "Attackers forge admin tokens or steal authenticated API responses cross-origin, causing full account takeover.",
            False,
        ),
        (
            "Secret, Source Map & Config Exposure",
            ("secret", "dotenv", "source-map", "git-", "heapdump", "backup-sql"),
            "Hardcoded credentials, public .env/.git/.js.map files, or exposed database backups.",
            "Hackers harvest API keys, DB URIs, and source code directly to access production databases and cloud accounts.",
            False,
        ),
        (
            "SSRF to Cloud Metadata (IMDS)",
            ("ssrf", "imds", "169.254.169.254"),
            "Outbound HTTP requests using unvalidated user URLs without private/link-local IP blocking.",
            "Hackers query http://169.254.169.254 to steal temporary cloud IAM credentials and pivot across your cloud infrastructure.",
            True,
        ),
        (
            "Remote Code Execution (RCE) & Deserialization",
            ("pickle", "yaml", "shell-true", "ssti", "exec", "eval"),
            "Unsafe deserialization (pickle/yaml.load), shell=True commands, or server-side template injection.",
            "Hackers execute arbitrary OS commands on your server, steal environment secrets, or deploy ransomware.",
            True,
        ),
        (
            "Unencrypted Transport & MitM",
            ("no-https", "tls", "hsts", "verify-false"),
            "Serving traffic over plain HTTP without HTTPS redirect, weak TLS, or disabled certificate verification.",
            "Network attackers intercept or tamper with login credentials, session cookies, and sensitive user data.",
            False,
        ),
    ]
    rows: list[dict] = []
    for name, kws, cause, compromise, needs_code in vectors:
        matched = [
            f for f in active
            if any(k in f"{f.rule_id} {f.title} {f.category}".lower() for k in kws)
        ]
        if matched:
            status = f"CONFIRMED RISK ({len(matched)} finding(s))"
        elif needs_code and is_web_only:
            status = "REQUIRES CODE SCAN (--code)"
        else:
            status = "NOT DETECTED"
        rows.append({
            "vector": name,
            "status": status,
            "cause": cause,
            "compromise": compromise,
            "locations": ", ".join(f.location for f in matched[:3]),
        })
    return rows


def _suppressed_audit_rows(report: ScanReport) -> list[dict]:
    """Build an audit trail for suppressed/dismissed ('intentional') risks with approver and remaining user risk."""
    sup_meta = {
        (s.rule_id, s.file, s.line): s
        for s in (getattr(report, "suppressions_loaded", None) or [])
    }
    rows: list[dict] = []
    for f in report.suppressed_findings:
        meta = sup_meta.get((f.rule_id, f.file, f.start_line)) or sup_meta.get((f.rule_id, f.file, None))
        approver = (meta.added_by if meta and meta.added_by else "developer")
        status = "Suppressed" if f.suppressed else "Dismissed"
        reason = f.suppression_reason or f.dismiss_note or (meta.reason if meta else "No justification provided")
        rows.append({
            "severity": f.severity.upper(),
            "title": f.title,
            "location": f.location,
            "rule_id": f.rule_id,
            "status": status,
            "approved_by": approver,
            "reason": reason,
            "remaining_risk": threat_impact(f),
        })
    return rows


def _extract_site_data_map(report: ScanReport) -> dict:
    """Return site_data_map from web-audit scanner metadata if present."""
    for sr in getattr(report, "scanner_results", None) or []:
        if isinstance(sr.metadata, dict) and sr.metadata.get("site_data_map"):
            return sr.metadata["site_data_map"]
    return {}


def _extract_recheck_summary(report: ScanReport) -> dict | None:
    """Return baseline recheck summary from scanner metadata if present."""
    for sr in getattr(report, "scanner_results", None) or []:
        if isinstance(sr.metadata, dict) and sr.metadata.get("recheck"):
            return sr.metadata["recheck"]
    return None


def _stack_remediation_snippet(f: Finding, stacks: list[str]) -> str:
    """Generate a copy-pasteable stack-aware remediation snippet for common findings."""
    if f.extra.get("exact_fix"):
        return str(f.extra["exact_fix"])
    rid = (f.rule_id or "").lower()
    stack_set = {s.lower() for s in (stacks or [])}

    if "missing-csp" in rid:
        if "next.js" in stack_set:
            return (
                "// next.config.js\n"
                "async headers() {\n"
                "  return [{ source: '/(.*)', headers: [{ key: 'Content-Security-Policy', value: \"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'\" }] }];\n"
                "}"
            )
        if "nginx" in stack_set:
            return "add_header Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'\" always;"
        return "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'"

    if "missing-hsts" in rid:
        if "nginx" in stack_set:
            return "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\" always;"
        if "next.js" in stack_set:
            return "{ key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains; preload' }"
        return "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"

    if "cors" in rid:
        if "express" in stack_set:
            return "app.use(cors({ origin: ['https://app.example.com'], credentials: true }));"
        if "fastapi" in stack_set:
            return "app.add_middleware(CORSMiddleware, allow_origins=['https://app.example.com'], allow_credentials=True, allow_methods=['GET', 'POST'])"
        return "Access-Control-Allow-Origin: https://app.example.com  # Never reflect arbitrary Origin with Credentials: true"

    if "cookie" in rid:
        return "Set-Cookie: session=<token>; HttpOnly; Secure; SameSite=Lax; Path=/"

    if "form-no-csrf" in rid:
        if "django" in stack_set:
            return "<form method=\"POST\">{% csrf_token %} ...</form>"
        return "<input type=\"hidden\" name=\"csrf_token\" value=\"{{ csrf_token }}\" />"

    if "hydration" in rid:
        return "// Return only non-sensitive public fields in getServerSideProps / SSR payload:\nreturn { props: { publicProfile: { id: user.id, displayName: user.displayName } } };"

    if "unsafe-sink" in rid:
        return "// Replace innerHTML with textContent or sanitize first:\nelement.textContent = untrustedValue;"

    if "postmessage-no-origin" in rid:
        return "window.addEventListener('message', (event) => {\n  if (event.origin !== 'https://trusted.example.com') return;\n  // handle event.data safely\n});"

    if "missing-sri" in rid:
        return "<script src=\"https://cdn.example.com/lib.js\" integrity=\"sha384-<hash>\" crossorigin=\"anonymous\"></script>"

    if "reflected-xss-canary" in rid:
        return "// Escape HTML output (e.g. Jinja2 autoescape=True, React JSX {}, or html.escape(val)) and set CSP"

    if "open-redirect" in rid:
        return "// Allowlist relative paths only:\nif not target.startswith('/') or target.startswith('//'):\n    target = '/'"

    if "proxy-acl-bypass" in rid:
        if "nginx" in stack_set:
            return "proxy_set_header X-Original-URL \"\";\nproxy_set_header X-Rewrite-URL \"\";"
        return "// Strip X-Original-URL / X-Rewrite-URL at proxy and enforce auth inside backend handlers"

    if "host-header-injection" in rid:
        if "django" in stack_set:
            return "ALLOWED_HOSTS = ['app.example.com']  # Never use ['*'] in production"
        return "// Ignore untrusted X-Forwarded-Host headers and validate Host against an allowlist"

    if "unauth-api-data" in rid:
        return "// Require session/JWT auth middleware on this API route before returning user records"

    if "bola-idor" in rid:
        return "// Enforce object-level ownership check: if resource.owner_id != current_user.id: return 403"

    if "llm-output-to-" in rid or "system-prompt-user-interpolation" in rid or "langchain-dangerous-flag" in rid:
        return (
            "from vibegate.ai_guard import check_prompt_injection, sanitize_untrusted_context, validate_tool_call\n"
            "safe_ctx = sanitize_untrusted_context(untrusted_input)\n"
            "ok, reason = validate_tool_call(tool_name, tool_args, allowed_tools={'search_docs'})"
        )

    return f.remediation


def _build_fix_roadmap(report: ScanReport) -> list[dict]:
    """Rank top active findings by blast radius (attack chains broken + severity + user data impact)."""
    active = [f for f in report.active_findings if f.extra.get("finding_kind") != "hardening"]
    if not active:
        return []
    chains = getattr(report, "attack_chains", None) or []
    smap = _extract_site_data_map(report)
    stacks = smap.get("detected_stack") or getattr(report, "detected_stacks", None) or []
    sev_weights = {"critical": 40, "high": 25, "medium": 12, "low": 5, "info": 1}

    scored: list[tuple[int, int, Finding]] = []
    for f in active:
        chains_broken = 0
        for ch in chains:
            steps = ch.get("steps") or []
            step_titles = ch.get("step_titles") or []
            if f.id in steps or f.title in step_titles or f.rule_id in str(ch):
                chains_broken += 1
        data_bonus = 10 if any(k in (f.rule_id or "") for k in ("secret", "password", "cookie", "hydration", "cors", "sql")) else 0
        score = sev_weights.get((f.severity or "info").lower(), 1) + chains_broken * 30 + data_bonus
        scored.append((score, chains_broken, f))

    scored.sort(key=lambda item: (-item[0], item[2].title))
    roadmap: list[dict] = []
    for rank, (_, chains_broken, f) in enumerate(scored[:5], 1):
        roadmap.append({
            "rank": rank,
            "finding": f,
            "chains_broken": chains_broken,
            "snippet": _stack_remediation_snippet(f, stacks),
            "verify_cmd": access_example(f),
        })
    return roadmap


def _build_user_safety_card(report: ScanReport) -> dict:
    """Build a plain-English User Safety Card summarizing what user data is at risk and how fixes protect users."""
    smap = _extract_site_data_map(report)
    if smap.get("user_safety_summary"):
        return smap["user_safety_summary"]

    active = report.active_findings
    exposed: list[str] = []
    for f in active:
        cat = (f.category or "").lower()
        rid = (f.rule_id or "").lower()
        if cat == "secret" or "secret" in rid or "password" in rid:
            exposed.append("Credentials or API keys exposed")
        elif "sql" in rid or cat == "injection":
            exposed.append("Database/user records potentially exposed to injection")
        elif "cookie" in rid or "cors" in rid or "hydration" in rid:
            exposed.append("User session or personal data exposed in browser/API responses")
    exposed = list(dict.fromkeys(exposed))
    if not exposed:
        return {
            "exposed_user_data": [],
            "unfixed_risk": "No direct user-data exposure findings detected in active checks.",
            "protected_after_fix": "User credentials, sessions, and application data remain protected.",
        }
    return {
        "exposed_user_data": exposed,
        "unfixed_risk": f"Users face {len(exposed)} active data-exposure risk(s): " + "; ".join(exposed[:3]) + ".",
        "protected_after_fix": "Applying the Priority Fix Roadmap closes credential, injection, and session exposure paths for users.",
    }


def render_markdown_report(report: ScanReport) -> str:
    """Render a company-standard Markdown security report (executive summary + detailed developer playbook)."""
    active = report.active_findings
    posture = _executive_posture_summary(report)
    status_line = "BLOCKED" if report.policy_blocked else "PASS"
    lines = [
        "# VibeGate Security Report",
        "",
        "## Executive Overview",
        "",
        f"- **Target:** `{report.target_root}` (`{report.scanned_version}`)",
        f"- **Overall Risk Rating:** **{posture['risk_rating']}** | **Release Gate:** **{status_line}** (threshold: `{report.policy_fail_on}`)",
        f"- **Severity Breakdown:** {posture['counts_line']}",
        f"- **Executive Summary:** {posture['plain_summary']}",
        f"- **Scan Duration:** {report.duration_ms / 1000:.2f}s",
    ]
    if report.detected_stacks:
        lines.append(f"- **Detected Stack:** {', '.join(report.detected_stacks)}")
    lines.append("")

    if report.scanned_version.startswith("web:"):
        from vibegate.web_audit import compute_web_grade_breakdown

        bd = compute_web_grade_breakdown(report.findings, fail_on=report.policy_fail_on)
        lines.extend([
            "## Executive Summary & Score Breakdown",
            "",
            f"- **Security Grade:** {bd['grade']} ({bd['score']}/100)",
            f"- **Scoring Method:** Start at 100; deduct once per unique rule (Critical -30, High -20, Medium -10, Low -4, Info/Hardening 0; duplicates not double-counted).",
            f"- **Verdict Rule:** {bd['policy_rule']}",
        ])
        if bd["deductions"]:
            lines.append("- **Findings Affecting Score:** " + ", ".join(f"`{d['rule_id']}` (-{d['points']})" for d in bd["deductions"]))
        lines.append("")

    if not active:
        lines.append("No active vulnerabilities or security risks were detected in tested checks.")
        sup_rows = _suppressed_audit_rows(report)
        if sup_rows:
            lines.extend(["", "## Acknowledged / Suppressed Risks Audit Trail", ""])
            for idx, r in enumerate(sup_rows, 1):
                lines.append(
                    f"- **{idx}. [{r['severity']}] {r['title']}** (`{r['location']}` / `{r['rule_id']}`) — "
                    f"{r['status']} by `{r['approved_by']}` (Reason: {r['reason']}). **Remaining Risk to Users:** {r['remaining_risk']}"
                )
        return "\n".join(lines) + "\n"

    if getattr(report, "attack_chains", None):
        lines.extend(["## Critical Attack Chains", ""])
        for ch in report.attack_chains:
            steps = " -> ".join(ch.get("step_titles") or ch.get("steps") or [])
            lines.append(f"### [{str(ch.get('severity', 'critical')).upper()}] {ch.get('title', 'Attack Chain')}")
            if steps:
                lines.append(f"- **Chain:** {steps}")
            if ch.get("blast_radius"):
                lines.append(f"- **Blast Radius:** {ch['blast_radius']}")
            if ch.get("priority_fix_order"):
                lines.append("- **Break-the-Chain Fix Order:**")
                for step in ch["priority_fix_order"]:
                    lines.append(f"  - {step}")
            lines.append("")

    ai_trace = getattr(report.ai_result, "reasoning_trace", None) or {}
    conclusion = ai_trace.get("refined_answer") or ai_trace.get("judge")
    if conclusion:
        lines.extend(["## AI Consensus & Conclusion", "", conclusion, ""])

    playbook = _build_compromise_playbook(report)
    lines.extend([
        "## System Compromise & Attack-Vector Analysis",
        "",
        "| Attack Vector | Status | Root Cause | How It Can Compromise Your System |",
        "|---|---|---|---|",
    ])
    for row in playbook:
        lines.append(
            f"| {row['vector']} | **{row['status']}** | {row['cause']} | {row['compromise']} |"
        )
    lines.append("")

    safety_card = _build_user_safety_card(report)
    smap = _extract_site_data_map(report)
    lines.extend([
        "## User Safety & Site Data Map",
        "",
        f"- **If Left Unfixed:** {safety_card['unfixed_risk']}",
        f"- **Protected State After Fixes:** {safety_card['protected_after_fix']}",
    ])
    if safety_card.get("exposed_user_data"):
        lines.append("- **User Data Currently at Risk:** " + ", ".join(safety_card["exposed_user_data"]))
    if smap:
        if smap.get("detected_stack"):
            lines.append(f"- **Detected Web Stack:** {', '.join(smap['detected_stack'])}")
        if smap.get("hydration_sources"):
            lines.append(f"- **Hydration / Client State Detected:** {', '.join(smap['hydration_sources'])}")
        if smap.get("data_collection_points"):
            lines.append(f"- **User Data Collection Forms ({len(smap['data_collection_points'])}):**")
            for pt in smap["data_collection_points"][:10]:
                lines.append(
                    f"  - `{pt['method']} {pt['target']}` — fields: {', '.join(pt['sensitive_fields'])}, "
                    f"HTTPS: {pt['encrypted_in_transit']}, CSRF token: {pt['csrf_token_present']}"
                )
        if smap.get("third_party_domains"):
            lines.append(f"- **Third-Party Domains Loaded ({len(smap['third_party_domains'])}):**")
            for tp in smap["third_party_domains"][:15]:
                lines.append(f"  - `{tp['domain']}` ({tp['resource_type']}, SRI: {tp['has_sri']})")
        if smap.get("api_endpoints_discovered"):
            lines.append(f"- **Frontend API Endpoints Discovered:** {', '.join(f'`{e}`' for e in smap['api_endpoints_discovered'][:10])}")
    lines.append("")

    roadmap = _build_fix_roadmap(report)
    if roadmap:
        lines.extend(["## Developer Superpower: Priority Fix Roadmap", ""])
        for item in roadmap:
            f = item["finding"]
            chain_note = f" (Breaks {item['chains_broken']} attack chain(s))" if item["chains_broken"] else ""
            lines.extend([
                f"### Priority #{item['rank']}: [{f.severity.upper()}] {f.title}{chain_note}",
                f"- **Copy-Paste Stack Fix:**\n```\n{item['snippet']}\n```",
                f"- **Verify Fix:** `{item['verify_cmd']}`",
                "",
            ])

    issues = [f for f in active if f.extra.get("finding_kind") != "hardening"]
    hardening = [f for f in active if f.extra.get("finding_kind") == "hardening"]

    if issues:
        lines.extend([
            "## Confirmed Security Findings",
            "",
            "| # | Severity | Type | Location | Title | How to Access / Example |",
            "|---:|---|---|---|---|---|",
        ])
        for idx, f in enumerate(issues, 1):
            vtype = vulnerability_type(f).replace("|", "\\|")
            loc = f.location.replace("|", "\\|")
            title = f.title.replace("|", "\\|")
            ex = access_example(f).replace("|", "\\|")
            lines.append(f"| {idx} | {f.severity.upper()} | {vtype} | `{loc}` | {title} | `{ex}` |")

    if hardening:
        lines.extend([
            "",
            "## Hardening Opportunities (Informational — 0 Score Impact)",
            "",
            "| # | Severity | Location | Recommendation |",
            "|---:|---|---|---|",
        ])
        for idx, f in enumerate(hardening, 1):
            lines.append(f"| {idx} | {f.severity.upper()} | `{f.location}` | {f.title} |")

    lines.extend(["", "## Detailed Findings & Fixes", ""])
    for idx, f in enumerate(active, 1):
        obs_count = len(f.extra.get("observations") or [])
        lines.extend([
            f"### {idx}. [{f.severity.upper()}] {f.title}",
            f"- **Status:** {f.extra.get('check_status', _status_text(f))} | **Confidence:** {f.confidence.upper()}" + (f" ({obs_count} observation(s))" if obs_count > 1 else ""),
            f"- **Location:** `{f.location}` (`{f.rule_id}` via {f.source_label})",
            f"- **Type:** {vulnerability_type(f)}",
        ])
        if f.extra.get("severity_rationale"):
            lines.append(f"- **Severity & Confidence Rationale:** {f.extra['severity_rationale']}")
        if f.extra.get("affected_urls"):
            lines.append(f"- **Affected URL(s):** {', '.join(f'`{u}`' for u in f.extra['affected_urls'])}")
        lines.extend([
            f"- **Observed:** {f.extra.get('observed') or f.explanation}",
            f"- **Missing Control:** {f.extra.get('missing_control', 'See remediation.')}",
            f"- **Likely Cause:** {f.extra.get('likely_cause', 'The scan confirms this condition but cannot determine its underlying cause.')}",
            f"- **If Unfixed:** {threat_impact(f)}",
            f"- **Hacker Attack Scenario:** {attacker_scenario(f)}",
            f"- **Not Confirmed:** {f.extra.get('not_confirmed', 'Backend enforcement and active exploitability were not tested.')}",
            f"- **How to Access / Example:** `{access_example(f)}`",
            f"- **Fix:** {f.remediation}",
            "",
        ])

    for sr in report.scanner_results:
        if sr.metadata:
            lines.extend(["## Scan Scope & Coverage", ""])
            if sr.metadata.get("checks_performed"):
                lines.append(f"- **Checks Performed:** {', '.join(sr.metadata['checks_performed'])}")
            if sr.metadata.get("tested_urls"):
                lines.append(f"- **Tested URLs ({len(sr.metadata['tested_urls'])}):** {', '.join(f'`{u}`' for u in sr.metadata['tested_urls'])}")
            inc = sr.metadata.get("checks_inconclusive") or []
            if inc:
                lines.append("- **Inconclusive / Skipped Checks:**")
                for item in inc:
                    lines.append(f"  - `{item.get('check')}` on `{item.get('url')}`: {item.get('status')} ({item.get('error')})")
            if sr.metadata.get("coverage_limits"):
                lines.append(f"- **Coverage Limits:** {sr.metadata['coverage_limits']}")
            lines.append("")

    sup_rows = _suppressed_audit_rows(report)
    if sup_rows:
        lines.extend([
            "## Acknowledged / Suppressed Risks Audit Trail",
            "",
            "| # | Severity | Location | Title | Status | Approved By | Justification | Remaining Risk to Users |",
            "|---:|---|---|---|---|---|---|---|",
        ])
        for idx, r in enumerate(sup_rows, 1):
            lines.append(
                f"| {idx} | {r['severity']} | `{r['location']}` | {r['title']} | {r['status']} | "
                f"`{r['approved_by']}` | {r['reason']} | {r['remaining_risk']} |"
            )
        lines.append("")

    if report.ai_result.status != "ok":
        lines.append(f"_AI Analysis Note: AI explanations could not be generated ({report.ai_result.status}: {report.ai_result.message})._\n")
    else:
        lines.append("_AI Analysis Note: Any AI-generated commentary is explanatory analysis only, not direct scan evidence._\n")
    return "\n".join(lines)


def render_html_report(report: ScanReport) -> str:
    """Render a self-contained, shareable HTML team security report."""
    import html as _html

    def _esc(val: object) -> str:
        return _html.escape(str(val or ""), quote=True)

    active = report.active_findings
    posture = _executive_posture_summary(report)
    status_badge = "BLOCKED" if report.policy_blocked else "PASS"
    status_cls = "blocked" if report.policy_blocked else "pass"

    chains_html = ""
    if getattr(report, "attack_chains", None):
        cards = []
        for ch in report.attack_chains:
            steps = " &rarr; ".join(_esc(s) for s in (ch.get("step_titles") or ch.get("steps") or []))
            fixes = "".join(f"<li>{_esc(x)}</li>" for x in (ch.get("priority_fix_order") or []))
            cards.append(
                f"<div class='card chain'><h3>[{_esc(str(ch.get('severity', 'critical')).upper())}] {_esc(ch.get('title'))}</h3>"
                f"<p><strong>Chain:</strong> {steps}</p>"
                f"<p><strong>Blast Radius:</strong> {_esc(ch.get('blast_radius'))}</p>"
                + (f"<p><strong>Break-the-Chain Fix Order:</strong></p><ul>{fixes}</ul>" if fixes else "")
                + "</div>"
            )
        chains_html = "<section><h2>Critical Attack Chains</h2>" + "".join(cards) + "</section>"

    ai_trace = getattr(report.ai_result, "reasoning_trace", None) or {}
    conclusion = ai_trace.get("refined_answer") or ai_trace.get("judge") or ""
    ai_html = (
        f"<section><h2>AI Consensus &amp; Conclusion</h2><div class='card'><p>{_esc(conclusion)}</p></div></section>"
        if conclusion
        else ""
    )

    rows_html = []
    details_html = []
    for idx, f in enumerate(active, 1):
        sev = f.severity.lower()
        ex_txt = access_example(f)
        rows_html.append(
            f"<tr class='finding-row' data-sev='{_esc(sev)}'><td>{idx}</td><td><span class='sev {sev}'>{_esc(sev.upper())}</span></td>"
            f"<td>{_esc(f.source_label)}</td><td><code>{_esc(f.location)}</code></td>"
            f"<td>{_esc(f.title)}</td><td><pre>{_esc(ex_txt)}</pre></td></tr>"
        )
        cwe_line = f"<p><strong>CWE:</strong> {_esc(f.extra['cwe'])}</p>" if f.extra.get("cwe") else ""
        exec_line = (
            f"<p><strong>Execution Path:</strong> <code>{' &rarr; '.join(_esc(p) for p in f.extra['execution_path'])}</code></p>"
            if f.extra.get("execution_path")
            else ""
        )
        patch_line = (
            f"<p><strong>Exact Patch:</strong> <pre>{_esc(f.extra['exact_fix'])}</pre></p>"
            if f.extra.get("exact_fix")
            else ""
        )
        details_html.append(
            f"<div class='card finding-card' data-sev='{_esc(sev)}'><h3>#{idx} [{_esc(sev.upper())}] {_esc(f.title)}</h3>"
            f"<p><strong>Location:</strong> <code>{_esc(f.location)}</code> ({_esc(f.rule_id)} via {_esc(f.source_label)})</p>"
            f"{cwe_line}{exec_line}"
            f"<p><strong>Observed:</strong> {_esc(f.extra.get('observed') or f.explanation)}</p>"
            f"<p><strong>If Unfixed:</strong> {_esc(threat_impact(f))}</p>"
            f"<p><strong>Hacker Attack Scenario:</strong> {_esc(attacker_scenario(f))}</p>"
            f"<p><strong>How to Access / Verify:</strong></p><pre>{_esc(ex_txt)}</pre>"
            f"<p><strong>Fix:</strong> {_esc(f.remediation)}</p>{patch_line}</div>"
        )

    filter_bar = (
        "<div class='filter-bar'>"
        "<strong>Filter Severity:</strong> "
        "<button class='fbtn active' onclick=\"filterSev('all', this)\">All</button> "
        "<button class='fbtn' onclick=\"filterSev('critical', this)\">Critical</button> "
        "<button class='fbtn' onclick=\"filterSev('high', this)\">High</button> "
        "<button class='fbtn' onclick=\"filterSev('medium', this)\">Medium</button> "
        "<button class='fbtn' onclick=\"filterSev('low', this)\">Low</button>"
        "</div>"
    )
    findings_section = (
        f"<section><h2>Findings Overview</h2>{filter_bar}<table><thead><tr><th>#</th><th>Severity</th><th>Source</th><th>Location</th><th>Title</th><th>How to Access / Verify</th></tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody></table></section>"
        f"<section><h2>Detailed Findings &amp; Fixes</h2>{''.join(details_html)}</section>"
        if active
        else "<section><p class='pass-msg'>No active vulnerabilities or security risks were detected.</p></section>"
    )

    safety_card = _build_user_safety_card(report)
    smap = _extract_site_data_map(report)
    smap_items = ""
    if smap:
        tp_rows = "".join(
            f"<tr><td><code>{_esc(tp['domain'])}</code></td><td>{_esc(tp['resource_type'])}</td><td>{'Yes' if tp['has_sri'] else 'No'}</td></tr>"
            for tp in (smap.get("third_party_domains") or [])[:15]
        )
        tp_table = (
            "<h3>Third-Party Domains Loaded</h3><table><thead><tr><th>Domain</th><th>Type</th><th>SRI Integrity</th></tr></thead>"
            f"<tbody>{tp_rows}</tbody></table>"
            if tp_rows
            else ""
        )
        form_rows = "".join(
            f"<tr><td>{_esc(pt['method'])}</td><td><code>{_esc(pt['target'])}</code></td><td>{_esc(', '.join(pt['sensitive_fields']))}</td><td>{'Yes' if pt['encrypted_in_transit'] else 'NO (HTTP)'}</td><td>{_esc(pt['csrf_token_present'])}</td></tr>"
            for pt in (smap.get("data_collection_points") or [])[:15]
        )
        form_table = (
            "<h3>User Data Collection Points</h3><table><thead><tr><th>Method</th><th>Target</th><th>Fields</th><th>HTTPS</th><th>CSRF Token</th></tr></thead>"
            f"<tbody>{form_rows}</tbody></table>"
            if form_rows
            else ""
        )
        smap_items = (
            f"<p><strong>Detected Web Stack:</strong> {_esc(', '.join(smap.get('detected_stack') or ['Generic']))} &nbsp;|&nbsp; "
            f"<strong>Referrer-Policy:</strong> <code>{_esc(smap.get('referrer_policy'))}</code></p>"
            f"{form_table}{tp_table}"
        )

    user_safety_html = (
        "<section><h2>User Safety &amp; Site Data Map</h2><div class='card safety'>"
        f"<p><strong>If Left Unfixed:</strong> {_esc(safety_card['unfixed_risk'])}</p>"
        f"<p><strong>Protected State After Fixes:</strong> {_esc(safety_card['protected_after_fix'])}</p>"
        f"{smap_items}</div></section>"
    )

    roadmap = _build_fix_roadmap(report)
    roadmap_html = ""
    if roadmap:
        rcards = []
        for item in roadmap:
            f = item["finding"]
            chain_badge = f" <span class='sev critical'>Breaks {item['chains_broken']} Chain(s)</span>" if item["chains_broken"] else ""
            rcards.append(
                f"<div class='card'><h3>Priority #{item['rank']}: [{_esc(f.severity.upper())}] {_esc(f.title)}{chain_badge}</h3>"
                f"<p><strong>Copy-Paste Stack Fix:</strong> <button class='copy-btn' onclick=\"copyFix(this)\">Copy Fix</button></p>"
                f"<pre class='fix-code'>{_esc(item['snippet'])}</pre>"
                f"<p><strong>Verify Fix:</strong> <code>{_esc(item['verify_cmd'])}</code></p></div>"
            )
        roadmap_html = "<section><h2>Developer Superpower: Priority Fix Roadmap</h2>" + "".join(rcards) + "</section>"

    recheck = _extract_recheck_summary(report)
    recheck_html = ""
    if recheck and not recheck.get("error"):
        recheck_html = (
            "<section><h2>Before vs. After Posture Diff</h2><div class='card'>"
            f"<p><strong>Baseline:</strong> <code>{_esc(recheck.get('baseline_file'))}</code></p>"
            f"<p><strong>Verified Fixed ({len(recheck.get('verified_fixed') or [])}):</strong> {_esc(', '.join(recheck.get('verified_fixed') or ['None']))}</p>"
            f"<p><strong>Still Observed ({len(recheck.get('still_observed') or [])}):</strong> {_esc(', '.join(recheck.get('still_observed') or ['None']))}</p>"
            f"<p><strong>New Observed ({len(recheck.get('new_observed') or [])}):</strong> {_esc(', '.join(recheck.get('new_observed') or ['None']))}</p>"
            "</div></section>"
        )

    playbook_rows = "".join(
        f"<tr><td><strong>{_esc(r['vector'])}</strong></td><td>{_esc(r['status'])}</td>"
        f"<td>{_esc(r['cause'])}</td><td>{_esc(r['compromise'])}</td></tr>"
        for r in _build_compromise_playbook(report)
    )
    playbook_html = (
        "<section><h2>System Compromise &amp; Attack-Vector Analysis</h2>"
        "<table><thead><tr><th>Attack Vector</th><th>Status</th><th>Root Cause</th><th>How It Can Compromise Your System</th></tr></thead>"
        f"<tbody>{playbook_rows}</tbody></table></section>"
    )

    sup_rows = _suppressed_audit_rows(report)
    sup_html = ""
    if sup_rows:
        sup_tr = "".join(
            f"<tr><td>{idx}</td><td><span class='sev {r['severity'].lower()}'>{_esc(r['severity'])}</span></td>"
            f"<td><code>{_esc(r['location'])}</code></td><td>{_esc(r['title'])}</td><td>{_esc(r['status'])}</td>"
            f"<td>{_esc(r['approved_by'])}</td><td>{_esc(r['reason'])}</td><td>{_esc(r['remaining_risk'])}</td></tr>"
            for idx, r in enumerate(sup_rows, 1)
        )
        sup_html = (
            "<section><h2>Acknowledged / Suppressed Risks Audit Trail</h2>"
            "<table><thead><tr><th>#</th><th>Severity</th><th>Location</th><th>Title</th><th>Status</th><th>Approved By</th><th>Justification</th><th>Remaining Risk to Users</th></tr></thead>"
            f"<tbody>{sup_tr}</tbody></table></section>"
        )

    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>VibeGate Team Security Report — {_esc(report.target_root)}</title>"
        "<style>body{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;background:#0b1220;color:#e5e7eb;margin:0;padding:32px;line-height:1.5}"
        "h1,h2,h3{color:#f8fafc}code,pre{background:#111827;color:#93c5fd;padding:2px 6px;border-radius:4px;white-space:pre-wrap;word-break:break-word}"
        "table{width:100%;border-collapse:collapse;margin:16px 0;background:#111827}th,td{border:1px solid #1f2937;padding:10px;text-align:left;vertical-align:top}"
        "th{background:#1e293b}.card{background:#111827;border:1px solid #1f2937;border-radius:8px;padding:16px;margin:12px 0}"
        ".chain{border-left:4px solid #ef4444}.sev{padding:2px 8px;border-radius:4px;font-weight:700;font-size:12px}"
        ".critical{background:#7f1d1d;color:#fecaca}.high{background:#9a3412;color:#fed7aa}.medium{background:#78350f;color:#fde68a}"
        ".low{background:#1e3a8a;color:#bfdbfe}.info{background:#374151;color:#d1d5db}"
        ".safety{border-left:4px solid #3b82f6}.filter-bar{margin:10px 0}"
        ".fbtn,.copy-btn{background:#1e293b;color:#e5e7eb;border:1px solid #334155;padding:4px 10px;border-radius:4px;cursor:pointer;font-size:12px}"
        ".fbtn.active,.fbtn:hover,.copy-btn:hover{background:#2563eb;color:#fff}"
        ".blocked{color:#f87171;font-weight:700}.pass{color:#4ade80;font-weight:700}</style></head><body>"
        "<h1>VibeGate Shareable Team Security Report</h1>"
        f"<div class='card'><p><strong>Target:</strong> <code>{_esc(report.target_root)}</code> (<code>{_esc(report.scanned_version)}</code>) &nbsp;|&nbsp; "
        f"<strong>Overall Risk:</strong> <strong>{_esc(posture['risk_rating'])}</strong> &nbsp;|&nbsp; "
        f"<strong>Release Gate:</strong> <span class='{status_cls}'>{status_badge}</span> &nbsp;|&nbsp; "
        f"<strong>Duration:</strong> {report.duration_ms / 1000:.2f}s</p>"
        f"<p><strong>Severity Breakdown:</strong> {_esc(posture['counts_line'])}</p>"
        f"<p><strong>Executive Summary:</strong> {_esc(posture['plain_summary'])}</p></div>"
        f"{user_safety_html}{recheck_html}{roadmap_html}{chains_html}{ai_html}{playbook_html}{findings_section}{sup_html}"
        "<script>"
        "function filterSev(s, btn){document.querySelectorAll('.fbtn').forEach(b=>b.classList.remove('active'));if(btn)btn.classList.add('active');"
        "document.querySelectorAll('.finding-row,.finding-card').forEach(el=>{el.style.display=(s==='all'||el.dataset.sev===s)?'':'none';});}"
        "function copyFix(btn){var pre=btn.parentElement.nextElementSibling;if(pre&&navigator.clipboard){navigator.clipboard.writeText(pre.innerText);btn.textContent='Copied!';setTimeout(()=>btn.textContent='Copy Fix',1500);}}"
        "</script></body></html>"
    )


def render_csv_report(report: ScanReport) -> str:
    """Render the complete report (summary, AI reasoning, Q&A debates, attack chains, and all findings) as CSV."""
    import csv
    import io
    import json as _json

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Section",
        "#",
        "Severity",
        "Confidence",
        "Category",
        "Rule ID",
        "Source / Model",
        "Location / Topic",
        "Title / Question",
        "CWE",
        "Execution Path",
        "Code / Evidence",
        "Observed / Reasoning",
        "Missing Control",
        "Likely Cause",
        "If Unfixed / Blast Radius",
        "Not Confirmed",
        "How to Access / Verify",
        "Fix / Suggestion",
        "Exact Patch",
        "Status",
    ])

    # 1. Summary & Scorecard
    writer.writerow([
        "SUMMARY",
        "0",
        "INFO",
        "HIGH",
        "summary",
        "vibegate-summary",
        "vibegate",
        report.target_root,
        f"Scan Summary ({report.scanned_version})",
        "",
        "",
        f"Files: {len(report.files_scanned)} | Stacks: {', '.join(report.detected_stacks) or 'none'}",
        f"Duration: {report.duration_ms / 1000:.2f}s | Active Risks: {len(report.active_findings)} | Suppressed: {len(report.suppressed_findings)}",
        "",
        "",
        "; ".join(report.block_reasons),
        "",
        "",
        "; ".join(f"{s.name}={s.status} ({len(s.findings)})" for s in report.scanner_results),
        "",
        "BLOCKED" if report.policy_blocked else "PASS",
    ])

    # 2. Web Audit Grade & Coverage (if web:)
    if report.scanned_version.startswith("web:"):
        from vibegate.web_audit import compute_web_grade_breakdown

        bd = compute_web_grade_breakdown(report.findings, fail_on=report.policy_fail_on)
        writer.writerow([
            "WEB_CHECKLIST",
            "0",
            "INFO",
            "HIGH",
            "web",
            "web-grade",
            "web-audit",
            report.target_root,
            f"Security Grade: {bd['grade']} ({bd['score']}/100)",
            "",
            "",
            ", ".join(f"{d['rule_id']} (-{d['points']})" for d in bd.get("deductions", [])),
            bd.get("policy_rule", ""),
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            bd["grade"],
        ])

    # 3. AI Reasoning & All 10-Q / 10-A Topic Debates + Conclusion
    ai = report.ai_result
    trace = getattr(ai, "reasoning_trace", None) or {}
    if ai.message or trace:
        writer.writerow([
            "AI_STATUS",
            "0",
            "INFO",
            "HIGH",
            "ai",
            ai.consensus_status,
            "ai-review",
            report.target_root,
            ai.message,
            "",
            "",
            "",
            trace.get("consensus_q", ""),
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            ai.status,
        ])
        for k, v in trace.items():
            if k in ("consensus_q", "topic_debates_json"):
                continue
            writer.writerow([
                "AI_REASONING",
                "0",
                "INFO",
                "HIGH",
                "ai",
                k,
                k,
                report.target_root,
                k,
                "",
                "",
                "",
                v,
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                ai.status,
            ])
        if trace.get("topic_debates_json"):
            try:
                debates = _json.loads(trace["topic_debates_json"])
            except ValueError:
                debates = []
            for d_idx, d in enumerate(debates, 1):
                model_lbl = f"{d.get('challenger', '')} -> {d['responder']}" if d.get("responder") else str(d.get("challenger", ""))
                writer.writerow([
                    "AI_DEBATE_QA",
                    d_idx,
                    "INFO",
                    "HIGH",
                    "ai",
                    "topic-debate",
                    model_lbl,
                    str(d.get("topic", "")),
                    str(d.get("question_asked", "")),
                    "",
                    "",
                    "",
                    str(d.get("reasoning", "")),
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "answered",
                ])

    # 4. Critical Attack Chains
    for c_idx, ch in enumerate(getattr(report, "attack_chains", None) or [], 1):
        writer.writerow([
            "ATTACK_CHAIN",
            c_idx,
            str(ch.get("severity", "critical")).upper(),
            "HIGH",
            "attack_chain",
            str(ch.get("chain_id", "")),
            "correlator",
            " -> ".join(ch.get("step_titles") or ch.get("steps") or []),
            str(ch.get("title", "")),
            "",
            " -> ".join(ch.get("steps") or []),
            "",
            "",
            "",
            "",
            str(ch.get("blast_radius", "")),
            "",
            "",
            " | ".join(ch.get("priority_fix_order") or []),
            "",
            "CORRELATED",
        ])

    # 5. All Findings & Suggestions (active + suppressed/dismissed)
    for idx, f in enumerate(report.findings, 1):
        exec_path = " -> ".join(str(p) for p in (f.extra.get("execution_path") or []))
        code_or_ev = f.code_snippet or f.evidence or ""
        writer.writerow([
            "FINDING",
            idx,
            f.severity.upper(),
            f.confidence.upper(),
            f.category,
            f.rule_id,
            f.source_label,
            f.location,
            f.title,
            f.extra.get("cwe") or "",
            exec_path,
            code_or_ev,
            f.extra.get("observed") or f.explanation,
            f.extra.get("missing_control", ""),
            f.extra.get("likely_cause", ""),
            threat_impact(f),
            f.extra.get("not_confirmed", ""),
            access_example(f),
            f.remediation,
            f.extra.get("exact_fix") or "",
            f.extra.get("check_status", _status_text(f)),
        ])
    return buf.getvalue()


def _pdf_escape(text: str) -> str:
    safe = text.encode("latin-1", errors="replace").decode("latin-1")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def render_pdf_bytes(report: ScanReport) -> bytes:
    """Generate a complete multi-page PDF 1.4 security report covering every section, AI reasoning, Q&A, chains, and findings."""
    import json as _json
    import textwrap

    active = report.active_findings
    posture = _executive_posture_summary(report)
    raw_lines: list[str] = [
        "VibeGate Security Assessment Report (Company Standard)",
        f"Target: {report.target_root} ({report.scanned_version})",
        f"Overall Risk Rating: {posture['risk_rating']} | Release Gate: {'BLOCKED' if report.policy_blocked else 'PASS'} (fail-on: {report.policy_fail_on})",
        f"Severity Breakdown: {posture['counts_line']} | Suppressed: {len(report.suppressed_findings)} | Duration: {report.duration_ms / 1000:.2f}s",
        f"Executive Summary: {posture['plain_summary']}",
        f"Files Scanned: {len(report.files_scanned)} | Detected Stacks: {', '.join(report.detected_stacks) or 'none'}",
        "Scanners: " + ", ".join(f"{s.name}={s.status} ({len(s.findings)} finding(s), {s.duration_ms}ms)" for s in report.scanner_results),
        "=" * 88,
    ]
    if report.block_reasons:
        raw_lines.append("Policy Block Reasons: " + "; ".join(report.block_reasons))

    if report.scanned_version.startswith("web:"):
        from vibegate.web_audit import compute_web_grade_breakdown

        bd = compute_web_grade_breakdown(report.findings, fail_on=report.policy_fail_on)
        raw_lines.extend([
            "",
            "HOSTED WEBSITE CHECKLIST & SCORE BREAKDOWN:",
            f"  Security Grade: {bd['grade']} ({bd['score']}/100)",
            f"  Verdict Rule: {bd.get('policy_rule', '')}",
        ])
        if bd.get("deductions"):
            raw_lines.append("  Deductions: " + ", ".join(f"{d['rule_id']} (-{d['points']})" for d in bd["deductions"]))
        for sr in report.scanner_results:
            if sr.metadata:
                if sr.metadata.get("checks_performed"):
                    raw_lines.append("  Checks Performed: " + ", ".join(sr.metadata["checks_performed"]))
                if sr.metadata.get("tested_urls"):
                    raw_lines.append("  Tested URLs: " + ", ".join(sr.metadata["tested_urls"]))
                if sr.metadata.get("coverage_limits"):
                    raw_lines.append("  Coverage Limits: " + str(sr.metadata["coverage_limits"]))
        raw_lines.append("-" * 88)

    ai = report.ai_result
    trace = getattr(ai, "reasoning_trace", None) or {}
    if ai.message or trace:
        raw_lines.extend([
            "",
            f"AI ANALYSIS & REASONING ({ai.status} | {ai.consensus_status}):",
            f"  Summary: {ai.message}",
        ])
        if trace.get("consensus_q"):
            raw_lines.append(f"  Audit Prompt: {trace['consensus_q']}")
        for k, v in trace.items():
            if k in ("consensus_q", "topic_debates_json", "judge", "refined_answer"):
                continue
            raw_lines.append(f"  [{k}]: {v}")
        if trace.get("topic_debates_json"):
            try:
                debates = _json.loads(trace["topic_debates_json"])
            except ValueError:
                debates = []
            if debates:
                raw_lines.append("  Model Q&A Debates:")
                for d_idx, d in enumerate(debates, 1):
                    model_lbl = f"{d.get('challenger', '')} -> {d['responder']}" if d.get("responder") else str(d.get("challenger", ""))
                    raw_lines.append(f"    {d_idx}. [{model_lbl}] Topic: {d.get('topic', '')}")
                    raw_lines.append(f"       Q: {d.get('question_asked', '')}")
                    raw_lines.append(f"       A: {d.get('reasoning', '')}")
        if trace.get("judge"):
            raw_lines.append(f"  Judge Synthesis: {trace['judge']}")
        if trace.get("refined_answer"):
            raw_lines.append(f"  Final Conclusion: {trace['refined_answer']}")
        raw_lines.append("-" * 88)

    if getattr(report, "attack_chains", None):
        raw_lines.extend(["", "CRITICAL ATTACK CHAINS:"])
        for ch in report.attack_chains:
            raw_lines.append(f"  [{str(ch.get('severity', 'critical')).upper()}] {ch.get('title', '')}")
            steps = " -> ".join(ch.get("step_titles") or ch.get("steps") or [])
            if steps:
                raw_lines.append(f"    Chain: {steps}")
            if ch.get("blast_radius"):
                raw_lines.append(f"    Blast Radius: {ch['blast_radius']}")
            for fix_step in (ch.get("priority_fix_order") or []):
                raw_lines.append(f"    Fix Order: {fix_step}")
        raw_lines.append("-" * 88)

    raw_lines.extend(["", "SYSTEM COMPROMISE & ATTACK-VECTOR ANALYSIS:"])
    for row in _build_compromise_playbook(report):
        raw_lines.append(f"  * {row['vector']} -> {row['status']}")
        raw_lines.append(f"    Cause: {row['cause']}")
        raw_lines.append(f"    Compromise: {row['compromise']}")
    raw_lines.append("-" * 88)

    safety_card = _build_user_safety_card(report)
    raw_lines.extend([
        "",
        "USER SAFETY & SITE DATA MAP:",
        f"  If Left Unfixed: {safety_card['unfixed_risk']}",
        f"  After Fixes: {safety_card['protected_after_fix']}",
    ])
    smap = _extract_site_data_map(report)
    if smap.get("detected_stack"):
        raw_lines.append(f"  Detected Stack: {', '.join(smap['detected_stack'])}")
    if smap.get("third_party_domains"):
        raw_lines.append(f"  Third-Party Domains ({len(smap['third_party_domains'])}): " + ", ".join(tp["domain"] for tp in smap["third_party_domains"][:10]))
    roadmap = _build_fix_roadmap(report)
    if roadmap:
        raw_lines.extend(["", "DEVELOPER SUPERPOWER: PRIORITY FIX ROADMAP:"])
        for item in roadmap:
            f = item["finding"]
            raw_lines.append(f"  Priority #{item['rank']}: [{f.severity.upper()}] {f.title}")
            raw_lines.append(f"    Stack Fix: {item['snippet']}")
            raw_lines.append(f"    Verify: {item['verify_cmd']}")
    raw_lines.append("-" * 88)

    if not report.findings:
        raw_lines.append("No vulnerabilities or security risks were detected.")
    else:
        raw_lines.append("")
        raw_lines.append(f"ALL FINDINGS & SUGGESTIONS ({len(report.findings)}):")
        for idx, f in enumerate(report.findings, 1):
            raw_lines.append(f"#{idx} [{f.severity.upper()}] {f.title} ({_status_text(f)})")
            raw_lines.append(f"  Location: {f.location} | Rule: {f.rule_id} | Source: {f.source_label} | Confidence: {f.confidence.upper()}")
            if f.extra.get("cwe"):
                raw_lines.append(f"  CWE: {f.extra['cwe']}")
            if f.extra.get("execution_path"):
                raw_lines.append(f"  Exec Path: {' -> '.join(str(p) for p in f.extra['execution_path'])}")
            if f.extra.get("severity_rationale"):
                raw_lines.append(f"  Assessment: {f.extra['severity_rationale']}")
            if f.code_snippet or f.evidence:
                raw_lines.append(f"  Code/Evidence: {f.code_snippet or f.evidence}")
            raw_lines.append(f"  Observed: {f.extra.get('observed') or f.explanation}")
            if f.extra.get("missing_control"):
                raw_lines.append(f"  Missing Control: {f.extra['missing_control']}")
            if f.extra.get("likely_cause"):
                raw_lines.append(f"  Likely Cause: {f.extra['likely_cause']}")
            raw_lines.append(f"  If Unfixed: {threat_impact(f)}")
            raw_lines.append(f"  Hacker Attack Scenario: {attacker_scenario(f)}")
            if f.extra.get("not_confirmed"):
                raw_lines.append(f"  Not Confirmed: {f.extra['not_confirmed']}")
            raw_lines.append(f"  How to Access / Verify: {access_example(f)}")
            raw_lines.append(f"  Fix / Suggestion: {f.remediation}")
            if f.extra.get("exact_fix"):
                raw_lines.append(f"  Exact Patch: {f.extra['exact_fix']}")
            raw_lines.append("")

    sup_rows = _suppressed_audit_rows(report)
    if sup_rows:
        raw_lines.extend(["", "ACKNOWLEDGED / SUPPRESSED RISKS AUDIT TRAIL:"])
        for idx, r in enumerate(sup_rows, 1):
            raw_lines.append(
                f"  {idx}. [{r['severity']}] {r['title']} ({r['location']} / {r['rule_id']}) — "
                f"{r['status']} by {r['approved_by']} (Reason: {r['reason']})"
            )
            raw_lines.append(f"     Remaining Risk to Users: {r['remaining_risk']}")
        raw_lines.append("-" * 88)

    wrapped: list[str] = []
    for ln in raw_lines:
        for sub in ln.splitlines() or [""]:
            chunks = textwrap.wrap(sub, width=90) or [""]
            wrapped.extend(chunks)

    lines_per_page = 52
    pages = [wrapped[i : i + lines_per_page] for i in range(0, len(wrapped), lines_per_page)] or [["VibeGate Security Report"]]

    # Build PDF objects: 1=Catalog, 2=Pages, 3=Font, then pairs of (Page, Content)
    objs: list[bytes] = []
    num_pages = len(pages)
    page_ids = [4 + i * 2 for i in range(num_pages)]

    objs.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objs.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {num_pages} >>\nendobj\n".encode("ascii"))
    objs.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n")

    for i, page_lines in enumerate(pages):
        page_id = 4 + i * 2
        content_id = page_id + 1
        stream_cmds = ["BT", "/F1 9 Tf", "40 756 Td", "13 TL"]
        for ln in page_lines:
            stream_cmds.append(f"({_pdf_escape(ln)}) Tj T*")
        stream_cmds.append("ET")
        stream_cmds.append(f"BT /F1 8 Tf 260 28 Td (Page {i + 1} of {num_pages}  |  VibeGate Security Report) Tj ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1", errors="replace")
        objs.append(
            f"{page_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>\nendobj\n".encode("ascii")
        )
        objs.append(
            f"{content_id} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        )

    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def _default_downloads_dir() -> str:
    dl = os.path.join(os.path.expanduser("~"), "Downloads")
    os.makedirs(dl, exist_ok=True)
    return dl


def _resolve_save_file_path(raw_path: str, default_filename: str) -> str:
    expanded = os.path.expanduser(raw_path.strip().strip("'\""))
    if os.path.isdir(expanded) or expanded.endswith(("/", "\\")):
        expanded = os.path.join(expanded, default_filename)
    parent = os.path.dirname(os.path.abspath(expanded))
    if parent:
        os.makedirs(parent, exist_ok=True)
    return expanded


def write_pdf_report(report: ScanReport, path: str) -> str:
    target_path = _resolve_save_file_path(path, "vibegate-report.pdf")
    with open(target_path, "wb") as fh:
        fh.write(render_pdf_bytes(report))
    return target_path


def write_csv_report(report: ScanReport, path: str) -> str:
    target_path = _resolve_save_file_path(path, "vibegate-report.csv")
    with open(target_path, "w", encoding="utf-8", newline="") as fh:
        fh.write(render_csv_report(report))
    return target_path


def render_triage_report(report: ScanReport) -> str:
    """Render a factual, reproducible AppSec triage & bug bounty report with Pre-Submission Review."""
    from datetime import datetime, timezone

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    active = [f for f in report.active_findings if f.extra.get("finding_kind") != "hardening"] or report.active_findings
    lines: list[str] = [
        "# AppSec Triage & Vulnerability Report",
        "",
    ]
    if not active:
        lines.extend([
            "No confirmed active vulnerabilities were observed in the scanned target.",
            "",
            "---",
            "## Pre-Submission Review (Private — Do Not Copy Into Report)",
            "- **Rejection Risks:** No actionable vulnerability was confirmed; do not submit an empty or informational-only report.",
            "- **Sanitization Check:** N/A",
            "- **Reproducibility Check:** Verify additional authenticated or business-logic paths manually before reporting.",
        ])
        return "\n".join(lines) + "\n"

    for idx, f in enumerate(active, 1):
        vtype = vulnerability_type(f)
        cwe = f.extra.get("cwe")
        methods = access_methods(f)
        steps_lines = [f"1. Target `{report.target_root}` (`{report.scanned_version}`) in an authorized test environment."]
        for s_idx, m in enumerate(methods[:3], 2):
            steps_lines.append(f"{s_idx}. Execute verification check: `{m}`")
        steps_lines.append(f"{len(steps_lines) + 1}. Observe: {f.extra.get('observed') or f.explanation}")

        demo_impact = f.extra.get("observed") or f.explanation
        pot_impact = threat_impact(f)
        not_conf = f.extra.get("not_confirmed") or "Exploitability beyond the observed condition requires manual verification in an authorized test account."
        ev_block = f.code_snippet or f.evidence or "(none)"

        lines.extend([
            f"---",
            f"## Finding #{idx}",
            "",
            "### Title",
            f"`{f.location} — {f.title}`",
            "",
            "### Summary",
            f"{f.explanation} Observed at `{f.location}` (`{f.rule_id}` via {f.source_label}).",
            "",
            "### Affected Asset & Environment",
            f"- **Asset / Endpoint:** `{f.extra.get('tested_url') or f.location}`",
        ])
        if cwe:
            lines.append(f"- **Vulnerability Type / CWE:** {vtype} ({cwe})")
        else:
            lines.append(f"- **Vulnerability Type:** {vtype}")
        lines.extend([
            f"- **Environment / Timestamp:** `{report.scanned_version}` | {now_utc}",
            "",
            "### Prerequisites",
            "- **Attacker Privileges:** [Verify required role: Unauthenticated / Standard user]",
            "- **User Interaction:** [Verify whether victim interaction is required]",
            "- **Other Conditions:** Directly observed during automated scan; confirm environment preconditions.",
            "",
            "### Steps to Reproduce",
            *steps_lines,
            "",
            "### Expected vs. Actual Result",
            f"- **Expected:** {f.remediation}",
            f"- **Actual:** {f.extra.get('observed') or f.explanation}",
            "",
            "### Security Impact",
            f"- **Demonstrated Impact:** {demo_impact}",
            f"- **Potential Impact:** {pot_impact} (Subject to confirmed reachability/assumptions.)",
            "",
            "### Proof of Concept & Evidence",
            "```",
            str(ev_block),
            "```",
            f"_Proves:_ Condition `{f.rule_id}` is present at `{f.location}`.",
            "",
            "### Scope & Authorization",
            f"Target `{report.target_root}` scanned by authorized operator. Confirm asset matches published program scope before submission.",
            "",
            "### Testing Safety & Limitations",
            f"Use owned test accounts only, redact all secrets/PII, and avoid destructive actions. Limitation: {not_conf}",
            "",
            "### Suggested Remediation",
            f.remediation + (f"\n\n```diff\n{f.extra['exact_fix']}\n```" if f.extra.get("exact_fix") else ""),
            "",
        ])

    # Step 3: Private Pre-Submission Review
    header_or_info_only = [
        f for f in active
        if f.rule_id.startswith(("web.header.", "web.compliance.")) or f.severity in ("info", "low")
    ]
    high_or_crit = [f for f in active if f.severity in ("critical", "high")]
    rej_notes: list[str] = []
    if header_or_info_only and not high_or_crit:
        rej_notes.append(
            "HIGH REJECTION RISK: Only missing headers, version banners, or low/info automated scanner findings were observed "
            "without manual proof of exploitability. Bug bounty programs typically close these as Informative/Not Applicable."
        )
    elif header_or_info_only:
        rej_notes.append(
            f"{len(header_or_info_only)} low/info/header finding(s) may be rejected if submitted standalone; focus on the {len(high_or_crit)} high/critical finding(s) or attack chains."
        )
    else:
        rej_notes.append("Verify manual PoC with an owned test account and confirm asset is strictly in scope before submitting.")

    lines.extend([
        "---",
        "## Pre-Submission Review (Private — Do Not Copy Into Report)",
        f"- **Rejection Risks:** {' '.join(rej_notes)}",
        "- **Sanitization Check:** Confirm all real cookies, API keys, tokens, emails, and internal IDs are replaced with `[REDACTED]` before pasting.",
        "- **Reproducibility Check:** Confirm an engineer reading this cold can reproduce each step from Step 1 without guessing.",
        "",
    ])
    return "\n".join(lines)


def write_triage_report(report: ScanReport, path: str) -> str:
    target_path = _resolve_save_file_path(path, "vibegate-triage-report.md")
    with open(target_path, "w", encoding="utf-8") as fh:
        fh.write(render_triage_report(report))
    return target_path


def render_pr_comment(report: ScanReport) -> str:
    """Render a concise GitHub PR / Jira summary comment with User Safety Card and Top 3 Priority Fixes."""
    posture = _executive_posture_summary(report)
    safety = _build_user_safety_card(report)
    roadmap = _build_fix_roadmap(report)[:3]
    gate = "BLOCKED" if report.policy_blocked else "PASS"
    lines = [
        f"## VibeGate Security Gate — **{gate}** (`{posture['risk_rating']}`)",
        f"- **Target:** `{report.target_root}` | **Breakdown:** {posture['counts_line']}",
        f"- **User Safety (If Unfixed):** {safety['unfixed_risk']}",
        f"- **User Safety (After Fixes):** {safety['protected_after_fix']}",
    ]
    if roadmap:
        lines.extend(["", "### Top Priority Fixes"])
        for item in roadmap:
            f = item["finding"]
            lines.append(f"{item['rank']}. **[{f.severity.upper()}] {f.title}** (`{f.location}`)")
            lines.append(f"   - Verify: `{item['verify_cmd']}`")
    else:
        lines.append("\nNo active security risks detected.")
    return "\n".join(lines) + "\n"


def send_webhook_notification(report: ScanReport, webhook_url: str) -> bool:
    """Send a secret-redacted JSON alert to Slack/Discord/generic webhook when blocked or Critical/High findings exist."""
    import httpx

    active = report.active_findings
    has_crit_high = any(f.severity in ("critical", "high") for f in active)
    if not report.policy_blocked and not has_crit_high:
        return False
    posture = _executive_posture_summary(report)
    safety = _build_user_safety_card(report)
    gate = "BLOCKED" if report.policy_blocked else "ALERT"
    text = (
        f"[VibeGate {gate}] {report.target_root} — Risk: {posture['risk_rating']} "
        f"({posture['counts_line']}). {safety['unfixed_risk']}"
    )
    payload = {
        "text": text,
        "content": text,
        "target": report.target_root,
        "risk_rating": posture["risk_rating"],
        "policy_blocked": report.policy_blocked,
        "counts": posture["counts"],
        "top_findings": [
            {"id": f.id, "severity": f.severity, "rule_id": f.rule_id, "title": f.title, "location": f.location}
            for f in active[:5]
        ],
    }
    try:
        resp = httpx.post(webhook_url, json=payload, timeout=10.0)
        return 200 <= resp.status_code < 300
    except httpx.HTTPError:
        return False


def prompt_save_report(report: ScanReport, console: Console, tty=None) -> list[str]:
    """Interactively prompt the user to save the scan report automatically into ~/Downloads as PDF, CSV, Triage MD, or all."""
    from datetime import datetime

    stream = tty if tty is not None else _open_tty_input()
    if stream is None:
        return []
    saved: list[str] = []
    try:
        console.print(
            "\n[bold cyan]Save Report to Downloads:[/bold cyan] "
            "[bold][1][/bold] PDF   [bold][2][/bold] CSV   [bold][3][/bold] Both (PDF + CSV)   "
            "[bold][4][/bold] Triage / Bounty Report (.md)   [bold][N][/bold] Skip"
        )
        fmt = Prompt.ask("Save format", choices=["1", "2", "3", "4", "pdf", "csv", "both", "triage", "n", "no"], default="n", show_choices=False, console=console, stream=stream).strip().lower()
        if fmt in ("n", "no"):
            return []
        dl_dir = _default_downloads_dir()
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        if fmt in ("1", "pdf", "3", "both"):
            pdf_target = os.path.join(dl_dir, f"vibegate-report-{stamp}.pdf")
            try:
                out_pdf = write_pdf_report(report, pdf_target)
                saved.append(out_pdf)
                abs_pdf = os.path.abspath(out_pdf)
                console.print(f"[green]✓ Saved PDF report:[/green] [link=file://{abs_pdf}]{abs_pdf}[/link]", soft_wrap=True)
            except OSError as exc:
                console.print(f"[red]Could not save PDF report: {exc}[/red]")
        if fmt in ("2", "csv", "3", "both"):
            csv_target = os.path.join(dl_dir, f"vibegate-report-{stamp}.csv")
            try:
                out_csv = write_csv_report(report, csv_target)
                saved.append(out_csv)
                abs_csv = os.path.abspath(out_csv)
                console.print(f"[green]✓ Saved CSV report:[/green] [link=file://{abs_csv}]{abs_csv}[/link]", soft_wrap=True)
            except OSError as exc:
                console.print(f"[red]Could not save CSV report: {exc}[/red]")
        if fmt in ("4", "triage"):
            triage_target = os.path.join(dl_dir, f"vibegate-triage-report-{stamp}.md")
            try:
                out_triage = write_triage_report(report, triage_target)
                saved.append(out_triage)
                abs_tr = os.path.abspath(out_triage)
                console.print(f"[green]✓ Saved Triage report:[/green] [link=file://{abs_tr}]{abs_tr}[/link]", soft_wrap=True)
            except OSError as exc:
                console.print(f"[red]Could not save Triage report: {exc}[/red]")
    finally:
        if tty is None and stream is not None and stream is not sys.stdin:
            stream.close()
    return saved


def render_summary(report: ScanReport, console: Console, sev_filter: str | None = None, show_reasoning: bool = False) -> None:
    console.print()
    active_count = len(report.active_findings)
    crit_high = sum(1 for f in report.active_findings if f.severity in ("critical", "high"))
    web_failed = report.scanned_version.startswith("web:") and any(
        sr.name == "web-audit" and sr.status == "error" for sr in report.scanner_results
    )
    if web_failed:
        score_text = "[bold red]UNREACHABLE — AUDIT FAILED[/bold red]"
        border = "red"
    elif report.policy_blocked:
        score_text = f"[bold red]{active_count} Risk(s) ({crit_high} Critical/High) — BLOCKED[/bold red]"
        border = "red"
    elif active_count > 0:
        score_text = f"[yellow]{active_count} Non-blocking Risk(s) — PASS[/yellow]"
        border = "yellow"
    else:
        score_text = "[bold green]0 Risks — SAFE TO SHIP[/bold green]"
        border = "green"

    parts = []
    for sr in report.scanner_results:
        color = "green" if sr.status == "ok" else ("dim" if sr.status == "skipped" else "yellow")
        parts.append(f"[{color}]{sr.name}: {sr.status}[/{color}] ({sr.duration_ms}ms)")
    ai = report.ai_result
    ai_color = "green" if ai.status == "ok" else ("dim" if ai.status == "skipped" else "yellow")
    parts.append(f"[{ai_color}]ai-review: {ai.status}[/{ai_color}]")

    summary_grid = Table.grid(padding=(0, 2))
    summary_grid.add_column(style="bold", width=11, no_wrap=True)
    summary_grid.add_column()
    if report.scanned_version.startswith("web:"):
        target_label = f"live domain ({report.scanned_version[4:]})"
    elif report.scanned_version.startswith("file:"):
        target_label = f"1 file ({os.path.basename(report.scanned_version[5:])})"
    else:
        target_label = f"{len(report.files_scanned)} {report.scanned_version} file(s)"
    summary_grid.add_row(
        "Target",
        f"{target_label} scanned in [bold cyan]{report.duration_ms / 1000:.2f}s[/bold cyan]",
    )
    if report.detected_stacks:
        from vibegate.detect import STACK_LABELS
        stack_str = ", ".join(STACK_LABELS.get(s, s) for s in report.detected_stacks)
        summary_grid.add_row("Stack", f"[cyan]{stack_str}[/cyan]")
    summary_grid.add_row("Scorecard", score_text)
    summary_grid.add_row("Scanners", " | ".join(parts))
    if ai.status == "ok":
        badge = CONSENSUS_BADGES.get(ai.consensus_status, f"[dim][AI: {ai.consensus_status}][/dim]")
        summary_grid.add_row("AI Consensus", badge)

    counts: dict[str, int] = {}
    for f in report.active_findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    if counts:
        sev_bar = "  ".join(
            f"[{SEV_STYLE.get(s, '')}]{s.upper()}: {counts[s]}[/{SEV_STYLE.get(s, '')}]"
            for s in ("critical", "high", "medium", "low", "info")
            if counts.get(s)
        )
        summary_grid.add_row("Threats", sev_bar)

    console.print(Panel(summary_grid, title="[bold magenta]VibeGate Report[/bold magenta]", box=box.ROUNDED, border_style=border, padding=(0, 2), expand=False))

    if report.scanned_version.startswith("web:"):
        from vibegate.web_audit import compute_web_grade

        if web_failed:
            console.print(
                Panel(
                    "[bold red]Security Grade: N/A (Site Unreachable)[/bold red]\n\n"
                    "Could not connect to the target URL over HTTPS or HTTP; no security checks could be completed.",
                    title="[bold red]A-to-Z Hosted Site Security Checklist[/bold red]",
                    box=box.ROUNDED,
                    border_style="red",
                    expand=False,
                )
            )
        else:
            from vibegate.web_audit import compute_web_grade_breakdown

            bd = compute_web_grade_breakdown(report.findings, fail_on=report.policy_fail_on)
            grade, score = bd["grade"], bd["score"]
            grade_color = "bold green" if grade in ("A+", "A") else ("bold yellow" if grade in ("B", "C") else "bold red")
            issues_only = [f for f in report.active_findings if f.extra.get("finding_kind") != "hardening"]
            hardening_only = [f for f in report.active_findings if f.extra.get("finding_kind") == "hardening"]
            issue_rids = {f.rule_id for f in issues_only}
            web_sr = next((sr for sr in report.scanner_results if sr.name == "web-audit" and sr.metadata), None)
            purple_ran = bool(web_sr and web_sr.metadata.get("purple_team_enabled"))
            checklist = [
                ("Transport & TLS", "tls-handshake, http-redirect, https-connect", any(r.startswith("web.tls.") or r in ("web.http.no-https", "web.header.missing-hsts", "web.body.mixed-content", "web.body.password-over-http") for r in issue_rids)),
                ("Security Headers", "http-headers (HSTS, CSP, XFO, nosniff, Cache-Control)", any(r.startswith("web.header.") and r != "web.header.missing-hsts" and r in issue_rids for r in issue_rids)),
                ("Cookies & Sessions", "cookies-cors (Set-Cookie flags)", any(r.startswith("web.cookie.") for r in issue_rids)),
                ("CORS Policy", "cookies-cors (Access-Control-Allow-Origin)", any(r.startswith("web.cors.") for r in issue_rids)),
                ("Public Exposures", "exposed-paths (/.env, /.git/HEAD, /.DS_Store, /phpinfo.php, /backup.sql)", any(r.startswith("web.exposure.") for r in issue_rids)),
                ("HTML & JS Bundles", "html-body, js-bundles (secrets, SQL errors, debug, CSRF, SRI)", any(r in ("web.body.exposed-secret", "web.bundle.exposed-secret", "web.body.sql-error-leak", "web.body.debug-leak", "web.body.form-no-csrf", "web.body.missing-sri") for r in issue_rids)),
                ("Hydration & DOM Sinks", "hydration-dom-sinks (__NEXT_DATA__, __INITIAL_STATE__, innerHTML, postMessage)", any(r.startswith("web.data.") or r.startswith("web.dom.") for r in issue_rids)),
                ("Purple-Team Offensive Probes", "purple-team-probes (XSS canary, open redirect, ACL bypass, Host header, unauth API)" if purple_ran else "Not run (pass --purple-team)", any(r.startswith("web.purple.") for r in issue_rids)),
            ]
            chk_lines = [
                f"Confirmed Issues: [bold]{len(issues_only)}[/bold]  |  Hardening Advice (0 pts): [cyan]{len(hardening_only)}[/cyan]  |  Security Grade: [{grade_color}]{grade} ({score}/100)[/{grade_color}]",
                f"[dim]Scoring Rule:[/dim] Start 100; deduct once per unique rule (Crit -30, High -20, Med -10, Low -4, Info/Hardening 0; duplicates not double-counted).",
                f"[dim]Verdict Rule:[/dim] {bd['policy_rule']}" + (f" -> Blocking: {', '.join(bd['blocking_rules'])}" if bd["blocking_rules"] else " -> No blocking findings"),
            ]
            if bd["deductions"]:
                ded_str = ", ".join(f"{d['rule_id']} (-{d['points']})" for d in bd["deductions"])
                chk_lines.append(f"[dim]Score Deductions:[/dim] {ded_str}")
            chk_lines.append("")
            for label, checks_used, failed in checklist:
                if label == "Purple-Team Offensive Probes" and not purple_ran:
                    status_lbl = "[dim]Not run[/dim]"
                    icon = "[dim]-[/dim]"
                else:
                    status_lbl = "[red]Confirmed finding(s)[/red]" if failed else "[green]Not detected in tested checks[/green]"
                    icon = "[red]✗[/red]" if failed else "[green]✓[/green]"
                chk_lines.append(f"{icon} {label}: {status_lbl} [dim]({checks_used})[/dim]")

            if web_sr:
                meta = web_sr.metadata
                tested = meta.get("tested_urls") or []
                inc = meta.get("checks_inconclusive") or []
                hc = meta.get("https_checks") or {}
                chk_lines.append("")
                if hc:
                    chk_lines.append(
                        f"[dim]HTTPS & Redirect Checks:[/dim] HTTPS={hc.get('https_connect')} | TLS={hc.get('tls_protocol')} | Cert={hc.get('tls_certificate')} | HTTP->HTTPS={hc.get('http_redirect')}"
                    )
                chk_lines.append(f"[dim]Tested URLs ({len(tested)}):[/dim] " + ", ".join(tested[:6]) + (" ..." if len(tested) > 6 else ""))
                if meta.get("not_tested"):
                    chk_lines.append("[dim]Not Tested:[/dim] " + "; ".join(meta["not_tested"]))
                if inc:
                    chk_lines.append(f"[yellow]Inconclusive Checks ({len(inc)}):[/yellow] " + "; ".join(f"{x['check']} ({x['url']}): {x['error']}" for x in inc[:3]))
                recheck = meta.get("recheck")
                if recheck and not recheck.get("error"):
                    chk_lines.append(
                        f"[bold cyan]Remediation Recheck vs {recheck['baseline_file']}:[/bold cyan] "
                        f"Fixed={len(recheck['verified_fixed'])} ({', '.join(recheck['verified_fixed']) or 'none'}) | "
                        f"Still Observed={len(recheck['still_observed'])} | New={len(recheck['new_observed'])}"
                    )
                chk_lines.append(
                    "[dim]Limitation: Automated scanning (even with --purple-team) cannot guarantee discovery of every vulnerability.[/dim]"
                    if purple_ran
                    else "[dim]Limitation: Automated passive scanning cannot guarantee discovery of every vulnerability.[/dim]"
                )
            console.print(Panel("\n".join(chk_lines), title="[bold cyan]Executive Summary & Hosted Site Coverage[/bold cyan]", box=box.ROUNDED, border_style="cyan", padding=(0, 2), expand=False))

            safety_card = _build_user_safety_card(report)
            smap = _extract_site_data_map(report)
            safety_lines = [
                f"[bold]If Left Unfixed:[/bold] {safety_card['unfixed_risk']}",
                f"[bold green]After Applying Fixes:[/bold green] {safety_card['protected_after_fix']}",
            ]
            if smap:
                if smap.get("waf_detected"):
                    safety_lines.append(f"[dim]WAF / Edge:[/dim] {', '.join(smap['waf_detected'])}")
                if smap.get("data_collection_points"):
                    safety_lines.append(f"[dim]Data Collection Forms:[/dim] {len(smap['data_collection_points'])} form(s) detected")
                if smap.get("third_party_domains"):
                    tp_list = ", ".join(tp["domain"] for tp in smap["third_party_domains"][:6])
                    safety_lines.append(f"[dim]Third-Party Domains ({len(smap['third_party_domains'])}):[/dim] {tp_list}")
                if smap.get("api_endpoints_discovered"):
                    safety_lines.append(f"[dim]Frontend API Endpoints ({len(smap['api_endpoints_discovered'])}):[/dim] " + ", ".join(smap["api_endpoints_discovered"][:5]))
            console.print(Panel("\n".join(safety_lines), title="[bold blue]User Safety & Site Data Map[/bold blue]", box=box.ROUNDED, border_style="blue", padding=(0, 2), expand=False))

            roadmap = _build_fix_roadmap(report)
            if roadmap:
                rm_lines = []
                for item in roadmap[:3]:
                    f = item["finding"]
                    chain_txt = f" [bold red](Breaks {item['chains_broken']} chain(s))[/bold red]" if item["chains_broken"] else ""
                    rm_lines.append(f"[bold]#{item['rank']} [{f.severity.upper()}] {f.title}[/bold]{chain_txt}")
                    rm_lines.append(f"  [cyan]Fix:[/cyan] {item['snippet'].splitlines()[0]}")
                    rm_lines.append(f"  [dim]Verify:[/dim] {item['verify_cmd']}")
                console.print(Panel("\n".join(rm_lines), title="[bold green]Developer Superpower: Priority Fix Roadmap[/bold green]", box=box.ROUNDED, border_style="green", padding=(0, 2), expand=False))

    if report.ref_summaries:
        ref_table = Table(
            title="Branches & Pull Requests Checked",
            box=box.ROUNDED,
            border_style="bright_cyan",
            header_style="bold white on #003f88",
        )
        ref_table.add_column("Branch / PR", style="cyan", no_wrap=True)
        ref_table.add_column("Commit", style="dim", no_wrap=True)
        ref_table.add_column("Status", no_wrap=True)
        ref_table.add_column("Note")
        for rs in report.ref_summaries:
            cnt = rs.get("finding_count", 0)
            st = f"[bold red]VULNERABLE ({cnt})[/bold red]" if cnt > 0 else "[bold green]CLEAN (0)[/bold green]"
            ref_table.add_row(rs["ref"], rs["sha"], st, rs.get("note", ""))
        console.print(ref_table)

    if report.partially_staged_files:
        console.print(
            "[yellow]Notice:[/yellow] Partially staged file(s): "
            + ", ".join(report.partially_staged_files)
            + " (scanned [bold]staged[/bold] version only; auto-patch disabled for these)."
        )
    for sr in report.scanner_results:
        if sr.status in ("error", "timeout", "not_installed") and sr.message:
            console.print(f"[yellow]{sr.name} note:[/yellow] {sr.message.splitlines()[-1]}")
    if ai.status not in ("ok", "skipped") and ai.message:
        console.print(f"[yellow]AI review note:[/yellow] {ai.message}")

    if not report.policy_blocked and not web_failed:
        reasons_ok: list[str] = [
            f"Scanned {len(report.files_scanned)} file(s) with policy threshold >= '{report.policy_fail_on}'."
        ]
        for sr in report.scanner_results:
            if sr.status == "ok":
                reasons_ok.append(f"{sr.name}: passed ({len(sr.findings)} finding(s) in {sr.duration_ms}ms).")
            elif sr.status == "skipped":
                reasons_ok.append(f"{sr.name}: skipped ({sr.message or 'not applicable'}).")
        if ai.status == "ok" and not ai.findings:
            reasons_ok.append(f"ai-review ({ai.consensus_status}): {ai.message}.")
        elif ai.status != "ok":
            reasons_ok.append(f"ai-review: {ai.status} ({ai.message}).")
        if report.suppressed_findings:
            reasons_ok.append(f"{len(report.suppressed_findings)} finding(s) suppressed or ignored by developer.")
        console.print(
            Panel(
                "\n".join(f"[green]✓[/green] {r}" for r in reasons_ok),
                title="[bold green]Why It Passed[/bold green]",
                box=box.ROUNDED,
                border_style="green",
                expand=False,
            )
        )

    if ai.reasoning_trace:
        topic_labels = {
            "gemini": "Layer 1 · Gemini",
            "groq": "Layer 2 · Groq",
            "judge": "Judge · Synthesis",
            "refined_answer": "Conclusion\n[dim](With Evidence)[/dim]",
        }
        trace_grid = Table.grid(padding=(0, 2))
        trace_grid.add_column(style="bold cyan", width=20, no_wrap=True)
        trace_grid.add_column()
        rendered_keys: set[str] = set()
        if any(k in ai.reasoning_trace for k in ("gemini_q", "groq_q", "judge_q")):
            for layer in ("gemini", "groq", "judge"):
                q_key = f"{layer}_q"
                if q_key in ai.reasoning_trace or layer in ai.reasoning_trace:
                    rendered_keys.update((layer, q_key))
                    q_txt = ai.reasoning_trace.get(q_key, "")
                    a_txt = ai.reasoning_trace.get(layer, "")
                    cell = Text()
                    if q_txt:
                        cell.append("Question: ", style="bold yellow")
                        cell.append(q_txt + "\n")
                    if a_txt:
                        cell.append("Answer:   ", style="bold green")
                        cell.append(a_txt)
                    trace_grid.add_row(topic_labels.get(layer, layer), cell)
        else:
            if ai.reasoning_trace.get("consensus_q"):
                trace_grid.add_row("Audit Prompt", Text(ai.reasoning_trace["consensus_q"], style="yellow"))
                rendered_keys.add("consensus_q")
            for key, val in ai.reasoning_trace.items():
                if key in rendered_keys or key in ("judge", "refined_answer", "quarrel", "quarrel_q", "topic_debates_json") or key.endswith("_q"):
                    continue
                trace_grid.add_row(topic_labels.get(key, f"Key · {key}"), Text(val))
            if ai.reasoning_trace.get("quarrel_q") or ai.reasoning_trace.get("quarrel"):
                q_cell = Text()
                if ai.reasoning_trace.get("quarrel_q"):
                    q_cell.append("Challenge: ", style="bold yellow")
                    q_cell.append(ai.reasoning_trace["quarrel_q"] + "\n")
                if ai.reasoning_trace.get("quarrel"):
                    q_cell.append("Rebuttal:  ", style="bold cyan")
                    q_cell.append(ai.reasoning_trace["quarrel"])
                trace_grid.add_row("Quarrel / Debate", q_cell)
            if ai.reasoning_trace.get("topic_debates_json"):
                import json as _json
                try:
                    debates = _json.loads(ai.reasoning_trace["topic_debates_json"])
                except ValueError:
                    debates = []
                if debates:
                    deb_table = Table(box=box.SIMPLE, show_header=True, header_style="bold cyan")
                    deb_table.add_column("Topic / Vulnerability", style="bold white")
                    deb_table.add_column("Model", style="magenta", no_wrap=True)
                    deb_table.add_column("Question Asked", style="yellow", overflow="fold")
                    deb_table.add_column("Answer / Reasoning", overflow="fold")
                    for d in debates:
                        model_lbl = f"{d.get('challenger', '')} -> {d['responder']}" if d.get("responder") else str(d.get("challenger", ""))
                        deb_table.add_row(
                            str(d.get("topic", "")),
                            model_lbl,
                            str(d.get("question_asked", "")),
                            str(d.get("reasoning", "")),
                        )
                    trace_grid.add_row("Topic Debates", deb_table)
            for final_key in ("judge", "refined_answer"):
                if ai.reasoning_trace.get(final_key):
                    trace_grid.add_row(topic_labels[final_key], Text(ai.reasoning_trace[final_key], style="bold green"))
        ai_title = "AI Analysis (Explanation Only — Not Direct Scan Evidence)" if report.scanned_version.startswith("web:") else "AI Reasoning & Two-Key Dialogue"
        console.print(Panel(trace_grid, title=ai_title, box=box.ROUNDED, border_style="magenta", expand=False))
        final_conclusion = ai.reasoning_trace.get("refined_answer") or ai.reasoning_trace.get("judge")
        if final_conclusion:
            _stream_api_text(console, "AI Conclusion", final_conclusion)

    if not report.findings:
        console.print("[green]No findings reported.[/green]")
        return

    findings_iter = [
        (idx, f)
        for idx, f in enumerate(report.findings, 1)
        if not sev_filter or sev_filter == "all" or f.severity == sev_filter
    ]
    code_rows = [(idx, f) for idx, f in findings_iter if f.category != "dependency"]
    dep_rows = [(idx, f) for idx, f in findings_iter if f.category == "dependency"]

    if sev_filter and sev_filter != "all":
        console.print(f"[cyan]Filter active:[/cyan] showing [bold]{sev_filter.upper()}[/bold] findings ({len(findings_iter)}/{len(report.findings)}).")

    chained_ids: set[str] = set()
    if getattr(report, "attack_chains", None):
        chain_grid = Table.grid(padding=(0, 2))
        chain_grid.add_column(style="bold red", width=12, no_wrap=True)
        chain_grid.add_column()
        for ch in report.attack_chains:
            steps = ch.get("steps") or []
            chained_ids.update(steps)
            step_titles = ch.get("step_titles") or steps
            body = Text()
            body.append(ch.get("title", "Attack Chain") + "\n", style="bold white")
            body.append("Chain: ", style="bold yellow")
            body.append(" -> ".join(step_titles) + "\n", style="cyan")
            if ch.get("blast_radius"):
                body.append("Blast Radius: ", style="bold red")
                body.append(ch["blast_radius"] + "\n")
            if ch.get("priority_fix_order"):
                body.append("Break-the-Chain Fix Order:\n", style="bold green")
                for fix_line in ch["priority_fix_order"]:
                    body.append(f"  {fix_line}\n", style="green")
            chain_grid.add_row(f"[{str(ch.get('severity', 'critical')).upper()}]", body)
        console.print(
            Panel(
                chain_grid,
                title="[bold red]CRITICAL ATTACK CHAINS[/bold red]",
                box=box.ROUNDED,
                border_style="red",
                expand=False,
            )
        )

    if code_rows:
        table_title = "[bold]Hosted Website Security Threats[/bold]" if report.scanned_version.startswith("web:") else "[bold]Code Security Threats[/bold]"
        table = Table(
            title=table_title,
            box=box.ROUNDED,
            style="on #002b5c",
            border_style="bright_cyan",
            header_style="bold white on #003f88",
            show_lines=False,
        )
        table.add_column("#", style="dim", no_wrap=True)
        table.add_column("Severity", no_wrap=True)
        table.add_column("Source", no_wrap=True)
        table.add_column("Location", style="cyan", no_wrap=True)
        table.add_column("Title", overflow="fold")
        table.add_column("Status", no_wrap=True)
        table.add_column("How to Access / Example", style="yellow", overflow="fold")

        for idx, f in code_rows:
            sev = Text(f.severity.upper(), style=SEV_STYLE.get(f.severity, ""))
            row_style = "dim" if (f.suppressed or f.dismissed) else ""
            title_display = Text(f"{f.title} [chained]") if f.id in chained_ids else f.title
            table.add_row(str(idx), sev, f.source_label, f.location, title_display, _status_text(f), access_example(f), style=row_style)
        console.print(table)

    if dep_rows:
        # Group dependency CVEs by (file, package, version) for a clean, readable summary
        grouped: dict[tuple[str, str, str], list[tuple[int, Finding]]] = {}
        for idx, f in dep_rows:
            pkg = f.extra.get("package", f.title.split(":")[0])
            ver = f.extra.get("version", "")
            grouped.setdefault((f.file, pkg, ver), []).append((idx, f))

        dep_table = Table(
            title=f"[bold]Dependency Advisories ({len(dep_rows)} CVEs across {len(grouped)} package(s))[/bold]",
            box=box.ROUNDED,
            style="on #002b5c",
            border_style="bright_cyan",
            header_style="bold white on #003f88",
        )
        dep_table.add_column("#", style="dim", no_wrap=True)
        dep_table.add_column("Max Sev", no_wrap=True)
        dep_table.add_column("Package", style="cyan", no_wrap=True)
        dep_table.add_column("Location", no_wrap=True)
        dep_table.add_column("CVEs", justify="right", no_wrap=True)
        dep_table.add_column("Recommended Fix")

        for (fpath, pkg, ver), items in grouped.items():
            top_idx, top_f = max(items, key=lambda pair: sev_rank(pair[1].severity))
            sev = Text(top_f.severity.upper(), style=SEV_STYLE.get(top_f.severity, ""))
            all_fixed = [v for _, it in items for v in (it.extra.get("fixed_versions") or [])]
            if all_fixed:
                best_fix = max(
                    all_fixed,
                    key=lambda v: tuple(int(p) if p.isdigit() else 0 for p in v.split(".")),
                )
                fix_txt = f"Upgrade {pkg} -> >={best_fix}"
            else:
                fix_txt = "No fixed version listed in OSV"
            dep_table.add_row(str(top_idx), sev, f"{pkg} {ver}".strip(), top_f.location, str(len(items)), fix_txt)
        console.print(dep_table)

    if report.suppressed_findings:
        console.print(f"[dim]{len(report.suppressed_findings)} finding(s) suppressed or dismissed.[/dim]")
    if getattr(report, "baseline_diff", None):
        bd = report.baseline_diff
        console.print(
            f"[bold cyan]Baseline Drift:[/bold cyan] "
            f"[red]+{bd['new_count']} new[/red] · "
            f"[green]-{bd['fixed_count']} fixed[/green] · "
            f"[dim]{bd['pre_existing_count']} pre-existing[/dim]"
        )

    active_code = [(idx, f) for idx, f in code_rows if not f.suppressed and not f.dismissed]
    if active_code:
        console.print("\n[bold]Pinpointed Code Threats & Impact:[/bold]")
        for idx, f in active_code[:10]:
            _render_detail_panel(idx, f, report, console)
        if len(active_code) > 10:
            console.print(f"[dim]...and {len(active_code) - 10} more code finding(s). Enter #<number> to inspect.[/dim]")


def _pinpoint_code(root: str, finding: Finding) -> str:
    """Return a line-numbered code snippet pinpointing the exact vulnerable line(s)."""
    if finding.code_snippet:
        return finding.code_snippet
    if finding.category == "secret" or not finding.start_line:
        return finding.evidence or "(none)"
    path = os.path.join(root, finding.file) if root else ""
    if not path or not os.path.isfile(path):
        return str(finding.extra.get("code_snippet") or finding.evidence or "(none)")
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return finding.evidence or "(none)"
    lo = max(1, finding.start_line - 1)
    hi = min(len(lines), max(finding.start_line, finding.end_line) + 1)
    out = []
    for ln_no in range(lo, hi + 1):
        marker = ">>" if finding.start_line <= ln_no <= max(finding.start_line, finding.end_line) else "  "
        out.append(f"{marker} {ln_no:>4} | {lines[ln_no - 1]}")
    return "\n".join(out) if out else (finding.evidence or "(none)")


def _show_finding_detail(finding: Finding, console: Console) -> None:
    lines = [
        f"[bold]ID:[/bold] {finding.id}   [bold]Rule:[/bold] {finding.rule_id}   [bold]Category:[/bold] {finding.category}",
        f"[bold]Source:[/bold] {finding.source_label}   [bold]Severity:[/bold] {finding.severity}   [bold]Confidence:[/bold] {finding.confidence}",
        f"[bold]Location:[/bold] {finding.location} (scanned: {finding.scanned_version})",
        f"[bold]Verification:[/bold] {finding.verification_status}",
    ]
    if finding.verification_note:
        lines.append(f"[bold]Note:[/bold] {finding.verification_note}")
    if finding.suppressed:
        lines.append(f"[yellow]Suppressed:[/yellow] {finding.suppression_reason}")
    if finding.dismissed:
        lines.append(f"[yellow]Dismissed:[/yellow] {finding.dismiss_note}")
    lines.append("")
    lines.append(f"[bold]Evidence:[/bold]\n{finding.evidence or '(none)'}")
    lines.append("")
    lines.append(f"[bold]Explanation:[/bold]\n{finding.explanation}")
    lines.append("")
    lines.append(f"[bold red]Threat / Impact:[/bold red]\n{threat_impact(finding)}")
    lines.append("")
    lines.append(f"[bold]Suggested remediation:[/bold]\n{finding.remediation}")
    console.print(Panel("\n".join(lines), title=finding.title, border_style=SEV_STYLE.get(finding.severity, "white")))


def _handle_patch(finding: Finding, report: ScanReport, cfg: Config, console: Console, tty) -> None:
    root = report.target_root
    if finding.file in report.partially_staged_files:
        console.print(
            f"[yellow]Blocked auto-patch:[/yellow] {finding.file} is partially staged (index differs from working tree). "
            "Resolve or stage your working changes explicitly before patching."
        )
        return
    proposal = propose_patch(root, finding)
    if not proposal:
        console.print("[yellow]No automatic patch template is available for this rule.[/yellow] Apply the remediation manually.")
        return

    console.print(f"\n[bold]Proposed patch:[/bold] {proposal.description}")
    console.print(Syntax(proposal.diff, "diff", theme="monokai", line_numbers=False))
    if not Confirm.ask("Apply this patch to the working tree?", default=False, console=console, stream=tty):
        console.print("Patch not applied.")
        return

    apply_patch(root, proposal)
    console.print(f"[green]Applied patch to {proposal.file}.[/green]")

    status, note = verify_finding_recheck(root, finding, timeout=cfg.scanner_timeout)
    console.print(f"[bold]Rescan result ({status}):[/bold] {note}")

    if cfg.test_command and Confirm.ask(f"Run configured test command `{cfg.test_command}`?", default=False, console=console, stream=tty):
        ok, out = run_authorized_tests(root, cfg.test_command, finding)
        console.print(f"[{'green' if ok else 'red'}]Tests {'passed' if ok else 'failed'}.[/]")
        if out:
            console.print(out)

    if git.find_repo_root(root) and Confirm.ask(f"Stage {proposal.file} now (`git add {proposal.file}`)?", default=False, console=console, stream=tty):
        stage_patched_file(root, proposal.file)
        console.print(f"[green]Staged {proposal.file}.[/green]")


def _render_command_bar(console: Console, sev_filter: str) -> None:
    bar = (
        "[bold green][A][/bold green] Auto-fix all & re-stage   "
        "[bold yellow][I][/bold yellow] Ignore updates   "
        f"[bold cyan][F][/bold cyan] Filter ({sev_filter})   "
        "[bold magenta][1-N][/bold magenta] Inspect   "
        "[bold blue][S][/bold blue] Save (PDF/CSV)   "
        "[bold][R][/bold] Refresh   "
        "[bold red][Q][/bold red] Finish"
    )
    console.print(Panel(bar, title="TUI Actions", box=box.ROUNDED, border_style="cyan", expand=False))


def run_interactive(report: ScanReport, cfg: Config, console: Console, show_reasoning: bool = False) -> ScanReport:
    sev_filter = "all"
    render_summary(report, console, sev_filter=sev_filter, show_reasoning=show_reasoning)
    if not report.findings:
        return report

    tty = _open_tty_input()
    if tty is None:
        return report

    saved_in_session = False
    try:
        while True:
            _render_command_bar(console, sev_filter)
            choice = Prompt.ask("vibegate", default="q", console=console, stream=tty).strip().lower()
            if choice in ("q", "quit", "exit", ""):
                break
            if choice == "f":
                sev_filter = Prompt.ask(
                    "Filter by severity",
                    choices=["all", "critical", "high", "medium", "low", "info"],
                    case_sensitive=False,
                    default="all",
                    console=console,
                    stream=tty,
                ).strip().lower()
                if console.is_terminal:
                    console.clear()
                render_summary(report, console, sev_filter=sev_filter)
                continue
            if choice == "i":
                dep_active = [f for f in report.active_findings if f.category == "dependency"]
                if not dep_active:
                    console.print("[dim]No active dependency update suggestions to ignore.[/dim]")
                    continue
                for f in dep_active:
                    f.dismissed = True
                    f.dismiss_note = "update suggestion ignored by developer"
                effective = [f for f in report.findings if f.verification_status != "no_longer_reproduces"]
                report.policy_blocked, report.block_reasons = evaluate_policy(effective, report.scanner_results, cfg)
                console.print(f"[yellow]Ignored {len(dep_active)} package update suggestion(s) for this run.[/yellow]")
                continue
            if choice == "a":
                if report.scanned_version.startswith("git:"):
                    console.print("[yellow]Remote repo clones are temporary; auto-patch is only available for local paths.[/yellow]")
                    continue
                before_n = len(report.active_findings)
                applied, skipped = apply_all_safe_fixes(
                    report.target_root,
                    report.active_findings,
                    partially_staged_files=report.partially_staged_files,
                    restage=True,
                )
                for prop in applied:
                    console.print(f"  [green]✓ Fixed[/green] {prop.file}: {prop.description}")
                for msg in skipped:
                    console.print(f"  [yellow]• Skipped[/yellow] {msg}")
                for f in report.active_findings:
                    if f.source in ("gitleaks", "semgrep", "osv-scanner"):
                        verify_finding_recheck(report.target_root, f, timeout=cfg.scanner_timeout)
                remaining = [f for f in report.active_findings if f.verification_status != "no_longer_reproduces"]
                console.print(
                    f"\n[bold]Scorecard:[/bold] Before: [red]{before_n} Risk(s)[/red]  ->  "
                    f"After: [{'green' if not remaining else 'yellow'}]{len(remaining)} Remaining Risk(s)"
                    f"{' (Safe to Ship)' if not remaining else ''}[/]"
                )
                continue
            if choice == "s":
                if prompt_save_report(report, console, tty=tty):
                    saved_in_session = True
                continue
            if choice == "r":
                if console.is_terminal:
                    console.clear()
                render_summary(report, console, sev_filter=sev_filter)
                continue
            if not choice.isdigit() or not (1 <= int(choice) <= len(report.findings)):
                console.print("[red]Invalid selection.[/red]")
                continue

            cur_idx = int(choice) - 1
            while 0 <= cur_idx < len(report.findings):
                finding = report.findings[cur_idx]
                console.print(f"\n[dim]Finding {cur_idx + 1} of {len(report.findings)}[/dim]")
                _show_finding_detail(finding, console)

                action = Prompt.ask(
                    "Action: [p]atch, [i]gnore, [s]uppress, [n]ext, [v]prev, [b]ack",
                    choices=["p", "i", "s", "n", "v", "b"],
                    case_sensitive=False,
                    default="b",
                    console=console,
                    stream=tty,
                ).strip().lower()
                if action == "b":
                    break
                if action == "n":
                    if cur_idx + 1 < len(report.findings):
                        cur_idx += 1
                    else:
                        console.print("[dim]Already at the last finding.[/dim]")
                    continue
                if action == "v":
                    if cur_idx > 0:
                        cur_idx -= 1
                    else:
                        console.print("[dim]Already at the first finding.[/dim]")
                    continue
                if action == "p":
                    if report.scanned_version.startswith("git:"):
                        console.print("[yellow]Remote repo clones are temporary and already deleted; patching is only available for local paths.[/yellow]")
                        continue
                    _handle_patch(finding, report, cfg, console, tty)
                elif action == "i":
                    note = Prompt.ask("Reason for ignoring this suggestion", default="update suggestion ignored", console=console, stream=tty)
                    finding.dismissed = True
                    finding.dismiss_note = note
                    console.print("[yellow]Ignored suggestion for this run.[/yellow]")
                    if cur_idx + 1 < len(report.findings):
                        cur_idx += 1
                    else:
                        break
                elif action == "s":
                    if report.scanned_version.startswith("git:") or not os.path.isdir(report.target_root):
                        console.print("[red]Cannot write suppression file for a temporary/remote clone.[/red]")
                        continue
                    reason = Prompt.ask("Justification for suppression (recorded in .vibegate-ignore.json)", console=console, stream=tty)
                    sup = save_suppression(report.target_root, finding, reason, git.user_identity(report.target_root))
                    finding.suppressed = True
                    finding.suppression_reason = sup.reason
                    console.print(f"[yellow]Saved narrow suppression for {sup.rule_id} at {sup.file}:{sup.line or '*'}.[/yellow]")
                    break
        if not saved_in_session and "PYTEST_CURRENT_TEST" not in os.environ:
            prompt_save_report(report, console, tty=tty)
    finally:
        if tty is not sys.stdin:
            tty.close()

    # Re-evaluate policy after developer actions (dismiss/suppress/patch recheck)
    # Note: if a deterministic finding no longer reproduces after patch, don't block on it.
    effective = [f for f in report.findings if f.verification_status != "no_longer_reproduces"]
    blocked, reasons = evaluate_policy(effective, report.scanner_results, cfg)
    report.policy_blocked = blocked
    report.block_reasons = reasons
    return report

