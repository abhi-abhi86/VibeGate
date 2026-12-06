"""VibeGate CLI entry point."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import sys

from rich.console import Console

from vibegate import __version__, git
from vibegate.config import CONFIG_FILE, DEFAULT_TOML, load_config
from vibegate.correlator import correlate_attack_chains
from vibegate.engine import (
    apply_baseline_diff,
    evaluate_policy,
    report_to_cyclonedx_sbom,
    report_to_sarif,
    scan_push,
    scan_remote_repo,
    scan_staged,
    scan_working_tree,
)
from vibegate.models import SEVERITIES
from vibegate.scanners import ALL_SCANNERS
from vibegate.scanners.semgrep import RULES_PATH
from vibegate.patcher import apply_all_safe_fixes
from vibegate.suppress import SUPPRESS_FILE, load_suppressions
from vibegate.ui import (
    LiveScanDisplay,
    print_banner,
    redact_personal_data,
    render_csv_report,
    render_html_report,
    render_markdown_report,
    render_pr_comment,
    render_summary,
    render_triage_report,
    run_interactive,
    send_webhook_notification,
    write_pdf_report,
    write_triage_report,
)
from vibegate.web_audit import audit_domain, is_web_target

HOOK_MARKER = "# vibegate-managed-hook"
PRE_COMMIT_SCRIPT = f"""#!/usr/bin/env sh
{HOOK_MARKER}
exec vibegate scan --staged "$@"
"""
PRE_PUSH_SCRIPT = f"""#!/usr/bin/env sh
{HOOK_MARKER}
exec vibegate scan --push
"""


def _run_scan(args: argparse.Namespace, progress_cb) -> "ScanReport | int":
    target = (args.repo or args.path).strip()
    if getattr(args, "web_audit", False) or (not args.repo and is_web_target(target)):
        cfg = load_config(None)
        if args.fail_on:
            cfg.fail_on = args.fail_on
        auth_headers: dict[str, str] = {}
        for raw_h in getattr(args, "headers", None) or []:
            if ":" in raw_h:
                k, v = raw_h.split(":", 1)
                if k.strip():
                    auth_headers[k.strip()] = v.strip()
        if getattr(args, "cookie", None):
            auth_headers["Cookie"] = args.cookie.strip()
        auth_headers_b: dict[str, str] = {}
        for raw_h in getattr(args, "headers_b", None) or []:
            if ":" in raw_h:
                k, v = raw_h.split(":", 1)
                auth_headers_b[k.strip()] = v.strip()
        if getattr(args, "cookie_b", None):
            auth_headers_b["Cookie"] = args.cookie_b.strip()
        web_report = audit_domain(
            target,
            cfg,
            progress_cb=progress_cb,
            recheck_from=getattr(args, "recheck", None),
            auth_headers=auth_headers or None,
            privacy_mode=bool(getattr(args, "private", False)),
            proxy_url=getattr(args, "proxy", None),
            deep_browser=bool(getattr(args, "deep_browser", False)),
            purple_team=bool(getattr(args, "purple_team", False)),
            auth_headers_b=auth_headers_b or None,
            timeout_seconds=getattr(args, "timeout", None),
            max_routes=getattr(args, "max_routes", None),
        )
        code_target = (getattr(args, "code", None) or "").strip()
        if code_target:
            code_cfg = load_config(None if git.is_git_url(code_target) else os.path.abspath(code_target))
            if args.fail_on:
                code_cfg.fail_on = args.fail_on
            code_report = (
                scan_remote_repo(code_target, code_cfg, progress_cb=progress_cb)
                if git.is_git_url(code_target)
                else scan_working_tree(os.path.abspath(code_target), code_cfg, progress_cb=progress_cb)
            )
            web_report.findings.extend(code_report.findings)
            web_report.scanner_results.extend(code_report.scanner_results)
            web_report.files_scanned.extend(code_report.files_scanned)
            web_report.detected_stacks = sorted(set(web_report.detected_stacks + code_report.detected_stacks))
            web_report.duration_ms += code_report.duration_ms
            web_report.attack_chains = [c.to_dict() for c in correlate_attack_chains(web_report.findings)]
            web_report.policy_blocked, web_report.block_reasons = evaluate_policy(
                web_report.findings, web_report.scanner_results, cfg
            )
        return web_report, cfg

    if git.is_git_url(target):
        cfg = load_config(None)
        if args.fail_on:
            cfg.fail_on = args.fail_on
        if args.no_ai:
            cfg.ai_enabled = False
        if args.deps and "osv-scanner" not in cfg.scanners:
            cfg.scanners.append("osv-scanner")
        try:
            return scan_remote_repo(target, cfg, branch=args.branch, progress_cb=progress_cb), cfg
        except git.GitError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2, cfg

    cwd = os.path.abspath(target)
    if not os.path.exists(cwd):
        print(f"Error: path not found: {cwd}", file=sys.stderr)
        return 2, load_config(None)
    if os.path.isfile(cwd):
        cfg = load_config(os.path.dirname(cwd))
        if args.fail_on:
            cfg.fail_on = args.fail_on
        if args.no_ai:
            cfg.ai_enabled = False
        if args.deps and "osv-scanner" not in cfg.scanners:
            cfg.scanners.append("osv-scanner")
        return scan_working_tree(cwd, cfg, progress_cb=progress_cb), cfg

    repo_root = git.find_repo_root(cwd)
    cfg = load_config(repo_root or cwd)
    if args.fail_on:
        cfg.fail_on = args.fail_on
    if args.no_ai:
        cfg.ai_enabled = False
    if args.deps and "osv-scanner" not in cfg.scanners:
        cfg.scanners.append("osv-scanner")

    if args.push:
        ref_lines = [] if sys.stdin.isatty() else sys.stdin.read().splitlines()
        return scan_push(repo_root, cfg, ref_lines=ref_lines, progress_cb=progress_cb), cfg
    if args.all or not repo_root or os.path.realpath(cwd) != os.path.realpath(repo_root):
        return scan_working_tree(cwd, cfg, progress_cb=progress_cb), cfg
    return scan_staged(repo_root, cfg, progress_cb=progress_cb), cfg


def _apply_optional_baseline(result: "ScanReport | int", args: argparse.Namespace) -> "ScanReport | int":
    if isinstance(result, int):
        return result
    if getattr(args, "private", False):
        redact_personal_data(result)
    baseline = getattr(args, "baseline", None)
    if baseline and os.path.isfile(baseline):
        try:
            apply_baseline_diff(result, baseline)
        except (OSError, ValueError):
            pass
    return result


def cmd_scan(args: argparse.Namespace) -> int:
    if args.json:
        result, cfg = _run_scan(args, None)
        result = _apply_optional_baseline(result, args)
        if isinstance(result, int):
            return result
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                json.dump(result.to_dict(), fh, indent=2)
                fh.write("\n")
        print(json.dumps(result.to_dict(), indent=2))
        return 1 if result.policy_blocked else 0

    console = Console()
    print_banner(console)
    with LiveScanDisplay(console) as live:
        result, cfg = _run_scan(args, live.update)
    result = _apply_optional_baseline(result, args)
    if isinstance(result, int):
        return result

    report = result
    if args.auto_fix and not report.scanned_version.startswith("git:"):
        before_n = len(report.active_findings)
        applied, skipped = apply_all_safe_fixes(
            report.target_root,
            report.active_findings,
            partially_staged_files=report.partially_staged_files,
            restage=True,
        )
        for prop in applied:
            console.print(f"  [green]✓ Auto-fixed[/green] {prop.file}: {prop.description}")
        for msg in skipped:
            console.print(f"  [yellow]• Skipped[/yellow] {msg}")
        console.print(f"[bold]Applied {len(applied)} safe fix(es) (Before: {before_n} risk(s)).[/bold]")
        return 0 if applied else (1 if report.policy_blocked else 0)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump(report.to_dict(), fh, indent=2)
            fh.write("\n")
        console.print(f"[dim]Saved JSON report to {args.output}[/dim]")
    if getattr(args, "report_md", None):
        with open(args.report_md, "w", encoding="utf-8") as fh:
            fh.write(render_markdown_report(report))
        console.print(f"[dim]Saved Markdown report to {args.report_md}[/dim]")
    if getattr(args, "report_html", None):
        with open(args.report_html, "w", encoding="utf-8") as fh:
            fh.write(render_html_report(report))
        console.print(f"[dim]Saved HTML team report to {args.report_html}[/dim]")
    if getattr(args, "report_pdf", None):
        write_pdf_report(report, args.report_pdf)
        console.print(f"[dim]Saved PDF report to {args.report_pdf}[/dim]")
    if getattr(args, "report_csv", None):
        with open(args.report_csv, "w", encoding="utf-8", newline="") as fh:
            fh.write(render_csv_report(report))
        console.print(f"[dim]Saved CSV report to {args.report_csv}[/dim]")
    if getattr(args, "report_triage", None):
        out_tr = write_triage_report(report, args.report_triage)
        console.print(f"[dim]Saved Triage report to {out_tr}[/dim]")
    if getattr(args, "sarif", None):
        with open(args.sarif, "w", encoding="utf-8") as fh:
            json.dump(report_to_sarif(report), fh, indent=2)
            fh.write("\n")
        console.print(f"[dim]Saved SARIF report to {args.sarif}[/dim]")
    if getattr(args, "sbom", None):
        with open(args.sbom, "w", encoding="utf-8") as fh:
            json.dump(report_to_cyclonedx_sbom(report), fh, indent=2)
            fh.write("\n")
        console.print(f"[dim]Saved CycloneDX SBOM to {args.sbom}[/dim]")
    if getattr(args, "report_pr", None):
        with open(args.report_pr, "w", encoding="utf-8") as fh:
            fh.write(render_pr_comment(report))
        console.print(f"[dim]Saved PR comment summary to {args.report_pr}[/dim]")
    if getattr(args, "notify_webhook", None):
        sent = send_webhook_notification(report, args.notify_webhook)
        if sent:
            console.print("[dim]Sent webhook security alert.[/dim]")
    if not getattr(args, "report_html", None) and not getattr(args, "report_md", None) and "PYTEST_CURRENT_TEST" not in os.environ:
        html_path = os.path.join(os.getcwd(), "vibegate-team-report.html")
        md_path = os.path.join(os.getcwd(), "vibegate-team-report.md")
        try:
            with open(html_path, "w", encoding="utf-8") as fh:
                fh.write(render_html_report(report))
            with open(md_path, "w", encoding="utf-8") as fh:
                fh.write(render_markdown_report(report))
            console.print(f"[bold cyan]Shareable Team Report saved:[/bold cyan] {html_path} & {md_path}")
        except OSError:
            pass
    if args.ci or args.no_tui:
        render_summary(report, console, show_reasoning=args.show_reasoning)
        if report.policy_blocked:
            console.print("\n[bold red]BLOCKED:[/bold red] " + "; ".join(report.block_reasons))
        else:
            console.print("\n[bold green]PASS:[/bold green] no policy-blocking findings.")
    else:
        report = run_interactive(report, cfg, console, show_reasoning=args.show_reasoning)
        if report.policy_blocked:
            console.print("\n[bold red]BLOCKED:[/bold red] " + "; ".join(report.block_reasons))
        else:
            console.print("\n[bold green]GATE PASSED — 0 blocking vulnerabilities.[/bold green]")
            if args.push:
                from rich.prompt import Confirm
                from vibegate.ui import _open_tty_input

                tty = _open_tty_input()
                if tty is not None:
                    try:
                        if not Confirm.ask("Proceed with `git push`?", default=True, console=console, stream=tty):
                            console.print("[yellow]Push cancelled by developer.[/yellow]")
                            return 1
                    finally:
                        if tty is not sys.stdin:
                            tty.close()

    return 1 if report.policy_blocked else 0


def _hook_scripts() -> tuple[str, str]:
    """Use sys.executable -m vibegate so hooks work in any repo even if .venv is not on PATH."""
    py = sys.executable
    pre_commit = f"#!/usr/bin/env sh\n{HOOK_MARKER}\nexec \"{py}\" -m vibegate scan --staged \"$@\"\n"
    pre_push = f"#!/usr/bin/env sh\n{HOOK_MARKER}\nexec \"{py}\" -m vibegate scan --push\n"
    return pre_commit, pre_push


def cmd_hook(args: argparse.Namespace) -> int:
    mode = getattr(args, "which", "all") or "all"
    pre_commit, pre_push = _hook_scripts()
    targets = []
    if mode in ("all", "pre-commit"):
        targets.append(("pre-commit", pre_commit))
    if mode in ("all", "pre-push"):
        targets.append(("pre-push", pre_push))

    if getattr(args, "global_hooks", False):
        import subprocess
        from rich import box
        from rich.panel import Panel
        from rich.table import Table

        console = Console()
        hdir = os.path.expanduser("~/.vibegate-hooks")
        if args.hook_action == "install":
            console.print("\n[bold magenta]Activating VibeGate Global Git Protection...[/bold magenta]")
            os.makedirs(hdir, exist_ok=True)
            console.print(f"  [green]✓[/green] Prepared hooks directory: [cyan]{hdir}[/cyan]")
            for name, script in targets:
                hook_path = os.path.join(hdir, name)
                with open(hook_path, "w", encoding="utf-8") as fh:
                    fh.write(script)
                os.chmod(hook_path, os.stat(hook_path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                role = "scans staged files before commit" if name == "pre-commit" else "scans commits & confirms before push"
                console.print(f"  [green]✓[/green] Installed [bold]{name}[/bold] hook ({role})")
            subprocess.run(["git", "config", "--global", "core.hooksPath", hdir], check=True)
            console.print(f"  [green]✓[/green] Set [bold]git config --global core.hooksPath[/bold] -> [cyan]{hdir}[/cyan]")

            grid = Table.grid(padding=(0, 2))
            grid.add_column(style="bold", no_wrap=True)
            grid.add_column()
            grid.add_row("Status", "[bold green]ACTIVE (All local Git repositories)[/bold green]")
            grid.add_row("On git commit", "Scans staged files; blocks & offers [A] auto-fix if risks found")
            grid.add_row("On git push", "Scans outgoing commits; asks confirmation if 0 risks, blocks if vulnerable")
            grid.add_row("Disable", "[dim]./run_app.sh hook uninstall --global[/dim]")
            console.print(Panel(grid, title="VibeGate Git Guard", box=box.ROUNDED, border_style="green", expand=False))
            return 0
        if args.hook_action == "uninstall":
            cur = subprocess.run(["git", "config", "--global", "--get", "core.hooksPath"], capture_output=True, text=True)
            if cur.stdout.strip() == hdir:
                subprocess.run(["git", "config", "--global", "--unset", "core.hooksPath"], check=False)
            console.print("[yellow]Disabled global VibeGate Git commit & push protection.[/yellow]")
            return 0

    target_path = (getattr(args, "path", ".") or ".").strip()
    root = git.find_repo_root(os.path.abspath(target_path))
    if not root:
        print(f"Error: {target_path} is not inside a Git repository.", file=sys.stderr)
        return 2
    hdir = git.hooks_dir(root)

    if args.hook_action == "install":
        os.makedirs(hdir, exist_ok=True)
        for name, script in targets:
            hook_path = os.path.join(hdir, name)
            if os.path.exists(hook_path) and not args.force:
                with open(hook_path, encoding="utf-8", errors="replace") as fh:
                    content = fh.read()
                    if HOOK_MARKER not in content and "vibegate-managed" not in content:
                        print(f"Error: {hook_path} already exists. Re-run with --force to overwrite.", file=sys.stderr)
                        return 2
            with open(hook_path, "w", encoding="utf-8") as fh:
                fh.write(script)
            os.chmod(hook_path, os.stat(hook_path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            print(f"Installed VibeGate {name} hook at {hook_path}")
        return 0
    if args.hook_action == "uninstall":
        for name, _ in targets:
            hook_path = os.path.join(hdir, name)
            if not os.path.exists(hook_path):
                continue
            with open(hook_path, encoding="utf-8", errors="replace") as fh:
                content = fh.read()
                if HOOK_MARKER not in content and "vibegate-managed" not in content:
                    print(f"Skipping {hook_path} (not installed by VibeGate).", file=sys.stderr)
                    continue
            os.remove(hook_path)
            print(f"Removed VibeGate {name} hook at {hook_path}")
        return 0
    return 2


def cmd_init(args: argparse.Namespace) -> int:
    root = git.find_repo_root(".") or os.getcwd()
    path = os.path.join(root, CONFIG_FILE)
    if os.path.exists(path) and not args.force:
        print(f"{path} already exists (leaving existing config).")
    else:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(DEFAULT_TOML)
        print(f"Wrote {path}")

    if git.find_repo_root(root):
        return cmd_hook(argparse.Namespace(hook_action="install", force=args.force))
    return 0


def cmd_doctor(_args: argparse.Namespace) -> int:
    load_config(git.find_repo_root(".") or os.getcwd())
    console = Console()
    console.print(f"[bold]VibeGate {__version__} environment check[/bold]")
    git_path = shutil.which("git")
    console.print(f"  git: {'[green]' + git_path + '[/green]' if git_path else '[red]missing[/red]'}")
    for name, cls in ALL_SCANNERS.items():
        sc = cls()
        if sc.available():
            console.print(f"  {name}: [green]{sc.version() or 'installed'}[/green]")
        else:
            console.print(f"  {name}: [yellow]not installed[/yellow] ({sc.install_hint})")
    has_gemini = bool(os.environ.get("GEMINI_API_KEY", "").strip())
    has_groq = bool(os.environ.get("GROQ_API_KEY", "").strip())
    console.print(f"  GEMINI_API_KEY: {'[green]set[/green]' if has_gemini else '[yellow]not set (AI review will be skipped)[/yellow]'}")
    console.print(f"  GROQ_API_KEY: {'[green]set[/green]' if has_groq else '[dim]not set (single-model Gemini mode)[/dim]'}")
    console.print(f"  2-Layer Consensus: {'[green]enabled (Gemini + Groq)[/green]' if (has_gemini and has_groq) else '[dim]disabled[/dim]'}")
    return 0


def cmd_rules(_args: argparse.Namespace) -> int:
    """List built-in cybersecurity detection rules."""
    import re
    from rich.table import Table

    console = Console()
    with open(RULES_PATH, encoding="utf-8") as fh:
        raw = fh.read()

    # Parse rule blocks cleanly without requiring PyYAML as a runtime dependency
    blocks = re.split(r"(?m)^\s*-\s+id:\s*", raw)[1:]
    table = Table(title=f"Built-in Semgrep Rules ({len(blocks)})", header_style="bold")
    table.add_column("Rule ID", style="cyan", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Category", no_wrap=True)
    table.add_column("CWE", overflow="fold")
    table.add_column("Title", overflow="fold")

    for b in blocks:
        lines = b.splitlines()
        rid = lines[0].strip()
        sev = re.search(r"vibegate_severity:\s*(\S+)", b)
        cat = re.search(r"vibegate_category:\s*(\S+)", b)
        cwe = re.search(r'cwe:\s*"?([^"\n]+)"?', b)
        title = re.search(r"title:\s*(.+)", b)
        table.add_row(
            rid,
            (sev.group(1) if sev else "medium").upper(),
            cat.group(1) if cat else "other",
            cwe.group(1).strip() if cwe else "-",
            title.group(1).strip() if title else rid,
        )
    console.print(table)
    return 0


def cmd_suppressions(args: argparse.Namespace) -> int:
    """Inspect or clear repository suppressions in .vibegate-ignore.json."""
    from rich.table import Table

    root = git.find_repo_root(".") or os.getcwd()
    path = os.path.join(root, SUPPRESS_FILE)
    if args.sup_action == "clear":
        if os.path.exists(path):
            os.remove(path)
            print(f"Removed {path}")
        else:
            print("No suppression file found.")
        return 0

    sups = load_suppressions(root)
    if not sups:
        print(f"No active suppressions in {root}.")
        return 0
    console = Console()
    table = Table(title=f"Suppressions ({SUPPRESS_FILE})", header_style="bold")
    table.add_column("Rule ID", style="cyan")
    table.add_column("Location")
    table.add_column("Reason")
    table.add_column("Added By")
    table.add_column("Added At")
    for s in sups:
        loc = f"{s.file}:{s.line}" if s.line else s.file
        table.add_row(s.rule_id, loc, s.reason, s.added_by, s.added_at)
    console.print(table)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vibegate", description="Local-first security gate for AI-generated code.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a Git repo URL, local directory, or staged changes")
    scan.add_argument("path", nargs="?", default=".", help="Local path or Git repository URL (default: .)")
    scan.add_argument("--repo", help="Git repository URL to clone and scan")
    scan.add_argument("--branch", help="Branch or tag to clone when scanning --repo / a Git URL")
    scan.add_argument("--staged", action="store_true", help="Scan staged changes only (default inside local Git repos)")
    scan.add_argument("--push", action="store_true", help="Scan commits/files being pushed (for Git pre-push hook)")
    scan.add_argument("--all", action="store_true", help="Scan all tracked/unignored files in the working tree")
    scan.add_argument("--ci", action="store_true", help="Non-interactive mode for CI")
    scan.add_argument("--json", action="store_true", help="Emit machine-readable JSON report")
    scan.add_argument("--no-tui", action="store_true", help="Print summary without interactive prompt")
    scan.add_argument("--no-ai", action="store_true", help="Disable AI-assisted authorization review")
    scan.add_argument("--show-reasoning", action="store_true", help="Print full AI consensus reasoning trace")
    scan.add_argument("--deps", action="store_true", help="Also scan dependency manifests/lockfiles with OSV-Scanner")
    scan.add_argument("--auto-fix", action="store_true", help="Apply all available safe fixes and re-stage")
    scan.add_argument("--output", "-o", help="Save JSON scan report to a file")
    scan.add_argument("--report-md", help="Save human-readable Markdown security report to a file")
    scan.add_argument("--report-html", help="Save shareable HTML team security report to a file")
    scan.add_argument("--report-pdf", help="Save security report as a PDF file")
    scan.add_argument("--report-csv", help="Save security report as a CSV file")
    scan.add_argument("--report-triage", help="Save AppSec Triage / Bug Bounty Markdown report with Pre-Submission Review")
    scan.add_argument("--sarif", help="Save SARIF 2.1.0 report for GitHub Code Scanning / CI")
    scan.add_argument("--sbom", help="Save CycloneDX 1.5 JSON SBOM to a file")
    scan.add_argument("--report-pr", help="Save concise PR / Jira summary comment Markdown to a file")
    scan.add_argument("--notify-webhook", help="Send Slack/Discord/JSON webhook alert on Critical/High or blocked gate")
    scan.add_argument("--baseline", help="Compare against a previous JSON report to highlight new vs. fixed findings")
    scan.add_argument("--private", action="store_true", help="Privacy Mode: scrub local user paths and personal data from reports")
    scan.add_argument("--fail-on", choices=SEVERITIES, help="Override blocking severity threshold")
    scan.set_defaults(func=cmd_scan)

    hook = sub.add_parser("hook", help="Manage Git pre-commit and pre-push hooks")
    hook.add_argument("hook_action", choices=["install", "uninstall"])
    hook.add_argument("path", nargs="?", default=".", help="Git repository path (default: .)")
    hook.add_argument("--which", choices=["all", "pre-commit", "pre-push"], default="all", help="Which hook(s) to manage")
    hook.add_argument("--global", dest="global_hooks", action="store_true", help="Enable/disable globally for all Git repos on this machine")
    hook.add_argument("--force", action="store_true", help="Overwrite an existing non-VibeGate hook")
    hook.set_defaults(func=cmd_hook)

    init = sub.add_parser("init", help="Create a default .vibegate.toml config")
    init.add_argument("--force", action="store_true")
    init.set_defaults(func=cmd_init)

    doc = sub.add_parser("doctor", help="Check installed scanners and environment")
    doc.set_defaults(func=cmd_doctor)

    rules = sub.add_parser("rules", help="List built-in cybersecurity detection rules")
    rules.set_defaults(func=cmd_rules)

    sups = sub.add_parser("suppressions", help="List or clear .vibegate-ignore.json suppressions")
    sups.add_argument("sup_action", nargs="?", choices=["list", "clear"], default="list")
    sups.set_defaults(func=cmd_suppressions)

    audit = sub.add_parser("audit", help="Run a passive HTTP/TLS security posture audit on a hosted domain or URL")
    audit.add_argument("target", help="Domain or URL you own/are authorized to audit (e.g. https://myapp.com)")
    audit.add_argument("--ci", action="store_true", help="Non-interactive mode for CI")
    audit.add_argument("--json", action="store_true", help="Emit machine-readable JSON report")
    audit.add_argument("--no-tui", action="store_true", help="Print summary without interactive prompt")
    audit.add_argument("--output", "-o", help="Save JSON audit report to a file")
    audit.add_argument("--report-md", help="Save human-readable Markdown security report to a file")
    audit.add_argument("--report-html", help="Save shareable HTML team security report to a file")
    audit.add_argument("--report-pdf", help="Save security report as a PDF file")
    audit.add_argument("--report-csv", help="Save security report as a CSV file")
    audit.add_argument("--report-triage", help="Save AppSec Triage / Bug Bounty Markdown report with Pre-Submission Review")
    audit.add_argument("--sarif", help="Save SARIF 2.1.0 report for GitHub Code Scanning / CI")
    audit.add_argument("--sbom", help="Save CycloneDX 1.5 JSON SBOM to a file")
    audit.add_argument("--report-pr", help="Save concise PR / Jira summary comment Markdown to a file")
    audit.add_argument("--notify-webhook", help="Send Slack/Discord/JSON webhook alert on Critical/High or blocked gate")
    audit.add_argument("--recheck", help="Compare against a previous JSON report to verify which issues are fixed")
    audit.add_argument("--header", dest="headers", action="append", help="Optional staging auth header (e.g. 'Authorization: Bearer ...'); never logged")
    audit.add_argument("--cookie", help="Optional staging session Cookie header; never logged")
    audit.add_argument("--header-b", dest="headers_b", action="append", help="Second test account auth header for two-account BOLA/IDOR replay")
    audit.add_argument("--cookie-b", help="Second test account Cookie header for two-account BOLA/IDOR replay")
    audit.add_argument("--timeout", type=float, help="HTTP request timeout in seconds for web audit")
    audit.add_argument("--max-routes", type=int, help="Maximum same-origin routes to crawl during web audit")
    audit.add_argument("--private", action="store_true", help="Privacy Mode: send minimal generic headers (DNT/Sec-GPC) and scrub personal data")
    audit.add_argument("--proxy", help="Optional HTTP/SOCKS proxy URL for web audit requests")
    audit.add_argument("--deep-browser", action="store_true", help="Optional headless browser pass to inspect localStorage/sessionStorage and runtime XHR calls")
    audit.add_argument("--purple-team", action="store_true", help="Safe non-destructive offensive probes (XSS canary, open redirect, ACL bypass, Host header, unauth API)")
    audit.add_argument("--code", help="Optional local repo path or Git URL to audit backend code alongside the live website")
    audit.add_argument("--fail-on", choices=SEVERITIES, help="Override blocking severity threshold")
    audit.set_defaults(
        func=lambda a: cmd_scan(
            argparse.Namespace(
                path=a.target,
                repo=None,
                branch=None,
                staged=False,
                push=False,
                all=True,
                ci=a.ci,
                json=a.json,
                no_tui=a.no_tui,
                no_ai=True,
                show_reasoning=False,
                deps=False,
                auto_fix=False,
                output=a.output,
                report_md=a.report_md,
                report_html=getattr(a, "report_html", None),
                report_pdf=getattr(a, "report_pdf", None),
                report_csv=getattr(a, "report_csv", None),
                report_triage=getattr(a, "report_triage", None),
                sarif=a.sarif,
                sbom=getattr(a, "sbom", None),
                report_pr=getattr(a, "report_pr", None),
                notify_webhook=getattr(a, "notify_webhook", None),
                recheck=a.recheck,
                headers=getattr(a, "headers", None),
                cookie=getattr(a, "cookie", None),
                headers_b=getattr(a, "headers_b", None),
                cookie_b=getattr(a, "cookie_b", None),
                timeout=getattr(a, "timeout", None),
                max_routes=getattr(a, "max_routes", None),
                private=bool(getattr(a, "private", False)),
                proxy=getattr(a, "proxy", None),
                deep_browser=bool(getattr(a, "deep_browser", False)),
                purple_team=bool(getattr(a, "purple_team", False)),
                code=getattr(a, "code", None),
                fail_on=a.fail_on,
                web_audit=True,
            )
        )
    )
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)

