"""Unit and integration tests for Connected Slicing, Enterprise Semgrep rules, Deep Web Audit, and Attack-Chain Correlation."""

from __future__ import annotations

import json
import os

import httpx

from vibegate.config import Config
from vibegate.correlator import correlate_attack_chains
from vibegate.detect import stack_rule_paths
from vibegate.engine import ScanReport
from vibegate.models import Finding
from vibegate.scanners.base import ScanTarget
from vibegate.scanners.semgrep import SemgrepScanner
from vibegate.slicer import build_connected_slices, build_import_graph
from vibegate.ui import render_summary
from vibegate.web_audit import audit_domain


def test_slicer_python_and_js_import_graphs_and_budget(tmp_path):
    (tmp_path / "auth.py").write_text("def require_user(req):\n    return req.user\n")
    (tmp_path / "models.py").write_text("class Order:\n    pass\n")
    (tmp_path / "service.py").write_text("from models import Order\n\ndef get_order(oid):\n    return Order()\n")
    (tmp_path / "routes.py").write_text(
        "from auth import require_user\nfrom service import get_order\n\n"
        "@app.get('/orders/<oid>')\ndef order_view(oid):\n    return get_order(oid)\n"
    )
    (tmp_path / "standalone.py").write_text("def helper():\n    return 42\n")

    (tmp_path / "js").mkdir()
    (tmp_path / "js" / "auth.js").write_text("module.exports = function auth(req, res, next) { next(); };\n")
    (tmp_path / "js" / "api.js").write_text("const auth = require('./auth');\napp.get('/api/me', auth, (req, res) => res.json({}));\n")

    files = ["auth.py", "models.py", "service.py", "routes.py", "standalone.py", "js/auth.js", "js/api.js"]
    target = ScanTarget(root=str(tmp_path), files=files, version="working")

    graph = build_import_graph({f: target.read(f) for f in files})
    assert "auth.py" in graph["routes.py"]
    assert "service.py" in graph["routes.py"]
    assert "models.py" in graph["service.py"]
    assert "js/auth.js" in graph["js/api.js"]

    slices, standalone = build_connected_slices(target, files, max_chars_per_slice=1200)
    py_slice = next(s for s in slices if s.entry_file == "routes.py")
    assert set(py_slice.files) == {"routes.py", "auth.py", "service.py", "models.py"}
    assert py_slice.roles["routes.py"] == "ROUTE"
    assert py_slice.roles["auth.py"] == "AUTH"
    assert py_slice.roles["service.py"] == "SERVICE"
    assert py_slice.roles["models.py"] == "MODEL"
    assert sum(len(body) for _, body in py_slice.snippets) <= 1400

    js_slice = next(s for s in slices if s.entry_file == "js/api.js")
    assert "js/auth.js" in js_slice.files
    assert "standalone.py" in standalone


def test_enterprise_semgrep_rules_positive_and_negative(tmp_path):
    enterprise_cfg = os.path.join(os.path.dirname(os.path.dirname(__file__)), "vibegate", "rules", "enterprise.yml")
    assert enterprise_cfg in stack_rule_paths([])

    (tmp_path / "vuln.py").write_text(
        "import pickle, yaml, requests, subprocess\n"
        "from flask import request, render_template_string\n"
        "from fastapi import FastAPI\n"
        "from fastapi.middleware.cors import CORSMiddleware\n\n"
        "def bad_ssrf():\n"
        "    url = request.args.get('url')\n"
        "    return requests.get(url)\n\n"
        "def bad_imds():\n"
        "    return 'http://169.254.169.254/latest/meta-data/'\n\n"
        "def bad_deser(data, cmd, tpl):\n"
        "    pickle.loads(data)\n"
        "    yaml.load(data)\n"
        "    subprocess.run(cmd, shell=True)\n"
        "    return render_template_string(tpl)\n\n"
        "app = FastAPI()\n"
        "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)\n"
    )
    (tmp_path / "safe.py").write_text(
        "import yaml, requests\n"
        "from flask import request, render_template\n"
        "from fastapi import FastAPI\n"
        "from fastapi.middleware.cors import CORSMiddleware\n\n"
        "def validate_public_target(u):\n    return u\n\n"
        "def safe_ssrf():\n"
        "    url = validate_public_target(request.args.get('url'))\n"
        "    return requests.get(url)\n\n"
        "def safe_yaml(data):\n"
        "    return yaml.safe_load(data)\n\n"
        "app = FastAPI()\n"
        "app.add_middleware(CORSMiddleware, allow_origins=['https://app.example.com'], allow_credentials=True)\n"
    )
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "pr.yml").write_text(
        "on:\n  pull_request_target:\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "        with:\n"
        "          ref: ${{ github.event.pull_request.head.sha }}\n"
        "      - run: echo ${{ github.event.pull_request.title }}\n"
    )

    target = ScanTarget(root=str(tmp_path), files=["vuln.py", "safe.py", ".github/workflows/pr.yml"], version="working")
    res = SemgrepScanner(configs=[enterprise_cfg]).run(target, timeout=30)
    assert res.status == "ok", res.message

    vuln_rules = {f.rule_id for f in res.findings if f.file == "vuln.py"}
    safe_rules = {f.rule_id for f in res.findings if f.file == "safe.py"}
    wf_rules = {f.rule_id for f in res.findings if f.file == ".github/workflows/pr.yml"}

    assert "python-ssrf-taint" in vuln_rules
    assert "cloud-imds-metadata-reference" in vuln_rules
    assert "python-unsafe-pickle" in vuln_rules
    assert "python-unsafe-yaml-load" in vuln_rules
    assert "python-subprocess-shell-true" in vuln_rules
    assert "python-jinja2-ssti" in vuln_rules
    assert "python-fastapi-credentialed-wildcard-cors" in vuln_rules

    assert safe_rules == set()
    assert "github-actions-pwn-request" in wf_rules
    assert "github-actions-expression-injection" in wf_rules


def test_web_audit_deep_checks_sourcemap_soft404_heapdump_graphql_cors(monkeypatch):
    class _FakeResp:
        def __init__(self, url, status_code=200, headers=None, text=""):
            self.url = url
            self.status_code = status_code
            self.headers = httpx.Headers(headers or [])
            self.text = text
            self.content = text.encode("utf-8")

    class _FakeClient:
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def get(self, url, headers=None, **_kwargs):
            hdrs = headers or {}
            if url == "https://app.example.com/" and hdrs.get("Origin") == "https://evil.example":
                return _FakeResp(
                    url,
                    200,
                    headers=[
                        ("Access-Control-Allow-Origin", "https://evil.example"),
                        ("Access-Control-Allow-Credentials", "true"),
                    ],
                    text="<html>ok</html>",
                )
            if url.endswith("/__vibegate_soft404_probe_9f3a2b1c__"):
                return _FakeResp(url, 200, text="<html>Soft 404 Not Found</html>")
            if url.endswith("/static/app.js"):
                return _FakeResp(url, 200, text="console.log('hi');\n//# sourceMappingURL=app.js.map")
            if url.endswith("/static/app.js.map"):
                sm = {
                    "version": 3,
                    "sources": ["src/admin.ts"],
                    "sourcesContent": ["const url = '/api/admin/users'; const key = 'sk_live_TESTONLY9999999999';"],
                }
                return _FakeResp(url, 200, text=json.dumps(sm))
            if url.endswith("/actuator/heapdump") and hdrs.get("Range") == "bytes=0-64":
                return _FakeResp(url, 206, text="JAVA PROFILE 1.0.2\x00\x00")
            if url.endswith("/.env"):
                # Returns soft-404 HTML -> must be filtered out
                return _FakeResp(url, 200, text="<html>Soft 404 Not Found</html>")
            if url.endswith(("/.git/HEAD", "/.git/config", "/.DS_Store", "/phpinfo.php", "/actuator/env", "/metrics", "/openapi.json", "/swagger.json", "/v3/api-docs", "/backup.sql")):
                return _FakeResp(url, 404, text="Not Found")
            return _FakeResp(
                "https://app.example.com/",
                200,
                text='<html><script src="/static/app.js"></script><a href="/admin">Admin</a></html>',
            )

        def post(self, url, **_kwargs):
            if url.endswith("/graphql"):
                return _FakeResp(url, 200, text=json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}}}}))
            return _FakeResp(url, 404, text="Not Found")

    monkeypatch.setattr("vibegate.web_audit.httpx.Client", _FakeClient)
    report = audit_domain("https://app.example.com/", Config(ai_enabled=False))
    rule_ids = {f.rule_id for f in report.findings}

    assert "web.bundle.source-map-exposure" in rule_ids
    assert "web.exposure.actuator-heapdump" in rule_ids
    assert "web.exposure.graphql-introspection" in rule_ids
    assert "web.cors.credentialed-reflection" in rule_ids
    assert "web.exposure.dotenv" not in rule_ids  # Soft-404 filtered
    assert "sk_live_TESTONLY9999999999" not in json.dumps(report.to_dict())  # Secret redacted
    assert report.attack_chains  # Correlated chains built automatically


def test_correlator_all_five_chains_and_ui_render():
    f_map = Finding("web-audit", "web.bundle.source-map-exposure", "secret", "critical", "high", "app/app.js.map", 1, 1, "Source Map Exposure", "v3", "msg", "fix", artifacts={"tags": ["source_map_leak", "leaked_secret"]})
    f_gql = Finding("web-audit", "web.exposure.graphql-introspection", "access_control", "medium", "high", "app/graphql", 1, 1, "GraphQL Introspection", "__schema", "msg", "fix", artifacts={"tags": ["unauth_admin_route"]})
    f_cors = Finding("web-audit", "web.cors.credentialed-reflection", "access_control", "critical", "high", "app/", 1, 1, "Credentialed CORS Reflection", "evil", "msg", "fix", artifacts={"tags": ["cors_credentialed_reflection"]})
    f_ssrf = Finding("semgrep", "python-ssrf-taint", "injection", "high", "medium", "api.py", 10, 10, "SSRF IMDS", "169.254.169.254", "msg", "fix", artifacts={"tags": ["ssrf_imds"]})
    f_mass = Finding("ai-review", "ai-mass_assignment", "access_control", "high", "high", "users.py", 12, 12, "Mass Assignment", "User(**req.json)", "msg", "fix", artifacts={"tags": ["mass_assignment"]})
    f_bola = Finding("ai-review", "ai-bola_idor", "access_control", "high", "high", "orders.py", 20, 20, "BOLA / IDOR", "Order.get(id)", "msg", "fix", artifacts={"tags": ["bola_idor"]})
    f_cicd = Finding("semgrep", "github-actions-pwn-request", "access_control", "critical", "high", ".github/workflows/pr.yml", 1, 5, "CI/CD pwn request", "pull_request_target", "msg", "fix", artifacts={"tags": ["cicd_pwn_request"]})

    chains = correlate_attack_chains([f_map, f_gql, f_cors, f_ssrf, f_mass, f_bola, f_cicd])
    titles = {c.title for c in chains}
    assert "Source Leak -> Credential Compromise -> Privileged API Access" in titles
    assert "Credentialed CORS Reflection -> Cross-Origin Account & Admin Takeover" in titles
    assert "SSRF -> Cloud IMDS / IAM Credential Theft" in titles
    assert "Mass Assignment / Auth Bypass -> Cross-Tenant BOLA Escalation" in titles
    assert "CI/CD Supply-Chain Poisoning -> Production Secret Exfiltration" in titles

    from io import StringIO
    from rich.console import Console
    from vibegate.ai import AIReviewResult

    rep = ScanReport(
        target_root=".",
        scanned_version="working",
        files_scanned=["api.py"],
        partially_staged_files=[],
        findings=[f_map, f_gql],
        scanner_results=[],
        ai_result=AIReviewResult("skipped", [], "skipped"),
        attack_chains=[c.to_dict() for c in correlate_attack_chains([f_map, f_gql])],
    )
    buf = StringIO()
    render_summary(rep, Console(file=buf, force_terminal=False, width=120))
    rendered = buf.getvalue()
    assert "CRITICAL ATTACK CHAINS" in rendered
    assert "[chained]" in rendered


def test_option6_cli_audit_deep_checks_and_attack_chains(monkeypatch, capsys):
    from vibegate.cli import main as cli_main

    class _FakeResp:
        def __init__(self, url, status_code=200, headers=None, text=""):
            self.url = url
            self.status_code = status_code
            self.headers = httpx.Headers(headers or [])
            self.text = text
            self.content = text.encode("utf-8")

    class _FakeClient:
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def get(self, url, headers=None, **_kwargs):
            hdrs = headers or {}
            if url == "https://app.example.com/" and hdrs.get("Origin") == "https://evil.example":
                return _FakeResp(
                    url,
                    200,
                    headers=[
                        ("Access-Control-Allow-Origin", "https://evil.example"),
                        ("Access-Control-Allow-Credentials", "true"),
                    ],
                    text="<html>ok</html>",
                )
            if url.endswith("/static/app.js"):
                return _FakeResp(url, 200, text="console.log('hi');\n//# sourceMappingURL=app.js.map")
            if url.endswith("/static/app.js.map"):
                sm = {"version": 3, "sources": ["src/admin.ts"], "sourcesContent": ["const p = '/api/admin/users';"]}
                return _FakeResp(url, 200, text=json.dumps(sm))
            if url.endswith("/actuator/heapdump") and hdrs.get("Range") == "bytes=0-64":
                return _FakeResp(url, 206, text="JAVA PROFILE 1.0.2")
            if url.endswith(("/__vibegate_soft404_probe_9f3a2b1c__", "/.env", "/.git/HEAD", "/.git/config", "/.DS_Store", "/phpinfo.php", "/actuator/env", "/metrics", "/openapi.json", "/swagger.json", "/v3/api-docs", "/backup.sql")):
                return _FakeResp(url, 404, text="Not Found")
            return _FakeResp("https://app.example.com/", 200, text='<html><script src="/static/app.js"></script></html>')

        def post(self, url, **_kwargs):
            if url.endswith("/graphql"):
                return _FakeResp(url, 200, text=json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}}}}))
            return _FakeResp(url, 404, text="Not Found")

    monkeypatch.setattr("vibegate.web_audit.httpx.Client", _FakeClient)
    rc = cli_main(["audit", "https://app.example.com", "--json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    rules = {f["rule_id"] for f in payload["findings"]}
    assert "web.bundle.source-map-exposure" in rules
    assert "web.exposure.actuator-heapdump" in rules
    assert "web.exposure.graphql-introspection" in rules
    assert "web.cors.credentialed-reflection" in rules
    assert payload["attack_chains"]


def test_models_ask_10_questions_and_give_10_answers_before_conclusion(tmp_path, monkeypatch):
    from vibegate.ai import run_ai_review

    for k in list(os.environ):
        if "API_KEY" in k or k.startswith("CUSTOM_AI_"):
            monkeypatch.delenv(k, raising=False)

    monkeypatch.setenv("GEMINI_API_KEY", "gem-1")
    monkeypatch.setenv("GROQ_API_KEY", "groq-1")
    monkeypatch.setenv("OPENAI_API_KEY", "oa-1")

    (tmp_path / "app.py").write_text('@app.route("/api/user/<int:user_id>")\ndef u(user_id): pass\n')
    target = ScanTarget(root=str(tmp_path), files=["app.py"], version="staged")
    f_idor = {"file": "app.py", "start_line": 2, "end_line": 2, "severity": "high", "confidence": "high", "title": "IDOR", "evidence": "def u", "explanation": "Missing check", "remediation": "Verify owner"}

    def _model_label(url: str) -> str:
        if "generativelanguage.googleapis.com" in url:
            return "gemini"
        if "api.openai.com" in url:
            return "openai"
        return "groq"

    def _wrap(url: str, obj: dict):
        if "generativelanguage.googleapis.com" in url:
            return {"candidates": [{"content": {"parts": [{"text": json.dumps(obj)}]}}]}
        return {"choices": [{"message": {"content": json.dumps(obj)}}]}

    class _Resp:
        def __init__(self, data: dict):
            self._data = data
            self.status_code = 200
            self.headers = {}

        def raise_for_status(self):
            return None

        def json(self):
            return self._data

    def fake_post(url, **kwargs):
        m = _model_label(url)
        prompt_txt = json.dumps(kwargs.get("json", {}))
        if "PEER QUESTIONS TO ANSWER" in prompt_txt:
            answers = [
                {"asker": "peer", "topic": f"Topic {i}", "question": f"Q{i}", "answer": f"{m} evidence answer {i}"}
                for i in range(1, 11)
            ]
            return _Resp(_wrap(url, {"answers": answers, "reasoning": f"{m} answered 10 peer questions."}))
        if "EXACTLY 10 original" in prompt_txt:
            questions = [{"topic": f"Topic {i}", "question": f"{m} self-generated question {i}?"} for i in range(1, 11)]
            return _Resp(_wrap(url, {"challenge_question": f"{m} main challenge", "questions": questions, "reasoning": f"{m} asked 10 questions."}))
        if "Consensus Judge" in prompt_txt:
            return _Resp(_wrap(url, {"is_vulnerable": True, "findings": [f_idor], "reasoning": "Final conclusion after 10 Q & 10 A."}))
        return _Resp(_wrap(url, {"is_vulnerable": True, "findings": [f_idor], "reasoning": f"{m} Round 1 review."}))

    monkeypatch.setattr("httpx.post", fake_post)
    res = run_ai_review(target, [], Config(ai_enabled=True), parallel_all=True)
    assert res.status == "ok"
    assert "Final conclusion after 10 Q & 10 A." in res.reasoning_trace["refined_answer"]
    debates = json.loads(res.reasoning_trace["topic_debates_json"])
    assert len(debates) == 30  # 3 models x 10 answers each
    assert {d["responder"] for d in debates} == {"gemini", "groq", "openai"}


def test_stream_api_text_renders_full_conclusion():
    from io import StringIO
    from rich.console import Console
    from vibegate.ui import _stream_api_text

    buf = StringIO()
    con = Console(file=buf, force_terminal=False, width=120)
    _stream_api_text(con, "AI Conclusion", "Verified HTTP headers and missing CSP.", force_stream=True)
    out = buf.getvalue()
    assert "AI Conclusion:" in out
    assert "Verified HTTP headers and missing CSP." in out


def test_web_audit_discovers_all_linked_pages_and_sitemap_files(monkeypatch):
    class _FakeResp:
        def __init__(self, url, status_code=200, headers=None, text=""):
            self.url = url
            self.status_code = status_code
            self.headers = httpx.Headers(headers or [])
            self.text = text
            self.content = text.encode("utf-8")

    class _FakeClient:
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def get(self, url, **_kwargs):
            if url.endswith("/about.html"):
                return _FakeResp(url, 200, text="<html><body>About page</body></html>")
            if url.endswith("/sitemap.xml"):
                return _FakeResp(url, 200, text="<urlset><url><loc>https://app.example.com/hidden-report.txt</loc></url></urlset>")
            if url.endswith("/hidden-report.txt"):
                return _FakeResp(url, 200, text="DB_SECRET=sk_live_HIDDEN999999999999")
            if url.endswith("/robots.txt"):
                return _FakeResp(url, 200, text="Disallow: /internal-notes.html")
            if url.endswith("/internal-notes.html"):
                return _FakeResp(url, 200, text="<html>Internal notes</html>")
            if url.endswith(("/__vibegate_soft404_probe_9f3a2b1c__", "/.env", "/.git/HEAD", "/.git/config", "/.DS_Store", "/phpinfo.php", "/actuator/env", "/actuator/heapdump", "/metrics", "/openapi.json", "/swagger.json", "/v3/api-docs", "/backup.sql")):
                return _FakeResp(url, 404, text="Not Found")
            return _FakeResp("https://app.example.com/", 200, text='<html><a href="/about.html">About</a></html>')

    monkeypatch.setattr("vibegate.web_audit.httpx.Client", _FakeClient)
    report = audit_domain("https://app.example.com/", Config(ai_enabled=False))
    tested = set(report.scanner_results[0].metadata["tested_urls"])
    assert "https://app.example.com/about.html" in tested
    assert "https://app.example.com/hidden-report.txt" in tested
    assert "https://app.example.com/internal-notes.html" in tested
    assert any(f.rule_id == "web.body.exposed-secret" for f in report.findings)


def test_nat64_public_ipv4_allowed_and_private_nat64_blocked():
    from vibegate.web_audit import _is_public_ip

    assert _is_public_ip("64:ff9b::ac40:915d") is True   # 172.64.145.93 (public)
    assert _is_public_ip("64:ff9b::6812:2aa3") is True   # 104.18.42.163 (public)
    assert _is_public_ip("64:ff9b::a9fe:a9fe") is False  # 169.254.169.254 (IMDS)
    assert _is_public_ip("64:ff9b::7f00:0001") is False  # 127.0.0.1 (loopback)
    assert _is_public_ip("64:ff9b::0a00:0001") is False  # 10.0.0.1 (private)


def test_markdown_report_includes_attack_chains_and_ai_conclusion():
    from vibegate.ai import AIReviewResult
    from vibegate.ui import render_markdown_report

    f1 = Finding("web-audit", "web.bundle.source-map-exposure", "secret", "critical", "high", "app.js.map", 1, 1, "Source Map Exposure", "v3", "msg", "fix", artifacts={"tags": ["source_map_leak", "leaked_secret"]})
    f2 = Finding("web-audit", "web.exposure.graphql-introspection", "access_control", "medium", "high", "graphql", 1, 1, "GraphQL Introspection", "__schema", "msg", "fix", artifacts={"tags": ["unauth_admin_route"]})
    rep = ScanReport(
        target_root="https://app.example.com",
        scanned_version="web:https://app.example.com",
        files_scanned=["https://app.example.com"],
        partially_staged_files=[],
        findings=[f1, f2],
        scanner_results=[],
        ai_result=AIReviewResult("ok", [], "ok", reasoning_trace={"refined_answer": "Verified source map and GraphQL exposure."}),
        attack_chains=[c.to_dict() for c in correlate_attack_chains([f1, f2])],
    )
    md = render_markdown_report(rep)
    assert "## Critical Attack Chains" in md
    assert "## AI Consensus & Conclusion" in md
    assert "Verified source map and GraphQL exposure." in md


def test_web_audit_jwt_alg_none_db_uri_and_infra_exposures(monkeypatch):
    import base64

    hdr_b64 = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
    pay_b64 = base64.urlsafe_b64encode(b'{"sub":"admin"}').decode().rstrip("=")
    unsigned_jwt = f"{hdr_b64}.{pay_b64}."

    class _FakeResp:
        def __init__(self, url, status_code=200, headers=None, text=""):
            self.url = url
            self.status_code = status_code
            self.headers = httpx.Headers(headers or [])
            self.text = text
            self.content = text.encode("utf-8")

    class _FakeClient:
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def get(self, url, **_kwargs):
            if url.endswith("/docker-compose.yml"):
                return _FakeResp(url, 200, text="services:\n  db:\n    image: postgres:15\n")
            if url.endswith("/server-status"):
                return _FakeResp(url, 200, text="<html><title>Apache Server Status</title>Server Version: Apache/2.4</html>")
            if url.endswith(("/__vibegate_soft404_probe_9f3a2b1c__", "/.env", "/.git/HEAD", "/.git/config", "/.DS_Store", "/phpinfo.php", "/actuator/env", "/actuator/heapdump", "/metrics", "/openapi.json", "/swagger.json", "/v3/api-docs", "/backup.sql", "/debug/vars", "/.svn/wc.db", "/robots.txt", "/sitemap.xml")):
                return _FakeResp(url, 404, text="Not Found")
            return _FakeResp(
                "https://app.example.com/",
                200,
                headers=[("Set-Cookie", f"auth={unsigned_jwt}; Path=/")],
                text="<html><script>const db='postgres://admin:SuperSecret99@db.internal:5432/prod';</script></html>",
            )

    monkeypatch.setattr("vibegate.web_audit.httpx.Client", _FakeClient)
    report = audit_domain("https://app.example.com/", Config(ai_enabled=False))
    rules = {f.rule_id for f in report.findings}
    assert "web.auth.jwt-alg-none" in rules
    assert "web.body.exposed-secret" in rules
    assert "web.exposure.docker-compose" in rules
    assert "web.exposure.apache-server-status" in rules
    assert "SuperSecret99" not in json.dumps(report.to_dict())


def test_enterprise_jwt_and_tls_verify_false_rules(tmp_path):
    enterprise_cfg = os.path.join(os.path.dirname(os.path.dirname(__file__)), "vibegate", "rules", "enterprise.yml")
    (tmp_path / "auth_bad.py").write_text(
        "import jwt, requests\n"
        "def parse(tok):\n"
        "    return jwt.decode(tok, options={'verify_signature': False})\n"
        "def fetch():\n"
        "    return requests.get('https://api.internal/data', verify=False)\n"
    )
    target = ScanTarget(root=str(tmp_path), files=["auth_bad.py"], version="working")
    res = SemgrepScanner(configs=[enterprise_cfg]).run(target, timeout=30)
    assert res.status == "ok"
    found = {f.rule_id for f in res.findings}
    assert "python-jwt-verify-false" in found
    assert "python-requests-verify-false" in found


def test_shareable_html_team_report_and_cli_export(tmp_path):
    from vibegate.ai import AIReviewResult
    from vibegate.cli import main as cli_main
    from vibegate.ui import render_html_report

    (tmp_path / "app.py").write_text("import pickle\ndef load(b): return pickle.loads(b)\n")
    out_html = tmp_path / "team-report.html"
    rc = cli_main(["scan", str(tmp_path), "--all", "--no-ai", "--no-tui", "--report-html", str(out_html)])
    assert rc in (0, 1)
    assert out_html.is_file()
    html_txt = out_html.read_text(encoding="utf-8")
    assert "VibeGate Shareable Team Security Report" in html_txt
    assert "Unsafe pickle deserialization" in html_txt

    rep = ScanReport(
        target_root=".",
        scanned_version="working",
        files_scanned=["app.py"],
        partially_staged_files=[],
        findings=[],
        scanner_results=[],
        ai_result=AIReviewResult("ok", [], "ok", reasoning_trace={"refined_answer": "Clean scan."}),
    )
    assert "Clean scan." in render_html_report(rep)


def test_executive_posture_summary_in_md_html_and_pdf():
    from vibegate.ai import AIReviewResult
    from vibegate.ui import render_html_report, render_markdown_report, render_pdf_bytes

    f = Finding("semgrep", "python-unsafe-pickle", "injection", "critical", "high", "app.py", 2, 2, "Unsafe pickle", "pickle.loads(b)", "RCE risk", "Use json.loads")
    rep = ScanReport(
        target_root=".", scanned_version="working", files_scanned=["app.py"],
        partially_staged_files=[], findings=[f], scanner_results=[],
        ai_result=AIReviewResult("skipped", [], "skipped"), policy_blocked=True,
    )
    md = render_markdown_report(rep)
    html = render_html_report(rep)
    pdf = render_pdf_bytes(rep)
    assert "Overall Risk Rating:** **CRITICAL**" in md
    assert "Executive Summary:" in md
    assert "Overall Risk:" in html
    assert b"Overall Risk Rating: CRITICAL" in pdf
    assert b"Page 1 of" in pdf


def test_pdf_and_csv_report_export_and_cli_flags(tmp_path):
    import csv
    import io
    from vibegate.cli import main as cli_main

    (tmp_path / "app.py").write_text("import pickle\ndef load(b): return pickle.loads(b)\n")
    out_pdf = tmp_path / "report.pdf"
    out_csv = tmp_path / "report.csv"
    rc = cli_main([
        "scan", str(tmp_path), "--all", "--no-ai", "--no-tui",
        "--report-pdf", str(out_pdf), "--report-csv", str(out_csv),
    ])
    assert rc in (0, 1)
    pdf_bytes = out_pdf.read_bytes()
    assert pdf_bytes.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf_bytes
    assert b"Unsafe pickle deserialization" in pdf_bytes

    rows = list(csv.reader(io.StringIO(out_csv.read_text(encoding="utf-8"))))
    assert rows[0][0] == "Section"
    assert rows[0][1] == "#"
    assert rows[0][2] == "Severity"
    assert any("Unsafe pickle deserialization" in r for r in rows[1:])


def test_pdf_and_csv_include_full_ai_reasoning_debates_and_suggestions():
    from vibegate.ai import AIReviewResult
    from vibegate.ui import render_csv_report, render_pdf_bytes

    f1 = Finding(
        "ai-review", "ai-bola_idor", "access_control", "high", "high", "routes.py", 10, 14,
        "Cross-Tenant BOLA", "Order.get(oid)", "Missing tenant check", "Filter by tenant_id",
        extra={"cwe": "CWE-639", "execution_path": ["routes.py:10", "service.py:22"], "exact_fix": "Order.get(oid, tenant_id=user.tenant_id)"},
    )
    debates = [{"topic": "BOLA", "challenger": "gemini", "responder": "openai", "question_asked": "Is tenant checked?", "reasoning": "No tenant filter found."}]
    rep = ScanReport(
        target_root=".",
        scanned_version="working",
        files_scanned=["routes.py"],
        partially_staged_files=[],
        findings=[f1],
        scanner_results=[],
        ai_result=AIReviewResult(
            "ok", [f1], "Consensus reached",
            reasoning_trace={
                "consensus_q": "Review routes.py",
                "gemini": "Gemini found BOLA.",
                "openai": "OpenAI confirmed BOLA.",
                "topic_debates_json": json.dumps(debates),
                "refined_answer": "Final conclusion: BOLA confirmed.",
            },
        ),
    )
    csv_txt = render_csv_report(rep)
    assert "AI_REASONING" in csv_txt
    assert "AI_DEBATE_QA" in csv_txt
    assert "Gemini found BOLA." in csv_txt
    assert "Is tenant checked?" in csv_txt
    assert "Final conclusion: BOLA confirmed." in csv_txt
    assert "Filter by tenant_id" in csv_txt

    pdf_bytes = render_pdf_bytes(rep)
    assert b"Gemini found BOLA." in pdf_bytes
    assert b"Is tenant checked?" in pdf_bytes
    assert b"Final conclusion: BOLA confirmed." in pdf_bytes
    assert b"Filter by tenant_id" in pdf_bytes


def test_save_report_handles_directory_path_without_error(tmp_path):
    from vibegate.ai import AIReviewResult
    from vibegate.ui import write_csv_report, write_pdf_report

    rep = ScanReport(
        target_root=".",
        scanned_version="working",
        files_scanned=["app.py"],
        partially_staged_files=[],
        findings=[],
        scanner_results=[],
        ai_result=AIReviewResult("skipped", [], "skipped"),
    )
    save_dir = tmp_path / "save"
    save_dir.mkdir()
    pdf_out = write_pdf_report(rep, str(save_dir))
    csv_out = write_csv_report(rep, str(save_dir))
    assert pdf_out == str(save_dir / "vibegate-report.pdf")
    assert csv_out == str(save_dir / "vibegate-report.csv")
    assert (save_dir / "vibegate-report.pdf").read_bytes().startswith(b"%PDF-1.4")
    assert "Section" in (save_dir / "vibegate-report.csv").read_text(encoding="utf-8")


def test_prompt_save_report_auto_saves_to_downloads(tmp_path, monkeypatch):
    import io
    from rich.console import Console
    from vibegate.ai import AIReviewResult
    from vibegate.ui import prompt_save_report

    monkeypatch.setenv("HOME", str(tmp_path))
    rep = ScanReport(
        target_root=".",
        scanned_version="working",
        files_scanned=["app.py"],
        partially_staged_files=[],
        findings=[],
        scanner_results=[],
        ai_result=AIReviewResult("skipped", [], "skipped"),
    )
    fake_tty = io.StringIO("3\n")
    out_buf = io.StringIO()
    saved = prompt_save_report(rep, Console(file=out_buf, force_terminal=False), tty=fake_tty)
    assert len(saved) == 2
    assert all(str(tmp_path / "Downloads") in p for p in saved)
    assert any(p.endswith(".pdf") and os.path.isfile(p) for p in saved)
    assert any(p.endswith(".csv") and os.path.isfile(p) for p in saved)


def test_iac_rules_baseline_diff_and_authenticated_staging_audit(tmp_path, monkeypatch, capsys):
    from vibegate.cli import main as cli_main
    from vibegate.engine import apply_baseline_diff

    iac_cfg = os.path.join(os.path.dirname(os.path.dirname(__file__)), "vibegate", "rules", "iac.yml")
    assert iac_cfg in stack_rule_paths([])
    (tmp_path / "Dockerfile").write_text("FROM python:3.12\nUSER root\n")
    (tmp_path / "docker-compose.yml").write_text("services:\n  web:\n    image: app\n    privileged: true\n")
    (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n')
    res = SemgrepScanner(configs=[iac_cfg]).run(
        ScanTarget(root=str(tmp_path), files=["Dockerfile", "docker-compose.yml", "main.tf"], version="working"),
        timeout=30,
    )
    assert res.status == "ok", res.message
    rules = {f.rule_id for f in res.findings}
    assert "dockerfile-user-root" in rules
    assert "docker-compose-privileged" in rules
    assert "terraform-public-s3-acl" in rules

    # Baseline drift diffing
    baseline_file = tmp_path / "baseline.json"
    f_old = Finding("semgrep", "r-old", "bug", "medium", "high", "a.py", 1, 1, "Old Bug", "x", "m", "f")
    f_new = Finding("semgrep", "r-new", "injection", "high", "high", "b.py", 2, 2, "New Bug", "y", "m", "f")
    baseline_file.write_text(json.dumps({"findings": [f_old.to_dict()]}), encoding="utf-8")
    from vibegate.ai import AIReviewResult
    rep = ScanReport(
        target_root=".", scanned_version="working", files_scanned=["b.py"],
        partially_staged_files=[], findings=[f_new], scanner_results=[],
        ai_result=AIReviewResult("skipped", [], "skipped"),
    )
    diff = apply_baseline_diff(rep, str(baseline_file))
    assert diff["new_count"] == 1
    assert diff["fixed_count"] == 1

    # Authenticated staging audit with strict redaction
    seen_headers = []

    class _FakeResp:
        def __init__(self, url, status_code=200, headers=None, text=""):
            self.url = url
            self.status_code = status_code
            self.headers = httpx.Headers(headers or [])
            self.text = text
            self.content = text.encode("utf-8")

    class _FakeClient:
        def __init__(self, headers=None, **_kwargs):
            seen_headers.append(headers or {})

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def get(self, url, **_kwargs):
            if url.endswith(("/__vibegate_soft404_probe_9f3a2b1c__", "/.env", "/.git/HEAD", "/.git/config", "/.DS_Store", "/phpinfo.php", "/actuator/env", "/actuator/heapdump", "/metrics", "/openapi.json", "/swagger.json", "/v3/api-docs", "/backup.sql", "/server-status", "/debug/vars", "/docker-compose.yml", "/.svn/wc.db", "/robots.txt", "/sitemap.xml")):
                return _FakeResp(url, 404, text="Not Found")
            return _FakeResp("https://staging.example.com/", 200, text="<html>Staging OK</html>")

    monkeypatch.setattr("vibegate.web_audit.httpx.Client", _FakeClient)
    rc = cli_main([
        "audit", "https://staging.example.com", "--json",
        "--header", "Authorization: Bearer SECRET_STAGING_TOKEN_XYZ",
        "--cookie", "sid=SECRET_SESSION_COOKIE_ABC",
    ])
    assert rc in (0, 1)
    assert any(h.get("Authorization") == "Bearer SECRET_STAGING_TOKEN_XYZ" for h in seen_headers)
    out_json = capsys.readouterr().out
    assert "SECRET_STAGING_TOKEN_XYZ" not in out_json
    assert "SECRET_SESSION_COOKIE_ABC" not in out_json


def test_scan_target_read_cache_and_js_bundle_dedup(tmp_path):
    from vibegate.web_audit import _check_js_bundles

    p = tmp_path / "app.py"
    p.write_text("x = 1\n")
    t = ScanTarget(root=str(tmp_path), files=["app.py"], version="working")
    assert t.read("app.py") == "x = 1\n"
    p.unlink()
    assert t.read("app.py") == "x = 1\n"  # Served from O(1) cache without re-reading disk

    calls = {"n": 0}

    class _FakeResp:
        status_code = 200
        text = "console.log('ok');"
        content = b"console.log('ok');"

    class _FakeClient:
        def get(self, url, **_kwargs):
            calls["n"] += 1
            return _FakeResp()

    seen: set[str] = set()
    _check_js_bundles(_FakeClient(), '<script src="/app.js"></script>', "https://ex.com", "https://ex.com/", "ex.com", "web:https://ex.com", seen_urls=seen)
    _check_js_bundles(_FakeClient(), '<script src="/app.js"></script>', "https://ex.com", "https://ex.com/about", "ex.com", "web:https://ex.com", seen_urls=seen)
    assert calls["n"] == 2  # Once for /app.js, once for /app.js.map; second page skips both!


def test_attacker_scenario_sri_internal_ip_and_trace_method(monkeypatch):
    from vibegate.ui import attacker_scenario, render_markdown_report
    from vibegate.ai import AIReviewResult

    class _FakeResp:
        def __init__(self, url, status_code=200, headers=None, text=""):
            self.url = url
            self.status_code = status_code
            self.headers = httpx.Headers(headers or [])
            self.text = text
            self.content = text.encode("utf-8")

    class _FakeClient:
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def get(self, url, **_kwargs):
            if url.endswith(("/__vibegate_soft404_probe_9f3a2b1c__", "/.env", "/.git/HEAD", "/.git/config", "/.DS_Store", "/phpinfo.php", "/actuator/env", "/actuator/heapdump", "/metrics", "/openapi.json", "/swagger.json", "/v3/api-docs", "/backup.sql", "/server-status", "/debug/vars", "/docker-compose.yml", "/.svn/wc.db", "/robots.txt", "/sitemap.xml")):
                return _FakeResp(url, 404, text="Not Found")
            return _FakeResp(
                "https://app.example.com/",
                200,
                text='<html><script src="https://cdn.example.net/lib.js"></script><!-- backend 10.24.1.9 --></html>',
            )

        def options(self, url, **_kwargs):
            return _FakeResp(url, 200, headers=[("Allow", "GET, HEAD, OPTIONS, TRACE")])

    monkeypatch.setattr("vibegate.web_audit.httpx.Client", _FakeClient)
    report = audit_domain("https://app.example.com/", Config(ai_enabled=False))
    rules = {f.rule_id for f in report.findings}
    assert "web.body.missing-sri" in rules
    assert "web.exposure.internal-ip-leak" in rules
    assert "web.http.unsafe-methods" in rules

    sri_f = next(f for f in report.findings if f.rule_id == "web.body.missing-sri")
    assert "Magecart" in attacker_scenario(sri_f)
    md = render_markdown_report(report)
    assert "Hacker Attack Scenario:" in md


def test_openapi_unauth_endpoint_audit_and_security_txt(monkeypatch):
    class _FakeResp:
        def __init__(self, url, status_code=200, headers=None, text=""):
            self.url = url
            self.status_code = status_code
            self.headers = httpx.Headers(headers or [])
            self.text = text
            self.content = text.encode("utf-8")

    class _FakeClient:
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def get(self, url, **_kwargs):
            if url.endswith("/openapi.json"):
                spec = {"openapi": "3.0.0", "paths": {"/api/admin/users": {"get": {"summary": "List users"}}}}
                return _FakeResp(url, 200, headers=[("Content-Type", "application/json")], text=json.dumps(spec))
            if url.endswith("/api/admin/users"):
                return _FakeResp(url, 200, headers=[("Content-Type", "application/json")], text='[{"id":1,"email":"a@b.com"}]')
            if url.endswith(("/__vibegate_soft404_probe_9f3a2b1c__", "/.well-known/security.txt", "/.env", "/.git/HEAD", "/.git/config", "/.DS_Store", "/phpinfo.php", "/actuator/env", "/actuator/heapdump", "/metrics", "/swagger.json", "/v3/api-docs", "/backup.sql", "/server-status", "/debug/vars", "/docker-compose.yml", "/.svn/wc.db", "/robots.txt", "/sitemap.xml")):
                return _FakeResp(url, 404, text="Not Found")
            return _FakeResp("https://app.example.com/", 200, text="<html>ok</html>")

    monkeypatch.setattr("vibegate.web_audit.httpx.Client", _FakeClient)
    report = audit_domain("https://app.example.com/", Config(ai_enabled=False))
    rules = {f.rule_id for f in report.findings}
    assert "web.api.unauth-openapi-endpoint" in rules
    assert "web.compliance.missing-security-txt" in rules


def test_zero_day_sink_path_traversal_xxe_and_predictable_otp_rules(tmp_path):
    enterprise_cfg = os.path.join(os.path.dirname(os.path.dirname(__file__)), "vibegate", "rules", "enterprise.yml")
    (tmp_path / "zday.py").write_text(
        "import random, lxml.etree\n"
        "from flask import request\n\n"
        "def download():\n"
        "    p = request.args.get('file')\n"
        "    return open(p).read()\n\n"
        "def parse_xml():\n"
        "    return lxml.etree.XMLParser(resolve_entities=True)\n\n"
        "def make_otp():\n"
        "    otp_code = random.randint(100000, 999999)\n"
        "    return otp_code\n"
    )
    res = SemgrepScanner(configs=[enterprise_cfg]).run(
        ScanTarget(root=str(tmp_path), files=["zday.py"], version="working"),
        timeout=30,
    )
    assert res.status == "ok", res.message
    rules = {f.rule_id for f in res.findings}
    assert "python-path-traversal-taint" in rules
    assert "python-xxe-lxml-resolve-entities" in rules
    assert "python-insecure-random-security-token" in rules


def test_privacy_mode_minimal_headers_and_pii_scrubbing(monkeypatch, capsys):
    from vibegate.cli import main as cli_main

    seen_hdrs = []

    class _FakeResp:
        def __init__(self, url, status_code=200, headers=None, text=""):
            self.url = url
            self.status_code = status_code
            self.headers = httpx.Headers(headers or [])
            self.text = text
            self.content = text.encode("utf-8")

    class _FakeClient:
        def __init__(self, headers=None, **_kwargs):
            seen_hdrs.append(headers or {})

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def get(self, url, **_kwargs):
            if url.endswith(("/__vibegate_soft404_probe_9f3a2b1c__", "/.well-known/security.txt", "/.env", "/.git/HEAD", "/.git/config", "/.DS_Store", "/phpinfo.php", "/actuator/env", "/actuator/heapdump", "/metrics", "/openapi.json", "/swagger.json", "/v3/api-docs", "/backup.sql", "/server-status", "/debug/vars", "/docker-compose.yml", "/.svn/wc.db", "/robots.txt", "/sitemap.xml")):
                return _FakeResp(url, 404, text="Not Found")
            return _FakeResp("https://app.example.com/", 200, text="<html>Contact alice@example.com from /Users/abhi/secret</html>")

    monkeypatch.setattr("vibegate.web_audit.httpx.Client", _FakeClient)
    rc = cli_main(["audit", "https://app.example.com", "--private", "--json"])
    assert rc in (0, 1)
    assert any(h.get("DNT") == "1" and h.get("Sec-GPC") == "1" for h in seen_hdrs)
    out = capsys.readouterr().out
    assert "alice@example.com" not in out
    assert "/Users/abhi/" not in out


def test_combined_web_and_code_audit_and_compromise_playbook(tmp_path, monkeypatch, capsys):
    from vibegate.cli import main as cli_main
    from vibegate.ui import render_markdown_report, render_pdf_bytes

    (tmp_path / "db.py").write_text(
        "import sqlite3\n"
        "def get_user(uid):\n"
        "    return sqlite3.connect('x.db').execute(f'SELECT * FROM users WHERE id={uid}')\n"
    )

    class _FakeResp:
        def __init__(self, url, status_code=200, headers=None, text=""):
            self.url = url
            self.status_code = status_code
            self.headers = httpx.Headers(headers or [])
            self.text = text
            self.content = text.encode("utf-8")

    class _FakeClient:
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def get(self, url, **_kwargs):
            if url.endswith(("/__vibegate_soft404_probe_9f3a2b1c__", "/.well-known/security.txt", "/.env", "/.git/HEAD", "/.git/config", "/.DS_Store", "/phpinfo.php", "/actuator/env", "/actuator/heapdump", "/metrics", "/openapi.json", "/swagger.json", "/v3/api-docs", "/backup.sql", "/server-status", "/debug/vars", "/docker-compose.yml", "/.svn/wc.db", "/robots.txt", "/sitemap.xml")):
                return _FakeResp(url, 404, text="Not Found")
            return _FakeResp("https://app.example.com/", 200, text="<html>ok</html>")

    monkeypatch.setattr("vibegate.web_audit.httpx.Client", _FakeClient)
    out_md = tmp_path / "full-report.md"
    rc = cli_main(["audit", "https://app.example.com", "--code", str(tmp_path), "--json", "--report-md", str(out_md)])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    files = {f["file"] for f in payload["findings"]}
    assert "db.py" in files
    assert any(f["source"] == "web-audit" for f in payload["findings"])

    md = render_markdown_report(
        ScanReport(
            target_root="https://app.example.com",
            scanned_version="web:https://app.example.com",
            files_scanned=["https://app.example.com", "db.py"],
            partially_staged_files=[],
            findings=[Finding(**{k: v for k, v in item.items() if k != "id"}) for item in payload["findings"]],
            scanner_results=[],
            ai_result=payload and __import__("vibegate.ai", fromlist=["AIReviewResult"]).AIReviewResult("skipped", [], "skipped"),
        )
    )
    assert "## System Compromise & Attack-Vector Analysis" in md
    assert "SQL Injection (SQLi)" in md
    assert "CONFIRMED RISK" in md


def test_triage_report_format_and_header_rejection_warning(tmp_path):
    from vibegate.ai import AIReviewResult
    from vibegate.cli import main as cli_main
    from vibegate.ui import render_triage_report

    # 1. Header-only web finding -> must warn about HIGH REJECTION RISK
    f_hdr = Finding("web-audit", "web.header.missing-csp", "access_control", "medium", "medium", "app.example.com:1", 1, 1, "Missing CSP", "no CSP", "Missing CSP header", "Add CSP")
    rep_hdr = ScanReport(
        target_root="https://app.example.com", scanned_version="web:https://app.example.com",
        files_scanned=["https://app.example.com"], partially_staged_files=[],
        findings=[f_hdr], scanner_results=[], ai_result=AIReviewResult("skipped", [], "skipped"),
    )
    tr_hdr = render_triage_report(rep_hdr)
    assert "### Title" in tr_hdr
    assert "### Steps to Reproduce" in tr_hdr
    assert "### Expected vs. Actual Result" in tr_hdr
    assert "### Security Impact" in tr_hdr
    assert "**Demonstrated Impact:**" in tr_hdr
    assert "**Potential Impact:**" in tr_hdr
    assert "## Pre-Submission Review (Private — Do Not Copy Into Report)" in tr_hdr
    assert "HIGH REJECTION RISK" in tr_hdr

    # 2. CLI --report-triage flag
    (tmp_path / "app.py").write_text("import pickle\ndef load(b): return pickle.loads(b)\n")
    out_tr = tmp_path / "triage.md"
    rc = cli_main(["scan", str(tmp_path), "--all", "--no-ai", "--no-tui", "--report-triage", str(out_tr)])
    assert rc in (0, 1)
    assert out_tr.is_file()
    txt = out_tr.read_text(encoding="utf-8")
    assert "### Suggested Remediation" in txt
    assert "**Sanitization Check:**" in txt


def test_cyclonedx_sbom_export_and_suppressed_risks_audit_trail(tmp_path):
    from vibegate.ai import AIReviewResult
    from vibegate.cli import main as cli_main
    from vibegate.suppress import Suppression
    from vibegate.ui import render_html_report, render_markdown_report, render_pdf_bytes

    (tmp_path / "requirements.txt").write_text("flask==2.3.2\nrequests>=2.31.0\n")
    (tmp_path / "package.json").write_text('{"dependencies": {"express": "^4.18.2"}}')
    (tmp_path / "app.py").write_text("x = 1\n")

    out_sbom = tmp_path / "sbom.json"
    rc = cli_main(["scan", str(tmp_path), "--all", "--no-ai", "--no-tui", "--sbom", str(out_sbom)])
    assert rc in (0, 1)
    sbom = json.loads(out_sbom.read_text(encoding="utf-8"))
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    comp_names = {c["name"] for c in sbom["components"]}
    assert {"flask", "requests", "express"} <= comp_names

    # Suppressed / Intentional risk audit trail
    f_sup = Finding(
        "semgrep", "flask-debug", "other", "high", "high", "app.py", 1, 1,
        "Flask debug=True", "app.run(debug=True)", "Debug mode enabled", "Set debug=False",
        suppressed=True, suppression_reason="Staging only",
    )
    rep = ScanReport(
        target_root=str(tmp_path),
        scanned_version="working",
        files_scanned=["app.py"],
        partially_staged_files=[],
        findings=[f_sup],
        scanner_results=[],
        ai_result=AIReviewResult("skipped", [], "skipped"),
        suppressions_loaded=[Suppression("flask-debug", "app.py", 1, "Staging only", "alice@corp.dev", "2026-11-24")],
    )
    md = render_markdown_report(rep)
    html = render_html_report(rep)
    pdf = render_pdf_bytes(rep)
    assert "Acknowledged / Suppressed Risks Audit Trail" in md
    assert "alice@corp.dev" in md
    assert "Staging only" in md
    assert "Acknowledged / Suppressed Risks Audit Trail" in html
    assert b"ACKNOWLEDGED / SUPPRESSED RISKS AUDIT TRAIL" in pdf


def test_full_site_data_map_and_developer_superpower_report(monkeypatch, tmp_path):
    """Verify hydration/DOM sink detection, site data flow map, stack-aware roadmap, and user safety card."""
    import httpx
    from vibegate.config import Config
    from vibegate.ui import render_html_report, render_markdown_report, render_pdf_bytes
    from vibegate.web_audit import audit_domain

    html_body = (
        "<html><head><script src='https://cdn.evil.test/tracker.js'></script></head><body>"
        "<form method='POST' action='/login'><input type='email' name='email'><input type='password' name='pw'></form>"
        "<script id='__NEXT_DATA__' type='application/json'>"
        '{"props":{"pageProps":{"email":"user@example.com","isAdmin":true,"apiKey":"sk_live_secret123456"}}}</script>'
        "<script>fetch('/api/orders'); el.innerHTML = location.hash; window.addEventListener('message', (e) => {});</script>"
        "</body></html>"
    )

    class _MockClient:
        def __init__(self, *a, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url, **kw):
            req = httpx.Request("GET", str(url))
            if str(url).rstrip("/") == "https://app.example.com":
                return httpx.Response(
                    200,
                    text=html_body,
                    headers={"server": "nginx", "content-type": "text/html"},
                    request=req,
                )
            return httpx.Response(404, text="not found", request=req)

    monkeypatch.setattr("vibegate.web_audit.validate_public_target", lambda url, allowed_host="": ["93.184.216.34"])
    monkeypatch.setattr("vibegate.web_audit.httpx.Client", _MockClient)

    cfg = Config(ai_enabled=False)
    report = audit_domain("https://app.example.com", cfg, deep_browser=True)
    rule_ids = {f.rule_id for f in report.findings}
    assert "web.data.hydration-secret-leak" in rule_ids
    assert "web.data.hydration-pii-leak" in rule_ids
    assert "web.data.hydration-internal-state" in rule_ids
    assert "web.dom.unsafe-sink" in rule_ids
    assert "web.dom.postmessage-no-origin" in rule_ids

    meta = report.scanner_results[0].metadata
    smap = meta["site_data_map"]
    assert "Next.js" in smap["detected_stack"]
    assert "Nginx" in smap["detected_stack"]
    assert len(smap["data_collection_points"]) == 1
    assert "password" in smap["data_collection_points"][0]["sensitive_fields"]
    assert smap["third_party_domains"][0]["domain"] == "cdn.evil.test"
    assert "/api/orders" in smap["api_endpoints_discovered"]

    md = render_markdown_report(report)
    html = render_html_report(report)
    pdf = render_pdf_bytes(report)
    assert "User Safety & Site Data Map" in md
    assert "Developer Superpower: Priority Fix Roadmap" in md
    assert "cdn.evil.test" in md
    assert "User Safety &amp; Site Data Map" in html
    assert "Developer Superpower: Priority Fix Roadmap" in html
    assert "filterSev(" in html
    assert "copyFix(" in html
    assert b"USER SAFETY & SITE DATA MAP" in pdf
    assert b"DEVELOPER SUPERPOWER: PRIORITY FIX ROADMAP" in pdf


def test_purple_team_probes_and_tui_rendering(monkeypatch):
    """Verify --purple-team safe offensive probes and accurate TUI summary rendering."""
    import io
    import httpx
    from rich.console import Console
    from vibegate.config import Config
    from vibegate.ui import render_summary
    from vibegate.web_audit import audit_domain

    html_body = "<html><body><script>fetch('/api/users');</script></body></html>"

    class _MockClient:
        def __init__(self, *a, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url, headers=None, **kw):
            u = str(url)
            req = httpx.Request("GET", u)
            hdrs = headers or {}
            if "vg7x9k" in u:
                return httpx.Response(200, text="<div>Hello vg7x9k\"'></div>", headers={"content-type": "text/html"}, request=req)
            if "next=https://example.invalid/vg" in u:
                return httpx.Response(302, headers={"location": "https://example.invalid/vg"}, request=req)
            if hdrs.get("X-Forwarded-Host") == "evil-vg-check.invalid":
                return httpx.Response(200, text="<a href='https://evil-vg-check.invalid/reset'>reset</a>", headers={"content-type": "text/html"}, request=req)
            if u.endswith("/admin"):
                return httpx.Response(403, text="Forbidden", request=req)
            if hdrs.get("X-Original-URL") == "/admin":
                return httpx.Response(200, text="Admin Dashboard", headers={"content-type": "text/html"}, request=req)
            if u.endswith("/api/users"):
                return httpx.Response(200, text='{"users": [{"email": "a@b.com"}]}', headers={"content-type": "application/json"}, request=req)
            if u.rstrip("/") == "https://purple.example.com":
                return httpx.Response(200, text=html_body, headers={"content-type": "text/html"}, request=req)
            return httpx.Response(404, text="not found", request=req)

    monkeypatch.setattr("vibegate.web_audit.validate_public_target", lambda url, allowed_host="": ["93.184.216.34"])
    monkeypatch.setattr("vibegate.web_audit.httpx.Client", _MockClient)

    cfg = Config(ai_enabled=False)
    report = audit_domain("https://purple.example.com", cfg, purple_team=True)
    rids = {f.rule_id for f in report.findings}
    assert "web.purple.reflected-xss-canary" in rids
    assert "web.purple.open-redirect" in rids
    assert "web.purple.host-header-injection" in rids
    assert "web.purple.proxy-acl-bypass" in rids
    assert "web.purple.unauth-api-data" in rids

    buf = io.StringIO()
    con = Console(file=buf, force_terminal=False, width=120)
    render_summary(report, con)
    tui_out = buf.getvalue()
    assert "Purple-Team Offensive Probes: Confirmed finding(s)" in tui_out
    assert "User Safety & Site Data Map" in tui_out
    assert "Developer Superpower: Priority Fix Roadmap" in tui_out
