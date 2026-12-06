"""AST & static import-graph program slicer for Connected Execution Slices."""

from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass, field

from vibegate.scanners.base import ScanTarget

_PY_EXTS = {".py"}
_JS_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}

_ENTRY_POINT_RE = re.compile(
    r"(@(?:app|router|bp|blueprint|api)\.(?:route|get|post|put|patch|delete)|"
    r"\bAPIRouter\s*\(|\burlpatterns\s*=|"
    r"(?:app|router)\.(?:get|post|put|patch|delete|use)\s*\(|"
    r"express\.Router\s*\(|def\s+\w*webhook\w*\s*\(|async\s+def\s+\w*webhook\w*\s*\()",
    re.IGNORECASE,
)

_AUTH_DEP_RE = re.compile(
    r"(Depends\s*\(\s*([A-Za-z_]\w*)|permission_classes\s*=|"
    r"@(?:login_required|requires_auth|auth_required|jwt_required))",
    re.IGNORECASE,
)

_JS_IMPORT_RE = re.compile(
    r"""(?:import\s+.*?\s+from\s+['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\))"""
)


@dataclass
class ConnectedSlice:
    entry_file: str
    files: list[str]
    roles: dict[str, str] = field(default_factory=dict)
    snippets: list[tuple[str, str]] = field(default_factory=list)


def classify_file_role(rel_path: str, content: str = "") -> str:
    """Classify a file into ROUTE, AUTH, SERVICE, MODEL, CONFIG, or OTHER."""
    low = rel_path.lower().replace("\\", "/")
    base = os.path.basename(low)
    if any(k in low for k in ("/auth", "auth.", "middleware", "permission", "jwt", "session", "oauth")):
        return "AUTH"
    if any(k in low for k in ("/route", "routes.", "/controller", "views.", "endpoints", "webhook", "api/")):
        return "ROUTE"
    if any(k in low for k in ("/model", "models.", "schema", "orm", "repository", "/db")):
        return "MODEL"
    if any(k in low for k in ("/service", "service.", "services.", "billing", "payment", "checkout", "logic", "handler")):
        return "SERVICE"
    if base in ("settings.py", "config.py", "config.ts", "config.js"):
        return "CONFIG"
    if content and _ENTRY_POINT_RE.search(content):
        return "ROUTE"
    return "OTHER"


def _resolve_py_module(importer: str, mod_name: str, level: int, file_set: set[str]) -> str | None:
    """Resolve a Python module import to a repo-relative file path if present in file_set."""
    if level > 0:
        parts = importer.replace("\\", "/").split("/")[:-1]
        up = level - 1
        if up > len(parts):
            return None
        base_parts = parts[: len(parts) - up] if up else parts
        rel_mod = "/".join(base_parts + (mod_name.split(".") if mod_name else []))
    else:
        rel_mod = mod_name.replace(".", "/")

    if not rel_mod:
        return None
    candidates = [f"{rel_mod}.py", f"{rel_mod}/__init__.py"]
    for cand in candidates:
        if cand in file_set:
            return cand
    return None


def _python_imports(rel_path: str, content: str, file_set: set[str]) -> list[str]:
    """Parse Python AST imports and return matching local project file paths."""
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []
    deps: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                resolved = _resolve_py_module(rel_path, alias.name, 0, file_set)
                if resolved and resolved != rel_path and resolved not in deps:
                    deps.append(resolved)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            resolved = _resolve_py_module(rel_path, mod, node.level, file_set)
            if resolved and resolved != rel_path and resolved not in deps:
                deps.append(resolved)
            for alias in node.names:
                sub = f"{mod}.{alias.name}" if mod else alias.name
                sub_res = _resolve_py_module(rel_path, sub, node.level, file_set)
                if sub_res and sub_res != rel_path and sub_res not in deps:
                    deps.append(sub_res)
    return deps


def _js_imports(rel_path: str, content: str, file_set: set[str]) -> list[str]:
    """Extract local JS/TS relative imports and resolve against file_set."""
    base_dir = os.path.dirname(rel_path).replace("\\", "/")
    deps: list[str] = []
    for m in _JS_IMPORT_RE.finditer(content):
        spec = (m.group(1) or m.group(2) or "").strip()
        if not spec.startswith("."):
            continue
        joined = os.path.normpath(os.path.join(base_dir, spec)).replace("\\", "/")
        if joined.startswith("./"):
            joined = joined[2:]
        candidates = [joined] + [f"{joined}{ext}" for ext in _JS_EXTS] + [f"{joined}/index{ext}" for ext in _JS_EXTS]
        for cand in candidates:
            if cand in file_set and cand != rel_path and cand not in deps:
                deps.append(cand)
                break
    return deps


def build_import_graph(file_contents: dict[str, str]) -> dict[str, list[str]]:
    """Build an adjacency list mapping each file to its local project dependencies."""
    file_set = set(file_contents.keys())
    graph: dict[str, list[str]] = {}
    for rel, content in file_contents.items():
        ext = os.path.splitext(rel)[1].lower()
        if ext in _PY_EXTS:
            graph[rel] = _python_imports(rel, content, file_set)
        elif ext in _JS_EXTS:
            graph[rel] = _js_imports(rel, content, file_set)
        else:
            graph[rel] = []
    return graph


def _number_lines(content: str, max_lines: int | None = None) -> str:
    lines = content.splitlines()
    if max_lines is not None:
        lines = lines[:max_lines]
    return "\n".join(f"{idx}: {line}" for idx, line in enumerate(lines, 1))


def _compact_python_definitions(content: str, max_chars: int) -> str:
    """Extract top-level function/class signatures and bodies up to max_chars."""
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return _number_lines(content)[:max_chars]
    lines = content.splitlines()
    chunks: list[str] = []
    used = 0
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            start = max(1, node.lineno)
            end = min(len(lines), getattr(node, "end_lineno", start) or start)
            block = "\n".join(f"{ln}: {lines[ln - 1]}" for ln in range(start, end + 1))
            if used + len(block) > max_chars and chunks:
                break
            chunks.append(block[: max(200, max_chars - used)])
            used += len(chunks[-1])
    if not chunks:
        return _number_lines(content)[:max_chars]
    return "\n...\n".join(chunks)


def _format_slice_snippets(
    slice_files: list[str],
    file_contents: dict[str, str],
    roles: dict[str, str],
    max_chars: int,
) -> list[tuple[str, str]]:
    """Format slice files with role tags while staying within the character/token budget."""
    snippets: list[tuple[str, str]] = []
    remaining = max_chars
    priority_order = {"ROUTE": 0, "AUTH": 1, "SERVICE": 2, "MODEL": 3, "CONFIG": 4, "OTHER": 5}
    ordered = sorted(slice_files, key=lambda f: (priority_order.get(roles.get(f, "OTHER"), 5), f))
    for rel in ordered:
        if remaining <= 200:
            break
        raw = file_contents.get(rel, "")
        numbered = _number_lines(raw)
        if len(numbered) <= remaining:
            snippets.append((f"{rel} (ROLE: {roles.get(rel, 'OTHER')})", numbered))
            remaining -= len(numbered)
        else:
            ext = os.path.splitext(rel)[1].lower()
            compacted = _compact_python_definitions(raw, remaining) if ext in _PY_EXTS else numbered[:remaining]
            snippets.append((f"{rel} (ROLE: {roles.get(rel, 'OTHER')})", compacted))
            remaining -= len(compacted)
    return snippets


def build_connected_slices(
    target: ScanTarget,
    candidate_files: list[str],
    max_chars_per_slice: int = 24000,
) -> tuple[list[ConnectedSlice], list[str]]:
    """Group entry-point files with 1-2 hop local dependencies into Connected Execution Slices.

    Returns `(slices, standalone_files)` where `standalone_files` are files not included in any slice.
    """
    file_contents: dict[str, str] = {}
    for rel in candidate_files:
        content = target.read(rel)
        if content:
            file_contents[rel] = content

    if not file_contents:
        return [], []

    graph = build_import_graph(file_contents)
    roles = {rel: classify_file_role(rel, body) for rel, body in file_contents.items()}
    auth_files = [rel for rel, role in roles.items() if role == "AUTH"]

    entry_points = [
        rel
        for rel, body in file_contents.items()
        if roles.get(rel) == "ROUTE" or _ENTRY_POINT_RE.search(body)
    ]

    role_priority = {"AUTH": 0, "SERVICE": 1, "MODEL": 2, "ROUTE": 3, "CONFIG": 4, "OTHER": 5}
    slices: list[ConnectedSlice] = []
    covered: set[str] = set()

    for entry in sorted(entry_points):
        hop1 = list(graph.get(entry, []))
        hop2: list[str] = []
        for dep in hop1:
            for sub in graph.get(dep, []):
                if sub != entry and sub not in hop1 and sub not in hop2:
                    hop2.append(sub)

        deps_ordered = sorted(
            hop1 + hop2,
            key=lambda f: (role_priority.get(roles.get(f, "OTHER"), 5), f),
        )
        slice_files = [entry] + [d for d in deps_ordered if d != entry]

        # Pull in global auth middleware if route references auth dependencies
        entry_body = file_contents[entry]
        if _AUTH_DEP_RE.search(entry_body):
            for af in auth_files:
                if af not in slice_files:
                    slice_files.append(af)

        if len(slice_files) <= 1 and not auth_files:
            continue

        covered.update(slice_files)
        slice_roles = {f: roles.get(f, "OTHER") for f in slice_files}
        snippets = _format_slice_snippets(slice_files, file_contents, slice_roles, max_chars_per_slice)
        slices.append(ConnectedSlice(entry_file=entry, files=slice_files, roles=slice_roles, snippets=snippets))

    standalone = [rel for rel in candidate_files if rel in file_contents and rel not in covered]
    return slices, standalone

