"""Intra-Procedural Taint-Tracking SAST Engine for Python AST and Tree-Sitter JS/TS."""

from __future__ import annotations

import ast
import re
from typing import Any

SECRET_VAR_RE = re.compile(
    r"(?:^|_)(?:secret|api_?key|password|passwd|token|jwt_?key|jwt_?secret|private_?key|auth_?key)(?:$|_)",
    re.IGNORECASE,
)

_PY_NON_TAINT_PARAMS = frozenset({"self", "cls", "cur", "cursor", "conn", "connection", "db", "session", "base_dir", "root_dir"})
_PY_SANITIZERS = frozenset({"int", "float", "bool", "shlex.quote", "html.escape", "re.escape", "quote"})
_SQL_KEYWORDS = ("select ", "insert ", "update ", "delete ", "drop ", "alter ")


def _py_call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        if isinstance(node.func.value, ast.Name):
            return f"{node.func.value.id}.{node.func.attr}"
        return node.func.attr
    return ""


def _py_is_dynamic_expr(expr: ast.AST) -> bool:
    if isinstance(expr, ast.JoinedStr):
        return True
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
        return True
    return False


def _py_expr_contains_sql(expr: ast.AST) -> bool:
    try:
        src = ast.unparse(expr).lower()
    except Exception:
        return False
    return any(kw in src for kw in _SQL_KEYWORDS)


def _py_is_taint_source(expr: ast.AST) -> str | None:
    if isinstance(expr, ast.Call):
        name = _py_call_name(expr)
        if name in ("input", "os.getenv", "os.environ.get", "request.args.get", "request.form.get", "request.json.get"):
            return name
    try:
        src = ast.unparse(expr)
    except Exception:
        return None
    for prefix in ("request.args", "request.form", "request.json", "request.GET", "request.POST", "request.query_params", "os.environ", "sys.argv"):
        if prefix in src:
            return prefix
    return None


def _py_is_sanitized_call(expr: ast.AST) -> bool:
    if not isinstance(expr, ast.Call):
        return False
    name = _py_call_name(expr)
    return name in _PY_SANITIZERS or name.endswith(".quote") or name.endswith(".escape")


def _py_expr_taint(expr: ast.AST, tainted: dict[str, tuple[str, int]]) -> tuple[str, int] | None:
    """Return (var_or_source, origin_line) if expr depends on any tainted variable or source."""
    if _py_is_sanitized_call(expr):
        return None
    direct_src = _py_is_taint_source(expr)
    if direct_src:
        return (direct_src, getattr(expr, "lineno", 0))
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Call) and _py_is_sanitized_call(sub):
            continue
        if isinstance(sub, ast.Name) and sub.id in tainted:
            return tainted[sub.id]
    return None


def _has_path_boundary_guard(code_lower: str) -> bool:
    return any(
        guard in code_lower
        for guard in ("is_relative_to(", "commonpath(", "resolve(", "abspath(")
    )


def _analyze_py_statements(
    stmts: list[ast.stmt],
    initial_taint: dict[str, tuple[str, int]],
    scope_code_lower: str,
    findings: list[dict[str, Any]],
) -> None:
    tainted = dict(initial_taint)
    sql_tainted: dict[str, tuple[str, int]] = {}
    sql_vars: set[str] = set()
    path_guarded = _has_path_boundary_guard(scope_code_lower)

    def _visit_stmt(stmt: ast.stmt) -> None:
        # Handle assignments in execution order for intra-procedural propagation
        if isinstance(stmt, ast.Assign):
            rhs_taint = _py_expr_taint(stmt.value, tainted)
            is_dyn_sql = _py_is_dynamic_expr(stmt.value) and _py_expr_contains_sql(stmt.value)
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    # Hardcoded secret check
                    if (
                        SECRET_VAR_RE.search(target.id)
                        and isinstance(stmt.value, ast.Constant)
                        and isinstance(stmt.value.value, str)
                        and len(stmt.value.value) >= 6
                        and not stmt.value.value.startswith(("os.", "env", "<", "YOUR_"))
                    ):
                        findings.append(
                            {
                                "rule": "hardcoded_secret",
                                "cwe": "CWE-798",
                                "line": stmt.lineno,
                                "engine": "python-taint-ast",
                                "detail": f"Hardcoded credential/secret literal assigned to '{target.id}' at line {stmt.lineno}.",
                            }
                        )
                    # Propagate or clear taint
                    if _py_is_sanitized_call(stmt.value):
                        tainted.pop(target.id, None)
                        sql_tainted.pop(target.id, None)
                    elif is_dyn_sql:
                        origin = rhs_taint or (target.id, stmt.lineno)
                        tainted[target.id] = origin
                        sql_tainted[target.id] = origin
                    elif rhs_taint is not None:
                        tainted[target.id] = rhs_taint
                        if _py_expr_contains_sql(stmt.value):
                            sql_tainted[target.id] = rhs_taint
                    elif isinstance(stmt.value, ast.Constant):
                        tainted.pop(target.id, None)
                        sql_tainted.pop(target.id, None)
                        if _py_expr_contains_sql(stmt.value):
                            sql_vars.add(target.id)
                        else:
                            sql_vars.discard(target.id)

        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            rhs_taint = _py_expr_taint(stmt.value, tainted)
            if _py_is_sanitized_call(stmt.value):
                tainted.pop(stmt.target.id, None)
                sql_tainted.pop(stmt.target.id, None)
            elif rhs_taint is not None:
                tainted[stmt.target.id] = rhs_taint
                if _py_expr_contains_sql(stmt.value):
                    sql_tainted[stmt.target.id] = rhs_taint

        elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
            rhs_taint = _py_expr_taint(stmt.value, tainted)
            if rhs_taint is not None:
                tainted[stmt.target.id] = rhs_taint
                if stmt.target.id in sql_tainted or stmt.target.id in sql_vars or _py_expr_contains_sql(stmt.value):
                    sql_tainted[stmt.target.id] = rhs_taint

        # Inspect all calls within this statement (not descending into nested defs)
        for node in ast.walk(stmt):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node is not stmt:
                continue
            if not isinstance(node, ast.Call):
                continue

            name = _py_call_name(node)

            # CWE-95: Dynamic code execution
            if name in ("eval", "exec", "__import__"):
                findings.append(
                    {
                        "rule": "arbitrary_code_execution",
                        "cwe": "CWE-95",
                        "line": node.lineno,
                        "engine": "python-taint-ast",
                        "detail": f"Dangerous dynamic execution call '{name}()' at line {node.lineno}.",
                    }
                )

            # CWE-89: SQL injection (direct dynamic SQL OR intra-procedural tainted SQL variable)
            if name.endswith(".execute") or name == "execute":
                if node.args:
                    first_arg = node.args[0]
                    taint_hit: tuple[str, int] | None = None
                    if _py_is_dynamic_expr(first_arg):
                        taint_hit = _py_expr_taint(first_arg, tainted) or ("dynamic_sql", node.lineno)
                    elif isinstance(first_arg, ast.Name) and first_arg.id in sql_tainted:
                        taint_hit = sql_tainted[first_arg.id]
                    if taint_hit is not None:
                        findings.append(
                            {
                                "rule": "sql_injection",
                                "cwe": "CWE-89",
                                "line": node.lineno,
                                "source_line": taint_hit[1],
                                "tainted_var": taint_hit[0],
                                "engine": "python-taint-ast",
                                "detail": f"SQL injection in '{name}()' at line {node.lineno} (tainted flow from '{taint_hit[0]}' at line {taint_hit[1]}).",
                            }
                        )

            # CWE-78: Command injection
            if name in ("os.system", "os.popen"):
                taint_hit = _py_expr_taint(node.args[0], tainted) if node.args else None
                findings.append(
                    {
                        "rule": "command_injection",
                        "cwe": "CWE-78",
                        "line": node.lineno,
                        "source_line": taint_hit[1] if taint_hit else node.lineno,
                        "tainted_var": taint_hit[0] if taint_hit else "",
                        "engine": "python-taint-ast",
                        "detail": f"Shell command execution via '{name}()' at line {node.lineno}.",
                    }
                )
            elif name.startswith("subprocess."):
                has_shell_true = any(
                    kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                )
                if has_shell_true:
                    taint_hit = _py_expr_taint(node.args[0], tainted) if node.args else None
                    findings.append(
                        {
                            "rule": "command_injection",
                            "cwe": "CWE-78",
                            "line": node.lineno,
                            "source_line": taint_hit[1] if taint_hit else node.lineno,
                            "tainted_var": taint_hit[0] if taint_hit else "",
                            "engine": "python-taint-ast",
                            "detail": f"Command injection risk: '{name}(..., shell=True)' at line {node.lineno}.",
                        }
                    )

            # CWE-502: Unsafe deserialization
            if name in ("pickle.loads", "pickle.load"):
                findings.append(
                    {
                        "rule": "unsafe_deserialization",
                        "cwe": "CWE-502",
                        "line": node.lineno,
                        "engine": "python-taint-ast",
                        "detail": f"Unsafe deserialization via '{name}()' at line {node.lineno}.",
                    }
                )
            elif name == "yaml.load":
                has_safe = any(
                    kw.arg == "Loader" and "SafeLoader" in ast.unparse(kw.value)
                    for kw in node.keywords
                )
                if not has_safe:
                    findings.append(
                        {
                            "rule": "unsafe_deserialization",
                            "cwe": "CWE-502",
                            "line": node.lineno,
                            "engine": "python-taint-ast",
                            "detail": f"Unsafe 'yaml.load()' without SafeLoader at line {node.lineno}.",
                        }
                    )

            # CWE-327: Weak cryptography
            if name in ("hashlib.md5", "hashlib.sha1"):
                findings.append(
                    {
                        "rule": "weak_cryptography",
                        "cwe": "CWE-327",
                        "line": node.lineno,
                        "engine": "python-taint-ast",
                        "detail": f"Weak hash algorithm '{name}()' at line {node.lineno}.",
                    }
                )

            # CWE-22: Path traversal via tainted variable or dynamic path join without boundary check
            if name == "open" and node.args and not path_guarded:
                arg0 = node.args[0]
                taint_hit = _py_expr_taint(arg0, tainted)
                arg_src = ast.unparse(arg0)
                is_dyn_path = "+" in arg_src or "os.path.join" in arg_src or isinstance(arg0, ast.JoinedStr)
                if taint_hit is not None or is_dyn_path:
                    findings.append(
                        {
                            "rule": "path_traversal",
                            "cwe": "CWE-22",
                            "line": node.lineno,
                            "source_line": taint_hit[1] if taint_hit else node.lineno,
                            "tainted_var": taint_hit[0] if taint_hit else arg_src,
                            "engine": "python-taint-ast",
                            "detail": f"Unvalidated tainted path passed to 'open()' without boundary containment check at line {node.lineno}.",
                        }
                    )

        # Recurse into control-flow sub-blocks
        for attr in ("body", "orelse", "finalbody"):
            sub_stmts = getattr(stmt, attr, None)
            if isinstance(sub_stmts, list) and not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for s in sub_stmts:
                    if isinstance(s, ast.stmt):
                        _visit_stmt(s)
        if isinstance(stmt, ast.Try):
            for handler in stmt.handlers:
                for s in handler.body:
                    _visit_stmt(s)

    for s in stmts:
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_taint: dict[str, tuple[str, int]] = {}
            for arg in s.args.args + s.args.kwonlyargs:
                if arg.arg not in _PY_NON_TAINT_PARAMS:
                    fn_taint[arg.arg] = (arg.arg, s.lineno)
            fn_src = ast.unparse(s).lower()
            _analyze_py_statements(s.body, fn_taint, fn_src, findings)
        elif isinstance(s, ast.ClassDef):
            _analyze_py_statements(s.body, {}, scope_code_lower, findings)
        else:
            _visit_stmt(s)


def analyze_python_taint_ast(code: str) -> tuple[ast.Module | None, list[dict[str, Any]]]:
    """Run intra-procedural Python AST taint-tracking SAST returning structured CWE findings."""
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return None, [
            {
                "rule": "syntax_error",
                "cwe": "SYNTAX",
                "line": exc.lineno or 0,
                "engine": "python-taint-ast",
                "detail": f"Generated Python code has a SyntaxError: {exc.msg}",
            }
        ]

    raw_findings: list[dict[str, Any]] = []
    _analyze_py_statements(tree.body, {}, code.lower(), raw_findings)

    # Deduplicate by (cwe, line, rule)
    seen: set[tuple[str, int, str]] = set()
    deduped: list[dict[str, Any]] = []
    for f in raw_findings:
        key = (str(f.get("cwe")), int(f.get("line", 0)), str(f.get("rule")))
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    return tree, deduped


# --- JavaScript / TypeScript Intra-Procedural Taint-Tracking SAST ---

_JS_TAINT_SOURCES_RE = re.compile(
    r"\b(?:req\.(?:body|query|params|headers)|window\.location|document\.location|location\.search|process\.argv)\b"
)
_JS_SANITIZER_RE = re.compile(
    r"\b(?:DOMPurify\.sanitize|encodeURIComponent|escapeHtml|sanitizeHtml|Number|parseInt|parseFloat)\s*\("
)
_JS_NON_TAINT_PARAMS = frozenset({"req", "res", "next", "db", "pool", "client", "el", "element", "target"})


def _strip_js_comments(code: str) -> str:
    def _keep_newlines(match: re.Match[str]) -> str:
        return "\n" * match.group(0).count("\n")

    no_block = re.sub(r"/\*.*?\*/", _keep_newlines, code, flags=re.DOTALL)
    return "\n".join(re.sub(r"(?<!:)//.*$", "", line) for line in no_block.splitlines())


def _js_text(code_bytes: bytes, node: Any) -> str:
    return code_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="ignore")


def _js_find_taint_in_text(text: str, tainted: dict[str, tuple[str, int]]) -> tuple[str, int] | None:
    if _JS_SANITIZER_RE.search(text):
        return None
    if _JS_TAINT_SOURCES_RE.search(text):
        return ("req/location", 0)
    for var_name, origin in tainted.items():
        if re.search(rf"\b{re.escape(var_name)}\b", text):
            return origin
    return None


def _analyze_js_tree_sitter_taint(code: str) -> list[dict[str, Any]] | None:
    """Real Tree-sitter JS/TS intra-procedural taint-tracking SAST."""
    try:
        import tree_sitter_javascript as tsjs  # type: ignore
        from tree_sitter import Language, Parser  # type: ignore
    except ImportError:
        return None

    lang = Language(tsjs.language())
    parser = Parser(lang)
    code_bytes = code.encode("utf-8")
    tree = parser.parse(code_bytes)
    findings: list[dict[str, Any]] = []

    def _extract_params(fn_node: Any) -> dict[str, tuple[str, int]]:
        params: dict[str, tuple[str, int]] = {}
        param_node = fn_node.child_by_field_name("parameters") or fn_node.child_by_field_name("parameter")
        if param_node is None:
            return params
        line = fn_node.start_point[0] + 1
        for ident in re.findall(r"\b([A-Za-z_$][\w$]*)\b", _js_text(code_bytes, param_node)):
            if ident not in _JS_NON_TAINT_PARAMS and ident not in ("string", "number", "boolean", "any", "object", "unknown"):
                params[ident] = (ident, line)
        return params

    def _walk_scope(node: Any, tainted: dict[str, tuple[str, int]], sql_tainted: dict[str, tuple[str, int]]) -> None:
        ntype = node.type
        text = _js_text(code_bytes, node)
        line = node.start_point[0] + 1

        # New function scope: seed parameters into a child taint map
        if ntype in ("function_declaration", "function_expression", "arrow_function", "method_definition"):
            child_taint = dict(tainted)
            child_taint.update(_extract_params(node))
            child_sql = dict(sql_tainted)
            body = node.child_by_field_name("body")
            if body is not None:
                for ch in body.children:
                    _walk_scope(ch, child_taint, child_sql)
            return

        # Variable declaration: const q = `SELECT ... ${id}` or const secret = "..."
        if ntype == "variable_declarator":
            name_node = node.child_by_field_name("name")
            val_node = node.child_by_field_name("value")
            if name_node is not None and val_node is not None:
                vname = _js_text(code_bytes, name_node).strip()
                vtext = _js_text(code_bytes, val_node).strip()
                # CWE-798: Hardcoded secret
                if SECRET_VAR_RE.search(vname) and val_node.type == "string":
                    raw_val = vtext.strip("'\"`")
                    if len(raw_val) >= 6 and not raw_val.startswith(("process.", "YOUR_", "<")):
                        findings.append(
                            {
                                "rule": "hardcoded_secret",
                                "cwe": "CWE-798",
                                "line": line,
                                "engine": "tree-sitter-taint",
                                "detail": f"AST: Hardcoded secret literal assigned to '{vname}' (line {line}).",
                            }
                        )
                # Taint propagation
                if _JS_SANITIZER_RE.search(vtext):
                    tainted.pop(vname, None)
                    sql_tainted.pop(vname, None)
                else:
                    hit = _js_find_taint_in_text(vtext, tainted)
                    is_tpl_sql = bool(re.search(r"`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{", vtext, re.IGNORECASE | re.DOTALL))
                    is_concat_sql = bool(re.search(r"(?:SELECT|INSERT|UPDATE|DELETE)", vtext, re.IGNORECASE)) and ("+" in vtext or "${" in vtext)
                    if is_tpl_sql or (is_concat_sql and hit is not None):
                        origin = hit if (hit and hit[1] > 0) else (vname, line)
                        tainted[vname] = origin
                        sql_tainted[vname] = origin
                    elif hit is not None:
                        origin = (hit[0], hit[1] or line)
                        tainted[vname] = origin

        # Assignment expression: DOM XSS, Prototype Pollution, and taint propagation
        elif ntype == "assignment_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            left_txt = _js_text(code_bytes, left).strip() if left else ""
            right_txt = _js_text(code_bytes, right).strip() if right else ""

            if (left_txt.endswith(".innerHTML") or left_txt.endswith(".outerHTML")) and not _JS_SANITIZER_RE.search(right_txt):
                hit = _js_find_taint_in_text(right_txt, tainted)
                findings.append(
                    {
                        "rule": "dom_xss",
                        "cwe": "CWE-79",
                        "line": line,
                        "source_line": hit[1] if hit else line,
                        "tainted_var": hit[0] if hit else "",
                        "engine": "tree-sitter-taint",
                        "detail": f"AST: Unsafe DOM HTML sink '{left_txt}' assignment (line {line}).",
                    }
                )
            elif ".__proto__" in left_txt or "['__proto__']" in left_txt or '["__proto__"]' in left_txt or "constructor['prototype']" in left_txt or 'constructor["prototype"]' in left_txt:
                findings.append(
                    {
                        "rule": "prototype_pollution",
                        "cwe": "CWE-1321",
                        "line": line,
                        "engine": "tree-sitter-taint",
                        "detail": f"AST: Prototype mutation '{left_txt}' (line {line}).",
                    }
                )
            elif re.match(r"^[A-Za-z_$][\w$]*$", left_txt):
                if _JS_SANITIZER_RE.search(right_txt):
                    tainted.pop(left_txt, None)
                    sql_tainted.pop(left_txt, None)
                else:
                    hit = _js_find_taint_in_text(right_txt, tainted)
                    if hit is not None:
                        tainted[left_txt] = (hit[0], hit[1] or line)
                        if re.search(r"(?:SELECT|INSERT|UPDATE|DELETE)", right_txt, re.IGNORECASE):
                            sql_tainted[left_txt] = (hit[0], hit[1] or line)

        # Call & New expressions: eval, new Function, .query(), exec()
        elif ntype in ("call_expression", "new_expression"):
            fn_part = node.child_by_field_name("function") or node.child_by_field_name("constructor")
            args_node = node.child_by_field_name("arguments")
            fn_txt = _js_text(code_bytes, fn_part).strip() if fn_part else ""
            args_txt = _js_text(code_bytes, args_node).strip() if args_node else ""
            first_arg_node = next((c for c in (args_node.children if args_node else []) if c.is_named), None)
            first_arg_txt = _js_text(code_bytes, first_arg_node).strip() if first_arg_node else ""

            if fn_txt in ("eval", "Function") and (ntype == "new_expression" or fn_txt == "eval"):
                findings.append(
                    {
                        "rule": "js_code_execution",
                        "cwe": "CWE-95",
                        "line": line,
                        "engine": "tree-sitter-taint",
                        "detail": f"AST: Dynamic JS execution via '{fn_txt}()' (line {line}).",
                    }
                )
            elif fn_txt.endswith(".query") or fn_txt.endswith(".execute"):
                taint_hit: tuple[str, int] | None = None
                if re.search(r"`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{", first_arg_txt, re.IGNORECASE | re.DOTALL):
                    taint_hit = _js_find_taint_in_text(first_arg_txt, tainted) or ("template_sql", line)
                elif ("+" in first_arg_txt) and re.search(r"(?:SELECT|INSERT|UPDATE|DELETE)", first_arg_txt, re.IGNORECASE):
                    taint_hit = _js_find_taint_in_text(first_arg_txt, tainted) or ("concat_sql", line)
                elif first_arg_node is not None and first_arg_node.type == "identifier" and first_arg_txt in sql_tainted:
                    taint_hit = sql_tainted[first_arg_txt]
                if taint_hit is not None:
                    findings.append(
                        {
                            "rule": "js_sql_injection",
                            "cwe": "CWE-89",
                            "line": line,
                            "source_line": taint_hit[1],
                            "tainted_var": taint_hit[0],
                            "engine": "tree-sitter-taint",
                            "detail": f"AST: Tainted SQL flow in '{fn_txt}()' (line {line}, source '{taint_hit[0]}' at line {taint_hit[1]}).",
                        }
                    )
            elif fn_txt in ("exec", "execSync") or fn_txt.endswith(".exec") or fn_txt.endswith(".execSync"):
                is_tpl = bool(re.search(r"`[^`]*\$\{", first_arg_txt, re.DOTALL))
                is_tainted_var = (
                    first_arg_node is not None
                    and first_arg_node.type == "identifier"
                    and first_arg_txt in tainted
                )
                is_concat = "+" in first_arg_txt and _js_find_taint_in_text(first_arg_txt, tainted) is not None
                if is_tpl or is_tainted_var or is_concat:
                    hit = tainted.get(first_arg_txt) or _js_find_taint_in_text(first_arg_txt, tainted) or ("cmd", line)
                    findings.append(
                        {
                            "rule": "js_command_injection",
                            "cwe": "CWE-78",
                            "line": line,
                            "source_line": hit[1],
                            "tainted_var": hit[0],
                            "engine": "tree-sitter-taint",
                            "detail": f"AST: Tainted command flow in '{fn_txt}()' (line {line}, source '{hit[0]}' at line {hit[1]}).",
                        }
                    )

        elif ntype == "jsx_attribute" and "dangerouslySetInnerHTML" in text and not _JS_SANITIZER_RE.search(text):
            findings.append(
                {
                    "rule": "react_xss",
                    "cwe": "CWE-79",
                    "line": line,
                    "engine": "tree-sitter-taint",
                    "detail": f"AST: Unsanitized dangerouslySetInnerHTML attribute (line {line}).",
                }
            )

        for child in node.children:
            _walk_scope(child, tainted, sql_tainted)

    _walk_scope(tree.root_node, {}, {})

    # Unguarded dynamic object-merge prototype pollution check
    clean_code = _strip_js_comments(code)
    if re.search(r"(?:function\s+\w*merge\w*|const\s+\w*merge\w*\s*=)", clean_code, re.IGNORECASE) and re.search(
        r"\b[A-Za-z_$][\w$]*\s*\[\s*[A-Za-z_$][\w$]*\s*\]\s*=\s*[A-Za-z_$][\w$]*\s*\[\s*[A-Za-z_$][\w$]*\s*\]",
        clean_code,
    ):
        if "__proto__" not in clean_code and "Object.hasOwn" not in clean_code and "hasOwnProperty" not in clean_code:
            findings.append(
                {
                    "rule": "prototype_pollution_merge",
                    "cwe": "CWE-1321",
                    "line": 1,
                    "engine": "tree-sitter-taint",
                    "detail": "AST: Deep object merge copies arbitrary keys without blocking __proto__/constructor/prototype.",
                }
            )

    seen: set[tuple[str, int, str]] = set()
    deduped: list[dict[str, Any]] = []
    for f in findings:
        key = (str(f.get("cwe")), int(f.get("line", 0)), str(f.get("rule")))
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    return deduped


def analyze_js_taint_ast(code: str) -> list[dict[str, Any]]:
    """Run Tree-sitter intra-procedural JS/TS taint SAST (with comment-stripped fallback)."""
    ts_findings = _analyze_js_tree_sitter_taint(code)
    if ts_findings is not None:
        return ts_findings

    clean_code = _strip_js_comments(code)
    findings: list[dict[str, Any]] = []
    multiline_rules = [
        (re.compile(r"\.(?:innerHTML|outerHTML)\s*=(?!\s*DOMPurify\.sanitize)", re.DOTALL), "dom_xss", "CWE-79", "Unsafe DOM HTML sink."),
        (re.compile(r"dangerouslySetInnerHTML(?!.*DOMPurify\.sanitize)", re.DOTALL), "react_xss", "CWE-79", "Unsanitized dangerouslySetInnerHTML."),
        (re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(", re.DOTALL), "js_code_execution", "CWE-95", "Dynamic JS execution via eval/Function."),
        (re.compile(r"(?:\.__proto__|\[\s*['\"]__proto__['\"]\s*\])\s*=|constructor\s*\[\s*['\"]prototype['\"]\s*\]", re.DOTALL), "prototype_pollution", "CWE-1321", "Prototype mutation."),
        (re.compile(r"\bexec(?:Sync)?\s*\(\s*`[^`]*\$\{", re.DOTALL), "js_command_injection", "CWE-78", "Template interpolation in exec()."),
        (re.compile(r"\.query\s*\(\s*`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{", re.IGNORECASE | re.DOTALL), "js_sql_injection", "CWE-89", "Template SQL interpolation in .query()."),
    ]
    for pattern, rule, cwe, msg in multiline_rules:
        for match in pattern.finditer(clean_code):
            lineno = clean_code[: match.start()].count("\n") + 1
            findings.append({"rule": rule, "cwe": cwe, "line": lineno, "engine": "js-structural-fallback", "detail": f"{msg} (line {lineno})"})
    return findings
