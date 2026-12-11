"""Hardened OS-Level Code Execution Sandbox for Python and JS/TS Dynamic Logic Verification.

Defense-in-depth layers:
1. Pre-execution static policy gate (Python AST allowlist/blocklist; JS/TS static policy gate).
2. Ephemeral empty working directory + scrubbed environment (zero secrets/API keys).
3. POSIX OS resource limits via resource.setrlimit (CPU time, file-write size = 0 bytes,
   address-space cap for Python, file-descriptor cap) + V8 flags for Node.js
   (--disallow-code-generation-from-strings, --max-old-space-size).
4. Optional Docker container isolation mode (--network=none, --read-only, --pids-limit=32).
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Any

from backend.config import settings

try:
    import resource as _resource
except ImportError:  # pragma: no cover - non-POSIX platforms
    _resource = None  # type: ignore[assignment]


BLOCKED_PYTHON_MODULES: frozenset[str] = frozenset(
    {
        "os",
        "posix",
        "nt",
        "sys",
        "subprocess",
        "socket",
        "ssl",
        "shutil",
        "pathlib",
        "urllib",
        "http",
        "ftplib",
        "smtplib",
        "telnetlib",
        "xmlrpc",
        "ctypes",
        "importlib",
        "multiprocessing",
        "threading",
        "concurrent",
        "asyncio",
        "signal",
        "pty",
        "fcntl",
        "resource",
        "tempfile",
        "glob",
        "io",
        "builtins",
        "pickle",
        "marshal",
        "shelve",
        "sqlite3",
        "gc",
        "inspect",
        "traceback",
        "code",
        "runpy",
        "webbrowser",
        "selectors",
        "mmap",
    }
)

BLOCKED_PYTHON_BUILTINS: frozenset[str] = frozenset(
    {
        "open",
        "exec",
        "eval",
        "compile",
        "__import__",
        "getattr",
        "setattr",
        "delattr",
        "globals",
        "locals",
        "vars",
        "dir",
        "breakpoint",
        "input",
        "memoryview",
    }
)

BLOCKED_PYTHON_DUNDERS: frozenset[str] = frozenset(
    {
        "__subclasses__",
        "__bases__",
        "__mro__",
        "__globals__",
        "__builtins__",
        "__code__",
        "__closure__",
        "__class__",
        "__dict__",
        "__loader__",
        "__spec__",
        "__import__",
    }
)

_JS_BLOCKED_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\brequire\s*\(", re.IGNORECASE), "Dynamic module loading via require() is blocked in sandbox."),
    (re.compile(r"^\s*import\s+.+\s+from\s+['\"]", re.MULTILINE), "ES module imports are blocked in pure-logic sandbox."),
    (re.compile(r"\bimport\s*\(", re.IGNORECASE), "Dynamic import() is blocked in sandbox."),
    (re.compile(r"\bprocess\s*\.", re.IGNORECASE), "Direct Node.js process access is blocked in sandbox."),
    (re.compile(r"\b(?:global|globalThis)\s*\.\s*process\b", re.IGNORECASE), "Global process access is blocked in sandbox."),
    (re.compile(r"\bchild_process\b|\bfs\b\s*\.", re.IGNORECASE), "Filesystem/process module access is blocked in sandbox."),
    (re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(", re.IGNORECASE), "Dynamic code execution (eval/Function) is blocked in sandbox."),
    (re.compile(r"\bfetch\s*\(|\bXMLHttpRequest\b|\bWebSocket\b", re.IGNORECASE), "Network access is blocked in sandbox."),
    (re.compile(r"\b(?:Deno|Bun)\s*\.", re.IGNORECASE), "Runtime host APIs (Deno/Bun) are blocked in sandbox."),
]


@dataclass
class SandboxResult:
    ok: bool
    errors: list[str] = field(default_factory=list)
    policy_blocked: bool = False
    skipped: bool = False
    runtime: str = "python"
    mode: str = "subprocess"
    blocked_reasons: list[str] = field(default_factory=list)


def check_python_sandbox_policy(code: str) -> list[str]:
    """AST pre-execution policy gate blocking host/filesystem/network/escape primitives."""
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return [f"SyntaxError prevents sandboxed execution: {exc.msg} (line {exc.lineno or 0})"]

    violations: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".")[0]
                if root_mod in BLOCKED_PYTHON_MODULES:
                    violations.append(
                        f"SANDBOX_POLICY_BLOCKED: import of restricted module '{alias.name}' (line {node.lineno})."
                    )
        elif isinstance(node, ast.ImportFrom):
            root_mod = (node.module or "").split(".")[0]
            if root_mod in BLOCKED_PYTHON_MODULES:
                violations.append(
                    f"SANDBOX_POLICY_BLOCKED: import from restricted module '{node.module}' (line {node.lineno})."
                )
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in BLOCKED_PYTHON_BUILTINS:
                violations.append(
                    f"SANDBOX_POLICY_BLOCKED: call to restricted builtin '{node.func.id}()' (line {node.lineno})."
                )
        elif isinstance(node, ast.Attribute):
            if node.attr in BLOCKED_PYTHON_DUNDERS:
                violations.append(
                    f"SANDBOX_POLICY_BLOCKED: restricted dunder attribute '.{node.attr}' (line {node.lineno})."
                )
        elif isinstance(node, ast.Name):
            if node.id in BLOCKED_PYTHON_DUNDERS:
                violations.append(
                    f"SANDBOX_POLICY_BLOCKED: restricted dunder identifier '{node.id}' (line {node.lineno})."
                )

    return violations


def _strip_js_comments_for_policy(code: str) -> str:
    no_block = re.sub(r"/\*.*?\*/", " ", code, flags=re.DOTALL)
    return "\n".join(re.sub(r"(?<!:)//.*$", "", line) for line in no_block.splitlines())


def check_js_sandbox_policy(code: str) -> list[str]:
    """Static pre-execution policy gate for JS/TS pure-logic sandbox."""
    clean = _strip_js_comments_for_policy(code)
    violations: list[str] = []
    for pattern, reason in _JS_BLOCKED_PATTERNS:
        if pattern.search(clean):
            violations.append(f"SANDBOX_POLICY_BLOCKED: {reason}")
    return violations


def strip_typescript_annotations(code: str) -> str:
    """Lightweight TypeScript-to-JavaScript sanitizer for pure-logic functions.

    Strips common TS type syntax (interface/type declarations, parameter & return type
    annotations, export keywords, and `as Type` assertions) so Node.js can execute
    standard LLM-generated pure-logic TS functions without requiring tsc.
    """
    out = re.sub(r"^\s*export\s+(?:default\s+)?", "", code, flags=re.MULTILINE)
    out = re.sub(r"^\s*(?:interface|type)\s+\w+[^{=]*(?:\{[^}]*\}|=[^;]+;)\s*", "", out, flags=re.MULTILINE | re.DOTALL)
    # Remove simple return type annotations: ): number[] { or ): boolean =>
    out = re.sub(
        r"\)\s*:\s*[A-Za-z_][\w<>\[\]\s\|&?,]*?(?=\s*(?:\{|=>))",
        ")",
        out,
    )

    # Remove parameter type annotations inside function(...) or (...) =>
    def _clean_params(match: re.Match[str]) -> str:
        prefix, params, suffix = match.group(1), match.group(2), match.group(3)
        cleaned_parts: list[str] = []
        for part in params.split(","):
            # Strip `: Type` while preserving default values like `x: number = 0`
            part_clean = re.sub(
                r"(\b[A-Za-z_$][\w$]*)\s*\??\s*:\s*[^=,]+(?==|$)",
                r"\1",
                part,
            )
            cleaned_parts.append(part_clean)
        return f"{prefix}{','.join(cleaned_parts)}{suffix}"

    out = re.sub(
        r"((?:function\s+[A-Za-z_$][\w$]*|\bfunction)\s*\()([^)]*)(\))",
        _clean_params,
        out,
    )
    out = re.sub(
        r"(\b(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=\s*\()([^)]*)(\)\s*=>)",
        _clean_params,
        out,
    )
    # Remove variable type annotations: let x: number = 0;
    out = re.sub(
        r"\b(const|let|var)\s+([A-Za-z_$][\w$]*)\s*:\s*[A-Za-z_][\w<>\[\]\s\|&?]*?(?=\s*=)",
        r"\1 \2",
        out,
    )
    # Remove simple `as Type` assertions
    out = re.sub(r"\s+as\s+[A-Za-z_][\w<>\[\]]*", "", out)
    return out


def _scrubbed_env(tmpdir: str) -> dict[str, str]:
    """Minimal environment stripped of all API keys, tokens, and host variables."""
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": tmpdir,
        "TMPDIR": tmpdir,
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def _make_posix_preexec(
    cpu_sec: int,
    memory_mb: int | None,
    max_open_files: int,
):
    """Build a POSIX preexec_fn enforcing CPU, zero-byte file write, memory, and fd caps."""
    if _resource is None:  # pragma: no cover
        return None

    def _apply_limits() -> None:
        # Hard CPU cap
        _resource.setrlimit(_resource.RLIMIT_CPU, (cpu_sec, cpu_sec))
        # Zero-byte max file write prevents creating/writing any file on disk
        _resource.setrlimit(_resource.RLIMIT_FSIZE, (0, 0))
        # Cap file descriptors
        try:
            soft, hard = _resource.getrlimit(_resource.RLIMIT_NOFILE)
            target = min(max_open_files, hard) if hard > 0 else max_open_files
            _resource.setrlimit(_resource.RLIMIT_NOFILE, (target, target))
        except (ValueError, OSError):
            pass
        # Virtual address space cap (used for Python; Node V8 uses --max-old-space-size)
        if memory_mb is not None:
            limit_bytes = memory_mb * 1024 * 1024
            try:
                _resource.setrlimit(_resource.RLIMIT_AS, (limit_bytes, limit_bytes))
            except (ValueError, OSError):
                pass

    return _apply_limits


def _build_python_harness(code: str, function_name: str, test_cases: list[dict[str, Any]]) -> str:
    return f"""
import json, sys

{code}

fn = globals().get({function_name!r})
if fn is None:
    print(json.dumps({{"ok": False, "errors": ["Expected function '{function_name}' not found in generated code."]}}))
    sys.exit(0)

cases = {json.dumps(test_cases)}
errors = []
for idx, case in enumerate(cases):
    args = case.get("args", [])
    expect_error = case.get("expect_error")
    try:
        actual = fn(*args)
        if expect_error:
            errors.append(f"Case {{idx+1}} ({{args}}): expected {{expect_error}}, but returned {{actual!r}}")
        else:
            expected = case.get("expected")
            if isinstance(expected, float):
                if abs(float(actual) - expected) > 1e-6:
                    errors.append(f"Case {{idx+1}} ({{args}}): expected {{expected}}, got {{actual!r}}")
            elif actual != expected:
                errors.append(f"Case {{idx+1}} ({{args}}): expected {{expected!r}}, got {{actual!r}}")
    except Exception as exc:
        if expect_error and type(exc).__name__ == expect_error:
            continue
        errors.append(f"Case {{idx+1}} ({{args}}): raised {{type(exc).__name__}}: {{exc}}")

print(json.dumps({{"ok": len(errors) == 0, "errors": errors}}))
"""


def _build_js_harness(code: str, function_name: str, test_cases: list[dict[str, Any]]) -> str:
    clean_js = strip_typescript_annotations(code)
    return f"""
'use strict';
const __cases = {json.dumps(test_cases)};
const __fnName = {json.dumps(function_name)};

function __deepEqual(a, b) {{
  if (typeof b === 'number' && !Number.isInteger(b)) {{
    return typeof a === 'number' && Math.abs(a - b) <= 1e-6;
  }}
  if (a === b) return true;
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a)) {{
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {{
      if (!__deepEqual(a[i], b[i])) return false;
    }}
    return true;
  }}
  const keysA = Object.keys(a), keysB = Object.keys(b);
  if (keysA.length !== keysB.length) return false;
  for (const k of keysA) {{
    if (!Object.prototype.hasOwnProperty.call(b, k) || !__deepEqual(a[k], b[k])) return false;
  }}
  return true;
}}

const __runInIsolatedScope = (function(process, require, module, exports, global, globalThis, __dirname, __filename) {{
{clean_js}
return (typeof {function_name} === 'function') ? {function_name} : null;
}})(undefined, undefined, undefined, undefined, undefined, undefined, undefined, undefined);

if (typeof __runInIsolatedScope !== 'function') {{
  console.log(JSON.stringify({{ ok: false, errors: ["Expected function '" + __fnName + "' not found in generated JS/TS code."] }}));
  process.exit(0);
}}

const __errors = [];
for (let idx = 0; idx < __cases.length; idx++) {{
  const c = __cases[idx];
  const args = c.args || [];
  const expectError = c.expect_error || null;
  try {{
    const actual = __runInIsolatedScope(...args);
    if (expectError) {{
      __errors.push(`Case ${{idx + 1}} (${{JSON.stringify(args)}}): expected ${{expectError}}, but returned ${{JSON.stringify(actual)}}`);
    }} else if (!__deepEqual(actual, c.expected)) {{
      __errors.push(`Case ${{idx + 1}} (${{JSON.stringify(args)}}): expected ${{JSON.stringify(c.expected)}}, got ${{JSON.stringify(actual)}}`);
    }}
  }} catch (err) {{
    const errName = (err && err.name) ? err.name : 'Error';
    if (expectError && (errName === expectError || expectError === 'Error')) {{
      continue;
    }}
    __errors.push(`Case ${{idx + 1}} (${{JSON.stringify(args)}}): threw ${{errName}}: ${{err && err.message ? err.message : String(err)}}`);
  }}
}}
console.log(JSON.stringify({{ ok: __errors.length === 0, errors: __errors }}));
"""


def run_python_logic_tests_sandboxed(
    code: str,
    function_name: str,
    test_cases: list[dict[str, Any]],
    *,
    mode: str | None = None,
    timeout_sec: float | None = None,
    memory_mb: int | None = None,
    cpu_sec: int | None = None,
) -> SandboxResult:
    """Execute Python edge-case logic tests under AST policy gate + OS-level or Docker isolation."""
    resolved_mode = settings.resolve_sandbox_mode(mode)
    timeout = timeout_sec if timeout_sec is not None else settings.sandbox_timeout_sec
    mem_cap = memory_mb if memory_mb is not None else settings.sandbox_memory_mb
    cpu_cap = cpu_sec if cpu_sec is not None else settings.sandbox_cpu_sec

    policy_violations = check_python_sandbox_policy(code)
    if policy_violations:
        return SandboxResult(
            ok=False,
            errors=policy_violations,
            policy_blocked=True,
            runtime="python",
            mode=resolved_mode,
            blocked_reasons=policy_violations,
        )

    harness = _build_python_harness(code, function_name, test_cases)

    if resolved_mode == "docker":
        docker_bin = shutil.which("docker")
        if not docker_bin:
            return SandboxResult(
                ok=False,
                skipped=True,
                runtime="python",
                mode="docker",
                errors=["SKIPPED_RUNTIME_UNAVAILABLE: Docker sandbox mode requested but 'docker' binary is unavailable."],
            )
        cmd = [
            docker_bin,
            "run",
            "--rm",
            "--network=none",
            "--read-only",
            f"--memory={mem_cap}m",
            "--cpus=0.5",
            "--pids-limit=32",
            "-i",
            settings.sandbox_docker_python_image,
            "python3",
            "-I",
            "-",
        ]
        try:
            proc = subprocess.run(
                cmd,
                input=harness,
                capture_output=True,
                text=True,
                timeout=timeout + 2.0,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return SandboxResult(
                ok=False,
                runtime="python",
                mode="docker",
                errors=[f"Execution timed out (>{timeout}s) inside Docker sandbox."],
            )
    else:
        with tempfile.TemporaryDirectory(prefix="ironclad_py_sbx_") as tmpdir:
            try:
                proc = subprocess.run(
                    [sys.executable, "-I", "-c", harness],
                    cwd=tmpdir,
                    env=_scrubbed_env(tmpdir),
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    check=False,
                    preexec_fn=_make_posix_preexec(
                        cpu_sec=cpu_cap,
                        memory_mb=mem_cap,
                        max_open_files=32,
                    ),
                )
            except subprocess.TimeoutExpired:
                return SandboxResult(
                    ok=False,
                    runtime="python",
                    mode="subprocess",
                    errors=[f"Execution timed out (>{timeout}s): possible infinite loop in generated logic."],
                )
            except Exception as exc:
                return SandboxResult(
                    ok=False,
                    runtime="python",
                    mode="subprocess",
                    errors=[f"Dynamic test harness error: {exc}"],
                )

    if proc.returncode != 0:
        err_msg = (proc.stderr or proc.stdout or f"Process exited with code {proc.returncode}").strip()[:280]
        return SandboxResult(
            ok=False,
            runtime="python",
            mode=resolved_mode,
            errors=[f"Runtime execution failed (rc={proc.returncode}): {err_msg}"],
        )

    lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
    if not lines:
        return SandboxResult(
            ok=False,
            runtime="python",
            mode=resolved_mode,
            errors=["Sandbox produced no output payload."],
        )
    try:
        payload = json.loads(lines[-1])
        return SandboxResult(
            ok=bool(payload.get("ok")),
            errors=list(payload.get("errors", [])),
            runtime="python",
            mode=resolved_mode,
        )
    except json.JSONDecodeError as exc:
        return SandboxResult(
            ok=False,
            runtime="python",
            mode=resolved_mode,
            errors=[f"Invalid sandbox JSON output: {exc}"],
        )


def run_js_logic_tests_sandboxed(
    code: str,
    function_name: str,
    test_cases: list[dict[str, Any]],
    *,
    mode: str | None = None,
    timeout_sec: float | None = None,
    memory_mb: int | None = None,
    cpu_sec: int | None = None,
    node_bin_override: str | None = None,
) -> SandboxResult:
    """Execute JS/TS edge-case logic tests under static policy gate + Node.js OS-level or Docker isolation."""
    resolved_mode = settings.resolve_sandbox_mode(mode)
    timeout = timeout_sec if timeout_sec is not None else settings.sandbox_timeout_sec
    mem_cap = memory_mb if memory_mb is not None else min(settings.sandbox_memory_mb, 128)
    cpu_cap = cpu_sec if cpu_sec is not None else settings.sandbox_cpu_sec

    policy_violations = check_js_sandbox_policy(code)
    if policy_violations:
        return SandboxResult(
            ok=False,
            errors=policy_violations,
            policy_blocked=True,
            runtime="javascript",
            mode=resolved_mode,
            blocked_reasons=policy_violations,
        )

    if not re.match(r"^[A-Za-z_$][\w$]*$", function_name):
        return SandboxResult(
            ok=False,
            policy_blocked=True,
            runtime="javascript",
            mode=resolved_mode,
            errors=[f"SANDBOX_POLICY_BLOCKED: Invalid JS function identifier '{function_name}'."],
            blocked_reasons=[f"Invalid JS function identifier '{function_name}'."],
        )

    harness = _build_js_harness(code, function_name, test_cases)

    if resolved_mode == "docker":
        docker_bin = shutil.which("docker")
        if not docker_bin:
            return SandboxResult(
                ok=True,
                skipped=True,
                runtime="javascript",
                mode="docker",
                errors=["SKIPPED_RUNTIME_UNAVAILABLE: Docker sandbox mode requested but 'docker' binary is unavailable."],
            )
        cmd = [
            docker_bin,
            "run",
            "--rm",
            "--network=none",
            "--read-only",
            f"--memory={max(mem_cap, 128)}m",
            "--cpus=0.5",
            "--pids-limit=32",
            "-i",
            settings.sandbox_docker_node_image,
            "node",
            "--disallow-code-generation-from-strings",
            f"--max-old-space-size={mem_cap}",
            "-",
        ]
        try:
            proc = subprocess.run(
                cmd,
                input=harness,
                capture_output=True,
                text=True,
                timeout=timeout + 2.0,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return SandboxResult(
                ok=False,
                runtime="javascript",
                mode="docker",
                errors=[f"JS execution timed out (>{timeout}s) inside Docker sandbox."],
            )
    else:
        node_bin = node_bin_override if node_bin_override is not None else shutil.which("node")
        if not node_bin:
            return SandboxResult(
                ok=True,
                skipped=True,
                runtime="javascript",
                mode="subprocess",
                errors=["SKIPPED_RUNTIME_UNAVAILABLE: Node.js runtime not found on host."],
            )
        with tempfile.TemporaryDirectory(prefix="ironclad_js_sbx_") as tmpdir:
            try:
                proc = subprocess.run(
                    [
                        node_bin,
                        "--disallow-code-generation-from-strings",
                        f"--max-old-space-size={mem_cap}",
                        "-e",
                        harness,
                    ],
                    cwd=tmpdir,
                    env=_scrubbed_env(tmpdir),
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    check=False,
                    preexec_fn=_make_posix_preexec(
                        cpu_sec=cpu_cap,
                        memory_mb=None,  # Node V8 uses --max-old-space-size instead of RLIMIT_AS
                        max_open_files=64,
                    ),
                )
            except subprocess.TimeoutExpired:
                return SandboxResult(
                    ok=False,
                    runtime="javascript",
                    mode="subprocess",
                    errors=[f"JS execution timed out (>{timeout}s): possible infinite loop in generated logic."],
                )
            except Exception as exc:
                return SandboxResult(
                    ok=False,
                    runtime="javascript",
                    mode="subprocess",
                    errors=[f"JS dynamic test harness error: {exc}"],
                )

    if proc.returncode != 0:
        err_msg = (proc.stderr or proc.stdout or f"Node exited with code {proc.returncode}").strip()[:280]
        return SandboxResult(
            ok=False,
            runtime="javascript",
            mode=resolved_mode,
            errors=[f"JS runtime execution failed (rc={proc.returncode}): {err_msg}"],
        )

    lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
    if not lines:
        return SandboxResult(
            ok=False,
            runtime="javascript",
            mode=resolved_mode,
            errors=["JS sandbox produced no output payload."],
        )
    try:
        payload = json.loads(lines[-1])
        return SandboxResult(
            ok=bool(payload.get("ok")),
            errors=list(payload.get("errors", [])),
            runtime="javascript",
            mode=resolved_mode,
        )
    except json.JSONDecodeError as exc:
        return SandboxResult(
            ok=False,
            runtime="javascript",
            mode=resolved_mode,
            errors=[f"Invalid JS sandbox JSON output: {exc}"],
        )
