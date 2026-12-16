from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import ast
import json
import re
import shlex

from .ui_primitives import section

# ═══════════════════════════════════════════════════════════════
# HCL PARSER + SAFE CONFIGURATION READER  (ast, never executed)
# ═══════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════
# HCL PARSER  (stdlib subset: attributes, labelled blocks, objects,
#              lists, heredocs, #, // and /* */ comments)
# ═══════════════════════════════════════════════════════════════

# ═══════════════════════════════════════════════════════════════
# SAFE CONFIGURATION READER
#   Python configs → ast (NEVER executed) · JSON configs ·
#   traitlets command-line flags · systemd unit files
# ═══════════════════════════════════════════════════════════════

class Ref:
    """A value that is computed at runtime (env lookup, call, f-string …)."""
    __slots__ = ("what", "arg")

    def __init__(self, what: str, arg: Any = None) -> None:
        self.what = what
        self.arg = arg

    def __repr__(self) -> str:
        return "<" + self.what + ">"

    __str__ = __repr__

_ENV_FUNCS = {"os.environ.get", "os.getenv", "environ.get", "getenv", "os.environ.setdefault"}
_COLL_FUNCS = {"set", "list", "tuple", "frozenset", "sorted"}

def _dotted(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return (base + "." + node.attr) if base else None
    return None

def _const_str(node: Optional[ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        v = node.value
        return v.decode("utf-8", "replace") if isinstance(v, bytes) else v
    return None

def _ev(node: ast.AST, depth: int = 0) -> Any:
    """Evaluate a literal-ish AST node without executing anything."""
    if depth > 40:
        return Ref("expr")
    try:
        v = ast.literal_eval(node)
        if isinstance(v, (set, frozenset)):
            return sorted((x for x in v), key=str)
        if isinstance(v, bytes):
            return v.decode("utf-8", "replace")
        return v
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        pass
    if isinstance(node, ast.Dict):
        out: Dict[str, Any] = {}
        for k, v in zip(node.keys, node.values):
            if k is None:
                sv = _ev(v, depth + 1)
                if isinstance(sv, dict):
                    out.update(sv)
                continue
            kk = _ev(k, depth + 1)
            out[str(kk)] = _ev(v, depth + 1)
        return out
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [_ev(e, depth + 1) for e in node.elts]
    if isinstance(node, ast.Name):
        return Ref("name:" + node.id)
    if isinstance(node, ast.Attribute):
        d = _dotted(node)
        return Ref("name:" + d) if d else Ref("expr")
    if isinstance(node, ast.Subscript):
        d = _dotted(node.value) or ""
        if d in ("os.environ", "environ"):
            sl = node.slice
            if isinstance(sl, ast.Index):  # pragma: no cover  (py < 3.9)
                sl = sl.value  # type: ignore[attr-defined]
            return Ref("env:" + str(_const_str(sl) or "?"))
        return Ref("expr")
    if isinstance(node, ast.Call):
        fn = _dotted(node.func) or ""
        if fn in _ENV_FUNCS:
            return Ref("env:" + str(_const_str(node.args[0]) if node.args else "?"))
        if fn in _COLL_FUNCS:
            if not node.args:
                return []
            inner = _ev(node.args[0], depth + 1)
            if isinstance(inner, (list, tuple)):
                return list(inner)
            if isinstance(inner, str):
                return list(inner)
            return Ref("call:" + fn)
        if fn == "dict":
            return {kw.arg: _ev(kw.value, depth + 1) for kw in node.keywords if kw.arg}
        if fn.endswith("passwd") or fn.endswith("passwd_hash"):
            return Ref("call:passwd", _const_str(node.args[0]) if node.args else None)
        if fn in ("bytes.fromhex", "binascii.unhexlify", "base64.b64decode", "b64decode"):
            return Ref("call:" + fn, _const_str(node.args[0]) if node.args else None)
        if fn.endswith(".encode") and isinstance(node.func, ast.Attribute):
            s = _const_str(node.func.value)
            if s is not None:
                return s
        if fn in ("open",) or fn.endswith(".read") or fn.endswith(".read_text"):
            return Ref("file")
        return Ref("call:" + fn)
    if isinstance(node, ast.BinOp):
        lv, rv = _ev(node.left, depth + 1), _ev(node.right, depth + 1)
        if isinstance(node.op, ast.Add) and type(lv) is type(rv) and isinstance(lv, (str, list)):
            return lv + rv
        return Ref("expr")
    if isinstance(node, ast.JoinedStr):
        return Ref("fstring")
    return Ref("expr")

def is_ref(v: Any) -> bool:
    return isinstance(v, Ref)

def is_literal_secret(v: Any) -> bool:
    """True when a value is a literal (or a call on a literal) — i.e. stored in the file."""
    if isinstance(v, Ref):
        return v.arg is not None and v.what != "call:passwd" and bool(str(v.arg))
    if isinstance(v, bytes):
        return len(v) > 0
    if isinstance(v, str):
        s = v.strip()
        return bool(s) and not re.match(r"^(\$\{|\{\{|<|env:|file:|vault:)", s)
    return False

def secret_text(v: Any) -> str:
    if isinstance(v, Ref):
        return str(v.arg or "")
    return str(v)

class ParsedConfig:
    def __init__(self) -> None:
        self.values: Dict[str, Tuple[Any, int]] = {}
        self.dups: List[Tuple[str, int, int]] = []
        self.errors: List[Tuple[str, int]] = []
        self.dynamic: List[Tuple[str, int, str]] = []

    def store(self, key: str, val: Any, line: int, op: str = "=") -> None:
        if op == "=":
            if key in self.values:
                self.dups.append((key, line, self.values[key][1]))
            self.values[key] = (val, line)
        else:
            prev = self.values.get(key, (None, line))[0]
            if isinstance(prev, list) and isinstance(val, list):
                self.values[key] = (prev + val, line)
            elif isinstance(prev, dict) and isinstance(val, dict):
                merged = dict(prev)
                merged.update(val)
                self.values[key] = (merged, line)
            elif prev is None:
                self.values[key] = (val, line)
            else:
                self.values[key] = (val if not isinstance(val, Ref) else prev, line)
        if isinstance(val, Ref) and val.what != "call:passwd":
            self.dynamic.append((key, line, val.what))

def _cfg_chain(node: ast.AST, cfgvars: Set[str]) -> Optional[str]:
    """c.ServerApp.ip → 'ServerApp.ip' ; returns None if not rooted at a config object."""
    parts: List[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Call) and (_dotted(cur.func) or "") == "get_config":
        parts.reverse()
        return ".".join(parts) if len(parts) >= 2 else None
    if not isinstance(cur, ast.Name) or cur.id not in cfgvars:
        return None
    parts.reverse()
    return ".".join(parts) if len(parts) >= 2 else None

def parse_py_config(text: str) -> ParsedConfig:
    pc = ParsedConfig()
    try:
        tree = ast.parse(text)
    except SyntaxError as e:
        pc.errors.append((str(e.msg), int(e.lineno or 0)))
        return pc
    cfgvars: Set[str] = {"c", "config"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and \
                (_dotted(node.value.func) or "") == "get_config":
            for t in node.targets:
                if isinstance(t, ast.Name):
                    cfgvars.add(t.id)
    stmts = sorted((n for n in ast.walk(tree) if isinstance(n, ast.stmt)), key=lambda n: (n.lineno, n.col_offset))
    for node in stmts:
        if isinstance(node, ast.Assign):
            val = _ev(node.value)
            for t in node.targets:
                key = _cfg_chain(t, cfgvars)
                if key:
                    pc.store(key, val, node.lineno)
                elif isinstance(t, ast.Subscript):
                    k2 = _cfg_chain(t.value, cfgvars)
                    sub = t.slice
                    if isinstance(sub, ast.Index):  # pragma: no cover
                        sub = sub.value  # type: ignore[attr-defined]
                    sk = _const_str(sub)
                    if k2 and sk is not None:
                        cur = pc.values.get(k2, ({}, node.lineno))[0]
                        cur = dict(cur) if isinstance(cur, dict) else {}
                        cur[sk] = val
                        pc.values[k2] = (cur, node.lineno)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            key = _cfg_chain(node.target, cfgvars)
            if key:
                pc.store(key, _ev(node.value), node.lineno)
        elif isinstance(node, ast.AugAssign):
            key = _cfg_chain(node.target, cfgvars)
            if key:
                pc.store(key, _ev(node.value), node.lineno, op="+")
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            call = node.value
            if isinstance(call.func, ast.Attribute) and call.func.attr in ("append", "extend", "update", "add"):
                key = _cfg_chain(call.func.value, cfgvars)
                if key and call.args:
                    v = _ev(call.args[0])
                    if call.func.attr in ("append", "add"):
                        v = [v]
                    elif call.func.attr == "update" and not isinstance(v, (dict, list)):
                        v = Ref("expr")
                    pc.store(key, v, node.lineno, op="+")
                    continue
                if key and call.keywords and call.func.attr == "update":
                    pc.store(key, {kw.arg: _ev(kw.value) for kw in call.keywords if kw.arg}, node.lineno, op="+")
    return pc

def _json_line(text: str, key: str, start: int = 0) -> int:
    m = re.search(r'"' + re.escape(key) + r'"\s*:', text[start:])
    if not m:
        return 0
    return text.count("\n", 0, start + m.start()) + 1

def parse_json_config(text: str) -> ParsedConfig:
    pc = ParsedConfig()
    try:
        data = json.loads(text) if text.strip() else {}
    except ValueError as e:
        ln = getattr(e, "lineno", 0)
        pc.errors.append((str(e).split(":")[0], int(ln or 0)))
        return pc
    if not isinstance(data, dict):
        pc.errors.append(("top level is not an object", 1))
        return pc
    for cls, body in data.items():
        start = text.find('"' + str(cls) + '"')
        if isinstance(body, dict):
            for trait, v in body.items():
                pc.store(str(cls) + "." + str(trait), v, _json_line(text, str(trait), max(0, start)) or
                         _json_line(text, str(cls)))
        else:
            pc.store(str(cls), body, _json_line(text, str(cls)))
    return pc

# ── traitlets command-line flags ──────────────────────────────

_SERVER_ALIASES: Dict[str, Tuple[str, Any]] = {
    "ip": ("ServerApp.ip", None), "port": ("ServerApp.port", None),
    "allow-root": ("ServerApp.allow_root", True), "no-browser": ("ServerApp.open_browser", False),
    "certfile": ("ServerApp.certfile", None), "keyfile": ("ServerApp.keyfile", None),
    "client-ca": ("ServerApp.client_ca", None), "notebook-dir": ("ServerApp.root_dir", None),
    "ServerApp.notebook_dir": ("ServerApp.root_dir", None), "NotebookApp.notebook_dir": ("NotebookApp.notebook_dir", None),
    "debug": ("Application.log_level", "DEBUG"), "log-level": ("Application.log_level", None),
    "autoreload": ("ServerApp.autoreload", True), "config": ("JupyterApp.config_file", None),
    "collaborative": ("LabApp.collaborative", True),
}
_HUB_ALIASES: Dict[str, Tuple[str, Any]] = {
    "ip": ("JupyterHub.ip", None), "port": ("JupyterHub.port", None), "url": ("JupyterHub.bind_url", None),
    "ssl-cert": ("JupyterHub.ssl_cert", None), "ssl-key": ("JupyterHub.ssl_key", None),
    "db": ("JupyterHub.db_url", None), "debug": ("Application.log_level", "DEBUG"),
    "log-level": ("Application.log_level", None), "base-url": ("JupyterHub.base_url", None),
    "config": ("JupyterHub.config_file", None), "f": ("JupyterHub.config_file", None),
    "no-ssl": ("JupyterHub.confirm_no_ssl", True),
}
_BOOL_FLAGS = {"allow-root", "no-browser", "debug", "autoreload", "no-ssl", "collaborative", "y", "generate-config"}

def _flag_val(v: str) -> Any:
    s = v.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        s = s[1:-1]
    if s in ("True", "true"):
        return True
    if s in ("False", "false"):
        return False
    if re.fullmatch(r"-?\d+", s):
        try:
            return int(s)
        except ValueError:
            return s
    if s.startswith("[") or s.startswith("{"):
        try:
            return ast.literal_eval(s)
        except (ValueError, SyntaxError):
            return s
    return s

def parse_flags(tokens: List[str], product: str) -> List[Tuple[str, Any, str]]:
    """Return (key, value, raw token) for every traitlets-style flag."""
    aliases = _HUB_ALIASES if product == "hub" else _SERVER_ALIASES
    out: List[Tuple[str, Any, str]] = []
    i = 0
    while i < len(tokens):
        t = tokens[i]
        i += 1
        if not t.startswith("-") or t in ("-", "--"):
            continue
        name = t.lstrip("-")
        val: Any = None
        has_val = False
        if "=" in name:
            name, raw = name.split("=", 1)
            val, has_val = _flag_val(raw), True
        if "." in name:
            if not has_val and i < len(tokens) and not tokens[i].startswith("--"):
                val, has_val = _flag_val(tokens[i]), True
                i += 1
            out.append((name, val if has_val else True, t))
            continue
        if name in aliases:
            key, fixed = aliases[name]
            if fixed is not None and not has_val:
                out.append((key, fixed, t))
                continue
            if not has_val and name not in _BOOL_FLAGS and i < len(tokens) and not tokens[i].startswith("-"):
                val, has_val = _flag_val(tokens[i]), True
                i += 1
            out.append((key, val if has_val else True, t))
    return out

def split_cmd(cmd: Any) -> List[str]:
    if isinstance(cmd, (list, tuple)):
        return [str(x) for x in cmd if not isinstance(x, Ref)]
    if isinstance(cmd, str):
        try:
            return shlex.split(cmd)
        except ValueError:
            return cmd.split()
    return []

# ── systemd unit ──────────────────────────────────────────────

_ENV_ASSIGN_RE = re.compile(r'"([A-Za-z_][A-Za-z0-9_]*)=([^"]*)"|([A-Za-z_][A-Za-z0-9_]*)=(\S*)')

def parse_unit(text: str) -> Dict[str, Any]:
    unit: Dict[str, Any] = {"user": None, "dynamic_user": False, "exec": "", "exec_line": 0,
                            "env": {}, "env_lines": {}, "env_files": []}
    section, buf, start = "", "", 0
    logical: List[Tuple[str, int]] = []
    for n, raw in enumerate(text.splitlines() + [""], 1):
        start = start if buf else n
        buf += raw.rstrip()[:-1] + " " if raw.rstrip().endswith("\\") else raw.rstrip()
        if not raw.rstrip().endswith("\\"):
            logical.append((buf, start))
            buf = ""
    for line, n in logical:
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            section = s[1:-1].strip()
        if not s or s[0] in "#;[" or section != "Service" or "=" not in s:
            continue
        k, v = s.split("=", 1)
        k, v = k.strip(), v.strip()
        if k == "User":
            unit["user"] = v
        elif k == "DynamicUser":
            unit["dynamic_user"] = v.lower() in ("yes", "true", "1", "on")
        elif k == "ExecStart" and v:
            unit["exec"] = v.lstrip("@-:+!")
            unit["exec_line"] = n
        elif k == "Environment":
            for m in _ENV_ASSIGN_RE.finditer(v):
                ek = m.group(1) or m.group(3)
                ev = m.group(2) if m.group(1) else m.group(4)
                unit["env"][ek] = ev
                unit["env_lines"][ek] = n
        elif k == "EnvironmentFile":
            unit["env_files"].append(v.lstrip("-"))
    return unit

def unit_product(exec_cmd: str) -> Optional[str]:
    toks = split_cmd(exec_cmd)
    joined = " ".join(Path(t).name for t in toks[:4])
    if re.search(r"\bjupyterhub-singleuser\b", joined):
        return "server"
    if re.search(r"\bjupyterhub\b", joined):
        return "hub"
    if re.search(r"\bjupyter(-lab|-notebook|-server|-nbclassic)?\b|\bjupyter_server\b|\bnotebook\b", joined):
        return "server"
    return None
