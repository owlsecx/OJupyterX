from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import os
import re

from .config import CONFIG
from .config_reader import Ref, is_literal_secret, secret_text
from .context_helpers import file_mode, is_group_readable, is_world_readable, mode_str
from .document_model import Doc, SERVER_CLASSES
from .value_helpers import entropy_bits, host_scope, is_network, mask_secret, tb

# ═══════════════════════════════════════════════════════════════
# SERVER CHECKS  (jupyter_server_config / jupyter_notebook_config)
# ═══════════════════════════════════════════════════════════════


_HASH_ARGON_RE = re.compile(r"^argon2:\$argon2(id|i|d)\$")
_HASH_SHA1_RE = re.compile(r"^sha1:[0-9a-fA-F]+:[0-9a-fA-F]{40}$")
_HASH_FAST_RE = re.compile(r"^(md5|sha224|sha256|sha384|sha512|sha3_\d+|blake2[bs]):[0-9a-fA-F]+:[0-9a-fA-F]+$")

def server_scope(d: Doc) -> Tuple[str, Any, int]:
    t = d.sv("ip")
    if not t:
        return ("unknown" if d.partial else "loopback"), None, 0
    return host_scope(t[1]), t[1], t[2]

def server_tls(d: Doc) -> bool:
    c, k = d.sv("certfile"), d.sv("keyfile")
    return bool(c and k and c[1] and k[1])

def token_state(d: Doc) -> Tuple[str, Optional[Tuple[str, Any, int]]]:
    """'empty' | 'literal' | 'ref' | 'default' + the trait tuple."""
    t = d.sv("token", ("IdentityProvider",))
    env = d.unit.get("env", {}) if d.unit else {}
    if not t and "JUPYTER_TOKEN" in env:
        v = env["JUPYTER_TOKEN"]
        return ("empty" if v == "" else "literal"), ("Environment.JUPYTER_TOKEN", v,
                                                      d.unit.get("env_lines", {}).get("JUPYTER_TOKEN", 0))
    if not t:
        return "default", None
    v = t[1]
    if isinstance(v, Ref):
        return "ref", t
    if v is None or (isinstance(v, str) and v == ""):
        return "empty", t
    return "literal", t

def password_entries(d: Doc) -> List[Tuple[str, Any, int]]:
    keys = ["PasswordIdentityProvider.hashed_password"] + [c + ".password" for c in SERVER_CLASSES]
    out = []
    for k in keys:
        if d.has(k):
            out.append((k, d.val(k), d.line(k)))
    env = d.unit.get("env", {}) if d.unit else {}
    if "JUPYTER_PASSWORD" in env:
        out.append(("Environment.JUPYTER_PASSWORD", env["JUPYTER_PASSWORD"], 0))
    return out

def password_set(d: Doc) -> bool:
    for _k, v, _ln in password_entries(d):
        if isinstance(v, Ref) or (isinstance(v, str) and v):
            return True
    return False

def classify_hash(v: Any) -> str:
    if isinstance(v, Ref):
        if v.what == "call:passwd":
            return "plain-call" if v.arg else "ref"
        return "ref"
    s = str(v or "")
    if not s:
        return "empty"
    if _HASH_ARGON_RE.match(s):
        return "argon2"
    if _HASH_SHA1_RE.match(s):
        return "sha1"
    if _HASH_FAST_RE.match(s):
        return "fast"
    if s.startswith("<") or s.startswith("${"):
        return "ref"
    return "plain"

def check_server_auth(d: Doc) -> None:
    state, tok = token_state(d)
    pw_on = password_set(d)
    scope, ipv, ipl = server_scope(d)
    if state == "empty" and not pw_on:
        ln = tok[2] if tok else 0
        d.f("OJX-001", (tok[0] if tok else "token") + " = '' and no password configured", ln)
        if is_network(scope):
            d.f("OJX-002", "auth disabled + ip = " + repr(ipv) + " (" + scope + ")", ln or ipl)
    pr = d.sv("password_required", ("PasswordIdentityProvider",))
    if pr and tb(pr[1]) is False:
        d.f("OJX-003", pr[0] + " = False", pr[2])
    strong = False
    for k, v, ln in password_entries(d):
        kind = classify_hash(v)
        if kind in ("plain", "plain-call"):
            d.holds_secret = True
            d.f("OJX-005", k + " = " + (("passwd(" + mask_secret(v.arg) + ")") if isinstance(v, Ref) else mask_secret(v)), ln)
        elif kind == "sha1":
            d.holds_secret = True
            d.f("OJX-006", k + " = sha1:" + mask_secret(str(v)[5:]), ln)
        elif kind == "fast":
            d.holds_secret = True
            d.f("OJX-007", k + " = " + str(v).split(":")[0] + ":" + mask_secret(str(v).split(":", 1)[1]), ln)
        elif kind == "argon2":
            d.holds_secret = True
            strong = True
        elif kind == "ref":
            strong = True
    if state == "literal" and tok:
        d.holds_secret = True
        tv = secret_text(tok[1])
        if d.kind != "unit" or tok[0].startswith("Environment."):
            d.f("OJX-009", tok[0] + " = " + mask_secret(tv), tok[2])
        if len(tv) < int(CONFIG.get("min_token_length", 32)) or entropy_bits(tv) < 96:
            d.f("OJX-010", tok[0] + " length " + str(len(tv)) + ", ~" + str(int(entropy_bits(tv))) + " bits", tok[2])
    if (state in ("default", "ref") or (state == "literal" and tok and
                                       len(secret_text(tok[1])) >= int(CONFIG.get("min_token_length", 32)))
            or strong) and not d.partial:
        if not any(f["rule"] in ("OJX-001", "OJX-005", "OJX-006") for f in d.out):
            d.f("OJX-004", "token: " + state + ("; password: argon2/external" if strong else ""))

def check_server_network(d: Doc) -> None:
    scope, ipv, ipl = server_scope(d)
    tls = server_tls(d)
    if is_network(scope):
        if not tls and not d.partial:
            d.f("OJX-020", "ip = " + repr(ipv) + " (" + scope + "), no certfile/keyfile", ipl)
        elif not tls and d.partial:
            d.f("OJX-020", "ExecStart --ip " + repr(ipv) + " without --certfile/--keyfile", ipl, severity="medium")
        if scope == "public":
            d.f("OJX-022", "ip = " + repr(ipv), ipl)
    ara = d.sv("allow_remote_access")
    if ara and tb(ara[1]) is True:
        d.f("OJX-023", ara[0] + " = True", ara[2])

def _check_tls_pair(d: Doc, cert: Optional[Tuple[str, Any, int]], key: Optional[Tuple[str, Any, int]],
                    ca: Optional[Tuple[str, Any, int]] = None) -> None:
    cv = cert[1] if cert else None
    kv = key[1] if key else None
    if bool(cv) != bool(kv) and not (isinstance(cv, Ref) or isinstance(kv, Ref)):
        t = cert or key
        if t and not d.partial:
            d.f("OJX-030", (cert[0] + " set" if cert and cv else (key[0] + " set" if key else "")) +
                ", " + ("keyfile" if cv else "certfile") + " missing", t[2])
    for t in (cert, key, ca):
        if not t or not isinstance(t[1], str) or not t[1]:
            continue
        p = d.path_of(t[1])
        if p is None:
            continue
        if not p.exists():
            d.f("OJX-031", t[0] + " → " + t[1] + " (not found)", t[2])
        elif t is key and CONFIG.get("check_perms", True) and (is_group_readable(p) or is_world_readable(p)):
            d.f("OJX-032", t[1] + " mode " + mode_str(p), t[2])

def check_server_tls(d: Doc) -> None:
    _check_tls_pair(d, d.sv("certfile"), d.sv("keyfile"), d.sv("client_ca"))
    if server_tls(d) and not d.partial:
        d.f("OJX-035", "certfile + keyfile configured")

def _origin_pat_broad(p: str) -> bool:
    s = p.strip()
    if s in ("", ):
        return False
    if s in (".*", ".+", "*", "^.*$", "(.*)", "^.*", ".*$"):
        return True
    if not s.startswith("^") or not s.endswith("$"):
        return True
    return bool(re.search(r"https?\??://\.\*|//\.\*|\.\*\\?\.|\[\^/\]\*|\.\+", s))

def check_tornado_settings(d: Doc, key: str, ts: Any, line: int) -> None:
    if not isinstance(ts, dict):
        return
    headers = ts.get("headers") if isinstance(ts.get("headers"), dict) else {}
    hl = {str(k).lower(): v for k, v in headers.items()}
    csp = hl.get("content-security-policy")
    if isinstance(csp, str):
        dirs: Dict[str, List[str]] = {}
        for part in csp.split(";"):
            bits = part.strip().split()
            if bits:
                dirs[bits[0].lower()] = [b.lower() for b in bits[1:]]
        fa = dirs.get("frame-ancestors")
        if fa is not None and any(x in ("*", "http:", "https:", "data:") for x in fa):
            d.f("OJX-044", key + " CSP frame-ancestors " + " ".join(fa), line)
        loose = []
        for dn in ("default-src", "script-src"):
            v = dirs.get(dn)
            if v is None:
                continue
            if "*" in v or "http:" in v or "https:" in v:
                loose.append(dn + " *")
            if "'unsafe-eval'" in v and ("*" in v or "http:" in v or "https:" in v):
                loose.append(dn + " 'unsafe-eval'")
        if loose:
            d.f("OJX-044", key + " CSP " + ", ".join(loose), line)
    xfo = hl.get("x-frame-options")
    if isinstance(xfo, str) and xfo.strip().upper() in ("ALLOWALL", "ALLOW-FROM *"):
        d.f("OJX-044", key + " X-Frame-Options " + xfo, line)
    acao = hl.get("access-control-allow-origin")
    if isinstance(acao, str) and acao.strip() in ("*", "null"):
        d.f("OJX-040", key + " headers Access-Control-Allow-Origin " + acao, line)
    acac = hl.get("access-control-allow-credentials")
    if isinstance(acao, str) and acao.strip() == "*" and tb(acac) is True:
        d.f("OJX-042", key + " headers ACAO * + ACAC true", line)
    if tb(ts.get("xsrf_cookies")) is False and "xsrf_cookies" in ts:
        d.f("OJX-043", key + "['xsrf_cookies'] = False", line)
    dbg = [k for k in ("debug", "autoreload", "serve_traceback", "compiled_template_cache")
           if k in ts and (tb(ts[k]) is True if k != "compiled_template_cache" else tb(ts[k]) is False)]
    if dbg:
        d.f("OJX-048", key + " " + ", ".join(dbg), line)
    if "cookie_secret" in ts and is_literal_secret(ts["cookie_secret"]):
        d.holds_secret = True
        d.f("OJX-070" if d.kind != "hub" else "OJX-097",
            key + "['cookie_secret'] = " + mask_secret(secret_text(ts["cookie_secret"])), line)

def check_server_web(d: Doc) -> None:
    ao = d.sv("allow_origin")
    aop = d.sv("allow_origin_pat")
    broad = False
    if ao and isinstance(ao[1], str) and ao[1].strip() == "*":
        d.f("OJX-040", ao[0] + " = '*'", ao[2])
        broad = True
    if aop and isinstance(aop[1], str) and aop[1] and _origin_pat_broad(aop[1]):
        d.f("OJX-041", aop[0] + " = " + repr(aop[1]), aop[2])
        broad = True
    ac = d.sv("allow_credentials")
    if ac and tb(ac[1]) is True and broad:
        d.f("OJX-042", ac[0] + " = True with permissive origin", ac[2])
    xs = d.sv("disable_check_xsrf")
    if xs and tb(xs[1]) is True:
        d.f("OJX-043", xs[0] + " = True", xs[2])
    ts = d.sv("tornado_settings")
    if ts:
        check_tornado_settings(d, ts[0], ts[1], ts[2])
    ar = d.sv("autoreload")
    if ar and tb(ar[1]) is True:
        d.f("OJX-048", ar[0] + " = True", ar[2])

def check_server_exec(d: Doc) -> None:
    scope, ipv, _ipl = server_scope(d)
    ar = d.sv("allow_root")
    if ar and tb(ar[1]) is True:
        d.f("OJX-050", ar[0] + " = True", ar[2])
    te = d.sv("terminals_enabled")
    if te and tb(te[1]) is True and is_network(scope):
        d.f("OJX-051", te[0] + " = True, ip " + repr(ipv), te[2])
    elif not te and is_network(scope) and not d.partial and not d.first(("TerminalManager.cull_inactive_timeout",)):
        d.f("OJX-051", "terminals enabled by default on " + scope + " listener", 0, severity="low")
    ob = d.sv("open_browser")
    if ob and tb(ob[1]) is True and (is_network(scope) or d.kind == "unit"):
        d.f("OJX-053", ob[0] + " = True", ob[2])
    cu = d.first(("MappingKernelManager.cull_idle_timeout", "AsyncMappingKernelManager.cull_idle_timeout"))
    if cu and isinstance(cu[1], (int, float)) and cu[1] <= 0:
        d.f("OJX-054", cu[0] + " = " + str(cu[1]), cu[2])
    elif not cu and is_network(scope) and not d.partial:
        d.f("OJX-054", "cull_idle_timeout not set on " + scope + " listener")
    for trait in ("jpserver_extensions", "nbserver_extensions"):
        ex = d.sv(trait)
        if ex and isinstance(ex[1], dict):
            on = [k for k, v in ex[1].items() if "server_proxy" in str(k) and tb(v) is not False]
            if on:
                d.f("OJX-055", ex[0] + " enables " + ", ".join(on), ex[2])
    check_log_level(d)

def check_log_level(d: Doc) -> None:
    for k, v, ln in d.by_trait("log_level"):
        if str(v).upper() in ("DEBUG", "10", "0") or v in (10, 0):
            d.f("OJX-057", k + " = " + repr(v), ln)
    for k, v, ln in d.by_trait("debug"):
        if tb(v) is True and k.split(".")[0].endswith(("Spawner", "Authenticator", "JupyterHub", "Proxy")):
            d.f("OJX-057", k + " = True", ln)

def check_root_dir_value(d: Doc, k: str, v: Any, ln: int) -> None:
    if not isinstance(v, str) or not v.strip():
        return
    s = v.strip()
    norm = os.path.normpath(s) if s not in ("/", "") else s
    if norm == "/":
        d.f("OJX-060", k + " = '/'", ln)

def check_server_content(d: Doc) -> None:
    for trait in ("root_dir", "notebook_dir"):
        t = d.sv(trait)
        if t:
            check_root_dir_value(d, t[0], t[1], t[2])
    for k, v, ln in d.by_trait("root_dir", "ContentsManager"):
        check_root_dir_value(d, k, v, ln)
    for k, v, ln in d.by_trait("allow_hidden", "ContentsManager"):
        if tb(v) is True:
            d.f("OJX-062", k + " = True", ln)

def check_server_secrets(d: Doc) -> None:
    cs = d.sv("cookie_secret")
    if cs and is_literal_secret(cs[1]):
        d.holds_secret = True
        d.f("OJX-070", cs[0] + " = " + mask_secret(secret_text(cs[1])), cs[2])
    csf = d.sv("cookie_secret_file")
    if csf and isinstance(csf[1], str) and CONFIG.get("check_perms", True):
        p = d.path_of(csf[1])
        if p and p.is_file() and (file_mode(p) or 0) & 0o077:
            d.f("OJX-156", csf[1] + " mode " + mode_str(p), csf[2])

def summary_server(d: Doc) -> Dict[str, Any]:
    scope, ipv, _ = server_scope(d)
    state, _tok = token_state(d)
    pw = [classify_hash(v) for _k, v, _ln in password_entries(d)]
    rd = d.sv("root_dir") or d.sv("notebook_dir")
    xs = d.sv("disable_check_xsrf")
    return {
        "role": "Jupyter server" + (" (ExecStart flags)" if d.partial else ""),
        "listen": (repr(ipv) if ipv is not None else "localhost (default)") + " → " + scope,
        "port": d.val("ServerApp.port", d.val("NotebookApp.port", 8888)),
        "token": {"default": "auto-generated", "empty": "disabled (empty)", "literal": "static (inline)",
                  "ref": "external reference"}[state],
        "password": ", ".join(pw) if pw else "none",
        "tls": "certfile+keyfile" if server_tls(d) else "none",
        "root_dir": rd[1] if rd else "(cwd)",
        "xsrf": "disabled" if xs and tb(xs[1]) is True else "on",
    }

def audit_server(d: Doc) -> None:
    for fn in (check_server_auth, check_server_network, check_server_tls, check_server_web,
               check_server_exec, check_server_content, check_server_secrets):
        _safe_check(d, fn)

def _safe_check(d: Doc, fn: Any) -> None:
    try:
        fn(d)
    except Exception as e:  # never let one check kill the audit
        d.f("OJX-175", type(e).__name__ + ": " + str(e) + " in " + getattr(fn, "__name__", "?"))
