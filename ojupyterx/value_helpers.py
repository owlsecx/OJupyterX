from __future__ import annotations

from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlsplit
import ipaddress
import json
import math
import re

from .config import CONFIG
from .config_reader import Ref, split_cmd

# ═══════════════════════════════════════════════════════════════
# VALUE HELPERS
# ═══════════════════════════════════════════════════════════════


def tb(v: Any) -> Optional[bool]:
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return bool(v)
    if isinstance(v, str):
        s = v.strip().lower()
        if s in ("true", "yes", "1", "on"):
            return True
        if s in ("false", "no", "0", "off", ""):
            return False
    return None

def host_scope(h: Any) -> str:
    s = str(h if h is not None else "").strip().strip("[]").lower()
    if isinstance(h, Ref):
        return "unknown"
    if s in ("", "*", "0.0.0.0", "::", "0:0:0:0:0:0:0:0", "0"):
        return "any"
    if s in ("localhost", "ip6-localhost", "localhost.localdomain"):
        return "loopback"
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return "host"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "private"
    return "public"

def url_scope(u: Any) -> Tuple[str, str]:
    """(scheme, scope) of a URL like http://0.0.0.0:8000/ ."""
    if not isinstance(u, str) or not u:
        return "", "unknown"
    try:
        sp = urlsplit(u if "://" in u else "//" + u)
    except ValueError:
        return "", "unknown"
    host = sp.hostname if sp.hostname is not None else ""
    if sp.netloc.startswith(":") or (sp.netloc and not host):
        host = ""
    return (sp.scheme or "").lower(), host_scope(host)

def is_network(scope: str) -> bool:
    return scope in ("any", "private", "public", "host")

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

_SECRET_KEY_RE = re.compile(r"(token|secret|passw|api_?key|private_?key|crypt|credential|auth_state_key)", re.I)

def looks_secret_key(k: str) -> bool:
    return bool(_SECRET_KEY_RE.search(k)) and not re.search(r"(_file|_path|_url_?|_class|required|change|_env|"
                                                            r"_hook|expire|max_age|_length|common_password|"
                                                            r"enable|persist)", k, re.I)

def show_val(key: str, v: Any) -> str:
    """Render a value for evidence, masking secrets."""
    if isinstance(v, Ref):
        return str(v)
    if looks_secret_key(key):
        return mask_secret(v)
    s = json.dumps(v, default=str) if isinstance(v, (dict, list)) else repr(v)
    return s if len(s) <= 90 else s[:87] + "..."

def entropy_bits(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    return -sum(c / len(s) * math.log2(c / len(s)) for c in freq.values()) * len(s)

def mask_cmdline(cmd: str) -> str:
    toks = split_cmd(cmd)
    out = []
    mask_next = False
    for t in toks:
        if mask_next and not t.startswith("-"):
            t = mask_secret(t)
        mask_next = False
        if t.startswith("-") and "=" in t:
            k, v = t.split("=", 1)
            if looks_secret_key(k):
                t = k + "=" + mask_secret(v)
        elif t.startswith("--") and looks_secret_key(t):
            mask_next = True
        out.append(t)
    s = " ".join(out)
    return s if len(s) <= 160 else s[:157] + "..."
