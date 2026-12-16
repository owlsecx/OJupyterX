from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Tuple
import os
import re

from .checks_hub_generic import _RT_INFO_RE, _RT_KERNEL_RE
from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# DISCOVERY
# ═══════════════════════════════════════════════════════════════


_SERVER_NAME_RE = re.compile(r"^jupyter_(server|notebook|lab|nbclassic|jupyterhub_singleuser)_config\.(py|json)$")
_HUB_NAME_RE = re.compile(r"^jupyterhub_config(\.[\w-]+)?\.(py|json)$")
_SKIP_DIRS = {"proc", "sys", "dev", "run/user/0/gvfs", "node_modules", ".git", "__pycache__", "site-packages",
              "dist-packages", ".cache", "snap", "lost+found", ".npm", ".cargo", ".rustup", "share/icons"}

def sniff_kind(p: Path) -> Optional[str]:
    try:
        head = p.read_text(encoding="utf-8", errors="replace")[:65536]
    except OSError:
        return None
    if "[Service]" in head and re.search(r"ExecStart\s*=.*jupyter", head):
        return "unit"
    if re.search(r"\b(c|config)\.(JupyterHub|Spawner|Authenticator|ConfigurableHTTPProxy|\w+Spawner|"
                 r"\w+Authenticator)\.", head) or '"JupyterHub"' in head:
        return "hub"
    if re.search(r"\b(c|config)\.(ServerApp|NotebookApp|LabApp|IdentityProvider|ContentsManager|"
                 r"MappingKernelManager|PasswordIdentityProvider)\.", head) or \
            re.search(r'"(ServerApp|NotebookApp|LabApp|IdentityProvider)"\s*:', head):
        return "server"
    return None

def is_runtime_dir(p: Path) -> bool:
    if not p.is_dir():
        return False
    if p.name == "runtime" and "jupyter" in str(p).lower():
        return True
    try:
        for e in p.iterdir():
            n = e.name
            if _RT_INFO_RE.match(n) or _RT_KERNEL_RE.match(n) or n == "jupyterhub_cookie_secret":
                return True
    except OSError:
        return False
    return False

def classify_path(p: Path) -> Optional[str]:
    if p.is_dir():
        return "runtime" if is_runtime_dir(p) else None
    n = p.name
    if _HUB_NAME_RE.match(n):
        return "hub"
    if _SERVER_NAME_RE.match(n):
        return "server"
    if p.parent.name.endswith("_config.d") and p.parent.name.startswith("jupyter") and n.endswith(".json"):
        return "server"
    if n.endswith(".service") and "jupyter" in n.lower():
        return sniff_kind(p) or "unit"
    return None

def discover(root: Path, limit: Optional[int] = None) -> Dict[str, List[Path]]:
    found: Dict[str, List[Path]] = {"server": [], "hub": [], "unit": [], "runtime": []}
    limit = limit or int(CONFIG.get("max_files", 400))
    max_depth = int(CONFIG.get("max_depth", 7))
    if str(root) == "/":
        bases = [Path(x) for x in ("/etc", "/usr/local/etc", "/opt", "/srv", "/home", "/root", "/usr/etc",
                                   "/lib/systemd/system", "/usr/lib/systemd/system", "/run/user", "/var/lib")]
    else:
        bases = [root]
    n = 0
    for base in bases:
        if not base.is_dir():
            continue
        base_depth = len(base.parts)
        for dp, dn, fn in os.walk(base, followlinks=False):
            cur = Path(dp)
            depth = len(cur.parts) - base_depth
            dn[:] = [x for x in dn if x not in _SKIP_DIRS and not x.startswith(".") or
                     x in (".jupyter", ".local", "share", "jupyter")]
            if depth >= max_depth:
                dn[:] = []
            if cur.name == "runtime" and "jupyter" in str(cur).lower() or \
                    (any(_RT_INFO_RE.match(f) or _RT_KERNEL_RE.match(f) for f in fn) and CONFIG.get("check_runtime")):
                if CONFIG.get("check_runtime", True) and cur not in found["runtime"]:
                    found["runtime"].append(cur)
            for f in fn:
                p = cur / f
                kind = classify_path(p) if not p.is_symlink() else None
                if kind and kind != "runtime":
                    found[kind].append(p)
                    n += 1
                    if n >= limit:
                        return found
    return found

def expand_input(p: Path) -> List[Tuple[str, Path]]:
    """A user-supplied path → [(kind, path)] (directory: runtime or config files inside)."""
    if p.is_dir():
        if is_runtime_dir(p):
            return [("runtime", p)]
        out: List[Tuple[str, Path]] = []
        for k, v in discover(p).items():
            out += [(k, x) for x in v]
        return out
    kind = classify_path(p) or sniff_kind(p) or ("server" if p.suffix in (".py", ".json") else None)
    return [(kind, p)] if kind else []
