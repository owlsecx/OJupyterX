from __future__ import annotations

from typing import Dict, List

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

CATEGORIES: Dict[str, str] = {
    "auth":     "Authentication, Tokens & Passwords",
    "network":  "Network Exposure",
    "tls":      "TLS / Transport",
    "web":      "Browser Security (CORS / XSRF / CSP)",
    "exec":     "Execution Privileges, Terminals & Kernels",
    "content":  "Contents & Filesystem Scope",
    "secrets":  "Secrets in Configuration",
    "hub":      "JupyterHub Authentication & Admin",
    "proxy":    "Hub / Proxy Networking",
    "spawner":  "Spawner Isolation & Limits",
    "systemd":  "Service Unit (ExecStart / Environment)",
    "perms":    "File & Runtime Permissions",
    "parser":   "Configuration Hygiene",
}

PRODUCTS: Dict[str, str] = {
    "server":  "Jupyter Server / Notebook / Lab",
    "hub":     "JupyterHub",
    "unit":    "systemd unit",
    "runtime": "Jupyter runtime directory",
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
