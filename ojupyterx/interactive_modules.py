from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .identity_constants import __author__, __license__, __version__, __website__
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .context_helpers import Ctx
from .demo_selftest import run_demo
from .discovery import discover
from .finding_model import PRODUCTS, SEVERITIES, _SEV_PENALTY, sev_label
from .hardened_templates import HARDENED_TEMPLATES, explain_rule
from .rendering import render_result, top_actions
from .rule_catalogue import RULES
from .save_clipboard import _safe_name, offer_clipboard, offer_export, offer_save
from .scoring import audit_targets, filter_min
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, spinner_run, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not (p.is_file() or (allow_dir and p.is_dir())):
        err("Not found: " + str(p))
        return None
    return p

def _run_and_show(targets: List[Tuple[str, Path]], ctx: Ctx, label: str = "") -> None:
    if not targets:
        warn("Nothing to audit.")
        return
    for i, (_k, p) in enumerate(targets, 1):
        print(progress_bar(i, len(targets), label=ctx.display(p)[-40:]), end="\r")
    print()
    res = spinner_run(lambda: audit_targets(targets, ctx), "auditing")
    _show_result(res, label)

def _show_result(res: Dict[str, Any], label: str) -> None:
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

_KIND_HINTS: Dict[str, Tuple[str, str, bool]] = {
    "server": ("jupyter_server_config.py / jupyter_notebook_config.py / .json / jupyter_lab_config.py "
               "(~/.jupyter, /etc/jupyter, /usr/local/etc/jupyter).", "Path to config file", False),
    "hub": ("jupyterhub_config.py (e.g. /etc/jupyterhub/jupyterhub_config.py or /srv/jupyterhub).",
            "Path to jupyterhub_config.py", False),
    "unit": ("A systemd unit that starts jupyter / jupyter-lab / jupyterhub (e.g. /etc/systemd/system/jupyter.service).",
             "Path to .service file", False),
    "runtime": ("Runtime directory (`jupyter --runtime-dir`, e.g. ~/.local/share/jupyter/runtime) or the hub "
                "working directory holding jupyterhub_cookie_secret / jupyterhub.sqlite.", "Directory", True),
}

def _module_audit_kind(kind: str) -> None:
    print_header("Audit " + PRODUCTS[kind])
    h, prompt, is_dir = _KIND_HINTS[kind]
    hint(h)
    hint("Python configs are parsed with ast — they are never executed.")
    p = _ask_path(prompt, must_dir=is_dir)
    if p:
        _run_and_show([(kind, p)], Ctx(None), _safe_name(str(p)))

def _discover_and_run(base: Path, ctx: Ctx, label: str) -> None:
    info("Discovering Jupyter / JupyterHub configuration under " + str(base) + " ...")
    found = spinner_run(lambda: discover(base), "discovering")
    n = sum(len(v) for v in found.values())
    if not n:
        warn("No Jupyter configuration, units or runtime directories found under " + str(base))
        return
    targets: List[Tuple[str, Path]] = []
    for k, v in found.items():
        for f in v:
            ok(k.ljust(8) + " " + ctx.display(f))
            targets.append((k, f))
    _run_and_show(targets, ctx, label)

def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted image, container export or backup — absolute paths resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    ctx = Ctx(str(p))
    _discover_and_run(ctx.root or p, ctx, _safe_name(str(p)))

def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Searches /etc, /usr/local/etc, /opt, /srv, /home, /root, systemd unit dirs, runtime dirs. Read-only.")
    _discover_and_run(Path("/"), Ctx(None), "localhost")

def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in sorted(RULES.items()):
        rows.append([rid, sev_label(r["severity"]), r["product"], r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Applies", "Title", "CWE", "ATT&CK"], rows, max_col=56)
    print()
    info(str(len(RULES)) + " rules.")

def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OJX-001 or 1)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print(color(txt, C.WHITE))

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    opts = {"1": "Jupyter Server (jupyter_server_config.py)", "2": "JupyterHub (jupyterhub_config.py)",
            "3": "systemd unit (jupyter.service)"}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    key = {"1": "server", "2": "hub", "3": "unit"}[ch]
    fname, text = HARDENED_TEMPLATES[key]
    print(color(text, C.GREEN))
    offer_save(text, fname)
    offer_clipboard(text)

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 100000:
                        raise ValueError("value must be 1–100000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OJupyterX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline & read-only: Python configs are parsed with ast and NEVER executed; no network connections.")
    hint("Covers Jupyter Server / Notebook / Lab configs, JupyterHub, systemd units and runtime directories.")
    hint("Tokens, password hashes and secrets are always masked unless show_secrets is enabled.")
    hint("Defensive hardening only — audit systems you own or are authorised to assess.")
