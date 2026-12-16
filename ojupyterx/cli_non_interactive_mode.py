from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Tuple
import argparse
import csv
import io
import json
import sys

from .identity_constants import __version__, __website__
from .colour_design_system import no_color, set_no_color
from .config import CONFIG
from .context_helpers import Ctx
from .demo_selftest import run_demo
from .discovery import discover
from .exports import EXPORTERS, _md_esc
from .finding_model import SEVERITIES, sev_at_least
from .hardened_templates import explain_rule, template_text
from .rendering import render_result
from .rule_catalogue import RULES
from .scoring import audit_targets, filter_min, worst_severity

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  OJupyterX ~/.jupyter/jupyter_server_config.py           audit a config (kind auto-detected)
  OJupyterX --hub /etc/jupyterhub/jupyterhub_config.py    audit a JupyterHub config
  OJupyterX --unit /etc/systemd/system/jupyter.service    audit ExecStart flags / Environment=
  OJupyterX --runtime ~/.local/share/jupyter/runtime      audit runtime dir permissions
  OJupyterX --root /mnt/image                             discover & audit an offline tree
  OJupyterX --scan                                        discover configs on this host
  OJupyterX --root /mnt/img --sarif -o ojupyterx.sarif --min-severity medium --fail-on high
  OJupyterX --list-rules --format md
  OJupyterX --explain OJX-001
  OJupyterX --template hub > jupyterhub_config.py
  OJupyterX --demo                                        self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "product", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["product"], r["title"], r["cwe"], r["mitre"],
                        r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Applies | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["product"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["product"].ljust(9) +
                 r["category"].ljust(9) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)

def _resolve_input(ctx: Ctx, c: str) -> Optional[Path]:
    p = ctx.real(c) if (ctx.root and c.startswith("/") and not Path(c).expanduser().exists()) else Path(c).expanduser()
    return p if (p.is_file() or p.is_dir()) else None

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="OJupyterX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OJupyterX — offline, read-only Jupyter Notebook / Lab / Hub configuration auditor")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="config file, unit, runtime dir or directory to search (kind auto-detected)")
    parser.add_argument("--server", metavar="FILE", action="append",
                        help="jupyter_server / notebook / lab config (.py or .json) (repeatable)")
    parser.add_argument("--hub", metavar="FILE", action="append", help="jupyterhub_config.py (repeatable)")
    parser.add_argument("--unit", metavar="FILE", action="append", help="systemd unit launching Jupyter (repeatable)")
    parser.add_argument("--runtime", metavar="DIR", action="append", help="Jupyter runtime dir or hub working dir (repeatable)")
    parser.add_argument("-r", "--root", metavar="DIR",
                        help="offline filesystem root; discover configs & resolve paths inside it")
    parser.add_argument("--scan", action="store_true", help="discover configs on this host (or under --root)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5], help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip file / runtime permission checks")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OJX-001)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all", "server", "hub", "unit"],
                        help="print a hardened configuration template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OJupyterX {__version__} — Professional Edition ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    fmt = ("json" if args.json else "sarif" if args.sarif else "md" if args.md else
           "csv" if args.csv else (args.format or "txt"))

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)
    targets: List[Tuple[str, Path]] = []
    for kind, vals in (("auto", args.paths), ("server", args.server), ("hub", args.hub), ("unit", args.unit),
                       ("runtime", args.runtime)):
        for c in vals or []:
            p = _resolve_input(ctx, c)
            if p is None:
                print(f"[ERROR] not found: {c}", file=sys.stderr)
                return 1
            if kind == "runtime" and not p.is_dir():
                print(f"[ERROR] --runtime expects a directory: {c}", file=sys.stderr)
                return 1
            targets.append((kind, p))
    if args.root or args.scan:
        base = ctx.root if ctx.root else Path("/")
        found = discover(base)
        known = {str(p.resolve()) for _k, p in targets}
        for k, v in found.items():
            for p in v:
                if str(p.resolve()) not in known:
                    targets.append((k, p))
        if not any(found.values()):
            print(f"[!] no Jupyter configs discovered under {base}", file=sys.stderr)
    if not targets:
        if args.root or args.scan:
            return 0
        parser.print_help()
        return 0

    result = audit_targets(targets, ctx)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
