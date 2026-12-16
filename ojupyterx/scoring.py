from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
import time

from .identity_constants import __version__
from .checks_hub_generic import audit_hub, check_generic_secrets, check_hygiene, check_perms, check_runtime, check_unit, summary_hub, summary_runtime, summary_unit
from .colour_design_system import C
from .context_helpers import Ctx
from .discovery import expand_input
from .document_model import Doc
from .finding_model import PRODUCTS, SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .rule_catalogue import finding
from .server_checks import _safe_check, audit_server, summary_server
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# SCORING & AUDIT DRIVER
# ═══════════════════════════════════════════════════════════════


def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"], f["file"], f["line"]))


_AUDITORS: Dict[str, Tuple[Any, Any]] = {
    "server":  (audit_server, summary_server),
    "hub":     (audit_hub, summary_hub),
    "unit":    (check_unit, summary_unit),
    "runtime": (check_runtime, summary_runtime),
}

def audit_doc(d: Doc) -> Dict[str, Any]:
    t0 = time.time()
    if not d.text and not d.read_error and d.kind != "runtime":
        d.load()
    summary: Dict[str, Any] = {}
    role = PRODUCTS.get(d.kind, d.kind)
    if d.read_error:
        d.f("OJX-176", d.read_error)
    elif d.pc.errors and not d.values and d.kind != "unit":
        check_hygiene(d)
        d.f("OJX-174", "unparsable — security checks skipped")
    else:
        fn, sfn = _AUDITORS[d.kind]
        _safe_check(d, fn)
        if d.kind == "server":
            _safe_check(d, check_generic_secrets)
        if d.kind != "runtime":
            _safe_check(d, check_hygiene)
        try:
            summary = sfn(d)
            role = summary.get("role", role)
        except Exception as e:
            d.f("OJX-175", type(e).__name__ + ": " + str(e))
        _safe_check(d, check_perms)
        d.f("OJX-174", role + (", " + d.fmt if d.fmt else "") + ", " + str(len(d.values)) + " trait(s)")
    ff = sort_findings(dedupe(d.out))
    return {
        "target": d.display, "path": str(d.path), "kind": d.kind, "role": role, "summary": summary,
        "findings": ff, "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }

def audit_targets(targets: List[Tuple[str, Path]], ctx: Ctx) -> Dict[str, Any]:
    """targets: [(kind or 'auto', path)]."""
    reports: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for kind, p in targets:
        items = expand_input(p) if kind == "auto" else [(kind, p)]
        if kind == "auto" and not items:
            reports.append({"target": ctx.display(p), "path": str(p), "kind": "unknown", "role": "unrecognised",
                            "summary": {}, "findings": [finding("OJX-176", file=ctx.display(p),
                                                                evidence="not a recognised Jupyter config / unit / runtime dir")],
                            "score": compute_score([]), "elapsed": 0.0, "timestamp": stamp(utc=True) + "Z"})
            continue
        for k, q in items:
            key = str(q.resolve()) if q.exists() else str(q)
            if key in seen:
                continue
            seen.add(key)
            reports.append(audit_doc(Doc(q, k, ctx, ctx.display(q)).load()))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OJupyterX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
