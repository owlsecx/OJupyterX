from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import os

from .config_reader import ParsedConfig, parse_flags, parse_json_config, parse_py_config, parse_unit, split_cmd, unit_product
from .context_helpers import Ctx
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# DOCUMENT MODEL
# ═══════════════════════════════════════════════════════════════


SERVER_CLASSES: Tuple[str, ...] = ("ServerApp", "NotebookApp", "LabApp", "LabServerApp", "SingleUserNotebookApp",
                                   "ExtensionApp", "JupyterApp")

class Doc:
    """One configuration source (config file, unit, or runtime directory)."""

    def __init__(self, path: Path, kind: str, ctx: Ctx, display: str) -> None:
        self.path = path
        self.kind = kind            # server | hub | unit | runtime
        self.product = kind         # for units: the product launched by ExecStart
        self.ctx = ctx
        self.display = display
        self.text = ""
        self.fmt = ""
        self.read_error = ""
        self.pc = ParsedConfig()
        self.unit: Dict[str, Any] = {}
        self.flag_tokens: List[Tuple[str, Any, str]] = []
        self.holds_secret = False
        self.out: List[Dict[str, Any]] = []

    # ── loading ──
    def load(self) -> "Doc":
        if self.kind == "runtime":
            return self
        try:
            self.text = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.read_error = str(e)
            return self
        if self.kind == "unit":
            self.fmt = "systemd"
            self.unit = parse_unit(self.text)
            self.product = unit_product(self.unit.get("exec", "")) or "server"
            toks = split_cmd(self.unit.get("exec", ""))
            self.flag_tokens = parse_flags(toks[1:], self.product)
            ln = int(self.unit.get("exec_line") or 0)
            for key, val, _raw in self.flag_tokens:
                self.pc.store(key, val, ln)
            return self
        if self.path.suffix.lower() == ".json" or self.text.lstrip().startswith("{"):
            self.fmt = "json"
            self.pc = parse_json_config(self.text)
        else:
            self.fmt = "python"
            self.pc = parse_py_config(self.text)
        return self

    # ── accessors ──
    @property
    def values(self) -> Dict[str, Tuple[Any, int]]:
        return self.pc.values

    def has(self, key: str) -> bool:
        return key in self.pc.values

    def val(self, key: str, default: Any = None) -> Any:
        t = self.pc.values.get(key)
        return t[0] if t else default

    def line(self, key: str) -> int:
        t = self.pc.values.get(key)
        return t[1] if t else 0

    def first(self, keys: Tuple[str, ...]) -> Optional[Tuple[str, Any, int]]:
        for k in keys:
            if k in self.pc.values:
                v, ln = self.pc.values[k]
                return k, v, ln
        return None

    def sv(self, trait: str, extra: Tuple[str, ...] = ()) -> Optional[Tuple[str, Any, int]]:
        """Server trait lookup across ServerApp / NotebookApp / LabApp … (explicit classes first)."""
        return self.first(tuple(c + "." + trait for c in extra + SERVER_CLASSES))

    def by_trait(self, trait: str, cls_suffix: str = "") -> List[Tuple[str, Any, int]]:
        out = []
        for k, (v, ln) in self.pc.values.items():
            parts = k.split(".")
            if len(parts) >= 2 and parts[-1] == trait and parts[-2].endswith(cls_suffix):
                out.append((k, v, ln))
        return out

    @property
    def partial(self) -> bool:
        """Units only show command-line overrides — absence of a trait proves nothing."""
        return self.kind == "unit"

    # ── findings ──
    def f(self, rule: str, evidence: str = "", line: int = 0, **kw: Any) -> None:
        self.out.append(finding(rule, evidence=evidence, file=self.display, line=line, **kw))

    def path_of(self, v: Any) -> Optional[Path]:
        if not isinstance(v, str) or not v.strip():
            return None
        s = os.path.expanduser(v.strip()) if not self.ctx.root else v.strip()
        return self.ctx.real(s, self.path.parent if self.kind != "runtime" else self.path)
