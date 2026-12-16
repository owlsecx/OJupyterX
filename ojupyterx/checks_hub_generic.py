from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import difflib
import json
import re

from .config import CONFIG
from .config_reader import Ref, is_literal_secret, parse_flags, secret_text, split_cmd
from .context_helpers import file_mode, is_group_writable, is_world_readable, is_world_writable, mode_str
from .document_model import Doc
from .finding_model import PRODUCTS
from .server_checks import _check_tls_pair, _safe_check, audit_server, check_log_level, check_root_dir_value, check_tornado_settings
from .value_helpers import host_scope, is_network, looks_secret_key, mask_cmdline, mask_secret, tb, url_scope

# ═══════════════════════════════════════════════════════════════
# JUPYTERHUB CHECKS + GENERIC SECRETS / UNIT / RUNTIME / PERMISSIONS
# ═══════════════════════════════════════════════════════════════


_AUTH_ALIASES: Dict[str, str] = {
    "dummy": "DummyAuthenticator", "pam": "PAMAuthenticator", "null": "NullAuthenticator",
    "shared-password": "SharedPasswordAuthenticator", "native": "NativeAuthenticator",
    "github": "GitHubOAuthenticator", "gitlab": "GitLabOAuthenticator", "google": "GoogleOAuthenticator",
    "generic-oauth": "GenericOAuthenticator", "azuread": "AzureAdOAuthenticator", "bitbucket": "BitbucketOAuthenticator",
    "cilogon": "CILogonOAuthenticator", "globus": "GlobusOAuthenticator", "auth0": "Auth0OAuthenticator",
    "okpy": "OkpyOAuthenticator", "openshift": "OpenShiftOAuthenticator", "mediawiki": "MWOAuthenticator",
    "ldapauthenticator": "LDAPAuthenticator", "ldap": "LDAPAuthenticator", "tmp": "TmpAuthenticator",
    "firstuse": "FirstUseAuthenticator",
}
_SPAWNER_ALIASES: Dict[str, str] = {
    "default": "LocalProcessSpawner", "localprocess": "LocalProcessSpawner", "simple": "SimpleLocalProcessSpawner",
    "docker": "DockerSpawner", "docker-swarm": "SwarmSpawner", "dockerspawner": "DockerSpawner",
    "kubespawner": "KubeSpawner", "kubernetes": "KubeSpawner", "systemd": "SystemdSpawner",
    "systemdspawner": "SystemdSpawner", "sudo": "SudoSpawner", "sudospawner": "SudoSpawner",
    "ssh": "SSHSpawner", "batch": "BatchSpawnerBase", "slurm": "SlurmSpawner", "wrapspawner": "WrapSpawner",
    "profiles": "ProfilesSpawner", "yarn": "YarnSpawner",
}
_REMOTE_SPAWNERS = ("DockerSpawner", "SwarmSpawner", "KubeSpawner", "SSHSpawner", "SlurmSpawner",
                    "BatchSpawnerBase", "TorqueSpawner", "PBSSpawner", "LsfSpawner", "YarnSpawner",
                    "SGESpawner", "CondorSpawner", "MOABSpawner", "WrapSpawner", "ProfilesSpawner")
_POWER_SCOPES = ("admin:users", "admin:servers", "access:servers", "admin-ui", "tokens", "inherit",
                 "admin:groups", "admin:auth_state", "proxy", "shutdown")

def _class_name(v: Any, aliases: Dict[str, str], default: str) -> str:
    if v is None:
        return default
    s = v.what.split(":", 1)[1] if isinstance(v, Ref) and v.what.startswith("name:") else str(v)
    s = s.strip()
    if s.lower() in aliases:
        return aliases[s.lower()]
    return s.split(".")[-1] or default

def hub_authenticator(d: Doc) -> Tuple[str, int]:
    t = d.first(("JupyterHub.authenticator_class",))
    return (_class_name(t[1], _AUTH_ALIASES, "PAMAuthenticator"), t[2]) if t else ("PAMAuthenticator", 0)

def hub_spawner(d: Doc) -> Tuple[str, int]:
    t = d.first(("JupyterHub.spawner_class",))
    return (_class_name(t[1], _SPAWNER_ALIASES, "LocalProcessSpawner"), t[2]) if t else ("LocalProcessSpawner", 0)

def hub_allow_lists(d: Doc) -> List[Tuple[str, Any, int]]:
    out = []
    for k, (v, ln) in d.values.items():
        trait = k.split(".")[-1]
        if (trait.startswith("allowed_") or trait in ("whitelist", "group_whitelist", "allowed_groups",
                                                      "admin_groups", "manage_groups")) and \
                k.split(".")[0].endswith("Authenticator"):
            if (isinstance(v, (list, dict)) and v) or (isinstance(v, str) and v) or isinstance(v, Ref):
                out.append((k, v, ln))
        if trait in ("allowed_users_file", "allowed_entitlements", "auth_state_groups_key") and v:
            out.append((k, v, ln))
    return out

def _auth_val(d: Doc, trait: str, auth: str) -> Optional[Tuple[str, Any, int]]:
    return d.first((auth + "." + trait, "Authenticator." + trait, "OAuthenticator." + trait,
                    "LocalAuthenticator." + trait, "PAMAuthenticator." + trait))

def check_hub_auth(d: Doc) -> None:
    auth, aln = hub_authenticator(d)
    if auth in ("DummyAuthenticator", "NullAuthenticator", "TmpAuthenticator") and auth != "NullAuthenticator":
        d.f("OJX-080", "authenticator_class = " + auth, aln)
    for k, v, ln in d.by_trait("password", "DummyAuthenticator") + d.by_trait("user_password") + \
            d.by_trait("admin_password", "SharedPasswordAuthenticator"):
        if is_literal_secret(v):
            d.holds_secret = True
            d.f("OJX-081", k + " = " + mask_secret(secret_text(v)), ln)
    aa = _auth_val(d, "allow_all", auth)
    allow_all = bool(aa and tb(aa[1]) is True)
    if allow_all and auth != "DummyAuthenticator":
        d.f("OJX-083", aa[0] + " = True (" + auth + ")", aa[2])
    elif allow_all:
        d.f("OJX-083", aa[0] + " = True (" + auth + ")", aa[2], severity="medium")
    lists = hub_allow_lists(d)
    if not allow_all and not lists:
        if auth in ("PAMAuthenticator", "LocalAuthenticator") or auth.endswith("LocalAuthenticator") and \
                "OAuth" not in auth:
            d.f("OJX-084", auth + " with no allowed_users / allowed_groups", aln)
        elif "OAuth" in auth or auth in ("LDAPAuthenticator", "GenericOAuthenticator") or \
                auth.endswith("OAuthenticator"):
            d.f("OJX-085", auth + " with no allow-list", aln)
    os_ = d.first(("NativeAuthenticator.open_signup",))
    if os_ and tb(os_[1]) is True:
        d.f("OJX-086", "NativeAuthenticator.open_signup = True", os_[2])
    for k, v, ln in d.by_trait("create_system_users"):
        if tb(v) is True:
            d.f("OJX-088", k + " = True", ln)
    for k, v, ln in d.by_trait("tls_verify") + d.by_trait("validate_server_cert") + d.by_trait("verify_ssl"):
        if tb(v) is False and k.split(".")[0].endswith(("Authenticator", "OAuthenticator")):
            d.f("OJX-036", k + " = False", ln)
    ac = d.first(("JupyterHub.admin_access",))
    if ac and tb(ac[1]) is True:
        d.f("OJX-089", "JupyterHub.admin_access = True", ac[2])
    roles = d.val("JupyterHub.load_roles")
    if isinstance(roles, list):
        for r in roles:
            if not isinstance(r, dict):
                continue
            scopes = [str(s) for s in (r.get("scopes") or []) if isinstance(s, str)]
            power = [s for s in scopes if s.split("!")[0] in _POWER_SCOPES and "!" not in s]
            holders = [h for h in ("users", "groups", "services") if r.get(h)]
            if power and holders and str(r.get("name")) not in ("admin",):
                d.f("OJX-092", "role " + repr(r.get("name")) + " grants " + ", ".join(power) + " to " +
                    "/".join(holders), d.line("JupyterHub.load_roles"))

def check_hub_secrets(d: Doc) -> None:
    cs = d.first(("JupyterHub.cookie_secret",))
    if cs and is_literal_secret(cs[1]):
        d.holds_secret = True
        d.f("OJX-097", "JupyterHub.cookie_secret = " + mask_secret(secret_text(cs[1])), cs[2])
    csf = d.first(("JupyterHub.cookie_secret_file",))
    if not cs and not csf:
        d.f("OJX-098", "cookie_secret / cookie_secret_file not set")
    if csf and isinstance(csf[1], str) and CONFIG.get("check_perms", True):
        p = d.path_of(csf[1])
        if p and p.is_file() and (file_mode(p) or 0) & 0o077:
            d.f("OJX-156", csf[1] + " mode " + mode_str(p), csf[2])
    for k in ("ConfigurableHTTPProxy.auth_token", "JupyterHub.proxy_auth_token", "Proxy.auth_token"):
        t = d.first((k,))
        if t and is_literal_secret(t[1]):
            d.holds_secret = True
            d.f("OJX-099", k + " = " + mask_secret(secret_text(t[1])), t[2])
    at = d.first(("JupyterHub.api_tokens",))
    if at and isinstance(at[1], dict) and at[1]:
        d.holds_secret = True
        d.f("OJX-096", str(len(at[1])) + " inline token(s): " + ", ".join(
            mask_secret(k) + "→" + str(v) for k, v in list(at[1].items())[:3]), at[2])
    svcs = d.val("JupyterHub.services")
    if isinstance(svcs, list):
        sln = d.line("JupyterHub.services")
        for s in svcs:
            name = str(s.get("name", "?")) if isinstance(s, dict) else "?"
            if not isinstance(s, dict):
                continue
            if is_literal_secret(s.get("api_token")):
                d.holds_secret = True
                d.f("OJX-093", "service " + repr(name) + " api_token = " + mask_secret(secret_text(s["api_token"])), sln)
    db = d.first(("JupyterHub.db_url",))
    if db and isinstance(db[1], str):
        m = re.match(r"^([a-z0-9+]+)://([^:/@]+):([^@]+)@", db[1])
        if m and m.group(3) and not m.group(3).startswith("${"):
            d.holds_secret = True
            d.f("OJX-101", m.group(1) + "://" + m.group(2) + ":" + mask_secret(m.group(3)) + "@…", db[2])
        sm = re.match(r"^sqlite:///(.+)$", db[1])
        if sm and CONFIG.get("check_perms", True):
            p = d.path_of(sm.group(1))
            if p and p.is_file() and (file_mode(p) or 0) & 0o044:
                d.f("OJX-157", sm.group(1) + " mode " + mode_str(p), db[2])

def hub_tls(d: Doc) -> bool:
    c, k = d.val("JupyterHub.ssl_cert"), d.val("JupyterHub.ssl_key")
    return bool(c and k)

def check_hub_network(d: Doc) -> None:
    bu = d.first(("JupyterHub.bind_url",))
    ip = d.first(("JupyterHub.ip",))
    tls = hub_tls(d)
    if bu and isinstance(bu[1], str):
        sch, scope = url_scope(bu[1])
        if is_network(scope) and sch != "https" and not tls:
            d.f("OJX-110", "bind_url = " + bu[1] + " (" + scope + ")", bu[2])
    elif ip is not None:
        scope = host_scope(ip[1])
        if is_network(scope) and not tls:
            d.f("OJX-110", "JupyterHub.ip = " + repr(ip[1]) + " (" + scope + "), no ssl_cert", ip[2])
    elif not d.partial and not tls and not d.has("JupyterHub.subdomain_host"):
        d.f("OJX-110", "default bind_url http://:8000 (all interfaces), no ssl_cert / ssl_key", 0, severity="medium")
    _check_tls_pair(d, d.first(("JupyterHub.ssl_cert",)), d.first(("JupyterHub.ssl_key",)))
    for k in ("JupyterHub.hub_ip", "JupyterHub.hub_bind_url"):
        t = d.first((k,))
        if not t:
            continue
        scope = url_scope(t[1])[1] if k.endswith("url") else host_scope(t[1])
        if scope in ("any", "public"):
            d.f("OJX-111", k + " = " + repr(t[1]), t[2])
    au = d.first(("ConfigurableHTTPProxy.api_url",))
    internal_ssl = tb(d.val("JupyterHub.internal_ssl")) is True
    if au and isinstance(au[1], str):
        sch, scope = url_scope(au[1])
        if sch == "http" and is_network(scope) and not internal_ssl:
            d.f("OJX-112", "api_url = " + au[1], au[2])
    sp, _ = hub_spawner(d)
    if sp in _REMOTE_SPAWNERS and not internal_ssl and not d.partial:
        d.f("OJX-113", sp + " with internal_ssl " + ("False" if d.has("JupyterHub.internal_ssl") else "unset"),
            d.line("JupyterHub.internal_ssl"))
    if not d.partial and not d.val("JupyterHub.subdomain_host"):
        d.f("OJX-114", "subdomain_host not set")
    ts = d.first(("JupyterHub.tornado_settings",))
    if ts:
        check_tornado_settings(d, ts[0], ts[1], ts[2])
    check_log_level(d)

_BAD_SPAWN_FLAG_RE = re.compile(r"(token|password)$|disable_check_xsrf|allow_origin$|^ip$|\.ip$|allow_remote_access")

def check_hub_spawner(d: Doc) -> None:
    sp, sln = hub_spawner(d)
    if sp == "SimpleLocalProcessSpawner":
        d.f("OJX-121", "spawner_class = " + sp, sln)
    elif sp == "LocalProcessSpawner" and not d.partial:
        d.f("OJX-120", "spawner_class = " + ("LocalProcessSpawner (default)" if not sln else sp), sln)
    toks: List[Tuple[str, int]] = []
    for trait in ("cmd", "args"):
        for k, v, ln in d.by_trait(trait, "Spawner"):
            toks += [(t, ln) for t in split_cmd(v)]
    flat = [t for t, _ in toks]
    lines = {t: ln for t, ln in toks}
    for t in flat:
        if t == "--allow-root" or re.match(r"^--[A-Za-z]+App\.allow_root(=True)?$", t):
            d.f("OJX-122", "Spawner cmd/args: " + t, lines.get(t, 0))
    bad = []
    for key, val, raw in parse_flags(flat, "server"):
        trait = key.split(".")[-1]
        if trait in ("token", "password") and val in ("", None):
            bad.append(raw)
        elif trait == "disable_check_xsrf" and tb(val) is True:
            bad.append(raw)
        elif trait == "allow_origin" and val == "*":
            bad.append(raw)
        elif trait == "ip" and host_scope(val) == "any" and sp not in _REMOTE_SPAWNERS:
            bad.append(raw)
        elif trait == "allow_remote_access" and tb(val) is True:
            bad.append(raw)
        elif trait in ("root_dir", "notebook_dir") and val == "/":
            d.f("OJX-060", "Spawner args " + raw, lines.get(raw, 0))
    if bad:
        d.f("OJX-123", "Spawner args: " + " ".join(mask_cmdline(b) for b in bad), lines.get(bad[0], 0))
    if sp in ("LocalProcessSpawner", "SudoSpawner") and not any("terminals_enabled=False" in t for t in flat) \
            and not d.partial:
        d.f("OJX-052", sp + ": single-user terminals enabled (default)")
    mem = d.by_trait("mem_limit", "Spawner")
    cpu = d.by_trait("cpu_limit", "Spawner")
    if not d.partial:
        missing = [n for n, lst in (("mem_limit", mem), ("cpu_limit", cpu)) if not [m for m in lst if m[1]]]
        if missing:
            d.f("OJX-124", "no Spawner." + " / ".join(missing) + " (" + sp + ")",
                severity="medium" if "mem_limit" in missing else "low")
        else:
            d.f("OJX-181", "mem_limit " + str(mem[0][1]) + ", cpu_limit " + str(cpu[0][1]))
    for k, v, ln in d.by_trait("notebook_dir", "Spawner") + d.by_trait("root_dir", "Spawner"):
        check_root_dir_value(d, k, v, ln)
    for k, v, ln in d.by_trait("environment", "Spawner"):
        if isinstance(v, dict):
            sec = [ek for ek, ev in v.items() if looks_secret_key(str(ek)) and is_literal_secret(ev)]
            if sec:
                d.holds_secret = True
                d.f("OJX-126", k + ": " + ", ".join(ek + "=" + mask_secret(secret_text(v[ek])) for ek in sec[:4]), ln)
    for k, v, ln in d.by_trait("extra_host_config", "Spawner"):
        if isinstance(v, dict):
            caps = [str(c).upper() for c in (v.get("cap_add") or []) if isinstance(c, str)]
            if tb(v.get("privileged")) is True or any(c in ("ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE",
                                                            "DAC_READ_SEARCH", "NET_ADMIN") for c in caps):
                d.f("OJX-127", k + ": privileged=" + str(v.get("privileged")) + " cap_add=" + ",".join(caps), ln)
            if str(v.get("pid_mode", "")) == "host" or str(v.get("userns_mode", "")) == "host":
                d.f("OJX-127", k + " pid/userns mode host", ln, severity="medium")
    for k, v, ln in d.by_trait("volumes", "Spawner") + d.by_trait("read_only_volumes", "Spawner"):
        srcs = list(v.keys()) if isinstance(v, dict) else (v if isinstance(v, list) else [])
        for s in srcs:
            s2 = str(s).split(":")[0].rstrip("/") or "/"
            if s2 in ("/var/run/docker.sock", "/run/docker.sock", "/", "/etc", "/root", "/proc", "/sys",
                      "/var/run", "/run", "/var/lib/docker", "/run/containerd/containerd.sock"):
                d.f("OJX-128", k + " mounts " + str(s), ln,
                    severity=("critical" if "sock" in s2 or s2 in ("/", "/var/run", "/run") else "high"))
    for trait, bad_v in (("privileged", True), ("allow_privilege_escalation", True), ("uid", 0)):
        for k, v, ln in d.by_trait(trait, "KubeSpawner"):
            if (bad_v is True and tb(v) is True) or (bad_v == 0 and v == 0 and not isinstance(v, bool)):
                d.f("OJX-130", k + " = " + repr(v), ln)

def check_hub_pass(d: Doc) -> None:
    bad = {"OJX-080", "OJX-081", "OJX-083", "OJX-084", "OJX-085", "OJX-086", "OJX-097", "OJX-099",
           "OJX-096", "OJX-093", "OJX-110"}
    if d.partial or any(f["rule"] in bad for f in d.out):
        return
    auth, _ = hub_authenticator(d)
    https = hub_tls(d) or str(d.val("JupyterHub.bind_url", "")).startswith("https://") or \
        url_scope(d.val("JupyterHub.bind_url"))[1] == "loopback"
    if https:
        d.f("OJX-180", auth + ", allow-list present, secrets externalised")

def summary_hub(d: Doc) -> Dict[str, Any]:
    auth, _ = hub_authenticator(d)
    sp, _ = hub_spawner(d)
    admins = sorted({str(x) for _k, v, _l in d.by_trait("admin_users") if isinstance(v, list) for x in v})
    return {
        "role": "JupyterHub",
        "authenticator": auth,
        "allow-lists": ", ".join(k.split(".")[-1] for k, _v, _l in hub_allow_lists(d)) or "none",
        "spawner": sp,
        "bind_url": d.val("JupyterHub.bind_url", "http://:8000 (default)"),
        "hub_ip": d.val("JupyterHub.hub_ip", "127.0.0.1 (default)"),
        "tls": "ssl_cert+ssl_key" if hub_tls(d) else "none (proxy/upstream?)",
        "internal_ssl": bool(tb(d.val("JupyterHub.internal_ssl"))),
        "admins": len(admins),
        "services": len(d.val("JupyterHub.services") or []) if isinstance(d.val("JupyterHub.services"), list) else 0,
    }

def audit_hub(d: Doc) -> None:
    for fn in (check_hub_auth, check_hub_secrets, check_hub_network, check_hub_spawner, check_generic_secrets, check_hub_pass):
        _safe_check(d, fn)

# ═══════════════════════════════════════════════════════════════
# GENERIC SECRETS, UNIT, RUNTIME, PERMISSIONS, HYGIENE
# ═══════════════════════════════════════════════════════════════

_HANDLED_SECRET_TRAITS = {"token", "password", "hashed_password", "cookie_secret", "auth_token", "proxy_auth_token",
                          "api_tokens", "user_password", "admin_password", "keys", "db_url", "services",
                          "environment", "tornado_settings"}

def check_generic_secrets(d: Doc) -> None:
    for k, (v, ln) in d.values.items():
        trait = k.split(".")[-1]
        if trait in _HANDLED_SECRET_TRAITS or not looks_secret_key(trait):
            continue
        if is_literal_secret(v) and not isinstance(v, bool):
            d.holds_secret = True
            d.f("OJX-071", k + " = " + mask_secret(secret_text(v)), ln)

def check_unit(d: Doc) -> None:
    u = d.unit
    if not u.get("exec"):
        d.f("OJX-174", "no Jupyter ExecStart= in [Service]")
        return
    user = u.get("user")
    is_root = (not user and not u.get("dynamic_user")) or user in ("root", "0")
    if is_root:
        d.f("OJX-140", "User=" + (user or "(unset → root)") + (" — JupyterHub" if d.product == "hub" else ""),
            u.get("exec_line", 0), severity=("medium" if d.product == "hub" else None))
    secret_envs = ("JUPYTER_TOKEN", "JUPYTER_PASSWORD", "JUPYTERHUB_CRYPT_KEY", "CONFIGPROXY_AUTH_TOKEN",
                   "JPY_COOKIE_SECRET", "JUPYTERHUB_API_TOKEN", "JPY_API_TOKEN")
    for ek, ev in u.get("env", {}).items():
        if (ek in secret_envs or looks_secret_key(ek)) and ev:
            d.holds_secret = True
            d.f("OJX-141", "Environment=" + ek + "=" + mask_secret(ev), u.get("env_lines", {}).get(ek, 0))
    for key, val, raw in d.flag_tokens:
        trait = key.split(".")[-1]
        if trait in ("token", "password", "hashed_password", "cookie_secret", "auth_token") and \
                isinstance(val, str) and val:
            d.holds_secret = True
            d.f("OJX-142", mask_cmdline(raw if "=" in raw else raw + " " + val), u.get("exec_line", 0))
    if d.product == "hub":
        check_hub_network(d)
        check_hub_spawner(d)
    else:
        audit_server(d)

def summary_unit(d: Doc) -> Dict[str, Any]:
    u = d.unit
    return {"role": "systemd unit → " + PRODUCTS.get(d.product, d.product),
            "user": u.get("user") or ("DynamicUser" if u.get("dynamic_user") else "root (default)"),
            "exec": mask_cmdline(u.get("exec", "")),
            "env_files": ", ".join(u.get("env_files", [])) or "none",
            "flags": len(d.flag_tokens)}

_RT_INFO_RE = re.compile(r"^(jp|nb)server-\d+\.json$")
_RT_OPEN_RE = re.compile(r"^(jp|nb)server-\d+-open\.html$")
_RT_KERNEL_RE = re.compile(r"^kernel-[\w.-]+\.json$")

def runtime_files(root: Path, depth: int = 2) -> List[Path]:
    out: List[Path] = []
    try:
        for e in sorted(root.iterdir()):
            if e.is_symlink():
                continue
            if e.is_file():
                out.append(e)
            elif e.is_dir() and depth > 1:
                out.extend(runtime_files(e, depth - 1))
    except OSError:
        pass
    return out[:2000]

def _read_json(p: Path) -> Dict[str, Any]:
    try:
        v = json.loads(p.read_text(encoding="utf-8", errors="replace") or "{}")
    except (OSError, ValueError):
        return {}
    return v if isinstance(v, dict) else {}

def check_runtime(d: Doc) -> None:
    root = d.path
    m = file_mode(root)
    if m is None:
        d.f("OJX-176", "cannot stat " + str(root))
        return
    n0 = len(d.out)
    if m & 0o077:
        d.f("OJX-153", d.display + " mode " + mode_str(root))
    for p in runtime_files(root):
        name, fm, disp = p.name, file_mode(p) or 0, d.ctx.display(p)
        ev = disp + " mode " + oct(fm)[2:].zfill(4)
        if _RT_INFO_RE.match(name) or _RT_OPEN_RE.match(name):
            if fm & 0o044:
                d.f("OJX-154", ev)
            js = _read_json(p) if name.endswith(".json") else {}
            if js.get("token", None) == "" and not js.get("password"):
                d.f("OJX-011", disp + ": token '' password false, url " + str(js.get("url", "?"))[:60])
        elif _RT_KERNEL_RE.match(name):
            if fm & 0o044:
                d.f("OJX-155", ev)
            js = _read_json(p)
            if "key" in js and not js.get("key"):
                d.f("OJX-159", disp + ": key = ''")
        elif name == "jupyterhub_cookie_secret" and fm & 0o077:
            d.f("OJX-156", ev)
        elif name.endswith((".sqlite", ".sqlite3", ".db")) and "jupyterhub" in name and fm & 0o044:
            d.f("OJX-157", ev)
    if len(d.out) == n0:
        d.f("OJX-160", d.display + " mode " + mode_str(root))

def summary_runtime(d: Doc) -> Dict[str, Any]:
    files = runtime_files(d.path)
    return {"role": "runtime directory", "mode": mode_str(d.path),
            "server files": len([f for f in files if _RT_INFO_RE.match(f.name)]),
            "kernel files": len([f for f in files if _RT_KERNEL_RE.match(f.name)]),
            "hub files": len([f for f in files if f.name.startswith("jupyterhub")])}

def check_perms(d: Doc) -> None:
    if not CONFIG.get("check_perms", True) or d.kind == "runtime":
        return
    p = d.path
    if is_world_writable(p):
        d.f("OJX-151", d.display + " mode " + mode_str(p))
    elif is_group_writable(p):
        d.f("OJX-152", d.display + " mode " + mode_str(p))
    if d.holds_secret and is_world_readable(p):
        d.f("OJX-150", d.display + " mode " + mode_str(p))

# known security-relevant traits (used for typo detection)
KNOWN_TRAITS: Set[str] = {
    "ip", "port", "token", "password", "hashed_password", "password_required", "allow_password_change",
    "allow_root", "allow_origin", "allow_origin_pat", "allow_credentials", "disable_check_xsrf",
    "allow_remote_access", "trust_xheaders", "local_hostnames", "certfile", "keyfile", "client_ca",
    "ssl_options", "tornado_settings", "terminals_enabled", "open_browser", "root_dir", "notebook_dir",
    "allow_hidden", "hide_globs", "cookie_secret", "cookie_secret_file", "cookie_options", "quit_button",
    "max_body_size", "max_buffer_size", "jpserver_extensions", "nbserver_extensions", "cull_idle_timeout",
    "cull_interval", "cull_connected", "log_level", "base_url", "authenticator_class", "spawner_class",
    "allow_all", "allowed_users", "allowed_groups", "admin_users", "admin_access", "open_signup",
    "create_system_users", "api_tokens", "services", "load_roles", "bind_url", "hub_ip", "hub_bind_url",
    "hub_connect_ip", "internal_ssl", "ssl_cert", "ssl_key", "subdomain_host", "cookie_max_age_days",
    "trusted_downstream_ips", "auth_token", "proxy_auth_token", "api_url", "db_url", "mem_limit", "cpu_limit",
    "mem_guarantee", "cpu_guarantee", "cmd", "args", "environment", "disable_user_config", "default_url",
    "enable_auth_state", "extra_host_config", "volumes", "network_name", "allow_privilege_escalation",
    "privileged", "uid", "allow_named_servers", "named_server_limit_per_user", "check_common_password",
    "minimum_password_length", "tls_verify", "autoreload", "allow_unauthenticated_access",
}

def check_hygiene(d: Doc) -> None:
    for msg, ln in d.pc.errors:
        d.f("OJX-170", msg, ln)
    for key, ln, prev in d.pc.dups:
        d.f("OJX-171", key + " (first at line " + str(prev) + ")", ln)
    seen: Set[str] = set()
    for key, (_v, ln) in d.values.items():
        trait = key.split(".")[-1]
        if trait in KNOWN_TRAITS or trait in seen or len(trait) < 5:
            continue
        close = difflib.get_close_matches(trait, list(KNOWN_TRAITS), n=1, cutoff=0.86)
        if close:
            seen.add(trait)
            d.f("OJX-172", key + " → did you mean " + close[0] + "?", ln)
    shown: Set[str] = set()
    for key, ln, what in d.pc.dynamic:
        if key in shown or what in ("expr",) and not looks_secret_key(key):
            continue
        shown.add(key)
        d.f("OJX-173", key + " = <" + what + ">", ln)
